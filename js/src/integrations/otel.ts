/**
 * Record OpenTelemetry generative AI spans as they end.
 *
 *     import { NodeTracerProvider } from "@opentelemetry/sdk-trace-node";
 *     import { KizariSpanProcessor } from "@kizari/recorder/otel";
 *
 *     const provider = new NodeTracerProvider({ spanProcessors: [new KizariSpanProcessor({ recorder })] });
 *     provider.register();
 *
 *     await recorder.run({ trigger: "ticket 4411" }, () => agent.handle(ticket));
 *
 * For any library that already emits spans in the OpenTelemetry GenAI semantic
 * conventions. The mapping is the one `kizari import otel` applies to an
 * exported file; gen_ai.operation.name decides the event types.
 *
 * - chat, text_completion, generate_content, realtime_inference:
 *   model.request then model.response (turn off with { models: false } when
 *   model calls are recorded another way)
 * - execute_tool: tool.call then tool.result
 * - retrieval: retrieval.result
 * - memory operations: memory.read and memory.write
 *
 * Other spans (HTTP, database, framework internals) are not agent events and
 * are left alone. Give the processor to the tracer provider directly. It reads
 * the current run when a span ends, so it must not sit behind a batching
 * exporter, which runs later with no run.
 *
 * Each event carries the span's ids and its own start and end under `otel`.
 * Events are written when the span ends, so a tool span that contains other
 * spans is written after them; span_id and parent_span_id keep the nesting.
 *
 * Spans go to the run current when they end (or the { run } given). Outside
 * any run, and only when a { recorder } is given, a trace whose spans carry
 * agent events gets a run of its own, started at its first such span and ended
 * when the last of the trace's local root spans ends, unless
 * { runPerTrace: false }. A trace with no agent events starts no run.
 * run.start and run.end are not redacted, so such a run carries no span text
 * there: the root span's name and status message go into an x.otel.root event,
 * which is redacted like any other, and run.end only says whether a root span
 * failed.
 *
 * forceFlush() and shutdown() wait for the recorders this processor wrote to
 * and reject when a write failed. They never shut a recorder down.
 *
 * What a span does not say is not claimed. Content is opt in for
 * OpenTelemetry instrumentations: a model span without messages, a tool span
 * without arguments and a tool span that ended without a result attribute are
 * recorded with content_captured: false. A span the sampler dropped never
 * reaches the processor, and attribute limits may shorten values first. A tool
 * span is the instrumented code's report of a call, not an independent
 * observation of what the tool changed.
 *
 * JSON carried as text (the conventions store messages, tool arguments and
 * results that way) is parsed, also where it sits inside a message, so field
 * redaction applies to it. Numbers keep their exact value.
 *
 * No dependency on OpenTelemetry: the processor only reads the span fields it
 * needs.
 */
import type { Recorder, Run } from "../recorder.ts";
import { errorText, parseJson, targetRun, warn } from "./common.ts";

const SOURCE = "otel";
const MODEL_OPS = new Set(["chat", "text_completion", "generate_content", "realtime_inference"]);
const MEMORY_READ_OPS = new Set(["search_memory"]);
const MEMORY_WRITE_OPS = new Set(["create_memory", "update_memory", "upsert_memory", "delete_memory"]);
const INPUT_EVENTS = new Set(["gen_ai.system.message", "gen_ai.user.message", "gen_ai.assistant.message",
  "gen_ai.tool.message", "gen_ai.content.prompt"]);
const OUTPUT_EVENTS = new Set(["gen_ai.choice", "gen_ai.content.completion"]);

type Json = Record<string, unknown>;
type Attributes = Record<string, unknown>;

interface SpanContextLike {
  traceId: string;
  spanId: string;
  isRemote?: boolean;
}

/** The fields of an OpenTelemetry SDK span (ReadableSpan, 1.x and 2.x) that the processor reads. */
export interface OtelSpanLike {
  name: string;
  spanContext(): SpanContextLike;
  /** SDK 2.x */
  parentSpanContext?: SpanContextLike;
  /** SDK 1.x */
  parentSpanId?: string;
  startTime?: [number, number];
  endTime?: [number, number];
  attributes?: Attributes;
  events?: { name: string; attributes?: Attributes }[];
  status?: { code?: number; message?: string };
  resource?: { attributes?: Attributes };
}

export interface KizariSpanProcessorOptions {
  /** Recorder for runs of their own, started for a trace with agent events outside any run. */
  recorder?: Recorder;
  /** Write every span to this run. */
  run?: Run;
  /** Record model spans as model events. Default true. */
  models?: boolean;
  /** Give a trace outside any run a run of its own (needs recorder). Default true. */
  runPerTrace?: boolean;
}

function isoFromHrTime(t: [number, number] | undefined): string {
  const [secs, nanos] = t ?? [0, 0];
  const base = new Date(secs * 1000).toISOString().slice(0, 19);
  return `${base}.${String(nanos).padStart(9, "0")}Z`;
}

/** Parse JSON object or array text wherever it sits, so no field hides inside a string. */
function deep(value: unknown): unknown {
  if (typeof value === "string") {
    if (/^\s*[{[]/.test(value)) {
      const parsed = parseJson(value);
      if (typeof parsed !== "string") return deep(parsed);
    }
    return value;
  }
  if (Array.isArray(value)) return value.map(deep);
  if (value && typeof value === "object") {
    const keys = Object.keys(value);
    if (keys.length === 1 && keys[0] === "$number") return value;
    const out: Json = {};
    for (const k of keys) {
      Object.defineProperty(out, k, { value: deep((value as Json)[k]), enumerable: true, writable: true, configurable: true });
    }
    return out;
  }
  return value;
}

/** gen_ai.prompt.0.role / gen_ai.prompt.0.content style attributes. */
function legacyMessages(attrs: Attributes, prefix: string): Json[] {
  const rows = new Map<number, Json>();
  for (const [k, v] of Object.entries(attrs)) {
    if (!k.startsWith(prefix + ".")) continue;
    const rest = k.slice(prefix.length + 1);
    const dot = rest.indexOf(".");
    if (dot < 1 || !/^\d+$/.test(rest.slice(0, dot))) continue;
    const i = Number(rest.slice(0, dot));
    if (!rows.has(i)) rows.set(i, {});
    rows.get(i)![rest.slice(dot + 1)] = deep(v);
  }
  return [...rows.keys()].sort((a, b) => a - b).map((i) => rows.get(i)!);
}

function eventMessages(span: OtelSpanLike): [Json[], Json[]] {
  const inputs: Json[] = [];
  const outputs: Json[] = [];
  for (const ev of span.events ?? []) {
    const name = ev.name ?? "";
    const a = ev.attributes ?? {};
    const body = deep(a["gen_ai.event.content"] || a["content"] || a["body"] || null);
    const msg: Json = { role: name.split(".").length >= 3 ? name.split(".")[1] : name, content: body };
    for (const [k, v] of Object.entries(a)) {
      if (k !== "gen_ai.event.content" && k !== "content" && k !== "body") msg[k] = deep(v);
    }
    if (INPUT_EVENTS.has(name)) inputs.push(msg);
    else if (OUTPUT_EVENTS.has(name)) outputs.push(msg);
  }
  return [inputs, outputs];
}

const STRUCTURED_ERROR = "error (structured content, see error_structured)";
const ROOT_FAILED = "a root span of the trace ended with an error status (see x.otel.root)";

/**
 * Set a field the schema types as text. JSON object or array text goes whole
 * under <name>_structured instead, where field redaction reaches it, and the
 * text field is left empty.
 */
function text(payload: Json, name: string, value: unknown): void {
  const parsed = deep(orNull(value));
  if (parsed === null || typeof parsed === "string") payload[name] = parsed || "";
  else {
    payload[name] = "";
    payload[`${name}_structured`] = parsed;
  }
}

/** Name a failed span on an event; a successful span adds nothing. */
function failure(payload: Json, error: unknown): void {
  if (error === null || error === undefined) return;
  const parsed = deep(error);
  if (typeof parsed === "string") payload.error = parsed;
  else {
    payload.error = STRUCTURED_ERROR;
    payload.error_structured = parsed;
  }
}

/** A retrieved document in the schema's types: text content as text, parsed content beside it. */
function document(d: unknown, i: number): Json {
  const out: Json = d && typeof d === "object" && !Array.isArray(d) && "id" in d ? { ...(d as Json) } : { id: String(i), content: d };
  out.id = String(out.id);
  if ("content" in out && typeof out.content !== "string") {
    out.content_structured = out.content;
    delete out.content;
  }
  return out;
}

const present = (v: unknown): boolean => v !== undefined && v !== null;
const orNull = (v: unknown): unknown => (v === undefined ? null : v);

function parentOf(span: OtelSpanLike): { spanId: string | null; local: boolean } {
  const ctx = span.parentSpanContext;
  if (ctx?.spanId) return { spanId: ctx.spanId, local: !ctx.isRemote };
  // SDK 1.x gives the id only; a remote parent cannot be told apart there
  if (span.parentSpanId) return { spanId: span.parentSpanId, local: true };
  return { spanId: null, local: false };
}

interface Emit {
  (type: string, payload: Json, opts?: { actor?: string; key?: string; parentKey?: string }): void;
}

/** Map one finished span to events, by the same rules as the Python importer. */
function mapSpan(span: OtelSpanLike, traceId: string, emit: Emit): void {
  const a = span.attributes ?? {};
  const resource = span.resource?.attributes ?? {};
  let op = a["gen_ai.operation.name"];
  const spanId = span.spanContext().spanId;
  const failed = span.status?.code === 2;
  // A span marked as failed is an error even when it gives no type and no message.
  const error = (a["error.type"] || (failed ? span.status?.message || "error" : null)) as string | null;
  const src: Json = {
    source: SOURCE, span_id: spanId, parent_span_id: parentOf(span).spanId, span_name: span.name,
    start: isoFromHrTime(span.startTime), end: isoFromHrTime(span.endTime ?? span.startTime), trace_id: traceId,
  };
  const provider = a["gen_ai.provider.name"] || a["gen_ai.system"] || resource["gen_ai.provider.name"] || "unknown";
  const keys = Object.keys(a);
  if (!present(op) && "gen_ai.request.model" in a
    && keys.some((k) => k.startsWith("gen_ai.prompt") || k.startsWith("gen_ai.completion"))) {
    op = "chat";
  }

  if (typeof op === "string" && MODEL_OPS.has(op)) {
    let messages = deep(orNull(a["gen_ai.input.messages"]));
    let output = deep(orNull(a["gen_ai.output.messages"]));
    const [evIn, evOut] = eventMessages(span);
    if (messages === null) {
      const legacy = legacyMessages(a, "gen_ai.prompt");
      messages = legacy.length ? legacy : evIn.length ? evIn : null;
    }
    if (output === null) {
      const legacy = legacyMessages(a, "gen_ai.completion");
      output = legacy.length ? legacy : evOut.length ? evOut : null;
    }
    // Each side says for itself whether its content was there: one side present does not vouch for the other.
    const asked = messages !== null;
    const answered = output !== null;
    const params: Json = {};
    const usage: Json = {};
    for (const k of keys) {
      if (k.startsWith("gen_ai.request.") && k !== "gen_ai.request.model") params[k.slice("gen_ai.request.".length)] = deep(a[k]);
      if (k.startsWith("gen_ai.usage.")) usage[k.slice("gen_ai.usage.".length)] = a[k];
    }
    const model = a["gen_ai.request.model"] || a["gen_ai.response.model"] || "unknown";
    const req: Json = { provider, model, messages: messages ?? [], params, content_captured: asked, otel: src };
    if (present(a["gen_ai.system_instructions"])) req.system = deep(a["gen_ai.system_instructions"]);
    if (present(a["gen_ai.tool.definitions"])) req.tools = deep(a["gen_ai.tool.definitions"]);
    emit("model.request", req, { key: "req" });
    const finish = a["gen_ai.response.finish_reasons"];
    const resp: Json = {
      provider, model: a["gen_ai.response.model"] || model, response: output, usage,
      provider_request_id: a["gen_ai.response.id"] || "",
      stop_reason: Array.isArray(finish) ? finish.join(",") : finish || "",
      content_captured: answered, error: null, otel: src,
    };
    failure(resp, error);
    emit("model.response", resp, { actor: `model:${provider}`, parentKey: "req" });
  } else if (op === "execute_tool") {
    const name = String(a["gen_ai.tool.name"] || span.name || "unknown");
    const args = deep(orNull(a["gen_ai.tool.call.arguments"]));
    const result = deep(orNull(a["gen_ai.tool.call.result"]));
    const callId = a["gen_ai.tool.call.id"] || spanId;
    const call: Json = { tool: name, args, call_id: callId, tool_type: orNull(a["gen_ai.tool.type"]), otel: src };
    if (args === null) call.content_captured = false;
    emit("tool.call", call, { key: "call" });
    const res: Json = { tool: name, call_id: callId, result, error: null, otel: src };
    failure(res, error);
    if (result === null && error === null) res.content_captured = false;
    emit("tool.result", res, { actor: `tool:${name}`, parentKey: "call" });
  } else if (op === "retrieval") {
    const docs = deep(orNull(a["gen_ai.retrieval.documents"]));
    const list = Array.isArray(docs) ? docs : [];
    const found: Json = { documents: list.map(document), otel: src };
    text(found, "query", a["gen_ai.retrieval.query.text"]);
    failure(found, error); // a failed search is not an empty result
    emit("retrieval.result", found, { actor: `retriever:${a["gen_ai.data_source.id"] || "unknown"}` });
  } else if (typeof op === "string" && (MEMORY_READ_OPS.has(op) || MEMORY_WRITE_OPS.has(op))) {
    const mem: Json = {
      store: a["gen_ai.memory.store.id"] || "", value: deep(orNull(a["gen_ai.memory.records"])), operation: op, otel: src,
    };
    text(mem, "key", a["gen_ai.memory.record.id"] || a["gen_ai.memory.query.text"]);
    failure(mem, error); // a failed write or delete must not read as one that happened
    emit(MEMORY_READ_OPS.has(op) ? "memory.read" : "memory.write", mem);
  }
  // other spans (HTTP, DB, framework internals) are not agent events
}

/** An OpenTelemetry span processor that writes GenAI spans as Kizari events. */
export class KizariSpanProcessor {
  private readonly recorder?: Recorder;
  private readonly pinned?: Run;
  private readonly models: boolean;
  private readonly runPerTrace: boolean;
  /** trace id -> its local root spans that are still open */
  private readonly open = new Map<string, Set<string>>();
  /** trace id -> the run this processor started for it */
  private readonly owned = new Map<string, Run>();
  /** traces with a run of their own where a local root ended in error */
  private readonly failed = new Set<string>();
  /** trace id -> roots that ended before the trace had a run */
  private readonly pending = new Map<string, Json[]>();
  /** recorders with events this processor has not seen written */
  private readonly touched = new Map<Recorder, symbol>();

  /** The recorder has events that no flush has been seen to write. */
  private touch(recorder: Recorder): void {
    // A token of its own each time: a flush that began earlier cannot clear a later event.
    this.touched.set(recorder, Symbol());
  }

  constructor(options: KizariSpanProcessorOptions = {}) {
    this.recorder = options.recorder;
    this.pinned = options.run;
    this.models = options.models ?? true;
    this.runPerTrace = options.runPerTrace ?? true;
  }

  /** The pinned or current run, else the trace's own run (started here on first use). */
  private target(traceId: string): Run | undefined {
    const run = this.pick(traceId);
    if (run) this.touch(run.recorder);
    return run;
  }

  private pick(traceId: string): Run | undefined {
    if (this.pinned) return targetRun(this.pinned);
    const current = targetRun();
    if (current || !this.runPerTrace || !this.recorder) return current;
    const mine = this.owned.get(traceId);
    if (mine) return mine.closed ? undefined : mine;
    // every root has ended (or began before this processor): nothing is left to end a run
    if (!this.open.get(traceId)?.size) return undefined;
    // run.start is not redacted: it carries the trace id and nothing a span said.
    const run = this.recorder.startRun({ trigger: SOURCE, trace_id: traceId });
    this.owned.set(traceId, run);
    for (const root of this.pending.get(traceId) ?? []) run.record("x.otel.root", root); // roots that ended before the run began
    this.pending.delete(traceId);
    return run;
  }

  onStart(span: OtelSpanLike, _parentContext?: unknown): void {
    try {
      if (!this.pinned && this.runPerTrace && this.recorder && !parentOf(span).local) {
        const ctx = span.spanContext();
        if (!this.open.has(ctx.traceId)) this.open.set(ctx.traceId, new Set());
        this.open.get(ctx.traceId)!.add(ctx.spanId);
      }
    } catch (e) {
      warn(`span start not seen: ${errorText(e)}`);
    }
  }

  onEnd(span: OtelSpanLike): void {
    let traceId = "";
    let spanId = "";
    try {
      ({ traceId, spanId } = span.spanContext());
      const ids = new Map<string, string>();
      mapSpan(span, traceId, (type, payload, opts = {}) => {
        if (type.startsWith("model.") && !this.models) return;
        const run = this.target(traceId);
        if (!run) return;
        const id = run.record(type, payload, {
          actor: opts.actor, parentId: opts.parentKey ? ids.get(opts.parentKey) : undefined,
        });
        this.touch(run.recorder); // after the event is queued
        if (opts.key && id) ids.set(opts.key, id);
      });
    } catch (e) {
      warn(`span not recorded: ${errorText(e)}`);
    }
    try {
      if (traceId && !parentOf(span).local) this.rootEnded(traceId, spanId, span);
    } catch (e) {
      warn(`trace end not recorded: ${errorText(e)}`);
    }
  }

  /** One local root is over. The trace's own run ends with the last of them. */
  private rootEnded(traceId: string, spanId: string, span: OtelSpanLike): void {
    const run = this.owned.get(traceId);
    const roots = this.open.get(traceId);
    const code = span.status?.code;
    const root: Json = {
      span_name: String(span.name ?? ""), status: code === 2 ? "error" : code === 1 ? "ok" : "unset",
      otel: { source: SOURCE, span_id: spanId, trace_id: traceId },
    };
    if (code === 2) failure(root, span.status?.message || "error");
    if (run && !run.closed) {
      this.touch(run.recorder); // the root record and the run end are still to write
      run.record("x.otel.root", root); // redacted like any other event
      if (code === 2) this.failed.add(traceId);
    } else if (!run && roots?.has(spanId) && roots.size > 1) {
      // No run yet, and another root may still do agent work: keep the summary for that run.
      if (!this.pending.has(traceId)) this.pending.set(traceId, []);
      this.pending.get(traceId)!.push(root);
      if (code === 2) this.failed.add(traceId);
    }
    if (roots) {
      roots.delete(spanId);
      if (roots.size) return; // another local root of this trace is still running
      this.open.delete(traceId);
    }
    this.pending.delete(traceId); // a trace that ends without agent events leaves nothing
    this.owned.delete(traceId);
    const failed = this.failed.delete(traceId);
    if (!run) return;
    // run.end is not redacted: a fixed label, never the span's message
    if (failed) run.end("error", ROOT_FAILED);
    else run.end("completed");
    // Written in the background; forceFlush() and shutdown() wait for it and report a failure.
    void run.recorder.flush().catch((e) => warn(`flush failed: ${errorText(e)}`));
  }

  private async flushTouched(): Promise<void> {
    const errors: string[] = [];
    for (const [recorder, seen] of [...this.touched]) {
      try {
        await recorder.flush();
        // Events recorded while this flush ran may sit in a later batch: the next call waits for them.
        if (this.touched.get(recorder) === seen) this.touched.delete(recorder);
      } catch (e) {
        errors.push(errorText(e)); // kept in touched: the next flush tries again
      }
    }
    if (errors.length) throw new Error(`kizari: recorded spans are not written yet: ${errors.join("; ")}`);
  }

  /** Resolves once everything this processor recorded is written. Rejects when a write failed. */
  async forceFlush(): Promise<void> {
    await this.flushTouched();
  }

  /** Ends runs whose root never ended, then waits like forceFlush(). The recorders stay open: they are the caller's. */
  async shutdown(): Promise<void> {
    const runs = [...this.owned.values()];
    this.owned.clear();
    this.open.clear();
    this.failed.clear();
    this.pending.clear();
    for (const run of runs) {
      this.touch(run.recorder);
      try {
        run.end("unknown", "span processor shut down before the trace's root span ended");
      } catch (e) {
        warn(`trace end not recorded: ${errorText(e)}`);
      }
    }
    await this.flushTouched();
  }
}
