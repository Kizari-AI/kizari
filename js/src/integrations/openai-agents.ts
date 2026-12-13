/**
 * Record OpenAI Agents SDK (JavaScript) runs through its tracing interface.
 *
 *     import { addTraceProcessor, Runner } from "@openai/agents";
 *     import { approve, KizariTracingProcessor, reject } from "@kizari/recorder/openai-agents";
 *
 *     addTraceProcessor(new KizariTracingProcessor());
 *     const runner = new Runner({ traceIncludeSensitiveData: true });
 *
 *     await recorder.run({ trigger: "ticket 4411" }, async () => {
 *       let result = await runner.run(agent, "Refund order B2210");
 *       while (result.interruptions.length) {
 *         for (const item of result.interruptions) approve(result.state, item, { approver: "human:ops@example.com" });
 *         result = await runner.run(agent, result.state);
 *       }
 *     });
 *
 * The processor turns spans into events when they end:
 *
 * - function spans: tool.call then tool.result, with the span's input, output
 *   and error. MCP tools keep the SDK's mcp_data. A call rejected at approval
 *   gets executed: false and rejected: true on its result.
 * - response and generation spans: model.request then model.response
 *   (turn off with { models: false } when model calls are recorded another way).
 * - handoff and guardrail spans: x.openai_agents.handoff and
 *   x.openai_agents.guardrail.
 *
 * Spans are recorded at their end because the SDK fills in a function span's
 * input during the call. Each event carries the span's own started_at and
 * ended_at, and span_id and parent_span_id keep the nesting.
 *
 * A function span that ends with an empty output and no error is recorded as
 * tool.call alone, marked span_output: "none". The SDK leaves the output empty
 * whenever traceIncludeSensitiveData is off, and also when a tool returns an
 * empty string; a trace cannot tell these apart, so no result is claimed.
 * Empty input is recorded as content_captured: false.
 *
 * Spans go to the run current when they end (or the { run } given). Outside
 * any run, and only when a { recorder } is given, each Runner.run call gets a
 * run of its own, ended when its root span ends. A run resumed from a
 * RunState continues its trace without a new trace start, so keep a paused
 * run and its resume inside one recorder.run() to keep the approvals in the
 * same run as the tool calls.
 *
 * Approvals happen in your code, not in a span, so record them with approve()
 * and reject() instead of calling the RunState methods directly. request_id is
 * the model's callId for that tool call, which also appears in the recorded
 * model response.
 *
 * No dependency on the SDK: the processor only reads the span fields it needs.
 */
import type { Recorder, Run } from "../recorder.ts";
import { approverActor, checkApprover, errorText, parseJson, targetRun, warn } from "./common.ts";

const SOURCE = "openai_agents";

type Json = Record<string, unknown>;

export interface SpanLike {
  traceId: string;
  spanId: string;
  parentId: string | null;
  spanData: { type: string; [k: string]: any };
  error: { message: string; data?: Record<string, any> } | null;
  startedAt: string | null;
  endedAt: string | null;
}
export interface TraceLike {
  traceId: string;
  name?: string;
}

function spanMeta(span: SpanLike): Json {
  const out: Json = { source: SOURCE, span_id: span.spanId };
  if (span.parentId) out.parent_span_id = span.parentId;
  if (span.startedAt) out.started_at = span.startedAt;
  if (span.endedAt) out.ended_at = span.endedAt;
  return out;
}

function spanError(span: SpanLike): string | null {
  const err = span.error;
  if (!err) return null;
  const message = err.message || "error";
  const data = err.data;
  return data && Object.keys(data).length ? `${message}: ${JSON.stringify(data)}` : message;
}

/**
 * The SDK marks a call rejected at approval with exactly this error (agents-core
 * toolExecution, 0.23); the tool did not run. Anything else, including a tool's
 * own error that mentions a rejection, leaves execution status unknown.
 */
const REJECTION = /^Tool execution for \S+ was manually rejected by user\.$/;
function rejected(span: SpanLike): boolean {
  const text = span.error?.data?.error;
  return typeof text === "string" && REJECTION.test(text);
}

export interface KizariTracingProcessorOptions {
  /** Recorder for runs of their own, started when a trace begins outside any run. */
  recorder?: Recorder;
  /** Write every span to this run. */
  run?: Run;
  /** Record response and generation spans as model events. Default true. */
  models?: boolean;
  /** Give a trace that starts outside any run a run of its own (needs recorder). Default true. */
  runPerTrace?: boolean;
}

/** An OpenAI Agents SDK trace processor that writes Kizari events. */
export class KizariTracingProcessor {
  private readonly recorder?: Recorder;
  private readonly pinned?: Run;
  private readonly models: boolean;
  private readonly runPerTrace: boolean;
  private readonly traces = new Map<string, { run: Run; owned: boolean }>();

  constructor(options: KizariTracingProcessorOptions = {}) {
    this.recorder = options.recorder;
    this.pinned = options.run;
    this.models = options.models ?? true;
    this.runPerTrace = options.runPerTrace ?? true;
  }

  start(): void {}

  async onTraceStart(trace: TraceLike): Promise<void> {
    try {
      this.attach(trace.traceId, trace.name ?? "");
    } catch (e) {
      warn(`trace start not recorded: ${errorText(e)}`);
    }
  }

  /** The run for a trace: the pinned or current run, else (optionally) a run of its own. */
  private attach(traceId: string, name: string): Run | undefined {
    const entry = this.traces.get(traceId);
    if (entry && !entry.run.closed) return entry.run;
    let run = targetRun(this.pinned);
    let owned = false;
    if (!run && this.runPerTrace && this.recorder) {
      run = this.recorder.startRun({ trigger: SOURCE, subject: name, trace_id: traceId });
      owned = true;
    }
    if (run) this.traces.set(traceId, { run, owned });
    return run;
  }

  private endOwned(traceId: string): void {
    const entry = this.traces.get(traceId);
    this.traces.delete(traceId);
    if (entry?.owned) {
      try {
        entry.run.end("completed");
        void entry.run.recorder.flush().catch((e) => warn(`flush failed: ${errorText(e)}`));
      } catch (e) {
        warn(`trace end not recorded: ${errorText(e)}`);
      }
    }
  }

  async onTraceEnd(trace: TraceLike): Promise<void> {
    this.endOwned(trace.traceId);
  }

  async onSpanStart(_span: SpanLike): Promise<void> {}

  async onSpanEnd(span: SpanLike): Promise<void> {
    try {
      // A run resumed from a RunState continues its trace without a new trace start.
      const run = this.attach(span.traceId, "");
      if (run) {
        const data = span.spanData;
        if (data.type === "function") this.fn(run, span);
        else if ((data.type === "response" || data.type === "generation") && this.models) this.model(run, span);
        else if (data.type === "handoff") {
          run.record("x.openai_agents.handoff", {
            from_agent: data.from_agent ?? null, to_agent: data.to_agent ?? null, ...spanMeta(span),
          });
        } else if (data.type === "guardrail") {
          run.record("x.openai_agents.guardrail", { name: data.name, triggered: !!data.triggered, ...spanMeta(span) });
        }
      }
    } catch (e) {
      warn(`span ${span?.spanId ?? "?"} not recorded: ${errorText(e)}`);
    }
    if (!span.parentId) this.endOwned(span.traceId); // the root span: one Runner.run call is over
  }

  private fn(run: Run, span: SpanLike): void {
    const data = span.spanData;
    const meta = spanMeta(span);
    const callId = span.spanId;
    const input = typeof data.input === "string" ? data.input : "";
    const call: Json = { tool: data.name, args: input === "" ? null : parseJson(input), call_id: callId, ...meta };
    if (input === "") call.content_captured = false;
    if (data.mcp_data) call.mcp = parseJson(data.mcp_data);
    const error = spanError(span);
    const output = data.output;
    if ((output === undefined || output === null || output === "") && error === null) {
      // Empty output: sensitive data off, or a tool that returned "". No result is claimed.
      call.span_output = "none";
      run.record("tool.call", call);
      return;
    }
    const callEvent = run.record("tool.call", call);
    const result: Json = { tool: data.name, call_id: callId, result: output ?? null, error, ...meta };
    if (rejected(span)) {
      result.executed = false;
      result.rejected = true;
    }
    run.record("tool.result", result, { actor: `tool:${data.name}`, parentId: callEvent });
  }

  private model(run: Run, span: SpanLike): void {
    const data = span.spanData;
    const meta = spanMeta(span);
    if (data.type === "response") {
      const response = data._response ?? null;
      const model = String(response?.model ?? "unknown");
      const request: Json = {
        provider: "openai", model, endpoint: "responses", messages: data._input ?? [], ...meta,
      };
      if (data._input === undefined) request.content_captured = false;
      const req = run.record("model.request", request);
      const out: Json = { model, response, usage: response?.usage ?? null, error: spanError(span), ...meta };
      if (data.response_id) out.response_id = data.response_id;
      run.record("model.response", out, { actor: `model:${model}`, parentId: req });
    } else {
      const model = String(data.model ?? "unknown");
      const request: Json = {
        provider: "openai", model, endpoint: "generation", messages: data.input ?? [], params: data.model_config ?? {},
        ...meta,
      };
      if (data.input === undefined) request.content_captured = false;
      if (data.tools !== undefined) request.tools = data.tools;
      const req = run.record("model.request", request);
      run.record("model.response", {
        model, output: data.output ?? null, usage: data.usage ?? null, error: spanError(span), ...meta,
      }, { actor: `model:${model}`, parentId: req });
    }
  }

  async shutdown(_timeout?: number): Promise<void> {
    const owned = [...this.traces.values()].filter((e) => e.owned);
    this.traces.clear();
    for (const e of owned) {
      try {
        e.run.end("incomplete", "trace processor shut down before the trace ended");
      } catch {
        // nothing more to do
      }
    }
    await this.forceFlush();
  }

  async forceFlush(): Promise<void> {
    const recorders = new Set<Recorder>();
    if (this.recorder) recorders.add(this.recorder);
    if (this.pinned) recorders.add(this.pinned.recorder);
    for (const e of this.traces.values()) recorders.add(e.run.recorder);
    for (const r of recorders) {
      try {
        await r.flush();
      } catch (e) {
        warn(`flush failed: ${errorText(e)}`);
      }
    }
  }
}

// ---------------------------------------------------------------- approvals

export interface ApprovalItemLike {
  toolName?: string;
  rawItem?: { name?: string; callId?: string; id?: string; arguments?: string } | Record<string, any>;
  agent?: { name?: string };
}
export interface RunStateLike {
  approve(item: any, options?: { alwaysApprove?: boolean }): void;
  reject(item: any, options?: { alwaysReject?: boolean; message?: string }): void;
}

function approvalDetails(item: ApprovalItemLike): { name: string; callId: string; details: Json } {
  const raw = (item?.rawItem ?? {}) as Record<string, any>;
  const name = String(item?.toolName ?? raw.name ?? "unknown");
  const callId = String(raw.callId ?? raw.id ?? "");
  const details: Json = { arguments: parseJson(raw.arguments ?? null) };
  if (item?.agent?.name) details.agent = item.agent.name;
  return { name, callId, details };
}

function request(item: ApprovalItemLike, approver: string, run?: Run): { target?: Run; req: string | null; callId: string } {
  const target = targetRun(run);
  if (!target) {
    warn(`no current run; approval for ${item?.toolName ?? "a tool"} not recorded`);
    return { req: null, callId: "" };
  }
  try {
    const { name, callId, details } = approvalDetails(item);
    const req = target.record("approval.request", {
      action: name, details, approver, request_id: callId, source: `${SOURCE}.run_state`,
    });
    return { target, req, callId };
  } catch (e) {
    warn(`approval.request not recorded: ${errorText(e)}`);
    return { target, req: null, callId: "" };
  }
}

function decision(
  r: { target?: Run; req: string | null; callId: string }, item: ApprovalItemLike, verdict: "approved" | "rejected",
  approver: string, reason: string, extra: Json,
): string | null {
  if (!r.target) return null;
  try {
    const callId = r.callId || approvalDetails(item).callId;
    return r.target.record("approval.decision", {
      decision: verdict, approver, reason, request_id: callId, source: `${SOURCE}.run_state`, ...extra,
    }, { actor: approverActor(approver), parentId: r.req });
  } catch (e) {
    warn(`approval.decision not recorded: ${errorText(e)}`);
    return null;
  }
}

export interface ApproveOptions {
  approver: string;
  reason?: string;
  always?: boolean;
  run?: Run;
}

/**
 * Record the request, call state.approve(item), then record the decision.
 * The SDK call happens exactly once, whatever happens to capture. If it
 * throws, the error propagates and no decision is recorded. Returns the
 * decision's event id, or null.
 */
export function approve(state: RunStateLike, item: ApprovalItemLike, options: ApproveOptions): string | null {
  const approver = checkApprover(options?.approver);
  const r = request(item, approver, options.run);
  state.approve(item, { alwaysApprove: !!options.always });
  return decision(r, item, "approved", approver, options.reason ?? "", options.always ? { always: true } : {});
}

/** Record the request, call state.reject(item), then record the decision (same rules as approve). */
export function reject(
  state: RunStateLike, item: ApprovalItemLike, options: ApproveOptions & { message?: string },
): string | null {
  const approver = checkApprover(options?.approver);
  const r = request(item, approver, options.run);
  const sdkOptions: { alwaysReject: boolean; message?: string } = { alwaysReject: !!options.always };
  if (options.message !== undefined) sdkOptions.message = options.message;
  state.reject(item, sdkOptions);
  const extra: Json = options.always ? { always: true } : {};
  if (options.message !== undefined) extra.rejection_message = options.message;
  return decision(r, item, "rejected", approver, options.reason ?? "", extra);
}
