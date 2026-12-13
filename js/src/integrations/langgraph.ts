/**
 * Record LangGraph (and LangChain) runs: model calls, tool executions and interrupt approvals.
 *
 *     import { Command, interrupt } from "@langchain/langgraph";
 *     import { KizariLangGraph } from "@kizari/recorder/langgraph";
 *
 *     const kz = new KizariLangGraph();
 *
 *     const approvalGate = (state) => {
 *       // ToolNode runs every call on the message, so ask about every one before routing there.
 *       const answers = state.messages.at(-1).tool_calls.map((call) =>
 *         kz.askApproval(interrupt, call.name, { input: call.args }, { requestId: call.id }));
 *       return new Command({ goto: answers.every((a) => a.approved) ? "tools" : "refused" });
 *     };
 *
 *     await recorder.run({ trigger: "ticket 4411" }, async () => {
 *       const config = { configurable: { thread_id: "4411" }, callbacks: [kz.handler()] };
 *       let result = await graph.invoke({ messages: [["user", "Refund order B2210"]] }, config);
 *       while (result.__interrupt__?.length) {
 *         const item = result.__interrupt__[0];
 *         const approved = await askOperator(item.value); // your own review step; resolves to true or false
 *         const answer = kz.respond(item, { approved, approver: "human:ops@example.com" });
 *         result = await graph.invoke(new Command({ resume: { [item.id]: answer } }), config);
 *       }
 *     });
 *
 * handler() returns a LangChain callback handler. Pass it in the `callbacks`
 * of the config you invoke the graph with; LangGraph hands it to every node,
 * model and tool below. LangChain awaits it, so each callback is recorded in
 * the async context of the invocation it belongs to.
 *
 * - chat model and LLM calls: model.request then model.response (turn off
 *   with { models: false } when the model client is already wrapped).
 * - tool runs: tool.call then tool.result, paired by LangChain's own run id,
 *   which is unique per execution. call_id is the model's tool call id when
 *   the framework passes it (ToolNode does). LangChain hands the callback the
 *   tool input as text. Text that is a JSON object or array is parsed and the
 *   event says so (`args_from_json_text: true`); any other text, such as a
 *   bare "true", is kept as the text it was and never turned into a boolean.
 *
 * Messages keep the provider's raw copy of tool arguments as JSON text
 * (additional_kwargs). That text is parsed before recording so field
 * redaction applies to it as it does to the parsed tool_calls.
 *
 * Each event carries the graph position LangGraph reports (node, step,
 * thread_id, checkpoint_ns). A tool.call also names the recorded
 * model.response that asked for it (model_response_event) when exactly one
 * recorded response has a tool call with the same id, tool and arguments, not
 * counting responses from another graph thread.
 *
 * LangGraph runs a node again from its first line when the graph resumes
 * after an interrupt. Tools that ran before the interrupt in that node
 * therefore run again, and each execution is recorded as its own tool.call
 * and tool.result. A tool that pauses at an interrupt gets a tool.result with
 * `interrupted: true` and no result or error.
 *
 * askApproval() calls LangGraph's interrupt (you pass the function in, so
 * this module imports nothing). The first time, the graph pauses and an
 * approval.request is recorded with LangGraph's interrupt id. When the node
 * runs again on resume, interrupt returns the answer and nothing more is
 * recorded. respond() records the person's approval.decision, linked to the
 * request with the same interrupt id, and returns the value to resume with.
 * A decision for an interrupt whose request is not in this run is recorded
 * with a request built from the interrupt itself (source langgraph.respond).
 *
 * Callbacks and nodes run in the async context of the invoke call, so the run
 * current there is used; pass { run } to pin one.
 */
import { createHash } from "node:crypto";
import { canonicalJson } from "../canonical.ts";
import { toJsonable } from "../encode.ts";
import type { Run } from "../recorder.ts";
import { approverActor, checkApprover, errorText, parseJson, targetRun, warn } from "./common.ts";

const SOURCE = "langgraph";
const KIND = "kizari.approval";
type Json = Record<string, unknown>;

export interface InterruptLike {
  id?: string;
  value?: unknown;
}

export interface ApprovalAnswer {
  approved: boolean;
  approver: string;
  reason: string;
}

interface RunState {
  models: Map<string, { event: string | null | undefined; thread: unknown }>; // LangChain run id -> model.request
  tools: Map<string, { event: string | null | undefined; tool: string; callId: string }>; // LangChain run id -> tool.call
  origins: { key: string; eventId: string; thread: unknown }[]; // tool calls named in recorded model responses
  requests: Map<string, { event: string | null | undefined; key: string | undefined }[]>; // interrupt id -> requests
}

const LOSSY = new Set(["$repr", "$truncated"]);

function lossy(v: unknown): boolean {
  if (Array.isArray(v)) return v.some(lossy);
  if (v && typeof v === "object") return Object.entries(v).some(([k, x]) => LOSSY.has(k) || lossy(x));
  return false;
}

/** Canonical text of the parts as the recorder would store them; undefined when not exactly encodable. */
function identity(...parts: unknown[]): string | undefined {
  try {
    const value = toJsonable(parts);
    return lossy(value) ? undefined : canonicalJson(value);
  } catch {
    return undefined;
  }
}

function position(metadata: any): Json {
  const out: Json = {};
  if (metadata && typeof metadata === "object") {
    for (const [key, name] of [["langgraph_node", "node"], ["langgraph_step", "step"], ["thread_id", "thread_id"], ["langgraph_checkpoint_ns", "checkpoint_ns"]]) {
      if (metadata[key] != null) out[name] = metadata[key];
    }
  }
  return out;
}

/** True for text that is a JSON object or array, not a scalar the exact parser wraps in a marker. */
function looksStructured(text: unknown): text is string {
  return typeof text === "string" && /^\s*[{[]/.test(text);
}

/** JSON text of an object or array, parsed so field redaction applies; anything else unchanged. */
function structuredText(value: unknown): unknown {
  return looksStructured(value) ? parseJson(value) : value;
}

/**
 * A ToolMessage's content with JSON object/array text parsed, also inside its
 * text blocks. LangChain turns an object a tool returns into JSON text before
 * it reaches callbacks and message history. Only the recorded copy is parsed.
 */
function toolContent(content: unknown): unknown {
  if (Array.isArray(content)) {
    return content.map((b) => (b && typeof b === "object" && typeof (b as any).text === "string"
      ? { ...b, text: structuredText((b as any).text) } : structuredText(b)));
  }
  return structuredText(content);
}

/**
 * Messages as stored, with JSON text that carries fields parsed so redaction
 * applies to it. LangChain keeps the provider's copy of tool arguments next to
 * the parsed tool_calls: additional_kwargs.tool_calls[].function.arguments, the
 * older additional_kwargs.function_call.arguments and tool_call_chunks[].args.
 * A tool message's content is JSON text when the tool returned an object. Left
 * as text, a field the redactor masks elsewhere would stay readable here.
 */
function parseRawArguments(value: any): any {
  if (Array.isArray(value)) return value.map(parseRawArguments);
  if (!value || typeof value !== "object") return value;
  const out: Record<string, any> = {};
  for (const [k, v] of Object.entries(value)) out[k] = parseRawArguments(v);
  if (typeof out.tool_call_id === "string" && "content" in out) out.content = toolContent(out.content); // a tool message
  const extra = out.additional_kwargs;
  if (extra && typeof extra === "object") {
    for (const call of Array.isArray(extra.tool_calls) ? extra.tool_calls : []) {
      if (typeof call?.function?.arguments === "string") call.function.arguments = parseJson(call.function.arguments);
    }
    if (typeof extra.function_call?.arguments === "string") extra.function_call.arguments = parseJson(extra.function_call.arguments);
  }
  for (const chunk of Array.isArray(out.tool_call_chunks) ? out.tool_call_chunks : []) {
    if (typeof chunk?.args === "string") chunk.args = parseJson(chunk.args);
  }
  return out;
}

const messagesOf = (value: unknown): unknown => parseRawArguments(toJsonable(value));

const STRUCTURED_ERROR = "tool error (structured content, see error_content)";

function isInterrupt(e: any): boolean {
  return e != null && typeof e === "object" && e.name === "GraphInterrupt" && Array.isArray(e.interrupts);
}

function defaultRequestId(action: string, details: unknown): string {
  const key = identity(action, details);
  return key === undefined ? "" : `req_${createHash("sha256").update(key).digest("hex").slice(0, 16)}`;
}

function isToolMessage(o: any): boolean {
  return o != null && typeof o === "object" && typeof o.tool_call_id === "string" && "content" in o;
}

export class KizariLangGraph {
  private readonly run?: Run;
  private readonly models: boolean;
  private readonly state = new WeakMap<Run, RunState>();

  constructor(options: { run?: Run; models?: boolean } = {}) {
    this.run = options.run;
    this.models = options.models ?? true;
  }

  private target(): { run: Run; st: RunState } | undefined {
    const run = targetRun(this.run);
    if (!run) return undefined;
    let st = this.state.get(run);
    if (!st) this.state.set(run, (st = { models: new Map(), tools: new Map(), origins: [], requests: new Map() }));
    return { run, st };
  }

  /**
   * A LangChain callback handler, for the `callbacks` list of a graph or
   * runnable config. It asks LangChain to await it (awaitHandlers): by default
   * LangChain runs handlers later on a queue shared by every invocation in
   * the process, where the current run would be whichever invocation started
   * the queue, not the one the callback belongs to.
   */
  handler(): Record<string, any> {
    const handler: Record<string, any> = {
      name: "kizari", awaitHandlers: true, raiseError: false,
      ignoreLLM: false, ignoreChain: false, ignoreAgent: false, ignoreRetriever: false, ignoreCustomEvent: false,
      copy: () => handler,
      handleChatModelStart: (llm: any, messages: any, runId: string, _p: any, extra: any, _t: any, metadata: any) =>
        this.modelStart(llm, messages, "chat", runId, extra, metadata),
      handleLLMStart: (llm: any, prompts: any, runId: string, _p: any, extra: any, _t: any, metadata: any) =>
        this.modelStart(llm, prompts, "completion", runId, extra, metadata),
      handleLLMEnd: (output: any, runId: string) => this.modelEnd(output, runId),
      handleLLMError: (err: any, runId: string) => this.modelError(err, runId),
      handleToolStart: (tool: any, input: any, runId: string, _p: any, _t: any, metadata: any, runName: any, toolCallId: any) =>
        this.toolStart(tool, input, runId, metadata, runName, toolCallId),
      handleToolEnd: (output: any, runId: string) => this.toolEnd(output, runId),
      handleToolError: (err: any, runId: string) => this.toolError(err, runId),
    };
    return handler;
  }

  private modelStart(llm: any, batch: any, endpoint: string, runId: string, extra: any, metadata: any): void {
    if (!this.models) return;
    try {
      const t = this.target();
      if (!t) return;
      const list = Array.isArray(batch) ? batch : [];
      const params: Json = { ...(extra?.invocation_params ?? {}) };
      const tools = params.tools;
      delete params.tools;
      const model = metadata?.ls_model_name ?? params.model ?? params.model_name ?? (Array.isArray(llm?.id) ? llm.id.at(-1) : undefined) ?? "unknown";
      const payload: Json = {
        provider: String(metadata?.ls_provider ?? "unknown"), model: String(model), endpoint,
        messages: messagesOf(list.length === 1 ? list[0] : list), params, call_id: String(runId), source: SOURCE, ...position(metadata),
      };
      if (tools !== undefined) payload.tools = tools;
      t.st.models.set(String(runId), { event: t.run.record("model.request", payload), thread: metadata?.thread_id });
    } catch (err) {
      warn(`model.request not recorded: ${errorText(err)}`);
    }
  }

  private modelEnd(output: any, runId: string): void {
    if (!this.models) return;
    try {
      const t = this.target();
      if (!t) return;
      const id = String(runId);
      const known = t.st.models.has(id);
      const started = t.st.models.get(id);
      const parent = started?.event;
      t.st.models.delete(id);
      const generations: any[] = (Array.isArray(output?.generations) ? output.generations : []).flat();
      const messages = generations.map((g) => g?.message);
      const first = messages.find((m) => m != null);
      const meta = first?.response_metadata ?? {};
      const llmOutput = output?.llmOutput ?? {};
      const model = String(meta.model_name ?? meta.model ?? llmOutput.model_name ?? "unknown");
      const payload: Json = {
        model, content: messagesOf(generations.map((g, i) => messages[i] ?? g?.text ?? null)),
        usage: first?.usage_metadata ?? llmOutput.tokenUsage ?? null,
        finish_reason: meta.finish_reason ?? meta.stop_reason ?? null, response_id: first?.id ?? null,
        call_id: id, source: SOURCE,
      };
      if (!known) payload.request_not_recorded = true;
      const event = t.run.record("model.response", payload, { actor: `model:${model}`, parentId: parent ?? null });
      if (event) {
        for (const m of messages) {
          for (const call of Array.isArray(m?.tool_calls) ? m.tool_calls : []) {
            const key = identity(call?.id ?? "", call?.name ?? "", call?.args);
            if (key !== undefined) t.st.origins.push({ key, eventId: event, thread: started?.thread });
          }
        }
      }
    } catch (err) {
      warn(`model.response not recorded: ${errorText(err)}`);
    }
  }

  private modelError(error: any, runId: string): void {
    if (!this.models) return;
    try {
      const t = this.target();
      if (!t) return;
      const id = String(runId);
      const known = t.st.models.has(id);
      const parent = t.st.models.get(id)?.event;
      t.st.models.delete(id);
      const payload: Json = { model: "unknown", content: null, error: errorText(error), call_id: id, source: SOURCE };
      if (!known) payload.request_not_recorded = true;
      t.run.record("model.response", payload, { parentId: parent ?? null });
    } catch (err) {
      warn(`model error not recorded: ${errorText(err)}`);
    }
  }

  private toolStart(tool: any, input: any, runId: string, metadata: any, runName: any, toolCallId: any): void {
    try {
      const t = this.target();
      if (!t) return;
      const name = String(runName ?? tool?.name ?? (Array.isArray(tool?.id) ? tool.id.at(-1) : undefined) ?? "unknown");
      const callId = String(toolCallId ?? "");
      // LangChain passes the input as text: JSON for a structured tool, the string itself for a
      // tool that takes one string. Only text that opens an object or array is taken as structured,
      // and marked; "true", "null", "42" or "1e400" stay the text they were.
      const structured = looksStructured(input);
      const args = structured ? parseJson(input) : input ?? null;
      const payload: Json = { tool: name, args, call_id: callId, source: SOURCE, lc_run_id: String(runId), ...position(metadata) };
      if (structured) payload.args_from_json_text = true;
      const key = callId ? identity(callId, name, args) : undefined;
      if (key !== undefined) {
        // A response recorded for another graph thread did not ask for this call.
        const thread = metadata?.thread_id;
        const origins = t.st.origins
          .filter((o) => o.key === key && (thread == null || o.thread == null || o.thread === thread))
          .map((o) => o.eventId);
        if (origins.length === 1) payload.model_response_event = origins[0];
        else if (origins.length > 1) payload.model_response_candidates = origins;
      }
      t.st.tools.set(String(runId), { event: t.run.record("tool.call", payload), tool: name, callId });
    } catch (err) {
      warn(`tool.call not recorded: ${errorText(err)}`);
    }
  }

  private toolDone(runId: string, fields: Json): void {
    const t = this.target();
    if (!t) return;
    const id = String(runId);
    const known = t.st.tools.get(id);
    t.st.tools.delete(id);
    const name = known?.tool ?? "unknown";
    const payload: Json = { tool: name, call_id: known?.callId ?? "", result: null, error: null, ...fields, source: SOURCE, lc_run_id: id };
    if (!known) payload.call_not_recorded = true;
    t.run.record("tool.result", payload, { actor: `tool:${name}`, parentId: known?.event ?? null });
  }

  private toolEnd(output: any, runId: string): void {
    try {
      let fields: Json = { result: output ?? null };
      if (isToolMessage(output)) {
        // An object the tool returned arrives as JSON text; parse it so redaction sees the fields.
        const content = toolContent(toJsonable(output.content));
        fields = { result: content };
        if (typeof output.content === "string" && typeof content !== "string") fields.result_from_json_text = true;
        if (output.status === "error") {
          // Plain text is the error. Structured content goes whole under error_content, where
          // redaction applies; no text is copied out of it, since any field may be redacted.
          fields = typeof content === "string"
            ? { result: null, error: content, tool_message_status: "error" }
            : { result: null, error: STRUCTURED_ERROR, error_content: content, tool_message_status: "error" };
        }
        if (output.artifact != null) fields.artifact = output.artifact;
      }
      this.toolDone(runId, fields);
    } catch (err) {
      warn(`tool.result not recorded: ${errorText(err)}`);
    }
  }

  private toolError(error: any, runId: string): void {
    try {
      // A tool paused at an interrupt has neither a result nor a failure.
      if (isInterrupt(error)) this.toolDone(runId, { interrupted: true, interrupt_ids: error.interrupts.map((i: any) => String(i?.id ?? "")) });
      else this.toolDone(runId, { error: errorText(error) });
    } catch (err) {
      warn(`tool error not recorded: ${errorText(err)}`);
    }
  }

  /**
   * Pause the graph for a person's decision on `action` and return their
   * answer. Call it inside a node or a tool, passing LangGraph's `interrupt`.
   * The interrupt value is { type: "kizari.approval", action, details,
   * request_id }.
   */
  askApproval<T = ApprovalAnswer>(
    interrupt: (value: unknown) => unknown, action: string, details: unknown = null, options: { requestId?: string } = {},
  ): T {
    if (typeof interrupt !== "function") throw new TypeError("pass LangGraph's interrupt function as the first argument");
    if (typeof action !== "string" || !action.trim()) throw new TypeError("action must name what needs approval, for example the tool name");
    const value = { type: KIND, action, details: details ?? null, request_id: options.requestId ?? defaultRequestId(action, details ?? null) };
    try {
      return interrupt(value) as T;
    } catch (err) {
      if (isInterrupt(err)) {
        try {
          this.recordRequest(err, value);
        } catch (e) {
          warn(`approval.request not recorded: ${errorText(e)}`);
        }
      }
      throw err;
    }
  }

  private recordRequest(err: any, value: { action: string; details: unknown; request_id: string }): void {
    const t = this.target();
    if (!t) {
      warn(`no current run; approval request for ${value.action} not recorded`);
      return;
    }
    const key = identity(value);
    const raised: InterruptLike[] = err.interrupts;
    // The interrupt this call raised: the one carrying this value (others can be raised alongside it).
    let mine = raised.filter((i) => key !== undefined && identity(i?.value) === key);
    if (!mine.length && raised.length === 1) mine = raised;
    const request: Json = { action: value.action, details: value.details, request_id: value.request_id, source: `${SOURCE}.interrupt` };
    if (!mine.length) {
      t.run.record("approval.request", request);
      return;
    }
    const iid = String(mine[0]?.id ?? "");
    const known = t.st.requests.get(iid) ?? [];
    if (known.some((k) => k.key === key)) return; // the same pending interrupt raised again; already recorded
    known.push({ event: t.run.record("approval.request", { ...request, interrupt_id: iid }), key });
    t.st.requests.set(iid, known);
  }

  /**
   * Record a person's decision on a pending interrupt (an item of the
   * result's __interrupt__ list) and return the value to resume with:
   * { approved, approver, reason }, or `resume` when you pass one.
   */
  respond<R = ApprovalAnswer>(item: InterruptLike, answer: { approved: boolean; approver: string; reason?: string; resume?: R }): R {
    const approver = checkApprover(answer?.approver);
    if (typeof answer.approved !== "boolean") throw new TypeError("approved must be true or false");
    const reason = answer.reason ?? "";
    const out = (answer.resume !== undefined ? answer.resume : { approved: answer.approved, approver, reason }) as R;
    try {
      const t = this.target();
      if (!t) {
        warn("no current run; approval decision not recorded");
        return out;
      }
      const value: any = item?.value;
      const iid = String(item?.id ?? "");
      const ours = value != null && typeof value === "object" && value.type === KIND;
      const rid = ours ? String(value.request_id ?? "") : iid;
      const known = iid ? (t.st.requests.get(iid) ?? []) : [];
      const key = identity(value);
      const same = known.filter((k) => k.key !== undefined && k.key === key);
      const extra: Json = {};
      let parent: string | null | undefined;
      if (same.length === 1) {
        parent = same[0].event;
      } else {
        // Not asked in this run, or the value differs from the recorded request: record it as given here.
        const own: Json = {
          action: ours ? String(value.action ?? "unknown") : "interrupt", details: ours ? (value.details ?? null) : { value: value ?? null },
          approver, request_id: rid, interrupt_id: iid, source: `${SOURCE}.respond`,
        };
        if (known.length) {
          own.association = "mismatch";
          own.candidate_requests = known.map((k) => k.event ?? null);
          extra.association = "mismatch";
        }
        parent = t.run.record("approval.request", own);
      }
      const decision: Json = {
        decision: answer.approved ? "approved" : "rejected", approver, request_id: rid, reason, interrupt_id: iid,
        source: `${SOURCE}.respond`, ...extra,
      };
      if (answer.resume !== undefined) decision.resume = answer.resume;
      t.run.record("approval.decision", decision, { actor: approverActor(approver), parentId: parent ?? null });
    } catch (err) {
      warn(`approval.decision not recorded: ${errorText(err)}`);
    }
    return out;
  }
}
