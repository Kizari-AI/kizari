/**
 * Record Vercel AI SDK (v7) calls: model calls, tool executions and tool approvals.
 *
 *     import { generateText } from "ai";
 *     import { KizariAiSdk } from "@kizari/recorder/ai-sdk";
 *
 *     const kz = new KizariAiSdk();
 *     await recorder.run({ trigger: "ticket 4411" }, async () => {
 *       const result = await generateText({
 *         model, tools, prompt: "Refund order B2210",
 *         ...kz.callbacks(),                                                   // model and tool events
 *         toolApproval: kz.toolApproval({ refund: "user-approval" }, { approver: "policy:refunds" }),
 *       });
 *       for (const part of result.content) {
 *         if (part.type === "tool-approval-request") {
 *           const response = kz.respond(part, { approved: true, approver: "human:ops@example.com" });
 *           // send `response` back in a tool message on the next generateText call
 *         }
 *       }
 *     });
 *
 * callbacks() returns onLanguageModelCallStart/End and onToolExecutionStart/End.
 * They record and return nothing, so they never change a call. Spread them
 * into generateText or streamText, next to callbacks of your own (pass yours
 * to callbacks({ ...yours }) to keep both).
 *
 * - model calls: model.request then model.response, linked by the SDK's callId.
 * - tool executions: tool.call then tool.result, linked by the SDK's callId and
 *   toolCallId together. tool.call carries generation_id (the SDK callId) and
 *   model_response_event, the model.response that asked for the call. The
 *   arguments are what the tool's execute() received, after the SDK parsed and
 *   validated the model's text; the model's raw argument text is not passed to
 *   these callbacks.
 *
 * toolApproval() wraps your toolApproval configuration without changing its
 * answers. A call your policy approves or denies is recorded as
 * approval.request and approval.decision by the policy `approver`. A call it
 * sends to a person ("user-approval") is recorded as approval.request with
 * `escalated_by` naming the policy and no decision yet. respond() then builds
 * the tool-approval-response part for the person's answer and records the
 * decision, linked to the waiting request with the same toolCallId, tool and
 * input (an ambiguous match is recorded separately and flagged). When the SDK resumes with
 * an approval given through respond() it asks your policy again; that re-check
 * (recognised by the approval in the messages the SDK passes) is not recorded.
 *
 * Callbacks run in the async context of the generateText call, so the run
 * current there is used; pass { run } to pin one.
 *
 * No dependency on the AI SDK: the callbacks read plain event objects.
 */
import { canonicalJson } from "../canonical.ts";
import { toJsonable } from "../encode.ts";
import type { Run } from "../recorder.ts";
import { approverActor, checkApprover, errorText, targetRun, warn } from "./common.ts";

const SOURCE = "ai_sdk";
type Json = Record<string, unknown>;
/** The SDK's callback shape: (event) => void | PromiseLike<void>. */
export type SdkCallback = (event: any) => void | PromiseLike<void>;

export type ApprovalStatus =
  | undefined | "not-applicable" | "approved" | "denied" | "user-approval"
  | { type: "not-applicable" | "approved" | "denied" | "user-approval"; reason?: string };

export interface ToolCallLike {
  toolCallId: string;
  toolName: string;
  input?: unknown;
  dynamic?: boolean;
}

interface Origin {
  generation: string; // the SDK's callId: one generateText/streamText invocation, possibly many model steps
  key: string | undefined; // callKey of the tool call the model asked for
  eventId: string; // the model.response that asked for it
}

interface RunState {
  models: Map<string, string>; // generation id -> model.request event id of the step in flight
  tools: Map<string, string>; // generation id + toolCallId -> tool.call event id
  origins: Origin[]; // tool calls named in recorded model responses
  requests: Map<string, string[]>; // callKey -> approval.request event ids awaiting a person
  approvals: Map<string, string>; // approvalId -> callKey, for approvals given through respond()
}

const LOSSY = new Set(["$repr", "$truncated"]);

function lossy(v: unknown): boolean {
  if (Array.isArray(v)) return v.some(lossy);
  if (v && typeof v === "object") return Object.entries(v).some(([k, x]) => LOSSY.has(k) || lossy(x));
  return false;
}

/**
 * A tool call's identity: id, tool and arguments together (ids alone repeat across
 * generations). The arguments are compared as the recorder stores them, so an
 * undefined property counts as absent. Undefined when the arguments cannot be
 * encoded exactly: such a call matches nothing.
 */
function callKey(call: { toolCallId?: unknown; toolName?: unknown; input?: unknown }): string | undefined {
  let input: string;
  try {
    const value = toJsonable(call.input ?? null);
    if (lossy(value)) return undefined;
    input = canonicalJson(value);
  } catch {
    return undefined;
  }
  return `${String(call.toolCallId ?? "")}\u0000${String(call.toolName ?? "")}\u0000${input}`;
}

/**
 * True when the SDK is re-checking a call a person approved through respond():
 * the messages it passes hold that approval, and no tool result for the call yet.
 */
function isRevalidation(messages: unknown, key: string, approvals: Map<string, string>, toolCallId: string): boolean {
  if (!Array.isArray(messages)) return false;
  const parts: any[] = [];
  for (const m of messages) if (Array.isArray(m?.content)) parts.push(...m.content);
  let found = -1;
  parts.forEach((p, i) => {
    if (p?.type === "tool-approval-response" && p.approved === true && approvals.get(String(p.approvalId)) === key) found = i;
  });
  if (found < 0) return false;
  return !parts.slice(found + 1).some((p) => p?.type === "tool-result" && String(p.toolCallId) === toolCallId);
}

const PARAMS = ["maxOutputTokens", "temperature", "topP", "topK", "presencePenalty", "frequencyPenalty", "stopSequences", "seed"];

function statusOf(s: ApprovalStatus): { type: string; reason?: string } {
  if (s === undefined) return { type: "not-applicable" };
  if (typeof s === "string") return { type: s };
  return { type: s.type, reason: s.reason };
}

export class KizariAiSdk {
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
    if (!st) this.state.set(run, (st = { models: new Map(), tools: new Map(), origins: [], requests: new Map(), approvals: new Map() }));
    return { run, st };
  }

  /**
   * The callbacks to spread into generateText or streamText. Callbacks of your
   * own passed here run after the recording, with the same event.
   */
  callbacks(own: {
    onLanguageModelCallStart?: SdkCallback; onLanguageModelCallEnd?: SdkCallback;
    onToolExecutionStart?: SdkCallback; onToolExecutionEnd?: SdkCallback;
  } = {}): Record<"onLanguageModelCallStart" | "onLanguageModelCallEnd" | "onToolExecutionStart" | "onToolExecutionEnd", SdkCallback> {
    const chain = (mine: (e: any) => void, theirs?: SdkCallback): SdkCallback => (e: any) => {
      mine(e);
      return theirs?.(e);
    };
    return {
      onLanguageModelCallStart: chain(this.modelStart, own.onLanguageModelCallStart),
      onLanguageModelCallEnd: chain(this.modelEnd, own.onLanguageModelCallEnd),
      onToolExecutionStart: chain(this.toolStart, own.onToolExecutionStart),
      onToolExecutionEnd: chain(this.toolEnd, own.onToolExecutionEnd),
    };
  }

  readonly modelStart = (e: any): void => {
    if (!this.models) return;
    try {
      const t = this.target();
      if (!t) return;
      const params: Json = {};
      for (const k of PARAMS) if (e?.[k] !== undefined) params[k] = e[k];
      const payload: Json = {
        provider: String(e?.provider ?? "unknown"), model: String(e?.modelId ?? "unknown"), endpoint: "ai_sdk",
        messages: e?.messages ?? [], params, call_id: String(e?.callId ?? ""), source: SOURCE,
      };
      if (e?.instructions !== undefined) payload.instructions = e.instructions;
      if (e?.tools !== undefined) payload.tools = e.tools;
      const id = t.run.record("model.request", payload);
      if (id && e?.callId) t.st.models.set(String(e.callId), id);
    } catch (err) {
      warn(`model call start not recorded: ${errorText(err)}`);
    }
  };

  readonly modelEnd = (e: any): void => {
    if (!this.models) return;
    try {
      const t = this.target();
      if (!t) return;
      const model = String(e?.modelId ?? "unknown");
      const callId = String(e?.callId ?? "");
      const parent = t.st.models.get(callId);
      t.st.models.delete(callId);
      const payload: Json = {
        provider: String(e?.provider ?? "unknown"), model, content: e?.content ?? [], usage: e?.usage ?? null,
        finish_reason: e?.finishReason ?? null, response_id: e?.responseId ?? null, call_id: callId, source: SOURCE,
      };
      if (typeof e?.performance?.responseTimeMs === "number") payload.latency_ms = e.performance.responseTimeMs;
      if (parent === undefined) payload.request_not_recorded = true;
      const id = t.run.record("model.response", payload, { actor: `model:${model}`, parentId: parent ?? null });
      if (id && Array.isArray(e?.content)) {
        for (const part of e.content) {
          if (part?.type === "tool-call") t.st.origins.push({ generation: callId, key: callKey(part), eventId: id });
        }
      }
    } catch (err) {
      warn(`model call end not recorded: ${errorText(err)}`);
    }
  };

  readonly toolStart = (e: any): void => {
    try {
      const t = this.target();
      if (!t) return;
      const call: ToolCallLike = e?.toolCall ?? {};
      const generation = String(e?.callId ?? "");
      const payload: Json = {
        tool: String(call.toolName ?? "unknown"), args: call.input ?? null, call_id: String(call.toolCallId ?? ""),
        generation_id: generation, source: SOURCE,
      };
      if (call.dynamic) payload.dynamic = true;
      // The model.response that asked for this call: same id, tool and arguments, preferring the
      // same generation. A call approved and resumed in a later generation still finds its origin.
      // Unknown (no field) when none was recorded; flagged when more than one could be it.
      const key = callKey(call);
      const all = key === undefined ? [] : t.st.origins.filter((o) => o.key === key);
      const same = all.filter((o) => o.generation === generation);
      const pick = same.length ? same : all;
      if (pick.length === 1) payload.model_response_event = pick[0].eventId;
      else if (pick.length > 1) payload.model_response_candidates = pick.map((o) => o.eventId);
      const id = t.run.record("tool.call", payload);
      if (id && call.toolCallId) t.st.tools.set(`${generation}\u0000${call.toolCallId}`, id);
    } catch (err) {
      warn(`tool start not recorded: ${errorText(err)}`);
    }
  };

  readonly toolEnd = (e: any): void => {
    try {
      const t = this.target();
      if (!t) return;
      const call: ToolCallLike = e?.toolCall ?? {};
      const name = String(call.toolName ?? "unknown");
      const callId = String(call.toolCallId ?? "");
      const slot = `${String(e?.callId ?? "")}\u0000${callId}`;
      const parent = t.st.tools.get(slot);
      t.st.tools.delete(slot);
      const out = e?.toolOutput ?? {};
      const failed = out.type === "tool-error";
      const payload: Json = {
        tool: name, call_id: callId, result: failed ? null : (out.output ?? null),
        error: failed ? errorText(out.error) : null, source: SOURCE,
      };
      if (typeof e?.toolExecutionMs === "number") payload.latency_ms = e.toolExecutionMs;
      if (parent === undefined) payload.call_not_recorded = true;
      t.run.record("tool.result", payload, { actor: `tool:${name}`, parentId: parent ?? null });
    } catch (err) {
      warn(`tool end not recorded: ${errorText(err)}`);
    }
  };

  /**
   * Wrap a toolApproval configuration (a function for all tools, or a status
   * or function per tool) so each answer is recorded. The answers are
   * returned unchanged; your function runs exactly once per call.
   */
  toolApproval<C>(config: C, options: { approver: string }): C {
    const approver = checkApprover(options?.approver);
    if (typeof config === "function") {
      const fn = config as (o: any) => unknown;
      return (async (o: any) => {
        const status = (await fn(o)) as ApprovalStatus;
        this.policyAnswer(o?.toolCall ?? {}, status, approver, o?.messages);
        return status;
      }) as C;
    }
    if (!config || typeof config !== "object") return config;
    const out: Record<string, unknown> = {};
    for (const [name, value] of Object.entries(config as Record<string, unknown>)) {
      // An unset entry lets the SDK fall back to the tool's own needsApproval; keep it unset.
      if (value == null) {
        out[name] = value;
        continue;
      }
      out[name] = async (input: unknown, o: any) => {
        const status = (typeof value === "function" ? await (value as (i: unknown, o: any) => unknown)(input, o) : value) as ApprovalStatus;
        this.policyAnswer({ toolCallId: String(o?.toolCallId ?? ""), toolName: name, input }, status, approver, o?.messages);
        return status;
      };
    }
    return out as C;
  }

  private policyAnswer(call: ToolCallLike, status: ApprovalStatus, approver: string, messages?: unknown): void {
    const s = statusOf(status);
    if (s.type === "not-applicable") return;
    try {
      const t = this.target();
      if (!t) return;
      const callId = String(call.toolCallId ?? "");
      const request: Json = {
        action: String(call.toolName ?? "unknown"), details: { input: call.input ?? null }, request_id: callId,
        source: `${SOURCE}.tool_approval`,
      };
      if (s.type === "user-approval") {
        const key = callKey(call);
        // The SDK asks the policy again when it resumes with a person's approval; that answer
        // is already recorded by respond(), so the repeat is not. Only an actual re-check is
        // skipped: a rejected or never-submitted answer leaves later escalations recorded.
        if (key !== undefined && isRevalidation(messages, key, t.st.approvals, callId)) return;
        // Sent to a person: the policy did not decide. respond() records the answer.
        request.escalated_by = approver;
        if (s.reason !== undefined) request.reason = s.reason;
        const req = t.run.record("approval.request", request);
        if (req && key !== undefined) t.st.requests.set(key, [...(t.st.requests.get(key) ?? []), req]);
        return;
      }
      if (s.type !== "approved" && s.type !== "denied") {
        warn(`toolApproval returned ${JSON.stringify(s.type)}; not recorded`);
        return;
      }
      request.approver = approver;
      const req = t.run.record("approval.request", request);
      t.run.record("approval.decision", {
        decision: s.type === "approved" ? "approved" : "rejected", approver, request_id: callId, reason: s.reason ?? "",
        source: `${SOURCE}.tool_approval`,
      }, { actor: approverActor(approver), parentId: req });
    } catch (err) {
      warn(`tool approval not recorded: ${errorText(err)}`);
    }
  }

  /**
   * Build the tool-approval-response part for a person's answer to a
   * tool-approval-request, and record the decision. Returns the part to send
   * back to the SDK, whatever happens to capture.
   */
  respond(
    request: { approvalId: string; toolCall: ToolCallLike },
    answer: { approved: boolean; approver: string; reason?: string },
  ): { type: "tool-approval-response"; approvalId: string; approved: boolean; reason?: string } {
    const approver = checkApprover(answer?.approver);
    if (typeof answer.approved !== "boolean") throw new TypeError("approved must be true or false");
    const part: { type: "tool-approval-response"; approvalId: string; approved: boolean; reason?: string } = {
      type: "tool-approval-response", approvalId: request.approvalId, approved: answer.approved,
    };
    if (answer.reason !== undefined) part.reason = answer.reason;
    try {
      const t = this.target();
      if (!t) {
        warn(`no current run; approval for ${request?.toolCall?.toolName ?? "a tool"} not recorded`);
        return part;
      }
      const call = request.toolCall ?? ({} as ToolCallLike);
      const callId = String(call.toolCallId ?? "");
      const key = callKey(call);
      // Link to the escalated request only when exactly one waiting request has this id, tool
      // and arguments. Otherwise record the request as given here, and say why.
      const waiting = key === undefined ? [] : (t.st.requests.get(key) ?? []);
      let req: string | null | undefined;
      const extra: Json = {};
      if (waiting.length === 1) {
        req = waiting[0];
        t.st.requests.delete(key!);
      } else {
        const own: Json = {
          action: String(call.toolName ?? "unknown"), details: { input: call.input ?? null }, approver,
          request_id: callId, approval_id: request.approvalId, source: `${SOURCE}.respond`,
        };
        if (waiting.length > 1) {
          own.association = "ambiguous";
          own.candidate_requests = [...waiting];
          extra.association = "ambiguous";
        }
        req = t.run.record("approval.request", own);
      }
      if (answer.approved && key !== undefined) t.st.approvals.set(String(request.approvalId), key);
      t.run.record("approval.decision", {
        decision: answer.approved ? "approved" : "rejected", approver, request_id: callId, reason: answer.reason ?? "",
        approval_id: request.approvalId, source: `${SOURCE}.respond`, ...extra,
      }, { actor: approverActor(approver), parentId: req ?? null });
    } catch (err) {
      warn(`approval decision not recorded: ${errorText(err)}`);
    }
    return part;
  }
}
