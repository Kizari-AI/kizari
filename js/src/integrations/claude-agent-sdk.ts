/**
 * Record a Claude Agent SDK agent's tool calls and permission decisions.
 *
 *     import { query } from "@anthropic-ai/claude-agent-sdk";
 *     import { KizariHooks } from "@kizari/recorder/claude-agent-sdk";
 *
 *     const kz = new KizariHooks();
 *     await recorder.run({ trigger: "ticket 4411" }, async () => {
 *       for await (const message of query({
 *         prompt: "...",
 *         options: {
 *           hooks: kz.hooks(),                                              // tool.call and tool.result
 *           canUseTool: kz.permissions(myCanUseTool, { approver: "policy:refunds" }),
 *         },
 *       })) { ... }
 *     });
 *
 * hooks() registers PreToolUse, PostToolUse and PostToolUseFailure callbacks.
 * Each one records and returns an empty result, so it never allows, denies
 * or changes a tool call. Calls are linked by the SDK's tool_use_id, which is
 * kept as call_id on both events.
 *
 * permissions() wraps your canUseTool callback. Each request becomes
 * approval.request before your callback runs and approval.decision after it
 * returns, with request_id set to the same tool_use_id. approver names who
 * decides: a person (human:ops@example.com) or a policy (policy:refunds). The
 * record says what the callback decided; it does not prove that a person
 * looked at the request unless your callback asks one. If the callback throws
 * or returns something other than an allow or deny result, the request is
 * left without a decision.
 *
 * Pass { run } when the query is started outside recorder.run(); otherwise the
 * run current when each callback fires is used.
 *
 * No dependency on the SDK: the hook and permission shapes are plain objects.
 */
import type { Run } from "../recorder.ts";
import { approverActor, checkApprover, errorText, targetRun, warn } from "./common.ts";

const SOURCE = "claude_agent_sdk";

type Json = Record<string, unknown>;
export type HookCallback = (input: any, toolUseID: string | undefined, options: { signal: AbortSignal }) => Promise<Json>;
export interface HookMatcher {
  matcher?: string;
  hooks: HookCallback[];
}
export type CanUseTool = (toolName: string, input: Record<string, unknown>, options: any) => Promise<any>;

function context(input: Json): Json {
  const out: Json = {};
  for (const k of ["session_id", "agent_id", "agent_type"]) if (input[k]) out[k] = input[k];
  if (input.mcp_server) out.mcp_server = input.mcp_server;
  return out;
}

export class KizariHooks {
  private readonly run?: Run;
  // Per run, (session_id, tool_use_id) -> event_id of its tool.call. Weak, so an ended run's
  // unmatched calls go with it; a shared instance never links one run's result to another's call.
  private readonly calls = new WeakMap<Run, Map<string, string>>();

  constructor(options: { run?: Run } = {}) {
    this.run = options.run;
  }

  /** The hooks option for query(). matcher limits recording to some tools. */
  hooks(matcher?: string): Record<"PreToolUse" | "PostToolUse" | "PostToolUseFailure", HookMatcher[]> {
    const m = (hook: HookCallback): HookMatcher[] => [matcher === undefined ? { hooks: [hook] } : { matcher, hooks: [hook] }];
    return {
      PreToolUse: m(this.preToolUse),
      PostToolUse: m(this.postToolUse),
      PostToolUseFailure: m(this.postToolUseFailure),
    };
  }

  readonly preToolUse: HookCallback = async (input, toolUseID) => {
    try {
      const run = targetRun(this.run);
      if (run) {
        const tid = String(input?.tool_use_id || toolUseID || "");
        const name = String(input?.tool_name ?? "unknown");
        const eventId = run.record("tool.call", {
          tool: name, args: input?.tool_input ?? {}, call_id: tid, source: SOURCE, ...context(input ?? {}),
        });
        if (eventId && tid) {
          let m = this.calls.get(run);
          if (!m) this.calls.set(run, (m = new Map()));
          m.set(callKey(input, tid), eventId);
        }
      }
    } catch (e) {
      warn(`PreToolUse not recorded: ${errorText(e)}`);
    }
    return {};
  };

  readonly postToolUse: HookCallback = async (input, toolUseID) => {
    this.result(input, toolUseID, input?.tool_response ?? null, null);
    return {};
  };

  readonly postToolUseFailure: HookCallback = async (input, toolUseID) => {
    let error = String(input?.error || "tool failed");
    if (input?.is_interrupt) error = `interrupted: ${error}`;
    this.result(input, toolUseID, null, error);
    return {};
  };

  private result(input: any, toolUseID: string | undefined, result: unknown, error: string | null): void {
    try {
      const run = targetRun(this.run);
      if (!run) return;
      const tid = String(input?.tool_use_id || toolUseID || "");
      const name = String(input?.tool_name ?? "unknown");
      const m = this.calls.get(run);
      const key = callKey(input ?? {}, tid);
      const parent = tid ? m?.get(key) : undefined;
      m?.delete(key);
      const payload: Json = { tool: name, call_id: tid, result, error, source: SOURCE, ...context(input ?? {}) };
      // No tool.call was seen for this id (hooks registered late, or a matcher mismatch).
      if (parent === undefined) payload.call_not_recorded = true;
      if (typeof input?.duration_ms === "number") payload.latency_ms = input.duration_ms;
      run.record("tool.result", payload, { actor: `tool:${name}`, parentId: parent ?? null });
    } catch (e) {
      warn(`PostToolUse not recorded: ${errorText(e)}`);
    }
  }

  /** Wrap a canUseTool callback so each decision is recorded. The callback runs exactly once. */
  permissions(canUseTool: CanUseTool, options: { approver: string }): CanUseTool {
    const approver = checkApprover(options?.approver);
    const actor = approverActor(approver);
    const recorded = async (toolName: string, input: Record<string, unknown>, opts: any) => {
      const tid = String(opts?.toolUseID ?? "");
      let run = targetRun(this.run);
      let req: string | null = null;
      if (run) {
        const details: Json = { input };
        if (opts?.agentID) details.agent_id = opts.agentID;
        if (opts?.mcpServer) details.mcp_server = opts.mcpServer;
        if (opts?.decisionReason) details.decision_reason = opts.decisionReason;
        if (opts?.blockedPath) details.blocked_path = opts.blockedPath;
        try {
          req = run.record("approval.request", {
            action: toolName, details, approver, request_id: tid, source: `${SOURCE}.can_use_tool`,
          });
        } catch (e) {
          warn(`approval.request not recorded: ${errorText(e)}`);
        }
      }
      const result = await canUseTool(toolName, input, opts);
      run = targetRun(this.run);
      const decision = decisionPayload(result, approver, tid);
      if (decision === null) {
        warn(`canUseTool returned ${result === null ? "null" : typeof result}; no approval.decision recorded`);
      } else if (run) {
        try {
          run.record("approval.decision", decision, { actor, parentId: req });
        } catch (e) {
          warn(`approval.decision not recorded: ${errorText(e)}`);
        }
      }
      return result;
    };
    return recorded;
  }
}

function callKey(input: any, toolUseId: string): string {
  return `${String(input?.session_id ?? "")}\u0000${toolUseId}`;
}

function decisionPayload(result: any, approver: string, requestId: string): Json | null {
  const behavior = result?.behavior;
  if (behavior !== "allow" && behavior !== "deny") return null; // not a result the SDK defines
  const out: Json = {
    decision: behavior === "allow" ? "approved" : "rejected", approver, request_id: requestId, reason: "",
    source: `${SOURCE}.can_use_tool`,
  };
  if (typeof result.message === "string") out.reason = result.message;
  if (result.interrupt) out.interrupt = true;
  // The tool runs with these arguments, not the requested ones.
  if (result.updatedInput !== undefined) out.updated_input = result.updatedInput;
  // Rules that also allow or deny later calls without asking again.
  if (Array.isArray(result.updatedPermissions) && result.updatedPermissions.length) {
    out.updated_permissions = result.updatedPermissions;
  }
  return out;
}
