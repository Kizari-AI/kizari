/**
 * The hook and permission inputs below follow @anthropic-ai/claude-agent-sdk
 * 0.3 (PreToolUseHookInput, PostToolUseHookInput, PostToolUseFailureHookInput,
 * CanUseTool). The SDK is not installed here because it ships a platform
 * binary of several hundred MB; types/claude-agent-sdk.check.ts checks the
 * shapes against the real types in CI.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { KizariHooks } from "../src/integrations/claude-agent-sdk.ts";
import { events, makeRecorder, ofType, warnings } from "./helpers.ts";

const signal = new AbortController().signal;
const base = { session_id: "sess-1", transcript_path: "/tmp/t.jsonl", cwd: "/tmp" };
const pre = (id: string, extra: object = {}) => ({
  ...base, hook_event_name: "PreToolUse", tool_name: "mcp__shop__refund_order", tool_input: { order: "B2210" },
  tool_use_id: id, ...extra,
});
const post = (id: string, extra: object = {}) => ({
  ...base, hook_event_name: "PostToolUse", tool_name: "mcp__shop__refund_order", tool_input: { order: "B2210" },
  tool_response: { content: [{ type: "text", text: "refunded" }] }, tool_use_id: id, duration_ms: 42, ...extra,
});

test("hooks() returns matchers for the three tool events and every hook returns {}", async () => {
  const kz = new KizariHooks();
  const h = kz.hooks();
  assert.deepEqual(Object.keys(h).sort(), ["PostToolUse", "PostToolUseFailure", "PreToolUse"]);
  assert.equal(h.PreToolUse[0].matcher, undefined);
  assert.equal(kz.hooks("mcp__shop__.*").PostToolUse[0].matcher, "mcp__shop__.*");
  const { recorder } = makeRecorder();
  await recorder.run({}, async () => {
    assert.deepEqual(await h.PreToolUse[0].hooks[0](pre("t1"), "t1", { signal }), {});
    assert.deepEqual(await h.PostToolUse[0].hooks[0](post("t1"), "t1", { signal }), {});
  });
  assert.deepEqual(await h.PreToolUse[0].hooks[0](pre("t2"), "t2", { signal }), {}, "outside a run: nothing, no error");
});

test("pre and post hooks become tool.call and tool.result linked by tool_use_id", async () => {
  const { recorder, sink } = makeRecorder();
  const kz = new KizariHooks();
  await recorder.run({}, async () => {
    await kz.preToolUse(pre("toolu_1", { agent_id: "sub-1", mcp_server: { name: "shop", source: "sdk" } }), "toolu_1", { signal });
    await kz.postToolUse(post("toolu_1", { agent_id: "sub-1" }), "toolu_1", { signal });
  });
  const evs = events(sink);
  const [call] = ofType(evs, "tool.call");
  const [result] = ofType(evs, "tool.result");
  assert.deepEqual(call.payload, {
    tool: "mcp__shop__refund_order", args: { order: "B2210" }, call_id: "toolu_1", source: "claude_agent_sdk",
    session_id: "sess-1", agent_id: "sub-1", mcp_server: { name: "shop", source: "sdk" },
  });
  assert.equal(result.parent_id, call.event_id);
  assert.equal(result.payload.call_id, "toolu_1");
  assert.equal(result.payload.latency_ms, 42);
  assert.equal(result.payload.call_not_recorded, undefined);
  assert.equal(result.actor, "tool:mcp__shop__refund_order");
});

test("a failure is recorded as an error, interrupts are named, and an unseen call is marked", async () => {
  const { recorder, sink } = makeRecorder();
  const kz = new KizariHooks();
  await recorder.run({}, async () => {
    await kz.postToolUseFailure({ ...base, hook_event_name: "PostToolUseFailure", tool_name: "Bash", tool_input: {},
      tool_use_id: "toolu_9", error: "killed", is_interrupt: true }, "toolu_9", { signal });
  });
  const [result] = ofType(events(sink), "tool.result");
  assert.equal(result.payload.error, "interrupted: killed");
  assert.equal(result.payload.result, null);
  assert.equal(result.payload.call_not_recorded, true);
  assert.equal(result.parent_id, null);
});

test("permissions() records request then decision with the callback's own result", async () => {
  const { recorder, sink } = makeRecorder();
  const kz = new KizariHooks();
  let calls = 0;
  const can = kz.permissions(async (_name: string, input: Record<string, unknown>) => {
    calls += 1;
    return { behavior: "allow" as const, updatedInput: { ...input, amount: "100.00" },
      updatedPermissions: [{ type: "addRules", rules: [{ toolName: "mcp__shop__refund_order" }], behavior: "allow", destination: "session" }] };
  }, { approver: "policy:refunds" });
  let out: any;
  await recorder.run({}, async () => {
    out = await can("mcp__shop__refund_order", { order: "B2210", amount: "800.00" },
      { signal, toolUseID: "toolu_5", agentID: "sub-2", decisionReason: "not in allow list" });
  });
  assert.equal(calls, 1);
  assert.deepEqual(out.updatedInput, { order: "B2210", amount: "100.00" });
  const evs = events(sink);
  const [req] = ofType(evs, "approval.request");
  const [dec] = ofType(evs, "approval.decision");
  assert.deepEqual(req.payload, {
    action: "mcp__shop__refund_order", approver: "policy:refunds", request_id: "toolu_5",
    source: "claude_agent_sdk.can_use_tool",
    details: { input: { order: "B2210", amount: "800.00" }, agent_id: "sub-2", decision_reason: "not in allow list" },
  });
  assert.equal(dec.payload.decision, "approved");
  assert.deepEqual(dec.payload.updated_input, { order: "B2210", amount: "100.00" });
  assert.equal(dec.payload.updated_permissions.length, 1);
  assert.equal(dec.actor, "policy:refunds");
  assert.equal(dec.parent_id, req.event_id);
});

test("a deny keeps its message and interrupt; a bare approver name is a human", async () => {
  const { recorder, sink } = makeRecorder();
  const kz = new KizariHooks();
  const can = kz.permissions(async () => ({ behavior: "deny" as const, message: "over limit", interrupt: true }), { approver: "ops" });
  await recorder.run({}, () => can("Bash", { command: "rm -rf /" }, { signal, toolUseID: "toolu_6" }));
  const [dec] = ofType(events(sink), "approval.decision");
  assert.equal(dec.payload.decision, "rejected");
  assert.equal(dec.payload.reason, "over limit");
  assert.equal(dec.payload.interrupt, true);
  assert.equal(dec.actor, "human:ops");
});

test("no decision is recorded when the callback throws or returns something unknown", async () => {
  const { recorder, sink } = makeRecorder();
  const kz = new KizariHooks();
  const throws = kz.permissions(async () => { throw new Error("prompt closed"); }, { approver: "human:a" });
  const odd = kz.permissions(async () => ({ behavior: "ask" }) as any, { approver: "human:a" });
  const seen = await warnings(() => recorder.run({}, async () => {
    await assert.rejects(throws("Bash", {}, { signal, toolUseID: "t1" }), /prompt closed/);
    await odd("Bash", {}, { signal, toolUseID: "t2" });
  }));
  const evs = events(sink);
  assert.equal(ofType(evs, "approval.request").length, 2);
  assert.equal(ofType(evs, "approval.decision").length, 0);
  assert.ok(seen.some((m) => m.includes("no approval.decision")));
  assert.throws(() => kz.permissions(async () => ({}), { approver: "" }), TypeError);
});

test("a pinned run receives hooks fired from another async context; a closed run is skipped", async () => {
  const { recorder, sink } = makeRecorder();
  const run = recorder.startRun({});
  const kz = new KizariHooks({ run });
  await kz.preToolUse(pre("t1"), "t1", { signal });
  run.end();
  assert.deepEqual(await kz.postToolUse(post("t1"), "t1", { signal }), {});
  await recorder.flush();
  const evs = events(sink, run.runId);
  assert.equal(ofType(evs, "tool.call").length, 1);
  assert.equal(ofType(evs, "tool.result").length, 0);
});

test("a shared instance keeps overlapping runs apart when tool_use_ids repeat (review of b049a71)", async () => {
  const { recorder, sink } = makeRecorder();
  const kz = new KizariHooks();
  // Two concurrent recorder.run() calls, interleaved: A pre, B pre, A post, B post.
  const gate = () => { let open!: () => void; const p = new Promise<void>((r) => { open = r; }); return { p, open }; };
  const aPre = gate(), bPre = gate(), aPost = gate();
  const ids: string[] = [];
  await Promise.all([
    recorder.run({ subject: "A" }, async (run) => {
      ids[0] = run.runId;
      await kz.preToolUse(pre("toolu_1", { session_id: "sess-A" }), "toolu_1", { signal });
      aPre.open();
      await bPre.p;
      await kz.postToolUse(post("toolu_1", { session_id: "sess-A" }), "toolu_1", { signal });
      aPost.open();
    }),
    recorder.run({ subject: "B" }, async (run) => {
      ids[1] = run.runId;
      await aPre.p;
      await kz.preToolUse(pre("toolu_1", { session_id: "sess-B" }), "toolu_1", { signal });
      bPre.open();
      await aPost.p;
      await kz.postToolUse(post("toolu_1", { session_id: "sess-B" }), "toolu_1", { signal });
    }),
  ]);
  for (const id of ids) {
    const evs = events(sink, id); // each run verifies on its own (no dangling parent)
    const [call] = ofType(evs, "tool.call");
    const [result] = ofType(evs, "tool.result");
    assert.equal(result.parent_id, call.event_id);
    assert.equal(result.payload.call_not_recorded, undefined);
  }
});

test("one run, two sessions with the same tool_use_id: each result links to its own session's call", async () => {
  const { recorder, sink } = makeRecorder();
  const kz = new KizariHooks();
  await recorder.run({}, async () => {
    await kz.preToolUse(pre("toolu_7", { session_id: "s1" }), "toolu_7", { signal });
    await kz.preToolUse(pre("toolu_7", { session_id: "s2" }), "toolu_7", { signal });
    await kz.postToolUse(post("toolu_7", { session_id: "s1" }), "toolu_7", { signal });
    await kz.postToolUse(post("toolu_7", { session_id: "s2" }), "toolu_7", { signal });
  });
  const evs = events(sink);
  const calls = ofType(evs, "tool.call");
  const results = ofType(evs, "tool.result");
  assert.equal(results[0].parent_id, calls[0].event_id);
  assert.equal(results[1].parent_id, calls[1].event_id);
});
