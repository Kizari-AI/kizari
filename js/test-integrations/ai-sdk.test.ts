import { test } from "node:test";
import assert from "node:assert/strict";
import { generateText, streamText, tool } from "ai";
import { MockLanguageModelV4 } from "ai/test";
import { z } from "zod";
import { KizariAiSdk } from "../src/integrations/ai-sdk.ts";
import { events, makeRecorder, ofType, warnings } from "./helpers.ts";

const usage = { inputTokens: { total: 3 }, outputTokens: { total: 2 } };
const call = (id: string, name: string, input: object) => ({ type: "tool-call" as const, toolCallId: id, toolName: name, input: JSON.stringify(input) });

function model(steps: any[][]) {
  let i = 0;
  return new MockLanguageModelV4({
    doGenerate: async () => {
      const content = steps[Math.min(i++, steps.length - 1)];
      const tools = content.some((p) => p.type === "tool-call");
      return { content, finishReason: { unified: tools ? "tool-calls" : "stop", raw: tools ? "tool_calls" : "stop" }, usage, warnings: [] } as any;
    },
  });
}

function shopTools(executed: string[]) {
  return {
    refund: tool({ inputSchema: z.object({ order: z.string(), amount: z.number() }),
      execute: async ({ order }) => { executed.push(order); return `refunded ${order}`; } }),
    lookup: tool({ inputSchema: z.object({ order: z.string() }), execute: async (): Promise<string> => { throw new Error("db down"); } }),
  };
}

test("model calls and tool executions become linked request/response and call/result events", async () => {
  const { recorder, sink } = makeRecorder();
  const kz = new KizariAiSdk();
  const executed: string[] = [];
  let theirs = 0;
  await recorder.run({}, () => generateText({
    model: model([[call("tc1", "refund", { order: "A1", amount: 5 }), call("tc2", "lookup", { order: "A1" })], [{ type: "text", text: "done" }]]),
    tools: shopTools(executed), prompt: "go", stopWhen: () => false,
    ...kz.callbacks({ onToolExecutionEnd: () => { theirs += 1; } }),
  }));
  assert.deepEqual(executed, ["A1"]);
  assert.equal(theirs, 2, "the caller's own callback still runs");
  const evs = events(sink);
  const reqs = ofType(evs, "model.request");
  const resps = ofType(evs, "model.response");
  assert.ok(reqs.length >= 1);
  assert.equal(reqs[0].payload.provider, "mock-provider");
  assert.equal(reqs[0].payload.model, "mock-model-id");
  assert.equal(resps[0].parent_id, reqs[0].event_id);
  assert.equal(resps[0].payload.call_id, reqs[0].payload.call_id);
  assert.equal(resps[0].actor, "model:mock-model-id");
  const calls = ofType(evs, "tool.call");
  const results = ofType(evs, "tool.result");
  const byId = (id: string) => [calls.find((e) => e.payload.call_id === id)!, results.find((e) => e.payload.call_id === id)!];
  const [c1, r1] = byId("tc1");
  assert.deepEqual(c1.payload.args, { order: "A1", amount: 5 });
  assert.equal(c1.payload.generation_id, reqs[0].payload.call_id);
  assert.equal(c1.payload.model_response_event, resps[0].event_id, "linked to the response that asked for it");
  assert.equal(c1.payload.model_call_id, undefined);
  assert.equal(r1.parent_id, c1.event_id);
  assert.equal(r1.payload.result, "refunded A1");
  assert.equal(r1.payload.error, null);
  assert.equal(typeof r1.payload.latency_ms, "number");
  const [, r2] = byId("tc2");
  assert.equal(r2.payload.error, "Error: db down");
  assert.equal(r2.payload.result, null);
});

test("streamText is recorded the same way, and models: false records tools only", async () => {
  const { recorder, sink } = makeRecorder();
  const kz = new KizariAiSdk({ models: false });
  const executed: string[] = [];
  const stepsStream = [
    [{ type: "tool-call", toolCallId: "tc1", toolName: "refund", input: '{"order":"S1","amount":1}' }],
    [{ type: "text-start", id: "t" }, { type: "text-delta", id: "t", delta: "ok" }, { type: "text-end", id: "t" }],
  ];
  let i = 0;
  const m = new MockLanguageModelV4({
    doStream: async () => {
      const parts = stepsStream[Math.min(i++, 1)];
      const tools = i === 1;
      return { stream: new ReadableStream({ start(c) {
        for (const p of parts) c.enqueue(p);
        c.enqueue({ type: "finish", finishReason: { unified: tools ? "tool-calls" : "stop", raw: "x" }, usage });
        c.close();
      } }) } as any;
    },
  });
  await recorder.run({}, async () => {
    const r = streamText({ model: m, tools: shopTools(executed), prompt: "go", stopWhen: () => false, ...kz.callbacks() });
    await r.consumeStream();
  });
  const evs = events(sink);
  assert.deepEqual(executed, ["S1"]);
  assert.equal(ofType(evs, "model.request").length, 0);
  assert.equal(ofType(evs, "tool.result")[0].payload.result, "refunded S1");
});

test("policy answers are recorded as request and decision; user-approval waits for respond()", async () => {
  const { recorder, sink } = makeRecorder();
  const kz = new KizariAiSdk();
  const executed: string[] = [];
  const tools = shopTools(executed);
  const policy = kz.toolApproval({
    refund: (input: { order: string; amount: number }) => (input.amount > 100 ? "user-approval" : { type: "approved" as const, reason: "under 100" }),
    lookup: { type: "denied", reason: "read only today" },
  } as any, { approver: "policy:refunds" });
  const m = model([
    [call("tc1", "refund", { order: "B1", amount: 800 }), call("tc2", "refund", { order: "B2", amount: 5 }), call("tc3", "lookup", { order: "B1" })],
    [{ type: "text", text: "done" }],
  ]);
  await recorder.run({}, async () => {
    const r1 = await generateText({ model: m, tools, prompt: "go", toolApproval: policy, stopWhen: () => false, ...kz.callbacks() });
    const req = r1.content.find((p: any) => p.type === "tool-approval-request") as any;
    assert.equal(req.toolCall.toolCallId, "tc1");
    assert.deepEqual(executed, ["B2"]);
    const part = kz.respond(req, { approved: true, approver: "human:ops@example.com", reason: "receipt checked" });
    assert.deepEqual(part, { type: "tool-approval-response", approvalId: req.approvalId, approved: true, reason: "receipt checked" });
    await generateText({ model: m, tools, toolApproval: policy, ...kz.callbacks(),
      messages: [{ role: "user", content: "go" }, ...r1.response.messages, { role: "tool", content: [part] }] as any });
  });
  assert.deepEqual(executed, ["B2", "B1"]);
  const evs = events(sink);
  const reqs = ofType(evs, "approval.request");
  const decs = ofType(evs, "approval.decision");
  const req = (id: string) => reqs.find((e) => e.payload.request_id === id)!;
  const dec = (id: string) => decs.find((e) => e.payload.request_id === id)!;
  // escalated: request by the policy, decision by the person
  assert.equal(req("tc1").payload.escalated_by, "policy:refunds");
  assert.equal(req("tc1").payload.approver, undefined);
  assert.equal(dec("tc1").actor, "human:ops@example.com");
  assert.equal(dec("tc1").payload.decision, "approved");
  assert.equal(dec("tc1").parent_id, req("tc1").event_id);
  // decided by the policy
  assert.equal(dec("tc2").actor, "policy:refunds");
  assert.equal(dec("tc2").payload.reason, "under 100");
  assert.equal(dec("tc3").payload.decision, "rejected");
  assert.equal(dec("tc3").payload.reason, "read only today");
  assert.equal(reqs.length, 3);
  assert.equal(decs.length, 3);
  // The escalated call ran only after the person's decision.
  const ran = ofType(evs, "tool.call").find((e) => e.payload.call_id === "tc1")!;
  assert.ok(evs.indexOf(dec("tc1")) < evs.indexOf(ran));
  // It ran in the resumed generation, but its origin is the first generation's response,
  // recorded before it, not the resumed model call that came after.
  const resps = ofType(evs, "model.response");
  assert.equal(ran.payload.model_response_event, resps[0].event_id);
  assert.ok(evs.indexOf(resps[0]) < evs.indexOf(ran));
  assert.notEqual(ran.payload.generation_id, resps[0].payload.call_id, "resumed under a new SDK callId");
});

test("a generic approval function is wrapped too, and runs once per call", async () => {
  const { recorder, sink } = makeRecorder();
  const kz = new KizariAiSdk();
  let asked = 0;
  const policy = kz.toolApproval(async ({ toolCall }: any) => { asked += 1; return toolCall.input.amount > 10 ? "denied" : undefined; },
    { approver: "policy:limits" });
  const executed: string[] = [];
  await recorder.run({}, () => generateText({
    model: model([[call("tc1", "refund", { order: "C1", amount: 50 }), call("tc2", "refund", { order: "C2", amount: 1 })], [{ type: "text", text: "x" }]]),
    tools: shopTools(executed), prompt: "go", toolApproval: policy as any, stopWhen: () => false, ...kz.callbacks(),
  }));
  assert.equal(asked, 2);
  assert.deepEqual(executed, ["C2"]);
  const evs = events(sink);
  assert.equal(ofType(evs, "approval.request").length, 1, "not-applicable is not an approval");
  assert.equal(ofType(evs, "approval.decision")[0].payload.decision, "rejected");
});

test("outside a run nothing is recorded; respond() still returns the part and warns", async () => {
  const kz = new KizariAiSdk();
  const seen = await warnings(async () => {
    const part = kz.respond({ approvalId: "a1", toolCall: { toolCallId: "t", toolName: "refund" } }, { approved: false, approver: "human:a" });
    assert.deepEqual(part, { type: "tool-approval-response", approvalId: "a1", approved: false });
  });
  assert.ok(seen.some((m) => m.includes("no current run")));
  assert.throws(() => kz.respond({ approvalId: "a", toolCall: { toolCallId: "t", toolName: "x" } }, { approved: true, approver: "" }), TypeError);
  assert.throws(() => kz.toolApproval({}, { approver: " " }), TypeError);
});

test("a shared instance keeps concurrent runs apart when ids repeat", async () => {
  const { recorder, sink } = makeRecorder();
  const kz = new KizariAiSdk();
  const run = (order: string) => recorder.run({ subject: order }, async (r) => {
    await generateText({ model: model([[call("tc1", "refund", { order, amount: 1 })], [{ type: "text", text: "x" }]]),
      tools: shopTools([]), prompt: "go", stopWhen: () => false, ...kz.callbacks() });
    return r.runId;
  });
  const ids = await Promise.all([run("D1"), run("D2")]);
  for (const id of ids) {
    const evs = events(sink, id);
    const [c] = ofType(evs, "tool.call");
    const [r] = ofType(evs, "tool.result");
    assert.equal(r.parent_id, c.event_id);
    assert.equal(r.payload.call_not_recorded, undefined);
  }
});

test("overlapping executions in one run with a repeated toolCallId keep their own parents", async () => {
  const { recorder, sink } = makeRecorder();
  const kz = new KizariAiSdk({ models: false });
  const cb = kz.callbacks();
  await recorder.run({}, async () => {
    const a = { toolCallId: "t1", toolName: "refund", input: { order: "A" } };
    const b = { toolCallId: "t1", toolName: "refund", input: { order: "B" } };
    cb.onToolExecutionStart({ callId: "m1", toolCall: a });
    cb.onToolExecutionStart({ callId: "m2", toolCall: b });
    cb.onToolExecutionEnd({ callId: "m1", toolCall: a, toolOutput: { type: "tool-result", output: "refunded A" } });
    cb.onToolExecutionEnd({ callId: "m2", toolCall: b, toolOutput: { type: "tool-result", output: "refunded B" } });
  });
  const evs = events(sink);
  const calls = ofType(evs, "tool.call");
  for (const order of ["A", "B"]) {
    const r = ofType(evs, "tool.result").find((e) => e.payload.result === `refunded ${order}`)!;
    assert.equal(r.payload.call_not_recorded, undefined);
    const parent = calls.find((c) => c.event_id === r.parent_id)!;
    assert.deepEqual(parent.payload.args, { order });
  }
  assert.equal(calls[0].payload.model_response_event, undefined, "origin unknown when no response was recorded");
});

test("an unset per-tool entry keeps the tool's own needsApproval", async () => {
  const { recorder, sink } = makeRecorder();
  const kz = new KizariAiSdk();
  const executed: string[] = [];
  const tools = {
    refund: tool({ inputSchema: z.object({ order: z.string() }), needsApproval: true,
      execute: async ({ order }) => { executed.push(order); return "ok"; } }),
  };
  const r = await recorder.run({}, () => generateText({
    model: model([[call("tc1", "refund", { order: "N1" })], [{ type: "text", text: "x" }]]),
    tools, prompt: "go", toolApproval: kz.toolApproval({ refund: undefined } as any, { approver: "policy:test" }),
    stopWhen: () => false, ...kz.callbacks(),
  }));
  assert.ok(r.content.some((p: any) => p.type === "tool-approval-request"), "the SDK still asks the user");
  assert.deepEqual(executed, []);
  assert.equal(ofType(events(sink), "tool.call").length, 0);
});

test("out-of-order answers link to the request with the same tool and input", async () => {
  const { recorder, sink } = makeRecorder();
  const kz = new KizariAiSdk();
  const policy = kz.toolApproval({ refund: () => "user-approval" } as any, { approver: "policy:refunds" }) as any;
  await recorder.run({}, async () => {
    await policy.refund({ order: "A" }, { toolCallId: "t1" });
    await policy.refund({ order: "B" }, { toolCallId: "t1" });
    kz.respond({ approvalId: "apB", toolCall: { toolCallId: "t1", toolName: "refund", input: { order: "B" } } },
      { approved: true, approver: "human:b@example.com" });
    kz.respond({ approvalId: "apA", toolCall: { toolCallId: "t1", toolName: "refund", input: { order: "A" } } },
      { approved: false, approver: "human:a@example.com" });
  });
  const evs = events(sink);
  const reqs = ofType(evs, "approval.request");
  const decs = ofType(evs, "approval.decision");
  assert.equal(reqs.length, 2, "no extra requests when each answer matches one waiting request");
  const inputOf = (d: any) => reqs.find((q) => q.event_id === d.parent_id)!.payload.details.input.order;
  const b = decs.find((d) => d.payload.approval_id === "apB")!;
  const a = decs.find((d) => d.payload.approval_id === "apA")!;
  assert.equal(b.payload.decision, "approved");
  assert.equal(inputOf(b), "B");
  assert.equal(a.payload.decision, "rejected");
  assert.equal(inputOf(a), "A");
});

test("an answer that could match several waiting requests is recorded separately and flagged", async () => {
  const { recorder, sink } = makeRecorder();
  const kz = new KizariAiSdk();
  const policy = kz.toolApproval({ refund: () => "user-approval" } as any, { approver: "policy:refunds" }) as any;
  await recorder.run({}, async () => {
    await policy.refund({ order: "A" }, { toolCallId: "t1" });
    await policy.refund({ order: "A" }, { toolCallId: "t1" });
    kz.respond({ approvalId: "ap1", toolCall: { toolCallId: "t1", toolName: "refund", input: { order: "A" } } },
      { approved: true, approver: "human:a@example.com" });
  });
  const evs = events(sink);
  const reqs = ofType(evs, "approval.request");
  const [dec] = ofType(evs, "approval.decision");
  assert.equal(reqs.length, 3);
  const own = reqs.find((q) => q.event_id === dec.parent_id)!;
  assert.equal(own.payload.source, "ai_sdk.respond");
  assert.equal(own.payload.association, "ambiguous");
  assert.deepEqual(own.payload.candidate_requests, [reqs[0].event_id, reqs[1].event_id]);
  assert.equal(dec.payload.association, "ambiguous");
});

test("an undefined optional field does not make two orders look alike", async () => {
  const { recorder, sink } = makeRecorder();
  const kz = new KizariAiSdk();
  const cb = kz.callbacks();
  const policy = kz.toolApproval({ refund: () => "user-approval" } as any, { approver: "policy:refunds" }) as any;
  const a = { toolCallId: "t1", toolName: "refund", input: { order: "A", note: undefined } };
  const b = { toolCallId: "t1", toolName: "refund", input: { order: "B", note: undefined } };
  await recorder.run({}, async () => {
    // Generation g1: the model asks for A; the wrapped policy escalates it and it stays pending.
    cb.onLanguageModelCallStart({ callId: "g1", provider: "p", modelId: "m", messages: [] });
    cb.onLanguageModelCallEnd({ callId: "g1", provider: "p", modelId: "m", content: [{ type: "tool-call", ...a }] });
    await policy.refund(a.input, { toolCallId: "t1" });
    // Generation g2: B is escalated by the tool's own needsApproval (no policy call), then answered and run.
    kz.respond({ approvalId: "apB", toolCall: b }, { approved: true, approver: "human:b@example.com" });
    cb.onToolExecutionStart({ callId: "g2", toolCall: b });
  });
  const evs = events(sink);
  const reqs = ofType(evs, "approval.request");
  const [dec] = ofType(evs, "approval.decision");
  assert.equal(reqs.length, 2, "B gets a request of its own");
  const parent = reqs.find((q) => q.event_id === dec.parent_id)!;
  assert.deepEqual(parent.payload.details.input, { order: "B" });
  assert.equal(parent.payload.source, "ai_sdk.respond");
  const [ran] = ofType(evs, "tool.call");
  assert.equal(ran.payload.model_response_event, undefined, "B does not inherit A's model response");
  assert.equal(ran.payload.model_response_candidates, undefined);
});

test("input that cannot be encoded exactly matches nothing", async () => {
  const { recorder, sink } = makeRecorder();
  const kz = new KizariAiSdk();
  const policy = kz.toolApproval({ refund: () => "user-approval" } as any, { approver: "policy:refunds" }) as any;
  await recorder.run({}, async () => {
    await policy.refund({ order: "A", check: [() => 1] }, { toolCallId: "t1" });
    kz.respond({ approvalId: "ap", toolCall: { toolCallId: "t1", toolName: "refund", input: { order: "B", check: [() => 1] } } },
      { approved: true, approver: "human:b@example.com" });
  });
  const evs = events(sink);
  const reqs = ofType(evs, "approval.request");
  const [dec] = ofType(evs, "approval.decision");
  assert.equal(reqs.length, 2);
  assert.equal(reqs.find((q) => q.event_id === dec.parent_id)!.payload.details.input.order, "B");
});

function approvalTools(executed: string[]) {
  return { refund: tool({ inputSchema: z.object({ order: z.string() }), execute: async ({ order }) => { executed.push(order); return "ok"; } }) };
}

async function escalateOnce(kz: KizariAiSdk, executed: string[], policy: any) {
  const m = model([[call("t1", "refund", { order: "A" })], [{ type: "text", text: "x" }]]);
  const r = await generateText({ model: m, tools: approvalTools(executed), prompt: "go", toolApproval: policy, stopWhen: () => false, ...kz.callbacks() });
  return { r, req: r.content.find((p: any) => p.type === "tool-approval-request") as any };
}

test("a rejection does not hide the next escalation of the same call", async () => {
  const { recorder, sink } = makeRecorder();
  const kz = new KizariAiSdk();
  const executed: string[] = [];
  const policy = kz.toolApproval({ refund: "user-approval" } as any, { approver: "policy:refunds" });
  await recorder.run({}, async () => {
    const { req } = await escalateOnce(kz, executed, policy);
    kz.respond(req, { approved: false, approver: "human:test" });
    const again = await escalateOnce(kz, executed, policy); // fresh generation, same id, tool and input
    assert.ok(again.req, "the SDK asks again");
  });
  const evs = events(sink);
  assert.equal(ofType(evs, "approval.request").length, 2);
  assert.equal(ofType(evs, "approval.decision").length, 1);
  assert.deepEqual(executed, []);
});

test("an approval that is never submitted does not hide the next escalation", async () => {
  const { recorder, sink } = makeRecorder();
  const kz = new KizariAiSdk();
  const executed: string[] = [];
  const policy = kz.toolApproval({ refund: "user-approval" } as any, { approver: "policy:refunds" });
  await recorder.run({}, async () => {
    const { req } = await escalateOnce(kz, executed, policy);
    kz.respond(req, { approved: true, approver: "human:test" }); // the part is dropped, no resume
    await escalateOnce(kz, executed, policy);
  });
  assert.equal(ofType(events(sink), "approval.request").length, 2);
  assert.deepEqual(executed, []);
});

test("a normal approved resume records one request, and a later fresh escalation is recorded", async () => {
  const { recorder, sink } = makeRecorder();
  const kz = new KizariAiSdk();
  const executed: string[] = [];
  const policy = kz.toolApproval({ refund: "user-approval" } as any, { approver: "policy:refunds" });
  await recorder.run({}, async () => {
    const { r, req } = await escalateOnce(kz, executed, policy);
    const part = kz.respond(req, { approved: true, approver: "human:test" });
    await generateText({ model: model([[{ type: "text", text: "done" }]]), tools: approvalTools(executed), toolApproval: policy, ...kz.callbacks(),
      messages: [{ role: "user", content: "go" }, ...r.response.messages, { role: "tool", content: [part] }] as any });
    assert.deepEqual(executed, ["A"]);
    await escalateOnce(kz, executed, policy);
  });
  // One request for the first escalation (the SDK's re-check on resume adds none), one for the fresh one.
  const evs = events(sink);
  const reqs = ofType(evs, "approval.request");
  assert.equal(reqs.length, 2);
  const ran = ofType(evs, "tool.call")[0];
  assert.ok(evs.indexOf(reqs[1]) > evs.indexOf(ran), "the second request came after the resumed execution");
  assert.equal(ofType(evs, "approval.decision").length, 1);
});
