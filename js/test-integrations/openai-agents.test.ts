import { test, beforeEach } from "node:test";
import assert from "node:assert/strict";
import {
  Agent, Runner, setTraceProcessors, setTracingDisabled, tool, withResponseSpan,
} from "@openai/agents";
import { assistantMessage, functionCall, ScriptedModel } from "@openai/agents-core/testing";
import { z } from "zod";
import { approve, KizariTracingProcessor, reject } from "../src/integrations/openai-agents.ts";
import { events, makeRecorder, ofType, rawPayload, warnings } from "./helpers.ts";

setTracingDisabled(false);

/** A scripted model that opens a response span like the OpenAI Responses model does. */
class TracedModel {
  inner: ScriptedModel;
  constructor(steps: any[]) { this.inner = new ScriptedModel(steps); }
  async getResponse(request: any) {
    return withResponseSpan(async (span) => {
      const out = await this.inner.getResponse(request);
      span.spanData.response_id = "resp_1";
      span.spanData._input = request.input;
      span.spanData._response = { id: "resp_1", model: "gpt-test", output: out.output, usage: { input_tokens: 3 } } as any;
      return out;
    });
  }
  getStreamedResponse(request: any) { return this.inner.getStreamedResponse(request); }
}

let executed: string[] = [];
const refund = tool({
  name: "refund_order", description: "Refund an order", parameters: z.object({ order: z.string() }),
  needsApproval: async (_ctx, args) => args.order.startsWith("B"),
  execute: async ({ order }) => { executed.push(order); return `refunded ${order}`; },
});

function agent(steps: any[], traced = false) {
  return new Agent({ name: "support", model: (traced ? new TracedModel(steps) : new ScriptedModel(steps)) as any, tools: [refund] });
}

beforeEach(() => { executed = []; });

test("function spans become tool.call and tool.result in the current run", async () => {
  const { recorder, sink } = makeRecorder();
  setTraceProcessors([new KizariTracingProcessor()]);
  const a = agent([[functionCall("refund_order", { order: "A1" }, { callId: "c1" })], [assistantMessage("done")]]);
  await recorder.run({ trigger: "t" }, () => new Runner({ traceIncludeSensitiveData: true }).run(a, "go"));
  const evs = events(sink);
  const [call] = ofType(evs, "tool.call");
  const [result] = ofType(evs, "tool.result");
  assert.equal(call.payload.tool, "refund_order");
  assert.deepEqual(call.payload.args, { order: "A1" });
  assert.equal(call.payload.source, "openai_agents");
  assert.ok(call.payload.started_at && call.payload.ended_at && call.payload.parent_span_id);
  assert.equal(result.parent_id, call.event_id);
  assert.equal(result.payload.call_id, call.payload.call_id);
  assert.equal(result.payload.result, "refunded A1");
  assert.equal(result.actor, "tool:refund_order");
  assert.equal(evs.at(-1)!.type, "run.end");
});

test("response spans become model.request and model.response unless models is off", async () => {
  for (const models of [true, false]) {
    const { recorder, sink } = makeRecorder();
    setTraceProcessors([new KizariTracingProcessor({ models })]);
    const a = agent([[assistantMessage("hello")]], true);
    await recorder.run({}, () => new Runner({ traceIncludeSensitiveData: true }).run(a, "hi"));
    const evs = events(sink);
    const reqs = ofType(evs, "model.request");
    if (!models) { assert.equal(reqs.length, 0); continue; }
    const [res] = ofType(evs, "model.response");
    assert.equal(reqs[0].payload.model, "gpt-test");
    assert.equal(reqs[0].payload.endpoint, "responses");
    assert.ok(Array.isArray(reqs[0].payload.messages) || typeof reqs[0].payload.messages === "string");
    assert.equal(res.parent_id, reqs[0].event_id);
    assert.equal(res.actor, "model:gpt-test");
    assert.equal(res.payload.response_id, "resp_1");
    assert.deepEqual(res.payload.usage, { input_tokens: 3 });
  }
});

test("approval: a paused call, approve() and the resume land in one run, decision after the SDK call", async () => {
  const { recorder, sink } = makeRecorder();
  setTraceProcessors([new KizariTracingProcessor()]);
  const a = agent([[functionCall("refund_order", { order: "B2" }, { callId: "c2" })], [assistantMessage("done")]]);
  const runner = new Runner({ traceIncludeSensitiveData: true });
  await recorder.run({}, async () => {
    let r = await runner.run(a, "go");
    assert.equal(r.interruptions.length, 1);
    assert.equal(executed.length, 0);
    approve(r.state, r.interruptions[0], { approver: "human:ops@example.com", reason: "checked receipt" });
    r = await runner.run(a, r.state);
    assert.equal(r.finalOutput, "done");
  });
  const evs = events(sink);
  assert.deepEqual(executed, ["B2"]);
  const [req] = ofType(evs, "approval.request");
  const [dec] = ofType(evs, "approval.decision");
  assert.deepEqual(req.payload.details, { arguments: { order: "B2" }, agent: "support" });
  assert.equal(req.payload.request_id, "c2");
  assert.equal(dec.payload.decision, "approved");
  assert.equal(dec.payload.reason, "checked receipt");
  assert.equal(dec.actor, "human:ops@example.com");
  assert.equal(dec.parent_id, req.event_id);
  // The resumed trace (no new trace start) still records the executed call in the same run.
  const [result] = ofType(evs, "tool.result");
  assert.equal(result.payload.result, "refunded B2");
  assert.ok(evs.indexOf(dec) < evs.indexOf(result));
});

test("reject() records the decision and the rejected span is marked not executed", async () => {
  const { recorder, sink } = makeRecorder();
  setTraceProcessors([new KizariTracingProcessor()]);
  const a = agent([[functionCall("refund_order", { order: "B9" }, { callId: "c9" })], [assistantMessage("ok")]]);
  const runner = new Runner({ traceIncludeSensitiveData: true });
  await recorder.run({}, async () => {
    const r = await runner.run(a, "go");
    reject(r.state, r.interruptions[0], { approver: "policy:refunds", always: true, message: "over limit" });
    await runner.run(a, r.state);
  });
  const evs = events(sink);
  assert.equal(executed.length, 0);
  const [dec] = ofType(evs, "approval.decision");
  assert.equal(dec.payload.decision, "rejected");
  assert.equal(dec.payload.always, true);
  assert.equal(dec.payload.rejection_message, "over limit");
  assert.equal(dec.actor, "policy:refunds");
  const [result] = ofType(evs, "tool.result");
  assert.equal(result.payload.executed, false);
  assert.equal(result.payload.rejected, true);
  assert.match(result.payload.error, /manually rejected/);
});

test("with sensitive data off a call is tool.call alone, with no result claimed", async () => {
  const { recorder, sink } = makeRecorder();
  setTraceProcessors([new KizariTracingProcessor()]);
  const a = agent([[functionCall("refund_order", { order: "A3" }, { callId: "c3" })], [assistantMessage("done")]]);
  await recorder.run({}, () => new Runner({ traceIncludeSensitiveData: false }).run(a, "go"));
  const evs = events(sink);
  assert.deepEqual(executed, ["A3"]);
  const [call] = ofType(evs, "tool.call");
  assert.equal(call.payload.span_output, "none");
  assert.equal(call.payload.content_captured, false);
  assert.equal(call.payload.args, null);
  assert.equal(ofType(evs, "tool.result").length, 0);
});

test("outside any run a trace gets a run of its own only when a recorder is given", async () => {
  const { recorder, sink } = makeRecorder();
  setTraceProcessors([new KizariTracingProcessor({ recorder })]);
  const a = agent([[functionCall("refund_order", { order: "A4" }, { callId: "c4" })], [assistantMessage("done")]]);
  await new Runner({ traceIncludeSensitiveData: true, workflowName: "refunds" }).run(a, "go");
  await recorder.flush();
  const evs = events(sink);
  assert.equal(evs[0].type, "run.start");
  assert.equal(evs[0].payload.trigger, "openai_agents");
  assert.equal(evs[0].payload.subject, "refunds");
  assert.equal(evs.at(-1)!.type, "run.end");
  assert.equal(ofType(evs, "tool.result").length, 1);

  const { sink: s2 } = makeRecorder();
  setTraceProcessors([new KizariTracingProcessor()]);
  await new Runner({ traceIncludeSensitiveData: true }).run(agent([[assistantMessage("x")]]), "go");
  assert.equal(s2.runs.size, 0);
});

test("approve() with no run still calls the SDK exactly once and warns", async () => {
  let calls = 0;
  const state = { approve: () => { calls += 1; }, reject: () => { calls += 1; } };
  const item = { toolName: "refund_order", rawItem: { callId: "c1", arguments: "{}" } };
  const seen = await warnings(async () => { assert.equal(approve(state, item, { approver: "human:a" }), null); });
  assert.equal(calls, 1);
  assert.ok(seen.some((m) => m.includes("no current run")));
});

test("approve() records no decision when the SDK call throws, and refuses a blank approver", async () => {
  const { recorder, sink } = makeRecorder();
  const state = { approve: () => { throw new Error("stale state"); }, reject: () => {} };
  const item = { toolName: "refund_order", rawItem: { callId: "c1", arguments: "{\"order\":\"B1\"}" } };
  await recorder.run({}, async () => {
    assert.throws(() => approve(state, item, { approver: "human:a" }), /stale state/);
    assert.throws(() => approve(state, item, { approver: " " }), TypeError);
  });
  const evs = events(sink);
  assert.equal(ofType(evs, "approval.request").length, 1);
  assert.equal(ofType(evs, "approval.decision").length, 0);
});

test("guardrail spans become x.openai_agents.guardrail", async () => {
  const { recorder, sink } = makeRecorder();
  const run = recorder.startRun({});
  const span = { traceId: "t1", spanId: "s1", parentId: "p", spanData: { type: "guardrail", name: "pii", triggered: true },
    error: null, startedAt: null, endedAt: null };
  await new KizariTracingProcessor({ run }).onSpanEnd(span);
  run.end();
  await recorder.flush();
  const [g] = ofType(events(sink), "x.openai_agents.guardrail");
  assert.deepEqual(g.payload, { name: "pii", triggered: true, source: "openai_agents", span_id: "s1", parent_span_id: "p" });
});

test("a span that fails to record warns instead of throwing into the SDK", async () => {
  const { recorder } = makeRecorder();
  const run = recorder.startRun({});
  const bad = { traceId: "t", spanId: "s", parentId: "p", get spanData(): any { throw new Error("boom"); }, error: null,
    startedAt: null, endedAt: null };
  const seen = await warnings(() => new KizariTracingProcessor({ run }).onSpanEnd(bad as any));
  assert.ok(seen.some((m) => m.includes("not recorded")));
});

test("integers beyond 2^53 keep their digits in tool.call and approval records (review of b049a71)", async () => {
  const { recorder, sink } = makeRecorder();
  const proc = new KizariTracingProcessor();
  const state = { approve: () => {}, reject: () => {} };
  await recorder.run({}, async () => {
    for (const id of ["9007199254740992", "9007199254740993"]) {
      const input = `{"order_id":${id}}`;
      await proc.onSpanEnd({ traceId: "t", spanId: `s${id}`, parentId: "p", error: null, startedAt: null, endedAt: null,
        spanData: { type: "function", name: "refund_order", input, output: "ok" } });
      approve(state, { toolName: "refund_order", rawItem: { callId: `c${id}`, arguments: input } }, { approver: "human:a" });
    }
  });
  const evs = events(sink);
  const calls = ofType(evs, "tool.call").map((e) => rawPayload(sink, e));
  const reqs = ofType(evs, "approval.request").map((e) => rawPayload(sink, e));
  for (const [i, id] of ["9007199254740992", "9007199254740993"].entries()) {
    assert.ok(calls[i].includes(`"args":{"order_id":${id}}`), calls[i]);
    assert.ok(reqs[i].includes(`"arguments":{"order_id":${id}}`), reqs[i]);
  }
});

test("a number the recorder would write differently is kept as {$number: text}; structure and redaction stay (review of e678a04)", async () => {
  const { Redactor } = await import("../src/index.ts");
  const cases = [
    { redactor: new Redactor(), field: "password" }, // a default field
    { redactor: new Redactor({ fields: ["iban"] }), field: "iban" }, // a custom field
  ];
  for (const { redactor, field } of cases) {
    const { recorder, sink } = makeRecorder({ redactor });
    const proc = new KizariTracingProcessor();
    const state = { approve: () => {}, reject: () => {} };
    const inputs = [
      '{"amount":0.10000000000000001}', '{"amount":0.1}', '{"amount":1000000000000000128.0}', '{"amount":1.00}',
      `{"amount":0.12345678901234567890,"${field}":"synthetic-test","nested":{"${field}":"synthetic-test-2","rate":1e400}}`,
    ];
    await recorder.run({}, async () => {
      for (const [i, input] of inputs.entries()) {
        await proc.onSpanEnd({ traceId: "t", spanId: `s${i}`, parentId: "p", error: null, startedAt: null, endedAt: null,
          spanData: { type: "function", name: "refund_order", input, output: "ok" } });
        approve(state, { toolName: "refund_order", rawItem: { callId: `c${i}`, arguments: input } }, { approver: "human:a" });
      }
    });
    const evs = events(sink);
    const calls = ofType(evs, "tool.call").map((e) => rawPayload(sink, e));
    const reqs = ofType(evs, "approval.request").map((e) => rawPayload(sink, e));
    const expected = [
      '{"amount":{"$number":"0.10000000000000001"}}', '{"amount":0.1}', '{"amount":{"$number":"1000000000000000128.0"}}',
      '{"amount":1}', // control: 1.00 names the same number as 1
    ];
    for (const [i, want] of expected.entries()) {
      assert.ok(calls[i].includes(`"args":${want}`), calls[i]);
      assert.ok(reqs[i].includes(`"arguments":${want}`), reqs[i]);
    }
    for (const raw of [calls[4], reqs[4]]) {
      assert.ok(!raw.includes("synthetic-test"), raw); // redaction still sees the fields, nested too
      assert.equal(raw.split(`"${field}":{"$redacted":"sha256:`).length - 1, 2, raw);
      assert.ok(raw.includes('"amount":{"$number":"0.12345678901234567890"}'), raw);
      assert.ok(raw.includes('"rate":{"$number":"1e400"}'), raw);
    }
  }
});

test("a tool's own error mentioning a rejection is not reported as a rejected approval (review of b049a71)", async () => {
  const { recorder, sink } = makeRecorder();
  setTraceProcessors([new KizariTracingProcessor()]);
  let ran = 0;
  const bank = tool({
    name: "bank_refund", description: "r", parameters: z.object({ order: z.string() }),
    execute: async () => { ran += 1; throw new Error("bank manually rejected this refund"); },
  });
  const a = new Agent({ name: "support", tools: [bank], model: new ScriptedModel([
    [functionCall("bank_refund", { order: "A1" }, { callId: "c1" })], [assistantMessage("sorry")],
  ]) as any });
  await recorder.run({}, () => new Runner({ traceIncludeSensitiveData: true }).run(a, "go"));
  assert.equal(ran, 1);
  const [result] = ofType(events(sink), "tool.result");
  assert.match(result.payload.error, /Error running tool/); // SDK 0.23 redacts the tool's own text here
  assert.equal(result.payload.executed, undefined);
  assert.equal(result.payload.rejected, undefined);

  // Where the SDK does pass the tool's text through, only its exact rejection marker counts.
  const run = recorder.startRun({});
  const proc = new KizariTracingProcessor({ run });
  const span = (error: any) => ({ traceId: "t", spanId: "s", parentId: "p", startedAt: null, endedAt: null, error,
    spanData: { type: "function", name: "bank_refund", input: "{}", output: "x" } });
  await proc.onSpanEnd(span({ message: "Error running tool", data: { tool_name: "bank_refund", error: "Error: bank manually rejected this refund" } }));
  await proc.onSpanEnd(span({ message: "no", data: { tool_name: "bank_refund", error: "Tool execution for c9 was manually rejected by user." } }));
  run.end();
  await recorder.flush();
  const [toolError, denial] = ofType(events(sink, run.runId), "tool.result");
  assert.equal(toolError.payload.rejected, undefined);
  assert.equal(toolError.payload.executed, undefined);
  assert.equal(denial.payload.rejected, true);
  assert.equal(denial.payload.executed, false);
});
