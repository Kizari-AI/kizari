import { test } from "node:test";
import assert from "node:assert/strict";
import { Command, END, MemorySaver, MessagesAnnotation, Send, START, StateGraph, interrupt } from "@langchain/langgraph";
import { ToolNode } from "@langchain/langgraph/prebuilt";
import { AIMessage, HumanMessage, ToolMessage } from "@langchain/core/messages";
import { FakeListChatModel } from "@langchain/core/utils/testing";
import { tool } from "@langchain/core/tools";
import { z } from "zod";
import { KizariLangGraph } from "../src/integrations/langgraph.ts";
import { Redactor } from "../src/index.ts";
import { events, makeRecorder, ofType, rawPayload, warnings } from "./helpers.ts";

const tc = (id: string, order: string, amount = 5) => ({ name: "refund", args: { order, amount }, id, type: "tool_call" as const });

function shop(executed: string[]) {
  return tool(async ({ order }: { order: string; amount: number }) => {
    if (order === "LOCKED") throw new Error("order is locked");
    executed.push(order);
    return `refunded ${order}`;
  }, { name: "refund", description: "Refund an order.", schema: z.object({ order: z.string(), amount: z.number() }) });
}

/** agent (scripted tool calls) -> optional gate -> tools. */
function agentGraph(calls: ReturnType<typeof tc>[], tools: any[], opts: { gate?: (state: any) => any; checkpointer?: boolean; handleToolErrors?: boolean } = {}) {
  const model = new FakeListChatModel({ responses: ["thinking"] });
  const agent = async (state: any, config: any) => {
    await model.invoke(state.messages, config);
    return { messages: [new AIMessage({ content: "", tool_calls: calls })] };
  };
  let g: any = new StateGraph(MessagesAnnotation).addNode("agent", agent)
    .addNode("tools", new ToolNode(tools, { handleToolErrors: opts.handleToolErrors ?? false }))
    .addEdge(START, "agent").addEdge("tools", END);
  if (opts.gate) {
    g = g.addNode("gate", opts.gate, { ends: ["tools", "refused"] }).addNode("refused", () => ({}))
      .addEdge("agent", "gate").addEdge("refused", END);
  } else {
    g = g.addEdge("agent", "tools");
  }
  return g.compile({ checkpointer: opts.checkpointer ? new MemorySaver() : undefined });
}

test("model and tool events are linked and carry the graph position", async () => {
  const { recorder, sink } = makeRecorder();
  const kz = new KizariLangGraph();
  const executed: string[] = [];
  const app = agentGraph([tc("tc1", "A1"), tc("tc2", "LOCKED")], [shop(executed)], { handleToolErrors: true });
  await recorder.run({}, () => app.invoke({ messages: [new HumanMessage("go")] }, { configurable: { thread_id: "th1" }, callbacks: [kz.handler()] }));
  const evs = events(sink);
  const [req] = ofType(evs, "model.request");
  const [resp] = ofType(evs, "model.response");
  assert.equal(resp.parent_id, req.event_id);
  assert.equal(resp.payload.call_id, req.payload.call_id);
  assert.equal(req.payload.source, "langgraph");
  assert.equal(req.payload.node, "agent");
  assert.equal(req.payload.endpoint, "chat");
  const calls = ofType(evs, "tool.call");
  const results = ofType(evs, "tool.result");
  const c1 = calls.find((e) => e.payload.call_id === "tc1")!;
  const r1 = results.find((e) => e.payload.call_id === "tc1")!;
  assert.deepEqual(c1.payload.args, { order: "A1", amount: 5 });
  assert.equal(c1.payload.tool, "refund");
  assert.equal(c1.payload.node, "tools");
  assert.equal(c1.payload.thread_id, "th1");
  assert.equal(c1.payload.model_response_event, undefined, "the scripted calls did not come from a recorded model response");
  assert.equal(r1.parent_id, c1.event_id);
  assert.equal(r1.payload.result, "refunded A1");
  assert.equal(r1.payload.error, null);
  assert.equal(r1.actor, "tool:refund");
  const r2 = results.find((e) => e.payload.call_id === "tc2")!;
  assert.equal(r2.parent_id, calls.find((e) => e.payload.call_id === "tc2")!.event_id);
  assert.match(String(r2.payload.error), /order is locked/);
  assert.equal(r2.payload.result, null);
  assert.deepEqual(executed, ["A1"]);
});

test("a tool call links to the recorded model response that asked for it; models: false records tools only", async () => {
  const { recorder, sink } = makeRecorder();
  const kz = new KizariLangGraph();
  const h = kz.handler();
  await recorder.run({}, async () => {
    h.handleChatModelStart({ id: ["x", "FakeChat"] }, [[new HumanMessage("go")]], "m1", undefined, {}, [], { langgraph_node: "agent" });
    h.handleLLMEnd({ generations: [[{ text: "", message: new AIMessage({ content: "", tool_calls: [tc("tc1", "A1")] }) }]] }, "m1");
    h.handleToolStart({}, '{"order":"A1","amount":5}', "t1", undefined, [], { langgraph_node: "tools" }, "refund", "tc1");
    h.handleToolEnd("ok", "t1");
    h.handleToolStart({}, '{"order":"OTHER","amount":5}', "t2", undefined, [], {}, "refund", "tc1");
    h.handleToolEnd("ok", "t2");
  });
  const evs = events(sink);
  const [resp] = ofType(evs, "model.response");
  const [c1, c2] = ofType(evs, "tool.call");
  assert.equal(c1.payload.model_response_event, resp.event_id);
  assert.equal(c2.payload.model_response_event, undefined, "same id, other arguments: origin unknown");

  const second = makeRecorder();
  const quiet = new KizariLangGraph({ models: false });
  const executed: string[] = [];
  await second.recorder.run({}, () => agentGraph([tc("tc1", "A1")], [shop(executed)]).invoke({ messages: [new HumanMessage("go")] }, { callbacks: [quiet.handler()] }));
  const evs2 = events(second.sink);
  assert.equal(ofType(evs2, "model.request").length, 0);
  assert.equal(ofType(evs2, "tool.result")[0].payload.result, "refunded A1");
});

test("approval gate: one request, the decision before the tool runs", async () => {
  const { recorder, sink } = makeRecorder();
  const kz = new KizariLangGraph();
  const executed: string[] = [];
  const gate = (state: any) => {
    const call = state.messages.at(-1).tool_calls[0];
    const answer = kz.askApproval(interrupt, call.name, { input: call.args }, { requestId: call.id });
    return new Command({ goto: answer.approved ? "tools" : "refused" });
  };
  const app = agentGraph([tc("tc1", "B1", 800)], [shop(executed)], { gate, checkpointer: true });
  const config = { configurable: { thread_id: "th1" }, callbacks: [kz.handler()] };
  let itemId = "";
  await recorder.run({}, async () => {
    const result = await app.invoke({ messages: [new HumanMessage("go")] }, config);
    const [item] = result.__interrupt__;
    itemId = item.id;
    assert.deepEqual(item.value, { type: "kizari.approval", action: "refund", details: { input: { order: "B1", amount: 800 } }, request_id: "tc1" });
    assert.deepEqual(executed, []);
    const answer = kz.respond(item, { approved: true, approver: "human:ops@example.com", reason: "receipt checked" });
    assert.deepEqual(answer, { approved: true, approver: "human:ops@example.com", reason: "receipt checked" });
    await app.invoke(new Command({ resume: { [item.id]: answer } }), config);
  });
  assert.deepEqual(executed, ["B1"]);
  const evs = events(sink);
  const reqs = ofType(evs, "approval.request");
  const decs = ofType(evs, "approval.decision");
  assert.equal(reqs.length, 1, "the node ran twice, the request is recorded once");
  assert.equal(reqs[0].payload.interrupt_id, itemId);
  assert.equal(reqs[0].payload.request_id, "tc1");
  assert.equal(reqs[0].payload.source, "langgraph.interrupt");
  assert.equal(reqs[0].payload.approver, undefined);
  assert.equal(decs[0].parent_id, reqs[0].event_id);
  assert.equal(decs[0].actor, "human:ops@example.com");
  assert.equal(decs[0].payload.decision, "approved");
  const call = ofType(evs, "tool.call")[0];
  assert.ok(evs.indexOf(reqs[0]) < evs.indexOf(decs[0]) && evs.indexOf(decs[0]) < evs.indexOf(call));
});

test("a rejection is recorded and the tool does not run", async () => {
  const { recorder, sink } = makeRecorder();
  const kz = new KizariLangGraph();
  const executed: string[] = [];
  const gate = (state: any) => {
    const call = state.messages.at(-1).tool_calls[0];
    const answer = kz.askApproval(interrupt, call.name, { input: call.args }, { requestId: call.id });
    return new Command({ goto: answer.approved ? "tools" : "refused" });
  };
  const app = agentGraph([tc("tc1", "B1", 800)], [shop(executed)], { gate, checkpointer: true });
  const config = { configurable: { thread_id: "th1" }, callbacks: [kz.handler()] };
  await recorder.run({}, async () => {
    const [item] = (await (app as any).invoke({ messages: [new HumanMessage("go")] }, config)).__interrupt__;
    await app.invoke(new Command({ resume: kz.respond(item, { approved: false, approver: "ops" }) }), config);
  });
  const evs = events(sink);
  const [dec] = ofType(evs, "approval.decision");
  assert.equal(dec.payload.decision, "rejected");
  assert.equal(dec.actor, "human:ops");
  assert.deepEqual(executed, []);
  assert.equal(ofType(evs, "tool.call").length, 0);
});

test("answers given out of order link to their own requests; a pending interrupt raised again is not a new request", async () => {
  const { recorder, sink } = makeRecorder();
  const kz = new KizariLangGraph();
  const gate = (state: any) => {
    const answer = kz.askApproval(interrupt, "refund", { input: { order: state.order } }, { requestId: "t1" });
    return { messages: [new AIMessage(`${state.order}:${answer.approved}`)] };
  };
  const app = new StateGraph(MessagesAnnotation).addNode("gate", gate as any)
    .addConditionalEdges(START, () => ["A", "B"].map((order) => new Send("gate", { order })), ["gate"])
    .addEdge("gate", END).compile({ checkpointer: new MemorySaver() });
  const config = { configurable: { thread_id: "th1" } };
  let out: any;
  await recorder.run({}, async () => {
    const first = (await (app as any).invoke({ messages: [] }, config)).__interrupt__;
    const pending = Object.fromEntries(first.map((i: any) => [i.value.details.input.order, i]));
    const b = kz.respond(pending.B, { approved: true, approver: "human:b@example.com" });
    const again = (await (app as any).invoke(new Command({ resume: { [pending.B.id]: b } }), config)).__interrupt__;
    assert.deepEqual(again.map((i: any) => i.id), [pending.A.id]);
    const a = kz.respond(pending.A, { approved: false, approver: "human:a@example.com" });
    out = await app.invoke(new Command({ resume: { [pending.A.id]: a } }), config);
  });
  assert.deepEqual(out.messages.map((m: any) => m.content).sort(), ["A:false", "B:true"]);
  const evs = events(sink);
  const reqs = ofType(evs, "approval.request");
  const decs = ofType(evs, "approval.decision");
  assert.equal(reqs.length, 2);
  assert.equal(decs.length, 2);
  for (const d of decs) {
    const order = reqs.find((q) => q.event_id === d.parent_id)!.payload.details.input.order;
    assert.equal(d.payload.decision, order === "B" ? "approved" : "rejected");
    assert.equal(d.payload.association, undefined);
  }
});

test("an interrupt inside a tool and the re-execution on resume are both recorded", async () => {
  const { recorder, sink } = makeRecorder();
  const kz = new KizariLangGraph();
  const executed: string[] = [];
  const refund = tool(async ({ order }: { order: string }) => {
    const answer = kz.askApproval(interrupt, "refund", { input: { order } });
    if (!answer.approved) return "refused";
    executed.push(order);
    return `refunded ${order}`;
  }, { name: "refund", description: "Refund after approval.", schema: z.object({ order: z.string() }) });
  const app = agentGraph([{ name: "refund", args: { order: "C1" }, id: "tc1", type: "tool_call" } as any], [refund], { checkpointer: true });
  const config = { configurable: { thread_id: "th1" }, callbacks: [kz.handler()] };
  let itemId = "";
  await recorder.run({}, async () => {
    const [item] = (await (app as any).invoke({ messages: [new HumanMessage("go")] }, config)).__interrupt__;
    itemId = item.id;
    await app.invoke(new Command({ resume: kz.respond(item, { approved: true, approver: "human:ops@example.com" }) }), config);
  });
  assert.deepEqual(executed, ["C1"]);
  const evs = events(sink);
  const calls = ofType(evs, "tool.call");
  const results = ofType(evs, "tool.result");
  assert.equal(calls.length, 2, "LangGraph ran the tool again from its first line");
  assert.deepEqual(results.map((r) => r.parent_id), calls.map((c) => c.event_id));
  assert.equal(results[0].payload.interrupted, true);
  assert.deepEqual(results[0].payload.interrupt_ids, [itemId]);
  assert.equal(results[0].payload.result, null);
  assert.equal(results[0].payload.error, null);
  assert.equal(results[1].payload.result, "refunded C1");
  const [req] = ofType(evs, "approval.request");
  // Same derived id as the Python package for the same action and details.
  assert.equal(req.payload.request_id, "req_901d43b438584a43");
  assert.equal(ofType(evs, "approval.decision")[0].parent_id, req.event_id);
});

test("the same question asked in a later step is a new request, also after a rejection", async () => {
  const { recorder, sink } = makeRecorder();
  const kz = new KizariLangGraph();
  const gate = () => {
    const answer = kz.askApproval(interrupt, "refund", { input: { order: "A" } }, { requestId: "t1" });
    return { messages: [new AIMessage(String(answer.approved))] };
  };
  const app = new StateGraph(MessagesAnnotation).addNode("gate", gate).addEdge(START, "gate")
    .addConditionalEdges("gate", (state: any) => (state.messages.length < 2 ? "gate" : END)).compile({ checkpointer: new MemorySaver() });
  const config = { configurable: { thread_id: "th1" } };
  const ids: string[] = [];
  await recorder.run({}, async () => {
    const [first] = (await (app as any).invoke({ messages: [] }, config)).__interrupt__;
    const [second] = (await (app as any).invoke(new Command({ resume: kz.respond(first, { approved: false, approver: "human:a" }) }), config)).__interrupt__;
    assert.notEqual(second.id, first.id);
    ids.push(first.id, second.id);
    await app.invoke(new Command({ resume: kz.respond(second, { approved: true, approver: "human:a" }) }), config);
  });
  const evs = events(sink);
  const reqs = ofType(evs, "approval.request");
  const decs = ofType(evs, "approval.decision");
  assert.deepEqual(reqs.map((q) => q.payload.interrupt_id), ids);
  assert.deepEqual(decs.map((d) => [d.parent_id, d.payload.decision]), [[reqs[0].event_id, "rejected"], [reqs[1].event_id, "approved"]]);
});

test("a decision without a recorded request carries its own; a changed value is flagged", async () => {
  const { recorder, sink } = makeRecorder();
  const kz = new KizariLangGraph();
  const gate = () => ({ messages: [new AIMessage(String(interrupt({ question: "refund A?" })))] });
  const app = new StateGraph(MessagesAnnotation).addNode("gate", gate).addEdge(START, "gate").addEdge("gate", END)
    .compile({ checkpointer: new MemorySaver() });
  const asked = new StateGraph(MessagesAnnotation)
    .addNode("gate", () => { kz.askApproval(interrupt, "refund", { input: { order: "A" } }, { requestId: "t1" }); return {}; })
    .addEdge(START, "gate").addEdge("gate", END).compile({ checkpointer: new MemorySaver() });
  const config = { configurable: { thread_id: "th1" } };
  await recorder.run({}, async () => {
    const [item] = (await (app as any).invoke({ messages: [] }, config)).__interrupt__;
    assert.equal(kz.respond(item, { approved: true, approver: "human:a", resume: "yes" }), "yes");
    const [ours] = (await (asked as any).invoke({ messages: [] }, config)).__interrupt__;
    const changed = { id: ours.id, value: { ...(ours.value as object), details: { input: { order: "B" } } } };
    kz.respond(changed, { approved: true, approver: "human:a" });
  });
  const evs = events(sink);
  const reqs = ofType(evs, "approval.request");
  const [plain, tampered] = ofType(evs, "approval.decision");
  const own = reqs.find((q) => q.event_id === plain.parent_id)!;
  assert.equal(own.payload.source, "langgraph.respond");
  assert.equal(own.payload.action, "interrupt");
  assert.deepEqual(own.payload.details, { value: { question: "refund A?" } });
  assert.equal(plain.payload.resume, "yes");
  const recorded = reqs.find((q) => q.payload.source === "langgraph.interrupt")!;
  const separate = reqs.find((q) => q.event_id === tampered.parent_id)!;
  assert.notEqual(separate.event_id, recorded.event_id, "B's answer is not attached to A's request");
  assert.deepEqual(separate.payload.details, { input: { order: "B" } });
  assert.equal(separate.payload.association, "mismatch");
  assert.deepEqual(separate.payload.candidate_requests, [recorded.event_id]);
  assert.equal(tampered.payload.association, "mismatch");
});

test("outside a run nothing is recorded and nothing throws", async () => {
  const kz = new KizariLangGraph();
  const executed: string[] = [];
  const app = agentGraph([tc("tc1", "A1")], [shop(executed)]);
  const seen = await warnings(async () => {
    await app.invoke({ messages: [new HumanMessage("go")] }, { callbacks: [kz.handler()] });
    assert.deepEqual(kz.respond({ id: "i1", value: {} }, { approved: false, approver: "human:a" }), { approved: false, approver: "human:a", reason: "" });
  });
  assert.deepEqual(executed, ["A1"]);
  assert.ok(seen.some((m) => m.includes("no current run")));
  assert.throws(() => kz.respond({ id: "i" }, { approved: true, approver: " " }), TypeError);
  assert.throws(() => kz.respond({ id: "i" }, { approved: "yes" as any, approver: "human:a" }), TypeError);
  assert.throws(() => kz.askApproval(interrupt, ""), TypeError);
  assert.throws(() => kz.askApproval(undefined as any, "refund"), TypeError);
});

test("a shared instance keeps concurrent runs apart; a result without a call is flagged", async () => {
  const { recorder, sink } = makeRecorder();
  const kz = new KizariLangGraph();
  const one = (order: string) => recorder.run({ subject: order }, async (r) => {
    await agentGraph([tc("tc1", order)], [shop([])]).invoke({ messages: [new HumanMessage("go")] }, { callbacks: [kz.handler()] });
    return r.runId;
  });
  const ids = await Promise.all([one("D1"), one("D2")]);
  for (const [i, id] of ids.entries()) {
    const evs = events(sink, id);
    const [c] = ofType(evs, "tool.call");
    const [r] = ofType(evs, "tool.result");
    assert.equal(r.parent_id, c.event_id);
    assert.equal(r.payload.result, `refunded D${i + 1}`);
  }
  const late = makeRecorder();
  await late.recorder.run({}, async () => { kz.handler().handleToolEnd("late", "unknown-run"); });
  assert.equal(ofType(events(late.sink), "tool.result")[0].payload.call_not_recorded, true);
});

// ---------------------------------------------------------------- review of 4df360c

for (const [label, redactor, field] of [["default", new Redactor(), "password"], ["custom", new Redactor({ fields: ["iban"] }), "iban"]] as const) {
  test(`raw provider arguments on messages are redacted too (${label} fields)`, async () => {
    const { recorder, sink } = makeRecorder({ redactor });
    const kz = new KizariLangGraph();
    const h = kz.handler();
    const secret = "fixture-private";
    const raw = JSON.stringify({ [field]: secret, order: "A1" });
    const message = new AIMessage({
      content: "", tool_calls: [{ name: "refund", args: { [field]: secret, order: "A1" }, id: "tc1", type: "tool_call" }],
      additional_kwargs: {
        tool_calls: [{ id: "tc1", type: "function", function: { name: "refund", arguments: raw } }],
        function_call: { name: "refund", arguments: raw },
      },
    });
    await recorder.run({}, async () => {
      h.handleChatModelStart({}, [[new HumanMessage("go")]], "m1", undefined, {}, [], {});
      h.handleLLMEnd({ generations: [[{ text: "", message }]] }, "m1");
      h.handleChatModelStart({}, [[new HumanMessage("go"), message]], "m2", undefined, {}, [], {}); // history
    });
    const evs = events(sink);
    for (const e of evs) assert.ok(!rawPayload(sink, e).includes(secret), e.type);
    const [resp] = ofType(evs, "model.response");
    const kept = resp.payload.content[0].kwargs.additional_kwargs.tool_calls[0].function.arguments;
    assert.equal(kept.order, "A1", "parsed, structure kept");
    assert.ok(field in kept, "the field is still there, masked");
  });
}

test("a model response from another graph thread is not the origin", async () => {
  const { recorder, sink } = makeRecorder();
  const h = new KizariLangGraph().handler();
  await recorder.run({}, async () => {
    h.handleChatModelStart({}, [[new HumanMessage("go")]], "m1", undefined, {}, [], { thread_id: "A" });
    h.handleLLMEnd({ generations: [[{ text: "", message: new AIMessage({ content: "", tool_calls: [tc("tc1", "A")] }) }]] }, "m1");
    for (const [run, thread] of [["t-b", "B"], ["t-a", "A"]]) {
      h.handleToolStart({}, '{"order":"A","amount":5}', run, undefined, [], { thread_id: thread }, "refund", "tc1");
      h.handleToolEnd("ok", run);
    }
  });
  const evs = events(sink);
  const [resp] = ofType(evs, "model.response");
  const [other, same] = ofType(evs, "tool.call");
  assert.equal(other.payload.thread_id, "B");
  assert.equal(other.payload.model_response_event, undefined);
  assert.equal(other.payload.model_response_candidates, undefined);
  assert.equal(same.payload.model_response_event, resp.event_id);
});

test("a string tool input stays a string; scalar-looking text is never coerced", async () => {
  const { recorder, sink } = makeRecorder();
  const kz = new KizariLangGraph();
  const seen: string[] = [];
  const echo = tool(async (text: string) => { seen.push(text); return text; }, { name: "echo", description: "Echo.", schema: z.string() });
  const structured = tool(async ({ text }: { text: string }) => text, { name: "say", description: "Say.", schema: z.object({ text: z.string() }) });
  await recorder.run({}, async () => {
    const config = { callbacks: [kz.handler()] };
    // LangChain JS 1.5 hands the callback {"input": "<the string>"} for a tool that takes one string.
    for (const text of ["true", "null", "42"]) await echo.invoke(text, config);
    await structured.invoke({ text: "hello" }, config);
    // A caller or version that passes the bare string: it stays the text it was.
    const h = kz.handler();
    for (const [i, text] of ["true", "null", "42", "plain"].entries()) {
      h.handleToolStart({}, text, `bare-${i}`, undefined, [], {}, "echo", undefined);
      h.handleToolEnd(text, `bare-${i}`);
    }
  });
  assert.deepEqual(seen, ["true", "null", "42"]);
  const calls = ofType(events(sink), "tool.call");
  assert.deepEqual(calls.map((c) => c.payload.args),
    [{ input: "true" }, { input: "null" }, { input: "42" }, { text: "hello" }, "true", "null", "42", "plain"]);
  assert.deepEqual(calls.map((c) => c.payload.args_from_json_text), [true, true, true, true, undefined, undefined, undefined, undefined]);
});

test("a structured ToolMessage error keeps its text and stays redactable", async () => {
  const { recorder, sink } = makeRecorder({ redactor: new Redactor() });
  const h = new KizariLangGraph().handler();
  await recorder.run({}, async () => {
    h.handleToolStart({}, '{"order":"A"}', "t1", undefined, [], {}, "refund", "tc1");
    h.handleToolEnd(new ToolMessage({ content: [{ type: "text", text: "card declined", password: "fixture-private" }] as any, tool_call_id: "tc1", status: "error" }), "t1");
    h.handleToolStart({}, '{"order":"A"}', "t2", undefined, [], {}, "refund", "tc2");
    h.handleToolEnd(new ToolMessage({ content: "plain failure", tool_call_id: "tc2", status: "error" }), "t2");
  });
  const evs = events(sink);
  const [first, second] = ofType(evs, "tool.result");
  for (const e of [first, second]) assert.ok(!rawPayload(sink, e).includes("fixture-private"));
  assert.equal(first.payload.error, "tool error (structured content, see error_content)");
  assert.equal(first.payload.result, null);
  assert.equal(first.payload.error_content[0].text, "card declined");
  assert.ok("password" in first.payload.error_content[0]);
  assert.equal(second.payload.error, "plain failure");
  assert.equal(second.payload.error_content, undefined);
});

for (const [secondAnswer, ran] of [[true, ["A", "B"]], [false, []]] as const) {
  test(`two calls need two decisions before any tool runs (second ${secondAnswer ? "approved" : "rejected"})`, async () => {
    const { recorder, sink } = makeRecorder();
    const kz = new KizariLangGraph();
    const executed: string[] = [];
    // The documented gate: a decision for every call on the message before routing to tools.
    const gate = (state: any) => {
      const answers = state.messages.at(-1).tool_calls.map((call: any) =>
        kz.askApproval(interrupt, call.name, { input: call.args }, { requestId: call.id }));
      return new Command({ goto: answers.every((a: any) => a.approved) ? "tools" : "refused" });
    };
    const app = agentGraph([tc("c0", "A"), tc("c1", "B")], [shop(executed)], { gate, checkpointer: true });
    const config = { configurable: { thread_id: "th1" }, callbacks: [kz.handler()] };
    await recorder.run({}, async () => {
      const [first] = (await (app as any).invoke({ messages: [new HumanMessage("go")] }, config)).__interrupt__;
      assert.equal(first.value.request_id, "c0");
      const next = await (app as any).invoke(new Command({ resume: { [first.id]: kz.respond(first, { approved: true, approver: "human:a" }) } }), config);
      assert.deepEqual(executed, [], "approving the first call alone runs nothing");
      const [second] = next.__interrupt__;
      assert.equal(second.value.request_id, "c1");
      await (app as any).invoke(new Command({ resume: { [second.id]: kz.respond(second, { approved: secondAnswer, approver: "human:a" }) } }), config);
    });
    assert.deepEqual([...executed].sort(), ran);
    const evs = events(sink);
    const reqs = ofType(evs, "approval.request");
    const decs = ofType(evs, "approval.decision");
    assert.deepEqual(reqs.map((q) => q.payload.request_id), ["c0", "c1"]);
    assert.deepEqual(decs.map((d) => [d.parent_id, d.payload.decision]),
      [[reqs[0].event_id, "approved"], [reqs[1].event_id, secondAnswer ? "approved" : "rejected"]]);
    for (const call of ofType(evs, "tool.call")) assert.ok(evs.indexOf(call) > evs.indexOf(decs[1]));
  });
}

// ---------------------------------------------------------------- review of d41446d

test("bare numeric-looking strings stay strings; an object with such a number keeps its marker", async () => {
  const { recorder, sink } = makeRecorder();
  const h = new KizariLangGraph().handler();
  const inputs = ["0.10000000000000001", "1e400", ' {"amount":1e400}'];
  await recorder.run({}, async () => {
    for (const [i, text] of inputs.entries()) {
      h.handleToolStart({}, text, `b-${i}`, undefined, [], {}, "echo", undefined);
      h.handleToolEnd("ok", `b-${i}`);
    }
  });
  const calls = ofType(events(sink), "tool.call");
  assert.deepEqual(calls.map((c) => c.payload.args), ["0.10000000000000001", "1e400", { amount: { $number: "1e400" } }]);
  assert.deepEqual(calls.map((c) => c.payload.args_from_json_text), [undefined, undefined, true]);
});

for (const [label, redactor, field] of [["default", new Redactor(), "password"], ["custom", new Redactor({ fields: ["iban"] }), "iban"]] as const) {
  test(`an object a tool returns is redacted in the result and in history (${label} fields)`, async () => {
    const { recorder, sink } = makeRecorder({ redactor });
    const kz = new KizariLangGraph();
    const secret = "fixture-private";
    const lookup = tool(async ({ order }: { order: string }) => ({ order, [field]: secret }),
      { name: "lookup", description: "Look up.", schema: z.object({ order: z.string() }) });
    const note = tool(async ({ order }: { order: string }) => `order ${order} is fine`,
      { name: "note", description: "Plain text control.", schema: z.object({ order: z.string() }) });
    const model = new FakeListChatModel({ responses: ["thinking"] });
    let turn = 0;
    const agent = async (state: any, config: any) => {
      await model.invoke(state.messages, config); // the second call carries the tool messages as history
      return { messages: [turn++ === 0
        ? new AIMessage({ content: "", tool_calls: [{ name: "lookup", args: { order: "A" }, id: "tc1", type: "tool_call" }, { name: "note", args: { order: "A" }, id: "tc2", type: "tool_call" }] })
        : new AIMessage("done")] };
    };
    const app = new StateGraph(MessagesAnnotation).addNode("agent", agent).addNode("tools", new ToolNode([lookup, note]))
      .addEdge(START, "agent").addConditionalEdges("agent", (s: any) => (s.messages.at(-1).tool_calls?.length ? "tools" : END))
      .addEdge("tools", "agent").compile();
    let out: any;
    await recorder.run({}, async () => { out = await app.invoke({ messages: [new HumanMessage("go")] }, { callbacks: [kz.handler()] }); });
    assert.ok(out.messages.some((m: any) => String(m.content).includes(secret)), "the graph still holds what LangChain produced");
    const evs = events(sink);
    for (const e of evs) assert.ok(!rawPayload(sink, e).includes(secret), e.type);
    const results = ofType(evs, "tool.result");
    const r1 = results.find((r) => r.payload.call_id === "tc1")!;
    const r2 = results.find((r) => r.payload.call_id === "tc2")!;
    assert.equal(r1.payload.result.order, "A");
    assert.ok(field in r1.payload.result);
    assert.equal(r1.payload.result_from_json_text, true);
    assert.equal(r2.payload.result, "order A is fine");
    assert.equal(r2.payload.result_from_json_text, undefined);
    assert.equal(ofType(evs, "model.request").length, 2);
  });
}

test("a structured error copies no field into the summary", async () => {
  const { recorder, sink } = makeRecorder({ redactor: new Redactor({ fields: ["text"] }) });
  const h = new KizariLangGraph().handler();
  await recorder.run({}, async () => {
    for (const [i, content] of [[{ type: "text", text: "fixture-private" }], '{"text": "fixture-private"}'].entries()) {
      h.handleToolStart({}, '{"order":"A"}', `t${i}`, undefined, [], {}, "refund", `tc${i}`);
      h.handleToolEnd(new ToolMessage({ content: content as any, tool_call_id: `tc${i}`, status: "error" }), `t${i}`);
    }
  });
  const evs = events(sink);
  for (const e of evs) assert.ok(!rawPayload(sink, e).includes("fixture-private"), e.type);
  const results = ofType(evs, "tool.result");
  for (const r of results) assert.equal(r.payload.error, "tool error (structured content, see error_content)");
  assert.ok("text" in results[0].payload.error_content[0]);
  assert.ok("text" in results[1].payload.error_content);
});
