import { test } from "node:test";
import assert from "node:assert/strict";
import { context, SpanStatusCode, trace, TraceFlags, type Tracer } from "@opentelemetry/api";
import { AsyncLocalStorageContextManager } from "@opentelemetry/context-async-hooks";
import { BasicTracerProvider, InMemorySpanExporter, SimpleSpanProcessor } from "@opentelemetry/sdk-trace-base";
import { KizariSpanProcessor, type KizariSpanProcessorOptions } from "../src/integrations/otel.ts";
import { MemorySink, Redactor } from "../src/index.ts";
import { events, makeRecorder, ofType, rawPayload, warnings } from "./helpers.ts";

context.setGlobalContextManager(new AsyncLocalStorageContextManager().enable());

function tracerWith(options: KizariSpanProcessorOptions = {}, extra: any[] = []) {
  const processor = new KizariSpanProcessor(options);
  const provider = new BasicTracerProvider({ spanProcessors: [processor as any, ...extra] });
  return { tracer: provider.getTracer("test"), provider, processor };
}

function chat(tracer: Tracer, opts: { content?: boolean } = {}) {
  tracer.startActiveSpan("chat gpt-test", (span) => {
    span.setAttribute("gen_ai.operation.name", "chat");
    span.setAttribute("gen_ai.provider.name", "openai");
    span.setAttribute("gen_ai.request.model", "gpt-test");
    span.setAttribute("gen_ai.request.temperature", 0.2);
    if (opts.content ?? true) {
      span.setAttribute("gen_ai.input.messages", JSON.stringify(
        [{ role: "user", parts: [{ type: "text", content: "Refund order A1" }] }]));
      span.setAttribute("gen_ai.output.messages", JSON.stringify(
        [{ role: "assistant", parts: [{ type: "tool_call", id: "tc1", name: "refund", arguments: { order: "A1", amount: 5 } }] }]));
    }
    span.setAttribute("gen_ai.response.finish_reasons", ["tool_calls"]);
    span.setAttribute("gen_ai.usage.input_tokens", 12);
    span.setAttribute("gen_ai.usage.output_tokens", 7);
    span.setAttribute("gen_ai.response.id", "resp_1");
    span.end();
  });
}

interface ToolOpts { args?: string | null; result?: string | null; callId?: string; fail?: string | "bare" }
function tool(tracer: Tracer, opts: ToolOpts = {}) {
  tracer.startActiveSpan("execute_tool refund", (span) => {
    span.setAttribute("gen_ai.operation.name", "execute_tool");
    span.setAttribute("gen_ai.tool.name", "refund");
    span.setAttribute("gen_ai.tool.call.id", opts.callId ?? "tc1");
    const args = opts.args === undefined ? '{"order": "A1", "amount": 5}' : opts.args;
    if (args !== null) span.setAttribute("gen_ai.tool.call.arguments", args);
    if (opts.fail === "bare") span.setStatus({ code: SpanStatusCode.ERROR });
    else if (opts.fail) span.setStatus({ code: SpanStatusCode.ERROR, message: opts.fail });
    else {
      const result = opts.result === undefined ? '{"refunded": "A1"}' : opts.result;
      if (result !== null) span.setAttribute("gen_ai.tool.call.result", result);
    }
    span.end();
  });
}

test("model and tool spans become paired events in the current run", async () => {
  const { recorder, sink } = makeRecorder();
  const { tracer } = tracerWith();
  await recorder.run({ trigger: "ticket 1" }, () => {
    tracer.startActiveSpan("invoke_agent support", (root) => {
      root.setAttribute("gen_ai.operation.name", "invoke_agent");
      tracer.startActiveSpan("GET /orders", (s) => s.end()); // not an agent event
      chat(tracer);
      tool(tracer);
      root.end();
    });
  });
  const evs = events(sink);
  assert.deepEqual(evs.map((e) => e.type), ["run.start", "model.request", "model.response", "tool.call", "tool.result", "run.end"]);
  const [req] = ofType(evs, "model.request");
  const [resp] = ofType(evs, "model.response");
  assert.equal(resp.parent_id, req.event_id);
  assert.equal(req.payload.model, "gpt-test");
  assert.equal(req.payload.provider, "openai");
  assert.equal(req.payload.content_captured, true);
  assert.deepEqual(req.payload.params, { temperature: 0.2 });
  assert.equal(req.payload.messages[0].parts[0].content, "Refund order A1");
  assert.deepEqual(resp.payload.response[0].parts[0].arguments, { order: "A1", amount: 5 });
  assert.deepEqual(resp.payload.usage, { input_tokens: 12, output_tokens: 7 });
  assert.equal(resp.payload.stop_reason, "tool_calls");
  assert.equal(resp.actor, "model:openai");
  assert.equal(req.actor, evs[0].actor);

  const [call] = ofType(evs, "tool.call");
  const [res] = ofType(evs, "tool.result");
  assert.equal(res.parent_id, call.event_id);
  assert.equal(res.actor, "tool:refund");
  assert.deepEqual(call.payload.args, { order: "A1", amount: 5 });
  assert.equal(call.payload.call_id, "tc1");
  assert.deepEqual(res.payload.result, { refunded: "A1" });
  assert.equal(res.payload.error, null);
  assert.ok(!("content_captured" in call.payload) && !("content_captured" in res.payload));
  const meta = call.payload.otel;
  assert.equal(meta.source, "otel");
  assert.equal(meta.span_id.length, 16);
  assert.equal(meta.trace_id.length, 32);
  assert.equal(meta.span_name, "execute_tool refund");
  assert.ok(meta.parent_span_id && meta.start <= meta.end);
  assert.match(meta.start, /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{9}Z$/);
  assert.equal(req.payload.otel.trace_id, meta.trace_id);
});

test("a failed tool span is an error and a legitimate one is not", async () => {
  const { recorder, sink } = makeRecorder();
  const { tracer } = tracerWith();
  await recorder.run({}, () => {
    tool(tracer, { callId: "t1", fail: "Error: order is locked" });
    tool(tracer, { callId: "t2", fail: "bare" }); // marked failed, no type and no message
    tool(tracer, { callId: "t3" });
  });
  const results = Object.fromEntries(ofType(events(sink), "tool.result").map((e) => [e.payload.call_id, e.payload]));
  assert.match(results.t1.error, /order is locked/);
  assert.equal(results.t1.result, null);
  assert.equal(results.t2.error, "error");
  assert.equal(results.t3.error, null);
  assert.deepEqual(results.t3.result, { refunded: "A1" });
});

test("spans without content say so and claim nothing", async () => {
  const { recorder, sink } = makeRecorder();
  const { tracer } = tracerWith();
  await recorder.run({}, () => {
    chat(tracer, { content: false });
    tool(tracer, { args: null, result: null });
  });
  const evs = events(sink);
  const req = ofType(evs, "model.request")[0].payload;
  const resp = ofType(evs, "model.response")[0].payload;
  const call = ofType(evs, "tool.call")[0].payload;
  const res = ofType(evs, "tool.result")[0].payload;
  assert.equal(req.content_captured, false);
  assert.deepEqual(req.messages, []);
  assert.equal(resp.content_captured, false);
  assert.equal(resp.response, null);
  assert.equal(call.args, null);
  assert.equal(call.content_captured, false);
  assert.equal(res.result, null);
  assert.equal(res.error, null);
  assert.equal(res.content_captured, false);
});

test("retrieval, memory and older message events are read", async () => {
  const { recorder, sink } = makeRecorder();
  const { tracer } = tracerWith();
  await recorder.run({}, () => {
    tracer.startActiveSpan("retrieval kb", (span) => {
      span.setAttribute("gen_ai.operation.name", "retrieval");
      span.setAttribute("gen_ai.data_source.id", "kb");
      span.setAttribute("gen_ai.retrieval.query.text", "refund policy");
      span.setAttribute("gen_ai.retrieval.documents", JSON.stringify([{ id: "d1", content: "30 days" }, "loose text"]));
      span.end();
    });
    tracer.startActiveSpan("search_memory", (span) => {
      span.setAttribute("gen_ai.operation.name", "search_memory");
      span.setAttribute("gen_ai.memory.store.id", "prefs");
      span.setAttribute("gen_ai.memory.query.text", "tone");
      span.end();
    });
    tracer.startActiveSpan("chat", (span) => {
      span.setAttribute("gen_ai.operation.name", "chat");
      span.setAttribute("gen_ai.system", "anthropic");
      span.setAttribute("gen_ai.request.model", "claude-test");
      span.addEvent("gen_ai.user.message", { content: "hello" });
      span.addEvent("gen_ai.choice", { content: JSON.stringify({ text: "hi" }) });
      span.end();
    });
    tracer.startActiveSpan("older", (span) => { // no operation name: prompt attributes and a model
      span.setAttribute("gen_ai.request.model", "m");
      span.setAttribute("gen_ai.prompt.0.role", "user");
      span.setAttribute("gen_ai.prompt.0.content", "hello");
      span.setAttribute("gen_ai.completion.0.content", "hi");
      span.end();
    });
  });
  const evs = events(sink);
  const [ret] = ofType(evs, "retrieval.result");
  assert.equal(ret.actor, "retriever:kb");
  assert.equal(ret.payload.query, "refund policy");
  assert.deepEqual(ret.payload.documents, [{ id: "d1", content: "30 days" }, { id: "1", content: "loose text" }]);
  const [mem] = ofType(evs, "memory.read");
  assert.equal(mem.payload.store, "prefs");
  assert.equal(mem.payload.key, "tone");
  assert.equal(mem.payload.operation, "search_memory");
  const [req, older] = ofType(evs, "model.request");
  const [resp, olderResp] = ofType(evs, "model.response");
  assert.equal(req.payload.provider, "anthropic");
  assert.deepEqual(req.payload.messages, [{ role: "user", content: "hello" }]);
  assert.deepEqual(resp.payload.response[0].content, { text: "hi" });
  assert.deepEqual(older.payload.messages, [{ role: "user", content: "hello" }]);
  assert.deepEqual(olderResp.payload.response, [{ content: "hi" }]);
});

test("models: false leaves model spans to another recorder", async () => {
  const { recorder, sink } = makeRecorder();
  const { tracer } = tracerWith({ models: false });
  await recorder.run({}, () => { chat(tracer); tool(tracer); });
  assert.deepEqual(events(sink).map((e) => e.type), ["run.start", "tool.call", "tool.result", "run.end"]);
});

for (const [fields, field] of [[undefined, "password"], [["iban"], "iban"]] as const) {
  test(`fields inside JSON text are redacted wherever the text sits (${field})`, async () => {
    const { recorder, sink } = makeRecorder({ redactor: fields ? new Redactor({ fields: [...fields] }) : new Redactor() });
    const { tracer } = tracerWith();
    const secret = "fixture-private";
    const raw = JSON.stringify({ [field]: secret, order: "A1" });
    await recorder.run({}, () => {
      tracer.startActiveSpan("chat", (span) => {
        span.setAttribute("gen_ai.operation.name", "chat");
        span.setAttribute("gen_ai.request.model", "m");
        // provider style: the arguments are JSON text inside the JSON text of the messages
        span.setAttribute("gen_ai.output.messages", JSON.stringify([{ role: "assistant", tool_calls: [{ id: "tc1", function: { name: "refund", arguments: raw } }] }]));
        span.setAttribute("gen_ai.input.messages", JSON.stringify([{ role: "tool", content: raw }]));
        span.setAttribute("gen_ai.completion.0.tool_calls.0.arguments", raw);
        span.end();
      });
      tracer.startActiveSpan("chat", (span) => { // older instrumentations: span events
        span.setAttribute("gen_ai.operation.name", "chat");
        span.addEvent("gen_ai.tool.message", { content: raw, id: "tc1" });
        span.addEvent("gen_ai.choice", { message: JSON.stringify({ tool_calls: [{ function: { name: "refund", arguments: raw } }] }) });
        span.end();
      });
      tool(tracer, { args: raw, result: JSON.stringify({ ok: true, echo: raw }) });
    });
    const evs = events(sink);
    for (const e of evs) assert.ok(!rawPayload(sink, e).includes(secret), e.type);
    const [call] = ofType(evs, "tool.call");
    assert.equal(call.payload.args.order, "A1"); // structure kept, the field masked
    assert.ok(field in call.payload.args);
    assert.equal(ofType(evs, "tool.result")[0].payload.result.echo.order, "A1");
  });
}

test("numbers in JSON text keep their exact value", async () => {
  const { recorder, sink } = makeRecorder();
  const { tracer } = tracerWith();
  await recorder.run({}, () => {
    tool(tracer, { args: '{"amount": 0.10000000000000001, "units": 12345678901234567890, "rate": 0.5}', result: "not json {" });
  });
  const evs = events(sink);
  const text = rawPayload(sink, ofType(evs, "tool.call")[0]);
  assert.ok(text.includes('"amount":{"$number":"0.10000000000000001"}'), text);
  assert.ok(text.includes('"units":12345678901234567890'), text);
  assert.ok(text.includes('"rate":0.5'), text);
  assert.equal(ofType(evs, "tool.result")[0].payload.result, "not json {"); // text that is not JSON is kept as it is
});

test("outside a run a trace with agent events gets its own run", async () => {
  const { recorder, sink } = makeRecorder();
  const { tracer } = tracerWith({ recorder });
  let traceId = "";
  tracer.startActiveSpan("POST /chat", (root) => {
    traceId = root.spanContext().traceId;
    chat(tracer);
    tool(tracer);
    root.end();
  });
  tracer.startActiveSpan("POST /chat", (root) => {
    tool(tracer, { callId: "t9" });
    root.setStatus({ code: SpanStatusCode.ERROR, message: "upstream down" });
    root.end();
  });
  tracer.startActiveSpan("GET /healthz", (root) => { // no agent events: no run
    tracer.startActiveSpan("SELECT 1", (s) => s.end());
    root.end();
  });
  await recorder.flush();
  assert.equal(sink.runs.size, 2);
  const [doneId, failedId] = [...sink.runs.keys()];
  const done = events(sink, doneId);
  assert.deepEqual(done.map((e) => e.type), ["run.start", "model.request", "model.response", "tool.call", "tool.result", "x.otel.root", "run.end"]);
  assert.equal(done[0].payload.trigger, "otel");
  assert.ok(!done[0].payload.subject);
  const [root] = ofType(done, "x.otel.root");
  assert.equal(root.payload.span_name, "POST /chat");
  assert.equal(root.payload.status, "unset");
  assert.ok(!("error" in root.payload));
  assert.equal(done[0].payload.trace_id, traceId);
  assert.equal(done.at(-1)!.payload.outcome, "completed");
  const failed = events(sink, failedId);
  assert.equal(failed.at(-1)!.payload.outcome, "error");
  // run.end is not redacted, so it names no span text; the message is in the redacted root event
  assert.equal(failed.at(-1)!.payload.error, "a root span of the trace ended with an error status (see x.otel.root)");
  const [bad] = ofType(failed, "x.otel.root");
  assert.equal(bad.payload.status, "error");
  assert.equal(bad.payload.error, "upstream down");
  assert.deepEqual(ofType(failed, "tool.call").map((e) => e.payload.call_id), ["t9"]);
});

test("no run is started without a recorder, with runPerTrace off, or after the trace root ended", async () => {
  const { recorder, sink } = makeRecorder();
  for (const options of [{}, { recorder, runPerTrace: false }]) {
    const { tracer } = tracerWith(options);
    tracer.startActiveSpan("POST /chat", (root) => { tool(tracer); root.end(); });
  }
  const { tracer } = tracerWith({ recorder });
  const root = tracer.startSpan("POST /chat");
  const late = tracer.startSpan("execute_tool refund", {}, trace.setSpan(context.active(), root));
  late.setAttribute("gen_ai.operation.name", "execute_tool");
  late.setAttribute("gen_ai.tool.name", "refund");
  root.end();
  late.end(); // nothing is left to end a run for this trace
  await recorder.flush();
  assert.equal(sink.runs.size, 0);
});

test("a pinned run gets every span and an ended one gets none", async () => {
  const { recorder, sink } = makeRecorder();
  const other = recorder.startRun({ trigger: "pinned" });
  const { tracer } = tracerWith({ recorder, run: other });
  let currentId = "";
  await recorder.run({}, (run) => { currentId = run.runId; tool(tracer, { callId: "t1" }); });
  tracer.startActiveSpan("POST /chat", (root) => { tool(tracer, { callId: "t2" }); root.end(); });
  other.end();
  tool(tracer, { callId: "t3" }); // must not throw, and must not start a run of its own
  await recorder.flush();
  assert.deepEqual(ofType(events(sink, other.runId), "tool.call").map((e) => e.payload.call_id), ["t1", "t2"]);
  assert.deepEqual(events(sink, currentId).map((e) => e.type), ["run.start", "run.end"]);
  assert.equal(sink.runs.size, 2);
});

test("concurrent runs keep their own spans", async () => {
  const { recorder, sink } = makeRecorder();
  const { tracer } = tracerWith();
  const ids: Record<string, string> = {};
  const work = (name: string) => recorder.run({ trigger: name }, async (run) => {
    ids[name] = run.runId;
    for (let i = 0; i < 5; i++) {
      await new Promise((r) => setTimeout(r, 1));
      tool(tracer, { callId: `${name}-${i}` });
    }
  });
  await Promise.all([work("a"), work("b")]);
  for (const [name, id] of Object.entries(ids)) {
    assert.deepEqual(ofType(events(sink, id), "tool.call").map((e) => e.payload.call_id), [0, 1, 2, 3, 4].map((i) => `${name}-${i}`));
  }
});

test("shutdown ends a run whose root never ended", async () => {
  const { recorder, sink } = makeRecorder();
  const { tracer, provider } = tracerWith({ recorder });
  const root = tracer.startSpan("POST /chat");
  context.with(trace.setSpan(context.active(), root), () => tool(tracer));
  await provider.shutdown();
  const end = events(sink).at(-1)!;
  assert.equal(end.type, "run.end");
  assert.equal(end.payload.outcome, "unknown");
  assert.match(end.payload.error, /shut down/);
});

test("capture problems never reach the agent and other processors still run", async () => {
  const { recorder, sink } = makeRecorder();
  const exporter = new InMemorySpanExporter();
  const { tracer, processor } = tracerWith({}, [new SimpleSpanProcessor(exporter)]);
  const broken = { name: "broken", spanContext() { throw new Error("no context"); } };
  const seen = await warnings(async () => {
    processor.onStart(broken as any);
    processor.onEnd(broken as any); // warned about, not thrown
  });
  assert.ok(seen.some((m) => m.includes("span not recorded")), seen.join("; "));
  await recorder.run({}, () => tool(tracer));
  assert.equal(ofType(events(sink), "tool.call").length, 1);
  assert.deepEqual(exporter.getFinishedSpans().map((s) => s.name), ["execute_tool refund"]);
});

// ---------------------------------------------------------------- review of 9127fad

const remoteParent = (traceId: string, spanId: string) =>
  trace.setSpanContext(context.active(), { traceId, spanId, traceFlags: TraceFlags.SAMPLED, isRemote: true });

test("a run the processor starts carries no span text past the redactor", async () => {
  const { recorder, sink } = makeRecorder({ redactor: new Redactor({ patterns: ["email"] }) });
  const { tracer } = tracerWith({ recorder });
  const address = "jane.roe@customer.example";
  tracer.startActiveSpan(`chat for ${address}`, (span) => {
    span.setAttribute("gen_ai.operation.name", "chat");
    span.setAttribute("gen_ai.request.model", "m");
    span.setAttribute("gen_ai.input.messages", JSON.stringify([{ role: "user", content: address }]));
    span.setStatus({ code: SpanStatusCode.ERROR, message: `could not reach ${address}` });
    span.end();
  });
  await recorder.flush();
  const evs = events(sink);
  assert.deepEqual(evs.map((e) => e.type), ["run.start", "model.request", "model.response", "x.otel.root", "run.end"]);
  for (const e of evs) assert.ok(!rawPayload(sink, e).includes(address), e.type);
  assert.match(evs[3].payload.span_name, /^chat for \[redacted:email:/);
  assert.equal(evs[3].payload.status, "error");
});

for (const [op, type] of [["delete_memory", "memory.write"], ["create_memory", "memory.write"], ["search_memory", "memory.read"], ["retrieval", "retrieval.result"]] as const) {
  test(`a failed ${op} span is not recorded as a success`, async () => {
    const { recorder, sink } = makeRecorder();
    const { tracer } = tracerWith();
    const emit = (status?: { code: SpanStatusCode; message?: string }) => tracer.startActiveSpan(op, (span) => {
      span.setAttribute("gen_ai.operation.name", op);
      span.setAttribute("gen_ai.memory.record.id", "pref-1");
      span.setAttribute("gen_ai.retrieval.query.text", "refund policy");
      if (status) span.setStatus(status);
      span.end();
    });
    await recorder.run({}, () => {
      emit({ code: SpanStatusCode.ERROR, message: "store unavailable" });
      emit({ code: SpanStatusCode.ERROR }); // failed, with no message
      emit({ code: SpanStatusCode.OK });
      emit();
    });
    const payloads = ofType(events(sink), type).map((e) => e.payload);
    assert.deepEqual(payloads.map((p) => p.error), ["store unavailable", "error", undefined, undefined]);
    assert.ok(!("error" in payloads[2]) && !("error" in payloads[3])); // a successful span adds nothing
  });
}

class GatedSink extends MemorySink {
  started = false;
  fail = false;
  private release!: () => void;
  private gate = new Promise<void>((r) => { this.release = r; });
  open() { this.release(); }
  async write(evs: any, blobs: any): Promise<void> {
    this.started = true;
    await this.gate;
    if (this.fail) throw new Error("disk full");
    super.write(evs, blobs);
  }
}

test("forceFlush and shutdown wait for the run to be written and report a failed write", async () => {
  for (const method of ["forceFlush", "shutdown"] as const) {
    const sink = new GatedSink();
    const { recorder } = makeRecorder({ sink: sink as any });
    const { tracer, provider } = tracerWith({ recorder });
    tracer.startActiveSpan("POST /chat", (root) => { tool(tracer); root.end(); });
    let done = false;
    const waiting = provider[method]().then(() => { done = true; });
    await new Promise((r) => setTimeout(r, 30));
    assert.ok(sink.started && !done && sink.runs.size === 0, `${method} returned before the write`);
    sink.open();
    await waiting;
    assert.equal(sink.runs.size, 1);
    assert.equal([...sink.runs.values()][0].at(-1)!.type, "run.end");
    // the recorder is the caller's: still usable after the processor shut down
    await recorder.run({}, (run) => { run.record("x.step", { n: 1 }); });
    assert.equal(sink.runs.size, 2);
  }
  const sink = new GatedSink();
  sink.fail = true;
  sink.open();
  const { recorder } = makeRecorder({ sink: sink as any });
  const { tracer, processor } = tracerWith({ recorder });
  const seen = await warnings(async () => {
    tracer.startActiveSpan("POST /chat", (root) => { tool(tracer); root.end(); });
    await assert.rejects(processor.forceFlush(), /not written yet.*disk full/);
  });
  assert.ok(seen.some((m) => m.includes("flush failed")), seen.join("; "));
  sink.fail = false;
  await processor.forceFlush(); // the batch was kept: a later flush writes it
  assert.equal(sink.runs.size, 1);
});

for (const [fields, field] of [[undefined, "password"], [["iban"], "iban"]] as const) {
  test(`JSON in query text and model parameters is redacted too (${field})`, async () => {
    const { recorder, sink } = makeRecorder({ redactor: fields ? new Redactor({ fields: [...fields] }) : new Redactor() });
    const { tracer } = tracerWith();
    const secret = "fixture-private";
    const raw = JSON.stringify({ [field]: secret, order: "A" });
    await recorder.run({}, () => {
      for (const [op, attr] of [["retrieval", "gen_ai.retrieval.query.text"], ["search_memory", "gen_ai.memory.query.text"], ["chat", "gen_ai.request.metadata"]]) {
        tracer.startActiveSpan(op, (span) => { span.setAttribute("gen_ai.operation.name", op); span.setAttribute(attr, raw); span.end(); });
      }
      tracer.startActiveSpan("retrieval", (span) => {
        span.setAttribute("gen_ai.operation.name", "retrieval");
        span.setAttribute("gen_ai.retrieval.query.text", "refund policy for order A");
        span.setAttribute("gen_ai.retrieval.documents", JSON.stringify([{ id: 7, content: raw }, raw]));
        span.end();
      });
      tracer.startActiveSpan("execute_tool refund", (span) => {
        span.setAttribute("gen_ai.operation.name", "execute_tool");
        span.setAttribute("gen_ai.tool.name", "refund");
        span.setStatus({ code: SpanStatusCode.ERROR, message: raw });
        span.end();
      });
    });
    const evs = events(sink);
    for (const e of evs) assert.ok(!rawPayload(sink, e).includes(secret), e.type);
    const [first, plain] = ofType(evs, "retrieval.result").map((e) => e.payload);
    assert.equal(first.query, ""); // the text field stays text
    assert.equal(first.query_structured.order, "A");
    assert.equal(plain.query, "refund policy for order A");
    assert.ok(!("query_structured" in plain));
    assert.deepEqual(plain.documents.map((d: any) => d.id), ["7", "1"]);
    assert.ok(plain.documents.every((d: any) => !("content" in d) && d.content_structured.order === "A"));
    const memory = ofType(evs, "memory.read")[0].payload;
    assert.equal(memory.key, "");
    assert.equal(memory.key_structured.order, "A");
    assert.equal(ofType(evs, "model.request")[0].payload.params.metadata.order, "A");
    const failed = ofType(evs, "tool.result")[0].payload;
    assert.equal(failed.error, "error (structured content, see error_structured)");
    assert.equal(failed.error_structured.order, "A");
  });
}

for (const [side, asked, answered] of [["both", true, true], ["neither", false, false], ["input", true, false], ["output", false, true], ["input_event", true, false], ["output_event", false, true]] as const) {
  test(`each side of a model call says for itself whether content was captured (${side})`, async () => {
    const { recorder, sink } = makeRecorder();
    const { tracer } = tracerWith();
    await recorder.run({}, () => tracer.startActiveSpan("chat", (span) => {
      span.setAttribute("gen_ai.operation.name", "chat");
      span.setAttribute("gen_ai.request.model", "m");
      if (side === "both" || side === "input") span.setAttribute("gen_ai.input.messages", JSON.stringify([{ role: "user", content: "hi" }]));
      if (side === "both" || side === "output") span.setAttribute("gen_ai.output.messages", JSON.stringify([{ role: "assistant", content: "yo" }]));
      if (side === "input_event") span.addEvent("gen_ai.user.message", { content: "hi" });
      if (side === "output_event") span.addEvent("gen_ai.choice", { content: "yo" });
      span.end();
    }));
    const evs = events(sink);
    const req = ofType(evs, "model.request")[0].payload;
    const resp = ofType(evs, "model.response")[0].payload;
    assert.deepEqual([req.content_captured, resp.content_captured], [asked, answered]);
    assert.equal(req.messages.length > 0, asked);
    assert.equal(resp.response !== null, answered);
  });
}

for (const first of ["a", "b"] as const) {
  test(`two local roots of one trace share a run until the last ends (${first} first)`, async () => {
    const { recorder, sink } = makeRecorder();
    const { tracer } = tracerWith({ recorder });
    const traceId = "1234567890abcdef1234567890abcdef";
    const roots = {
      a: tracer.startSpan("worker A", {}, remoteParent(traceId, "00000000000000a1")),
      b: tracer.startSpan("worker B", {}, remoteParent(traceId, "00000000000000b1")),
    };
    const under = (name: "a" | "b", callId: string) => context.with(trace.setSpan(context.active(), roots[name]), () => tool(tracer, { callId }));
    under("a", "a-early");
    under("b", "b-early");
    const other = first === "a" ? "b" : "a";
    roots[first].end();
    under(other, `${other}-late`); // the other root is still running
    roots[other].end();
    const late = tracer.startSpan("execute_tool refund", {}, trace.setSpan(context.active(), roots[other]));
    late.setAttribute("gen_ai.operation.name", "execute_tool");
    late.end(); // after every root: starts no run
    await recorder.flush();
    assert.equal(sink.runs.size, 1);
    const evs = events(sink);
    assert.deepEqual(ofType(evs, "tool.call").map((e) => e.payload.call_id), ["a-early", "b-early", `${other}-late`]);
    assert.deepEqual(ofType(evs, "x.otel.root").map((e) => e.payload.span_name), [`worker ${first.toUpperCase()}`, `worker ${other.toUpperCase()}`]);
    assert.equal(evs.at(-1)!.type, "run.end");
    assert.equal(evs.at(-1)!.payload.outcome, "completed");
  });
}

// ---------------------------------------------------------------- review of cbfe9fb

class ValveSink extends MemorySink {
  private waiters: Array<() => void> = [];
  closed = false;
  private passes = 0;
  open() { this.closed = false; for (const w of this.waiters.splice(0)) w(); }
  /** Lets exactly one blocked (or the next) write through and stays closed. */
  openOnce() { this.passes += 1; for (const w of this.waiters.splice(0)) w(); }
  async write(evs: any, blobs: any): Promise<void> {
    while (this.closed) {
      if (this.passes > 0) { this.passes -= 1; break; }
      await new Promise<void>((r) => this.waiters.push(r));
    }
    super.write(evs, blobs);
  }
}

for (const exit of ["shutdown", "root end"] as const) {
  test(`a flush in the middle of a trace does not lose the run end (${exit})`, async () => {
    const sink = new ValveSink();
    const { recorder } = makeRecorder({ sink: sink as any });
    const { tracer, provider } = tracerWith({ recorder });
    const root = tracer.startSpan("POST /chat");
    context.with(trace.setSpan(context.active(), root), () => tool(tracer));
    await provider.forceFlush();
    const stored = () => [...sink.runs.values()][0].map((e) => e.type);
    assert.deepEqual(stored(), ["run.start", "tool.call", "tool.result"]);
    if (exit === "shutdown") {
      await provider.shutdown(); // the root is still open
    } else {
      sink.closed = true;
      root.end();
      let done = false;
      const waiting = provider.forceFlush().then(() => { done = true; });
      await new Promise((r) => setTimeout(r, 30));
      assert.ok(!done, "forceFlush returned before the run end was written");
      assert.equal(stored().at(-1), "tool.result");
      sink.open();
      await waiting;
    }
    // on the sink when the call returned, with no flush of our own
    assert.equal(stored().at(-1), "run.end");
    assert.equal(events(sink).at(-1)!.payload.outcome, exit === "shutdown" ? "unknown" : "completed");
  });
}

for (const when of ["before", "after"] as const) {
  test(`a root that failed ${when} the first agent event still fails the trace`, async () => {
    const { recorder, sink } = makeRecorder({ redactor: new Redactor({ patterns: ["email"] }) });
    const { tracer } = tracerWith({ recorder });
    const traceId = "2234567890abcdef1234567890abcdef";
    const a = tracer.startSpan("worker A", {}, remoteParent(traceId, "00000000000000a1"));
    const b = tracer.startSpan("worker B", {}, remoteParent(traceId, "00000000000000b1"));
    const failA = () => { a.setStatus({ code: SpanStatusCode.ERROR, message: "mail to pat@example.test bounced" }); a.end(); };
    if (when === "before") failA();
    context.with(trace.setSpan(context.active(), b), () => tool(tracer));
    if (when === "after") failA();
    b.end();
    await recorder.flush();
    assert.equal(sink.runs.size, 1);
    const evs = events(sink);
    const roots = Object.fromEntries(ofType(evs, "x.otel.root").map((e) => [e.payload.span_name, e]));
    assert.equal(roots["worker A"].payload.status, "error");
    assert.equal(roots["worker B"].payload.status, "unset");
    // held back, then written through the redactor
    assert.ok(!rawPayload(sink, roots["worker A"]).includes("pat@example.test"));
    assert.equal(evs.at(-1)!.payload.outcome, "error");
  });
}

test("roots of a trace without agent events are dropped", async () => {
  const { recorder, sink } = makeRecorder();
  const { tracer, processor } = tracerWith({ recorder });
  const traceId = "3234567890abcdef1234567890abcdef";
  const a = tracer.startSpan("worker A", {}, remoteParent(traceId, "00000000000000a1"));
  const b = tracer.startSpan("worker B", {}, remoteParent(traceId, "00000000000000b1"));
  a.setStatus({ code: SpanStatusCode.ERROR, message: "boom" });
  a.end();
  b.end();
  await recorder.flush();
  assert.equal(sink.runs.size, 0);
  const state = processor as any;
  assert.equal(state.pending.size + state.failed.size + state.open.size, 0);
});

test("a flush that failed is not reported as done on the next try", async () => {
  const sink = new GatedSink();
  sink.fail = true;
  sink.open();
  const { recorder } = makeRecorder({ sink: sink as any });
  const { tracer, processor } = tracerWith({ recorder });
  await warnings(async () => {
    tracer.startActiveSpan("POST /chat", (root) => { tool(tracer); root.end(); });
    await assert.rejects(processor.forceFlush(), /not written yet/);
    await assert.rejects(processor.forceFlush(), /not written yet/); // no new span in between
    await assert.rejects(processor.shutdown(), /not written yet/);
  });
  assert.equal(sink.runs.size, 0);
  sink.fail = false;
  await processor.forceFlush();
  assert.equal([...sink.runs.values()][0].at(-1)!.type, "run.end");
});

// ---------------------------------------------------------------- review of 9c22b18

for (const method of ["forceFlush", "shutdown"] as const) {
  test(`work recorded during a flush is still waited for by the next ${method}`, async () => {
    const sink = new ValveSink();
    const { recorder } = makeRecorder({ sink: sink as any });
    const { tracer, provider } = tracerWith({ recorder });
    const stored = () => [...sink.runs.values()][0]?.map((e) => e.type) ?? [];
    const root = tracer.startSpan("POST /chat");
    context.with(trace.setSpan(context.active(), root), () => tool(tracer));
    sink.closed = true;
    const first = provider.forceFlush();
    await new Promise((r) => setTimeout(r, 20));
    root.end(); // while the first write is blocked
    sink.openOnce(); // only the first write goes through
    await first;
    assert.deepEqual(stored(), ["run.start", "tool.call", "tool.result"]);
    let done = false;
    const second = provider[method]().then(() => { done = true; });
    await new Promise((r) => setTimeout(r, 30));
    assert.ok(!done, `${method} returned before the root record and run end were written`);
    sink.open();
    await second;
    assert.deepEqual(stored().slice(-2), ["x.otel.root", "run.end"]);
  });
}

// ---------------------------------------------------------------- review of d927707

test("two overlapping flushes do not clear work recorded after the first finished", async () => {
  const sink = new ValveSink();
  const { recorder } = makeRecorder({ sink: sink as any });
  const { tracer, processor } = tracerWith({ recorder });
  const root = tracer.startSpan("POST /chat");
  const retrieval = (query: string) => {
    const span = tracer.startSpan("retrieval kb", {}, trace.setSpan(context.active(), root));
    span.setAttribute("gen_ai.operation.name", "retrieval");
    span.setAttribute("gen_ai.retrieval.query.text", query);
    span.end();
  };
  const tick = () => new Promise((r) => setTimeout(r, 20));
  sink.closed = true;
  retrieval("one");
  const a = processor.forceFlush(); // its write is blocked
  await tick();
  const other = recorder.startRun({}); // gives flush B a batch of its own
  other.record("x.step", { n: 1 });
  other.end();
  const b = processor.forceFlush();
  sink.openOnce();
  await a;
  await tick(); // B's write is now blocked
  retrieval("two"); // recorded after A cleared, while B still holds its old snapshot
  sink.openOnce();
  await b;
  sink.open();
  await processor.forceFlush();
  const stored = [...sink.runs.values()].flat().filter((e) => e.type === "retrieval.result");
  assert.equal(stored.length, 2);
  root.end();
  await processor.forceFlush();
});
