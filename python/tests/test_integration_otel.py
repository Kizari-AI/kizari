"""Live OpenTelemetry span processor, driven offline against the real OpenTelemetry SDK.

Spans are written by hand with the GenAI semantic convention attributes, the way an
instrumentation library writes them. Each test checks that the run still verifies and that
what a span does not say is not claimed.
"""

from __future__ import annotations

import json
import threading

import pytest

pytest.importorskip("opentelemetry.sdk.trace")

from opentelemetry import trace as otel_trace  # noqa: E402
from opentelemetry.sdk.trace import TracerProvider  # noqa: E402
from opentelemetry.sdk.trace.export import BatchSpanProcessor, SimpleSpanProcessor  # noqa: E402
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter  # noqa: E402
from opentelemetry.trace import Status, StatusCode  # noqa: E402

import kizari  # noqa: E402
from kizari import LocalSigner, verify_run  # noqa: E402
from kizari.importers.otel import import_otel  # noqa: E402
from kizari.integrations.otel import KizariSpanProcessor  # noqa: E402
from kizari.recorder import MemorySink, Redactor  # noqa: E402

SIGNER = LocalSigner.from_seed(bytes(range(32)))


@pytest.fixture()
def rec():
    r = kizari.init("support-bot", agent_version="1.0.0", signer=SIGNER, sink=MemorySink(), flush_interval=0.02)
    yield r
    r.shutdown()


def tracer_with(processor):
    provider = TracerProvider()
    provider.add_span_processor(processor)
    return provider.get_tracer("test"), provider


def events_of(rec, run_id):
    assert rec.flush(10)
    events = rec.sink.runs[run_id]
    res = verify_run(events, keys=[SIGNER.public_key], payloads=rec.sink.blobs)
    assert res.ok, [str(i) for i in res.issues]
    return [(e, json.loads(rec.sink.blobs[e["payload_hash"]])) for e in events]


def of_type(evs, t):
    return [(e, p) for e, p in evs if e["type"] == t]


def chat(tracer, *, content=True, model="gpt-test"):
    with tracer.start_as_current_span("chat " + model) as span:
        span.set_attribute("gen_ai.operation.name", "chat")
        span.set_attribute("gen_ai.provider.name", "openai")
        span.set_attribute("gen_ai.request.model", model)
        span.set_attribute("gen_ai.request.temperature", 0.2)
        if content:
            span.set_attribute("gen_ai.input.messages", json.dumps(
                [{"role": "user", "parts": [{"type": "text", "content": "Refund order A1"}]}]))
            span.set_attribute("gen_ai.output.messages", json.dumps(
                [{"role": "assistant", "parts": [{"type": "tool_call", "id": "tc1", "name": "refund",
                                                  "arguments": {"order": "A1", "amount": 5}}]}]))
        span.set_attribute("gen_ai.response.finish_reasons", ["tool_calls"])
        span.set_attribute("gen_ai.usage.input_tokens", 12)
        span.set_attribute("gen_ai.usage.output_tokens", 7)
        span.set_attribute("gen_ai.response.id", "resp_1")


def tool(tracer, *, args='{"order": "A1", "amount": 5}', result='{"refunded": "A1"}', call_id="tc1", fail=None,
         name="refund"):
    with tracer.start_as_current_span("execute_tool " + name, record_exception=False,
                                      set_status_on_exception=fail != "bare") as span:
        span.set_attribute("gen_ai.operation.name", "execute_tool")
        span.set_attribute("gen_ai.tool.name", name)
        span.set_attribute("gen_ai.tool.call.id", call_id)
        if args is not None:
            span.set_attribute("gen_ai.tool.call.arguments", args)
        if fail == "bare":
            span.set_status(Status(StatusCode.ERROR))
            return
        if fail:
            raise ValueError(fail)
        if result is not None:
            span.set_attribute("gen_ai.tool.call.result", result)


# ---------------------------------------------------------------- mapping

def test_model_and_tool_spans_become_paired_events_in_the_current_run(rec):
    tracer, _ = tracer_with(KizariSpanProcessor())
    with kizari.run(trigger="ticket 1") as run:
        with tracer.start_as_current_span("invoke_agent support") as root:
            root.set_attribute("gen_ai.operation.name", "invoke_agent")
            with tracer.start_as_current_span("GET /orders"):  # not an agent event
                pass
            chat(tracer)
            tool(tracer)
    evs = events_of(rec, run.run_id)
    assert [e["type"] for e, _ in evs] == ["run.start", "model.request", "model.response", "tool.call",
                                           "tool.result", "run.end"]
    (req_e, req), = of_type(evs, "model.request")
    (resp_e, resp), = of_type(evs, "model.response")
    assert resp_e["parent_id"] == req_e["event_id"]
    assert req["model"] == "gpt-test" and req["provider"] == "openai" and req["content_captured"] is True
    assert req["params"] == {"temperature": 0.2}
    assert req["messages"][0]["parts"][0]["content"] == "Refund order A1"
    assert resp["response"][0]["parts"][0]["arguments"] == {"order": "A1", "amount": 5}
    assert resp["usage"] == {"input_tokens": 12, "output_tokens": 7} and resp["stop_reason"] == "tool_calls"
    assert req_e["actor"] == "agent:support-bot@1.0.0" and resp_e["actor"] == "model:openai"

    (call_e, call), = of_type(evs, "tool.call")
    (res_e, res), = of_type(evs, "tool.result")
    assert res_e["parent_id"] == call_e["event_id"] and res_e["actor"] == "tool:refund"
    assert call["tool"] == "refund" and call["args"] == {"order": "A1", "amount": 5} and call["call_id"] == "tc1"
    assert res["result"] == {"refunded": "A1"} and res["error"] is None
    assert "content_captured" not in call and "content_captured" not in res
    # the span's own ids and times travel with each event
    meta = call["otel"]
    assert meta["source"] == "otel" and len(meta["span_id"]) == 16 and len(meta["trace_id"]) == 32
    assert meta["parent_span_id"] and meta["start"] <= meta["end"] and meta["span_name"] == "execute_tool refund"
    assert req["otel"]["trace_id"] == meta["trace_id"]
    assert "import" not in call and "import" not in req


def test_a_failed_tool_span_is_an_error_and_a_legitimate_one_is_not(rec):
    tracer, _ = tracer_with(KizariSpanProcessor())
    with kizari.run() as run:
        with pytest.raises(ValueError):
            tool(tracer, fail="order is locked", call_id="t1")
        tool(tracer, fail="bare", call_id="t2")  # marked failed, no type and no message
        tool(tracer, call_id="t3")
    results = {p["call_id"]: p for _, p in of_type(events_of(rec, run.run_id), "tool.result")}
    assert "order is locked" in results["t1"]["error"] and results["t1"]["result"] is None
    assert results["t2"]["error"] == "error"
    assert results["t3"]["error"] is None and results["t3"]["result"] == {"refunded": "A1"}


def test_the_importer_also_reads_a_failed_span_without_a_message_as_an_error():
    span = {"traceId": "0" * 31 + "1", "spanId": "0" * 15 + "1", "name": "execute_tool refund",
            "startTimeUnixNano": "1765706400000000000", "endTimeUnixNano": "1765706400100000000",
            "attributes": [{"key": "gen_ai.operation.name", "value": {"stringValue": "execute_tool"}},
                           {"key": "gen_ai.tool.name", "value": {"stringValue": "refund"}}],
            "status": {"code": "STATUS_CODE_ERROR"}}
    run, = import_otel({"resourceSpans": [{"scopeSpans": [{"spans": [span]}]}]})
    payloads = {e["type"]: json.loads(run.blobs[e["payload_hash"]]) for e in run.events}
    assert payloads["tool.result"]["error"] == "error"
    assert "import" in payloads["tool.result"] and "otel" not in payloads["tool.result"]
    ok = dict(span, status={"code": "STATUS_CODE_OK"})
    run, = import_otel({"resourceSpans": [{"scopeSpans": [{"spans": [ok]}]}]})
    payloads = {e["type"]: json.loads(run.blobs[e["payload_hash"]]) for e in run.events}
    assert payloads["tool.result"]["error"] is None


def test_spans_without_content_say_so_and_claim_nothing(rec):
    tracer, _ = tracer_with(KizariSpanProcessor())
    with kizari.run() as run:
        chat(tracer, content=False)
        tool(tracer, args=None, result=None)
    evs = events_of(rec, run.run_id)
    (_, req), = of_type(evs, "model.request")
    (_, resp), = of_type(evs, "model.response")
    (_, call), = of_type(evs, "tool.call")
    (_, res), = of_type(evs, "tool.result")
    assert req["content_captured"] is False and req["messages"] == []
    assert resp["content_captured"] is False and resp["response"] is None
    assert call["args"] is None and call["content_captured"] is False
    assert res["result"] is None and res["error"] is None and res["content_captured"] is False


def test_retrieval_and_memory_spans(rec):
    tracer, _ = tracer_with(KizariSpanProcessor())
    with kizari.run() as run:
        with tracer.start_as_current_span("retrieval kb") as span:
            span.set_attribute("gen_ai.operation.name", "retrieval")
            span.set_attribute("gen_ai.data_source.id", "kb")
            span.set_attribute("gen_ai.retrieval.query.text", "refund policy")
            span.set_attribute("gen_ai.retrieval.documents", json.dumps([{"id": "d1", "content": "30 days"}]))
        with tracer.start_as_current_span("search_memory") as span:
            span.set_attribute("gen_ai.operation.name", "search_memory")
            span.set_attribute("gen_ai.memory.store.id", "prefs")
            span.set_attribute("gen_ai.memory.query.text", "tone")
    evs = events_of(rec, run.run_id)
    (e, p), = of_type(evs, "retrieval.result")
    assert e["actor"] == "retriever:kb" and p["query"] == "refund policy" and p["documents"][0]["id"] == "d1"
    (_, m), = of_type(evs, "memory.read")
    assert m["store"] == "prefs" and m["key"] == "tone" and m["operation"] == "search_memory"


def test_older_message_events_are_read(rec):
    tracer, _ = tracer_with(KizariSpanProcessor())
    with kizari.run() as run:
        with tracer.start_as_current_span("chat") as span:
            span.set_attribute("gen_ai.operation.name", "chat")
            span.set_attribute("gen_ai.system", "anthropic")
            span.set_attribute("gen_ai.request.model", "claude-test")
            span.add_event("gen_ai.user.message", {"content": "hello"})
            span.add_event("gen_ai.choice", {"content": json.dumps({"text": "hi"})})
    evs = events_of(rec, run.run_id)
    (_, req), = of_type(evs, "model.request")
    (_, resp), = of_type(evs, "model.response")
    assert req["provider"] == "anthropic" and req["messages"][0]["content"] == "hello"
    assert resp["response"][0]["content"]["text"] == "hi"


def test_models_false_leaves_model_spans_to_another_recorder(rec):
    tracer, _ = tracer_with(KizariSpanProcessor(models=False))
    with kizari.run() as run:
        chat(tracer)
        tool(tracer)
    assert [e["type"] for e, _ in events_of(rec, run.run_id)] == ["run.start", "tool.call", "tool.result", "run.end"]


# ---------------------------------------------------------------- redaction and exact values

@pytest.mark.parametrize("fields,field", [(None, "password"), (["iban"], "iban")])
def test_fields_inside_json_text_are_redacted_wherever_the_text_sits(fields, field):
    redactor = Redactor() if fields is None else Redactor(fields=fields)
    rec = kizari.init("support-bot", signer=SIGNER, sink=MemorySink(), flush_interval=0.02, redactor=redactor)
    try:
        secret = "fixture-private"
        raw = json.dumps({field: secret, "order": "A1"})
        tracer, _ = tracer_with(KizariSpanProcessor())
        with kizari.run() as run:
            with tracer.start_as_current_span("chat") as span:
                span.set_attribute("gen_ai.operation.name", "chat")
                span.set_attribute("gen_ai.request.model", "m")
                # provider style: the arguments are JSON text inside the JSON text of the messages
                span.set_attribute("gen_ai.output.messages", json.dumps([{"role": "assistant", "tool_calls": [
                    {"id": "tc1", "function": {"name": "refund", "arguments": raw}}]}]))
                span.set_attribute("gen_ai.input.messages", json.dumps([{"role": "tool", "content": raw}]))
                span.set_attribute("gen_ai.completion.0.tool_calls.0.arguments", raw)
            with tracer.start_as_current_span("chat") as span:  # older instrumentations: span events
                span.set_attribute("gen_ai.operation.name", "chat")
                span.add_event("gen_ai.tool.message", {"content": raw, "id": "tc1"})
                span.add_event("gen_ai.choice", {"message": json.dumps({"tool_calls": [
                    {"function": {"name": "refund", "arguments": raw}}]})})
            tool(tracer, args=raw, result=json.dumps({"ok": True, "echo": raw}))
        assert rec.flush(10)
        events = rec.sink.runs[run.run_id]
        assert verify_run(events, keys=[SIGNER.public_key], payloads=rec.sink.blobs).ok
        stored = {f"{e['type']}{i}": rec.sink.blobs[e["payload_hash"]].decode() for i, e in enumerate(events)}
        for name, text in stored.items():
            assert secret not in text, name
        call = next(json.loads(t) for n, t in stored.items() if n.startswith("tool.call"))
        assert call["args"]["order"] == "A1" and field in call["args"]  # structure kept, the field masked
        result = next(json.loads(t) for n, t in stored.items() if n.startswith("tool.result"))
        assert result["result"]["echo"]["order"] == "A1"
    finally:
        rec.shutdown()


def test_numbers_in_json_text_keep_their_exact_value(rec):
    tracer, _ = tracer_with(KizariSpanProcessor())
    with kizari.run() as run:
        tool(tracer, args='{"amount": 0.10000000000000001, "units": 12345678901234567890, "rate": 0.5}',
             result="not json {")
    evs = events_of(rec, run.run_id)
    (_, call), = of_type(evs, "tool.call")
    (_, res), = of_type(evs, "tool.result")
    assert call["args"] == {"amount": {"$number": "0.10000000000000001"}, "units": 12345678901234567890, "rate": 0.5}
    assert res["result"] == "not json {"  # text that is not JSON is kept as it is


# ---------------------------------------------------------------- which run

def test_outside_a_run_a_trace_with_agent_events_gets_its_own_run(rec):
    tracer, _ = tracer_with(KizariSpanProcessor())
    with tracer.start_as_current_span("POST /chat") as root:
        chat(tracer)
        tool(tracer)
        trace_id = f"{root.get_span_context().trace_id:032x}"
    with pytest.raises(RuntimeError):
        with tracer.start_as_current_span("POST /chat"):
            tool(tracer, call_id="t9")
            raise RuntimeError("upstream down")
    with tracer.start_as_current_span("GET /healthz"):  # no agent events: no run
        with tracer.start_as_current_span("SELECT 1"):
            pass
    assert rec.flush(10)
    assert len(rec.sink.runs) == 2
    by_outcome = {}
    for run_id in rec.sink.runs:
        evs = events_of(rec, run_id)
        by_outcome[evs[-1][1]["outcome"]] = evs
    done, failed = by_outcome["completed"], by_outcome["error"]
    assert [e["type"] for e, _ in done] == ["run.start", "model.request", "model.response", "tool.call",
                                            "tool.result", "x.otel.root", "run.end"]
    start = done[0][1]
    assert start["trigger"] == "otel" and start["subject"] == "" and start["trace_id"] == trace_id
    (_, root), = of_type(done, "x.otel.root")
    assert root["span_name"] == "POST /chat" and root["status"] == "unset" and "error" not in root
    # run.end is not redacted, so it names no span text; the message is in the redacted root event
    assert failed[-1][1]["error"] == "a root span of the trace ended with an error status (see x.otel.root)"
    (_, bad), = of_type(failed, "x.otel.root")
    assert bad["status"] == "error" and "upstream down" in bad["error"]
    assert [p["call_id"] for _, p in of_type(failed, "tool.call")] == ["t9"]


def test_run_per_trace_off_records_nothing_outside_a_run(rec):
    tracer, _ = tracer_with(KizariSpanProcessor(run_per_trace=False))
    with tracer.start_as_current_span("POST /chat"):
        tool(tracer)
    assert rec.flush(10)
    assert rec.sink.runs == {}


def test_a_span_that_ends_after_its_trace_root_starts_no_run(rec):
    tracer, _ = tracer_with(KizariSpanProcessor())
    root = tracer.start_span("POST /chat")
    ctx = otel_trace.set_span_in_context(root)
    late = tracer.start_span("execute_tool refund", context=ctx)
    late.set_attribute("gen_ai.operation.name", "execute_tool")
    late.set_attribute("gen_ai.tool.name", "refund")
    root.end()
    late.end()  # nothing is left to end a run for this trace
    assert rec.flush(10)
    assert rec.sink.runs == {}


def test_a_pinned_run_gets_every_span_and_an_ended_one_gets_none(rec):
    other = rec.start_run(trigger="pinned")
    tracer, _ = tracer_with(KizariSpanProcessor(run=other))
    with kizari.run() as current:
        tool(tracer, call_id="t1")
    with tracer.start_as_current_span("POST /chat"):
        tool(tracer, call_id="t2")
    other.end()
    tool(tracer, call_id="t3")  # must not raise, and must not start a run of its own
    assert [p["call_id"] for _, p in of_type(events_of(rec, other.run_id), "tool.call")] == ["t1", "t2"]
    assert [e["type"] for e, _ in events_of(rec, current.run_id)] == ["run.start", "run.end"]
    assert len(rec.sink.runs) == 2


def test_concurrent_runs_keep_their_own_spans(rec):
    tracer, _ = tracer_with(KizariSpanProcessor())
    runs, barrier = {}, threading.Barrier(2)

    def work(name):
        with kizari.run(trigger=name) as run:
            runs[name] = run.run_id
            barrier.wait(5)
            for i in range(5):
                tool(tracer, call_id=f"{name}-{i}")

    threads = [threading.Thread(target=work, args=(n,)) for n in ("a", "b")]
    for t in threads:
        t.start()
    for t in threads:
        t.join(10)
    for name, run_id in runs.items():
        ids = [p["call_id"] for _, p in of_type(events_of(rec, run_id), "tool.call")]
        assert ids == [f"{name}-{i}" for i in range(5)]


def test_shutdown_ends_a_run_whose_root_never_ended(rec):
    processor = KizariSpanProcessor()
    tracer, provider = tracer_with(processor)
    root = tracer.start_span("POST /chat")
    with otel_trace.use_span(root, end_on_exit=False):
        tool(tracer)
    provider.shutdown()
    assert rec.flush(10)
    (run_id,) = rec.sink.runs
    end = events_of(rec, run_id)[-1][1]
    assert end["outcome"] == "unknown" and "shut down" in end["error"]


# ---------------------------------------------------------------- never in the agent's way

def test_capture_problems_never_reach_the_agent_and_other_processors_still_run(rec, caplog):
    exporter = InMemorySpanExporter()
    processor = KizariSpanProcessor()
    provider = TracerProvider()
    provider.add_span_processor(processor)
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    tracer = provider.get_tracer("test")

    class Broken:
        name = "broken"

        def get_span_context(self):
            raise RuntimeError("no context")

    processor.on_start(Broken())
    processor.on_end(Broken())  # logged, not raised
    assert any("span not recorded" in r.message for r in caplog.records)
    with kizari.run() as run:
        tool(tracer)
    assert len(of_type(events_of(rec, run.run_id), "tool.call")) == 1
    assert [s.name for s in exporter.get_finished_spans()] == ["execute_tool refund"]


def test_without_a_recorder_spans_pass_through():
    tracer, _ = tracer_with(KizariSpanProcessor())
    with tracer.start_as_current_span("POST /chat"):
        tool(tracer)


def test_batch_processor_is_not_needed_next_to_it(rec):
    """The processor is added to the provider directly; a batching exporter beside it is unaffected."""
    exporter = InMemorySpanExporter()
    provider = TracerProvider()
    provider.add_span_processor(KizariSpanProcessor())
    batch = BatchSpanProcessor(exporter)
    provider.add_span_processor(batch)
    tracer = provider.get_tracer("test")
    with kizari.run() as run:
        tool(tracer)
    batch.force_flush()
    assert len(exporter.get_finished_spans()) == 1
    assert len(of_type(events_of(rec, run.run_id), "tool.result")) == 1
    provider.shutdown()


# ---------------------------------------------------------------- review of 9127fad

def remote_parent(trace_id: int, span_id: int):
    from opentelemetry.trace import NonRecordingSpan, SpanContext, TraceFlags

    return otel_trace.set_span_in_context(NonRecordingSpan(SpanContext(trace_id, span_id, is_remote=True,
                                                                       trace_flags=TraceFlags(1))))


def test_a_run_the_processor_starts_carries_no_span_text_past_the_redactor():
    rec = kizari.init("support-bot", signer=SIGNER, sink=MemorySink(), flush_interval=0.02,
                      redactor=Redactor(patterns=["email"]))
    try:
        address = "jane.roe@customer.example"
        tracer, _ = tracer_with(KizariSpanProcessor())
        with tracer.start_as_current_span(f"chat for {address}", record_exception=False,
                                          set_status_on_exception=False) as span:
            span.set_attribute("gen_ai.operation.name", "chat")
            span.set_attribute("gen_ai.request.model", "m")
            span.set_attribute("gen_ai.input.messages", json.dumps([{"role": "user", "content": address}]))
            span.set_status(Status(StatusCode.ERROR, f"could not reach {address}"))
        assert rec.flush(10)
        (run_id,) = rec.sink.runs
        events = rec.sink.runs[run_id]
        assert verify_run(events, keys=[SIGNER.public_key], payloads=rec.sink.blobs).ok
        assert [e["type"] for e in events] == ["run.start", "model.request", "model.response", "x.otel.root", "run.end"]
        for e in events:
            assert address not in rec.sink.blobs[e["payload_hash"]].decode(), e["type"]
        root = json.loads(rec.sink.blobs[events[3]["payload_hash"]])
        assert root["span_name"].startswith("chat for [redacted:email:") and root["status"] == "error"
    finally:
        rec.shutdown()


OPS = [("delete_memory", "memory.write"), ("create_memory", "memory.write"), ("search_memory", "memory.read"),
       ("retrieval", "retrieval.result")]


@pytest.mark.parametrize("op,event_type", OPS)
def test_a_failed_memory_or_retrieval_span_is_not_recorded_as_a_success(rec, op, event_type):
    tracer, _ = tracer_with(KizariSpanProcessor())

    def emit(status):
        with tracer.start_as_current_span(op) as span:
            span.set_attribute("gen_ai.operation.name", op)
            span.set_attribute("gen_ai.memory.record.id", "pref-1")
            span.set_attribute("gen_ai.retrieval.query.text", "refund policy")
            if status is not None:
                span.set_status(status)

    with kizari.run() as run:
        emit(Status(StatusCode.ERROR, "store unavailable"))
        emit(Status(StatusCode.ERROR))  # failed, with no message
        emit(Status(StatusCode.OK))
        emit(None)
    payloads = [p for _, p in of_type(events_of(rec, run.run_id), event_type)]
    assert [p.get("error") for p in payloads] == ["store unavailable", "error", None, None]
    assert "error" not in payloads[2] and "error" not in payloads[3]  # a successful span adds nothing


@pytest.mark.parametrize("op,event_type", OPS)
def test_the_importer_reads_failed_memory_and_retrieval_spans_the_same_way(op, event_type):
    def span(status):
        return {"traceId": "0" * 31 + "1", "spanId": "0" * 15 + "1", "name": op,
                "startTimeUnixNano": "1765706400000000000", "endTimeUnixNano": "1765706400100000000",
                "attributes": [{"key": "gen_ai.operation.name", "value": {"stringValue": op}},
                               {"key": "gen_ai.memory.record.id", "value": {"stringValue": "pref-1"}}],
                "status": status}

    def payload(status):
        run, = import_otel({"resourceSpans": [{"scopeSpans": [{"spans": [span(status)]}]}]})
        return next(json.loads(run.blobs[e["payload_hash"]]) for e in run.events if e["type"] == event_type)

    assert payload({"code": "STATUS_CODE_ERROR", "message": "store unavailable"})["error"] == "store unavailable"
    assert payload({"code": 2})["error"] == "error"
    assert "error" not in payload({"code": "STATUS_CODE_OK"}) and "error" not in payload({})


class GatedSink(MemorySink):
    """A sink whose writes wait until the gate opens."""

    def __init__(self):
        super().__init__()
        self.gate = threading.Event()
        self.started = threading.Event()

    def write(self, events, blobs):
        self.started.set()
        self.gate.wait(10)
        super().write(events, blobs)


def test_force_flush_and_shutdown_wait_for_the_run_to_be_written():
    sink = GatedSink()
    rec = kizari.init("support-bot", signer=SIGNER, sink=sink, flush_interval=0.02)
    try:
        processor = KizariSpanProcessor()
        tracer, provider = tracer_with(processor)
        with tracer.start_as_current_span("POST /chat"):
            tool(tracer)
        assert sink.started.wait(5)
        assert provider.force_flush(200) is False and sink.runs == {}  # blocked: reported, not claimed
        with tracer.start_as_current_span("POST /chat"):
            tool(tracer)
        threading.Timer(0.2, sink.gate.set).start()
        assert provider.force_flush(5000) is True
        assert len(sink.runs) == 2 and all(evs[-1]["type"] == "run.end" for evs in sink.runs.values())
        with tracer.start_as_current_span("POST /chat"):
            tool(tracer)
        provider.shutdown()
        assert len(sink.runs) == 3  # written before shutdown returned
        with kizari.run() as run:  # the caller's recorder is still open
            run.record("x.step", {"n": 1})
        assert rec.flush(10) and len(sink.runs) == 4
    finally:
        sink.gate.set()
        rec.shutdown()


@pytest.mark.parametrize("fields,field", [(None, "password"), (["iban"], "iban")])
def test_json_in_query_text_and_model_parameters_is_redacted_too(fields, field):
    redactor = Redactor() if fields is None else Redactor(fields=fields)
    rec = kizari.init("support-bot", signer=SIGNER, sink=MemorySink(), flush_interval=0.02, redactor=redactor)
    try:
        secret = "fixture-private"
        raw = json.dumps({field: secret, "order": "A"})
        tracer, _ = tracer_with(KizariSpanProcessor())
        with kizari.run() as run:
            for op, attr in (("retrieval", "gen_ai.retrieval.query.text"), ("search_memory", "gen_ai.memory.query.text"),
                             ("chat", "gen_ai.request.metadata")):
                with tracer.start_as_current_span(op) as span:
                    span.set_attribute("gen_ai.operation.name", op)
                    span.set_attribute(attr, raw)
            with tracer.start_as_current_span("retrieval") as span:
                span.set_attribute("gen_ai.operation.name", "retrieval")
                span.set_attribute("gen_ai.retrieval.query.text", "refund policy for order A")
                span.set_attribute("gen_ai.retrieval.documents", json.dumps([{"id": 7, "content": raw}, raw]))
            with tracer.start_as_current_span("execute_tool refund", record_exception=False,
                                              set_status_on_exception=False) as span:
                span.set_attribute("gen_ai.operation.name", "execute_tool")
                span.set_attribute("gen_ai.tool.name", "refund")
                span.set_status(Status(StatusCode.ERROR, raw))
        assert rec.flush(10)
        events = rec.sink.runs[run.run_id]
        assert verify_run(events, keys=[SIGNER.public_key], payloads=rec.sink.blobs).ok
        for e in events:
            assert secret not in rec.sink.blobs[e["payload_hash"]].decode(), e["type"]
        payloads = [(e["type"], json.loads(rec.sink.blobs[e["payload_hash"]])) for e in events]
        first, plain = [p for t, p in payloads if t == "retrieval.result"]
        assert first["query"] == "" and first["query_structured"]["order"] == "A"  # text field stays text
        assert plain["query"] == "refund policy for order A" and "query_structured" not in plain
        assert [d["id"] for d in plain["documents"]] == ["7", "1"]
        assert all("content" not in d and d["content_structured"]["order"] == "A" for d in plain["documents"])
        memory = next(p for t, p in payloads if t == "memory.read")
        assert memory["key"] == "" and memory["key_structured"]["order"] == "A"
        request = next(p for t, p in payloads if t == "model.request")
        assert request["params"]["metadata"]["order"] == "A"
        failed = next(p for t, p in payloads if t == "tool.result")
        assert failed["error"] == "error (structured content, see error_structured)"
        assert failed["error_structured"]["order"] == "A"
    finally:
        rec.shutdown()


@pytest.mark.parametrize("side,asked,answered", [("both", True, True), ("neither", False, False),
                                                 ("input", True, False), ("output", False, True),
                                                 ("input_event", True, False), ("output_event", False, True)])
def test_each_side_of_a_model_call_says_for_itself_whether_content_was_captured(rec, side, asked, answered):
    tracer, _ = tracer_with(KizariSpanProcessor())
    with kizari.run() as run:
        with tracer.start_as_current_span("chat") as span:
            span.set_attribute("gen_ai.operation.name", "chat")
            span.set_attribute("gen_ai.request.model", "m")
            if side in ("both", "input"):
                span.set_attribute("gen_ai.input.messages", json.dumps([{"role": "user", "content": "hi"}]))
            if side in ("both", "output"):
                span.set_attribute("gen_ai.output.messages", json.dumps([{"role": "assistant", "content": "yo"}]))
            if side == "input_event":
                span.add_event("gen_ai.user.message", {"content": "hi"})
            if side == "output_event":
                span.add_event("gen_ai.choice", {"content": "yo"})
    evs = events_of(rec, run.run_id)
    (_, req), = of_type(evs, "model.request")
    (_, resp), = of_type(evs, "model.response")
    assert (req["content_captured"], resp["content_captured"]) == (asked, answered)
    assert (req["messages"] != []) is asked and (resp["response"] is not None) is answered


@pytest.mark.parametrize("first", ["a", "b"])
def test_two_local_roots_of_one_trace_share_a_run_until_the_last_ends(rec, first):
    tracer, _ = tracer_with(KizariSpanProcessor())
    trace_id = 0x1234567890abcdef1234567890abcdef
    roots = {"a": tracer.start_span("worker A", context=remote_parent(trace_id, 0xa1)),
             "b": tracer.start_span("worker B", context=remote_parent(trace_id, 0xb1))}
    for name, root in roots.items():
        with otel_trace.use_span(root, end_on_exit=False):
            tool(tracer, call_id=f"{name}-early")
    other = "b" if first == "a" else "a"
    roots[first].end()
    with otel_trace.use_span(roots[other], end_on_exit=False):
        tool(tracer, call_id=f"{other}-late")  # the other root is still running
    roots[other].end()
    late = tracer.start_span("execute_tool refund", context=otel_trace.set_span_in_context(roots[other]))
    late.set_attribute("gen_ai.operation.name", "execute_tool")
    late.end()  # after every root: starts no run
    assert rec.flush(10)
    (run_id,) = rec.sink.runs
    evs = events_of(rec, run_id)
    assert [p["call_id"] for _, p in of_type(evs, "tool.call")] == ["a-early", "b-early", f"{other}-late"]
    assert [p["span_name"] for _, p in of_type(evs, "x.otel.root")] == [f"worker {first.upper()}", f"worker {other.upper()}"]
    assert evs[-1][0]["type"] == "run.end" and evs[-1][1]["outcome"] == "completed"


# ---------------------------------------------------------------- review of cbfe9fb

@pytest.mark.parametrize("exit_path", ["shutdown", "root_end"])
def test_a_flush_in_the_middle_of_a_trace_does_not_lose_the_run_end(exit_path):
    sink = GatedSink()
    sink.gate.set()
    rec = kizari.init("support-bot", signer=SIGNER, sink=sink, flush_interval=3600)
    try:
        tracer, provider = tracer_with(KizariSpanProcessor())
        root = tracer.start_span("POST /chat")
        with otel_trace.use_span(root, end_on_exit=False):
            tool(tracer)
        assert provider.force_flush(5000) is True
        (run_id,) = sink.runs
        assert [e["type"] for e in sink.runs[run_id]] == ["run.start", "tool.call", "tool.result"]
        if exit_path == "shutdown":
            provider.shutdown()  # the root is still open
            outcome = "unknown"
        else:
            root.end()
            sink.gate.clear()
            assert provider.force_flush(200) is False  # the root record and run.end are not written yet
            assert sink.runs[run_id][-1]["type"] == "tool.result"
            sink.gate.set()
            assert provider.force_flush(5000) is True
            outcome = "completed"
        last = sink.runs[run_id][-1]  # on the sink when the call returned, with no flush of our own
        assert last["type"] == "run.end" and json.loads(sink.blobs[last["payload_hash"]])["outcome"] == outcome
    finally:
        sink.gate.set()
        rec.shutdown()


@pytest.mark.parametrize("a_ends", ["before_the_first_event", "after_the_first_event"])
def test_a_root_that_failed_before_the_run_began_still_fails_the_trace(a_ends):
    rec = kizari.init("support-bot", signer=SIGNER, sink=MemorySink(), flush_interval=0.02,
                      redactor=Redactor(patterns=["email"]))
    try:
        _failed_root_case(rec, a_ends)
    finally:
        rec.shutdown()


def _failed_root_case(rec, a_ends):
    tracer, _ = tracer_with(KizariSpanProcessor())
    trace_id = 0x2234567890abcdef1234567890abcdef
    a = tracer.start_span("worker A", context=remote_parent(trace_id, 0xa1))
    b = tracer.start_span("worker B", context=remote_parent(trace_id, 0xb1))

    def fail_a():
        a.set_status(Status(StatusCode.ERROR, "mail to pat@example.test bounced"))
        a.end()

    if a_ends == "before_the_first_event":
        fail_a()
    with otel_trace.use_span(b, end_on_exit=False):
        tool(tracer)
    if a_ends == "after_the_first_event":
        fail_a()
    b.end()
    assert rec.flush(10)
    (run_id,) = rec.sink.runs
    evs = events_of(rec, run_id)
    roots = {p["span_name"]: p for _, p in of_type(evs, "x.otel.root")}
    assert roots["worker A"]["status"] == "error" and roots["worker B"]["status"] == "unset"
    assert "pat@example.test" not in json.dumps(roots)  # held back, then written through the redactor
    assert evs[-1][1]["outcome"] == "error"


def test_roots_of_a_trace_without_agent_events_are_dropped(rec):
    processor = KizariSpanProcessor()
    tracer, _ = tracer_with(processor)
    trace_id = 0x3234567890abcdef1234567890abcdef
    a = tracer.start_span("worker A", context=remote_parent(trace_id, 0xa1))
    b = tracer.start_span("worker B", context=remote_parent(trace_id, 0xb1))
    a.set_status(Status(StatusCode.ERROR, "boom"))
    a.end()
    b.end()
    assert rec.flush(10) and rec.sink.runs == {}
    assert not processor._pending and not processor._failed and not processor._open


def test_a_flush_that_timed_out_is_not_reported_as_done_on_the_next_try():
    sink = GatedSink()
    rec = kizari.init("support-bot", signer=SIGNER, sink=sink, flush_interval=3600)
    try:
        tracer, provider = tracer_with(KizariSpanProcessor())
        with tracer.start_as_current_span("execute_tool refund") as span:
            span.set_attribute("gen_ai.operation.name", "execute_tool")
            span.set_attribute("gen_ai.tool.name", "refund")
        assert provider.force_flush(200) is False
        assert provider.force_flush(200) is False and sink.runs == {}  # still blocked, nothing new recorded
        sink.gate.set()
        assert provider.force_flush(5000) is True
        (events,) = sink.runs.values()
        assert events[-1]["type"] == "run.end"
    finally:
        sink.gate.set()
        rec.shutdown()


# ---------------------------------------------------------------- review of 9c22b18

def _tool_root(tracer):
    with tracer.start_as_current_span("execute_tool refund") as span:
        span.set_attribute("gen_ai.operation.name", "execute_tool")
        span.set_attribute("gen_ai.tool.name", "refund")


@pytest.mark.parametrize("second", ["force_flush", "shutdown"])
def test_a_second_caller_does_not_skip_a_write_another_flush_is_waiting_on(second, monkeypatch):
    import kizari.integrations.otel as mod

    sink = GatedSink()
    rec = kizari.init("support-bot", signer=SIGNER, sink=sink, flush_interval=3600)
    try:
        processor = KizariSpanProcessor()
        tracer, _ = tracer_with(processor)
        _tool_root(tracer)
        first = []
        waiter = threading.Thread(target=lambda: first.append(processor.force_flush(8000)))
        waiter.start()
        assert sink.started.wait(5)  # the first caller is now waiting on Recorder.flush
        if second == "force_flush":
            assert processor.force_flush(40) is False and sink.runs == {}
        else:
            monkeypatch.setattr(mod, "SHUTDOWN_WAIT", 0.2)
            returned = threading.Event()
            closer = threading.Thread(target=lambda: (processor.shutdown(), returned.set()))
            closer.start()
            assert not returned.wait(0.05) and sink.runs == {}  # still waiting for the write
        sink.gate.set()
        waiter.join(10)
        assert first == [True] and len(sink.runs) == 1
        assert processor.force_flush(1000) is True
    finally:
        sink.gate.set()
        rec.shutdown()


def test_one_timeout_covers_the_whole_flush_and_no_budget_returns_at_once():
    import time

    sinks = [GatedSink(), GatedSink()]
    recs = [kizari.Recorder(agent_id="support-bot", signer=SIGNER, sink=s, flush_interval=3600) for s in sinks]
    try:
        processor = KizariSpanProcessor()
        tracer, _ = tracer_with(processor)
        for r in recs:
            with r.run():
                _tool_root(tracer)
        t0 = time.monotonic()
        assert processor.force_flush(500) is False
        assert time.monotonic() - t0 < 0.9  # one budget for the call, not one per recorder
        t0 = time.monotonic()
        assert processor.force_flush(0) is False  # work is pending and there is no time to wait
        assert time.monotonic() - t0 < 0.3
        for s in sinks:
            s.gate.set()
        assert processor.force_flush(5000) is True and all(len(s.runs) == 1 for s in sinks)
        assert processor.force_flush(0) is True  # nothing pending
    finally:
        for s in sinks:
            s.gate.set()
        for r in recs:
            r.shutdown()


# ---------------------------------------------------------------- review of d927707

def _retrieval(tracer, parent, query):
    span = tracer.start_span("retrieval kb", context=otel_trace.set_span_in_context(parent))
    span.set_attribute("gen_ai.operation.name", "retrieval")
    span.set_attribute("gen_ai.retrieval.query.text", query)
    span.end()


def _stored_types(sink):
    return sorted(e["type"] for evs in sink.runs.values() for e in evs)


def test_a_flush_while_an_event_is_being_encoded_does_not_hide_it_from_the_next_flush():
    encoding, go = threading.Event(), threading.Event()

    def slow(event_type, value):
        if event_type == "retrieval.result":
            encoding.set()
            go.wait(10)
        return value

    rec = kizari.init("support-bot", signer=SIGNER, sink=MemorySink(), flush_interval=3600,
                      redactor=Redactor(hooks=[slow]))
    try:
        processor = KizariSpanProcessor()
        tracer, _ = tracer_with(processor)
        root = tracer.start_span("POST /chat")
        worker = threading.Thread(target=_retrieval, args=(tracer, root, "q"))
        worker.start()
        assert encoding.wait(5)
        assert processor.force_flush(500) is True  # run.start is written; the event is not queued yet
        go.set()
        worker.join(10)
        assert processor.force_flush(500) is True
        assert _stored_types(rec.sink) == ["retrieval.result", "run.start"]
        root.end()
    finally:
        go.set()
        rec.shutdown()


class StepSink(MemorySink):
    """A sink whose every write waits for its own permit."""

    def __init__(self):
        super().__init__()
        self.permits = threading.Semaphore(0)
        self.entered = threading.Semaphore(0)

    def write(self, events, blobs):
        self.entered.release()
        self.permits.acquire(timeout=10)
        super().write(events, blobs)


def test_two_overlapping_flushes_do_not_clear_work_recorded_after_the_first_finished():
    sink = StepSink()
    rec = kizari.init("support-bot", signer=SIGNER, sink=sink, flush_interval=3600)
    try:
        processor = KizariSpanProcessor()
        tracer, _ = tracer_with(processor)
        root = tracer.start_span("POST /chat")
        _retrieval(tracer, root, "one")
        results = {}
        a = threading.Thread(target=lambda: results.update(a=processor.force_flush(8000)))
        a.start()
        assert sink.entered.acquire(timeout=5)  # A's write is blocked
        other = rec.start_run()  # gives flush B a batch of its own
        other.record("x.step", {"n": 1})
        other.end()
        b = threading.Thread(target=lambda: results.update(b=processor.force_flush(8000)))
        b.start()
        import time
        time.sleep(0.1)  # B has taken its snapshot and waits behind A
        sink.permits.release()
        a.join(10)
        assert sink.entered.acquire(timeout=5)  # B's write is blocked
        _retrieval(tracer, root, "two")  # recorded after A cleared, while B still holds its old snapshot
        sink.permits.release()
        b.join(10)
        assert results == {"a": True, "b": True}
        for _ in range(4):
            sink.permits.release()
        assert processor.force_flush(2000) is True
        assert _stored_types(sink).count("retrieval.result") == 2
        root.end()
    finally:
        for _ in range(10):
            sink.permits.release()
        rec.shutdown()


# ---------------------------------------------------------------- review of 11c9206

def _two_roots(paused_on):
    """A recorder whose redactor pauses on the x.otel.root of one span, and two open roots of one trace."""
    reached, go = threading.Event(), threading.Event()

    def slow(event_type, value):
        if event_type == "x.otel.root" and value.get("span_name") == paused_on:
            reached.set()
            go.wait(10)
        return value

    rec = kizari.init("support-bot", signer=SIGNER, sink=MemorySink(), flush_interval=3600,
                      redactor=Redactor(hooks=[slow]))
    tracer, _ = tracer_with(KizariSpanProcessor())
    trace_id = 0x4234567890abcdef1234567890abcdef
    a = tracer.start_span("worker A", context=remote_parent(trace_id, 0xa1))
    b = tracer.start_span("worker B", context=remote_parent(trace_id, 0xb1))
    return rec, tracer, a, b, reached, go


def _assert_both_roots_then_one_error_end(rec):
    assert rec.flush(10)
    (run_id,) = rec.sink.runs
    evs = events_of(rec, run_id)
    assert {p["span_name"]: p["status"] for _, p in of_type(evs, "x.otel.root")} == {"worker A": "error", "worker B": "unset"}
    assert [e["type"] for e, _ in evs].count("run.end") == 1
    assert evs[-1][0]["type"] == "run.end" and evs[-1][1]["outcome"] == "error"
    return evs


def test_a_root_that_ends_while_another_is_still_being_recorded_does_not_close_the_run_under_it():
    rec, tracer, a, b, reached, go = _two_roots("worker A")
    try:
        with otel_trace.use_span(b, end_on_exit=False):
            tool(tracer)  # the run exists

        def fail_a():
            a.set_status(Status(StatusCode.ERROR, "boom"))
            a.end()

        ta = threading.Thread(target=fail_a)
        ta.start()
        assert reached.wait(5)  # A's root record is in the redactor
        tb = threading.Thread(target=b.end)
        tb.start()
        tb.join(0.3)
        go.set()
        ta.join(10)
        tb.join(10)
        _assert_both_roots_then_one_error_end(rec)
    finally:
        go.set()
        rec.shutdown()


def test_a_held_back_root_summary_is_written_before_a_concurrent_last_root_closes_the_run():
    rec, tracer, a, b, reached, go = _two_roots("worker A")
    try:
        a.set_status(Status(StatusCode.ERROR, "boom"))
        a.end()  # no run yet: the summary is held back

        def tool_under_b():
            with otel_trace.use_span(b, end_on_exit=False):
                tool(tracer)

        child = threading.Thread(target=tool_under_b)
        child.start()
        assert reached.wait(5)  # the run began and A's summary is in the redactor
        tb = threading.Thread(target=b.end)
        tb.start()
        tb.join(0.3)
        go.set()
        child.join(10)
        tb.join(10)
        evs = _assert_both_roots_then_one_error_end(rec)
        assert len(of_type(evs, "tool.call")) == 1 and len(of_type(evs, "tool.result")) == 1
    finally:
        go.set()
        rec.shutdown()


# ---------------------------------------------------------------- review of 8f4d134

@pytest.mark.parametrize("earlier_event", [False, True])
def test_a_root_ending_while_a_child_is_being_recorded_waits_for_the_childs_events(earlier_event):
    reached, go = threading.Event(), threading.Event()

    def slow(event_type, value):
        if event_type == "tool.result":
            reached.set()
            go.wait(10)
        return value

    rec = kizari.init("support-bot", signer=SIGNER, sink=MemorySink(), flush_interval=3600,
                      redactor=Redactor(hooks=[slow]))
    try:
        tracer, _ = tracer_with(KizariSpanProcessor())
        root = tracer.start_span("POST /chat")
        if earlier_event:
            _retrieval(tracer, root, "q")  # the run already exists

        def failing_tool():
            with otel_trace.use_span(root, end_on_exit=False), pytest.raises(ValueError):
                tool(tracer, fail="card declined")

        child = threading.Thread(target=failing_tool)
        child.start()
        assert reached.wait(5)  # tool.call is queued, tool.result is in the redactor
        ender = threading.Thread(target=root.end)
        ender.start()
        ender.join(0.3)
        _retrieval(tracer, root, "late")  # every real root is over: not admitted, whoever still writes
        go.set()
        child.join(10)
        ender.join(10)
        assert rec.flush(10)
        (run_id,) = rec.sink.runs
        evs = events_of(rec, run_id)
        expected = ["run.start"] + (["retrieval.result"] if earlier_event else []) + ["tool.call"]
        assert [e["type"] for e, _ in evs][:len(expected)] == expected
        assert sorted(e["type"] for e, _ in evs[len(expected):-1]) == ["tool.result", "x.otel.root"]
        (_, result), = of_type(evs, "tool.result")
        assert result["error"] == "ValueError: card declined"
        assert evs[-1][0]["type"] == "run.end"
        assert [p["query"] for _, p in of_type(evs, "retrieval.result")] == (["q"] if earlier_event else [])
    finally:
        go.set()
        rec.shutdown()
