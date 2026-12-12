"""F5 recorder SDK tests. Model clients are the real OpenAI and Anthropic
SDKs with an httpx mock transport, so wrappers see genuine SDK objects."""

from __future__ import annotations

import asyncio
import json
import os
import random as stdlib_random
import statistics
import tempfile
import threading
import time
import uuid as stdlib_uuid
from pathlib import Path

import pytest

import kizari
from kizari import LocalSigner, verify_run
from kizari.cli import main as cli_main
from kizari.recorder import (
    FileSink,
    MemorySink,
    Recorder,
    RecorderUnavailable,
    Redactor,
    check_disclosure,
    nondet,
    record_approval,
    record_retrieval,
    record_tool,
    wrap,
)

httpx = pytest.importorskip("httpx")
openai = pytest.importorskip("openai")
anthropic = pytest.importorskip("anthropic")

SIGNER = LocalSigner.from_seed(bytes(range(32)))

OPENAI_COMPLETION = {
    "id": "chatcmpl-1", "object": "chat.completion", "created": 1765706400, "model": "gpt-test",
    "choices": [{"index": 0, "finish_reason": "tool_calls", "message": {
        "role": "assistant", "content": None, "tool_calls": [{
            "id": "call_1", "type": "function",
            "function": {"name": "lookup_order", "arguments": "{\"order_id\": \"A1042\"}"}}]}}],
    "usage": {"prompt_tokens": 50, "completion_tokens": 10, "total_tokens": 60},
}
ANTHROPIC_MESSAGE = {
    "id": "msg_1", "type": "message", "role": "assistant", "model": "claude-test",
    "content": [{"type": "text", "text": "Outside the window."}], "stop_reason": "end_turn",
    "stop_sequence": None, "usage": {"input_tokens": 40, "output_tokens": 6},
}


def _sse(events: list[tuple[str | None, dict | str]]) -> bytes:
    out = []
    for name, data in events:
        if name:
            out.append(f"event: {name}")
        out.append("data: " + (data if isinstance(data, str) else json.dumps(data)))
        out.append("")
    return ("\n".join(out) + "\n").encode()


def _handler(request, httpx=httpx):
    body = json.loads(request.content or b"{}")
    if request.url.path.endswith("/chat/completions"):
        if body.get("stream"):
            chunks = [
                {"id": "c1", "object": "chat.completion.chunk", "created": 1, "model": "gpt-test",
                 "choices": [{"index": 0, "delta": {"role": "assistant", "content": "Hel"}, "finish_reason": None}]},
                {"id": "c1", "object": "chat.completion.chunk", "created": 1, "model": "gpt-test",
                 "choices": [{"index": 0, "delta": {"content": "lo"}, "finish_reason": "stop"}]},
            ]
            return httpx.Response(200, content=_sse([(None, c) for c in chunks] + [(None, "[DONE]")]),
                                  headers={"content-type": "text/event-stream"})
        if body.get("model") == "boom":
            return httpx.Response(400, json={"error": {"message": "bad model", "type": "invalid_request_error"}})
        return httpx.Response(200, json=OPENAI_COMPLETION)
    if request.url.path.endswith("/messages"):
        if body.get("stream"):
            msg = dict(ANTHROPIC_MESSAGE, content=[], stop_reason=None)
            evs = [
                ("message_start", {"type": "message_start", "message": msg}),
                ("content_block_start", {"type": "content_block_start", "index": 0,
                                         "content_block": {"type": "text", "text": ""}}),
                ("content_block_delta", {"type": "content_block_delta", "index": 0,
                                         "delta": {"type": "text_delta", "text": "Hi"}}),
                ("content_block_stop", {"type": "content_block_stop", "index": 0}),
                ("message_delta", {"type": "message_delta", "delta": {"stop_reason": "end_turn"},
                                   "usage": {"output_tokens": 1}}),
                ("message_stop", {"type": "message_stop"}),
            ]
            return httpx.Response(200, content=_sse(evs), headers={"content-type": "text/event-stream"})
        return httpx.Response(200, json=ANTHROPIC_MESSAGE)
    return httpx.Response(404)


def _http_modules():
    mods = [httpx]
    try:
        import httpx2  # newer SDK releases moved to httpx2

        mods.append(httpx2)
    except ImportError:
        pass
    return mods


def _make(factory, base_url, is_async=False):
    """Build a real SDK client on a mock transport, with whichever httpx it uses."""
    last = None
    for mod in _http_modules():
        transport = mod.MockTransport(lambda req, m=mod: _handler(req, m))
        http = mod.AsyncClient(transport=transport) if is_async else mod.Client(transport=transport)
        try:
            return factory(api_key="test", base_url=base_url, http_client=http, max_retries=0)
        except TypeError as exc:
            last = exc
    raise last


def openai_client():
    return _make(openai.OpenAI, "http://test/v1")


def anthropic_client():
    return _make(anthropic.Anthropic, "http://test")


def async_openai_client():
    return _make(openai.AsyncOpenAI, "http://test/v1", is_async=True)


def async_anthropic_client():
    return _make(anthropic.AsyncAnthropic, "http://test", is_async=True)


@pytest.fixture()
def rec():
    sink = MemorySink()
    r = kizari.init("refund-bot", agent_version="0.2.0", signer=SIGNER, sink=sink, flush_interval=0.05)
    yield r
    r.shutdown()


def finished(rec, run):
    assert rec.flush(10)
    events = rec.sink.runs[run.run_id]
    res = verify_run(events, keys=[SIGNER.public_key], payloads=rec.sink.blobs)
    assert res.ok, [str(i) for i in res.issues]
    assert res.head_hash == run.head_hash
    return events


def payload(rec, ev):
    return json.loads(rec.sink.blobs[ev["payload_hash"]])


def by_type(rec, events, t):
    return [(e, payload(rec, e)) for e in events if e["type"] == t]


# ---------------------------------------------------------------- model wrappers


def test_openai_chat_is_recorded(rec):
    client = wrap(openai_client())
    msgs = [{"role": "user", "content": "refund A1042"}]
    with kizari.run(trigger="test") as run:
        resp = client.chat.completions.create(model="gpt-test", messages=msgs, temperature=0.2,
                                              tools=[{"type": "function", "function": {"name": "lookup_order",
                                                      "parameters": {"type": "object"}}}])
        msgs.append({"role": "assistant", "content": "mutated after the call"})
    assert resp.choices[0].message.tool_calls[0].function.name == "lookup_order"
    events = finished(rec, run)
    [(req_ev, req)] = by_type(rec, events, "model.request")
    [(resp_ev, rsp)] = by_type(rec, events, "model.response")
    assert req["messages"] == [{"role": "user", "content": "refund A1042"}]  # snapshot at call time
    assert req["params"] == {"temperature": 0.2} and req["model"] == "gpt-test"
    assert req["endpoint"] == "chat.completions.create" and req["tools"][0]["function"]["name"] == "lookup_order"
    assert rsp["response"]["choices"][0]["message"]["tool_calls"][0]["id"] == "call_1"
    assert rsp["usage"]["total_tokens"] == 60 and rsp["provider_request_id"] == "chatcmpl-1"
    assert rsp["stop_reason"] == "tool_calls"
    assert resp_ev["parent_id"] == req_ev["event_id"] and resp_ev["actor"] == "model:openai"
    assert [e["type"] for e in events] == ["run.start", "model.request", "model.response", "run.end"]


def test_anthropic_messages_is_recorded(rec):
    client = wrap(anthropic_client())
    with kizari.run() as run:
        resp = client.messages.create(model="claude-test", max_tokens=100, system="be careful",
                                      messages=[{"role": "user", "content": "hi"}])
    assert resp.content[0].text == "Outside the window."
    events = finished(rec, run)
    [(_, req)] = by_type(rec, events, "model.request")
    [(_, rsp)] = by_type(rec, events, "model.response")
    assert req["system"] == "be careful" and req["params"] == {"max_tokens": 100}
    assert rsp["response"]["content"][0]["text"] == "Outside the window."
    assert rsp["stop_reason"] == "end_turn" and rsp["usage"]["output_tokens"] == 6


def test_streams_are_recorded_when_exhausted(rec):
    oc, ac = wrap(openai_client()), wrap(anthropic_client())
    with kizari.run() as run:
        text = "".join(c.choices[0].delta.content or "" for c in
                       oc.chat.completions.create(model="gpt-test", messages=[], stream=True))
        events = list(ac.messages.create(model="claude-test", max_tokens=5, messages=[], stream=True))
    assert text == "Hello" and events[-1].type == "message_stop"
    recorded = finished(rec, run)
    resps = by_type(rec, recorded, "model.response")
    assert len(resps) == 2
    assert [c["choices"][0]["delta"].get("content") for c in resps[0][1]["stream_chunks"]] == ["Hel", "lo"]
    assert resps[1][1]["stream_chunks"][2]["delta"]["text"] == "Hi"


def test_errors_are_recorded_and_raised(rec):
    client = wrap(openai_client())
    with kizari.run() as run:
        with pytest.raises(openai.BadRequestError):
            client.chat.completions.create(model="boom", messages=[])
    [(_, rsp)] = by_type(rec, finished(rec, run), "model.response")
    assert "BadRequestError" in rsp["error"] and rsp["response"] is None


def test_async_clients(rec):
    oc, ac = wrap(async_openai_client()), wrap(async_anthropic_client())

    async def main():
        with kizari.run() as run:
            await oc.chat.completions.create(model="gpt-test", messages=[])
            await ac.messages.create(model="claude-test", max_tokens=5, messages=[])
            stream = await oc.chat.completions.create(model="gpt-test", messages=[], stream=True)
            async for _ in stream:
                pass
        return run

    run = asyncio.run(main())
    events = finished(rec, run)
    assert len(by_type(rec, events, "model.response")) == 3


def test_concurrent_runs_in_threads_stay_separate(rec):
    client = wrap(openai_client())
    runs = []

    def worker():
        with kizari.run() as run:
            for _ in range(5):
                client.chat.completions.create(model="gpt-test", messages=[])
        runs.append(run)

    threads = [threading.Thread(target=worker) for _ in range(6)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    for run in runs:
        assert len(finished(rec, run)) == 12


def test_no_run_means_no_capture(rec):
    client = wrap(openai_client())
    client.chat.completions.create(model="gpt-test", messages=[])
    rec.flush()
    assert rec.sink.runs == {}
    assert client.models is not None  # other attributes pass through


def test_wrap_rejects_other_objects():
    with pytest.raises(TypeError):
        wrap(object())


# ---------------------------------------------------------------- tools and other events


@record_tool
def lookup_order(order_id: str, include_notes: bool = False) -> dict:
    return {"order_id": order_id, "delivered_days_ago": 47, "notes": include_notes}


@record_tool(name="issue_refund")
async def refund(order_id: str, amount: float) -> dict:
    if amount > 1000:
        raise ValueError("over limit")
    return {"status": "refunded"}


def test_tools_and_helpers(rec):
    with kizari.run() as run:
        record_retrieval("refund policy", [{"id": "kb-1", "content": "30 days"}], source="kb")
        assert lookup_order("A1042")["delivered_days_ago"] == 47
        asyncio.run(refund("A1042", 420.0))
        with pytest.raises(ValueError):
            asyncio.run(refund("A1042", 5000.0))
        record_approval("refund", {"order_id": "A1042"}, "approved", "support-manager", reason="ok")
        run.snapshot_config(system_prompt="sys", model="gpt-test", permissions=["refund:standard"])
    events = finished(rec, run)
    calls, results = by_type(rec, events, "tool.call"), by_type(rec, events, "tool.result")
    assert [c[1]["args"] for c in calls] == [
        {"order_id": "A1042", "include_notes": False}, {"order_id": "A1042", "amount": 420.0},
        {"order_id": "A1042", "amount": 5000.0}]
    assert results[0][1]["result"]["delivered_days_ago"] == 47
    assert results[2][1]["error"] == "ValueError: over limit"
    assert all(r[0]["parent_id"] == c[0]["event_id"] for c, r in zip(calls, results))
    assert results[1][0]["actor"] == "tool:issue_refund"
    [(dec_ev, dec)] = by_type(rec, events, "approval.decision")
    assert dec["decision"] == "approved" and dec_ev["actor"] == "human:support-manager"
    comp = rec.completeness()
    assert "nondeterminism" in comp["missing"] and "tool.call" in comp["present"]


def test_run_records_exception_outcome(rec):
    with pytest.raises(RuntimeError):
        with kizari.run() as run:
            raise RuntimeError("agent crashed")
    events = finished(rec, run)
    end = payload(rec, events[-1])
    assert end["outcome"] == "error" and "agent crashed" in end["error"]


def test_unencodable_payloads_are_captured_not_crashing(rec):
    class Weird:
        pass

    with kizari.run() as run:
        run.record("x.test", {"obj": Weird(), "nan": float("nan"), "b": b"\x00\x01", "s": {3, 1}})
    [(_, p)] = by_type(rec, finished(rec, run), "x.test")
    assert p["obj"]["$type"].endswith("Weird") and p["nan"] == {"$float": "nan"}
    assert p["b"] == {"$bytes": "AAE="} and p["s"] == [1, 3]


# ---------------------------------------------------------------- redaction


def test_redaction_keeps_hashes_and_verifies():
    sink = MemorySink()
    r = Recorder("bot", signer=SIGNER, sink=sink, flush_interval=0.05,
                 redactor=Redactor(patterns=["email", "us_ssn"]))
    with r.run() as run:
        run.record("tool.call", {"tool": "crm", "args": {"api_key": "sk-123", "note": "mail dana@example.com now",
                                                         "ssn": None}})
    r.flush()
    events = sink.runs[run.run_id]
    assert verify_run(events, keys=[SIGNER.public_key], payloads=sink.blobs).ok
    p = json.loads(sink.blobs[events[1]["payload_hash"]])
    blob = sink.blobs[events[1]["payload_hash"]]
    assert b"sk-123" not in blob and b"dana@example.com" not in blob
    assert check_disclosure(p["args"]["api_key"], "sk-123")
    assert not check_disclosure(p["args"]["api_key"], "sk-999")
    token = p["args"]["note"].split(" ")[1]
    assert check_disclosure(token, "dana@example.com")
    assert p["args"]["ssn"] is None
    r.shutdown()


def test_redaction_hooks():
    from kizari.recorder import marker

    def drop_messages(event_type, p):
        if event_type == "model.request":
            p = dict(p, messages=marker(p["messages"], "hook:messages"))
        return p

    sink = MemorySink()
    r = Recorder("bot", sink=sink, flush_interval=0.05, redactor=Redactor(hooks=[drop_messages]))
    with r.run() as run:
        run.record("model.request", {"provider": "p", "model": "m", "messages": [{"role": "user", "content": "x"}]})
    r.flush()
    p = json.loads(sink.blobs[sink.runs[run.run_id][1]["payload_hash"]])
    assert check_disclosure(p["messages"], [{"role": "user", "content": "x"}])
    r.shutdown()


# ---------------------------------------------------------------- failure behaviour


class BlockingSink(MemorySink):
    def __init__(self):
        super().__init__()
        self.gate = threading.Event()

    def write(self, events, blobs):
        self.gate.wait(10)
        super().write(events, blobs)


def test_queue_full_drops_before_sequencing_and_writes_gap():
    sink = BlockingSink()
    r = Recorder("bot", signer=SIGNER, sink=sink, max_queue=20, batch_size=1, flush_interval=0.01)
    with r.run() as run:
        for i in range(200):
            run.record("tool.call", {"tool": "t", "args": {"i": i}})
        assert not r.healthy
        sink.gate.set()
        time.sleep(0.2)
        run.record("tool.call", {"tool": "t", "args": {"i": "after"}})
    r.flush()
    events = sink.runs[run.run_id]
    res = verify_run(events, keys=[SIGNER.public_key], payloads=sink.blobs)
    assert res.ok, [str(i) for i in res.issues]
    gaps = [json.loads(sink.blobs[e["payload_hash"]]) for e in events if e["type"] == "gap"]
    assert gaps and sum(g["count"] for g in gaps) == r.stats.dropped
    assert r.stats.dropped > 0 and events[-1]["type"] == "run.end"
    r.shutdown()


class FailingSink:
    calls = 0

    def write(self, events, blobs):
        FailingSink.calls += 1
        raise ConnectionError("ingest down")


def test_sink_down_fail_open_and_spill(tmp_path):
    r = Recorder("bot", signer=SIGNER, sink=FailingSink(), flush_interval=0.01, max_retries=1,
                 spill_dir=str(tmp_path), fail_closed_tools=frozenset({"issue_refund"}))

    @record_tool
    def harmless():
        return "ok"

    import kizari.recorder.core as core
    old = core._default
    core._default = r
    try:
        with r.run() as run:
            assert harmless() == "ok"  # fail-open: agent keeps working
            r.flush()
            assert not r.healthy
            with pytest.raises(RecorderUnavailable):
                r.check_tool("issue_refund")
        r.flush()
    finally:
        core._default = old
    assert r.stats.spilled > 0
    d = tmp_path / run.run_id
    assert cli_main(["verify", str(d), "--key", SIGNER.public_key.to_text()]) == 0
    r.shutdown()


def test_fail_closed_decorator(tmp_path):
    r = Recorder("bot", sink=FailingSink(), flush_interval=0.01, max_retries=0)
    import kizari.recorder.core as core
    old = core._default
    core._default = r

    @record_tool(fail_closed=True)
    def delete_account():
        return "deleted"

    try:
        with r.run():
            r.flush()
            with pytest.raises(RecorderUnavailable):
                delete_account()
    finally:
        core._default = old
        r.shutdown()


# ---------------------------------------------------------------- nondeterminism


def test_nondeterminism_helpers_and_patching(rec):
    with kizari.run() as run:
        kizari.now()
        kizari.uuid4()
        kizari.randint(1, 6)
        kizari.capture_nondeterminism()
        try:
            stdlib_uuid.uuid4()
            stdlib_random.random()
            lookup_order("A1")  # tool internals are suspended
        finally:
            nondet.release_nondeterminism()
        stdlib_random.random()  # released: not captured
    nd = by_type(rec, finished(rec, run), "nondeterminism")
    assert [p["source"] for _, p in nd] == ["datetime.now", "uuid.uuid4", "random.randint", "uuid.uuid4",
                                            "random.random"]
    assert stdlib_uuid.uuid4 is nondet._ORIG["uuid4"]


def test_patched_random_outside_run_is_silent(rec):
    kizari.capture_nondeterminism()
    try:
        stdlib_random.random()
    finally:
        nondet.release_nondeterminism()
    rec.flush()
    assert rec.sink.runs == {}


# ---------------------------------------------------------------- signing sidecar


@pytest.mark.skipif(os.name != "posix", reason="Unix sockets")
def test_keyd_sidecar_signs_without_exposing_key():
    from kizari.keyd import KeyServer, SocketSigner, load_key_file

    d = tempfile.mkdtemp()
    key = Path(d) / "agent.key"
    key.write_bytes(bytes(range(32)))
    key.chmod(0o644)
    with pytest.raises(PermissionError):
        load_key_file(key)
    key.chmod(0o600)
    sock = str(Path(d) / "sign.sock")
    server = KeyServer(sock, load_key_file(key))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        signer = SocketSigner(sock)
        assert signer.public_key == SIGNER.public_key
        assert not hasattr(signer, "_key")
        sink = MemorySink()
        r = Recorder("bot", signer=signer, sink=sink, flush_interval=0.01)
        with r.run() as run:
            for i in range(50):
                run.record("tool.call", {"tool": "t", "args": {"i": i}})
        r.flush()
        assert verify_run(sink.runs[run.run_id], keys=[SIGNER.public_key], payloads=sink.blobs).ok
        r.shutdown()
    finally:
        server.shutdown()
        server.server_close()


# ---------------------------------------------------------------- files and overhead


def test_file_sink_round_trip(tmp_path):
    r = Recorder("bot", signer=SIGNER, sink=FileSink(tmp_path), flush_interval=0.01, batch_size=3)
    with r.run() as run:
        for i in range(10):
            run.record("tool.call", {"tool": "t", "args": {"i": i}})
    r.flush()
    assert cli_main(["verify", str(tmp_path / run.run_id), "--key", SIGNER.public_key.to_text()]) == 0
    r.shutdown()


class InstantCompletions:
    def create(self, **kw):
        return OPENAI_COMPLETION


class InstantChat:
    completions = InstantCompletions()


class InstantOpenAI:
    chat = InstantChat()


InstantOpenAI.__module__ = "openai.fake"


def test_capture_overhead_p95_under_5ms():
    """F5 target: capture adds under 5 ms at p95 per captured call."""
    sink = MemorySink()
    r = Recorder("bot", signer=SIGNER, sink=sink, flush_interval=0.05)
    raw, wrapped = InstantOpenAI(), wrap(InstantOpenAI())
    messages = [{"role": "user", "content": "x" * 2000}] * 20  # a realistic 40 KB context
    added = []
    with r.run():
        for _ in range(500):
            t0 = time.perf_counter()
            raw.chat.completions.create(model="m", messages=messages)
            t1 = time.perf_counter()
            wrapped.chat.completions.create(model="m", messages=messages)
            t2 = time.perf_counter()
            added.append(((t2 - t1) - (t1 - t0)) * 1000)
    r.flush()
    p95 = statistics.quantiles(added, n=100)[94]
    print(f"capture overhead p95 = {p95:.3f} ms, median = {statistics.median(added):.3f} ms")
    assert p95 < 5.0
    r.shutdown()
