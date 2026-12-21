"""F3 acceptance: each source imports with no loss on model calls, tool
calls and timestamps, and is flagged as unsigned third-party evidence."""

from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

import jsonschema
import pytest

from kizari import verify_run
from kizari.cli import main as cli_main
from kizari.importers import (
    CORE_TYPES,
    EVIDENCE_LABEL,
    import_langfuse,
    import_langfuse_file,
    import_langsmith_file,
    import_otel_file,
)
from kizari.importers.base import iso_from_unix_nanos, normalize_ts
from kizari.store import DirBlobs, read_events

FIX = Path(__file__).parent / "fixtures"
sys.path.insert(0, str(FIX))
import scenario as S  # noqa: E402

SCHEMA = json.loads((Path(__file__).parents[1] / "src/kizari/schema/event-0.1.json").read_text())


def payloads(run, type_):
    return [(e, json.loads(run.blobs[e["payload_hash"]])) for e in run.events if e["type"] == type_]


def _v2_page():
    """The same trace as GET /api/public/v2/observations returns it: flat rows, one page.

    The v2 API has no trace object: the trace's name comes as traceName on each row
    (field group trace_context), and rows are sorted by start time, newest first.
    """
    trace = json.loads((FIX / "langfuse_trace.json").read_text())
    rows = [dict(o, traceName=trace["name"]) for o in trace["observations"]]
    rows.sort(key=lambda o: o["startTime"], reverse=True)
    return {"data": rows, "meta": {"cursor": None}}


def iso_ms(ns):  # Langfuse fixtures carry milliseconds
    return normalize_ts(iso_from_unix_nanos(ns)[:23] + "Z")


def iso_us(ns):  # LangSmith fixtures carry microseconds
    return normalize_ts(iso_from_unix_nanos(ns)[:26])


SOURCES = {
    "otel": (lambda: import_otel_file(FIX / "otel_genai.json"), iso_from_unix_nanos),
    "otel_structured": (lambda: import_otel_file(FIX / "otel_genai_structured.json"), iso_from_unix_nanos),
    "langsmith": (lambda: import_langsmith_file(FIX / "langsmith_runs.json"), iso_us),
    "langfuse": (lambda: import_langfuse_file(FIX / "langfuse_trace.json"), iso_ms),
    "langfuse_blob": (lambda: import_langfuse_file(FIX / "langfuse_blob_export.jsonl"), iso_ms),
    "langfuse_v2": (lambda: import_langfuse(_v2_page()), iso_ms),
}


@pytest.fixture(params=sorted(SOURCES))
def imported(request):
    load, ts = SOURCES[request.param]
    runs = load()
    assert len(runs) == 1
    return request.param, runs[0], ts


def test_imported_run_verifies_as_unsigned_evidence(imported):
    name, run, _ = imported
    strict = verify_run(run.events, payloads=run.blobs)
    assert not strict.ok and "unsigned_events" in strict.codes()
    res = verify_run(run.events, payloads=run.blobs, require_signatures=False)
    assert res.ok, [str(i) for i in res.issues]
    assert not res.signed
    start = json.loads(run.blobs[run.events[0]["payload_hash"]])
    end = json.loads(run.blobs[run.events[-1]["payload_hash"]])
    assert start["evidence"] == EVIDENCE_LABEL and start["source"] == "import"
    assert end["evidence"] == EVIDENCE_LABEL
    assert all(e["sig"] is None and e["key_id"] is None for e in run.events)


def test_events_match_schema(imported):
    _, run, _ = imported
    v = jsonschema.Draft202012Validator(SCHEMA)
    for e in run.events:
        v.validate(e)
        if e["type"] in SCHEMA["$defs"]["payloads"]:
            jsonschema.validate(json.loads(run.blobs[e["payload_hash"]]), SCHEMA["$defs"]["payloads"][e["type"]])


def test_model_calls_have_no_data_loss(imported):
    name, run, ts = imported
    reqs, resps = payloads(run, "model.request"), payloads(run, "model.response")
    assert len(reqs) == len(resps) == len(S.MODEL_CALLS)
    for (req_ev, req), (resp_ev, resp), truth in zip(reqs, resps, S.MODEL_CALLS):
        assert req_ev["ts"] == ts(truth["start_ns"])
        assert resp_ev["ts"] == ts(truth["end_ns"])
        assert resp_ev["parent_id"] == req_ev["event_id"]
        assert req["model"] == truth["model"] and resp["model"] == truth["model"]
        assert req["provider"] == truth["provider"]
        assert req["messages"] == truth["input"]
        if name.startswith("otel"):
            assert resp["response"] == truth["output"]
            assert resp["usage"]["input_tokens"] == truth["input_tokens"]
            assert resp["usage"]["output_tokens"] == truth["output_tokens"]
            assert resp["provider_request_id"] == truth["response_id"]
            assert resp["stop_reason"] == truth["finish"]
            assert req["system"] == [{"type": "text", "content": S.SYSTEM}]
            assert req["params"]["temperature"] == 1.0
        elif name == "langsmith":
            assert resp["response"]["generations"][0][0]["message"] == truth["output"][0]
            assert resp["usage"]["prompt_tokens"] == truth["input_tokens"]
            assert resp["usage"]["completion_tokens"] == truth["output_tokens"]
            assert req["params"]["temperature"] == 1.0
        else:
            assert resp["response"] == truth["output"][0]
            assert resp["usage"] == {"input": truth["input_tokens"], "output": truth["output_tokens"]}
            assert req["params"] == {"temperature": 1.0}


def test_tool_calls_have_no_data_loss(imported):
    name, run, ts = imported
    calls, results = payloads(run, "tool.call"), payloads(run, "tool.result")
    assert len(calls) == len(results) == len(S.TOOL_CALLS)
    for (c_ev, c), (r_ev, r), truth in zip(calls, results, S.TOOL_CALLS):
        assert c_ev["ts"] == ts(truth["start_ns"]) and r_ev["ts"] == ts(truth["end_ns"])
        assert c["tool"] == r["tool"] == truth["name"]
        assert c["args"] == truth["args"]
        assert r["result"] == truth["result"]
        assert r_ev["parent_id"] == c_ev["event_id"]
        assert r_ev["actor"] == f"tool:{truth['name']}"
        if name.startswith("otel"):
            assert c["call_id"] == truth["call_id"]


def test_retrieval_and_order(imported):
    _, run, ts = imported
    [(ev, p)] = payloads(run, "retrieval.result")
    assert ev["ts"] == ts(S.RETRIEVAL["end_ns"])
    assert p["query"] == S.RETRIEVAL["query"]
    assert [(d["id"], d["content"]) for d in p["documents"]] == [
        (d["id"], d["content"]) for d in S.RETRIEVAL["documents"]]
    types = [e["type"] for e in run.events]
    assert types[0] == "run.start" and types[-2:] == ["gap", "run.end"]
    assert run.events[0]["ts"] == ts(S.RUN_START_NS)
    assert run.events[-1]["ts"] == ts(S.RUN_END_NS)
    stamps = [e["ts"] for e in run.events]
    from kizari.importers.base import ts_key
    assert stamps == sorted(stamps, key=ts_key)


def test_completeness_lists_missing_types(imported):
    _, run, _ = imported
    assert run.present_types == sorted(["model.request", "model.response", "tool.call", "tool.result",
                                        "retrieval.result"])
    assert run.missing_types == ["config.snapshot", "approval.decision", "nondeterminism"]
    assert run.completeness == round(5 / len(CORE_TYPES), 3)
    [(_, gap)] = payloads(run, "gap")
    assert gap["missing_types"] == run.missing_types


def test_agent_name(imported):
    name, run, _ = imported
    start = json.loads(run.blobs[run.events[0]["payload_hash"]])
    assert start["agent_id"] == S.AGENT


def test_otel_ignores_non_genai_spans():
    run = import_otel_file(FIX / "otel_genai.json")[0]
    assert not any("GET /orders" in json.dumps(json.loads(run.blobs[e["payload_hash"]])) for e in run.events)


def test_otel_without_content_is_flagged():
    doc = json.loads((FIX / "otel_genai.json").read_text())
    for rs in doc["resourceSpans"]:
        for ss in rs["scopeSpans"]:
            for sp in ss["spans"]:
                sp["attributes"] = [a for a in sp["attributes"]
                                    if a["key"] not in ("gen_ai.input.messages", "gen_ai.output.messages")]
    from kizari.importers import import_otel
    run = import_otel(doc)[0]
    assert "model.request.messages" in run.content_missing
    req = payloads(run, "model.request")[0][1]
    assert req["content_captured"] is False and req["model"] == "claude-haiku-5-5"


def test_tampering_after_import_is_detected():
    run = import_langsmith_file(FIX / "langsmith_runs.json")[0]
    events = copy.deepcopy(run.events)
    del events[3]
    assert not verify_run(events, require_signatures=False).ok


def test_import_cli(tmp_path, capsys):
    assert cli_main(["import", "langfuse", str(FIX / "langfuse_trace.json"), "--out", str(tmp_path)]) == 0
    [summary] = json.loads(capsys.readouterr().out)
    assert summary["evidence"] == "unsigned third-party"
    d = Path(summary["run_dir"])
    assert verify_run(read_events(d / "events.jsonl"), payloads=DirBlobs(d / "blobs"), require_signatures=False).ok
    assert cli_main(["verify", str(d), "--allow-unsigned"]) == 0


@pytest.mark.parametrize("value,expected", [
    ("2025-12-14T10:00:00.120000", "2025-12-14T10:00:00.120000Z"),
    ("2025-12-14T15:30:00.5+05:30", "2025-12-14T10:00:00.5Z"),
    ("2025-12-14 10:00:00Z", "2025-12-14T10:00:00Z"),
    (1765706400, "2025-12-14T10:00:00.000000000Z"),
    (1765706400123, "2025-12-14T10:00:00.123000000Z"),
    ("1765706400000000001", "2025-12-14T10:00:00.000000001Z"),
])
def test_normalize_ts(value, expected):
    assert normalize_ts(value) == expected


def test_a_synced_trace_gets_the_same_ids_every_time():
    """A sync that imports a trace again (a retry after a crash) must write the same run.

    With run_id_for, the run id comes from the caller and every event id from the run id and
    the event's place, so the store sees the second upload as a repeat of the first.
    Without it, each import is a new run, as before.
    """
    first = import_langfuse(_v2_page(), run_id_for=lambda tid: f"lf-test-{tid}")[0]
    again = import_langfuse(_v2_page(), run_id_for=lambda tid: f"lf-test-{tid}")[0]
    assert first.writer.run_id == "lf-test-lf-trace-0001"
    assert first.events == again.events
    assert [e["event_id"] for e in first.events][:2] == ["lf-test-lf-trace-0001.0", "lf-test-lf-trace-0001.1"]
    assert verify_run(first.events, payloads=first.blobs, require_signatures=False).ok
    plain = import_langfuse(_v2_page())[0], import_langfuse(_v2_page())[0]
    assert plain[0].writer.run_id != plain[1].writer.run_id


def test_v2_rows_without_an_agent_observation_take_the_trace_name():
    rows = [r for r in _v2_page()["data"] if r["type"] != "AGENT"]
    for r in rows:
        r.pop("parentObservationId", None)
    run = import_langfuse({"data": rows, "meta": {}})[0]
    assert json.loads(run.blobs[run.events[0]["payload_hash"]])["agent_id"] == "refund-bot"


def test_rows_with_equal_times_import_the_same_whatever_their_order():
    """A retry may get the same rows in another order; equal times must not change the events."""
    rows = [r for r in _v2_page()["data"] if r["type"] == "TOOL"][:1]
    twin = dict(rows[0], id="obs-tool-twin", name="second_tool", input={"x": 2})
    page = [rows[0], twin]
    ids = lambda tid: f"lf-test-{tid}"  # noqa: E731
    a = import_langfuse(page, run_id_for=ids)[0]
    b = import_langfuse(list(reversed(page)), run_id_for=ids)[0]
    assert a.events == b.events and dict(a.blobs) == dict(b.blobs)
    calls = [json.loads(a.blobs[e["payload_hash"]]) for e in a.events if e["type"] in ("tool.call", "tool.result")]
    # both calls start together and both results end together; the observation id breaks the tie
    assert [c["call_id"] for c in calls] == [rows[0]["id"], "obs-tool-twin", rows[0]["id"], "obs-tool-twin"]
