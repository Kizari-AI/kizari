"""Regenerate the importer fixtures from scenario.py.

    python tests/fixtures/make_fixtures.py

The OpenTelemetry file is produced by the real OpenTelemetry Python SDK
and its OTLP protobuf encoder, then written in the OTLP/JSON mapping (hex
ids). Content attributes are JSON strings, as Python instrumentations
emit them. A second OTel file uses structured kvlist values instead.
"""

from __future__ import annotations

import datetime as dt
import json
import sys
from pathlib import Path

HERE = Path(__file__).parent
sys.path.insert(0, str(HERE))
import scenario as S  # noqa: E402


def iso(ns: int, digits: int = 6) -> str:
    secs, frac = divmod(ns, 1_000_000_000)
    base = dt.datetime.fromtimestamp(secs, tz=dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
    return f"{base}.{str(frac).rjust(9, '0')[:digits]}"


def make_otel() -> dict:
    from google.protobuf.json_format import MessageToDict
    from opentelemetry.exporter.otlp.proto.common.trace_encoder import encode_spans
    from opentelemetry.sdk.resources import Resource
    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.trace.export import SimpleSpanProcessor
    from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
    from opentelemetry.sdk.trace.id_generator import IdGenerator
    from opentelemetry import trace

    class FixedIds(IdGenerator):
        n = 0

        def generate_span_id(self):
            FixedIds.n += 1
            return 0x1000 + FixedIds.n

        def generate_trace_id(self):
            return int(S.TRACE_ID_HEX, 16)

    exp = InMemorySpanExporter()
    tp = TracerProvider(resource=Resource.create({"service.name": "refund-service"}), id_generator=FixedIds())
    tp.add_span_processor(SimpleSpanProcessor(exp))
    tr = tp.get_tracer("fixture")

    root = tr.start_span(f"invoke_agent {S.AGENT}", start_time=S.RUN_START_NS, attributes={
        "gen_ai.operation.name": "invoke_agent", "gen_ai.agent.name": S.AGENT, "gen_ai.provider.name": "anthropic"})
    ctx = trace.set_span_in_context(root)
    r = S.RETRIEVAL
    s = tr.start_span("retrieval kb", context=ctx, start_time=r["start_ns"], attributes={
        "gen_ai.operation.name": "retrieval", "gen_ai.retrieval.query.text": r["query"],
        "gen_ai.data_source.id": "kb", "gen_ai.retrieval.documents": json.dumps(r["documents"])})
    s.end(end_time=r["end_ns"])
    steps = sorted([("m", m) for m in S.MODEL_CALLS] + [("t", t) for t in S.TOOL_CALLS], key=lambda x: x[1]["start_ns"])
    for kind, x in steps:
        if kind == "m":
            s = tr.start_span(f"chat {x['model']}", context=ctx, start_time=x["start_ns"], attributes={
                "gen_ai.operation.name": "chat", "gen_ai.provider.name": x["provider"],
                "gen_ai.request.model": x["model"], "gen_ai.response.model": x["model"],
                "gen_ai.response.id": x["response_id"], "gen_ai.request.temperature": 1.0,
                "gen_ai.usage.input_tokens": x["input_tokens"], "gen_ai.usage.output_tokens": x["output_tokens"],
                "gen_ai.response.finish_reasons": [x["finish"]],
                "gen_ai.system_instructions": json.dumps([{"type": "text", "content": S.SYSTEM}]),
                "gen_ai.input.messages": json.dumps(x["input"]),
                "gen_ai.output.messages": json.dumps(x["output"])})
        else:
            s = tr.start_span(f"execute_tool {x['name']}", context=ctx, start_time=x["start_ns"], attributes={
                "gen_ai.operation.name": "execute_tool", "gen_ai.tool.name": x["name"],
                "gen_ai.tool.call.id": x["call_id"], "gen_ai.tool.type": "function",
                "gen_ai.tool.call.arguments": json.dumps(x["args"]),
                "gen_ai.tool.call.result": json.dumps(x["result"])})
        s.end(end_time=x["end_ns"])
    # an unrelated HTTP span that must be ignored
    s = tr.start_span("GET /orders", context=ctx, start_time=S.BASE_NS + 1_010_000_000,
                      attributes={"http.request.method": "GET"})
    s.end(end_time=S.BASE_NS + 1_100_000_000)
    root.end(end_time=S.RUN_END_NS)

    req = encode_spans(exp.get_finished_spans())
    d = MessageToDict(req)
    # OTLP/JSON uses hex ids rather than protobuf's base64 bytes encoding
    import base64

    for rs in d["resourceSpans"]:
        for ss in rs["scopeSpans"]:
            for sp in ss["spans"]:
                for k in ("traceId", "spanId", "parentSpanId"):
                    if k in sp:
                        sp[k] = base64.b64decode(sp[k]).hex()
    return d


def make_otel_structured(d: dict) -> dict:
    """Same export with content as structured AnyValue (kvlist/array), base64 ids."""
    import base64
    import copy

    def to_any(v):
        if isinstance(v, bool):
            return {"boolValue": v}
        if isinstance(v, int):
            return {"intValue": str(v)}
        if isinstance(v, float):
            return {"doubleValue": v}
        if isinstance(v, str):
            return {"stringValue": v}
        if isinstance(v, list):
            return {"arrayValue": {"values": [to_any(x) for x in v]}}
        if isinstance(v, dict):
            return {"kvlistValue": {"values": [{"key": k, "value": to_any(x)} for k, x in v.items()]}}
        return {}

    d = copy.deepcopy(d)
    for rs in d["resourceSpans"]:
        for ss in rs["scopeSpans"]:
            for sp in ss["spans"]:
                for k in ("traceId", "spanId", "parentSpanId"):
                    if k in sp:
                        sp[k] = base64.b64encode(bytes.fromhex(sp[k])).decode()
                for a in sp.get("attributes", []):
                    v = a["value"].get("stringValue")
                    if a["key"] in ("gen_ai.input.messages", "gen_ai.output.messages", "gen_ai.tool.call.arguments",
                                    "gen_ai.tool.call.result", "gen_ai.retrieval.documents",
                                    "gen_ai.system_instructions"):
                        a["value"] = to_any(json.loads(v))
    return d


def make_langsmith() -> list[dict]:
    root_id = "a0000000-0000-4000-8000-000000000000"
    runs = [{
        "id": root_id, "name": S.AGENT, "run_type": "chain", "trace_id": root_id, "parent_run_id": None,
        "start_time": iso(S.RUN_START_NS), "end_time": iso(S.RUN_END_NS), "inputs": {"input": S.USER},
        "outputs": {"output": "Your refund is on its way."}, "error": None, "extra": {}, "tags": [],
        "dotted_order": iso(S.RUN_START_NS).replace("-", "").replace(":", "") + "Z" + root_id,
    }]
    n = 0

    def child(**kw):
        nonlocal n
        n += 1
        rid = f"a0000000-0000-4000-8000-{n:012d}"
        return {"id": rid, "trace_id": root_id, "parent_run_id": root_id, "error": None, "tags": [], **kw}

    r = S.RETRIEVAL
    runs.append(child(name="kb", run_type="retriever", start_time=iso(r["start_ns"]), end_time=iso(r["end_ns"]),
                      inputs={"query": r["query"]},
                      outputs={"documents": [{"page_content": d["content"], "metadata": {"id": d["id"]},
                                              "type": "Document"} for d in r["documents"]]}, extra={}))
    for m in S.MODEL_CALLS:
        runs.append(child(name="ChatAnthropic", run_type="llm", start_time=iso(m["start_ns"]),
                          end_time=iso(m["end_ns"]), inputs={"messages": [m["input"]]},
                          outputs={"generations": [[{"message": m["output"][0]}]], "llm_output": {"id": m["response_id"]}},
                          extra={"invocation_params": {"model": m["model"], "temperature": 1.0, "_type": "anthropic-chat"},
                                 "metadata": {"ls_provider": m["provider"], "ls_model_name": m["model"]}},
                          prompt_tokens=m["input_tokens"], completion_tokens=m["output_tokens"],
                          total_tokens=m["input_tokens"] + m["output_tokens"]))
    for t in S.TOOL_CALLS:
        runs.append(child(name=t["name"], run_type="tool", start_time=iso(t["start_ns"]), end_time=iso(t["end_ns"]),
                          inputs={"input": json.dumps(t["args"])}, outputs={"output": t["result"]}, extra={}))
    runs.append(child(name="RunnableSequence", run_type="chain", start_time=iso(S.BASE_NS + 1),
                      end_time=iso(S.BASE_NS + 2), inputs={}, outputs={}, extra={}))
    return runs


def make_langfuse() -> dict:
    tid = "lf-trace-0001"
    obs = []
    r = S.RETRIEVAL
    obs.append({"id": "obs-ret", "traceId": tid, "type": "RETRIEVER", "name": "kb", "startTime": iso(r["start_ns"], 3) + "Z",
                "endTime": iso(r["end_ns"], 3) + "Z", "input": {"query": r["query"]},
                "output": {"documents": [{"id": d["id"], "content": d["content"]} for d in r["documents"]]},
                "parentObservationId": "obs-agent", "level": "DEFAULT"})
    for i, m in enumerate(S.MODEL_CALLS):
        obs.append({"id": f"obs-gen-{i}", "traceId": tid, "type": "GENERATION", "name": "anthropic.messages",
                    "startTime": iso(m["start_ns"], 3) + "Z", "endTime": iso(m["end_ns"], 3) + "Z",
                    "model": m["model"], "modelParameters": {"temperature": 1.0},
                    "input": m["input"], "output": m["output"][0],
                    "usageDetails": {"input": m["input_tokens"], "output": m["output_tokens"]},
                    "metadata": {"provider": m["provider"]}, "parentObservationId": "obs-agent", "level": "DEFAULT"})
    for i, t in enumerate(S.TOOL_CALLS):
        obs.append({"id": f"obs-tool-{i}", "traceId": tid, "type": "TOOL", "name": t["name"],
                    "startTime": iso(t["start_ns"], 3) + "Z", "endTime": iso(t["end_ns"], 3) + "Z",
                    "input": json.dumps(t["args"]), "output": t["result"], "parentObservationId": "obs-agent",
                    "level": "DEFAULT"})
    obs.append({"id": "obs-agent", "traceId": tid, "type": "AGENT", "name": S.AGENT,
                "startTime": iso(S.RUN_START_NS, 3) + "Z", "endTime": iso(S.RUN_END_NS, 3) + "Z",
                "parentObservationId": None, "level": "DEFAULT"})
    return {"id": tid, "name": S.AGENT, "timestamp": iso(S.RUN_START_NS, 3) + "Z", "input": S.USER,
            "output": "Your refund is on its way.", "observations": obs}


def make_langfuse_blob(trace: dict) -> str:
    """Same trace as blob storage export rows (snake_case, JSONL)."""
    def snake(o):
        m = {"traceId": "trace_id", "startTime": "start_time", "endTime": "end_time",
             "parentObservationId": "parent_observation_id", "modelParameters": "model_parameters",
             "usageDetails": "usage_details"}
        return {m.get(k, k): (json.dumps(v) if k in ("input", "output") and not isinstance(v, str) else v)
                for k, v in o.items()}
    rows = [{"id": trace["id"], "name": trace["name"], "timestamp": trace["timestamp"]}]
    rows += [snake(o) for o in trace["observations"]]
    return "\n".join(json.dumps(r) for r in rows) + "\n"


if __name__ == "__main__":
    otel = make_otel()
    (HERE / "otel_genai.json").write_text(json.dumps(otel, indent=1))
    (HERE / "otel_genai_structured.json").write_text(json.dumps(make_otel_structured(otel), indent=1))
    (HERE / "langsmith_runs.json").write_text(json.dumps(make_langsmith(), indent=1))
    lf = make_langfuse()
    (HERE / "langfuse_trace.json").write_text(json.dumps(lf, indent=1))
    (HERE / "langfuse_blob_export.jsonl").write_text(make_langfuse_blob(lf))
    print("fixtures written")
