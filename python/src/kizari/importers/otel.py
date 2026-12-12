"""Import OpenTelemetry generative AI spans.

Input: OTLP/JSON (``{"resourceSpans": [...]}``), as written by the
collector file exporter, one object per file or per line. Span ids may be
hex (OTLP/JSON) or base64 (generic protobuf JSON). One Kizari run is made
per trace.

Mapping follows the GenAI semantic conventions (development status, read
11 Dec 2026): ``gen_ai.operation.name`` decides the event types.

* ``chat``, ``text_completion``, ``generate_content``, ``realtime_inference``:
  model.request at span start, model.response at span end
* ``execute_tool``: tool.call at start, tool.result at end
* ``retrieval``: retrieval.result at end
* ``search_memory``: memory.read; ``create_memory``, ``update_memory``,
  ``upsert_memory``: memory.write
* ``invoke_agent``: names the agent for run.start

Older instrumentations that use ``gen_ai.system`` and ``gen_ai.prompt`` /
``gen_ai.completion`` attributes, or ``gen_ai.*.message`` span events, are
read too. Content is opt-in in OpenTelemetry, so spans without message
content are imported with ``content_captured: false`` and listed in the
run's gap event.
"""

from __future__ import annotations

import base64
import binascii
from collections import defaultdict
from pathlib import Path
from typing import Any

from .base import (
    ImportedRun,
    RunDraft,
    build_run,
    iso_from_unix_nanos,
    load_json_or_jsonl,
    maybe_json,
)

SOURCE = "otel"

MODEL_OPS = {"chat", "text_completion", "generate_content", "realtime_inference"}
MEMORY_READ_OPS = {"search_memory"}
MEMORY_WRITE_OPS = {"create_memory", "update_memory", "upsert_memory", "delete_memory"}


def _any_value(v: dict | None) -> Any:
    if not isinstance(v, dict):
        return v
    if "stringValue" in v:
        return v["stringValue"]
    if "boolValue" in v:
        return v["boolValue"]
    if "intValue" in v:
        return int(v["intValue"])
    if "doubleValue" in v:
        return float(v["doubleValue"])
    if "bytesValue" in v:
        return v["bytesValue"]
    if "arrayValue" in v:
        return [_any_value(x) for x in (v["arrayValue"] or {}).get("values", [])]
    if "kvlistValue" in v:
        return {kv["key"]: _any_value(kv.get("value")) for kv in (v["kvlistValue"] or {}).get("values", [])}
    return None


def _attrs(items: list | None) -> dict[str, Any]:
    return {kv["key"]: _any_value(kv.get("value")) for kv in items or [] if "key" in kv}


def _hex_id(value: str | None) -> str | None:
    if not value:
        return None
    if all(c in "0123456789abcdefABCDEF" for c in value) and len(value) in (16, 32):
        return value.lower()
    try:
        return base64.b64decode(value, validate=True).hex()
    except (binascii.Error, ValueError):
        return value


def _iter_spans(doc: dict):
    for rs in doc.get("resourceSpans") or doc.get("resource_spans") or []:
        resource = _attrs((rs.get("resource") or {}).get("attributes"))
        for ss in rs.get("scopeSpans") or rs.get("scope_spans") or rs.get("instrumentationLibrarySpans") or []:
            for span in ss.get("spans") or []:
                yield resource, span


def _legacy_messages(attrs: dict, prefix: str) -> list[dict]:
    """gen_ai.prompt.0.role / gen_ai.prompt.0.content style attributes."""
    rows: dict[int, dict] = defaultdict(dict)
    for k, v in attrs.items():
        if k.startswith(prefix + "."):
            parts = k[len(prefix) + 1:].split(".", 1)
            if parts[0].isdigit() and len(parts) == 2:
                rows[int(parts[0])][parts[1]] = maybe_json(v)
    return [rows[i] for i in sorted(rows)]


def _event_messages(span: dict) -> tuple[list[dict], list[dict]]:
    inputs, outputs = [], []
    for ev in span.get("events") or []:
        name = ev.get("name", "")
        a = _attrs(ev.get("attributes"))
        body = maybe_json(a.get("gen_ai.event.content") or a.get("content") or a.get("body"))
        msg = {"role": name.split(".")[1] if name.count(".") >= 2 else name, "content": body, **{
            k: maybe_json(v) for k, v in a.items() if k not in ("gen_ai.event.content", "content", "body")}}
        if name in ("gen_ai.system.message", "gen_ai.user.message", "gen_ai.assistant.message",
                    "gen_ai.tool.message", "gen_ai.content.prompt"):
            inputs.append(msg)
        elif name in ("gen_ai.choice", "gen_ai.content.completion"):
            outputs.append(msg)
    return inputs, outputs


def _span_draft(draft: RunDraft, resource: dict, span: dict) -> None:
    a = _attrs(span.get("attributes"))
    op = a.get("gen_ai.operation.name")
    span_id = _hex_id(span.get("spanId") or span.get("span_id")) or ""
    start = iso_from_unix_nanos(span.get("startTimeUnixNano") or span.get("start_time_unix_nano") or 0)
    end = iso_from_unix_nanos(span.get("endTimeUnixNano") or span.get("end_time_unix_nano") or 0)
    status = span.get("status") or {}
    error = a.get("error.type") or (status.get("message") if status.get("code") in (2, "STATUS_CODE_ERROR") else None)
    src = {"source": SOURCE, "span_id": span_id, "parent_span_id": _hex_id(span.get("parentSpanId")),
           "span_name": span.get("name"), "start": start, "end": end}

    provider = a.get("gen_ai.provider.name") or a.get("gen_ai.system") or resource.get("gen_ai.provider.name") or "unknown"
    if op is None and any(k.startswith(("gen_ai.prompt", "gen_ai.completion")) for k in a) and "gen_ai.request.model" in a:
        op = "chat"

    if op in MODEL_OPS:
        messages = maybe_json(a.get("gen_ai.input.messages"))
        output = maybe_json(a.get("gen_ai.output.messages"))
        ev_in, ev_out = _event_messages(span)
        if messages is None:
            messages = _legacy_messages(a, "gen_ai.prompt") or ev_in or None
        if output is None:
            output = _legacy_messages(a, "gen_ai.completion") or ev_out or None
        captured = messages is not None or output is not None
        if not captured:
            draft.content_missing.add("model.request.messages")
        system = maybe_json(a.get("gen_ai.system_instructions"))
        params = {k[len("gen_ai.request."):]: v for k, v in a.items()
                  if k.startswith("gen_ai.request.") and k != "gen_ai.request.model"}
        model = a.get("gen_ai.request.model") or a.get("gen_ai.response.model") or "unknown"
        req = {"provider": provider, "model": model, "messages": messages if messages is not None else [],
               "params": params, "content_captured": captured, "import": src}
        if system is not None:
            req["system"] = system
        tools = maybe_json(a.get("gen_ai.tool.definitions"))
        if tools is not None:
            req["tools"] = tools
        draft.add(start, "model.request", req, actor=f"import:{SOURCE}", key=f"{span_id}:req")
        usage = {k[len("gen_ai.usage."):]: v for k, v in a.items() if k.startswith("gen_ai.usage.")}
        finish = a.get("gen_ai.response.finish_reasons")
        resp = {"provider": provider, "model": a.get("gen_ai.response.model") or model,
                "response": output, "usage": usage, "provider_request_id": a.get("gen_ai.response.id") or "",
                "stop_reason": ",".join(finish) if isinstance(finish, list) else (finish or ""),
                "content_captured": captured, "error": error, "import": src}
        draft.add(end, "model.response", resp, actor=f"model:{provider}", key=f"{span_id}:resp",
                  parent_key=f"{span_id}:req")
    elif op == "execute_tool":
        name = a.get("gen_ai.tool.name") or span.get("name", "unknown")
        args = maybe_json(a.get("gen_ai.tool.call.arguments"))
        result = maybe_json(a.get("gen_ai.tool.call.result"))
        if args is None:
            draft.content_missing.add("tool.call.args")
        call_id = a.get("gen_ai.tool.call.id") or span_id
        draft.add(start, "tool.call", {"tool": name, "args": args, "call_id": call_id,
                                       "tool_type": a.get("gen_ai.tool.type"), "import": src},
                  key=f"{span_id}:call")
        draft.add(end, "tool.result", {"tool": name, "call_id": call_id, "result": result, "error": error,
                                       "import": src},
                  actor=f"tool:{name}", parent_key=f"{span_id}:call")
    elif op == "retrieval":
        docs = maybe_json(a.get("gen_ai.retrieval.documents"))
        if docs is None:
            draft.content_missing.add("retrieval.result.documents")
        draft.add(end, "retrieval.result", {
            "query": a.get("gen_ai.retrieval.query.text") or "",
            "documents": [d if isinstance(d, dict) and "id" in d else {"id": str(i), "content": d}
                          for i, d in enumerate(docs or [])],
            "import": src}, actor="retriever:" + (a.get("gen_ai.data_source.id") or "unknown"))
    elif op in MEMORY_READ_OPS or op in MEMORY_WRITE_OPS:
        kind = "memory.read" if op in MEMORY_READ_OPS else "memory.write"
        draft.add(end if kind == "memory.read" else start, kind, {
            "store": a.get("gen_ai.memory.store.id") or "", "key": a.get("gen_ai.memory.record.id")
            or a.get("gen_ai.memory.query.text") or "", "value": maybe_json(a.get("gen_ai.memory.records")),
            "operation": op, "import": src})
    elif op == "invoke_agent":
        draft.agent_id = a.get("gen_ai.agent.name") or a.get("gen_ai.agent.id") or draft.agent_id
        if not span.get("parentSpanId"):
            draft.started, draft.ended = start, end
            draft.outcome = "error" if error else "completed"
            draft.error = error
    # other spans (HTTP, DB, framework internals) are not agent events


def import_otel(data: str | bytes | dict | list) -> list[ImportedRun]:
    if isinstance(data, (bytes, str)):
        docs = load_json_or_jsonl(data.decode() if isinstance(data, bytes) else data)
    else:
        docs = data if isinstance(data, list) else [data]
    by_trace: dict[str, RunDraft] = {}
    for doc in docs:
        for resource, span in _iter_spans(doc):
            trace_id = _hex_id(span.get("traceId") or span.get("trace_id")) or "unknown"
            draft = by_trace.setdefault(trace_id, RunDraft(SOURCE, trace_id))
            if draft.agent_id == "unknown" and resource.get("service.name"):
                draft.agent_id = resource["service.name"]
            _span_draft(draft, resource, span)
    return [build_run(d) for d in by_trace.values() if d.records]


def import_otel_file(path: str | Path) -> list[ImportedRun]:
    return import_otel(Path(path).read_text())
