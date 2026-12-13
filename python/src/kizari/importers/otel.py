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


def _legacy_messages(attrs: dict, prefix: str, parse=maybe_json) -> list[dict]:
    """gen_ai.prompt.0.role / gen_ai.prompt.0.content style attributes."""
    rows: dict[int, dict] = defaultdict(dict)
    for k, v in attrs.items():
        if k.startswith(prefix + "."):
            parts = k[len(prefix) + 1:].split(".", 1)
            if parts[0].isdigit() and len(parts) == 2:
                rows[int(parts[0])][parts[1]] = parse(v)
    return [rows[i] for i in sorted(rows)]


def _event_messages(span: dict, parse=maybe_json) -> tuple[list[dict], list[dict]]:
    inputs, outputs = [], []
    for ev in span.get("events") or []:
        name = ev.get("name", "")
        a = _attrs(ev.get("attributes"))
        body = parse(a.get("gen_ai.event.content") or a.get("content") or a.get("body"))
        msg = {"role": name.split(".")[1] if name.count(".") >= 2 else name, "content": body, **{
            k: parse(v) for k, v in a.items() if k not in ("gen_ai.event.content", "content", "body")}}
        if name in ("gen_ai.system.message", "gen_ai.user.message", "gen_ai.assistant.message",
                    "gen_ai.tool.message", "gen_ai.content.prompt"):
            inputs.append(msg)
        elif name in ("gen_ai.choice", "gen_ai.content.completion"):
            outputs.append(msg)
    return inputs, outputs


STRUCTURED_ERROR = "error (structured content, see error_structured)"


def _text(payload: dict, name: str, value: Any, parse) -> None:
    """Set a field the schema types as text. JSON object or array text goes whole under
    ``<name>_structured`` instead, where field redaction reaches it, and the text field is left empty."""
    parsed = parse(value)
    if parsed is None or isinstance(parsed, str):
        payload[name] = parsed or ""
    else:
        payload[name] = ""
        payload[name + "_structured"] = parsed


def _failure(payload: dict, error: Any, parse) -> None:
    """Name a failed span on an event that has no error field of its own; a successful span adds nothing."""
    if error is None:
        return
    parsed = parse(error)
    if isinstance(parsed, str):
        payload["error"] = parsed
    else:
        payload["error"] = STRUCTURED_ERROR
        payload["error_structured"] = parsed


def _span_draft(draft: Any, resource: dict, span: dict, *, origin: str = "import",
                request_actor: str | None = f"import:{SOURCE}", parse=maybe_json) -> None:
    """Map one span to events on ``draft``.

    The live span processor (``kizari.integrations.otel``) uses the same mapping with its own
    ``draft``, payload key (``origin``), actor and JSON text parser, so an imported trace and a
    live one are read by the same rules.
    """
    a = _attrs(span.get("attributes"))
    op = a.get("gen_ai.operation.name")
    span_id = _hex_id(span.get("spanId") or span.get("span_id")) or ""
    start = iso_from_unix_nanos(span.get("startTimeUnixNano") or span.get("start_time_unix_nano") or 0)
    end = iso_from_unix_nanos(span.get("endTimeUnixNano") or span.get("end_time_unix_nano") or 0)
    status = span.get("status") or {}
    # A span marked as failed is an error even when it gives no type and no message.
    failed = status.get("code") in (2, "STATUS_CODE_ERROR")
    error = a.get("error.type") or ((status.get("message") or "error") if failed else None)
    src = {"source": SOURCE, "span_id": span_id, "parent_span_id": _hex_id(span.get("parentSpanId")),
           "span_name": span.get("name"), "start": start, "end": end}

    provider = a.get("gen_ai.provider.name") or a.get("gen_ai.system") or resource.get("gen_ai.provider.name") or "unknown"
    if op is None and any(k.startswith(("gen_ai.prompt", "gen_ai.completion")) for k in a) and "gen_ai.request.model" in a:
        op = "chat"

    if op in MODEL_OPS:
        messages = parse(a.get("gen_ai.input.messages"))
        output = parse(a.get("gen_ai.output.messages"))
        ev_in, ev_out = _event_messages(span, parse)
        if messages is None:
            messages = _legacy_messages(a, "gen_ai.prompt", parse) or ev_in or None
        if output is None:
            output = _legacy_messages(a, "gen_ai.completion", parse) or ev_out or None
        # Each side says for itself whether its content was there: one side present does not vouch for the other.
        asked, answered = messages is not None, output is not None
        if not (asked or answered):
            draft.content_missing.add("model.request.messages")
        system = parse(a.get("gen_ai.system_instructions"))
        params = {k[len("gen_ai.request."):]: parse(v) for k, v in a.items()
                  if k.startswith("gen_ai.request.") and k != "gen_ai.request.model"}
        model = a.get("gen_ai.request.model") or a.get("gen_ai.response.model") or "unknown"
        req = {"provider": provider, "model": model, "messages": messages if messages is not None else [],
               "params": params, "content_captured": asked, origin: src}
        if system is not None:
            req["system"] = system
        tools = parse(a.get("gen_ai.tool.definitions"))
        if tools is not None:
            req["tools"] = tools
        draft.add(start, "model.request", req, actor=request_actor, key=f"{span_id}:req")
        usage = {k[len("gen_ai.usage."):]: v for k, v in a.items() if k.startswith("gen_ai.usage.")}
        finish = a.get("gen_ai.response.finish_reasons")
        resp = {"provider": provider, "model": a.get("gen_ai.response.model") or model,
                "response": output, "usage": usage, "provider_request_id": a.get("gen_ai.response.id") or "",
                "stop_reason": ",".join(finish) if isinstance(finish, list) else (finish or ""),
                "content_captured": answered, "error": None, origin: src}
        if error is not None:
            _failure(resp, error, parse)
        draft.add(end, "model.response", resp, actor=f"model:{provider}", key=f"{span_id}:resp",
                  parent_key=f"{span_id}:req")
    elif op == "execute_tool":
        name = a.get("gen_ai.tool.name") or span.get("name", "unknown")
        args = parse(a.get("gen_ai.tool.call.arguments"))
        result = parse(a.get("gen_ai.tool.call.result"))
        if args is None:
            draft.content_missing.add("tool.call.args")
        call_id = a.get("gen_ai.tool.call.id") or span_id
        draft.add(start, "tool.call", {"tool": name, "args": args, "call_id": call_id,
                                       "tool_type": a.get("gen_ai.tool.type"), origin: src},
                  key=f"{span_id}:call")
        res = {"tool": name, "call_id": call_id, "result": result, "error": None, origin: src}
        _failure(res, error, parse)
        draft.add(end, "tool.result", res, actor=f"tool:{name}", parent_key=f"{span_id}:call")
    elif op == "retrieval":
        docs = parse(a.get("gen_ai.retrieval.documents"))
        if docs is None:
            draft.content_missing.add("retrieval.result.documents")
        found = {"documents": [d if isinstance(d, dict) and "id" in d else {"id": str(i), "content": d}
                               for i, d in enumerate(docs if isinstance(docs, list) else [])],
                 origin: src}
        _text(found, "query", a.get("gen_ai.retrieval.query.text"), parse)
        _failure(found, error, parse)  # a failed search is not an empty result
        draft.add(end, "retrieval.result", found, actor="retriever:" + (a.get("gen_ai.data_source.id") or "unknown"))
    elif op in MEMORY_READ_OPS or op in MEMORY_WRITE_OPS:
        kind = "memory.read" if op in MEMORY_READ_OPS else "memory.write"
        mem = {"store": a.get("gen_ai.memory.store.id") or "", "value": parse(a.get("gen_ai.memory.records")),
               "operation": op, origin: src}
        _text(mem, "key", a.get("gen_ai.memory.record.id") or a.get("gen_ai.memory.query.text"), parse)
        _failure(mem, error, parse)  # a failed write or delete must not read as one that happened
        draft.add(end if kind == "memory.read" else start, kind, mem)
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
