"""Import Langfuse trace exports.

Accepted inputs, as JSON or JSONL:

* observation rows of the public API ``GET /api/public/v2/observations``
  (camelCase fields: traceId, startTime, parentObservationId, modelParameters,
  usageDetails; the trace's name as traceName), one row each or a page
  ``{"data": [...], "meta": {...}}``. Langfuse Cloud removed the older trace
  reads (``GET /api/public/traces/{id}``) in November 2026.
* traces with nested observations, as the older trace read returned them
* flat observation rows, as written by the blob storage export (snake_case
  fields: trace_id, start_time, parent_observation_id, model_parameters,
  usage_details), optionally mixed with trace rows

Observation types (Langfuse, 2026): SPAN, GENERATION, EVENT, AGENT, TOOL,
CHAIN, RETRIEVER, EVALUATOR, EMBEDDING, GUARDRAIL.

* GENERATION: model.request at start, model.response at end
* TOOL: tool.call and tool.result
* RETRIEVER: retrieval.result
* EVENT and GUARDRAIL: kept as x.langfuse.event and x.langfuse.guardrail
* AGENT without a parent: names the agent; SPAN, CHAIN, EVALUATOR, EMBEDDING: structure only
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Callable

from .base import (
    ImportedRun,
    RunDraft,
    build_run,
    first,
    load_json_or_jsonl,
    maybe_json,
    normalize_ts,
    ts_key,
)

SOURCE = "langfuse"


def _g(d: dict, camel: str, snake: str | None = None, default: Any = None) -> Any:
    snake = snake or "".join("_" + c.lower() if c.isupper() else c for c in camel)
    return first(d, camel, snake, default=default)


def _documents(output: Any) -> list[dict]:
    output = maybe_json(output)
    docs = output.get("documents", output) if isinstance(output, dict) else output
    out = []
    for i, d in enumerate(docs if isinstance(docs, list) else [docs]):
        if isinstance(d, dict):
            meta = d.get("metadata") or {}
            out.append({"id": str(d.get("id") or meta.get("id") or meta.get("source") or i),
                        "source": str(meta.get("source", "")),
                        "content": d.get("page_content", d.get("content", d.get("text"))), "metadata": meta})
        else:
            out.append({"id": str(i), "content": d})
    return out


def _observation(draft: RunDraft, o: dict) -> None:
    oid = str(o.get("id"))
    otype = str(o.get("type") or "SPAN").upper()
    start = _g(o, "startTime")
    end = _g(o, "endTime") or start
    level = o.get("level")
    error = _g(o, "statusMessage") if level == "ERROR" else None
    src = {"source": SOURCE, "observation_id": oid, "parent_observation_id": _g(o, "parentObservationId"),
           "name": o.get("name"), "type": otype, "level": level, "start": start, "end": _g(o, "endTime")}
    meta = o.get("metadata") or {}
    if isinstance(meta, str):
        meta = maybe_json(meta) or {}

    if otype == "GENERATION":
        model = _g(o, "model") or _g(o, "providedModelName") or "unknown"
        provider = str((meta.get("provider") if isinstance(meta, dict) else None) or "unknown")
        inp = maybe_json(o.get("input"))
        req = {"provider": provider, "model": str(model),
               "messages": inp if isinstance(inp, list) else ([] if inp is None else [inp]),
               "params": maybe_json(_g(o, "modelParameters")) or {}, "import": src}
        tools = _g(o, "toolDefinitions")
        if tools:
            req["tools"] = maybe_json(tools)
        draft.add(start, "model.request", req, key=f"{oid}:req")
        usage = _g(o, "usageDetails") or o.get("usage") or {}
        resp = {"provider": provider, "model": str(model), "response": maybe_json(o.get("output")),
                "usage": maybe_json(usage), "provider_request_id": "", "stop_reason": "", "error": error,
                "completion_start_time": _g(o, "completionStartTime"), "import": src}
        draft.add(end, "model.response", resp, actor=f"model:{provider}", parent_key=f"{oid}:req")
    elif otype == "TOOL":
        name = str(o.get("name") or "unknown")
        draft.add(start, "tool.call", {"tool": name, "args": maybe_json(o.get("input")), "call_id": oid,
                                       "import": src}, key=f"{oid}:call")
        draft.add(end, "tool.result", {"tool": name, "call_id": oid, "result": maybe_json(o.get("output")),
                                       "error": error, "import": src},
                  actor=f"tool:{name}", parent_key=f"{oid}:call")
    elif otype == "RETRIEVER":
        inp = maybe_json(o.get("input"))
        query = inp.get("query", inp) if isinstance(inp, dict) else inp
        draft.add(end, "retrieval.result", {"query": query if isinstance(query, str) else str(query),
                                            "documents": _documents(o.get("output")), "import": src},
                  actor=f"retriever:{o.get('name') or 'unknown'}")
    elif otype in ("EVENT", "GUARDRAIL"):
        draft.add(start, f"x.langfuse.{otype.lower()}", {"name": o.get("name"), "input": maybe_json(o.get("input")),
                                                         "output": maybe_json(o.get("output")), "import": src})
    if not _g(o, "parentObservationId") and otype in ("AGENT", "SPAN", "CHAIN"):
        if otype == "AGENT":
            draft.agent_id = str(o.get("name") or draft.agent_id)
        draft.started = start or draft.started
        draft.ended = _g(o, "endTime") or draft.ended


def _stable(o: dict) -> tuple:
    start = _g(o, "startTime")
    try:
        when = ts_key(normalize_ts(start)) if start is not None else ("", "")
    except (ValueError, TypeError):
        when = ("", str(start))
    return (when, str(o.get("id")))


def import_langfuse(data: str | bytes | list[dict] | dict, *,
                    run_id_for: Callable[[str], str] | None = None) -> list[ImportedRun]:
    """Runs from Langfuse rows, one per trace.

    ``run_id_for`` maps a Langfuse trace id to the run id to use; every event id then follows
    from it (see :func:`build_run`). A sync passes it so a retried trace is the same run.
    """
    if isinstance(data, (str, bytes)):
        items = load_json_or_jsonl(data.decode() if isinstance(data, bytes) else data)
    else:
        items = data if isinstance(data, list) else [data]
    if len(items) == 1 and isinstance(items[0], dict) and isinstance(items[0].get("data"), list):
        items = items[0]["data"]  # paginated API response
    drafts: dict[str, RunDraft] = {}
    observations: list[dict] = []

    def draft_for(tid: str) -> RunDraft:
        return drafts.setdefault(tid, RunDraft(SOURCE, tid))

    for it in items:
        if not isinstance(it, dict):
            continue
        is_obs = "type" in it and _g(it, "traceId") is not None
        if is_obs:
            observations.append(it)
            continue
        tid = str(it.get("id"))
        d = draft_for(tid)
        d.agent_id = str(it.get("name") or d.agent_id)
        d.started = it.get("timestamp") or d.started
        for o in it.get("observations") or []:
            if isinstance(o, dict):
                o.setdefault("traceId", tid)
                observations.append(o)
    # A stable order before drafting: records with equal times keep the order they were added
    # in, so rows that come in another order (a retried read, another page size) must still
    # give the same run. Each observation's own records (request before response) stay together.
    observations.sort(key=_stable)
    for o in observations:
        d = draft_for(str(_g(o, "traceId")))
        name = _g(o, "traceName")
        if name and d.agent_id == "unknown":
            d.agent_id = str(name)
        _observation(d, o)
    for d in drafts.values():
        errs = [r for r in d.records if r.payload.get("error")]
        d.outcome = "error" if errs else "completed"
    return [build_run(d, run_id=run_id_for(d.source_trace_id) if run_id_for else None)
            for d in drafts.values() if d.records]


def import_langfuse_file(path: str | Path) -> list[ImportedRun]:
    return import_langfuse(Path(path).read_text())
