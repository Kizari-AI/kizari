"""Import LangSmith run exports.

Input: a JSON array or JSONL of LangSmith runs (the Run data format: id,
name, run_type, start_time, end_time, inputs, outputs, error,
parent_run_id, trace_id, dotted_order, extra, prompt_tokens and so on), as
returned by ``Client.list_runs`` or a bulk export. One Kizari run is made
per trace_id.

* ``llm`` runs: model.request at start_time, model.response at end_time
* ``tool`` runs: tool.call and tool.result
* ``retriever`` runs: retrieval.result
* the root run (no parent_run_id) sets the run's start, end, outcome and agent name
* ``chain``, ``prompt``, ``parser``, ``embedding`` runs are structure, not agent events
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .base import (
    ImportedRun,
    RunDraft,
    build_run,
    first,
    load_json_or_jsonl,
    maybe_json,
)

SOURCE = "langsmith"


def _model_info(run: dict) -> tuple[str, str, dict]:
    extra = run.get("extra") or {}
    meta = extra.get("metadata") or {}
    inv = extra.get("invocation_params") or {}
    provider = first(meta, "ls_provider", default=None) or inv.get("_type") or "unknown"
    model = first(meta, "ls_model_name", default=None) or first(inv, "model", "model_name", default=None)
    if model is None:
        out = run.get("outputs") or {}
        model = out.get("model") or (out.get("llm_output") or {}).get("model_name") or "unknown"
    params = {k: v for k, v in inv.items() if k not in ("model", "model_name", "_type", "tools")}
    for k in ("ls_temperature", "ls_max_tokens", "ls_stop"):
        if k in meta:
            params.setdefault(k[3:], meta[k])
    return str(provider), str(model), params


def _messages(inputs: dict) -> Any:
    if not isinstance(inputs, dict):
        return inputs
    if "messages" in inputs:
        msgs = inputs["messages"]
        # LangChain chat models log a batch: [[...]] for one prompt
        if isinstance(msgs, list) and len(msgs) == 1 and isinstance(msgs[0], list):
            return msgs[0]
        return msgs
    if "prompts" in inputs:
        return [{"role": "user", "content": p} for p in inputs["prompts"]]
    if "prompt" in inputs:
        return [{"role": "user", "content": inputs["prompt"]}]
    return [inputs]


def _usage(run: dict) -> dict:
    u = {k: run[k] for k in ("prompt_tokens", "completion_tokens", "total_tokens") if run.get(k) is not None}
    out = run.get("outputs") or {}
    meta_usage = out.get("usage_metadata") or out.get("usage") or (out.get("llm_output") or {}).get("token_usage")
    if isinstance(meta_usage, dict):
        u.setdefault("detail", meta_usage)
    return u


def _tool_args(inputs: Any) -> Any:
    if isinstance(inputs, dict) and set(inputs) == {"input"}:
        return maybe_json(inputs["input"])
    return inputs


def _tool_output(outputs: Any) -> Any:
    if isinstance(outputs, dict) and set(outputs) == {"output"}:
        return maybe_json(outputs["output"])
    return outputs


def _documents(outputs: Any) -> list[dict]:
    docs = (outputs or {}).get("documents", []) if isinstance(outputs, dict) else outputs or []
    out = []
    for i, d in enumerate(docs):
        if isinstance(d, dict):
            meta = d.get("metadata") or {}
            out.append({"id": str(d.get("id") or meta.get("id") or meta.get("source") or i),
                        "source": str(meta.get("source", "")), "content": d.get("page_content", d.get("content")),
                        "metadata": meta})
        else:
            out.append({"id": str(i), "content": d})
    return out


def import_langsmith(data: str | bytes | list[dict]) -> list[ImportedRun]:
    runs = load_json_or_jsonl(data.decode() if isinstance(data, bytes) else data) if isinstance(data, (str, bytes)) else data
    drafts: dict[str, RunDraft] = {}
    for run in runs:
        trace_id = str(run.get("trace_id") or run.get("id"))
        draft = drafts.setdefault(trace_id, RunDraft(SOURCE, trace_id))
        rid = str(run.get("id"))
        start, end = run.get("start_time"), run.get("end_time") or run.get("start_time")
        src = {"source": SOURCE, "run_id": rid, "parent_run_id": run.get("parent_run_id"),
               "name": run.get("name"), "run_type": run.get("run_type"),
               "dotted_order": run.get("dotted_order"), "start": start, "end": run.get("end_time")}
        rtype = run.get("run_type")
        error = run.get("error")

        if not run.get("parent_run_id"):
            draft.agent_id = str(run.get("name") or draft.agent_id)
            draft.started, draft.ended = start, end
            draft.outcome = "error" if error else ("completed" if run.get("end_time") else "unknown")
            draft.error = error

        if rtype == "llm":
            provider, model, params = _model_info(run)
            inputs = run.get("inputs") or {}
            req = {"provider": provider, "model": model, "messages": _messages(inputs), "params": params,
                   "import": src}
            tools = ((run.get("extra") or {}).get("invocation_params") or {}).get("tools")
            if tools is not None:
                req["tools"] = tools
            draft.add(start, "model.request", req, key=f"{rid}:req")
            resp = {"provider": provider, "model": model, "response": run.get("outputs"),
                    "usage": _usage(run), "provider_request_id": "", "stop_reason": "", "error": error,
                    "import": src}
            draft.add(end, "model.response", resp, actor=f"model:{provider}", parent_key=f"{rid}:req")
        elif rtype == "tool":
            name = str(run.get("name") or "unknown")
            draft.add(start, "tool.call", {"tool": name, "args": _tool_args(run.get("inputs")), "call_id": rid,
                                           "import": src}, key=f"{rid}:call")
            draft.add(end, "tool.result", {"tool": name, "call_id": rid, "result": _tool_output(run.get("outputs")),
                                           "error": error, "import": src},
                      actor=f"tool:{name}", parent_key=f"{rid}:call")
        elif rtype == "retriever":
            inputs = run.get("inputs") or {}
            draft.add(end, "retrieval.result", {"query": str(inputs.get("query", inputs)),
                                                "documents": _documents(run.get("outputs")), "import": src},
                      actor=f"retriever:{run.get('name') or 'unknown'}")
    return [build_run(d) for d in drafts.values() if d.records]


def import_langsmith_file(path: str | Path) -> list[ImportedRun]:
    return import_langsmith(Path(path).read_text())
