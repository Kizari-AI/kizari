"""Record OpenAI Agents SDK runs through its tracing interface.

    from agents import Runner, add_trace_processor
    from kizari.integrations.openai_agents import KizariTracingProcessor, approve, reject

    add_trace_processor(KizariTracingProcessor())

    with kizari.run(trigger="ticket 4411"):
        result = await Runner.run(agent, "Refund order B2210")
        if result.interruptions:
            state = result.to_state()
            for item in result.interruptions:
                approve(state, item, approver="human:ops@example.com")
            result = await Runner.run(agent, state)

The processor turns spans into events when they end:

* function spans: ``tool.call`` then ``tool.result``, with the span's input,
  output and error. MCP tools keep the SDK's ``mcp_data``. When the SDK marks a
  span as rejected at approval, the result gets ``executed: false`` and
  ``rejected: true``. (In 0.27 a call rejected on resume opens no span at all,
  so its rejection is recorded only by ``reject()`` below.)
* response and generation spans: ``model.request`` then ``model.response``
  (turn off with ``models=False`` when the model client is already wrapped
  with ``kizari.wrap``, so each call is recorded once).
* handoff and guardrail spans: ``x.openai_agents.handoff`` and
  ``x.openai_agents.guardrail``.

Spans are recorded at their end because the SDK fills in a function span's
input during the call. Each event carries the span's own ``started_at`` and
``ended_at``. For an agent used as a tool, the inner agent's events therefore
come before the outer ``tool.call``; ``span_id`` and ``parent_span_id`` keep
the nesting.

A function span that ends with neither output nor error is recorded as
``tool.call`` alone, marked ``span_output: "none"``. The SDK ends a span that
way when the call pauses for approval, when the tool returns None, and for
every call when ``trace_include_sensitive_data`` is off, and a trace cannot
tell these apart. No result is claimed for it.

Spans go to the run current when they end (or the ``run=`` given). Outside
any run, each ``Runner.run`` call gets a run of its own, ended when its
workflow span ends, unless ``run_per_trace=False``. Keep a paused run and its
resume inside one ``kizari.run()`` so the approvals land in the same run as
the tool calls.

Approvals happen in your code, not in a span, so record them with
``approve()`` and ``reject()`` instead of calling the ``RunState`` methods
directly. ``request_id`` is the model's ``call_id`` for that tool call, which
also appears in the recorded model response. Function spans do not carry that
id, so the link from an approval to its ``tool.call`` is through the model
response, not a shared id.

Content follows the SDK's ``trace_include_sensitive_data`` setting: when it
is off, spans hold no inputs or outputs and the events say so.
"""

from __future__ import annotations

import re
import threading
from typing import Any

from ..recorder.core import Recorder, Run, get_recorder
from ._common import approver_actor, check_approver, log, parse_json, target_run

SOURCE = "openai_agents"

try:  # subclass the SDK's interface when it is installed; the methods are all we rely on
    from agents.tracing import TracingProcessor as _Base
except Exception:  # pragma: no cover - exercised only without the SDK
    _Base = object  # type: ignore[assignment,misc]


def _span_meta(span: Any) -> dict[str, Any]:
    out = {"source": SOURCE, "span_id": getattr(span, "span_id", None)}
    for key in ("parent_id", "started_at", "ended_at"):
        value = getattr(span, key, None)
        if value:
            out["parent_span_id" if key == "parent_id" else key] = value
    return {k: v for k, v in out.items() if v is not None}


def _span_error(span: Any) -> str | None:
    err = getattr(span, "error", None)
    if not err:
        return None
    if isinstance(err, dict):
        message = err.get("message") or "error"
        data = err.get("data")
    else:
        message = getattr(err, "message", None) or str(err)
        data = getattr(err, "data", None)
    return f"{message}: {data}" if data else str(message)


_REJECTION = re.compile(r"Tool execution for \S+ was manually rejected by user\.")


def _rejected(span: Any) -> bool:
    """The SDK marks a call rejected at approval with exactly this error; the tool did not run.

    Anything else, including a tool's own error that mentions a rejection, leaves execution status unknown.
    """
    err = getattr(span, "error", None)
    data = err.get("data") if isinstance(err, dict) else getattr(err, "data", None)
    text = data.get("error") if isinstance(data, dict) else None
    return isinstance(text, str) and _REJECTION.fullmatch(text) is not None


class KizariTracingProcessor(_Base):  # type: ignore[misc,valid-type]
    """An OpenAI Agents SDK trace processor that writes Kizari events."""

    def __init__(self, recorder: Recorder | None = None, *, run: Run | None = None, models: bool = True,
                 run_per_trace: bool = True):
        self._recorder = recorder
        self._run = run
        self._models = models
        self._run_per_trace = run_per_trace
        self._lock = threading.Lock()
        self._traces: dict[str, tuple[Run, bool]] = {}  # trace_id -> (run, owned by this processor)

    # ------------------------------------------------------------ traces
    def on_trace_start(self, trace: Any) -> None:
        try:
            self._attach(trace.trace_id, getattr(trace, "name", "") or "")
        except Exception as exc:  # never break the agent over capture
            log.warning("kizari: trace start not recorded: %s", exc)

    def _attach(self, trace_id: str, name: str) -> Run | None:
        """The run for a trace: the pinned or current run, else (optionally) a run of its own."""
        with self._lock:
            entry = self._traces.get(trace_id)
        if entry is not None and not entry[0].closed:
            return entry[0]
        run = target_run(self._run)
        owned = False
        if run is None and self._run_per_trace:
            rec = self._recorder or get_recorder()
            if rec is not None:
                run = rec.start_run(trigger=SOURCE, subject=name, trace_id=trace_id)
                owned = True
        if run is not None:
            with self._lock:
                self._traces[trace_id] = (run, owned)
        return run

    def _end_owned(self, trace_id: str) -> None:
        with self._lock:
            entry = self._traces.pop(trace_id, None)
        if entry and entry[1]:
            try:
                entry[0].end("completed")
            except Exception as exc:
                log.warning("kizari: trace end not recorded: %s", exc)

    def on_trace_end(self, trace: Any) -> None:
        self._end_owned(getattr(trace, "trace_id", ""))

    # ------------------------------------------------------------ spans
    def on_span_start(self, span: Any) -> None:
        return None

    def on_span_end(self, span: Any) -> None:
        trace_id = getattr(span, "trace_id", "") or ""
        try:
            # A run resumed from a RunState continues its trace without a new trace start.
            run = self._attach(trace_id, "")
            if run is None:
                return
            data = span.span_data
            kind = getattr(data, "type", "")
            if kind == "function":
                self._function(run, span, data)
            elif kind in ("response", "generation") and self._models:
                self._model(run, span, data, kind)
            elif kind == "handoff":
                run.record("x.openai_agents.handoff", {"from_agent": data.from_agent, "to_agent": data.to_agent,
                                                       **_span_meta(span)})
            elif kind == "guardrail":
                run.record("x.openai_agents.guardrail", {"name": data.name, "triggered": bool(data.triggered),
                                                         **_span_meta(span)})
        except Exception as exc:
            log.warning("kizari: span %s not recorded: %s", getattr(span, "span_id", "?"), exc)
        if getattr(span, "parent_id", None) is None:
            self._end_owned(trace_id)  # the workflow's root span: one Runner.run call is over

    def _function(self, run: Run, span: Any, data: Any) -> None:
        meta = _span_meta(span)
        call_id = meta.get("span_id", "")
        call = {"tool": data.name, "args": parse_json(data.input) if data.input is not None else None,
                "call_id": call_id, **meta}
        if data.input is None:
            call["content_captured"] = False
        if getattr(data, "mcp_data", None):
            call["mcp"] = data.mcp_data
        error = _span_error(span)
        if data.output is None and error is None:
            # The SDK ends a span this way when the call pauses for approval, when the tool
            # returned None, and whenever sensitive data is off. A trace cannot tell these apart,
            # so no tool.result is claimed.
            call["span_output"] = "none"
            run.record("tool.call", call)
            return
        call_event = run.record("tool.call", call)
        result = {"tool": data.name, "call_id": call_id, "result": data.output, "error": error, **meta}
        if _rejected(span):
            result["executed"] = False
            result["rejected"] = True
        run.record("tool.result", result, actor=f"tool:{data.name}", parent_id=call_event)

    def _model(self, run: Run, span: Any, data: Any, kind: str) -> None:
        meta = _span_meta(span)
        if kind == "response":
            response = getattr(data, "response", None)
            model = str(getattr(response, "model", None) or "unknown")
            request = {"provider": "openai", "model": model, "endpoint": "responses",
                       "messages": data.input if data.input is not None else [], **meta}
            if data.input is None:
                request["content_captured"] = False
            req = run.record("model.request", request)
            run.record("model.response", {"model": model, "response": response, "usage": getattr(data, "usage", None),
                                          "error": _span_error(span), **meta}, actor=f"model:{model}",
                       parent_id=req)
        else:
            model = str(getattr(data, "model", None) or "unknown")
            request = {"provider": "openai", "model": model, "endpoint": "generation",
                       "messages": data.input if data.input is not None else [],
                       "params": getattr(data, "model_config", None) or {}, **meta}
            if data.input is None:
                request["content_captured"] = False
            req = run.record("model.request", request)
            run.record("model.response", {"model": model, "output": data.output, "usage": data.usage,
                                          "error": _span_error(span), **meta}, actor=f"model:{model}",
                       parent_id=req)

    def shutdown(self) -> None:
        with self._lock:
            owned = [r for r, own in self._traces.values() if own]
            self._traces.clear()
        for r in owned:
            try:
                r.end("incomplete", "trace processor shut down before the trace ended")
            except Exception:
                pass
        rec = self._recorder or get_recorder()
        if rec is not None:
            rec.flush(5)

    def force_flush(self) -> None:
        rec = self._recorder or get_recorder()
        if rec is not None:
            rec.flush(5)


# ---------------------------------------------------------------- approvals


def _approval_details(item: Any) -> tuple[str, str, dict[str, Any]]:
    raw = getattr(item, "raw_item", None)

    def get(obj: Any, key: str) -> Any:
        return obj.get(key) if isinstance(obj, dict) else getattr(obj, key, None)

    name = getattr(item, "tool_name", None) or get(raw, "name") or "unknown"
    call_id = get(raw, "call_id") or get(raw, "id") or ""
    details: dict[str, Any] = {"arguments": parse_json(get(raw, "arguments"))}
    agent = getattr(getattr(item, "agent", None), "name", None)
    if agent:
        details["agent"] = agent
    return str(name), str(call_id), details


def _request(item: Any, approver: str, run: Run | None) -> tuple[Run | None, str | None, str]:
    """Best-effort approval.request. Returns the run written to, the request's event id and the call id."""
    target = target_run(run)
    if target is None:
        log.warning("kizari: no current run; approval for %s not recorded", getattr(item, "tool_name", "a tool"))
        return None, None, ""
    try:
        name, call_id, details = _approval_details(item)
        req = target.record("approval.request", {"action": name, "details": details, "approver": approver,
                                                 "request_id": call_id, "source": f"{SOURCE}.run_state"})
        return target, req, call_id
    except Exception as exc:  # never block the decision over capture
        log.warning("kizari: approval.request not recorded: %s", exc)
        return target, None, ""


def _decision(target: Run | None, req: str | None, call_id: str, item: Any, decision: str, approver: str,
              reason: str, extra: dict[str, Any]) -> str | None:
    """Best-effort approval.decision, written only after the SDK accepted the decision."""
    if target is None:
        return None
    try:
        if not call_id:
            call_id = _approval_details(item)[1]
        return target.record("approval.decision", {"decision": decision, "approver": approver, "reason": reason,
                                                   "request_id": call_id, "source": f"{SOURCE}.run_state", **extra},
                             actor=approver_actor(approver), parent_id=req)
    except Exception as exc:
        log.warning("kizari: approval.decision not recorded: %s", exc)
        return None


def approve(state: Any, item: Any, *, approver: str, reason: str = "", always: bool = False,
            run: Run | None = None) -> str | None:
    """Record the request, call ``state.approve(item)``, then record the decision.

    The SDK call happens exactly once, whatever happens to capture. If it raises, the exception
    propagates and no decision is recorded. Returns the decision's event id, or None.
    """
    check_approver(approver)
    target, req, call_id = _request(item, approver, run)
    state.approve(item, always_approve=always)
    return _decision(target, req, call_id, item, "approved", approver, reason, {"always": True} if always else {})


def reject(state: Any, item: Any, *, approver: str, reason: str = "", always: bool = False,
           rejection_message: str | None = None, run: Run | None = None) -> str | None:
    """Record the request, call ``state.reject(item)``, then record the decision (same rules as ``approve``)."""
    check_approver(approver)
    target, req, call_id = _request(item, approver, run)
    state.reject(item, always_reject=always, rejection_message=rejection_message)
    extra: dict[str, Any] = {"always": True} if always else {}
    if rejection_message is not None:
        extra["rejection_message"] = rejection_message
    return _decision(target, req, call_id, item, "rejected", approver, reason, extra)


__all__ = ["KizariTracingProcessor", "approve", "reject"]
