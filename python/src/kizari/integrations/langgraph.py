"""Record LangGraph (and LangChain) runs: model calls, tool executions and interrupt approvals.

    from langgraph.types import Command
    from kizari.integrations.langgraph import KizariCallbackHandler, ask_approval, respond

    def approval_gate(state):
        # ToolNode runs every call on the message, so ask about every one before routing there.
        calls = state["messages"][-1].tool_calls
        answers = [ask_approval(c["name"], {"input": c["args"]}, request_id=c["id"]) for c in calls]
        return Command(goto="tools" if all(a["approved"] for a in answers) else "refused")

    with kizari.run(trigger="ticket 4411"):
        config = {"configurable": {"thread_id": "4411"}, "callbacks": [KizariCallbackHandler()]}
        result = graph.invoke({"messages": [("user", "Refund order B2210")]}, config)
        while result.get("__interrupt__"):
            item = result["__interrupt__"][0]
            approved = ask_operator(item.value)  # your own review step; returns True or False
            answer = respond(item, approved=approved, approver="human:ops@example.com")
            result = graph.invoke(Command(resume={item.id: answer}), config)

``KizariCallbackHandler`` is a LangChain callback handler. Pass it in the
``callbacks`` of the config you invoke the graph with; LangGraph hands it to
every node, model and tool below.

* chat model and LLM calls: ``model.request`` then ``model.response``
  (turn off with ``models=False`` when the model client is already wrapped
  with ``kizari.wrap``, so each call is recorded once).
* tool runs: ``tool.call`` then ``tool.result``, paired by LangChain's own
  run id, which is unique per execution. ``call_id`` is the model's tool call
  id when the framework passes it (``ToolNode`` does). The arguments are what
  the tool received after LangChain parsed them; a tool that takes one string
  is recorded with that string, never parsed.

Messages keep the provider's raw copy of tool arguments as JSON text
(``additional_kwargs``). That text is parsed before recording so field
redaction applies to it as it does to the parsed ``tool_calls``.

Each event carries the graph position LangGraph reports (``node``, ``step``,
``thread_id``, ``checkpoint_ns``). A ``tool.call`` also names the recorded
``model.response`` that asked for it (``model_response_event``) when exactly
one recorded response has a tool call with the same id, tool and arguments,
not counting responses from another graph thread.

LangGraph runs a node again from its first line when the graph resumes after
an interrupt. Tools that ran before the interrupt in that node therefore run
again, and each execution is recorded as its own ``tool.call`` and
``tool.result``. A tool that pauses at an interrupt gets a ``tool.result``
with ``interrupted: true`` and no result or error: the code before the
interrupt ran, the rest did not.

Approvals use LangGraph's ``interrupt``. ``ask_approval()`` calls it for you.
The first time, the graph pauses and an ``approval.request`` is recorded with
LangGraph's interrupt id. When the node runs again on resume, ``interrupt``
returns the answer and nothing more is recorded. ``respond()`` records the
person's ``approval.decision``, linked to the request with the same interrupt
id, and returns the value to resume with. A decision for an interrupt whose
request is not in this run (asked in an earlier process, or raised by code
that does not use ``ask_approval``) is recorded with a request built from
the interrupt itself, marked ``source: langgraph.respond``.

Callbacks and nodes run in the context of the ``invoke`` call, so the run
current there is used; pass ``run=`` to pin one. Keep a paused graph and its
resume inside one ``kizari.run()`` so the approval lands in the same run as
the tool calls.

No import of LangGraph or LangChain happens until one of these is used.
"""

from __future__ import annotations

import hashlib
import threading
import weakref
from typing import Any

from ..canonical import canonical_bytes
from ..recorder.core import Run
from ..recorder.encode import to_jsonable
from ._common import approver_actor, check_approver, log, parse_json, target_run

SOURCE = "langgraph"
KIND = "kizari.approval"

try:  # subclass LangChain's handler when it is installed; the methods are all we rely on
    from langchain_core.callbacks import BaseCallbackHandler as _Base
except Exception:  # pragma: no cover - exercised only without LangChain
    _Base = object  # type: ignore[assignment,misc]


# ------------------------------------------------------------------ shared state

class _State:
    def __init__(self) -> None:
        self.models: dict[str, tuple[str | None, Any]] = {}  # LangChain run id -> (model.request event id, thread id)
        self.tools: dict[str, tuple[str | None, str, str]] = {}  # LangChain run id -> (tool.call event id, tool, call id)
        self.origins: list[tuple[bytes, str, Any]] = []  # (tool call identity, model.response event id, thread id)
        # interrupt id -> [(approval.request event id, identity of the interrupt value)]
        self.requests: dict[str, list[tuple[str | None, bytes | None]]] = {}


_states: "weakref.WeakKeyDictionary[Run, _State]" = weakref.WeakKeyDictionary()
_lock = threading.Lock()


def _state(run: Run) -> _State:
    with _lock:
        st = _states.get(run)
        if st is None:
            st = _states[run] = _State()
        return st


def _lossy(value: Any) -> bool:
    if isinstance(value, dict):
        return any(k in ("$repr", "$truncated") or _lossy(v) for k, v in value.items())
    if isinstance(value, list):
        return any(_lossy(v) for v in value)
    return False


def _identity(*parts: Any) -> bytes | None:
    """Canonical bytes of the parts as the recorder would store them; None when not exactly encodable.

    A value with no identity matches nothing.
    """
    try:
        value = to_jsonable(list(parts))
        if _lossy(value):
            return None
        return canonical_bytes(value)
    except Exception:
        return None


def _position(metadata: Any) -> dict[str, Any]:
    out: dict[str, Any] = {}
    if isinstance(metadata, dict):
        for key, name in (("langgraph_node", "node"), ("langgraph_step", "step"), ("thread_id", "thread_id"),
                          ("langgraph_checkpoint_ns", "checkpoint_ns")):
            if metadata.get(key) is not None:
                out[name] = metadata[key]
    return out


def _structured_text(value: Any) -> Any:
    """JSON text of an object or array, parsed so field redaction applies; anything else unchanged."""
    if isinstance(value, str) and value.lstrip()[:1] in ("{", "["):
        return parse_json(value)
    return value


def _tool_content(content: Any) -> Any:
    """A ToolMessage's content with JSON object/array text parsed, also inside its text blocks.

    LangChain turns a dict or list a tool returns into JSON text before it reaches callbacks and
    message history. Only the recorded copy is parsed; the graph keeps what it had.
    """
    if isinstance(content, list):
        return [{**b, "text": _structured_text(b["text"])} if isinstance(b, dict) and isinstance(b.get("text"), str)
                else _structured_text(b) for b in content]
    return _structured_text(content)


def _parse_raw_arguments(value: Any) -> Any:
    """Messages as stored, with JSON text that carries fields parsed so redaction applies to it.

    LangChain keeps the provider's copy of tool arguments next to the parsed ``tool_calls``:
    ``additional_kwargs.tool_calls[].function.arguments``, the older
    ``additional_kwargs.function_call.arguments`` and ``tool_call_chunks[].args``. A tool
    message's content is JSON text when the tool returned a dict or list. Left as text, a field
    the redactor masks elsewhere would stay readable here.
    """
    if isinstance(value, list):
        return [_parse_raw_arguments(v) for v in value]
    if not isinstance(value, dict):
        return value
    out = {k: _parse_raw_arguments(v) for k, v in value.items()}
    if isinstance(out.get("tool_call_id"), str) and "content" in out:  # a tool message
        out["content"] = _tool_content(out["content"])
    extra = out.get("additional_kwargs")
    if isinstance(extra, dict):
        for call in extra.get("tool_calls") or []:
            fn = call.get("function") if isinstance(call, dict) else None
            if isinstance(fn, dict) and isinstance(fn.get("arguments"), str):
                fn["arguments"] = parse_json(fn["arguments"])
        fn = extra.get("function_call")
        if isinstance(fn, dict) and isinstance(fn.get("arguments"), str):
            fn["arguments"] = parse_json(fn["arguments"])
    chunks = out.get("tool_call_chunks")
    for chunk in chunks if isinstance(chunks, list) else []:
        if isinstance(chunk, dict) and isinstance(chunk.get("args"), str):
            chunk["args"] = parse_json(chunk["args"])
    return out


def _messages(value: Any) -> Any:
    return _parse_raw_arguments(to_jsonable(value))


STRUCTURED_ERROR = "tool error (structured content, see error_content)"


def _is_interrupt(error: Any) -> bool:
    return any(c.__name__ == "GraphInterrupt" and c.__module__.startswith("langgraph") for c in type(error).__mro__)


def _interrupts(error: Any) -> list[Any]:
    """The Interrupt objects a GraphInterrupt carries."""
    args = getattr(error, "args", ())
    found = args[0] if args else ()
    return list(found) if isinstance(found, (list, tuple)) else []


# ------------------------------------------------------------------ callback handler

class KizariCallbackHandler(_Base):  # type: ignore[misc,valid-type]
    """A LangChain callback handler that writes Kizari events."""

    raise_error = False  # LangChain logs a handler error and carries on
    run_inline = True  # record in the caller's context and order

    def __init__(self, *, run: Run | None = None, models: bool = True):
        self._run = run
        self._models = models

    def _target(self) -> tuple[Run, _State] | None:
        run = target_run(self._run)
        return None if run is None else (run, _state(run))

    # ---- models
    def on_chat_model_start(self, serialized: Any, messages: Any, *, run_id: Any, metadata: Any = None, **kwargs: Any) -> None:
        batch = list(messages or [])
        self._model_start(serialized, batch[0] if len(batch) == 1 else batch, "chat", run_id, metadata, kwargs)

    def on_llm_start(self, serialized: Any, prompts: Any, *, run_id: Any, metadata: Any = None, **kwargs: Any) -> None:
        batch = list(prompts or [])
        self._model_start(serialized, batch[0] if len(batch) == 1 else batch, "completion", run_id, metadata, kwargs)

    def _model_start(self, serialized: Any, messages: Any, endpoint: str, run_id: Any, metadata: Any, kwargs: dict) -> None:
        if not self._models:
            return
        try:
            t = self._target()
            if t is None:
                return
            run, st = t
            meta = metadata if isinstance(metadata, dict) else {}
            params = dict(kwargs.get("invocation_params") or {})
            tools = params.pop("tools", None)
            model = meta.get("ls_model_name") or params.get("model") or params.get("model_name") \
                or (serialized or {}).get("name") or "unknown"
            payload: dict[str, Any] = {
                "provider": str(meta.get("ls_provider") or "unknown"), "model": str(model), "endpoint": endpoint,
                "messages": _messages(messages), "params": params, "call_id": str(run_id), "source": SOURCE,
                **_position(meta),
            }
            if tools is not None:
                payload["tools"] = tools
            st.models[str(run_id)] = (run.record("model.request", payload), meta.get("thread_id"))
        except Exception as exc:
            log.warning("kizari: model.request not recorded: %s", exc)

    def on_llm_end(self, response: Any, *, run_id: Any, **kwargs: Any) -> None:
        if not self._models:
            return
        try:
            t = self._target()
            if t is None:
                return
            run, st = t
            known = str(run_id) in st.models
            parent, thread = st.models.pop(str(run_id), (None, None))
            generations = [g for batch in (getattr(response, "generations", None) or []) for g in batch]
            messages = [getattr(g, "message", None) for g in generations]
            content: Any = [m if m is not None else getattr(g, "text", None) for g, m in zip(generations, messages)]
            first = next((m for m in messages if m is not None), None)
            meta = getattr(first, "response_metadata", None) or {}
            llm_output = getattr(response, "llm_output", None) or {}
            model = meta.get("model_name") or meta.get("model") or llm_output.get("model_name") or "unknown"
            payload: dict[str, Any] = {
                "model": str(model), "content": _messages(content),
                "usage": getattr(first, "usage_metadata", None) or llm_output.get("token_usage"),
                "finish_reason": meta.get("finish_reason") or meta.get("stop_reason"),
                "response_id": getattr(first, "id", None), "call_id": str(run_id), "source": SOURCE,
            }
            if not known:
                payload["request_not_recorded"] = True
            event = run.record("model.response", payload, actor=f"model:{model}", parent_id=parent)
            if event:
                for m in messages:
                    for call in getattr(m, "tool_calls", None) or []:
                        key = _identity(call.get("id") or "", call.get("name") or "", call.get("args"))
                        if key is not None:
                            st.origins.append((key, event, thread))
        except Exception as exc:
            log.warning("kizari: model.response not recorded: %s", exc)

    def on_llm_error(self, error: BaseException, *, run_id: Any, **kwargs: Any) -> None:
        if not self._models:
            return
        try:
            t = self._target()
            if t is None:
                return
            run, st = t
            known = str(run_id) in st.models
            parent, _thread = st.models.pop(str(run_id), (None, None))
            payload: dict[str, Any] = {"model": "unknown", "content": None, "error": f"{type(error).__name__}: {error}",
                                       "call_id": str(run_id), "source": SOURCE}
            if not known:
                payload["request_not_recorded"] = True
            run.record("model.response", payload, parent_id=parent)
        except Exception as exc:
            log.warning("kizari: model error not recorded: %s", exc)

    # ---- tools
    def on_tool_start(self, serialized: Any, input_str: Any, *, run_id: Any, metadata: Any = None,
                      inputs: Any = None, **kwargs: Any) -> None:
        try:
            t = self._target()
            if t is None:
                return
            run, st = t
            name = str((serialized or {}).get("name") or kwargs.get("name") or "unknown")
            call_id = str(kwargs.get("tool_call_id") or "")
            # With no structured input the tool takes one string: keep it as given ("true" stays text).
            args = inputs if inputs is not None else input_str
            payload: dict[str, Any] = {"tool": name, "args": args, "call_id": call_id, "source": SOURCE,
                                       "lc_run_id": str(run_id), **_position(metadata)}
            key = _identity(call_id, name, args) if call_id else None
            if key is not None:
                # A response recorded for another graph thread did not ask for this call.
                thread = metadata.get("thread_id") if isinstance(metadata, dict) else None
                origins = [event for k, event, origin_thread in st.origins
                           if k == key and (thread is None or origin_thread is None or origin_thread == thread)]
                if len(origins) == 1:
                    payload["model_response_event"] = origins[0]
                elif origins:
                    payload["model_response_candidates"] = origins
            st.tools[str(run_id)] = (run.record("tool.call", payload), name, call_id)
        except Exception as exc:
            log.warning("kizari: tool.call not recorded: %s", exc)

    def _tool_done(self, run_id: Any, fields: dict[str, Any], kwargs: dict) -> None:
        t = self._target()
        if t is None:
            return
        run, st = t
        known = st.tools.pop(str(run_id), None)
        parent, name, call_id = known if known else (None, str(kwargs.get("name") or "unknown"),
                                                     str(kwargs.get("tool_call_id") or ""))
        payload: dict[str, Any] = {"tool": name, "call_id": call_id, "result": None, "error": None, **fields,
                                   "source": SOURCE, "lc_run_id": str(run_id)}
        if known is None:
            payload["call_not_recorded"] = True
        run.record("tool.result", payload, actor=f"tool:{name}", parent_id=parent)

    def on_tool_end(self, output: Any, *, run_id: Any, **kwargs: Any) -> None:
        try:
            fields: dict[str, Any] = {"result": output}
            if getattr(output, "tool_call_id", None) is not None and hasattr(output, "content"):  # a ToolMessage
                # A dict or list the tool returned arrives as JSON text; parse it so redaction sees the fields.
                content = _tool_content(to_jsonable(output.content))
                fields = {"result": content}
                if content != output.content:
                    fields["result_from_json_text"] = True
                if getattr(output, "status", None) == "error":
                    # Plain text is the error. Structured content goes whole under error_content, where
                    # redaction applies; no text is copied out of it, since any field may be redacted.
                    if isinstance(content, str):
                        fields = {"result": None, "error": content, "tool_message_status": "error"}
                    else:
                        fields = {"result": None, "error": STRUCTURED_ERROR, "error_content": content,
                                  "tool_message_status": "error"}
                if getattr(output, "artifact", None) is not None:
                    fields["artifact"] = output.artifact
            self._tool_done(run_id, fields, kwargs)
        except Exception as exc:
            log.warning("kizari: tool.result not recorded: %s", exc)

    def on_tool_error(self, error: BaseException, *, run_id: Any, **kwargs: Any) -> None:
        try:
            if _is_interrupt(error):
                # The tool paused at an interrupt: neither a result nor a failure.
                ids = [str(getattr(i, "id", "")) for i in _interrupts(error)]
                self._tool_done(run_id, {"interrupted": True, "interrupt_ids": ids}, kwargs)
            else:
                self._tool_done(run_id, {"error": f"{type(error).__name__}: {error}"}, kwargs)
        except Exception as exc:
            log.warning("kizari: tool error not recorded: %s", exc)


# ------------------------------------------------------------------ approvals

def _default_request_id(action: str, details: Any) -> str:
    key = _identity(action, details)
    return "" if key is None else "req_" + hashlib.sha256(key).hexdigest()[:16]


def ask_approval(action: str, details: Any = None, *, request_id: str | None = None, run: Run | None = None) -> Any:
    """Pause the graph for a person's decision on ``action`` and return their answer.

    Call it inside a node or a tool, where you would call ``interrupt``. The
    interrupt value is ``{"type": "kizari.approval", "action", "details",
    "request_id"}``. The first call pauses the graph and records an
    ``approval.request``; when the node runs again on resume the answer is
    returned (what ``respond()`` built, or whatever the graph was resumed with).
    """
    if not isinstance(action, str) or not action.strip():
        raise ValueError("action must name what needs approval, for example the tool name")
    from langgraph.types import interrupt  # imported here so the package needs no LangGraph

    rid = request_id if request_id is not None else _default_request_id(action, details)
    value = {"type": KIND, "action": action, "details": details, "request_id": rid}
    try:
        return interrupt(value)
    except BaseException as exc:
        if _is_interrupt(exc):
            try:
                _record_request(run, exc, value)
            except Exception as err:
                log.warning("kizari: approval.request not recorded: %s", err)
        raise


def _record_request(run: Run | None, exc: BaseException, value: dict[str, Any]) -> None:
    target = target_run(run)
    if target is None:
        log.warning("kizari: no current run; approval request for %s not recorded", value["action"])
        return
    st = _state(target)
    key = _identity(value)
    raised = _interrupts(exc)
    # The interrupt this call raised: the one carrying this value (others can be raised alongside it).
    mine = [i for i in raised if key is not None and _identity(getattr(i, "value", None)) == key]
    if not mine and len(raised) == 1:
        mine = raised
    for item in mine[:1]:
        iid = str(getattr(item, "id", ""))
        known = st.requests.setdefault(iid, [])
        if any(k == key for _, k in known):
            return  # the same pending interrupt raised again; already recorded
        event = target.record("approval.request", {
            "action": value["action"], "details": value["details"], "request_id": value["request_id"],
            "interrupt_id": iid, "source": f"{SOURCE}.interrupt"})
        known.append((event, key))
        return
    # LangGraph did not hand back an interrupt with this value; record the request without an id.
    target.record("approval.request", {"action": value["action"], "details": value["details"],
                                       "request_id": value["request_id"], "source": f"{SOURCE}.interrupt"})


def respond(interrupt: Any, *, approved: bool, approver: str, reason: str = "", resume: Any = None,
            run: Run | None = None) -> Any:
    """Record a person's decision on a pending interrupt and return the value to resume with.

    ``interrupt`` is an item of the result's ``__interrupt__`` list. The
    return value is ``{"approved", "approver", "reason"}``, or ``resume``
    when you pass one (for nodes that expect another shape). Resume with
    ``Command(resume={interrupt.id: value})`` or ``Command(resume=value)``.
    """
    check_approver(approver)
    if not isinstance(approved, bool):
        raise TypeError("approved must be True or False")
    answer = resume if resume is not None else {"approved": approved, "approver": approver, "reason": reason}
    try:
        target = target_run(run)
        if target is None:
            log.warning("kizari: no current run; approval decision not recorded")
            return answer
        st = _state(target)
        value = getattr(interrupt, "value", None)
        iid = str(getattr(interrupt, "id", "") or "")
        ours = isinstance(value, dict) and value.get("type") == KIND
        action = str(value.get("action") or "unknown") if ours else "interrupt"
        details = value.get("details") if ours else {"value": value}
        rid = str(value.get("request_id") or "") if ours else iid
        known = st.requests.get(iid, []) if iid else []
        key = _identity(value)
        same = [event for event, k in known if k is not None and k == key]
        extra: dict[str, Any] = {}
        if len(same) == 1:
            parent = same[0]
        else:
            # Not asked in this run, or the value differs from the recorded request: record it as given here.
            own: dict[str, Any] = {"action": action, "details": details, "approver": approver, "request_id": rid,
                                   "interrupt_id": iid, "source": f"{SOURCE}.respond"}
            if known:
                # A request with this interrupt id is recorded but its value is not this one.
                own["association"] = "mismatch"
                own["candidate_requests"] = [event for event, _ in known]
                extra["association"] = "mismatch"
            parent = target.record("approval.request", own)
        decision: dict[str, Any] = {"decision": "approved" if approved else "rejected", "approver": approver,
                                    "request_id": rid, "reason": reason, "interrupt_id": iid,
                                    "source": f"{SOURCE}.respond", **extra}
        if resume is not None:
            decision["resume"] = resume
        target.record("approval.decision", decision, actor=approver_actor(approver), parent_id=parent)
    except Exception as exc:
        log.warning("kizari: approval.decision not recorded: %s", exc)
    return answer
