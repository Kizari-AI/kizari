"""Record a Claude Agent SDK agent's tool calls and permission decisions.

    from claude_agent_sdk import ClaudeAgentOptions, query
    from kizari.integrations.claude_agent_sdk import KizariHooks

    kz = KizariHooks()
    options = ClaudeAgentOptions(
        hooks=kz.hooks(),                                          # tool.call and tool.result
        can_use_tool=kz.permissions(my_can_use_tool, approver="policy:refunds"),
    )
    with kizari.run(trigger="ticket 4411"):
        async for message in query(prompt="...", options=options):
            ...

``hooks()`` registers ``PreToolUse``, ``PostToolUse`` and ``PostToolUseFailure``
callbacks. Each one records and returns an empty result, so it never allows,
denies or changes a tool call. Calls are linked by the SDK's ``tool_use_id``,
which is kept as ``call_id`` on both events.

``permissions()`` wraps your ``can_use_tool`` callback. Each request becomes
``approval.request`` before your callback runs and ``approval.decision`` after
it returns, with ``request_id`` set to the same ``tool_use_id``. ``approver``
names who decides: a person (``human:ops@example.com``) or a policy
(``policy:refunds``). The record says what the callback decided; it does not
prove that a person looked at the request unless your callback asks one.
If the callback raises or returns something other than an allow or deny
result, the request is left without a decision.

Hooks run on the SDK's own tasks. Pass ``run=`` when the client is created
outside the ``kizari.run()`` block; otherwise the run current when each hook
fires is used.
"""

from __future__ import annotations

import threading
import weakref
from typing import Any, Awaitable, Callable

from ..recorder.core import Run
from ._common import approver_actor, check_approver, log, target_run

SOURCE = "claude_agent_sdk"
_CONTEXT_KEYS = ("session_id", "agent_id", "agent_type")


def _context(data: Any) -> dict[str, Any]:
    if not isinstance(data, dict):
        return {}
    return {k: data[k] for k in _CONTEXT_KEYS if data.get(k)}


class KizariHooks:
    """Hook callbacks and a permission wrapper for one agent configuration."""

    def __init__(self, run: Run | None = None):
        self._run = run
        self._lock = threading.Lock()
        # Per run, (session_id, tool_use_id) -> event_id of its tool.call. Weak, so an ended run's
        # unmatched calls go with it; a shared instance never links one run's result to another's call.
        self._calls: weakref.WeakKeyDictionary[Run, dict[tuple[str, str], str]] = weakref.WeakKeyDictionary()

    # ------------------------------------------------------------ hooks
    def hooks(self, matcher: str | None = None) -> dict[str, list[Any]]:
        """The ``hooks=`` value for ``ClaudeAgentOptions``. ``matcher`` limits recording to some tools."""
        from claude_agent_sdk import HookMatcher

        return {
            "PreToolUse": [HookMatcher(matcher=matcher, hooks=[self.pre_tool_use])],
            "PostToolUse": [HookMatcher(matcher=matcher, hooks=[self.post_tool_use])],
            "PostToolUseFailure": [HookMatcher(matcher=matcher, hooks=[self.post_tool_use_failure])],
        }

    async def pre_tool_use(self, input_data: Any, tool_use_id: str | None, context: Any) -> dict:
        try:
            run = target_run(self._run)
            if run is not None:
                tid = input_data.get("tool_use_id") or tool_use_id or ""
                name = input_data.get("tool_name", "unknown")
                event_id = run.record("tool.call", {"tool": name, "args": input_data.get("tool_input", {}),
                                                    "call_id": tid, "source": SOURCE, **_context(input_data)})
                if event_id and tid:
                    with self._lock:
                        self._calls.setdefault(run, {})[_key(input_data, tid)] = event_id
        except Exception as exc:  # never break the agent over capture
            log.warning("kizari: PreToolUse not recorded: %s", exc)
        return {}

    async def post_tool_use(self, input_data: Any, tool_use_id: str | None, context: Any) -> dict:
        self._result(input_data, tool_use_id, result=input_data.get("tool_response"), error=None)
        return {}

    async def post_tool_use_failure(self, input_data: Any, tool_use_id: str | None, context: Any) -> dict:
        error = input_data.get("error") or "tool failed"
        if input_data.get("is_interrupt"):
            error = f"interrupted: {error}"
        self._result(input_data, tool_use_id, result=None, error=str(error))
        return {}

    def _result(self, input_data: Any, tool_use_id: str | None, *, result: Any, error: str | None) -> None:
        try:
            run = target_run(self._run)
            if run is None:
                return
            tid = input_data.get("tool_use_id") or tool_use_id or ""
            name = input_data.get("tool_name", "unknown")
            with self._lock:
                pending = self._calls.get(run)
                parent = pending.pop(_key(input_data, tid), None) if pending is not None and tid else None
            payload = {"tool": name, "call_id": tid, "result": result, "error": error, "source": SOURCE,
                       **_context(input_data)}
            if parent is None:
                # No tool.call was seen for this id (hook registered late, or a matcher mismatch).
                payload["call_not_recorded"] = True
            if "duration_ms" in input_data:
                payload["latency_ms"] = input_data["duration_ms"]
            run.record("tool.result", payload, actor=f"tool:{name}", parent_id=parent)
        except Exception as exc:
            log.warning("kizari: PostToolUse not recorded: %s", exc)

    # ------------------------------------------------------------ permissions
    def permissions(self, can_use_tool: Callable[..., Awaitable[Any]], *, approver: str) -> Callable[..., Awaitable[Any]]:
        """Wrap a ``can_use_tool`` callback so each decision is recorded."""
        check_approver(approver)
        actor = approver_actor(approver)

        async def recorded(tool_name: str, tool_input: dict[str, Any], context: Any) -> Any:
            run = target_run(self._run)
            tid = getattr(context, "tool_use_id", None) or ""
            req = None
            if run is not None:
                details: dict[str, Any] = {"input": tool_input}
                agent_id = getattr(context, "agent_id", None)
                if agent_id:
                    details["agent_id"] = agent_id
                try:
                    req = run.record("approval.request", {"action": tool_name, "details": details,
                                                          "approver": approver, "request_id": tid,
                                                          "source": f"{SOURCE}.can_use_tool"})
                except Exception as exc:
                    log.warning("kizari: approval.request not recorded: %s", exc)
            result = await can_use_tool(tool_name, tool_input, context)
            run = target_run(self._run)
            decision = _decision(result, approver, tid)
            if decision is None:
                log.warning("kizari: can_use_tool returned %r; no approval.decision recorded", type(result).__name__)
            elif run is not None:
                try:
                    run.record("approval.decision", decision, actor=actor, parent_id=req)
                except Exception as exc:
                    log.warning("kizari: approval.decision not recorded: %s", exc)
            return result

        return recorded


def _key(input_data: Any, tool_use_id: str) -> tuple[str, str]:
    return (str(input_data.get("session_id") or "") if isinstance(input_data, dict) else "", tool_use_id)


def _decision(result: Any, approver: str, request_id: str) -> dict[str, Any] | None:
    behavior = getattr(result, "behavior", None)
    if behavior is None and isinstance(result, dict):
        behavior = result.get("behavior")
    if behavior not in ("allow", "deny"):
        return None  # not a result the SDK defines; leave the request without a decision
    decision = "approved" if behavior == "allow" else "rejected"
    out: dict[str, Any] = {"decision": decision, "approver": approver, "request_id": request_id,
                           "reason": "", "source": f"{SOURCE}.can_use_tool"}
    message = getattr(result, "message", None)
    if isinstance(message, str):
        out["reason"] = message
    if getattr(result, "interrupt", False):
        out["interrupt"] = True
    updated = getattr(result, "updated_input", None)
    if updated is not None:
        out["updated_input"] = updated  # the tool runs with these arguments, not the requested ones
    return out
