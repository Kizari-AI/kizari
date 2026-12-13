"""Record tool calls made through an MCP client session.

    from kizari.integrations.mcp_client import record_mcp

    session = record_mcp(session)              # mcp.ClientSession or mcp.Client
    with kizari.run(trigger="ticket 4411"):
        result = await session.call_tool("refund_order", {"order_id": "B2210", "amount": "800.00"})

Inside a recorded run each ``call_tool`` writes ``tool.call`` before the
request and ``tool.result`` after it, with the server's name and version
when the session knows them. A result the server marks ``isError`` is kept
in full and also named in ``error``. Every other attribute of the session
passes through untouched, and outside a run the proxy adds one context
lookup.

The record is what the MCP server returned to this client. Whether the
action happened in the system behind the server is a separate question,
answered by an independent export (``kizari reconcile``).
"""

from __future__ import annotations

import time
from typing import Any

from ..recorder.core import RecorderUnavailable, Run, get_recorder, suspended
from ._common import log, target_run

SOURCE = "mcp"


def _server_identity(session: Any, server: str | None) -> dict[str, Any]:
    out: dict[str, Any] = {}
    info = None
    try:
        info = getattr(session, "server_info", None)
        if callable(info):
            info = info()
    except Exception:  # an unconnected session may raise; identity is optional
        info = None
    name = getattr(info, "name", None)
    version = getattr(info, "version", None)
    if server:
        out["server"] = server
        if name and name != server:
            out["server_reported_name"] = name
    elif name:
        out["server"] = name
    if version:
        out["server_version"] = version
    return out


def _is_error(result: Any) -> bool:
    for attr in ("is_error", "isError"):
        value = getattr(result, attr, None)
        if isinstance(value, bool):
            return value
    if isinstance(result, dict):
        return bool(result.get("isError") or result.get("is_error"))
    return False


class RecordedMCPSession:
    """Proxy around an MCP client session that records ``call_tool``."""

    def __init__(self, session: Any, *, server: str | None = None, run: Run | None = None,
                 fail_closed: bool = False):
        if not callable(getattr(session, "call_tool", None)):
            raise TypeError("record_mcp needs an MCP client session with a call_tool method")
        self._kz_session = session
        self._kz_server = server
        self._kz_run = run
        self._kz_fail_closed = fail_closed

    def __getattr__(self, name: str) -> Any:
        return getattr(self._kz_session, name)

    async def __aenter__(self) -> "RecordedMCPSession":
        entered = await self._kz_session.__aenter__()
        if entered is not self._kz_session and entered is not None:
            self._kz_session = entered
        return self

    async def __aexit__(self, *exc: Any) -> Any:
        return await self._kz_session.__aexit__(*exc)

    async def call_tool(self, name: str, arguments: dict[str, Any] | None = None, *args: Any, **kwargs: Any) -> Any:
        pinned = self._kz_run
        run = target_run(pinned)
        # Health and fail-closed rules come from the recorder that owns the pinned or current run,
        # even after a pinned run has ended; outside a run, from the process default.
        if pinned is not None:
            rec = pinned.recorder
        else:
            rec = run.recorder if run is not None else get_recorder()
        if rec is not None:
            if self._kz_fail_closed and not rec.healthy:
                raise RecorderUnavailable(f"kizari capture is down; {name} is fail-closed")
            rec.check_tool(name)
            # A strict call pinned to a run that has ended could not be recorded at all.
            if pinned is not None and pinned.closed and (self._kz_fail_closed or name in rec.fail_closed_tools):
                raise RecorderUnavailable(f"kizari run {pinned.run_id} has ended; {name} is fail-closed")
        if run is None:
            return await self._kz_session.call_tool(name, arguments, *args, **kwargs)

        ident = _server_identity(self._kz_session, self._kz_server)
        call_id = None
        try:
            call_id = run.record("tool.call", {"tool": name, "args": arguments if arguments is not None else {},
                                               "source": SOURCE, "mcp": ident})
        except Exception as exc:  # never break the agent over capture
            log.warning("kizari: could not record MCP tool.call for %s: %s", name, exc)
        t0 = time.perf_counter()
        try:
            with suspended():
                result = await self._kz_session.call_tool(name, arguments, *args, **kwargs)
        except BaseException as exc:
            self._finish(run, name, call_id, ident, t0, None, f"{type(exc).__name__}: {exc}")
            raise
        self._finish(run, name, call_id, ident, t0, result,
                     "MCP server returned isError" if _is_error(result) else None)
        return result

    @staticmethod
    def _finish(run: Run, name: str, call_id: str | None, ident: dict, t0: float, result: Any,
                error: str | None) -> None:
        payload = {"tool": name, "result": result, "error": error, "source": SOURCE, "mcp": ident,
                   "latency_ms": round((time.perf_counter() - t0) * 1000, 3)}
        if call_id is not None:
            payload["call_id"] = call_id
        try:
            run.record("tool.result", payload, actor=f"tool:{name}", parent_id=call_id)
        except Exception as exc:
            log.warning("kizari: could not record MCP tool.result for %s: %s", name, exc)


def record_mcp(session: Any, *, server: str | None = None, run: Run | None = None,
               fail_closed: bool = False) -> RecordedMCPSession:
    """Wrap an MCP client session so its tool calls are recorded.

    ``server`` names the server when the session cannot (or to override a
    name the server reports about itself; both are kept). ``run`` pins the
    calls to one run instead of the run current in this context.
    ``fail_closed=True`` makes every tool on this session refuse to run
    while capture is down; the recorder's ``fail_closed_tools`` also apply.
    Both checks use the recorder of the run being written to (the pinned run,
    else the current one), and the process default outside a run.

    Wrapping an already recorded session returns one proxy, never two layers,
    so nothing is recorded twice. New options are added, ``fail_closed`` can
    only be turned on, and a different ``server`` or ``run`` from the one
    already set raises ``ValueError``.
    """
    if isinstance(session, RecordedMCPSession):
        # Re-wrapping never records twice: it returns one proxy around the same session.
        # Options already set must not change; new ones are added, and fail_closed only tightens.
        if server is not None and session._kz_server is not None and server != session._kz_server:
            raise ValueError(f"session is already recorded as server {session._kz_server!r}, not {server!r}")
        if run is not None and session._kz_run is not None and run is not session._kz_run:
            raise ValueError("session is already pinned to another run")
        merged = (server if server is not None else session._kz_server,
                  run if run is not None else session._kz_run,
                  fail_closed or session._kz_fail_closed)
        if merged == (session._kz_server, session._kz_run, session._kz_fail_closed):
            return session
        return RecordedMCPSession(session._kz_session, server=merged[0], run=merged[1], fail_closed=merged[2])
    return RecordedMCPSession(session, server=server, run=run, fail_closed=fail_closed)
