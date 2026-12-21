"""Model client wrappers and the tool decorator.

``kizari.wrap(client)`` returns a proxy for an OpenAI or Anthropic client
(sync or async). Inside a recorded run, these calls are captured:

* OpenAI: ``chat.completions.create``, ``responses.create``
* Anthropic: ``messages.create``, ``beta.messages.create``

Each call writes model.request before the call and model.response after
it (or with ``error`` if it raised). ``stream=True`` is supported: the
response event is written when the stream is exhausted or closed, with
every chunk. Everything else on the client passes through untouched.
Outside a run, the proxy adds nothing but one context lookup.
"""

from __future__ import annotations

import functools
import inspect
import time
from typing import Any, Callable

from .core import current_run, get_recorder, suspended
from .encode import to_jsonable

_SPECS: dict[str, set[tuple[str, ...]]] = {
    "openai": {("chat", "completions", "create"), ("responses", "create")},
    "anthropic": {("messages", "create"), ("beta", "messages", "create")},
}

_CONTENT_KEYS = ("messages", "input", "system", "instructions", "tools", "model")


def _provider_of(client: Any) -> str:
    mod = type(client).__module__.split(".")[0]
    if mod in _SPECS:
        return mod
    raise TypeError(f"kizari.wrap supports OpenAI and Anthropic clients, not {type(client).__name__}")


def _request_payload(provider: str, path: tuple[str, ...], kwargs: dict) -> dict:
    params = {k: v for k, v in kwargs.items() if k not in _CONTENT_KEYS and not k.startswith("extra_")}
    out = {
        "provider": provider,
        "model": str(kwargs.get("model", "unknown")),
        "endpoint": ".".join(path),
        "messages": kwargs.get("messages", kwargs.get("input", [])),
        "params": params,
    }
    for k in ("system", "instructions", "tools"):
        if k in kwargs:
            out[k] = kwargs[k]
    return out


def _response_payload(provider: str, model: str, resp: Any, latency_ms: float) -> dict:
    raw = to_jsonable(resp)
    usage = raw.get("usage") if isinstance(raw, dict) else None
    stop = ""
    if isinstance(raw, dict):
        stop = raw.get("stop_reason") or raw.get("status") or ""
        choices = raw.get("choices")
        if not stop and isinstance(choices, list) and choices and isinstance(choices[0], dict):
            stop = choices[0].get("finish_reason") or ""
    return {
        "provider": provider,
        "model": str(raw.get("model", model)) if isinstance(raw, dict) else model,
        "response": raw,
        "usage": usage if isinstance(usage, dict) else {},
        "provider_request_id": str(raw.get("id", "")) if isinstance(raw, dict) else "",
        "stop_reason": str(stop),
        "latency_ms": round(latency_ms, 3),
    }


class _Stream:
    """Wraps a sync or async stream; records the response once it ends."""

    def __init__(self, inner: Any, finish: Callable[[list, BaseException | None], None]):
        self._inner = inner
        self._finish = finish
        self._chunks: list = []
        self._done = False

    def _close(self, exc: BaseException | None = None) -> None:
        if not self._done:
            self._done = True
            self._finish(self._chunks, exc)

    def __iter__(self):
        try:
            for chunk in self._inner:
                self._chunks.append(chunk)
                yield chunk
        except BaseException as exc:
            self._close(exc)
            raise
        self._close()

    async def __aiter__(self):
        try:
            async for chunk in self._inner:
                self._chunks.append(chunk)
                yield chunk
        except BaseException as exc:
            self._close(exc)
            raise
        self._close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        close = getattr(self._inner, "close", None)
        if callable(close):
            close()
        self._close(exc[1])

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        close = getattr(self._inner, "close", None)
        if callable(close):
            res = close()
            if inspect.isawaitable(res):
                await res
        self._close(exc[1])

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)


def _instrument(fn: Callable, provider: str, path: tuple[str, ...]) -> Callable:
    def before(kwargs: dict):
        run = current_run()
        if run is None:
            return None, None
        req_id = run.record("model.request", _request_payload(provider, path, kwargs))
        return run, req_id

    def after(run, req_id, kwargs, resp, exc, t0):
        latency = (time.perf_counter() - t0) * 1000
        model = str(kwargs.get("model", "unknown"))
        if exc is not None:
            payload = {"provider": provider, "model": model, "response": None,
                       "error": f"{type(exc).__name__}: {exc}", "latency_ms": round(latency, 3)}
        else:
            payload = _response_payload(provider, model, resp, latency)
        run.record("model.response", payload, actor=f"model:{provider}", parent_id=req_id)

    def stream_after(run, req_id, kwargs, t0):
        def finish(chunks, exc):
            latency = (time.perf_counter() - t0) * 1000
            payload = {"provider": provider, "model": str(kwargs.get("model", "unknown")), "response": None,
                       "stream_chunks": to_jsonable(chunks), "latency_ms": round(latency, 3)}
            if exc is not None and not isinstance(exc, GeneratorExit):
                payload["error"] = f"{type(exc).__name__}: {exc}"
            run.record("model.response", payload, actor=f"model:{provider}", parent_id=req_id)
        return finish

    def complete(run, req_id, kwargs, resp, t0):
        if kwargs.get("stream"):
            return _Stream(resp, stream_after(run, req_id, kwargs, t0))
        after(run, req_id, kwargs, resp, None, t0)
        return resp

    async def finish_async(run, req_id, kwargs, awaitable, t0):
        try:
            with suspended():
                resp = await awaitable
        except BaseException as exc:
            after(run, req_id, kwargs, None, exc, t0)
            raise
        return complete(run, req_id, kwargs, resp, t0)

    # Async SDK methods are not always coroutine functions (they may be
    # wrapped), so decide from the returned value instead.
    @functools.wraps(fn)
    def wrapper(*args, **kwargs):
        run, req_id = before(kwargs)
        if run is None:
            return fn(*args, **kwargs)
        t0 = time.perf_counter()
        try:
            with suspended():
                resp = fn(*args, **kwargs)
        except BaseException as exc:
            after(run, req_id, kwargs, None, exc, t0)
            raise
        if inspect.isawaitable(resp):
            return finish_async(run, req_id, kwargs, resp, t0)
        return complete(run, req_id, kwargs, resp, t0)
    return wrapper


class _Proxy:
    def __init__(self, target: Any, provider: str, path: tuple[str, ...]):
        object.__setattr__(self, "_k_target", target)
        object.__setattr__(self, "_k_provider", provider)
        object.__setattr__(self, "_k_path", path)

    def __getattr__(self, name: str) -> Any:
        target = object.__getattribute__(self, "_k_target")
        provider = object.__getattribute__(self, "_k_provider")
        path = object.__getattribute__(self, "_k_path") + (name,)
        attr = getattr(target, name)
        specs = _SPECS[provider]
        if path in specs and callable(attr):
            return _instrument(attr, provider, path)
        if any(s[: len(path)] == path for s in specs):
            return _Proxy(attr, provider, path)
        return attr

    def __setattr__(self, name: str, value: Any) -> None:
        setattr(object.__getattribute__(self, "_k_target"), name, value)

    def __repr__(self) -> str:
        return f"kizari.wrap({object.__getattribute__(self, '_k_target')!r})"


def wrap(client: Any) -> Any:
    """Record model calls made through an OpenAI or Anthropic client."""
    return _Proxy(client, _provider_of(client), ())


# ---------------------------------------------------------------- tools


def record_tool(fn: Callable | None = None, *, name: str | None = None, fail_closed: bool = False):
    """Record each call of a tool as tool.call and tool.result.

    ``fail_closed=True`` (or listing the tool in the recorder's
    ``fail_closed_tools``) makes the tool refuse to run while capture is
    down, for high-risk actions such as payments or deletes.
    """

    def decorate(f: Callable) -> Callable:
        tool = name or f.__name__
        sig = inspect.signature(f)

        def bound_args(args, kwargs) -> dict:
            try:
                b = sig.bind(*args, **kwargs)
                b.apply_defaults()
                return {k: v for k, v in b.arguments.items() if k not in ("self", "cls")}
            except TypeError:
                return {"args": list(args), "kwargs": kwargs}

        def guard() -> None:
            rec = get_recorder()
            if rec is None:
                return
            if fail_closed and not rec.healthy:
                from .core import RecorderUnavailable

                raise RecorderUnavailable(f"kizari capture is down; {tool} is fail-closed")
            rec.check_tool(tool)

        def start(args, kwargs):
            guard()
            run = current_run()
            if run is None:
                return None, None, 0.0
            call_id = run.record("tool.call", {"tool": tool, "args": bound_args(args, kwargs)})
            return run, call_id, time.perf_counter()

        def finish(run, call_id, t0, result, exc):
            payload = {"tool": tool, "call_id": call_id, "result": result if exc is None else None,
                       "error": None if exc is None else f"{type(exc).__name__}: {exc}",
                       "latency_ms": round((time.perf_counter() - t0) * 1000, 3)}
            run.record("tool.result", payload, actor=f"tool:{tool}", parent_id=call_id)

        if inspect.iscoroutinefunction(f):
            @functools.wraps(f)
            async def awrapped(*args, **kwargs):
                run, call_id, t0 = start(args, kwargs)
                if run is None:
                    return await f(*args, **kwargs)
                try:
                    with suspended():
                        result = await f(*args, **kwargs)
                except BaseException as exc:
                    finish(run, call_id, t0, None, exc)
                    raise
                finish(run, call_id, t0, result, None)
                return result
            return awrapped

        @functools.wraps(f)
        def wrapped(*args, **kwargs):
            run, call_id, t0 = start(args, kwargs)
            if run is None:
                return f(*args, **kwargs)
            try:
                with suspended():
                    result = f(*args, **kwargs)
            except BaseException as exc:
                finish(run, call_id, t0, None, exc)
                raise
            finish(run, call_id, t0, result, None)
            return result
        return wrapped

    return decorate(fn) if fn is not None else decorate


# ---------------------------------------------------------------- other event helpers


def _run_or_none():
    return current_run()


def record_retrieval(query: str, documents: list, source: str = "retriever") -> str | None:
    run = _run_or_none()
    return run.record("retrieval.result", {"query": query, "documents": documents},
                      actor=f"retriever:{source}") if run else None


def record_approval(action: str, details: Any, decision: str, approver: str, reason: str = "",
                    request_id: str | None = None) -> str | None:
    """Record a human approval: approval.request then approval.decision."""
    run = _run_or_none()
    if run is None:
        return None
    if decision not in ("approved", "rejected"):
        raise ValueError("decision must be 'approved' or 'rejected'")
    req = run.record("approval.request", {"action": action, "details": details, "approver": approver,
                                          "request_id": request_id or ""})
    return run.record("approval.decision", {"decision": decision, "approver": approver, "reason": reason,
                                            "request_id": request_id or ""},
                      actor=approver if ":" in approver else f"human:{approver}", parent_id=req)


def record_memory(op: str, key: str, value: Any = None, store: str = "default") -> str | None:
    run = _run_or_none()
    if run is None:
        return None
    if op not in ("read", "write"):
        raise ValueError("op must be 'read' or 'write'")
    return run.record(f"memory.{op}", {"store": store, "key": key, "value": value})


def record_grant(grant: Any, *, source: str = "") -> str | None:
    """Record a grant of authority the agent holds (``authority.grant``), as a ``kizari-grant/1`` version.

    The version is checked first (a malformed one raises ``kizari.grant.GrantError``). In the run it is the
    agent's own copy: the authority check labels it so, and prefers the issuer's exported history when given.
    ``source`` says where the agent got it (for example "workbench" or "oauth").
    """
    from ..grant import parse_version

    v = parse_version(grant)
    run = _run_or_none()
    if run is None:
        return None
    payload = {"grant": v.doc, "grant_hash": v.hash}
    if source:
        payload["source"] = source
    return run.record("authority.grant", payload)


def record_revoke(grant_id: str, reason: str = "", source: str = "") -> str | None:
    """Record that the agent learned a grant was revoked (``authority.revoke``), for example a refused token."""
    if not isinstance(grant_id, str) or not grant_id:
        raise ValueError("grant_id is required")
    run = _run_or_none()
    if run is None:
        return None
    return run.record("authority.revoke", {"grant_id": grant_id, "reason": reason, "source": source})


def record_use(call_id: str, grant_id: str, **facts: Any) -> str | None:
    """Cite a grant for a tool call already recorded (``call_id``), when ``use_grant`` cannot wrap the call.

    ``facts`` may be grant_hash, object, amount, amount_minor, currency and payee.
    """
    unknown = sorted(set(facts) - {"grant_hash", "object", "amount", "amount_minor", "currency", "payee"})
    if unknown:
        raise ValueError(f"unknown facts {unknown}")
    if not call_id or not isinstance(grant_id, str) or not grant_id:
        raise ValueError("call_id and grant_id are required")
    run = _run_or_none()
    if run is None:
        return None
    payload = {"grant_id": grant_id, **{k: v for k, v in facts.items() if v is not None}}
    return run.record("authority.use", payload, parent_id=call_id)
