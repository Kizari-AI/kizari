"""Nondeterminism capture: clock reads, random values and generated IDs.

Replay (F10) re-runs agent glue code with stored model and tool
responses. For that run to follow the recorded path exactly, every value
the code got from the clock, a random generator or an ID generator must
be recorded and fed back. Two ways to capture:

1. Explicit helpers: ``kizari.now()``, ``kizari.time()``, ``kizari.uuid4()``,
   ``kizari.random()``, ``kizari.randint(a, b)``, ``kizari.choice(seq)``.
2. ``kizari.capture_nondeterminism()`` patches ``uuid.uuid4`` and the
   ``random`` module functions for the process. Values are recorded only
   inside a run and outside model and tool calls (library internals such
   as retry jitter are not agent decisions). Code that imported the
   functions by name before patching (``from random import random``) is
   not covered; use the helpers there. The clock is not patched, because
   libraries read it constantly.
"""

from __future__ import annotations

import datetime as _dt
import random as _random
import threading
import time as _time
import uuid as _uuid
from typing import Any, Callable, Sequence

from .core import capture_run

_guard = threading.local()


def _record(kind: str, value: Any, source: str) -> None:
    if getattr(_guard, "on", False):
        return
    run = capture_run()
    if run is None:
        return
    _guard.on = True
    try:
        run.record("nondeterminism", {"kind": kind, "value": value, "source": source},
                   actor=f"runtime:{source}")
    finally:
        _guard.on = False


def now(tz: _dt.tzinfo | None = _dt.timezone.utc) -> _dt.datetime:
    v = _dt.datetime.now(tz)
    _record("clock", v.isoformat(), "datetime.now")
    return v


def time() -> float:
    v = _time.time()
    _record("clock", v, "time.time")
    return v


def uuid4() -> _uuid.UUID:
    v = _ORIG["uuid4"]()
    _record("id", str(v), "uuid.uuid4")
    return v


def random() -> float:
    v = _ORIG["random"]()
    _record("random", v, "random.random")
    return v


def randint(a: int, b: int) -> int:
    v = _ORIG["randint"](a, b)
    _record("random", v, "random.randint")
    return v


def choice(seq: Sequence) -> Any:
    v = _ORIG["choice"](seq)
    _record("random", v if isinstance(v, (str, int, float, bool, type(None))) else repr(v), "random.choice")
    return v


_ORIG: dict[str, Callable] = {
    "uuid4": _uuid.uuid4,
    "random": _random.random,
    "randint": _random.randint,
    "choice": _random.choice,
    "uniform": _random.uniform,
}
_patched = False


def capture_nondeterminism() -> None:
    """Patch uuid.uuid4 and random.random/randint/choice/uniform for this process."""
    global _patched
    if _patched:
        return

    def uniform(a: float, b: float) -> float:
        v = _ORIG["uniform"](a, b)
        _record("random", v, "random.uniform")
        return v

    _uuid.uuid4 = uuid4
    _random.random = random
    _random.randint = randint
    _random.choice = choice
    _random.uniform = uniform
    _patched = True


def release_nondeterminism() -> None:
    global _patched
    _uuid.uuid4 = _ORIG["uuid4"]
    _random.random = _ORIG["random"]
    _random.randint = _ORIG["randint"]
    _random.choice = _ORIG["choice"]
    _random.uniform = _ORIG["uniform"]
    _patched = False
