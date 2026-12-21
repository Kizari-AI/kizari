"""Recorder core: runs, the capture queue and the background worker.

The hot path (inside the agent's own call) does as little as possible:
it converts the payload to canonical bytes (which is also the snapshot,
so later mutation by the agent cannot change the record), runs redaction,
assigns ``seq`` and ``event_id`` and puts the item on a queue. Hashing,
chaining, signing and upload happen on one background thread, in order.

This works because an event's hash excludes its signature: the chain can
be built first and signatures added after, so a signer that lives in
another process (the ``kizari keyd`` sidecar, or a KMS) never sits on the
agent's critical path.

Failure behaviour is fail-open by default. If the queue is full, an event
is not sequenced at all; the next event that fits is preceded by a ``gap``
event that says what was dropped, so the chain stays intact and honest.
If the sink is down, batches are retried, then spilled to a local
directory. With ``fail_closed_tools`` set, those tools refuse to run while
the recorder is unhealthy.
"""

from __future__ import annotations

import atexit
import contextlib
import contextvars
import logging
import queue
import threading
import time
from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Callable, Iterator

from ..canonical import sha256_hex
from ..crypto import Signer
from ..customers import current_customer, label as customer_label, salt_bytes
from ..events import SCHEMA_VERSION, blob_ref, event_hash, genesis_hash, is_known_type, signing_bytes, utc_now
from ..identity import clean_groups, clean_label, suffix_warning
from ..ids import new_ulid
from .encode import encode_payload
from .redact import Redactor
from .sinks import MemorySink, Sink

log = logging.getLogger("kizari")

CAPTURED_TYPES = (
    "config.snapshot", "model.request", "model.response", "tool.call", "tool.result",
    "retrieval.result", "memory.read", "memory.write", "approval.request", "approval.decision",
    "nondeterminism",
)

_current_run: contextvars.ContextVar["Run | None"] = contextvars.ContextVar("kizari_run", default=None)
_suspended: contextvars.ContextVar[bool] = contextvars.ContextVar("kizari_suspended", default=False)
_active_grant: contextvars.ContextVar["dict | None"] = contextvars.ContextVar("kizari_grant", default=None)


class RecorderUnavailable(RuntimeError):
    """Raised for fail-closed tools when capture is not working."""


@dataclass
class _Item:
    run: "Run"
    seq: int
    event_id: str
    parent_id: str | None
    ts: str
    type: str
    actor: str
    data: bytes


MAX_PENDING_DECLARES = 8      # inventories waiting to be delivered; more than that are counted and left out


@dataclass
class _Stop:
    done: threading.Event


@dataclass
class _Flush:
    done: threading.Event


@dataclass
class _Declare:
    doc: dict


class Run:
    """One recorded agent run. Use ``Recorder.run()`` to create it."""

    def __init__(self, recorder: "Recorder", run_id: str, actor: str):
        self.recorder = recorder
        self.run_id = run_id
        self.actor = actor
        self._lock = threading.Lock()
        self._seq = 0
        self._dropped: Counter[str] = Counter()
        self._prev_hash = genesis_hash(run_id)  # owned by the worker thread
        self.head_hash: str | None = None
        self.event_count = 0
        self.closed = False
        self.types_seen: set[str] = set()

    # ------------------------------------------------------------ capture
    def record(self, event_type: str, payload: Any, *, actor: str | None = None,
               parent_id: str | None = None) -> str | None:
        """Record one event. Returns its event_id, or None if it was dropped."""
        if not is_known_type(event_type):
            raise ValueError(f"unknown event type {event_type!r}")
        rec = self.recorder
        try:
            data = encode_payload(payload, rec.redactor, event_type)
        except Exception as exc:  # never break the agent over capture
            log.warning("kizari: could not encode %s payload: %s", event_type, exc)
            data = encode_payload({"error": f"payload not capturable: {type(exc).__name__}"}, None, event_type)
        ts = rec.clock()
        with self._lock:
            if self.closed:
                return None
            if not rec._has_room(2 if self._dropped else 1):
                self._dropped[event_type] += 1
                rec._note_drop()
                return None
            if self._dropped:
                gap = {"reason": "capture queue full; events dropped before sequencing",
                       "missing_types": sorted(self._dropped), "count": sum(self._dropped.values())}
                self._enqueue("gap", encode_payload(gap, None, "gap"), "recorder:kizari", None, ts)
                self._dropped.clear()
            event_id = self._enqueue(event_type, data, actor or self.actor, parent_id, ts)
            self.types_seen.add(event_type)
        if event_type == "tool.call":
            use = _active_grant.get()
            if use is not None:
                # A tool called inside kizari.use_grant(...) cites that grant: the use is the call's child.
                self.record("authority.use", use, parent_id=event_id)
        return event_id

    def _enqueue(self, event_type: str, data: bytes, actor: str, parent_id: str | None, ts: str) -> str:
        event_id = self.recorder.id_factory()
        item = _Item(self, self._seq, event_id, parent_id, ts, event_type, actor, data)
        self._seq += 1
        self.recorder._queue.put_nowait(item)
        return event_id

    def snapshot_config(self, **config: Any) -> str | None:
        """Record what the agent was told and allowed: system prompt, model, tools, permissions."""
        return self.record("config.snapshot", config)

    def end(self, outcome: str = "completed", error: str | None = None, **extra: Any) -> None:
        with self._lock:
            if self.closed:
                return
        payload = {"outcome": outcome, "error": error, **extra}
        if self._dropped:
            payload["dropped_before_end"] = dict(self._dropped)
        # run.end always gets a place, even when the queue is full
        data = encode_payload(payload, None, "run.end")
        with self._lock:
            if self.closed:
                return
            self._enqueue("run.end", data, self.actor, None, self.recorder.clock())
            self.closed = True

    # ------------------------------------------------------------ worker side
    def _seal(self, item: _Item) -> dict:
        p_hash = sha256_hex(item.data)
        env = {
            "v": SCHEMA_VERSION, "event_id": item.event_id, "run_id": self.run_id,
            "parent_id": item.parent_id, "seq": item.seq, "ts": item.ts, "type": item.type,
            "actor": item.actor, "payload_hash": p_hash, "payload_ref": blob_ref(p_hash),
            "prev_hash": self._prev_hash, "key_id": self.recorder.signer.key_id if self.recorder.signer else None,
            "sig": None,
        }
        self._prev_hash = event_hash(env)
        self.head_hash = self._prev_hash
        self.event_count = item.seq + 1
        return env


@dataclass
class RecorderStats:
    recorded: int = 0
    dropped: int = 0
    uploaded: int = 0
    upload_failures: int = 0
    spilled: int = 0
    sign_failures: int = 0
    declared: int = 0
    declare_failures: int = 0
    last_error: str | None = None


@dataclass
class Recorder:
    agent_id: str
    agent_version: str = "0"
    signer: Signer | None = None
    sink: Sink = field(default_factory=MemorySink)
    redactor: Redactor | None = None
    max_queue: int = 10_000
    batch_size: int = 200
    flush_interval: float = 0.5
    fail_closed_tools: frozenset[str] = frozenset()
    spill_dir: str | None = None
    max_retries: int = 3
    clock: Callable[[], str] = utc_now
    id_factory: Callable[[], str] = new_ulid
    customer_salt: str | bytes | None = field(default=None, repr=False)
    environment: str | None = None
    instance: str | None = None
    groups: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        # Read once, so a bad salt fails here and not inside an agent's run. None: ids as given.
        self._customer_salt = salt_bytes(self.customer_salt)
        self.fail_closed_tools = frozenset(self.fail_closed_tools)
        # Set up mistakes are raised here, once, never while the agent runs.
        self.environment = clean_label(self.environment, "environment")
        self.instance = clean_label(self.instance, "instance")
        self.groups = clean_groups(self.groups)
        hint = suffix_warning(self.agent_id)
        if hint:
            log.warning(hint)
        self._queue: queue.Queue = queue.Queue()
        # Inventories have their own small queue and thread: a sink that is slow to take one
        # must never hold up the events, which are the evidence.
        self._declares: queue.Queue = queue.Queue(maxsize=MAX_PENDING_DECLARES)
        self._declare_thread: threading.Thread | None = None
        self._declare_lock = threading.Lock()
        self._declares_idle = threading.Event()
        self._declares_idle.set()
        self._size_lock = threading.Lock()
        self.stats = RecorderStats()
        self._healthy = True
        self._types_seen: set[str] = set()
        self._thread = threading.Thread(target=self._work, name="kizari-recorder", daemon=True)
        self._thread.start()
        self._stopped = False
        atexit.register(self.shutdown, 5.0)

    @property
    def actor(self) -> str:
        return f"agent:{self.agent_id}@{self.agent_version}"

    # ------------------------------------------------------------ runs
    @contextlib.contextmanager
    def run(self, *, trigger: str = "", subject: str = "", run_id: str | None = None,
            customer: Any = None, **start: Any) -> Iterator[Run]:
        r = self.start_run(trigger=trigger, subject=subject, run_id=run_id, customer=customer, **start)
        token = _current_run.set(r)
        try:
            yield r
        except BaseException as exc:
            r.end("error", f"{type(exc).__name__}: {exc}")
            raise
        else:
            r.end("completed")
        finally:
            _current_run.reset(token)
            self._types_seen |= r.types_seen

    def start_run(self, *, trigger: str = "", subject: str = "", run_id: str | None = None,
                  customer: Any = None, **start: Any) -> Run:
        """Start a run. ``customer`` names the end customer it serves (an id, a mapping or
        ``kizari.Customer``); without it, the one of an enclosing ``kizari.customer()`` block, if any.
        A run with neither has no ``customer`` key, as before."""
        if customer is None:
            customer = current_customer()
        cust = None if customer is None else customer_label(customer, self._customer_salt)
        r = Run(self, run_id or self.id_factory(), self.actor)
        payload = {"agent_id": self.agent_id, "agent_version": self.agent_version, "trigger": trigger,
                   "subject": subject, "source": "sdk"}
        # Only fields that were given: a run without them is byte for byte what it was before.
        if self.environment:
            payload["environment"] = self.environment
        if self.instance:
            payload["instance"] = self.instance
        if self.groups:
            payload["groups"] = list(self.groups)
        # One run may name its own instance or environment (a session id known only now).
        for key in ("environment", "instance"):
            if key in start:
                start[key] = clean_label(start[key], key)
                if start[key] is None:
                    del start[key]
        if "groups" in start:
            start["groups"] = list(clean_groups(start["groups"]))
            if not start["groups"]:
                del start["groups"]
        payload.update(start)
        if cust is not None:
            payload["customer"] = cust
        if self.signer is not None and hasattr(self.signer, "public_key"):
            payload["public_key"] = self.signer.public_key.to_text()
        data = encode_payload(payload, None, "run.start")
        with r._lock:
            r._enqueue("run.start", data, self.actor, None, self.clock())
        return r

    # ------------------------------------------------------------ inventory
    def declare(self, tools: Any = (), *, framework: str = "") -> dict | None:
        """Tell the sink which agent this recorder is attached to: its id, version, framework and
        the names of the tools it is configured with (see :mod:`kizari.inventory`).

        Only this recorder's own agent is declared; nothing is looked up on the machine. The
        statement is built and signed here, then goes where the runs go on a thread of its own,
        apart from the one that ships events: a slow or failing delivery takes no room in the
        event queue and does not delay or drop an event. It never raises into the agent: a sink
        that takes no inventories, a failed send or too many waiting declarations are counted in
        ``stats`` and logged. Returns the document, or ``None`` when it could not be built or queued.
        """
        from ..inventory import InventoryError, build_inventory, tool_names

        try:
            doc = build_inventory([{"agent_id": self.agent_id, "agent_version": self.agent_version,
                                    "framework": framework, "tools": tool_names(tools)}],
                                  declared_at=self.clock(), signer=self.signer)
        except (InventoryError, Exception) as exc:  # noqa: BLE001 - declaring must never break the agent
            self.stats.declare_failures += 1
            self.stats.last_error = f"declare: {exc}"
            log.error("kizari: the agent could not be declared: %s", exc)
            return None
        with self._declare_lock:
            try:
                self._declares.put_nowait(_Declare(doc))
            except queue.Full:
                self.stats.declare_failures += 1
                log.warning("kizari: %d agent inventories are still waiting to be delivered; this one was not queued",
                            MAX_PENDING_DECLARES)
                return None
            self._declares_idle.clear()
            if self._declare_thread is None or not self._declare_thread.is_alive():
                self._declare_thread = threading.Thread(target=self._work_declares, name="kizari-declare", daemon=True)
                self._declare_thread.start()
        return doc

    def _work_declares(self) -> None:
        while True:
            with self._declare_lock:
                try:
                    item = self._declares.get_nowait()
                except queue.Empty:
                    self._declare_thread = None
                    self._declares_idle.set()
                    return
            self._send_inventory(item.doc)

    def _send_inventory(self, doc: dict) -> None:
        send = getattr(self.sink, "declare", None)
        try:
            if send is None:
                raise RuntimeError(f"{type(self.sink).__name__} does not take agent inventories")
            send(doc)
            self.stats.declared += 1
        except Exception as exc:  # noqa: BLE001 - an inventory is a courtesy to the store, not evidence
            self.stats.declare_failures += 1
            self.stats.last_error = f"declare: {type(exc).__name__}: {exc}"
            log.warning("kizari: the agent inventory was not delivered: %s", exc)

    # ------------------------------------------------------------ health
    def _has_room(self, n: int) -> bool:
        return self._queue.qsize() + n <= self.max_queue

    def _note_drop(self) -> None:
        self.stats.dropped += 1
        self._healthy = False

    @property
    def healthy(self) -> bool:
        return self._healthy and self._queue.qsize() < self.max_queue

    def check_tool(self, tool: str) -> None:
        if tool in self.fail_closed_tools and not self.healthy:
            raise RecorderUnavailable(f"kizari capture is down; {tool} is fail-closed")

    def completeness(self) -> dict:
        seen = set(self._types_seen)
        run = _current_run.get()
        if run is not None:
            seen |= run.types_seen
        present = [t for t in CAPTURED_TYPES if t in seen]
        missing = [t for t in CAPTURED_TYPES if t not in seen]
        return {"score": round(len(present) / len(CAPTURED_TYPES), 3), "present": present, "missing": missing}

    # ------------------------------------------------------------ worker
    def _work(self) -> None:
        batch: list[tuple[dict, bytes]] = []
        deadline = time.monotonic() + self.flush_interval
        while True:
            timeout = max(0.0, deadline - time.monotonic())
            try:
                item = self._queue.get(timeout=timeout)
            except queue.Empty:
                item = None
            if isinstance(item, (_Stop, _Flush)):
                self._ship(batch)
                batch = []
                item.done.set()
                if isinstance(item, _Stop):
                    return
                continue
            if item is not None:
                env = item.run._seal(item)
                self.stats.recorded += 1
                batch.append((env, item.data))
            if len(batch) >= self.batch_size or (batch and time.monotonic() >= deadline):
                self._ship(batch)
                batch = []
            if time.monotonic() >= deadline:
                deadline = time.monotonic() + self.flush_interval

    def _sign(self, batch: list[tuple[dict, bytes]]) -> None:
        if self.signer is None:
            return
        for env, _ in batch:
            if env["sig"] is None:
                try:
                    env["sig"] = self.signer.sign(signing_bytes(env))
                except Exception as exc:
                    self.stats.sign_failures += 1
                    self.stats.last_error = f"sign: {exc}"
                    raise

    def _ship(self, batch: list[tuple[dict, bytes]]) -> None:
        if not batch:
            return
        events = [e for e, _ in batch]
        blobs = {e["payload_hash"]: d for e, d in batch}
        for attempt in range(self.max_retries + 1):
            try:
                self._sign(batch)
                self.sink.write(events, blobs)
                self.stats.uploaded += len(events)
                self._healthy = True
                return
            except Exception as exc:
                self.stats.upload_failures += 1
                self.stats.last_error = f"{type(exc).__name__}: {exc}"
                self._healthy = False
                if attempt < self.max_retries:
                    time.sleep(min(2.0, 0.05 * 2 ** attempt))
        log.error("kizari: could not ship %d events: %s", len(events), self.stats.last_error)
        if self.spill_dir:
            from .sinks import FileSink

            try:
                FileSink(self.spill_dir).write(events, blobs)
                self.stats.spilled += len(events)
            except Exception as exc:  # pragma: no cover - disk failure
                log.error("kizari: spill failed: %s", exc)

    def flush(self, timeout: float | None = 10.0) -> bool:
        """Ship what is queued. The answer is about events; declarations still on their way get
        whatever is left of ``timeout`` and do not change it."""
        start = time.monotonic()
        done = threading.Event()
        self._queue.put(_Flush(done))
        ok = done.wait(timeout)
        self._declares_idle.wait(None if timeout is None else max(0.0, timeout - (time.monotonic() - start)))
        return ok

    def shutdown(self, timeout: float | None = 10.0) -> None:
        if self._stopped:
            return
        self._stopped = True
        start = time.monotonic()
        done = threading.Event()
        self._queue.put(_Stop(done))
        done.wait(timeout)
        self._declares_idle.wait(None if timeout is None else max(0.0, timeout - (time.monotonic() - start)))


# ---------------------------------------------------------------- module state

_default: Recorder | None = None


def init(agent_id: str, **kwargs: Any) -> Recorder:
    """Create the process-wide recorder used by wrappers and decorators."""
    global _default
    if _default is not None:
        _default.shutdown()
    _default = Recorder(agent_id=agent_id, **kwargs)
    return _default


def get_recorder() -> Recorder | None:
    return _default


@contextlib.contextmanager
def use_grant(grant_id: str, *, grant_hash: str | None = None, object: str | None = None,  # noqa: A002
              amount: Any = None, amount_minor: int | None = None, currency: str | None = None,
              payee: str | None = None) -> Iterator[None]:
    """Every tool call recorded inside this block cites ``grant_id`` (an ``authority.use`` event).

    The facts given (object, amount, currency, payee) are what the agent states about the action; the
    authority check compares them with the grant's scope and limits. Blocks nest; the inner one wins.
    """
    if not isinstance(grant_id, str) or not grant_id:
        raise ValueError("grant_id is required")
    use = {"grant_id": grant_id, "grant_hash": grant_hash, "object": object, "amount": amount,
           "amount_minor": amount_minor, "currency": currency, "payee": payee}
    token = _active_grant.set({k: v for k, v in use.items() if v is not None})
    try:
        yield
    finally:
        _active_grant.reset(token)


def current_run() -> Run | None:
    return _current_run.get()


def capture_run() -> Run | None:
    """The run that nondeterminism capture should write to, if any."""
    if _suspended.get():
        return None
    return _current_run.get()


@contextlib.contextmanager
def suspended() -> Iterator[None]:
    """Stop nondeterminism capture inside library internals (used by wrappers)."""
    token = _suspended.set(True)
    try:
        yield
    finally:
        _suspended.reset(token)


def run(**kwargs: Any):
    if _default is None:
        raise RuntimeError("call kizari.init() first")
    return _default.run(**kwargs)
