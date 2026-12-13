"""Record OpenTelemetry generative AI spans as they end.

    from opentelemetry.sdk.trace import TracerProvider
    from kizari.integrations.otel import KizariSpanProcessor

    provider = TracerProvider()
    provider.add_span_processor(KizariSpanProcessor())

    with kizari.run(trigger="ticket 4411"):
        agent.handle(ticket)        # any library that emits GenAI spans

This is the live form of ``kizari import otel``: the same mapping from the
GenAI semantic conventions, applied to each span when it ends instead of to an
exported file. ``gen_ai.operation.name`` decides the event types.

* ``chat``, ``text_completion``, ``generate_content``, ``realtime_inference``:
  ``model.request`` then ``model.response`` (turn off with ``models=False``
  when the model client is already recorded another way)
* ``execute_tool``: ``tool.call`` then ``tool.result``
* ``retrieval``: ``retrieval.result``
* memory operations: ``memory.read`` and ``memory.write``

Other spans (HTTP, database, framework internals) are not agent events and are
left alone. Add the processor to the tracer provider directly. It reads the
current run when a span ends, so it must not sit behind a batching exporter,
which runs on another thread with no run.

Each event carries the span's ids and its own start and end under ``otel``.
Events are written when the span ends, so a tool span that contains other
spans is written after them; ``span_id`` and ``parent_span_id`` keep the
nesting.

Spans go to the run current when they end (or the ``run=`` given). Outside
any run, a trace whose spans carry agent events gets a run of its own, started
at its first such span and ended when the last of the trace's local root spans
ends, unless ``run_per_trace=False``. A trace with no agent events starts no
run. ``run.start`` and ``run.end`` are not redacted, so such a run carries no
span text there: the root span's name and status message go into an
``x.otel.root`` event, which is redacted like any other, and ``run.end`` only
says whether a root span failed.

``force_flush`` and ``shutdown`` wait for the recorders this processor wrote
to and report a flush that did not finish. They never shut a recorder down.

What a span does not say is not claimed:

* Content is opt in for OpenTelemetry instrumentations. A model span without
  messages, a tool span without arguments and a tool span that ended without a
  result attribute are recorded with ``content_captured: false``.
* A span the sampler dropped never reaches the processor. Attribute limits set
  on the tracer provider may shorten values before they are recorded.
* A tool span is evidence that the instrumented code reported a call. It is
  not an independent observation of what the tool changed.

JSON carried as text (the conventions store messages, tool arguments and
results that way) is parsed, also where it sits inside a message, so field
redaction applies to it. Numbers keep their exact value.
"""

from __future__ import annotations

import threading
import time
from typing import Any

from ..importers.otel import SOURCE, _failure, _span_draft
from ..recorder.core import Recorder, Run, get_recorder
from ._common import log, parse_json, target_run

try:  # subclass the SDK's interface when it is installed; the methods are all we rely on
    from opentelemetry.sdk.trace import SpanProcessor as _Base
except Exception:  # pragma: no cover - exercised only without the SDK
    _Base = object  # type: ignore[assignment,misc]

ORIGIN = "otel"


def _deep(value: Any) -> Any:
    """Parse JSON object or array text wherever it sits, so no field hides inside a string."""
    if isinstance(value, str):
        if value.lstrip()[:1] in ("{", "["):
            parsed = parse_json(value)
            if not isinstance(parsed, str):
                return _deep(parsed)
        return value
    if isinstance(value, dict):
        if set(value) == {"$number"}:
            return value
        return {k: _deep(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_deep(v) for v in value]
    return value


def _plain(value: Any) -> Any:
    """An attribute value as JSON data: the SDK stores sequences as tuples."""
    if isinstance(value, (list, tuple)):
        return [_plain(v) for v in value]
    if isinstance(value, bytes):
        return value.hex()
    return value


def _attr_list(attributes: Any) -> list[dict]:
    return [{"key": str(k), "value": _plain(v)} for k, v in dict(attributes or {}).items()]


def _is_local_root(span: Any) -> bool:
    parent = getattr(span, "parent", None)
    return parent is None or bool(getattr(parent, "is_remote", False))


def _ids(span: Any) -> tuple[str, str]:
    ctx = span.get_span_context()
    return f"{ctx.trace_id:032x}", f"{ctx.span_id:016x}"


def _span_dict(span: Any) -> dict:
    """A finished SDK span in the OTLP/JSON field names the importer mapping reads."""
    trace_id, span_id = _ids(span)
    parent = getattr(span, "parent", None)
    status = getattr(span, "status", None)
    code = getattr(getattr(status, "status_code", None), "value", None)
    return {
        "traceId": trace_id,
        "spanId": span_id,
        "parentSpanId": f"{parent.span_id:016x}" if parent is not None else None,
        "name": span.name,
        "startTimeUnixNano": span.start_time or 0,
        "endTimeUnixNano": span.end_time or span.start_time or 0,
        "attributes": _attr_list(span.attributes),
        "events": [{"name": e.name, "attributes": _attr_list(e.attributes)} for e in span.events or ()],
        "status": {"code": code, "message": getattr(status, "description", None)},
    }


def _document(doc: dict) -> dict:
    """A retrieved document in the schema's types: text content as text, parsed content beside it."""
    out = {**doc, "id": str(doc.get("id"))}
    if "content" in out and not isinstance(out["content"], str):
        out["content_structured"] = out.pop("content")
    return out


SHUTDOWN_WAIT = 30.0  # seconds shutdown() waits for recorded events to be written
ROOT_FAILED = "a root span of the trace ended with an error status (see x.otel.root)"


class _Live:
    """Stands in for the importer's draft: each mapped record is written to the run at once."""

    def __init__(self, get_run, trace_id: str, models: bool, written=lambda rec: None):
        self._get_run = get_run
        self._written = written
        self._trace_id = trace_id
        self._models = models
        self._ids: dict[str, str] = {}
        # set by the mapping; a live run already has its own agent id, start and end
        self.content_missing: set[str] = set()
        self.agent_id = "unknown"
        self.started = self.ended = self.error = None
        self.outcome = "unknown"

    def add(self, ts: Any, type_: str, payload: dict, *, actor: str | None = None,
            key: str | None = None, parent_key: str | None = None) -> None:
        if type_.startswith("model.") and not self._models:
            return
        run = self._get_run()
        if run is None:
            return
        payload[ORIGIN]["trace_id"] = self._trace_id
        if type_ == "tool.call" and payload.get("args") is None:
            payload["content_captured"] = False
        if type_ == "tool.result" and payload.get("result") is None and payload.get("error") is None:
            payload["content_captured"] = False
        if type_ == "retrieval.result":
            payload["documents"] = [_document(d) for d in payload["documents"]]
        event_id = run.record(type_, payload, actor=actor, parent_id=self._ids.get(parent_key or ""))
        self._written(run.recorder)  # after the event is queued: a flush that ran meanwhile did not cover it
        if key and event_id:
            self._ids[key] = event_id


class KizariSpanProcessor(_Base):  # type: ignore[misc,valid-type]
    """An OpenTelemetry span processor that writes GenAI spans as Kizari events."""

    def __init__(self, recorder: Recorder | None = None, *, run: Run | None = None, models: bool = True,
                 run_per_trace: bool = True):
        self._recorder = recorder
        self._run = run
        self._models = models
        self._run_per_trace = run_per_trace
        self._lock = threading.Lock()
        self._open: dict[str, set[Any]] = {}  # trace_id -> its open local roots, and holders writing to its run
        self._owned: dict[str, Run] = {}  # trace_id -> the run this processor started for it
        self._failed: set[str] = set()  # traces with an owned run where a local root ended in error
        self._pending: dict[str, list[dict]] = {}  # trace_id -> roots that ended before the trace had a run
        # recorders with events this processor has not seen written: id -> (recorder, token of the latest event)
        self._touched: dict[int, tuple[Recorder, object]] = {}

    # ------------------------------------------------------------ runs
    def _mark(self, rec: Recorder) -> None:
        """rec has events that no flush has been seen to write. Called after the event is queued, with a
        token of its own each time, so a flush that began earlier cannot clear it."""
        with self._lock:
            self._touched[id(rec)] = (rec, object())

    def _target(self, trace_id: str, held: list) -> Run | None:
        """The pinned or current run, else the trace's own run (started here on first use).

        A span that writes to a trace's own run holds it open through `held` until the caller releases
        it, so a root that ends meanwhile cannot close the run between the span's events. Only a trace
        with a real local root still open admits a new span: holders keep a run open, they do not
        let late spans in."""
        if self._run is not None:
            return target_run(self._run)
        run = target_run(None)
        if run is not None or not self._run_per_trace:
            return run
        if held:
            run = held[0][1]  # this span already holds the run
            return None if run.closed else run
        pending: Any = ()
        with self._lock:
            roots = self._open.get(trace_id)
            if not roots or not any(isinstance(key, str) for key in roots):
                return None  # every root has ended (or began before this processor): nothing is left to end a run
            run = self._owned.get(trace_id)
            if run is not None and run.closed:
                return None
            if run is None:
                rec = self._recorder or get_recorder()
                if rec is None:
                    return None
                # run.start is not redacted: it carries the trace id and nothing a span said.
                run = rec.start_run(trigger=SOURCE, trace_id=trace_id)
                self._owned[trace_id] = run
                pending = self._pending.pop(trace_id, ())  # roots that ended before the run began
            key = object()
            roots.add(key)  # counts as an open root until released
            held.append((key, run))
        try:
            for root in pending:  # outside the lock: the redactor may call user code
                run.record("x.otel.root", root)
        finally:
            self._mark(run.recorder)
        return run

    def _release(self, trace_id: str, key: Any, run: Run) -> None:
        """A holder of the trace's run is done with it. The last one out ends the run, once."""
        last = failed = False
        with self._lock:
            roots = self._open.get(trace_id)
            if roots is not None:
                roots.discard(key)
                if not roots:
                    del self._open[trace_id]
            if not roots and self._owned.get(trace_id) is run:
                last = True
                del self._owned[trace_id]
                self._pending.pop(trace_id, None)
                failed = trace_id in self._failed
                self._failed.discard(trace_id)
        try:
            if last:
                if failed:
                    run.end("error", ROOT_FAILED)  # run.end is not redacted: a fixed label, never the span's message
                else:
                    run.end("completed")
        finally:
            self._mark(run.recorder)  # after the events are queued

    def _root_ended(self, trace_id: str, span_id: str, span: Any) -> None:
        """One local root is over. The trace's own run ends with the last of them."""
        status = getattr(span, "status", None)
        code = getattr(getattr(status, "status_code", None), "value", None)
        root = {"span_name": str(getattr(span, "name", "") or ""), "status": {1: "ok", 2: "error"}.get(code, "unset"),
                ORIGIN: {"source": SOURCE, "span_id": span_id, "trace_id": trace_id}}
        if code == 2:
            _failure(root, getattr(status, "description", None) or "error", _deep)
        with self._lock:
            roots = self._open.get(trace_id)
            run = self._owned.get(trace_id)
            live = run is not None and not run.closed
            if live:
                # This root stays registered until its record is queued: see _release.
                if code == 2:
                    self._failed.add(trace_id)
            else:
                if run is None and roots is not None and span_id in roots and len(roots) > 1:
                    # No run yet, and another root may still do agent work: keep the summary for that run.
                    self._pending.setdefault(trace_id, []).append(root)
                    if code == 2:
                        self._failed.add(trace_id)
                if roots is not None:
                    roots.discard(span_id)
                    if not roots:
                        del self._open[trace_id]
                if not roots:  # a trace that ends without agent events leaves nothing
                    self._pending.pop(trace_id, None)
                    self._owned.pop(trace_id, None)
                    self._failed.discard(trace_id)
        if not live:
            return
        try:
            run.record("x.otel.root", root)  # outside the lock; redacted like any other event
        finally:
            self._release(trace_id, span_id, run)

    # ------------------------------------------------------------ span processor interface
    def on_start(self, span: Any, parent_context: Any = None) -> None:
        try:
            if self._run is None and self._run_per_trace and _is_local_root(span):
                trace_id, span_id = _ids(span)
                with self._lock:
                    self._open.setdefault(trace_id, set()).add(span_id)
        except Exception as exc:  # never break the agent over capture
            log.warning("kizari: span start not seen: %s", exc)

    def on_end(self, span: Any) -> None:
        trace_id = span_id = ""
        held: list = []
        try:
            trace_id, span_id = _ids(span)
            data = _span_dict(span)
            resource = dict(getattr(getattr(span, "resource", None), "attributes", None) or {})
            live = _Live(lambda: self._target(trace_id, held), trace_id, self._models, self._mark)
            _span_draft(live, resource, data, origin=ORIGIN, request_actor=None, parse=_deep)
        except Exception as exc:
            log.warning("kizari: span not recorded: %s", exc)
        for key, run in held:  # the span's own events are queued: the run may end now
            try:
                self._release(trace_id, key, run)
            except Exception as exc:
                log.warning("kizari: trace end not recorded: %s", exc)
        try:
            if trace_id and _is_local_root(span):
                self._root_ended(trace_id, span_id, span)
        except Exception as exc:
            log.warning("kizari: trace end not recorded: %s", exc)

    def _flush(self, timeout: float) -> bool:
        """Wait up to timeout seconds in all. An entry stays visible to other callers until a flush
        that began after its last event has finished."""
        deadline = time.monotonic() + max(timeout, 0.0)
        with self._lock:
            waiting = list(self._touched.values())
        ok = True
        for rec, seen in waiting:
            done = False
            try:
                if getattr(rec, "_stopped", False):
                    done = True  # already shut down by its owner, which drained it
                else:
                    left = deadline - time.monotonic()
                    done = left > 0 and bool(rec.flush(left))
                    if not done:
                        log.warning("kizari: recorder flush did not finish in time; events may still be unwritten")
            except Exception as exc:
                log.warning("kizari: recorder flush failed: %s", exc)
            if not done:
                ok = False
                continue
            with self._lock:
                if self._touched.get(id(rec), (rec, None))[1] is seen:  # nothing was recorded since
                    del self._touched[id(rec)]
        return ok

    def shutdown(self) -> None:
        with self._lock:
            owned, self._owned = self._owned, {}
            self._open.clear()
            self._failed.clear()
            self._pending.clear()
        for run in owned.values():
            try:
                run.end("unknown", "span processor shut down before the trace's root span ended")
            except Exception as exc:
                log.warning("kizari: trace end not recorded: %s", exc)
            self._mark(run.recorder)  # after the run end is queued
        self._flush(SHUTDOWN_WAIT)  # the recorders stay open: they belong to the caller

    def force_flush(self, timeout_millis: int = 30000) -> bool:
        """Wait until what this processor recorded is written. False when a recorder did not finish in time."""
        return self._flush((30000 if timeout_millis is None else timeout_millis) / 1000)
