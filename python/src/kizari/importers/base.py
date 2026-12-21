"""Shared machinery for trace importers (F3).

Importers turn traces that customers already have into Kizari runs, so a
first investigation never waits for an SDK install. Imported runs are
always marked as unsigned third-party evidence: the hash chain is built
by Kizari at import time and only proves the record was not changed after
import. It proves nothing about what happened before.
"""

from __future__ import annotations

import datetime as _dt
import json
import re
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable

from ..events import RunWriter

EVIDENCE_LABEL = "unsigned_third_party"

# Event types an investigation relies on. The completeness score is the
# share of these present in a run; the rest are listed as missing.
CORE_TYPES: tuple[str, ...] = (
    "config.snapshot",
    "model.request",
    "model.response",
    "tool.call",
    "tool.result",
    "retrieval.result",
    "approval.decision",
    "nondeterminism",
)

_FRACTION = re.compile(r"\.(\d+)")


def iso_from_unix_nanos(nanos: int | str) -> str:
    n = int(nanos)
    secs, frac = divmod(n, 1_000_000_000)
    base = _dt.datetime.fromtimestamp(secs, tz=_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
    return f"{base}.{frac:09d}Z"


def normalize_ts(value: Any) -> str:
    """RFC 3339 UTC string with the source's full precision kept.

    Accepts ISO strings with or without an offset (naive means UTC, as in
    LangSmith exports), epoch seconds, milliseconds or nanoseconds.
    """
    if value is None:
        raise ValueError("missing timestamp")
    if isinstance(value, int) and not isinstance(value, bool):
        if value > 10**17:
            return iso_from_unix_nanos(value)
        if value > 10**11:
            return iso_from_unix_nanos(value * 1_000_000)
        return iso_from_unix_nanos(value * 1_000_000_000)
    if isinstance(value, float):
        from decimal import Decimal

        d = Decimal(repr(value))
        scale = 1_000_000 if value > 1e11 else 1_000_000_000
        return iso_from_unix_nanos(int(d * scale))
    s = str(value).strip()
    if s.isdigit():
        return normalize_ts(int(s))
    s = s.replace(" ", "T", 1)
    if s.endswith("Z") or s.endswith("z"):
        body, offset = s[:-1], "+00:00"
    else:
        m = re.search(r"([+-]\d{2}:?\d{2})$", s)
        if m:
            body, offset = s[: m.start()], m.group(1)
            if ":" not in offset:
                offset = offset[:3] + ":" + offset[3:]
        else:
            body, offset = s, "+00:00"
    m = _FRACTION.search(body)
    frac = m.group(1) if m else ""
    whole = body[: m.start()] if m else body
    dt = _dt.datetime.fromisoformat(whole + offset).astimezone(_dt.timezone.utc)
    out = dt.strftime("%Y-%m-%dT%H:%M:%S")
    return f"{out}.{frac}Z" if frac else f"{out}Z"


def ts_key(ts: str) -> tuple[str, str]:
    """Sort key that compares fractional seconds of any length correctly."""
    main, _, rest = ts.rstrip("Z").partition(".")
    return (main, rest.ljust(9, "0"))


def maybe_json(value: Any) -> Any:
    """Many exporters store structured content as a JSON string."""
    if isinstance(value, str):
        t = value.strip()
        if t[:1] in "[{" and t[-1:] in "]}":
            try:
                return json.loads(t)
            except json.JSONDecodeError:
                return value
    return value


@dataclass
class Record:
    ts: str
    type: str
    actor: str
    payload: dict
    key: str | None = None  # local id so a later record can point to it
    parent_key: str | None = None
    order: int = 0


@dataclass
class RunDraft:
    """Records for one imported run, before they are chained."""

    source: str
    source_trace_id: str
    agent_id: str = "unknown"
    records: list[Record] = field(default_factory=list)
    content_missing: set[str] = field(default_factory=set)
    warnings: list[str] = field(default_factory=list)
    started: str | None = None
    ended: str | None = None
    outcome: str = "unknown"
    error: str | None = None
    _n: int = 0

    def add(self, ts: Any, type_: str, payload: dict, *, actor: str | None = None,
            key: str | None = None, parent_key: str | None = None) -> None:
        self._n += 1
        self.records.append(Record(
            ts=normalize_ts(ts), type=type_, actor=actor or f"import:{self.source}",
            payload=payload, key=key, parent_key=parent_key, order=self._n,
        ))


@dataclass
class ImportedRun:
    writer: RunWriter
    source: str
    source_trace_id: str
    completeness: float
    present_types: list[str]
    missing_types: list[str]
    content_missing: list[str]
    warnings: list[str]

    @property
    def events(self):
        return self.writer.events

    @property
    def blobs(self):
        return self.writer.blobs



class ImportSourceError(RuntimeError):
    """A user-facing failure of an import source (bad credentials, bad range)."""


@dataclass(frozen=True)
class ImportSource:
    """One ``kizari import`` source.

    ``import_file`` reads a saved export. ``pull`` is optional: it fetches
    the export itself when no file is given and may raise
    :class:`ImportSourceError`. ``add_arguments`` may add options to the
    ``kizari import`` parser; prefix their help with the source name.
    """

    name: str
    import_file: Callable[..., list[ImportedRun]]
    pull: Callable[[Any], list[ImportedRun]] | None = None
    add_arguments: Callable[[Any], None] | None = None
    description: str = ""

def build_run(draft: RunDraft, *, run_id: str | None = None) -> ImportedRun:
    """Chain a draft into a run.

    With ``run_id`` the run takes that id and each event the id ``<run_id>.<n>`` (n counts
    from 0 in chain order), so importing the same trace again writes the same events. A sync
    that retries a trace relies on this; a plain import leaves it out and gets fresh ids.
    """
    records = sorted(draft.records, key=lambda r: (ts_key(r.ts), r.order))
    present = sorted({r.type for r in records} & set(CORE_TYPES))
    missing = [t for t in CORE_TYPES if t not in present]
    score = round(len(present) / len(CORE_TYPES), 3)

    first_ts = draft.started or (records[0].ts if records else None)
    last_ts = draft.ended or (records[-1].ts if records else first_ts)
    if first_ts is None:
        raise ValueError(f"trace {draft.source_trace_id} has no timestamps")
    first_ts, last_ts = normalize_ts(first_ts), normalize_ts(last_ts)
    if records and ts_key(records[0].ts) < ts_key(first_ts):
        first_ts = records[0].ts
    if records and ts_key(records[-1].ts) > ts_key(last_ts):
        last_ts = records[-1].ts

    actor = f"import:{draft.source}"
    if run_id is None:
        w = RunWriter(actor=actor, signer=None)
    else:
        counter = iter(range(1 << 62))
        w = RunWriter(actor=actor, signer=None, run_id=run_id, id_factory=lambda: f"{run_id}.{next(counter)}")
    w.append("run.start", {
        "agent_id": draft.agent_id,
        "trigger": "import",
        "source": "import",
        "evidence": EVIDENCE_LABEL,
        "importer": draft.source,
        "source_trace_id": draft.source_trace_id,
    }, ts=first_ts)
    ids: dict[str, str] = {}
    for r in records:
        parent = ids.get(r.parent_key) if r.parent_key else None
        ev = w.append(r.type, r.payload, actor=r.actor, parent_id=parent, ts=r.ts)
        if r.key:
            ids[r.key] = ev["event_id"]
    w.append("gap", {
        "reason": "imported trace: event types not present in source",
        "missing_types": missing,
        "content_missing": sorted(draft.content_missing),
        "count": len(missing),
    }, ts=last_ts)
    w.append("run.end", {
        "outcome": draft.outcome, "error": draft.error,
        "evidence": EVIDENCE_LABEL, "completeness": score,
    }, ts=last_ts)
    return ImportedRun(w, draft.source, draft.source_trace_id, score, present, missing,
                       sorted(draft.content_missing), draft.warnings)


def load_json_or_jsonl(text: str) -> list[Any]:
    text = text.strip()
    if not text:
        return []
    try:
        data = json.loads(text)
        return data if isinstance(data, list) else [data]
    except json.JSONDecodeError:
        return [json.loads(line) for line in text.splitlines() if line.strip()]


def first(d: dict, *keys: str, default: Any = None) -> Any:
    for k in keys:
        if k in d and d[k] is not None:
            return d[k]
    return default


def as_list(x: Any) -> list:
    if x is None:
        return []
    return x if isinstance(x, list) else [x]


def iter_nonempty(xs: Iterable[Any]) -> Iterable[Any]:
    return (x for x in xs if x not in (None, "", [], {}))
