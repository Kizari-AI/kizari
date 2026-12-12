"""Run verification.

``verify_run`` checks one run's events against the rules of schema v0.1
and reports every problem it finds rather than stopping at the first.

What a passing result proves, for a signed run checked against a trusted
public key:

* no event was edited (each signature covers every envelope field, and
  each event's hash is committed to by the next event's ``prev_hash``);
* no event was deleted, inserted or reordered (``seq`` must run 0..n-1
  and ``prev_hash`` must link each event to the one before it, starting
  from a genesis hash bound to the ``run_id``);
* the run was not truncated, when it is required to end with ``run.end``
  or when the expected head hash or event count is supplied;
* every payload matches its ``payload_hash``, when payloads are supplied.

It does not prove the run was not rebuilt from scratch by someone who
holds the signing key. An anchor (:mod:`kizari.anchor`) covers that case.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping

from .canonical import sha256_hex
from .crypto import PublicKey
from .events import (
    ENVELOPE_FIELDS,
    SCHEMA_VERSION,
    blob_ref,
    event_hash,
    genesis_hash,
    is_known_type,
    signing_bytes,
)

ERROR = "error"
WARNING = "warning"

_HASH_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_TS_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?(Z|[+-]\d{2}:\d{2})$")


@dataclass(frozen=True)
class Issue:
    severity: str
    code: str
    index: int | None
    message: str

    def __str__(self) -> str:
        where = f"event[{self.index}]" if self.index is not None else "run"
        return f"{self.severity.upper()} {self.code} at {where}: {self.message}"


@dataclass
class VerificationResult:
    run_id: str | None
    event_count: int
    head_hash: str | None
    signed: bool
    issues: list[Issue] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not any(i.severity == ERROR for i in self.issues)

    @property
    def errors(self) -> list[Issue]:
        return [i for i in self.issues if i.severity == ERROR]

    @property
    def warnings(self) -> list[Issue]:
        return [i for i in self.issues if i.severity == WARNING]

    def codes(self) -> set[str]:
        return {i.code for i in self.errors}


def _keys_by_id(keys: Iterable[PublicKey] | Mapping[str, PublicKey] | None) -> dict[str, PublicKey]:
    if keys is None:
        return {}
    if isinstance(keys, Mapping):
        return dict(keys)
    return {k.key_id: k for k in keys}


def _shape_issues(i: int, ev: Any) -> list[Issue]:
    out: list[Issue] = []

    def bad(code: str, msg: str) -> None:
        out.append(Issue(ERROR, code, i, msg))

    if not isinstance(ev, dict):
        bad("not_an_object", "event is not a JSON object")
        return out
    missing = [f for f in ENVELOPE_FIELDS if f not in ev]
    extra = [f for f in ev if f not in ENVELOPE_FIELDS]
    if missing:
        bad("missing_field", f"missing fields: {', '.join(missing)}")
    if extra:
        bad("unknown_field", f"unknown fields: {', '.join(sorted(extra))}")
    if ev.get("v") != SCHEMA_VERSION:
        bad("bad_version", f"v is {ev.get('v')!r}, expected {SCHEMA_VERSION!r}")
    for name in ("event_id", "run_id", "actor", "type"):
        if name in ev and not (isinstance(ev[name], str) and ev[name]):
            bad("bad_field", f"{name} must be a non-empty string")
    if "parent_id" in ev and ev["parent_id"] is not None and not isinstance(ev["parent_id"], str):
        bad("bad_field", "parent_id must be a string or null")
    seq = ev.get("seq")
    if "seq" in ev and (isinstance(seq, bool) or not isinstance(seq, int) or seq < 0):
        bad("bad_field", "seq must be a non-negative integer")
    if "ts" in ev and not (isinstance(ev["ts"], str) and _TS_RE.match(ev["ts"])):
        bad("bad_timestamp", f"ts is not RFC 3339: {ev.get('ts')!r}")
    if isinstance(ev.get("type"), str) and not is_known_type(ev["type"]):
        bad("unknown_type", f"unknown event type {ev['type']!r}")
    for name in ("payload_hash", "prev_hash"):
        if name in ev and not (isinstance(ev[name], str) and _HASH_RE.match(ev[name])):
            bad("bad_hash", f"{name} is not sha256:<64 hex>")
    if isinstance(ev.get("payload_hash"), str) and ev.get("payload_ref") != blob_ref(ev["payload_hash"]):
        bad("bad_payload_ref", "payload_ref does not match payload_hash")
    return out


def envelope_issues(index: int, event: Any) -> list[Issue]:
    """Shape checks for one envelope (fields, types, version, hashes)."""
    return _shape_issues(index, event)


def verify_run(
    events: list[Mapping[str, Any]],
    *,
    keys: Iterable[PublicKey] | Mapping[str, PublicKey] | None = None,
    payloads: Mapping[str, bytes] | None = None,
    require_signatures: bool = True,
    require_complete: bool = True,
    expected_head: str | None = None,
    expected_count: int | None = None,
) -> VerificationResult:
    """Verify one run. ``events`` must be in stored order."""
    key_map = _keys_by_id(keys)
    issues: list[Issue] = []
    run_id = events[0].get("run_id") if events and isinstance(events[0], dict) else None
    if not isinstance(run_id, str):
        run_id = None
    result = VerificationResult(run_id=run_id, event_count=len(events), head_hash=None, signed=False)

    if not events:
        issues.append(Issue(ERROR, "empty_run", None, "run has no events"))
        result.issues = issues
        return result

    seen_ids: set[str] = set()
    any_signed = False
    any_unsigned = False
    prev_ts: str | None = None
    prev: Mapping[str, Any] | None = None

    for i, ev in enumerate(events):
        shape = _shape_issues(i, ev)
        issues.extend(shape)
        if not isinstance(ev, dict):
            prev = None
            continue

        if ev.get("run_id") != run_id:
            issues.append(Issue(ERROR, "run_id_mismatch", i, "event belongs to a different run"))

        if ev.get("seq") != i:
            issues.append(Issue(ERROR, "seq_mismatch", i, f"seq is {ev.get('seq')!r}, expected {i}"))

        expected_prev = genesis_hash(str(run_id)) if i == 0 else (event_hash(prev) if prev is not None else None)
        if expected_prev is None or ev.get("prev_hash") != expected_prev:
            issues.append(Issue(ERROR, "chain_broken", i, "prev_hash does not match the previous event"))

        eid = ev.get("event_id")
        if isinstance(eid, str):
            if eid in seen_ids:
                issues.append(Issue(ERROR, "duplicate_event_id", i, f"event_id {eid} repeats"))
            seen_ids.add(eid)

        pid = ev.get("parent_id")
        if isinstance(pid, str) and pid not in seen_ids:
            issues.append(Issue(ERROR, "dangling_parent", i, "parent_id does not refer to an earlier event"))

        ts = ev.get("ts")
        if isinstance(ts, str) and prev_ts is not None and ts < prev_ts:
            issues.append(Issue(WARNING, "clock_went_backwards", i, f"ts {ts} is earlier than {prev_ts}"))
        if isinstance(ts, str):
            prev_ts = ts

        sig = ev.get("sig")
        if sig is None:
            any_unsigned = True
            if ev.get("key_id") is not None:
                issues.append(Issue(ERROR, "signature_missing", i, "key_id is set but sig is null"))
        else:
            any_signed = True
            kid = ev.get("key_id")
            key = key_map.get(kid) if isinstance(kid, str) else None
            if key is None:
                issues.append(Issue(ERROR, "unknown_key", i, f"no trusted key for key_id {ev.get('key_id')!r}"))
            elif not key.verify(signing_bytes(ev), sig):
                issues.append(Issue(ERROR, "bad_signature", i, "signature does not verify"))

        if payloads is not None and isinstance(ev.get("payload_hash"), str):
            data = payloads.get(ev["payload_hash"])
            if data is None:
                issues.append(Issue(ERROR, "payload_missing", i, "payload blob not found"))
            elif sha256_hex(data) != ev["payload_hash"]:
                issues.append(Issue(ERROR, "payload_mismatch", i, "payload bytes do not match payload_hash"))

        prev = ev

    if any_unsigned:
        sev = ERROR if require_signatures else WARNING
        issues.append(Issue(sev, "unsigned_events", None, "run contains unsigned events"))
    if any_signed and any_unsigned:
        issues.append(Issue(ERROR, "mixed_signing", None, "run mixes signed and unsigned events"))

    first, last = events[0], events[-1]
    if isinstance(first, dict) and first.get("type") != "run.start":
        issues.append(Issue(ERROR, "missing_run_start", 0, "first event is not run.start"))
    if isinstance(last, dict) and last.get("type") != "run.end":
        sev = ERROR if require_complete else WARNING
        issues.append(Issue(sev, "missing_run_end", len(events) - 1, "run does not end with run.end"))
    for i, ev in enumerate(events):
        if not isinstance(ev, dict):
            continue
        if ev.get("type") == "run.start" and i != 0:
            issues.append(Issue(ERROR, "misplaced_run_start", i, "run.start must be the first event"))
        if ev.get("type") == "run.end" and i != len(events) - 1:
            issues.append(Issue(ERROR, "misplaced_run_end", i, "run.end must be the last event"))

    head = event_hash(last) if isinstance(last, dict) else None
    result.head_hash = head
    if expected_head is not None and head != expected_head:
        issues.append(Issue(ERROR, "head_mismatch", None, "head hash differs from the expected head"))
    if expected_count is not None and len(events) != expected_count:
        issues.append(Issue(ERROR, "count_mismatch", None, f"{len(events)} events, expected {expected_count}"))

    result.signed = any_signed and not any_unsigned
    result.issues = issues
    return result
