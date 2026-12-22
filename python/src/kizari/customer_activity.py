"""The activity record of one end customer: the runs recorded for them in a window of days.

A record (format ``kizari-customer-activity/1``) is a list a company can hand to its end customer,
with or without the evidence behind it:

* ``runs``: every run stored for the end customer, and for an account also the runs of its people,
  whose first event was recorded in the window. Each names the run id, the head hash and the number
  of events, the agent, the outcome, and how many events of each type it holds;
* ``stated``: what only the record keeper can say: the name it knows the end customer by, how many
  policy flags each run has, how many cases hold one of the runs, and how many labelled runs of the
  window it no longer stores (``removed``, counted since ``counted_since``);
* ``record_hash`` over everything but itself and ``signature``, and, when the record keeper has an
  export key, a ``signature`` over that hash.

What can be checked without Kizari, and what cannot:

* The hash and the signature always (:func:`check_activity`).
* Each run, given an evidence bundle that holds it: the bundle verifies, the run ends at the head
  hash the record names, and its label, agent, times, outcome and event counts are the recorded ones.
* Not that the list is complete. A run is listed because its recorder labelled it with this end
  customer. A run recorded without the label, or never recorded, is not here, and nothing in this
  file can show that.
"""

from __future__ import annotations

import datetime as dt
import io
import json
import re
import zipfile
from collections import Counter
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import IO, Any

from .bundle import verify_bundle
from .canonical import hash_obj
from .crypto import PublicKey, Signer
from .customers import KINDS, CustomerError, _check_id, read_customer

FORMAT = "kizari-customer-activity/1"
SIGNING_CONTEXT = b"kizari-customer-activity/1\n"
#: Fields the hash does not cover: they are about the hash.
OUTSIDE_HASH = ("record_hash", "signature")
MAX_DAYS = 366

_DAY = re.compile(r"\d{4}-\d{2}-\d{2}")
_HASH = re.compile(r"sha256:[0-9a-f]{64}")
_RUN_TEXT = ("agent_id", "agent_version", "ended_at", "outcome")
_RUN_KEYS = {"run_id", "customer", "account", "started_at", "event_count", "head_hash", "events", *_RUN_TEXT}
_KEYS = {"format", "organisation", "customer", "from", "to", "created_at", "runs", "stated", "record_hash"}


class ActivityError(ValueError):
    """The record cannot be built, or is not a record at all."""


def window(first: Any, last: Any) -> tuple[dt.date, dt.date]:
    """The two days of a window, both included, in UTC."""
    out = []
    for name, value in (("from", first), ("to", last)):
        if not isinstance(value, str) or not _DAY.fullmatch(value):
            raise ActivityError(f"{name} must be a day, YYYY-MM-DD")
        try:
            out.append(dt.date.fromisoformat(value))
        except ValueError:
            raise ActivityError(f"{name} is not a day that exists") from None
    if out[1] < out[0]:
        raise ActivityError("the window ends before it starts")
    if (out[1] - out[0]).days >= MAX_DAYS:
        raise ActivityError(f"a window is at most {MAX_DAYS} days")
    return out[0], out[1]


def record_hash(record: Mapping[str, Any]) -> str:
    return hash_obj({k: v for k, v in record.items() if k not in OUTSIDE_HASH})


def build_activity(*, organisation: Mapping[str, Any], customer: Mapping[str, Any], first: str, last: str,
                   created_at: str, runs: Iterable[Mapping[str, Any]], stated: Mapping[str, Any],
                   signer: Signer | None = None) -> dict:
    """The record, hashed, and signed when there is a signer."""
    window(first, last)
    doc: dict = {"format": FORMAT, "organisation": dict(organisation), "customer": dict(customer),
                 "from": first, "to": last, "created_at": created_at,
                 "runs": sorted((dict(r) for r in runs), key=lambda r: (r["started_at"], r["run_id"])),
                 "stated": dict(stated)}
    doc["record_hash"] = record_hash(doc)
    found: list[str] = []
    _shape(doc, lambda _run, _code, detail: found.append(detail))
    if found:
        raise ActivityError(found[0])
    if signer is not None:
        doc["signature"] = {"key_id": signer.key_id,
                            "sig": signer.sign(SIGNING_CONTEXT + doc["record_hash"].encode())}
    return doc


@dataclass
class ActivityCheck:
    ok: bool
    customer: str | None
    record_hash: str | None
    runs: int
    signed: bool = False                 # the signature was checked against a key the reader gave
    signed_by: str | None = None         # the key id the record names, checked or not
    rechecked: list[str] = field(default_factory=list)       # runs compared with the evidence given
    not_rechecked: list[str] = field(default_factory=list)   # runs the evidence given does not hold
    warnings: list[str] = field(default_factory=list)
    problems: list[dict] = field(default_factory=list)       # {"run", "problem", "detail"}

    def to_json(self) -> dict:
        return dict(self.__dict__)


def _count(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and v >= 0


def _id(v: Any) -> bool:
    try:
        _check_id(v, "id")
    except CustomerError:
        return False
    return True


def _day_of(ts: Any) -> str | None:
    """The UTC day of a recorded time."""
    try:
        t = dt.datetime.fromisoformat(ts.replace("Z", "+00:00"))
        return None if t.tzinfo is None else t.astimezone(dt.timezone.utc).date().isoformat()
    except (AttributeError, ValueError, OverflowError):
        return None


def _shape(doc: Mapping[str, Any], bad) -> bool:
    """Whether the record has the parts the checks read. Each run must be the end customer's and in the window."""
    ok = True

    def no(detail: str, run: str | None = None, code: str = "malformed") -> None:
        nonlocal ok
        ok = False
        bad(run, code, detail)

    extra = sorted(set(doc) - _KEYS - {"signature"})
    if extra or _KEYS - set(doc):
        no(f"the record has fields other than {', '.join(sorted(_KEYS))}" if extra
           else f"the record lacks {', '.join(sorted(_KEYS - set(doc)))}")
        return False
    org, cust, runs, stated = doc["organisation"], doc["customer"], doc["runs"], doc["stated"]
    if not (isinstance(org, Mapping) and isinstance(org.get("id"), str) and isinstance(org.get("name"), str)):
        no("organisation has an id and a name")
    if not (isinstance(cust, Mapping) and _id(cust.get("key")) and cust.get("kind") in KINDS
            and isinstance(cust.get("hashed"), bool)):
        no("customer has a key, a kind and hashed")
        return False
    if _day_of(doc["created_at"]) is None:
        no("created_at is a time")
    try:
        window(doc["from"], doc["to"])
    except ActivityError as e:
        no(str(e))
        return False
    if not isinstance(runs, list):
        no("runs is a list")
        return False
    seen: set[str] = set()
    key = cust["key"]
    for r in runs:
        rid = r.get("run_id") if isinstance(r, Mapping) else None
        if not isinstance(rid, str) or not rid:
            no("a run has no run_id")
            continue
        if rid in seen:
            no("the run is listed twice", rid)
        seen.add(rid)
        events = r.get("events")
        if set(r) != _RUN_KEYS or not (
                isinstance(r["head_hash"], str) and _HASH.fullmatch(r["head_hash"]) and _count(r["event_count"])
                and _id(r["customer"]) and (r["account"] is None or _id(r["account"]))
                and all(r[k] is None or isinstance(r[k], str) for k in _RUN_TEXT)
                and isinstance(events, Mapping) and all(isinstance(t, str) and _count(n) for t, n in events.items())
                and sum(events.values()) == r["event_count"]):
            no("the run's entry is not well formed", rid)
            continue
        if key not in (r["customer"], r["account"]):
            no("the run is labelled with another end customer", rid, "other_customer")
        day = _day_of(r["started_at"])
        if day is None or not doc["from"] <= day <= doc["to"]:
            no("the run did not start in the window", rid, "outside_window")
    flags = stated.get("flags") if isinstance(stated, Mapping) else None
    if not isinstance(stated, Mapping) or set(stated) != {"name", "flags", "cases", "removed"} \
            or not (stated["name"] is None or isinstance(stated["name"], str)) or not _count(stated["cases"]) \
            or not (flags is None or (isinstance(flags, Mapping) and set(flags) <= seen
                                      and all(_count(n) for n in flags.values()))):
        no("stated has the name, the flags of listed runs (or null when not monitored), cases and removed")
    else:
        rem = stated["removed"]
        if rem is not None and not (isinstance(rem, Mapping) and set(rem) == {"runs", "counted_since"}
                                    and _count(rem["runs"]) and _day_of(rem["counted_since"]) is not None):
            no("stated.removed has runs and counted_since, or is null when not counted")
    return ok


def _facts(z: zipfile.ZipFile, run_id: str) -> tuple[dict | None, str | None]:
    """What one bundled run says of itself, as a record lists it, or why it cannot be read."""
    events = [json.loads(line) for line in z.read(f"runs/{run_id}/events.jsonl").splitlines() if line.strip()]

    def payload(e: Mapping[str, Any]) -> Mapping[str, Any] | None:
        try:
            v = json.loads(z.read("blobs/" + e["payload_hash"].split(":", 1)[1]))
        except (KeyError, ValueError):
            return None
        return v if isinstance(v, Mapping) else None

    start = payload(events[0])
    if events[0].get("type") != "run.start" or start is None:
        return None, "its run.start cannot be read in the bundle, so its label is unknown"
    who = read_customer(start.get("customer"))
    if who is None:
        return None, "it recorded no end customer"
    out = {"customer": who["id"], "account": who["account"], "started_at": events[0]["ts"],
           "agent_id": start.get("agent_id"), "agent_version": start.get("agent_version"),
           "ended_at": None, "outcome": None, "event_count": len(events),
           "events": dict(Counter(e["type"] for e in events))}
    if events[-1]["type"] == "run.end":
        end = payload(events[-1])
        if end is None:
            return None, "its run.end cannot be read in the bundle"
        out["ended_at"], out["outcome"] = events[-1]["ts"], end.get("outcome")
    return out, None


def _same(name: str, have: Any, want: Any) -> bool:
    if name in ("started_at", "ended_at") and isinstance(have, str) and isinstance(want, str):
        try:
            return dt.datetime.fromisoformat(have.replace("Z", "+00:00")) == dt.datetime.fromisoformat(
                want.replace("Z", "+00:00"))
        except (ValueError, TypeError):
            return False
    return have == want


def check_activity(doc: Any, *, bundles: Iterable[str | Path | IO[bytes] | bytes] = (),
                   exporter_keys: Iterable[PublicKey] | None = None,
                   trusted_keys: Iterable[PublicKey] | None = None) -> ActivityCheck:
    """Check an activity record: its fields, its hash, its signature, and its runs against any bundles given.

    ``exporter_keys`` are the keys the record keeper published. Without them a signature is reported
    as not checked. ``trusted_keys`` are the keys the runs were signed with, as for
    :func:`kizari.bundle.verify_bundle`. A bundled run that carries the end customer's label and
    started in the window but is missing from the record is a problem.
    """
    if not isinstance(doc, Mapping) or doc.get("format") != FORMAT:
        raise ActivityError(f"not an activity record ({FORMAT})")
    problems: list[dict] = []

    def bad(run: str | None, problem: str, detail: str) -> None:
        problems.append({"run": run, "problem": problem, "detail": detail})

    if not _shape(doc, bad):
        return ActivityCheck(False, None, None, 0, problems=problems)
    try:
        matches = record_hash(doc) == doc["record_hash"]
    except (TypeError, ValueError):
        matches = False
    if not matches:
        bad(None, "record_hash_mismatch", "the record does not match its hash")
    out = ActivityCheck(False, doc["customer"]["key"], doc["record_hash"], len(doc["runs"]), problems=problems)

    sig = doc.get("signature")
    keys = None if exporter_keys is None else {k.key_id: k for k in exporter_keys}
    if sig is None:
        if keys is not None:
            bad(None, "not_signed", "the record has no signature")
        else:
            out.warnings.append("the record is not signed")
    elif not (isinstance(sig, Mapping) and isinstance(sig.get("key_id"), str) and isinstance(sig.get("sig"), str)):
        bad(None, "bad_signature", "the signature is unreadable")
    else:
        out.signed_by = sig["key_id"]
        if keys is None:
            out.warnings.append(f"the signature by {sig['key_id']} was not checked: give the record keeper's"
                                " published key")
        elif sig["key_id"] not in keys:
            bad(None, "unknown_signer", f"the record was signed by {sig['key_id']}, which is not a key you gave")
        elif matches and keys[sig["key_id"]].verify(SIGNING_CONTEXT + doc["record_hash"].encode(), sig["sig"]):
            out.signed = True
        else:
            bad(None, "bad_signature", "the signature does not verify")

    listed = {r["run_id"]: r for r in doc["runs"]}
    trusted = None if trusted_keys is None else list(trusted_keys)
    done: set[str] = set()
    for n, source in enumerate(bundles, 1):
        name = str(source) if isinstance(source, (str, Path)) else f"bundle {n}"
        if isinstance(source, bytes):
            source = io.BytesIO(source)
        res = verify_bundle(source, trusted_keys=trusted, exporter_keys=None if keys is None else list(keys.values()))
        if not res.ok:
            bad(None, "bundle_invalid", f"{name} does not verify ({', '.join(sorted(res.codes()))})")
            continue
        if res.keys_source == "bundle" and any(r.result.signed for r in res.runs):
            out.warnings.append(f"{name}: run signatures were checked against keys inside the bundle")
        if hasattr(source, "seek"):
            source.seek(0)
        with zipfile.ZipFile(source) as z:
            for rc in res.runs:
                facts, why = _facts(z, rc.run_id)
                entry = listed.get(rc.run_id)
                if entry is None:
                    if facts is not None and doc["customer"]["key"] in (facts["customer"], facts["account"]) \
                            and doc["from"] <= (_day_of(facts["started_at"]) or "") <= doc["to"]:
                        bad(rc.run_id, "run_missing", "the run is this end customer's and started in the window, but the"
                                                      " record leaves it out")
                    continue
                if facts is None:
                    bad(rc.run_id, "run_unreadable", why or "")
                    continue
                wrong = [k for k in facts if not _same(k, entry[k], facts[k])]
                if entry["head_hash"] != rc.result.head_hash:
                    wrong.append("head_hash")
                if wrong:
                    bad(rc.run_id, "run_mismatch", f"{', '.join(sorted(wrong))} differ from the run in {name}")
                    continue
                done.add(rc.run_id)
    out.rechecked = sorted(done)
    out.not_rechecked = sorted(set(listed) - done - {p["run"] for p in problems if p["run"]})
    out.ok = not problems
    return out
