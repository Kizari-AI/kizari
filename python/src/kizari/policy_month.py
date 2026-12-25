"""The monthly policy record: what an organisation's policy registry held in one calendar month.

A record (format ``kizari-policy-month/1``) lists, for every policy that had a version written
before the month ended:

* ``head``: the latest version written by the end of the month (number and hash);
* ``in_force``: which version applied over which part of the month, retirements included;
* ``written``: the versions written during the month;
* ``acknowledgements``: who recorded reading which version during the month, members of the
  organisation and end customers who used a link, as the record keeper stored them. A customer
  is named by a hash of their email (:func:`email_hash`), so the record can be shared outside the
  organisation without the addresses;
* ``flags``: how many policy flags the monitor raised during the month, and on how many runs.

The record is hashed (``record_hash``, over everything but that field and ``anchors``) and the
hash is timestamped by public timestamp authorities in an ordinary anchor (:mod:`kizari.anchor`),
as a leaf of kind ``policy-month``. Nobody, Kizari included, can then change the record without the
hash or the timestamp showing it.

The record keeper may also sign the hash (``signatures``, :func:`sign_record`). A signature that
verifies with the key the record keeper published shows that the record came from them; it does not
show that the record is complete or true. ``signed_at`` is the signer's own statement of the time.

What can be checked without Kizari, and what cannot:

* The hash and the timestamp always (:func:`check_record`), and a signature once the reader gives the
  record keeper's published key.
* ``head``, ``in_force`` and ``written`` are worked out from the policy histories alone. Given the
  exported histories, :func:`check_record` works them out again and compares. Versions cannot be
  backdated (a version takes effect no earlier than it was written), so a version written after the
  month cannot change what the month's record says.
* ``acknowledgements`` and ``flags`` are what the record keeper stated. A history check confirms
  that each acknowledgement names a real version by its hash, not that the person read it. The
  record lists these under ``stated``.

A record says nothing about whether an agent was given or followed a policy.
"""

from __future__ import annotations

import datetime as dt
import json
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from .canonical import canonical_bytes, hash_obj
from .crypto import PublicKey, Signer
from .policy import HISTORY_FORMAT, STATES, PolicyError, check_history, parse_content

FORMAT = "kizari-policy-month/1"
#: What a signature over a record is for, inside the signed bytes, so it can stand for nothing else.
SIGNATURE_KIND = "kizari-policy-month-signature/1"
#: The kind of an anchor leaf that holds a monthly record. Its subject names the organisation and month.
ANCHOR_KIND = "policy-month"
#: The parts of a record that only the record keeper can state.
STATED = ("acknowledgements", "flags")

#: Fields a record carries that its hash does not cover: they are about the hash.
OUTSIDE_HASH = ("record_hash", "anchors", "signatures")

_MONTH = re.compile(r"(\d{4})-(0[1-9]|1[0-2])")
_TIME = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z")
_HASH = re.compile(r"sha256:[0-9a-f]{64}")


class MonthError(ValueError):
    """A record, or the data given to build one, that cannot be used."""


def email_hash(tenant_id: str, email: str) -> str:
    """How a record names a customer who acknowledged by link: a hash of the email, not the email.

    The email is trimmed and lower cased first. Someone who already knows the address can confirm
    it is the one recorded; the record alone does not give it away to whoever it is shared with.
    Short or common addresses can still be guessed by trying them, so this hides, it does not encrypt.
    """
    if not isinstance(email, str) or not email.strip():
        raise MonthError("an acknowledgement by link names an email")
    return hash_obj({"kind": "kizari-ack-email/1", "tenant_id": tenant_id, "email": email.strip().lower()})


def anchor_subject(tenant_id: str, month: str) -> str:
    """The name a monthly record has in an anchor's tree. Its leaf is (kind, subject, revision, record hash)."""
    return f"{FORMAT}:{tenant_id}:{month}"


def _text(t: dt.datetime) -> str:
    return t.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def month_bounds(month: str) -> tuple[str, str]:
    """The first instant of ``month`` (YYYY-MM, UTC) and the first instant of the month after."""
    m = _MONTH.fullmatch(month) if isinstance(month, str) else None
    if not m:
        raise MonthError(f"a month is written YYYY-MM, not {month!r}")
    y, mo = int(m.group(1)), int(m.group(2))
    start = dt.datetime(y, mo, 1, tzinfo=dt.timezone.utc)
    end = dt.datetime(y + (mo == 12), 1 if mo == 12 else mo + 1, 1, tzinfo=dt.timezone.utc)
    return _text(start), _text(end)


def previous_month(now: dt.datetime) -> str:
    """The last whole calendar month (UTC) before ``now``."""
    now = now.astimezone(dt.timezone.utc)
    y, m = (now.year - 1, 12) if now.month == 1 else (now.year, now.month - 1)
    return f"{y:04d}-{m:02d}"


def record_hash(record: Mapping[str, Any]) -> str:
    """The hash of a record: canonical JSON of every field except ``record_hash``, ``anchors`` and
    ``signatures``, which are about the hash."""
    return hash_obj({k: v for k, v in record.items() if k not in OUTSIDE_HASH})


def signed_bytes(hash_: str, signed_at: str) -> bytes:
    """The bytes a signature over a record covers. The hash already covers the organisation, month and revision."""
    return canonical_bytes({"kind": SIGNATURE_KIND, "record_hash": hash_, "signed_at": signed_at})


def sign_record(record: Mapping[str, Any], signer: Signer, signed_at: dt.datetime | str) -> dict:
    """One entry for a record's ``signatures``. Refuses a record that does not match its own hash."""
    if record.get("format") != FORMAT or record_hash(record) != record.get("record_hash"):
        raise MonthError("the record does not match its hash, so it is not signed")
    at = _text(signed_at) if isinstance(signed_at, dt.datetime) else signed_at
    if not _is_time(at) or at < record["made_at"]:
        raise MonthError("signed_at is a UTC time with microseconds, no earlier than the record was made")
    return {"key_id": signer.key_id, "signed_at": at, "sig": signer.sign(signed_bytes(record["record_hash"], at))}


def policy_entry(history: Mapping[str, Any], month: str) -> dict | None:
    """What the month's record says about one policy, worked out from its history alone.

    None when no version of the policy had been written by the end of the month. The history is
    not checked here; :func:`build_record` and :func:`check_record` check it first.
    """
    start, until = month_bounds(month)
    known = [v for v in history["versions"] if v["created_at"] < until]
    if not known:
        return None
    head = known[-1]
    # The version in force at an instant is the latest that had taken effect by then.
    cuts = [start] + sorted({v["effective_from"] for v in known if start < v["effective_from"] < until})
    in_force = []
    for i, at in enumerate(cuts):
        current = None
        for v in known:
            if v["effective_from"] <= at:
                current = v
        if current is None:
            continue
        end = cuts[i + 1] if i + 1 < len(cuts) else until
        in_force.append({"version": current["version"], "hash": current["hash"], "state": current["state"],
                         "from": at, "until": end})
    written = [{"version": v["version"], "hash": v["hash"], "state": v["state"], "created_at": v["created_at"],
                "effective_from": v["effective_from"]} for v in known if v["created_at"] >= start]
    return {"policy_id": history["policy_id"], "title": parse_content(head["content"]).title,
            "head": {"version": head["version"], "hash": head["hash"]}, "in_force": in_force, "written": written}


def _in_month(at: Any, start: str, until: str) -> bool:
    return isinstance(at, str) and bool(_TIME.fullmatch(at)) and start <= at < until


def build_record(tenant_id: str, month: str, histories: Iterable[Mapping[str, Any]], *,
                 member_acks: Iterable[Mapping[str, Any]] = (), customer_acks: Iterable[Mapping[str, Any]] = (),
                 flags: Mapping[str, Mapping[str, int]] | None = None, made_at: dt.datetime | str,
                 revision: int = 1) -> dict:
    """The record for ``month``. ``histories`` are the organisation's policy histories (every policy).

    ``member_acks``: {policy_id, version, version_hash, actor, acked_at}. ``customer_acks``:
    {policy_id, version, version_hash, email, organisation, link_id, acked_at}; the email is kept as
    ``email_hash`` (:func:`email_hash`), never as given. Only those made in
    the month are kept. ``flags``: policy id -> {"flags": n, "runs": n} for the month. Refuses a
    history that does not check out, one of another organisation, a record made before the month
    ended, and an acknowledgement that names a version by a hash the history does not have.
    """
    start, until = month_bounds(month)
    made = _text(made_at) if isinstance(made_at, dt.datetime) else made_at
    if not isinstance(made, str) or not _TIME.fullmatch(made):
        raise MonthError("made_at is a UTC time with microseconds")
    if made < until:
        raise MonthError(f"the record for {month} can only be made once the month has ended ({until})")
    if type(revision) is not int or revision < 1:
        raise MonthError("revision is a whole number from 1")
    entries: dict[str, dict] = {}
    hashes: dict[str, dict[int, str]] = {}
    for h in histories:
        if h.get("tenant_id") != tenant_id:
            raise MonthError(f"policy {h.get('policy_id')!r} belongs to another organisation")
        res = check_history(h)
        if not res.ok:
            raise MonthError(f"the history of {h['policy_id']} does not check out: {res.problems[0]['problem']}")
        if h["policy_id"] in entries or h["policy_id"] in hashes:
            raise MonthError(f"policy {h['policy_id']} is given twice")
        hashes[h["policy_id"]] = {v["version"]: (v["hash"], v["created_at"]) for v in h["versions"]}
        e = policy_entry(h, month)
        if e is not None:
            entries[h["policy_id"]] = e
    for e in entries.values():
        e["acknowledgements"] = {"members": [], "customers": []}
        e["flags"] = {"flags": 0, "runs": 0}

    def place(kind: str, a: Mapping[str, Any], keep: Sequence[str]) -> None:
        if kind == "customers":
            a = {**a, "email_hash": email_hash(tenant_id, a.get("email"))}
        if not _in_month(a.get("acked_at"), start, until):
            return
        pid = a.get("policy_id")
        if pid not in entries:
            raise MonthError(f"an acknowledgement names policy {pid!r}, which has no version in this record")
        known = hashes[pid].get(a.get("version"))
        if known is None or known[0] != a.get("version_hash"):
            raise MonthError(f"an acknowledgement of {pid} version {a.get('version')} names a hash that version"
                             " does not have")
        if known[1] > a["acked_at"]:
            raise MonthError(f"an acknowledgement of {pid} version {a.get('version')} is dated before that version"
                             " was written")
        entries[pid]["acknowledgements"][kind].append({k: a.get(k) for k in keep})

    for a in member_acks:
        place("members", a, ("version", "version_hash", "actor", "acked_at"))
    for a in customer_acks:
        place("customers", a, ("version", "version_hash", "email_hash", "organisation", "link_id", "acked_at"))
    for e in entries.values():
        for lst in e["acknowledgements"].values():
            lst.sort(key=lambda a: (a["acked_at"], json.dumps(a, sort_keys=True)))
    for pid, f in (flags or {}).items():
        if pid in entries:
            n, runs = f.get("flags", 0), f.get("runs", 0)
            if type(n) is not int or type(runs) is not int or n < 0 or runs < 0 or runs > n:
                raise MonthError(f"flag counts for {pid} are whole numbers, runs no more than flags")
            entries[pid]["flags"] = {"flags": n, "runs": runs}
    record = {"format": FORMAT, "tenant_id": tenant_id, "month": month, "from": start, "until": until,
              "revision": revision, "made_at": made, "stated": list(STATED),
              "policies": [entries[k] for k in sorted(entries)]}
    record["record_hash"] = record_hash(record)
    return record


# ---------------------------------------------------------------------------- checking

@dataclass
class MonthCheck:
    ok: bool
    month: str | None
    record_hash: str | None
    policies: int
    #: Policies whose head, versions in force and versions written were worked out again from a history.
    rechecked: list[str] = field(default_factory=list)
    #: Policies in the record for which no history was given: their entries rest on the hash and timestamp only.
    not_rechecked: list[str] = field(default_factory=list)
    #: When a timestamp authority saw the record's hash (the earliest that verifies), and who signed.
    timestamp: dict | None = None
    problems: list[dict] = field(default_factory=list)
    #: The signatures that verified with a key the reader gave: {key_id, signed_at}.
    signed: list[dict] = field(default_factory=list)
    #: Signatures the record names that were not checked, because no key given fits: {key_id, signed_at}.
    signatures_not_checked: list[dict] = field(default_factory=list)

    def to_json(self) -> dict:
        return {"ok": self.ok, "month": self.month, "record_hash": self.record_hash, "policies": self.policies,
                "rechecked": self.rechecked, "not_rechecked": self.not_rechecked, "timestamp": self.timestamp,
                "signed": self.signed, "signatures_not_checked": self.signatures_not_checked,
                "stated": list(STATED), "problems": self.problems}


def _load(doc: Any) -> Mapping[str, Any]:
    if isinstance(doc, (str, bytes)):
        try:
            doc = json.loads(doc)
        except ValueError as e:
            raise MonthError(f"not JSON: {e}") from None
    if not isinstance(doc, Mapping) or doc.get("format") != FORMAT:
        raise MonthError(f"not a monthly policy record ({FORMAT})")
    return doc


def _shape(doc: Mapping[str, Any], bad) -> bool:
    """Checks the fields a record must have. False when it cannot be read any further."""
    if not isinstance(doc.get("tenant_id"), str) or not doc["tenant_id"]:
        bad(None, "malformed", "tenant_id is missing")
        return False
    try:
        start, until = month_bounds(doc.get("month"))
    except MonthError as e:
        bad(None, "malformed", str(e))
        return False
    if doc.get("from") != start or doc.get("until") != until:
        bad(None, "malformed", f"from and until are not the bounds of {doc['month']}")
    if type(doc.get("revision")) is not int or doc["revision"] < 1:
        bad(None, "malformed", "revision is a whole number from 1")
    made = doc.get("made_at")
    if not isinstance(made, str) or not _TIME.fullmatch(made):
        bad(None, "malformed", "made_at is not a UTC time with microseconds")
    elif made < until:
        bad(None, "made_before_month_end", f"made at {made}, before the month ended")
    if not isinstance(doc.get("record_hash"), str) or not _HASH.fullmatch(doc["record_hash"]):
        bad(None, "malformed", "record_hash is not a sha256 hash")
    pols = doc.get("policies")
    if not isinstance(pols, list) or not all(isinstance(p, Mapping) and isinstance(p.get("policy_id"), str)
                                             for p in pols):
        bad(None, "malformed", "policies is a list of entries that each name a policy")
        return False
    ids = [p["policy_id"] for p in pols]
    if ids != sorted(set(ids)):
        bad(None, "malformed", "policies are listed once each, in order of their id")
    for p in pols:
        for why in _entry_problems(p, start, until):
            bad(p["policy_id"], "malformed", why)
    return True


def _is_n(v: Any, low: int = 1) -> bool:
    return type(v) is int and v >= low


def _is_time(v: Any) -> bool:
    return isinstance(v, str) and bool(_TIME.fullmatch(v))


def _is_hash(v: Any) -> bool:
    return isinstance(v, str) and bool(_HASH.fullmatch(v))


def _entry_problems(p: Mapping[str, Any], start: str, until: str) -> list[str]:
    """What is wrong with the shape of one policy's entry (types, and times inside the month)."""
    out: list[str] = []
    if not isinstance(p.get("title"), str):
        out.append("title is not text")
    head = p.get("head")
    if not (isinstance(head, Mapping) and _is_n(head.get("version")) and _is_hash(head.get("hash"))):
        out.append("head names a version number and hash")
    spans = p.get("in_force")
    if not isinstance(spans, list) or not all(
            isinstance(s, Mapping) and _is_n(s.get("version")) and _is_hash(s.get("hash")) and s.get("state") in STATES
            and _is_time(s.get("from")) and _is_time(s.get("until")) and start <= s["from"] < s["until"] <= until
            for s in spans):
        out.append("in_force is a list of versions, each over a part of the month")
    written = p.get("written")
    if not isinstance(written, list) or not all(
            isinstance(w, Mapping) and _is_n(w.get("version")) and _is_hash(w.get("hash")) and w.get("state") in STATES
            and _is_time(w.get("created_at")) and start <= w["created_at"] < until and _is_time(w.get("effective_from"))
            for w in written):
        out.append("written is a list of versions written in the month")
    acks = p.get("acknowledgements")
    if not isinstance(acks, Mapping) or set(acks) != {"members", "customers"} \
            or not all(isinstance(acks[k], list) for k in ("members", "customers")):
        out.append("acknowledgements has a members list and a customers list")
    else:
        for kind, who in (("members", "actor"), ("customers", "email_hash")):
            for a in acks[kind]:
                if not (isinstance(a, Mapping) and _is_n(a.get("version")) and _is_hash(a.get("version_hash"))
                        and isinstance(a.get(who), str) and a[who]):
                    out.append(f"an acknowledgement ({kind}) names a version number, its hash and {who}")
                elif not (_is_time(a.get("acked_at")) and start <= a["acked_at"] < until):
                    out.append(f"an acknowledgement ({kind}) was not made in the month")
                elif kind == "customers" and not (_is_hash(a[who]) and isinstance(a.get("link_id"), str)
                                                  and (a.get("organisation") is None
                                                       or isinstance(a.get("organisation"), str))):
                    out.append("an acknowledgement by link names an email hash, a link and an organisation")
    f = p.get("flags")
    if not (isinstance(f, Mapping) and _is_n(f.get("flags"), 0) and _is_n(f.get("runs"), 0) and f["runs"] <= f["flags"]):
        out.append("flags counts flags and runs, whole numbers, runs no more than flags")
    return out


def _check_anchors(doc: Mapping[str, Any], roots: Any, bad) -> dict | None:
    anchors = doc.get("anchors")
    if anchors is None:
        return None
    from .anchor import FORMAT as ANCHOR_FORMAT
    from .anchor import check_anchor, check_proof

    if not isinstance(anchors, list):
        bad(None, "anchor_malformed", "anchors is a list of anchor files")
        return None
    subject = anchor_subject(doc["tenant_id"], doc["month"])
    best: dict | None = None
    for a in anchors:
        if not isinstance(a, Mapping) or a.get("format") != ANCHOR_FORMAT or not isinstance(a.get("anchor"), Mapping) \
                or not isinstance(a.get("proofs"), list):
            bad(None, "anchor_malformed", f"not a {ANCHOR_FORMAT} file")
            continue
        record = a["anchor"]
        aid = str(record.get("anchor_id", ""))
        mine = [p for p in a["proofs"] if isinstance(p, Mapping) and p.get("kind") == ANCHOR_KIND
                and p.get("subject") == subject and "run_id" not in p]
        if not mine:
            bad(None, "anchor_not_for_this_record", f"anchor {aid} has no proof for {doc['month']} of this organisation")
            continue
        check = check_anchor(record, roots=roots)
        if not check.ok or not check.time:
            why = "; ".join(f"{t.tsa}: {t.error}" for t in check.tokens if not t.ok) or check.error or "no time"
            bad(None, "anchor_invalid", f"anchor {aid} does not verify: {why}")
            continue
        for p in mine:
            if p.get("seq") != doc.get("revision") or p.get("head") != doc.get("record_hash"):
                bad(None, "anchor_mismatch", f"anchor {aid} holds another revision or hash of this month's record")
                continue
            if not check_proof(p, record):
                bad(None, "anchor_not_in_tree", f"the record is not in the Merkle tree of anchor {aid}")
                continue
            seen: dict[str, str] = {}
            for t in check.tokens:
                if t.ok:
                    seen.setdefault(t.signer_fingerprint or f"unidentified:{t.tsa}", t.signer or "unidentified signer")
            entry = {"existed_by": check.time, "anchor_id": aid,
                     "signers": [{"name": n, "fingerprint": fp if not fp.startswith("unidentified:") else None}
                                 for fp, n in sorted(seen.items())]}
            if best is None or entry["existed_by"] < best["existed_by"]:
                best = entry
    if best is not None and best["existed_by"].replace("Z", "") < doc["until"][:19]:
        bad(None, "timestamped_before_month_end",
            f"anchor {best['anchor_id']} saw the record at {best['existed_by']}, before the month ended")
    return best


def _check_signatures(doc: Mapping[str, Any], matches: bool, keys: Mapping[str, PublicKey] | None, bad
                      ) -> tuple[list[dict], list[dict]]:
    """(signatures that verified with a key given, signatures no key given fits)."""
    sigs = doc.get("signatures", [])
    good: list[dict] = []
    unchecked: list[dict] = []
    if not isinstance(sigs, list) or not all(
            isinstance(s, Mapping) and isinstance(s.get("key_id"), str) and isinstance(s.get("sig"), str)
            and _is_time(s.get("signed_at")) for s in sigs):
        bad(None, "bad_signature", "signatures is a list of entries with a key id, a time and a signature")
        return good, unchecked
    refused = False
    for s in sigs:
        entry = {"key_id": s["key_id"], "signed_at": s["signed_at"]}
        key = (keys or {}).get(s["key_id"])
        if key is None:
            unchecked.append(entry)
        elif matches and s["signed_at"] >= doc["until"] and key.verify(signed_bytes(doc["record_hash"], s["signed_at"]), s["sig"]):
            good.append(entry)
        else:
            refused = True
            bad(None, "bad_signature", f"the signature by {s['key_id']} does not verify")
    if keys is not None and not good and not refused:
        if unchecked:
            bad(None, "unknown_signer", f"the record was signed by {', '.join(e['key_id'] for e in unchecked)},"
                                        " which is not a key you gave")
        else:
            bad(None, "not_signed", "the record has no signature")
    return good, unchecked


def check_record(doc: Any, *, histories: Iterable[Any] = (), roots: Any = None,
                 signer_keys: Iterable[PublicKey] | None = None) -> MonthCheck:
    """Check a monthly record: its fields, its hash, the anchors it carries, and against any histories given.

    For each history given (``kizari-policy-history/1``, as exported), the policy's entry is worked
    out again and compared, and each acknowledgement must name a version of it by that version's
    hash. A policy that had a version by the end of the month but is missing from the record is a
    problem. ``roots``: timestamp roots to trust instead of the pinned ones. ``signer_keys``: the
    keys the record keeper published; the record must then carry a signature by one of them. Without
    them a signature is reported as not checked.
    """
    doc = _load(doc)
    problems: list[dict] = []

    def bad(policy: str | None, problem: str, detail: str) -> None:
        problems.append({"policy": policy, "problem": problem, "detail": detail})

    if not _shape(doc, bad):
        return MonthCheck(False, doc.get("month") if isinstance(doc.get("month"), str) else None, None, 0,
                          problems=problems)
    matches = record_hash(doc) == doc.get("record_hash")
    if not matches:
        bad(None, "record_hash_mismatch", "the record does not match its hash")
    signed, unchecked = _check_signatures(
        doc, matches, None if signer_keys is None else {k.key_id: k for k in signer_keys}, bad)
    stamp = _check_anchors(doc, roots, bad)
    by_id = {p["policy_id"]: p for p in doc["policies"]}
    malformed = {pr["policy"] for pr in problems if pr["problem"] == "malformed" and pr["policy"]}
    rechecked: list[str] = []
    for h in histories:
        if isinstance(h, (str, bytes)):
            try:
                h = json.loads(h)
            except ValueError as e:
                bad(None, "history_invalid", f"not JSON: {e}")
                continue
        if not isinstance(h, Mapping) or h.get("format") != HISTORY_FORMAT:
            bad(None, "history_invalid", f"not a policy history ({HISTORY_FORMAT})")
            continue
        pid = h.get("policy_id")
        if h.get("tenant_id") != doc["tenant_id"]:
            bad(pid, "history_other_organisation", "the history belongs to another organisation")
            continue
        try:
            res = check_history(h, roots=roots)
        except PolicyError as e:
            bad(pid, "history_invalid", str(e))
            continue
        if not res.ok:
            bad(pid, "history_invalid", f"the history does not check out: {res.problems[0]['problem']}")
            continue
        want = policy_entry(h, doc["month"])
        have = by_id.get(pid)
        if want is None and have is None:
            continue
        if want is None:
            bad(pid, "policy_not_in_history", "the record lists a version the history did not have by the month's end")
            continue
        if have is None:
            bad(pid, "policy_missing", "the policy had a version by the end of the month but the record leaves it out")
            continue
        if pid in malformed:
            continue  # already reported; its parts cannot be compared
        for k in ("title", "head", "in_force", "written"):
            if have.get(k) != want[k]:
                bad(pid, "policy_mismatch", f"{k} differs from what the history shows")
        known = {v["version"]: v for v in h["versions"]}
        for kind in ("members", "customers"):
            for a in have["acknowledgements"][kind]:
                v = known.get(a["version"])
                if v is None or v["hash"] != a["version_hash"]:
                    bad(pid, "acknowledgement_mismatch",
                        f"an acknowledgement ({kind}) names a version by a hash the history does not have")
                elif v["created_at"] > a["acked_at"]:
                    bad(pid, "acknowledged_before_written",
                        f"an acknowledgement ({kind}) of version {a['version']} is dated before that version was written")
        rechecked.append(pid)
    rechecked = sorted(set(rechecked))
    return MonthCheck(ok=not problems, month=doc["month"], record_hash=doc.get("record_hash"),
                      policies=len(doc["policies"]), rechecked=rechecked,
                      not_rechecked=sorted(set(by_id) - set(rechecked)),
                      timestamp=stamp if not problems else None, problems=problems,
                      signed=signed if not problems else [], signatures_not_checked=unchecked)
