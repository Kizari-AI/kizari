"""Versioned policies: what an organisation said its agents must follow, and when.

A policy is the organisation's own statement of a rule, for example "refunds
above 100 USD need a manager's approval". It has plain text for people and,
optionally, machine checks (harm predicates, :mod:`kizari.harm`) that can be
applied to recorded runs.

A policy is never edited. Every change is a new *version*, and each version
names the hash of the one before it, so the history is a chain:

    content       the exact text of the version (canonical JSON, ``kizari-policy/1``, or
                  ``kizari-policy/2`` when a check says a tool call needs a grant)
    content_hash  sha256 of those bytes
    hash          sha256 of the version record: organisation, policy, version
                  number, previous hash, content hash, state, the time it takes
                  effect, the time it was written, who wrote it, and the note

Retiring a policy is also a version (state ``retired``, same content), so the
record shows when a rule stopped applying.

What this does and does not show. A valid history shows that these versions
were written in this order with this content, and that none was altered
afterwards. It does not show that an agent was given the policy (the run's
recorded instructions show what the agent was told), and it does not show
that the organisation followed it. A history that was rewritten from the
start, or cut short, is still consistent with itself: check it against a
head hash kept somewhere else (an anchor, a report, an earlier export) with
``check_history(doc, head=...)``.

The version hash is over plain lines, not JSON, so any language can recompute
it; see :func:`version_preimage`.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import re
from dataclasses import dataclass, field
from typing import Any, Mapping

from .canonical import HASH_PREFIX, canonical_bytes
from .customers import MAX_ID as _MAX_CUSTOMER
from .customers import read_customer
from .groups import _ENV as _ENV_LABEL
from .groups import GroupError, is_slug, members_at, version_at
from .harm import HarmPredicate, PredicateError

CONTENT_FORMAT = "kizari-policy/1"
#: The format a version has when one of its checks is of kind ``requires_grant``. Readers take both; a
#: writer uses /2 only when it needs to, so a /1 version reads the same in older releases.
CONTENT_FORMAT_2 = "kizari-policy/2"
CONTENT_FORMATS = (CONTENT_FORMAT, CONTENT_FORMAT_2)
HISTORY_FORMAT = "kizari-policy-history/1"
VERSION_TAG = "kizari-policy-version/1"
#: Rules of a sealed policy citation (kizari.sealed, finding kind "policy"). A change to what a
#: citation decides needs a new name here, so findings sealed earlier are not silently re-read.
CITATION_RULE_VERSION = "policy-citation/0.1"
# Rules for applying a policy's machine checks to recorded events (apply_checks).
CHECK_RULE_VERSION = "policy-check/0.1"
# Rules for the checks that say a tool call needs a grant (apply_grant_checks).
GRANT_CHECK_RULE_VERSION = "policy-grant/0.1"
STATES = ("active", "retired")
#: ``harm``: an event that matches is flagged. ``requires_grant`` (kizari-policy/2 only): a tool call that
#: matches must cite a grant of authority (an ``authority.use`` child); one that cites none is flagged.
CHECK_KINDS = ("harm", "requires_grant")
GRANT_KIND = "requires_grant"
MAX_TEXT = 20_000
MAX_CONTENT_BYTES = 64_000

_TIME = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z")
_HASH = re.compile(r"sha256:[0-9a-f]{64}")
_CHECK_ID = re.compile(r"[a-z0-9][a-z0-9_-]{0,62}")
#: What a scope may name. ``agents`` and ``tools`` are always written; ``groups`` (agent group short
#: names, :mod:`kizari.groups`) and ``environments`` (what the recorder said in ``environment``) only
#: when given, so a version without them keeps the bytes earlier releases wrote. So are ``customers``
#: (end customer ids as the recorder wrote them, a business account standing for its people too) and
#: ``segments`` (the segment an end customer or its account had when the event was recorded).
#: Releases before these keys refuse a version that has them (an unknown scope key), rather than
#: read it wrongly.
SCOPE_KEYS = ("agents", "tools", "groups", "environments", "customers", "segments")
_SCOPE_OPTIONAL = ("groups", "environments", "customers", "segments")
_SCOPE_TEXT = "scope may name agents, tools, groups, environments, customers and segments"
MAX_SEGMENT = 64
SEGMENTS_FORMAT = "kizari-customer-segments/1"


class PolicyError(ValueError):
    pass


@dataclass(frozen=True)
class Check:
    id: str
    kind: str
    predicate: HarmPredicate


@dataclass(frozen=True)
class PolicyContent:
    title: str
    text: str
    scope: Mapping[str, tuple[str, ...]]
    checks: tuple[Check, ...] = field(default_factory=tuple)


def _plain_text(value: Any, limit: int) -> bool:
    return isinstance(value, str) and bool(value.strip()) and len(value) <= limit \
        and not any(ord(c) < 32 or ord(c) == 127 for c in value)


def _names(value: Any, what: str) -> tuple[str, ...]:
    if not isinstance(value, list) or len(value) > 50 or not all(isinstance(x, str) and 0 < len(x) <= 200 for x in value):
        raise PolicyError(f"scope.{what} must be a list of at most 50 names")
    if len(set(value)) != len(value):
        raise PolicyError(f"scope.{what} names a value twice")
    if what == "groups" and not all(is_slug(x) for x in value):
        raise PolicyError("scope.groups names group short names: 1 to 40 lower case letters, digits, _ or -")
    if what == "environments" and not all(_ENV_LABEL.fullmatch(x) for x in value):
        raise PolicyError("scope.environments names environments: letters, digits, . _ : / or -, at most 64")
    for name, limit in (("customers", _MAX_CUSTOMER), ("segments", MAX_SEGMENT)):
        if what == name and not all(_plain_text(x, limit) for x in value):
            raise PolicyError(f"scope.{name} holds text of 1 to {limit} characters with no control characters")
    if what in _SCOPE_OPTIONAL and not value:
        raise PolicyError(f"scope.{what} is left out when empty")
    return tuple(value)


def _content(doc: Any) -> PolicyContent:
    if not isinstance(doc, Mapping):
        raise PolicyError("a policy is a JSON object")
    unknown = sorted(set(doc) - {"format", "title", "text", "scope", "checks"})
    if unknown:
        raise PolicyError(f"unknown field {unknown[0]!r}")
    if doc.get("format") not in CONTENT_FORMATS:
        raise PolicyError(f"format must be {' or '.join(CONTENT_FORMATS)}")
    title = doc.get("title")
    if not isinstance(title, str) or not 2 <= len(title.strip()) <= 160 or title != title.strip():
        raise PolicyError("title must be 2 to 160 characters")
    text = doc.get("text")
    if not isinstance(text, str) or not text.strip() or len(text) > MAX_TEXT:
        raise PolicyError(f"text must be 1 to {MAX_TEXT} characters")
    scope = doc.get("scope", {})
    if not isinstance(scope, Mapping) or set(scope) - set(SCOPE_KEYS):
        raise PolicyError(_SCOPE_TEXT)
    scope_out = {k: _names(scope.get(k, []), k) for k in ("agents", "tools")}
    scope_out.update({k: _names(scope[k], k) for k in _SCOPE_OPTIONAL if k in scope})
    raw = doc.get("checks", [])
    if not isinstance(raw, list) or len(raw) > 20:
        raise PolicyError("checks must be a list of at most 20 checks")
    checks, seen = [], set()
    for i, c in enumerate(raw, start=1):
        if not isinstance(c, Mapping) or set(c) - {"id", "kind", "predicate"}:
            raise PolicyError(f"check {i} has the fields id, kind and predicate")
        cid = c.get("id")
        if not isinstance(cid, str) or not _CHECK_ID.fullmatch(cid):
            raise PolicyError(f"check {i}: id must be lower case letters, digits, - or _")
        if cid in seen:
            raise PolicyError(f"check id {cid!r} is used twice")
        seen.add(cid)
        if c.get("kind") not in CHECK_KINDS:
            raise PolicyError(f"check {cid!r}: kind must be one of {', '.join(CHECK_KINDS)}")
        try:
            pred = HarmPredicate.from_json(c.get("predicate"))
        except PredicateError as e:
            raise PolicyError(f"check {cid!r}: {e}") from None
        if c["kind"] == GRANT_KIND:
            if doc["format"] != CONTENT_FORMAT_2:
                raise PolicyError(f"check {cid!r}: a {GRANT_KIND} check needs the format {CONTENT_FORMAT_2}")
            if pred.event != "tool.call":
                raise PolicyError(f"check {cid!r}: a {GRANT_KIND} check matches tool.call events")
        checks.append(Check(cid, c["kind"], pred))
    return PolicyContent(title, text, scope_out, tuple(checks))


def parse_content(content: str | bytes) -> PolicyContent:
    """Validate the stored text of one policy version."""
    if isinstance(content, str):
        content = content.encode("utf-8")
    if len(content) > MAX_CONTENT_BYTES:
        raise PolicyError(f"a policy version is at most {MAX_CONTENT_BYTES} bytes")
    try:
        doc = json.loads(content)
    except ValueError as e:
        raise PolicyError(f"not JSON: {e}") from None
    return _content(doc)


def build_content(*, title: str, text: str, scope: Mapping[str, Any] | None = None,
                  checks: list[Mapping[str, Any]] | None = None) -> str:
    """The text of a policy version, in canonical form. Raises PolicyError when it is not valid."""
    scope = {} if scope is None else scope
    if not isinstance(scope, Mapping):
        raise PolicyError(_SCOPE_TEXT)
    unknown = sorted(set(scope) - set(SCOPE_KEYS), key=str)
    if unknown:
        raise PolicyError(f"scope has an unknown key {unknown[0]!r}; {_SCOPE_TEXT}")
    # A list or tuple is copied. Anything else, a bare string included, goes through as it is
    # and is refused below, never split into characters.
    names = {k: list(scope[k]) if isinstance(scope.get(k), (list, tuple)) else scope.get(k, []) for k in ("agents", "tools")}
    for k in _SCOPE_OPTIONAL:      # written only when given, so other versions keep their bytes
        v = list(scope[k]) if isinstance(scope.get(k), (list, tuple)) else scope.get(k, [])
        if v != []:
            names[k] = v
    if checks is not None and not isinstance(checks, (list, tuple)):
        raise PolicyError("checks must be a list of at most 20 checks")
    listed = [dict(c) if isinstance(c, Mapping) else c for c in checks or []]
    # /2 only when a check needs it, so a version without one is byte for byte what earlier releases wrote.
    fmt = CONTENT_FORMAT_2 if any(isinstance(c, Mapping) and c.get("kind") == GRANT_KIND for c in listed) \
        else CONTENT_FORMAT
    doc = {"format": fmt, "title": title, "text": text, "scope": names, "checks": listed}
    _content(doc)
    out = canonical_bytes(doc).decode("utf-8")
    parse_content(out)
    return out


def _is_time(value: str) -> bool:
    """Fixed width UTC text with microseconds that is also a real date and time."""
    if not _TIME.fullmatch(value):
        return False
    try:
        dt.datetime.strptime(value, "%Y-%m-%dT%H:%M:%S.%fZ")
    except ValueError:
        return False
    return True


def _sha(data: bytes) -> str:
    return HASH_PREFIX + hashlib.sha256(data).hexdigest()


def content_hash(content: str | bytes) -> str:
    """sha256 of the version text exactly as stored."""
    return _sha(content.encode("utf-8") if isinstance(content, str) else content)


def version_preimage(*, tenant_id: str, policy_id: str, version: int, prev_hash: str, content_hash: str, state: str,
                     effective_from: str, created_at: str, author: str, note: str = "") -> bytes:
    """The bytes a version hash covers: eleven lines joined by a line feed, UTF-8, no trailing line feed.

    The note goes in as its own sha256, so a note with line breaks cannot shift the lines.
    """
    fields = [VERSION_TAG, tenant_id, policy_id, str(version), prev_hash, content_hash, state, effective_from,
              created_at, author, _sha(note.encode("utf-8"))]
    for f in fields:
        if not isinstance(f, str) or "\n" in f or "\r" in f:
            raise PolicyError("a version field holds a line break")
    return "\n".join(fields).encode("utf-8")


def version_hash(**fields: Any) -> str:
    return _sha(version_preimage(**fields))


@dataclass
class HistoryCheck:
    ok: bool
    versions: int
    head: str | None
    problems: list[dict]
    #: Versions an attached anchor shows to have existed by a time (see check_history_anchors).
    timestamps: list[dict] = field(default_factory=list)

    def to_json(self) -> dict:
        return {"ok": self.ok, "versions": self.versions, "head": self.head, "problems": self.problems,
                "timestamps": self.timestamps}


def _load(doc: Any) -> Mapping[str, Any]:
    if isinstance(doc, (str, bytes)):
        try:
            doc = json.loads(doc)
        except ValueError as e:
            raise PolicyError(f"not JSON: {e}") from None
    if not isinstance(doc, Mapping) or doc.get("format") != HISTORY_FORMAT:
        raise PolicyError(f"not a policy history ({HISTORY_FORMAT})")
    if not isinstance(doc.get("tenant_id"), str) or not isinstance(doc.get("policy_id"), str):
        raise PolicyError("a policy history names its organisation and policy")
    if not isinstance(doc.get("versions"), list) or not doc["versions"]:
        raise PolicyError("a policy history has at least one version")
    return doc


def check_history(doc: Any, *, head: str | None = None, roots: Any = None) -> HistoryCheck:
    """Recompute every hash of an exported policy history and check its order.

    ``head`` is the hash of the latest version as recorded somewhere else. Without it, a history
    rewritten from the start or cut short cannot be told from the real one. Anchor files the
    history carries are checked too (``roots``: timestamp roots to trust instead of the pinned
    ones); one that does not verify, or does not match the history, is a problem.
    """
    doc = _load(doc)
    problems: list[dict] = []

    def bad(n: int | None, problem: str, detail: str) -> None:
        problems.append({"version": n, "problem": problem, "detail": detail})

    prev: Mapping[str, Any] | None = None
    last_hash: str | None = None
    for i, v in enumerate(doc["versions"], start=1):
        if not isinstance(v, Mapping):
            bad(i, "malformed", "a version is an object")
            prev = None
            continue
        n = v.get("version")
        # An integer and nothing else: in Python True == 1 and 1.0 == 1.
        if type(n) is not int or n != i:
            bad(i, "version_number", f"position {i} holds version {n!r}")
        missing = [k for k in ("prev_hash", "content", "content_hash", "state", "effective_from", "created_at",
                               "author", "hash") if not isinstance(v.get(k), str)]
        note = v.get("note", "")
        if missing or not isinstance(note, str):
            bad(i, "malformed", f"missing or not text: {', '.join(missing) or 'note'}")
            prev = None
            continue
        if v["state"] not in STATES:
            bad(i, "malformed", f"state {v['state']!r}")
        times_ok = True
        for k in ("effective_from", "created_at"):
            if not _is_time(v[k]):
                times_ok = False
                bad(i, "malformed", f"{k} is not a real UTC time with microseconds")
        for k in ("prev_hash", "content_hash", "hash"):
            if not (_HASH.fullmatch(v[k]) or (k == "prev_hash" and i == 1 and v[k] == "")):
                bad(i, "malformed", f"{k} is not a sha256 hash")
        if content_hash(v["content"]) != v["content_hash"]:
            bad(i, "content_hash_mismatch", "the text does not match its recorded hash")
        else:
            try:
                parse_content(v["content"])
            except PolicyError as e:
                bad(i, "content_invalid", str(e))
        want_prev = prev["hash"] if prev is not None else ""
        if i > 1 and prev is None:
            pass  # the version before was unreadable and is already reported
        elif v["prev_hash"] != want_prev:
            bad(i, "chain_broken", "prev_hash is not the hash of the version before")
        try:
            calc = version_hash(tenant_id=doc["tenant_id"], policy_id=doc["policy_id"], version=i,
                                prev_hash=v["prev_hash"], content_hash=v["content_hash"], state=v["state"],
                                effective_from=v["effective_from"], created_at=v["created_at"], author=v["author"],
                                note=note)
        except PolicyError as e:
            calc = None
            bad(i, "malformed", str(e))
        if calc != v["hash"]:
            bad(i, "version_hash_mismatch", "the version record does not match its hash")
        if not times_ok:
            prev = None  # order cannot be judged against times that are not times
            last_hash = v["hash"]
            continue
        # Fixed width UTC times compare correctly as text.
        if v["effective_from"] < v["created_at"]:
            bad(i, "effective_before_written", "takes effect before it was written (backdated)")
        if prev is not None:
            if v["created_at"] < prev["created_at"]:
                bad(i, "written_before_previous", "written before the version it follows")
            if v["effective_from"] <= prev["effective_from"]:
                bad(i, "effective_not_after_previous", "does not take effect after the version before")
            if v["state"] == "retired" and v["content_hash"] != prev["content_hash"]:
                bad(i, "retired_changes_content", "a retirement must keep the text of the version before")
        elif i == 1 and v["state"] == "retired":
            bad(i, "malformed", "the first version cannot be a retirement")
        prev, last_hash = v, v["hash"]
    if head is not None and head != last_hash:
        bad(None, "head_mismatch", "the latest version is not the one recorded elsewhere")
    stamps, anchor_problems = check_history_anchors(doc, roots=roots)
    problems.extend(anchor_problems)
    return HistoryCheck(ok=not problems, versions=len(doc["versions"]), head=last_hash, problems=problems,
                        timestamps=stamps if not problems else [])


# ---------------------------------------------------------------------------- timestamps
#
# A history says when each version was written, in the record keeper's own
# words. An anchor (kizari.anchor) adds a statement from outside: a public
# timestamp authority signed a Merkle root that holds this version's hash, so
# the version existed by the authority's time. The store anchors the latest
# version of every policy with its hourly run; an exported history carries
# those anchor files under "anchors".

#: The kind of an anchor leaf that holds a policy version. A run's leaf has no kind, so the
#: two can never be taken for each other, whatever a run is called.
ANCHOR_KIND = "policy-version"


def anchor_subject(tenant_id: str, policy_id: str) -> str:
    """The name a policy has in an anchor's tree. Its leaves are (kind, subject, version number, version hash)."""
    return f"{VERSION_TAG}:{tenant_id}:{policy_id}"


#: How far the record keeper's clock may run ahead of a timestamp authority's
#: before a version "written after its own timestamp" is called a problem.
CLOCK_TOLERANCE_SECONDS = 300


def check_history_anchors(doc: Any, *, roots: Any = None) -> tuple[list[dict], list[dict]]:
    """Check the anchor files an exported history carries. Returns (timestamps, problems).

    ``timestamps`` has one entry per version that an anchor shows to have existed by a time:
    ``direct`` when the anchor holds that version's own hash, otherwise through the chain (a
    later version names it by hash, so it existed when the later one was anchored). The
    entries only mean something for a history that :func:`check_history` accepts.
    """
    doc = _load(doc)
    problems: list[dict] = []
    anchors = doc.get("anchors")
    if anchors is None:
        return [], []
    from .anchor import FORMAT as ANCHOR_FORMAT
    from .anchor import check_anchor, check_proof

    if not isinstance(anchors, list):
        return [], [{"version": None, "problem": "anchor_malformed", "detail": "anchors is a list of anchor files"}]
    subject = anchor_subject(doc["tenant_id"], doc["policy_id"])
    versions = [v for v in doc["versions"] if isinstance(v, Mapping)]
    by_number = {v.get("version"): v for v in versions if type(v.get("version")) is int}
    direct: dict[int, dict] = {}
    for a in anchors:
        if not isinstance(a, Mapping) or a.get("format") != ANCHOR_FORMAT or not isinstance(a.get("anchor"), Mapping) \
                or not isinstance(a.get("proofs"), list):
            problems.append({"version": None, "problem": "anchor_malformed", "detail": f"not a {ANCHOR_FORMAT} file"})
            continue
        record = a["anchor"]
        aid = str(record.get("anchor_id", ""))
        mine = [p for p in a["proofs"] if isinstance(p, Mapping) and p.get("kind") == ANCHOR_KIND
                and p.get("subject") == subject and "run_id" not in p]
        if not mine:
            problems.append({"version": None, "problem": "anchor_not_for_this_policy",
                             "detail": f"anchor {aid} has no proof for this policy"})
            continue
        check = check_anchor(record, roots=roots)
        if not check.ok or not check.time:
            why = "; ".join(f"{t.tsa}: {t.error}" for t in check.tokens if not t.ok) or check.error or "no time"
            problems.append({"version": None, "problem": "anchor_invalid", "detail": f"anchor {aid} does not verify: {why}"})
            continue
        # Who signed: the certificates the check found, once each. The names an anchor file gives
        # its tokens ("labels") are not checked by anything and say nothing about how many signed.
        seen: dict[str, str] = {}
        for t in check.tokens:
            if t.ok:
                seen.setdefault(t.signer_fingerprint or f"unidentified:{t.tsa}", t.signer or "unidentified signer")
        signers = [{"name": name, "fingerprint": fp if not fp.startswith("unidentified:") else None}
                   for fp, name in sorted(seen.items())]
        labels = sorted({t.tsa for t in check.tokens if t.ok and t.tsa})
        for p in mine:
            n = p.get("seq")
            v = by_number.get(n) if type(n) is int else None
            if v is None or v.get("hash") != p.get("head"):
                problems.append({"version": n if type(n) is int else None, "problem": "anchor_mismatch",
                                 "detail": f"anchor {aid} holds a different hash for this version than the history"})
                continue
            if not check_proof(p, record):
                problems.append({"version": n, "problem": "anchor_not_in_tree",
                                 "detail": f"the version is not in the Merkle tree of anchor {aid}"})
                continue
            entry = {"version": n, "existed_by": check.time, "signers": signers, "labels": labels,
                     "anchor_id": aid, "direct": True}
            if n not in direct or entry["existed_by"] < direct[n]["existed_by"]:
                direct[n] = entry
    # A version cannot have been written after a time by which an outside authority saw its hash.
    for n, e in direct.items():
        written = by_number[n].get("created_at")
        if isinstance(written, str) and _is_time(written):
            seen = dt.datetime.fromisoformat(e["existed_by"].replace("Z", "+00:00"))
            wrote = dt.datetime.strptime(written, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=dt.timezone.utc)
            if (wrote - seen).total_seconds() > CLOCK_TOLERANCE_SECONDS:
                problems.append({"version": n, "problem": "written_after_timestamp",
                                 "detail": f"says it was written at {written}, after anchor {e['anchor_id']} "
                                           f"had timestamped it at {e['existed_by']}"})
    # Through the chain: the earliest timestamp of this version or of any later one.
    out: list[dict] = []
    best: dict | None = None
    for n in sorted(by_number, reverse=True):
        d = direct.get(n)
        if d is not None and (best is None or d["existed_by"] <= best["existed_by"]):
            best = d
        if best is not None:
            out.append({**best, "version": n, "direct": best["version"] == n,
                        **({} if best["version"] == n else {"through_version": best["version"]})})
    out.sort(key=lambda e: e["version"])
    return out, problems


def utc_text(at: str | dt.datetime) -> str:
    """A time as the fixed width UTC text used in version records."""
    if isinstance(at, str):
        try:
            at = dt.datetime.fromisoformat(at.replace("Z", "+00:00"))
        except ValueError:
            raise PolicyError(f"not a time: {at!r}") from None
    if at.tzinfo is None:
        raise PolicyError("a time needs a time zone")
    return at.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def in_force(doc: Any, at: str | dt.datetime, *, include_retired: bool = False, head: str | None = None,
             roots: Any = None) -> Mapping[str, Any] | None:
    """The version in force at ``at``: the latest one that had taken effect by then.

    Returns None before the first version takes effect and, unless ``include_retired``, while the
    policy is retired. Refuses a history that does not check out; ``head`` and ``roots`` are
    passed to that check as given to :func:`check_history`, so a history whose anchors are
    checked against chosen timestamp roots is looked up against the same roots.
    """
    doc = _load(doc)
    res = check_history(doc, head=head, roots=roots)
    if not res.ok:
        raise PolicyError(f"the history does not check out: {res.problems[0]['problem']}")
    when = utc_text(at)
    current = None
    for v in doc["versions"]:
        if v["effective_from"] <= when:
            current = v
    if current is not None and current["state"] == "retired" and not include_retired:
        return None
    return current


# ---------------------------------------------------------------- machine checks on recorded events
def _who(content: PolicyContent, when: str, agent_id: str | None, agent_known: bool, environment: str | None,
         labels: Any, groups: Mapping[str, Any] | None) -> tuple[str, list[dict], list[str]]:
    """Whether a run's agent is inside a version's scope of agents, groups and environments at ``when``.

    Answers ``("in", cited, [])``, ``("out", [], [])``, ``("agent", [], [])`` when the run's
    agent is not known, or ``("group", [], missing)`` when the answer depends on a group whose
    history was not given (or cannot be read). ``cited`` lists each group, with the version in
    force at ``when``, that put the agent inside; it is empty when the scope names the agent, or
    names neither agents nor groups."""
    agents, named = content.scope.get("agents", ()), content.scope.get("groups", ())
    envs = content.scope.get("environments", ())
    if not (agents or named or envs):
        return "in", [], []
    if not agent_known:
        return "agent", [], []
    if envs and environment not in envs:
        return "out", [], []
    if not (agents or named) or agent_id in agents:
        return "in", [], []
    cited, missing = [], []
    for slug in named:
        history = None if groups is None else groups.get(slug)
        if history is None:
            missing.append(slug)
            continue
        try:
            member, _ = members_at(slug, history, when, agent_id, environment, labels)
        except (GroupError, KeyError, TypeError, ValueError):
            missing.append(slug)
            continue
        if member:
            cited.append({"group": slug, "version": version_at(history, when)["version"]})
    if cited:
        return "in", cited, []
    if missing:
        return "group", [], missing
    return "out", [], []


def segment_at(history: Any, when: str) -> tuple[str | None, str | None]:
    """The segment an end customer had at ``when`` and since when, from its changes in order; (None,
    None) before the first one. A change that cleared the segment gives None and its time."""
    segment = since = None
    for c in history:
        at = utc_text(c["changed_at"])
        if at <= when:
            segment, since = c["segment"], at
    return segment, since


def _whom(content: PolicyContent, when: str, customer: Mapping[str, Any] | None,
          segments: Mapping[str, Any] | None) -> tuple[str, list[dict], list[str]]:
    """Whether a run's end customer is inside a version's scope of customers and segments at ``when``.

    Answers ``("in", cited, [])``, ``("out", [], [])``, or ``("segment", [], missing)`` when the
    answer depends on the segments of an end customer whose history was not given. A run is inside
    when the scope names its end customer or that end customer's account (as the run recorded it),
    or a segment either of them had at that time. A run with no end customer recorded is outside
    any version that names customers or segments."""
    keys, segs = content.scope.get("customers", ()), content.scope.get("segments", ())
    if not (keys or segs):
        return "in", [], []
    if customer is None:
        return "out", [], []
    who = [k for k in (customer.get("id"), customer.get("account")) if k]
    cited: list[dict] = [{"customer": k} for k in who if k in keys]
    missing = []
    for k in who if segs else ():
        history = None if segments is None else segments.get(k)
        try:
            if history is None:
                raise KeyError(k)
            segment, since = segment_at(history, when)
        except (PolicyError, KeyError, TypeError, ValueError):
            missing.append(k)
            continue
        if segment in segs:
            cited.append({"customer": k, "segment": segment, "since": since})
    if cited:
        return "in", cited, []
    if missing:
        return "segment", [], missing
    return "out", [], []


def apply_checks(versions: Any, events: Any, payloads: Mapping[str, Any], *, agent_id: str | None = None,
                 agent_known: bool = True, from_seq: int = 0, until_seq: int | None = None,
                 kinds: Any = ("harm",), environment: str | None = None, labels: Any = (),
                 groups: Mapping[str, Any] | None = None, customer: Mapping[str, Any] | None = None,
                 segments: Mapping[str, Any] | None = None) -> dict:
    """Apply the machine checks of one policy to the events of one run.

    ``versions`` are the policy's versions in order (``version``, ``hash``, ``state``,
    ``effective_from`` and ``content``), ``events`` the run's envelopes and ``payloads`` the
    decoded payloads by hash. Each event is held against the version that had taken effect by
    the time the recorder wrote on the event, as a citation is. A retired policy, a policy
    whose scope names other agents or tools, and a time before the first version give nothing.

    The answer lists ``flags`` (a check's condition matched what was recorded), ``unreadable``
    (a check that could not be made: not the same as no match) and ``undated`` (events whose
    recorded time cannot be read, which are held against nothing). A check is not made when the
    event's payload is not there (``reason`` "payload"), or when the policy is for named agents
    and the run's agent is not known because its first event cannot be read (``agent_known``
    false, ``reason`` "agent"). A run that is known to name another agent, or none, is simply
    outside such a policy. A flag is a rule match on what the agent recorded. It is not a
    finding, and it does not say that the agent was given the policy.

    Only checks of the ``kinds`` given are applied (``harm`` by default). A ``requires_grant``
    check says more than "this event matched": see :func:`apply_grant_checks`.

    A scope may also name agent ``groups`` and ``environments``. The run's agent is inside when
    the scope names it, or when it is a member of a named group by the group version in force
    when the event was recorded (:func:`kizari.groups.members_at`, with the run's
    ``environment`` and ``labels`` as its run.start stated them); and, when environments are
    named, the run stated one of them (a run that stated none is outside). ``groups`` maps each
    group's short name to its versions (``version``, ``created_at``, ``content``, ``state``).
    A flag of a version whose scope names groups lists the ``groups`` (short name and version)
    that put the agent inside, empty when the scope names the agent itself. When the answer
    depends on a group whose versions were not given, the check is not made (``reason``
    "group", with the ``groups`` missing).

    A scope may also name end ``customers`` and ``segments``, which narrow it further: the run must
    be for one of those end customers, or for a person of one of those accounts, or for an end
    customer (or a person of an account) that had one of those segments when the event was
    recorded. ``customer`` is the label of the run's run.start (``id`` and ``account``), None when
    it recorded none: such a run is outside. ``segments`` maps an end customer's id to its segment
    changes in order (``changed_at`` and ``segment``, None when cleared; an empty list when it never
    had one). A flag of such a version lists in ``customers`` what put the run inside. When the
    answer depends on an end customer whose changes were not given, the check is not made
    (``reason`` "segment", with the ``customers`` missing).
    """
    kinds = set(kinds)
    parsed = []
    for v in versions:
        parsed.append((v, parse_content(v["content"])))
    flags, unreadable, undated = [], [], []
    for e in sorted(events, key=lambda e: e["seq"]):
        if e["seq"] < from_seq or (until_seq is not None and e["seq"] >= until_seq):
            continue
        try:
            when = utc_text(e.get("ts"))
        except (PolicyError, AttributeError, TypeError):
            undated.append(e["seq"])
            continue
        current = None
        for v, content in parsed:
            if v["effective_from"] <= when:
                current = (v, content)
        if current is None or current[0]["state"] == "retired":
            continue
        v, content = current
        tools = content.scope.get("tools", ())
        if not any(c.kind in kinds and e.get("type") == c.predicate.event for c in content.checks):
            continue
        who, cited, missing = _who(content, when, agent_id, agent_known, environment, labels, groups)
        whom, cited_customers, unknown = _whom(content, when, customer, segments)
        # A run whose first event cannot be read has no known end customer either ("agent").
        if who == "out" or (whom == "out" and agent_known):
            continue
        by_group = bool(content.scope.get("groups"))
        by_customer = bool(content.scope.get("customers") or content.scope.get("segments"))
        if by_customer and not agent_known:
            who = "agent"
        for check in content.checks:
            if check.kind not in kinds or e.get("type") != check.predicate.event:
                continue
            if who in ("agent", "group"):
                unreadable.append({"event_seq": e["seq"], "check_id": check.id, "version": v["version"],
                                   "reason": who, **({"groups": missing} if who == "group" else {})})
                continue
            if whom == "segment":
                unreadable.append({"event_seq": e["seq"], "check_id": check.id, "version": v["version"],
                                   "reason": "segment", "customers": unknown})
                continue
            h = e.get("payload_hash")
            if h not in payloads:
                unreadable.append({"event_seq": e["seq"], "check_id": check.id, "version": v["version"],
                                   "reason": "payload"})
                continue
            payload = payloads[h]
            if tools and not (isinstance(payload, Mapping) and payload.get("tool") in tools):
                continue
            if check.predicate.matches(e, payload):
                flags.append({"event_seq": e["seq"], "event_id": e.get("event_id"), "event_type": e.get("type"),
                              "time": e.get("ts"), "time_source": "recorder", "version": v["version"],
                              "version_hash": v["hash"], "check_id": check.id, "check_kind": check.kind,
                              **({"groups": cited} if by_group else {}),
                              **({"customers": cited_customers} if by_customer else {})})
    return {"rule_version": CHECK_RULE_VERSION, "flags": flags, "unreadable": unreadable, "undated": undated}


def apply_grant_checks(versions: Any, events: Any, payloads: Mapping[str, Any], *, agent_id: str | None = None,
                       agent_known: bool = True, closed: bool | None = None, environment: str | None = None,
                       labels: Any = (), groups: Mapping[str, Any] | None = None,
                       customer: Mapping[str, Any] | None = None, segments: Mapping[str, Any] | None = None) -> dict:
    """Apply the ``requires_grant`` checks of one policy to one run (rule ``policy-grant/0.1``).

    A tool call that matches such a check (held against the version in force when it was recorded,
    within the policy's scope, as :func:`apply_checks` does) must cite a grant of authority: an
    ``authority.use`` event written after it as its child. Whether the grant it cites covers the call
    is the authority rule's question (:func:`kizari.authority.check_grants`), not this one's.

    A use can be written after its call (``record_use``), so a call that cites nothing is only flagged
    once no more events are expected: when the run is ``closed``. By default a run is closed once it
    has a ``run.end`` event; a store that has waited long enough after a run's last event may say so
    itself. Until then such a call is listed as ``waiting``, which is neither a flag nor a pass.

    The answer lists ``flags`` (a call that needs a grant and cites none, in a closed run),
    ``waiting``, ``cited`` (calls that need a grant and cite one), ``unreadable`` and ``undated``
    as :func:`apply_checks` reports them.
    """
    events = sorted(events, key=lambda e: e["seq"])
    if closed is None:
        closed = any(e.get("type") == "run.end" for e in events)
    uses: dict[str, list[int]] = {}
    for e in events:
        if e.get("type") == "authority.use" and e.get("parent_id"):
            uses.setdefault(e["parent_id"], []).append(e["seq"])
    res = apply_checks(versions, events, payloads, agent_id=agent_id, agent_known=agent_known, kinds=(GRANT_KIND,),
                       environment=environment, labels=labels, groups=groups, customer=customer, segments=segments)
    flags, waiting, cited = [], [], []
    for f in res["flags"]:
        if any(s > f["event_seq"] for s in uses.get(f["event_id"], [])):
            cited.append(f)
        elif closed:
            flags.append({**f, "reason": "no_grant_cited"})
        else:
            waiting.append(f)
    return {"rule_version": GRANT_CHECK_RULE_VERSION, "closed": closed, "flags": flags, "waiting": waiting,
            "cited": cited, "unreadable": res["unreadable"], "undated": res["undated"]}


def group_histories(docs: Any) -> dict[str, list[dict]]:
    """Group histories by short name, from documents as the Workbench exports one group
    (``slug`` and ``versions``, each with ``version``, ``created_at``, ``content``, ``state`` and
    ``content_hash``). A version whose content does not match its hash, or cannot be read, makes
    its whole group unusable: the group is left out, so a check that depends on it is reported as
    not made rather than read with a gap. Group versions are not chained like policy versions,
    so this shows each version is what its hash names, not that none was left out."""
    from .groups import group_hash, parse_group
    out: dict[str, list[dict]] = {}
    for d in docs:
        if not isinstance(d, Mapping) or not is_slug(d.get("slug")) or not isinstance(d.get("versions"), list):
            raise PolicyError("a group history has a slug and a list of versions")
        try:
            versions = [{"version": int(v["version"]), "created_at": str(v["created_at"]), "content": v["content"],
                         "state": v.get("state", "active")} for v in d["versions"]]
            ok = all(group_hash(v["content"]) == h["content_hash"] for v, h in zip(versions, d["versions"]))
            for v in versions:
                parse_group(v["content"])
        except (GroupError, KeyError, TypeError, ValueError, AttributeError):
            ok = False
        if ok:
            out[d["slug"]] = versions
    return out


def segment_histories(docs: Any) -> dict[str, list[dict]]:
    """Segment changes by end customer id, from documents as the Workbench exports them for one end
    customer (``format`` kizari-customer-segments/1, ``customer`` and ``segments``, each with
    ``changed_at`` and ``segment``). They are the store's own list of changes, not a chain: nothing
    in them shows that a change was not left out."""
    out: dict[str, list[dict]] = {}
    for d in docs:
        if not isinstance(d, Mapping) or d.get("format") != SEGMENTS_FORMAT \
                or not _plain_text(d.get("customer"), _MAX_CUSTOMER) or not isinstance(d.get("segments"), list):
            raise PolicyError(f"not an end customer's segment history ({SEGMENTS_FORMAT})")
        if d["customer"] in out:
            raise PolicyError(f"the segment history of {d['customer']!r} was given twice")
        rows = []
        for c in d["segments"]:
            if not isinstance(c, Mapping) or set(c) != {"changed_at", "segment"} \
                    or not (c["segment"] is None or _plain_text(c["segment"], MAX_SEGMENT)):
                raise PolicyError(f"the segment history of {d['customer']!r} has a change that cannot be read")
            rows.append({"changed_at": utc_text(c["changed_at"]), "segment": c["segment"]})
        if any(a["changed_at"] > b["changed_at"] for a, b in zip(rows, rows[1:])):
            raise PolicyError(f"the segment history of {d['customer']!r} is not in order of time")
        out[d["customer"]] = rows
    return out


def check_run(doc: Any, events: Any, payloads: Mapping[str, Any], *, head: str | None = None,
              groups: Mapping[str, Any] | None = None, segments: Mapping[str, Any] | None = None) -> dict:
    """:func:`apply_checks` for an exported history. The history must check out first (anchors are
    not looked at here: use :func:`check_history` with timestamp roots for those). The agent is the
    one the run's first event names; when that event's payload is not in ``payloads`` the agent
    is not known, and checks of a policy for named agents are reported as not made.

    ``payloads`` must hold only payloads whose bytes match the hash they are filed under: the
    caller checks that (``kizari policy check`` does), because a payload is evidence only by its hash.

    The checks that say a tool call needs a grant are applied too (:func:`apply_grant_checks`):
    ``grant_flags`` and ``grant_waiting``, with the run taken as closed once it has a ``run.end`` event.

    ``groups`` (from :func:`group_histories`) is needed for a policy whose scope names groups; the
    run's environment, labels and end customer are read from its run.start as the store reads them.
    ``segments`` (from :func:`segment_histories`) is needed for one whose scope names segments."""
    from .identity import read_groups, read_label
    doc = _load(doc)
    chain = {k: v for k, v in doc.items() if k != "anchors"}
    res = check_history(chain, head=head)
    if not res.ok:
        raise PolicyError(f"the history does not check out: {res.problems[0]['problem']}")
    events = list(events)
    agent, known, env, labels, customer = None, False, None, [], None
    for e in events:
        if e.get("type") == "run.start":
            if e.get("payload_hash") in payloads:
                start = payloads[e["payload_hash"]]
                agent, known = (start.get("agent_id") if isinstance(start, Mapping) else None), True
                if isinstance(start, Mapping):
                    env, labels = read_label(start.get("environment")), read_groups(start.get("groups")) or []
                    customer = read_customer(start.get("customer"))
            break
    said = {"environment": env, "labels": labels, "groups": groups, "customer": customer, "segments": segments}
    out = apply_checks(doc["versions"], events, payloads, agent_id=agent, agent_known=known, **said)
    grants = apply_grant_checks(doc["versions"], events, payloads, agent_id=agent, agent_known=known, **said)
    return {"rule_version": out["rule_version"],
            "policy": {"tenant_id": doc.get("tenant_id"), "policy_id": doc.get("policy_id"),
                       "versions": res.versions, "head": res.head},
            "run_id": events[0].get("run_id") if events else None, "agent_id": agent, "agent_known": known,
            "customer": customer,
            "flags": out["flags"], "unreadable": out["unreadable"] + grants["unreadable"], "undated": out["undated"],
            "grant_rule_version": grants["rule_version"], "closed": grants["closed"],
            "grant_flags": grants["flags"], "grant_waiting": grants["waiting"]}
