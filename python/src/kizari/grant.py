"""Grants of authority to an agent: the record format ``kizari-grant/1`` and its history.

A grant says who allowed an agent to act, what it may do, within which limits and
until when. It is kept as a chain of versions. The first version issues the grant;
each later version amends or revokes it and names the hash of the one before. A
version is never edited and a revoked grant stays revoked.

Kizari records and checks grants. It does not issue credentials that other systems
enforce, and it never blocks an action. A grant here is evidence of the authority
on record, not proof that no other authority existed.

A version document (all keys are checked; unknown keys are refused)::

    {
      "format": "kizari-grant/1",
      "grant_id": "g_refunds_q1",
      "version": 1,
      "prev": null,                         # hash of the previous version, from version 2 on
      "state": "active",                    # or "revoked" (final)
      "written_at": "2027-01-02T09:00:00.000000Z",
      "issuer": {"org": "acme", "principal": "maria@acme.example", "kind": "human",
                 "identity": "stated"},     # stated | workbench | key | imported
      "grantee": {"agent": "refund-bot", "org": "vendor"},
      "delegated_from": null,               # or {"grant_id": ...} for a grant passed on by an agent
      "scope": {"tools": ["issue_refund"], "objects": []},
      "limits": {"currency": "USD", "per_use_minor": 50000, "total_minor": 500000,
                 "max_uses": 100, "payees": []},
      "conditions": "",
      "valid_from": "2027-01-02T09:00:00.000000Z",
      "expires_at": "2027-03-31T23:59:59.000000Z",
      "no_expiry": false,
      "evidence": [{"kind": "ticket", "ref": "OPS-118", "sha256": null}],
      "note": ""
    }

The version hash is the SHA-256 of the canonical JSON of the version without ``sig``.
A version may carry ``sig`` (``{"key_id", "sig"}``), the issuer's Ed25519 signature
over those same bytes, so a signed version keeps the hash it had before signing.
Times are UTC with a zone. Money is in integer minor units with an explicit currency.
"""

from __future__ import annotations

import copy
import datetime as _dt
import json
import re
from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping

from .canonical import canonical_bytes, hash_obj
from .crypto import PublicKey, Signer
from .outcomes.comparators import check_currency
from .outcomes.model import OutcomeError

FORMAT = "kizari-grant/1"
HISTORY_FORMAT = "kizari-grant-history/1"

ACTIVE = "active"
REVOKED = "revoked"
STATES = (ACTIVE, REVOKED)
ISSUER_KINDS = ("human", "system", "agent")
# How the issuer's identity is known. Only "key" can be checked offline (by its signature);
# the others say who vouched for it: the issuer's own statement, a Workbench sign in, an imported credential.
IDENTITIES = ("stated", "workbench", "key", "imported")

_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@/-]{0,199}$")
_HASH = re.compile(r"^sha256:[0-9a-f]{64}$")
_KEYS = ("format", "grant_id", "version", "prev", "state", "written_at", "issuer", "grantee", "delegated_from",
         "scope", "limits", "conditions", "valid_from", "expires_at", "no_expiry", "evidence", "note", "sig")
MAX_NAMES = 200
MAX_TEXT = 2000
MAX_EVIDENCE = 20
MAX_VERSIONS = 1000
_HISTORY_KEYS = {"format", "grant_id", "versions", "tenant_id", "anchors"}


class GrantError(ValueError):
    """A grant document or history is malformed."""


def _time(value: Any, what: str) -> _dt.datetime:
    if not isinstance(value, str) or not value:
        raise GrantError(f"{what} must be a time with a zone")
    try:
        t = _dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise GrantError(f"{what} {value!r} is not a time") from None
    if t.tzinfo is None:
        raise GrantError(f"{what} {value!r} has no zone")
    return t.astimezone(_dt.timezone.utc)


def utc_text(at: str | _dt.datetime) -> str:
    """A time as the fixed width UTC text used in grant versions."""
    t = _time(at, "time") if isinstance(at, str) else at
    if t.tzinfo is None:
        raise GrantError("a time needs a zone")
    return t.astimezone(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def read_time(value: Any) -> _dt.datetime | None:
    """A recorded time as UTC, or None when it cannot be read."""
    try:
        return _time(value, "time")
    except GrantError:
        return None


def _text(value: Any, what: str, *, required: bool = False, limit: int = 500) -> str:
    if value is None and not required:
        return ""
    if not isinstance(value, str):
        raise GrantError(f"{what} must be text")
    if required and not value.strip():
        raise GrantError(f"{what} is required")
    if len(value) > limit:
        raise GrantError(f"{what} is longer than {limit} characters")
    return value


def _ident(value: Any, what: str) -> str:
    if not isinstance(value, str) or not _ID.match(value):
        raise GrantError(f"{what} {value!r} must be 1 to 200 letters, digits or . _ : @ / -, starting with a"
                         " letter or digit")
    return value


def _names(value: Any, what: str, *, min_len: int = 0) -> list[str]:
    if value is None:
        value = []
    if not isinstance(value, list) or len(value) > MAX_NAMES:
        raise GrantError(f"{what} must be a list of at most {MAX_NAMES} names")
    out = []
    for v in value:
        if not isinstance(v, str) or not v.strip() or len(v) > 500:
            raise GrantError(f"{what} holds {v!r}, which is not a name")
        out.append(v)
    if len(set(out)) != len(out):
        raise GrantError(f"{what} names a value twice")
    if len(out) < min_len:
        raise GrantError(f"{what} must name at least {min_len}")
    return out


def _count(value: Any, what: str) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise GrantError(f"{what} must be a positive whole number")
    return value


@dataclass(frozen=True)
class Limits:
    currency: str | None = None
    per_use_minor: int | None = None
    total_minor: int | None = None
    max_uses: int | None = None
    payees: tuple[str, ...] = ()

    @property
    def money(self) -> bool:
        return self.per_use_minor is not None or self.total_minor is not None


@dataclass(frozen=True)
class GrantVersion:
    """One parsed version. ``doc`` is the document as given (with ``sig`` if any)."""

    doc: Mapping[str, Any]
    hash: str
    grant_id: str
    version: int
    prev: str | None
    state: str
    written_at: _dt.datetime
    issuer: Mapping[str, str]
    grantee_agent: str
    grantee_org: str
    delegated_from: str | None
    tools: tuple[str, ...]
    objects: tuple[str, ...]
    limits: Limits
    valid_from: _dt.datetime
    expires_at: _dt.datetime | None

    @property
    def identity(self) -> str:
        return self.issuer["identity"]


def _limits(value: Any) -> Limits:
    if value is None:
        return Limits()
    if not isinstance(value, Mapping):
        raise GrantError("limits must be an object")
    unknown = sorted(set(value) - {"currency", "per_use_minor", "total_minor", "max_uses", "payees"})
    if unknown:
        raise GrantError(f"limits has unknown keys {unknown}")
    per_use = _count(value.get("per_use_minor"), "limits.per_use_minor")
    total = _count(value.get("total_minor"), "limits.total_minor")
    currency = value.get("currency")
    if currency is not None or per_use is not None or total is not None:
        try:
            currency = check_currency(currency)
        except OutcomeError as e:
            raise GrantError(f"limits.currency: {e}") from None
        if value.get("currency") != currency:
            raise GrantError(f"limits.currency must be written {currency!r}")
    if per_use is not None and total is not None and per_use > total:
        raise GrantError("limits.per_use_minor is larger than limits.total_minor")
    return Limits(currency, per_use, total, _count(value.get("max_uses"), "limits.max_uses"),
                  tuple(_names(value.get("payees"), "limits.payees")))


def parse_version(doc: Any) -> GrantVersion:
    """Check one version document and return it parsed. Refuses anything it cannot read exactly."""
    if isinstance(doc, (bytes, str)):
        try:
            doc = json.loads(doc)
        except ValueError as e:
            raise GrantError(f"grant is not JSON: {e}") from None
    if not isinstance(doc, Mapping):
        raise GrantError("a grant version must be a JSON object")
    unknown = sorted(set(doc) - set(_KEYS))
    if unknown:
        raise GrantError(f"grant has unknown keys {unknown}")
    missing = sorted(k for k in _KEYS if k not in doc and k not in ("sig", "evidence", "note", "conditions",
                                                                    "delegated_from", "limits"))
    if missing:
        raise GrantError(f"grant is missing {missing}")
    if doc["format"] != FORMAT:
        raise GrantError(f"format must be {FORMAT!r}")
    gid = _ident(doc["grant_id"], "grant_id")
    version = doc["version"]
    if isinstance(version, bool) or not isinstance(version, int) or version < 1:
        raise GrantError("version must be a whole number from 1")
    prev = doc["prev"]
    if version == 1 and prev is not None:
        raise GrantError("version 1 has no prev")
    if version > 1 and not (isinstance(prev, str) and _HASH.match(prev)):
        raise GrantError("prev must be the sha256 hash of the previous version")
    state = doc["state"]
    if state not in STATES:
        raise GrantError(f"state must be one of {list(STATES)}")
    if version == 1 and state != ACTIVE:
        raise GrantError("version 1 must be active")
    written = _time(doc["written_at"], "written_at")

    issuer = doc["issuer"]
    if not isinstance(issuer, Mapping) or set(issuer) - {"org", "principal", "kind", "identity"}:
        raise GrantError("issuer must be an object with org, principal, kind and identity")
    iss = {"org": _text(issuer.get("org"), "issuer.org", required=True, limit=200),
           "principal": _text(issuer.get("principal"), "issuer.principal", required=True, limit=320),
           "kind": issuer.get("kind"), "identity": issuer.get("identity")}
    if iss["kind"] not in ISSUER_KINDS:
        raise GrantError(f"issuer.kind must be one of {list(ISSUER_KINDS)}")
    if iss["identity"] not in IDENTITIES:
        raise GrantError(f"issuer.identity must be one of {list(IDENTITIES)}")

    grantee = doc["grantee"]
    if not isinstance(grantee, Mapping) or set(grantee) - {"agent", "org"}:
        raise GrantError("grantee must be an object with agent and optional org")
    agent = _text(grantee.get("agent"), "grantee.agent", required=True, limit=200)
    g_org = _text(grantee.get("org"), "grantee.org", limit=200)

    parent = doc.get("delegated_from")
    if parent is not None:
        if not isinstance(parent, Mapping) or set(parent) != {"grant_id"}:
            raise GrantError("delegated_from must be null or {\"grant_id\": ...}")
        parent = _ident(parent["grant_id"], "delegated_from.grant_id")
        if parent == gid:
            raise GrantError("a grant cannot be delegated from itself")
        if iss["kind"] != "agent":
            raise GrantError("a delegated grant is issued by an agent (issuer.kind \"agent\")")

    scope = doc["scope"]
    if not isinstance(scope, Mapping) or set(scope) - {"tools", "objects"}:
        raise GrantError("scope may name tools and objects")
    tools = _names(scope.get("tools"), "scope.tools", min_len=1)
    objects = _names(scope.get("objects"), "scope.objects")
    limits = _limits(doc.get("limits"))
    _text(doc.get("conditions"), "conditions", limit=MAX_TEXT)
    _text(doc.get("note"), "note", limit=MAX_TEXT)

    valid_from = _time(doc["valid_from"], "valid_from")
    no_expiry = doc["no_expiry"]
    if not isinstance(no_expiry, bool):
        raise GrantError("no_expiry must be true or false")
    expires = doc["expires_at"]
    if no_expiry:
        if expires is not None:
            raise GrantError("a grant with no_expiry has expires_at null")
        expires_t = None
    else:
        if expires is None:
            raise GrantError("expires_at is required; set no_expiry true to record a grant with no end")
        expires_t = _time(expires, "expires_at")
        if expires_t <= valid_from:
            raise GrantError("expires_at must be after valid_from")

    ev = doc.get("evidence", [])
    if not isinstance(ev, list) or len(ev) > MAX_EVIDENCE:
        raise GrantError(f"evidence must be a list of at most {MAX_EVIDENCE} items")
    for item in ev:
        if not isinstance(item, Mapping) or set(item) - {"kind", "ref", "sha256"}:
            raise GrantError("each evidence item has kind, ref and optional sha256")
        _text(item.get("kind"), "evidence.kind", required=True, limit=100)
        _text(item.get("ref"), "evidence.ref", required=True)
        h = item.get("sha256")
        if h is not None and not (isinstance(h, str) and _HASH.match(h)):
            raise GrantError("evidence.sha256 must be null or a sha256: hash")

    sig = doc.get("sig")
    if sig is not None and (not isinstance(sig, Mapping) or set(sig) != {"key_id", "sig"}
                            or not all(isinstance(sig[k], str) for k in ("key_id", "sig"))):
        raise GrantError("sig must be {\"key_id\", \"sig\"}")

    return GrantVersion(doc=doc, hash=version_hash(doc), grant_id=gid, version=version, prev=prev, state=state,
                        written_at=written, issuer=iss, grantee_agent=agent, grantee_org=g_org,
                        delegated_from=parent, tools=tuple(tools), objects=tuple(objects), limits=limits,
                        valid_from=valid_from, expires_at=expires_t)


def signing_bytes(doc: Mapping[str, Any]) -> bytes:
    """The bytes that are hashed and signed: the version without ``sig``."""
    return canonical_bytes({k: v for k, v in doc.items() if k != "sig"})


def version_hash(doc: Mapping[str, Any]) -> str:
    return hash_obj({k: v for k, v in doc.items() if k != "sig"})


def sign_version(doc: Mapping[str, Any], signer: Signer) -> dict:
    """The version with the issuer's signature added. Its hash does not change."""
    parse_version(doc)
    out = {k: copy.deepcopy(v) for k, v in doc.items() if k != "sig"}
    out["sig"] = {"key_id": signer.key_id, "sig": signer.sign(signing_bytes(out))}
    return out


def signature_status(doc: Mapping[str, Any], keys: Iterable[PublicKey]) -> str:
    """``signed`` (verified by one of ``keys``), ``bad_signature``, ``unknown_key`` or ``unsigned``."""
    sig = doc.get("sig")
    if not sig:
        return "unsigned"
    for k in keys:
        if k.key_id == sig.get("key_id"):
            try:
                return "signed" if k.verify(signing_bytes(doc), sig.get("sig", "")) else "bad_signature"
            except Exception:  # a malformed signature is a bad one, never an error
                return "bad_signature"
    return "unknown_key"


def _evidence_items(evidence: Any) -> Any:
    """Evidence items as a list, taken once from any iterable; a wrong shape is passed on as it is,
    so that parse_version refuses it rather than a conversion hiding it."""
    if isinstance(evidence, (str, bytes, Mapping)) or not isinstance(evidence, Iterable):
        return evidence
    return [dict(e) if isinstance(e, Mapping) else e for e in evidence]


def build_grant(*, grant_id: str, issuer: Mapping[str, str], agent: str, tools: Iterable[str],
                valid_from: str | _dt.datetime, expires_at: str | _dt.datetime | None,
                written_at: str | _dt.datetime | None = None, agent_org: str = "",
                objects: Iterable[str] = (), limits: Mapping[str, Any] | None = None, conditions: str = "",
                delegated_from: str | None = None, evidence: Iterable[Mapping[str, Any]] = (),
                note: str = "") -> dict:
    """Version 1 of a new grant. ``expires_at=None`` records a grant with no end (``no_expiry``)."""
    written = written_at or _dt.datetime.now(_dt.timezone.utc)
    doc = {"format": FORMAT, "grant_id": grant_id, "version": 1, "prev": None, "state": ACTIVE,
           "written_at": utc_text(written),
           "issuer": {"org": issuer.get("org"), "principal": issuer.get("principal"),
                      "kind": issuer.get("kind", "human"), "identity": issuer.get("identity", "stated")},
           "grantee": {"agent": agent, **({"org": agent_org} if agent_org else {})},
           "delegated_from": {"grant_id": delegated_from} if delegated_from else None,
           "scope": {"tools": list(tools), "objects": list(objects)},
           # Shapes are passed on as given, so parse_version refuses a wrong one: a payee list
           # given as one string must never become a list of its letters.
           "limits": {} if limits is None else ({k: (list(v) if k == "payees" and isinstance(v, (list, tuple)) else v)
                                                for k, v in limits.items()} if isinstance(limits, Mapping) else limits),
           "conditions": conditions, "valid_from": utc_text(valid_from),
           "expires_at": None if expires_at is None else utc_text(expires_at),
           "no_expiry": expires_at is None,
           "evidence": _evidence_items(evidence), "note": note}
    parse_version(doc)
    return doc


def next_version(prev: Mapping[str, Any], *, written_at: str | _dt.datetime | None = None, note: str = "",
                 **changes: Any) -> dict:
    """An amendment: a new version with ``changes`` applied (keys of the version document)."""
    p = parse_version(prev)
    if p.state == REVOKED:
        raise GrantError("a revoked grant cannot be changed")
    forbidden = sorted(set(changes) & {"format", "grant_id", "version", "prev", "written_at", "sig",
                                       "delegated_from"})
    if forbidden:
        raise GrantError(f"{forbidden} cannot be changed by an amendment")
    doc = {k: copy.deepcopy(v) for k, v in prev.items() if k != "sig"}
    doc.update(copy.deepcopy(changes))
    if p.limits.currency is not None and _limits(doc.get("limits")).currency != p.limits.currency:
        raise GrantError("an amendment cannot change the currency of a grant's limits; issue a new grant")
    doc.update(version=p.version + 1, prev=p.hash, note=note,
               written_at=utc_text(written_at or _dt.datetime.now(_dt.timezone.utc)))
    parse_version(doc)
    return doc


def revoke(prev: Mapping[str, Any], *, written_at: str | _dt.datetime | None = None, note: str = "") -> dict:
    """A revocation: the same grant, state ``revoked``, taking effect at ``written_at``."""
    return next_version(prev, written_at=written_at, note=note, state=REVOKED)


@dataclass
class GrantHistory:
    """The checked versions of one grant, oldest first, and every problem found."""

    grant_id: str
    versions: list[GrantVersion]
    problems: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.problems

    def in_force(self, at: _dt.datetime) -> GrantVersion | None:
        """The latest version written by ``at``, or None before the grant was written."""
        current = None
        for v in self.versions:
            if v.written_at <= at:
                current = v
        return current

    def as_dict(self, keys: Iterable[PublicKey] = ()) -> dict:
        keys = list(keys)
        return {"grant_id": self.grant_id, "ok": self.ok, "problems": list(self.problems),
                "versions": [{"version": v.version, "hash": v.hash, "state": v.state,
                              "written_at": utc_text(v.written_at), "identity": v.identity,
                              "signature": signature_status(v.doc, keys)} for v in self.versions]}


def history_doc(versions: Iterable[Mapping[str, Any]], *, tenant_id: str | None = None,
                anchors: Iterable[Mapping[str, Any]] = ()) -> dict:
    """An exportable history document for the given versions (oldest first).

    A history exported by a hosted registry names the organisation that keeps it (``tenant_id``)
    and may carry the anchor files that timestamp its versions (``anchors``).
    """
    vs = [dict(v) for v in versions]
    if not vs:
        raise GrantError("a history needs at least one version")
    doc = {"format": HISTORY_FORMAT, "grant_id": vs[0].get("grant_id"), "versions": vs}
    if tenant_id is not None:
        doc["tenant_id"] = tenant_id
    anchors = [dict(a) for a in anchors]
    if anchors:
        doc["anchors"] = anchors
    return doc


def load_versions(doc: Any) -> list[Mapping[str, Any]]:
    """The version documents in a history document, a list of versions or a single version."""
    if isinstance(doc, (bytes, str)):
        try:
            doc = json.loads(doc)
        except ValueError as e:
            raise GrantError(f"not JSON: {e}") from None
    if isinstance(doc, list):
        versions = doc
    elif isinstance(doc, Mapping) and doc.get("format") == HISTORY_FORMAT:
        if set(doc) - _HISTORY_KEYS or not isinstance(doc.get("versions"), list):
            raise GrantError(f"a {HISTORY_FORMAT} document has format, grant_id, versions and optionally"
                             " tenant_id and anchors")
        versions = doc["versions"]
        if any(isinstance(v, Mapping) and v.get("grant_id") != doc.get("grant_id") for v in versions):
            raise GrantError("a version names another grant than its history")
    elif isinstance(doc, Mapping):
        versions = [doc]
    else:
        raise GrantError("expected a grant history, a list of versions or one version")
    if len(versions) > MAX_VERSIONS:
        raise GrantError(f"more than {MAX_VERSIONS} versions")
    return versions


def check_history(versions: Iterable[Any]) -> GrantHistory:
    """Parse and chain the versions of one grant. Malformed versions raise; a broken chain is a problem.

    Checks: one grant id, versions 1, 2, 3 ... with no gap or repeat, each ``prev`` the hash of the
    version before, ``written_at`` strictly later than the version before, nothing after a revocation.
    """
    parsed = sorted((parse_version(v) for v in versions), key=lambda v: (v.version, v.hash))
    if not parsed:
        raise GrantError("a history needs at least one version")
    ids = {v.grant_id for v in parsed}
    if len(ids) > 1:
        raise GrantError(f"versions of several grants in one history: {sorted(ids)}")
    h = GrantHistory(parsed[0].grant_id, [])
    seen: dict[int, str] = {}
    for v in parsed:
        if v.version in seen:
            if seen[v.version] != v.hash:
                h.problems.append(f"fork: two different versions numbered {v.version}")
            continue  # the same version given twice is one version
        seen[v.version] = v.hash
        h.versions.append(v)
    for i, v in enumerate(h.versions):
        if v.version != i + 1:
            h.problems.append(f"gap: version {i + 1} is missing")
            break
        if i == 0:
            continue
        before = h.versions[i - 1]
        if v.prev != before.hash:
            h.problems.append(f"chain: version {v.version} does not name the hash of version {before.version}")
        if v.written_at <= before.written_at:
            h.problems.append(f"order: version {v.version} is not written after version {before.version}")
        if before.state == REVOKED:
            h.problems.append(f"after_revocation: version {v.version} follows a revocation")
        if v.delegated_from != before.delegated_from:
            h.problems.append(f"chain: version {v.version} changes delegated_from")
        if before.limits.currency is not None and v.limits.currency != before.limits.currency:
            h.problems.append(f"currency_change: version {v.version} limits in {v.limits.currency}, version"
                              f" {before.version} in {before.limits.currency}; issue a new grant instead")
    return h


# Timestamp anchors ------------------------------------------------------------------------
#
# A hosted registry keeps each organisation's grants and has the latest version of every grant
# timestamped with its hourly anchor (kizari.anchor). The exported history then carries those
# anchor files under "anchors" and names the organisation under "tenant_id". An anchor shows that
# a version existed by the authority's time; it says nothing about who wrote it or whether the
# authority it records was real.

#: The kind of an anchor leaf that holds a grant version. A run's leaf has no kind and a policy
#: version's leaf has its own, so none can be taken for another.
ANCHOR_KIND = "grant-version"

#: How far the record keeper's clock may run ahead of a timestamp authority's before a version
#: "written after its own timestamp" is called a problem.
CLOCK_TOLERANCE_SECONDS = 300


def anchor_subject(tenant_id: str, grant_id: str) -> str:
    """The name a grant has in an anchor's tree. Its leaves are (kind, subject, version number, version hash)."""
    return f"{FORMAT}:{tenant_id}:{grant_id}"


def check_history_anchors(doc: Any, *, roots: Any = None) -> tuple[list[dict], list[dict]]:
    """Check the anchor files a history carries. Returns (timestamps, problems).

    ``timestamps`` has one entry per version that an anchor shows to have existed by a time:
    ``direct`` when the anchor holds that version's own hash, otherwise through the chain (a later
    version names it by hash, so it existed when the later one was anchored). The entries only mean
    something for a history whose chain :func:`check_history` accepts. A history without anchors
    gives two empty lists.
    """
    if isinstance(doc, (bytes, str)):
        doc = json.loads(doc)
    if not isinstance(doc, Mapping) or doc.get("format") != HISTORY_FORMAT:
        return [], []
    anchors = doc.get("anchors")
    if anchors is None:
        return [], []
    from .anchor import FORMAT as ANCHOR_FORMAT
    from .anchor import check_anchor, check_proof

    problems: list[dict] = []
    if not isinstance(anchors, list):
        return [], [{"version": None, "problem": "anchor_malformed", "detail": "anchors is a list of anchor files"}]
    tenant = doc.get("tenant_id")
    if not isinstance(tenant, str) or not tenant:
        return [], [{"version": None, "problem": "anchor_malformed",
                     "detail": "a history with anchors names its organisation (tenant_id)"}]
    subject = anchor_subject(tenant, str(doc.get("grant_id")))
    # Each version number with its copies, by hash. The same copy given twice is one copy; two
    # different copies of one number (a fork) are ambiguous: no time is given to either, and none
    # is carried past them, because an anchor names one exact hash.
    copies: dict[int, dict[str, Mapping[str, Any]]] = {}
    for v in doc.get("versions") or []:
        if isinstance(v, Mapping) and type(v.get("version")) is int:
            copies.setdefault(v["version"], {}).setdefault(version_hash(v), v)
    ambiguous = {n for n, c in copies.items() if len(c) > 1}
    by_number = {n: next(iter(c.values())) for n, c in copies.items() if n not in ambiguous}
    hashes = {n: next(iter(c)) for n, c in copies.items() if n not in ambiguous}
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
            problems.append({"version": None, "problem": "anchor_not_for_this_grant",
                             "detail": f"anchor {aid} has no proof for this grant"})
            continue
        check = check_anchor(record, roots=roots)
        if not check.ok or not check.time:
            why = "; ".join(f"{t.tsa}: {t.error}" for t in check.tokens if not t.ok) or check.error or "no time"
            problems.append({"version": None, "problem": "anchor_invalid", "detail": f"anchor {aid} does not verify: {why}"})
            continue
        labels = sorted({t.tsa for t in check.tokens if t.ok and t.tsa})
        for p in mine:
            n = p.get("seq")
            if type(n) is int and n in ambiguous:
                continue  # the fork is the history's problem (check_history); no time for either copy
            if type(n) is not int or hashes.get(n) != p.get("head"):
                problems.append({"version": n if type(n) is int else None, "problem": "anchor_mismatch",
                                 "detail": f"anchor {aid} holds a different hash for this version than the history"})
                continue
            if not check_proof(p, record):
                problems.append({"version": n, "problem": "anchor_not_in_tree",
                                 "detail": f"the version is not in the Merkle tree of anchor {aid}"})
                continue
            entry = {"version": n, "existed_by": check.time, "labels": labels, "anchor_id": aid, "direct": True}
            if n not in direct or entry["existed_by"] < direct[n]["existed_by"]:
                direct[n] = entry
    # A version cannot have been written after a time by which an outside authority saw its hash.
    for n, e in direct.items():
        wrote = read_time(by_number[n].get("written_at"))
        seen = read_time(e["existed_by"])
        if wrote is not None and seen is not None and (wrote - seen).total_seconds() > CLOCK_TOLERANCE_SECONDS:
            problems.append({"version": n, "problem": "written_after_timestamp",
                             "detail": f"says it was written at {utc_text(wrote)}, after anchor {e['anchor_id']}"
                                       f" had timestamped it at {e['existed_by']}"})
    # Through the chain: a version existed by the time of a later one only when every link between
    # them holds (each version names the hash of the one before). A broken link stops it.
    out: list[dict] = []
    best: dict | None = None
    for n in sorted(by_number, reverse=True):
        later = by_number.get(n + 1)
        if later is not None and later.get("prev") != hashes[n]:
            best = None
        elif later is None and n != max(copies):
            best = None   # a gap, or an ambiguous version above this one
        d = direct.get(n)
        if d is not None and (best is None or d["existed_by"] <= best["existed_by"]):
            best = d
        if best is not None:
            out.append({**best, "version": n, "hash": hashes[n], "direct": best["version"] == n,
                        **({} if best["version"] == n else {"through_version": best["version"]})})
    out.sort(key=lambda e: e["version"])
    return out, problems
