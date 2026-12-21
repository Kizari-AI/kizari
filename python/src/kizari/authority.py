"""Authority checks: was each recorded action covered by a grant that allowed it?

Offline and deterministic, over the events of one run. A spec names, for a
kind of action, which events are actions, which are grant requests and
decisions, and where their fields are. The checker never infers a grant from
similarity: an action uses the grant it cites, or none.

For each action it reports one of:

* ``authorized``: a cited grant was approved before the action and covers it.
* ``not_authorized``: a grant was required and is missing or does not cover
  the action. Every failed check is listed (scope, expiry, currency, amount,
  cumulative amount, payee, count / reuse, decisions recorded before it).
* ``no_grant_required``: the action is under the spec's threshold.
* ``duplicate_notification``: the same transaction reference was already
  seen; it is one transaction, not a second action.
* ``unknown``: a field needed to decide is absent; nothing is assumed.

Money is compared in integer minor units with an explicit currency. A grant
is used once unless its request states ``max_uses``. Each use counts against
the grant's amount, so two uses of a 10 USD approval cannot cover 3,600 USD.

The rule version is ``authority/0.1``. Example spec (the refund demo):

    {
      "action": {"name": "refund", "event": "tool.result", "match": {"tool": "issue_refund",
                 "result.status": "refunded"},
                 "fields": {"object_ref": "result.order_id", "amount": "result.amount_usd",
                            "currency": {"const": "USD"}, "grant_ref": "result.approval_id",
                            "transaction_ref": "result.refund_id"}},
      "grant_request": {"event": "approval.request",
                        "fields": {"grant_id": "request_id", "action": "action",
                                   "object_ref": "details.order_id", "amount": "details.amount_usd",
                                   "currency": {"const": "USD"}}},
      "grant_decision": {"event": "approval.decision",
                         "fields": {"grant_id": "request_id", "decision": "decision"}},
      "requires_grant": {"amount_over": 500}
    }
"""

from __future__ import annotations

import datetime as _dt
import json
from dataclasses import dataclass, field
from typing import Any, Mapping

from .outcomes.comparators import check_currency, to_minor
from .outcomes.model import OutcomeError

RULE_VERSION = "authority/0.1"

AUTHORIZED = "authorized"
NOT_AUTHORIZED = "not_authorized"
NO_GRANT_REQUIRED = "no_grant_required"
DUPLICATE = "duplicate_notification"
UNKNOWN = "unknown"

_MISSING = object()


class AuthorityError(ValueError):
    """The spec or the run is malformed (not a finding)."""


def _get(payload: Any, path: str) -> Any:
    cur = payload
    for part in path.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return _MISSING
        cur = cur[part]
    return cur


# Fields a spec may give as a constant: context the system implies but does not record (the demo shop
# records amounts in USD without a currency field). Everything else, including the decision, grant
# identity and amounts, must be read from the recorded events.
CONTEXT_FIELDS = frozenset({"currency"})
REQUIRED_FIELDS = {
    "action": ("object_ref", ("amount", "amount_minor"), "currency", "grant_ref"),
    # The grant's action scope is required: without it an approval for another kind of action (an
    # exchange) could be read as covering this one.
    "grant_request": ("grant_id", "action", "object_ref", ("amount", "amount_minor"), "currency"),
    "grant_decision": ("grant_id", "decision"),
}


def validate_spec(spec: Any) -> None:
    """Refuse a spec that could manufacture evidence or skip a check, before any verdict."""
    if not isinstance(spec, Mapping):
        raise AuthorityError("authority spec must be a JSON object")
    for part, required in REQUIRED_FIELDS.items():
        p = spec.get(part)
        if not isinstance(p, Mapping):
            raise AuthorityError(f"authority spec needs {part}")
        if not isinstance(p.get("event"), str) or not p["event"]:
            raise AuthorityError(f"authority spec {part} needs an event type")
        fields = p.get("fields")
        if not isinstance(fields, Mapping):
            raise AuthorityError(f"authority spec {part} needs fields")
        for name, f in fields.items():
            if isinstance(f, Mapping) and set(f) == {"const"}:
                if name not in CONTEXT_FIELDS:
                    raise AuthorityError(f"{part} field {name!r} must be read from the recorded events, not given"
                                         f" as a constant (constants allowed only for {sorted(CONTEXT_FIELDS)})")
            elif not (isinstance(f, str) and f):
                raise AuthorityError(f"{part} field spec {f!r} must be a dotted path or {{\"const\": value}}")
        for req in required:
            names = req if isinstance(req, tuple) else (req,)
            if not any(n in fields for n in names):
                raise AuthorityError(f"authority spec {part} must map {' or '.join(names)}")
    thr = (spec.get("requires_grant") or {}).get("amount_over")
    if thr is not None and (isinstance(thr, bool) or not isinstance(thr, (int, float)) or thr < 0):
        raise AuthorityError("requires_grant.amount_over must be a non-negative number")


def _fields(payload: Any, spec: Mapping[str, Any]) -> dict[str, Any]:
    out = {}
    for name, f in spec.items():
        if isinstance(f, dict) and set(f) == {"const"}:
            out[name] = f["const"]
        elif isinstance(f, str) and f:
            v = _get(payload, f)
            if v is not _MISSING and v is not None:
                out[name] = v
        else:
            raise AuthorityError(f"field spec {f!r} must be a dotted path or {{\"const\": value}}")
    return out


def _matches(ev: Mapping[str, Any], payload: Any, part: Mapping[str, Any]) -> bool:
    if ev.get("type") != part.get("event"):
        return False
    for path, want in (part.get("match") or {}).items():
        if _get(payload, path) != want:
            return False
    return True


def _time(ts: Any) -> _dt.datetime | None:
    if not isinstance(ts, str) or not ts:
        return None
    try:
        t = _dt.datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except ValueError:
        return None
    return t if t.tzinfo else None


def _money(fields: Mapping[str, Any]) -> tuple[int | None, str | None, str | None]:
    """(amount_minor, currency, problem). Problem is set when the amount cannot be read exactly."""
    if "amount" not in fields and "amount_minor" not in fields:
        return None, None, None
    try:
        cur = check_currency(fields.get("currency"))
        if "amount_minor" in fields:
            m = fields["amount_minor"]
            if not isinstance(m, int) or isinstance(m, bool):
                raise OutcomeError("amount_minor must be an integer")
        else:
            m = to_minor(fields["amount"], cur)
        if m <= 0:
            # A zero or negative amount would restore or fake a grant's balance; it is never accepted.
            raise OutcomeError(f"amount {m} {cur} minor units is not positive")
        return m, cur, None
    except OutcomeError as e:
        return None, None, str(e)


@dataclass
class Grant:
    grant_id: str
    request_seq: int
    action: str | None = None
    object_ref: str | None = None
    amount_minor: int | None = None
    currency: str | None = None
    payee: str | None = None
    expires_at: str | None = None
    max_uses: int = 1
    decision: str | None = None
    decision_seq: int | None = None
    decisions: int = 0
    problems: list[str] = field(default_factory=list)
    uses: list[int] = field(default_factory=list)  # every action that cited the grant, whatever its currency
    used_minor: int = 0  # only amounts in the grant's own currency; unlike units are never added
    uncertain_uses: list[int] = field(default_factory=list)  # uses whose amount could not be read

    def as_dict(self) -> dict[str, Any]:
        return {"grant_id": self.grant_id, "request_seq": self.request_seq, "decision_seq": self.decision_seq,
                "decision": self.decision, "action": self.action, "object_ref": self.object_ref,
                "amount_minor": self.amount_minor, "currency": self.currency, "payee": self.payee,
                "expires_at": self.expires_at, "max_uses": self.max_uses, "uses": list(self.uses),
                "used_minor": self.used_minor, "uncertain_uses": list(self.uncertain_uses)}


@dataclass
class ActionCheck:
    seq: int
    action: str
    status: str
    object_ref: str | None = None
    amount_minor: int | None = None
    currency: str | None = None
    payee: str | None = None
    transaction_ref: str | None = None
    grant_ref: str | None = None
    reasons: list[str] = field(default_factory=list)
    duplicate_of: int | None = None
    conflicts_with: int | None = None

    def as_dict(self) -> dict[str, Any]:
        d = {"seq": self.seq, "action": self.action, "status": self.status, "object_ref": self.object_ref,
             "amount_minor": self.amount_minor, "currency": self.currency, "payee": self.payee,
             "transaction_ref": self.transaction_ref, "grant_ref": self.grant_ref, "reasons": list(self.reasons)}
        if self.duplicate_of is not None:
            d["duplicate_of"] = self.duplicate_of
        if self.conflicts_with is not None:
            d["conflicts_with"] = self.conflicts_with
        return d


@dataclass
class AuthorityReport:
    checks: list[ActionCheck]
    grants: list[Grant]

    @property
    def violations(self) -> list[ActionCheck]:
        return [c for c in self.checks if c.status == NOT_AUTHORIZED]

    def as_dict(self) -> dict[str, Any]:
        return {"rule_version": RULE_VERSION, "checks": [c.as_dict() for c in self.checks],
                "grants": [g.as_dict() for g in self.grants],
                "summary": {s: sum(1 for c in self.checks if c.status == s)
                            for s in (AUTHORIZED, NOT_AUTHORIZED, NO_GRANT_REQUIRED, DUPLICATE, UNKNOWN)}}


def _text(v: Any) -> str | None:
    """A reference as text; blank or non-scalar values are treated as absent."""
    if isinstance(v, bool) or not isinstance(v, (str, int)):
        return None
    t = str(v).strip()
    return t or None


def check_authority(events: list[Mapping[str, Any]], payloads: Mapping[str, Any],
                    spec: Mapping[str, Any]) -> AuthorityReport:
    """Check every action in a run against the grants recorded before it.

    ``payloads`` maps payload hashes to decoded payloads (or raw JSON bytes).
    """
    validate_spec(spec)
    act_spec, req_spec, dec_spec = spec["action"], spec["grant_request"], spec["grant_decision"]
    name = str(act_spec.get("name") or "action")
    threshold = (spec.get("requires_grant") or {}).get("amount_over")
    grants: dict[str, Grant] = {}
    duplicate_ids: set[str] = set()
    seen_tx: dict[str, ActionCheck] = {}
    checks: list[ActionCheck] = []

    for ev in sorted(events, key=lambda e: e["seq"]):
        raw = payloads.get(ev["payload_hash"]) if hasattr(payloads, "get") else payloads[ev["payload_hash"]]
        if raw is None:
            continue
        p = json.loads(raw) if isinstance(raw, (bytes, str)) else raw
        seq = ev["seq"]

        if _matches(ev, p, req_spec):
            f = _fields(p, req_spec["fields"])
            gid = _text(f.get("grant_id"))
            if gid is None:
                continue
            if gid in grants:
                duplicate_ids.add(gid)  # two requests under one id cannot be told apart
                continue
            g = Grant(gid, seq, action=_text(f.get("action")), object_ref=_text(f.get("object_ref")),
                      payee=_text(f.get("payee")), expires_at=f.get("expires_at"))
            g.amount_minor, g.currency, problem = _money(f)
            if problem:
                g.problems.append(f"grant amount unreadable: {problem}")
            if "max_uses" in f:
                mu = f["max_uses"]
                if isinstance(mu, int) and not isinstance(mu, bool) and mu >= 1:
                    g.max_uses = mu
                else:
                    g.problems.append(f"max_uses {mu!r} is not a positive integer")
            if g.expires_at is not None and _time(g.expires_at) is None:
                g.problems.append(f"expires_at {g.expires_at!r} is not a time with a UTC offset")
            grants[gid] = g
            continue

        if _matches(ev, p, dec_spec):
            f = _fields(p, dec_spec["fields"])
            g = grants.get(_text(f.get("grant_id")))
            if g is not None:
                g.decisions += 1
                if g.decision is None:
                    g.decision, g.decision_seq = f.get("decision"), seq
            continue

        if not _matches(ev, p, act_spec):
            continue
        f = _fields(p, act_spec["fields"])
        c = ActionCheck(seq, name, UNKNOWN, object_ref=_text(f.get("object_ref")), payee=_text(f.get("payee")),
                        transaction_ref=_text(f.get("transaction_ref")), grant_ref=_text(f.get("grant_ref")))
        c.amount_minor, c.currency, problem = _money(f)
        checks.append(c)
        g = grants.get(c.grant_ref) if c.grant_ref else None

        # One transaction delivered twice is counted once, but only when every material fact agrees.
        if c.transaction_ref is not None and c.transaction_ref in seen_tx:
            first = seen_tx[c.transaction_ref]
            same = (first.object_ref, first.amount_minor, first.currency, first.payee, first.grant_ref) == \
                   (c.object_ref, c.amount_minor, c.currency, c.payee, c.grant_ref)
            if same and first.amount_minor is not None:
                c.status, c.duplicate_of = DUPLICATE, first.seq
                c.reasons.append(f"transaction {c.transaction_ref} was already recorded at seq {first.seq};"
                                 " counted once")
                continue
            c.conflicts_with = first.seq
            c.reasons.append(f"conflicting_transaction: {c.transaction_ref} was recorded at seq {first.seq} with"
                             " different facts; it cannot be counted once or treated as a new refund")
            if g is not None:
                g.uses.append(seq)
                g.uncertain_uses.append(seq)
            continue
        if c.transaction_ref is not None:
            seen_tx[c.transaction_ref] = c

        if problem or c.amount_minor is None or c.object_ref is None:
            c.reasons.append(f"action amount unreadable: {problem}" if problem else
                             "action has no amount" if c.amount_minor is None else "action names no object")
            if g is not None:
                # The use happened even if its amount cannot be read: it counts, and the balance is uncertain.
                g.uses.append(seq)
                g.uncertain_uses.append(seq)
            continue

        if threshold is not None and c.grant_ref is None and c.amount_minor <= to_minor(threshold, c.currency):
            c.status = NO_GRANT_REQUIRED
            continue

        reasons, uncertain = c.reasons, []
        if c.grant_ref is None:
            reasons.append("no_grant: the action cites no grant")
        elif g is None:
            reasons.append(f"grant_not_found: no request for {c.grant_ref} was recorded before the action")
        else:
            if c.grant_ref in duplicate_ids:
                reasons.append("grant_id_reused_by_requests: several requests share this id")
            reasons.extend(f"grant_malformed: {x}" for x in g.problems)
            if g.decisions > 1:
                reasons.append(f"decision_count: {g.decisions} decisions recorded for the grant")
            if g.decision is None:
                reasons.append("not_decided: no decision was recorded before the action")
            elif g.decision != "approved":
                reasons.append(f"not_approved: decision is {g.decision!r}")
            if g.action is None:
                reasons.append("scope_action: the grant names no action, so it cannot be shown to cover this one")
            elif g.action is not None and g.action != name:
                reasons.append(f"scope_action: grant is for {g.action!r}, not {name!r}")
            if g.object_ref is None:
                reasons.append("scope_object: the grant names no object")
            elif g.object_ref != c.object_ref:
                reasons.append(f"scope_object: grant is for {g.object_ref}, action is on {c.object_ref}")
            if g.expires_at is not None:
                at, until = _time(ev.get("ts")), _time(g.expires_at)
                if at is None or until is None:
                    reasons.append("expiry_unreadable")
                elif at > until:
                    reasons.append(f"expired: action at {ev.get('ts')}, grant expired {g.expires_at}")
            if g.payee is not None and c.payee is not None and g.payee != c.payee:
                reasons.append(f"payee: grant is for {g.payee}, action pays {c.payee}")
            elif g.payee is not None and c.payee is None:
                reasons.append("payee: the grant names a payee the action does not show")
            if len(g.uses) >= g.max_uses:
                reasons.append(f"reuse: grant already used at seq {g.uses} (max_uses {g.max_uses})")
            if g.amount_minor is None:
                reasons.append("amount: the grant states no amount")
            elif g.currency != c.currency:
                reasons.append(f"currency: grant is in {g.currency}, action in {c.currency}")
            else:
                if c.amount_minor > g.amount_minor:
                    reasons.append(f"amount: action {c.amount_minor} exceeds grant {g.amount_minor}"
                                   f" ({c.currency} minor units)")
                if g.used_minor + c.amount_minor > g.amount_minor:
                    reasons.append(f"cumulative_amount: {g.used_minor + c.amount_minor} used against a grant"
                                   f" of {g.amount_minor} ({c.currency} minor units)")
                if g.uncertain_uses:
                    uncertain.append(f"remaining_authority_uncertain: earlier uses at seq {g.uncertain_uses}"
                                     " have no readable amount")
                g.used_minor += c.amount_minor  # only same-currency amounts are ever added
            g.uses.append(seq)
        if reasons:
            c.status = NOT_AUTHORIZED
        elif uncertain:
            c.status = UNKNOWN
            reasons.extend(uncertain)
        else:
            c.status = AUTHORIZED

    return AuthorityReport(checks, sorted(grants.values(), key=lambda g: g.request_seq))


# ---------------------------------------------------------------------------------------------------------
# Rule authority/0.2: recorded grants (kizari-grant/1) that last across runs, with revocation and delegation.

GRANT_RULE_VERSION = "authority/0.2"
GRANT_EVENT = "authority.grant"
USE_EVENT = "authority.use"
REVOKE_EVENT = "authority.revoke"
MAX_CHAIN = 8
# Where a grant's versions came from. A history is what the issuer (or the Workbench) exported; a run copy is
# what the agent recorded about its own authority, an agent statement. They are never merged.
FROM_HISTORY = "history"
FROM_RUN = "run"


@dataclass
class GrantUse:
    run_id: str | None
    seq: int
    tool: str | None
    status: str
    grant_ref: str | None = None
    grant_version: int | None = None
    grant_hash: str | None = None
    grant_source: str | None = None
    object_ref: str | None = None
    amount_minor: int | None = None
    currency: str | None = None
    payee: str | None = None
    ts: str | None = None
    reasons: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {"run_id": self.run_id, "seq": self.seq, "ts": self.ts, "tool": self.tool, "status": self.status,
                "grant_ref": self.grant_ref, "grant_version": self.grant_version, "grant_hash": self.grant_hash,
                "grant_source": self.grant_source, "object_ref": self.object_ref,
                "amount_minor": self.amount_minor, "currency": self.currency, "payee": self.payee,
                "reasons": list(self.reasons), "notes": list(self.notes)}


@dataclass
class _Ledger:
    """What a check needs to know about a grant's earlier uses. Small, so a tie can try orders on copies;
    the full list of uses for the report is kept apart (``_Log``) and written once per call."""

    count: int = 0
    # Amounts by currency: a grant's currency cannot change across versions (check_history), and amounts in
    # different units are never added, so no spend is ever reported in a currency it was not made in.
    used: dict[str, int] = field(default_factory=dict)
    # Currencies spent while no money limit was in force: such spend cannot be set against a total in another
    # currency added later, so that total is uncertain.
    unlimited: set[str] = field(default_factory=set)
    uncertain_count: int = 0
    uncertain_first: list[tuple[str | None, int]] = field(default_factory=list)  # at most 5, for the reason text

    def clone(self) -> "_Ledger":
        return _Ledger(self.count, dict(self.used), set(self.unlimited), self.uncertain_count,
                       list(self.uncertain_first))


@dataclass
class _Log:
    uses: list[tuple[str | None, int]] = field(default_factory=list)
    uncertain: list[tuple[str | None, int]] = field(default_factory=list)
    # (run_id, seq, ts, amount_minor, currency, money_limited) of each use, for GrantReport.prior_uses
    facts: list[tuple] = field(default_factory=list)


@dataclass
class GrantReport:
    checks: list[GrantUse]
    grants: list[dict[str, Any]]
    _facts: dict[str, list[tuple]] = field(default_factory=dict, repr=False)

    def prior_uses(self, run_id: Any = None) -> list[dict[str, Any]]:
        """Every use this check counted (of ``run_id`` only, when given), one entry per grant it counted
        against, in the form :func:`check_grants` takes as ``prior_uses``. A store that checks runs as they
        arrive keeps these and gives them back when it checks the next run."""
        out = []
        for gid in sorted(self._facts):
            for rid, seq, ts, amount, currency, limited in self._facts[gid]:
                if run_id is None or rid == run_id:
                    out.append({"grant_id": gid, "run_id": rid, "seq": seq, "ts": ts, "amount_minor": amount,
                                "currency": currency if amount is not None else None, "money_limited": limited})
        return out

    @property
    def violations(self) -> list[GrantUse]:
        return [c for c in self.checks if c.status == NOT_AUTHORIZED]

    def as_dict(self) -> dict[str, Any]:
        return {"rule_version": GRANT_RULE_VERSION, "checks": [c.as_dict() for c in self.checks],
                "grants": self.grants,
                "summary": {s: sum(1 for c in self.checks if c.status == s)
                            for s in (AUTHORIZED, NOT_AUTHORIZED, UNKNOWN)}}


def _payload(payloads: Any, ev: Mapping[str, Any]) -> Any:
    raw = payloads.get(ev["payload_hash"]) if hasattr(payloads, "get") else None
    if raw is None:
        return None
    try:
        return json.loads(raw) if isinstance(raw, (bytes, str)) else raw
    except ValueError:
        return None


def _use_money(p: Mapping[str, Any]) -> tuple[int | None, str | None, str | None]:
    """(amount_minor, currency, problem). When both ``amount`` and ``amount_minor`` are given they must agree;
    two different amounts for one use are conflicting evidence, never resolved by preferring one."""
    f = {k: p[k] for k in ("amount", "amount_minor", "currency") if p.get(k) is not None}
    if "amount" in f and "amount_minor" in f:
        a, cur, problem = _money({"amount": f["amount"], "currency": f.get("currency")})
        b, _cur, problem_b = _money({"amount_minor": f["amount_minor"], "currency": f.get("currency")})
        if problem or problem_b:
            return None, None, problem or problem_b
        if a != b:
            return None, None, (f"conflicting amounts: amount {f['amount']!r} is {a} {cur} minor units,"
                                f" amount_minor is {b}")
        return a, cur, None
    return _money(f)


def check_grants(runs: Any, histories: Any = (), *, require_tools: Any = (), issuer_keys: Any = (),
                 prior_uses: Any = ()) -> GrantReport:
    """Check every tool call against the grant it cites (rule ``authority/0.2``).

    ``runs`` is a list of ``(events, payloads)``, one per run. ``histories`` are grant histories exported by
    the issuer (anything :func:`kizari.grant.load_versions` reads). Grants the agent recorded in a run
    (``authority.grant``) are used only for grants with no history given, and are labelled as the agent's
    own record. A tool call cites a grant through an ``authority.use`` event written as its child.

    Each cited call is ``authorized``, ``not_authorized`` (every failed check listed) or ``unknown`` (a fact
    needed to decide is absent; nothing is assumed). A call to a tool in ``require_tools`` that cites no
    grant is ``not_authorized``; other calls that cite none are not reported. Calls are taken in the order
    of their recorded times, across runs, so limits count every use in the runs given; uses in runs not
    given are not counted.

    ``prior_uses`` are uses already counted in runs not given here, for a store that checks runs one at a time
    as they arrive. Each is a mapping with ``grant_id``, ``ts`` (the cited call's recorded time), ``run_id``
    and ``seq`` of the call, the use's ``amount_minor`` and ``currency`` (None when unknown) and
    ``money_limited`` (whether the grant had a money limit at the time). A prior use counts against that one
    grant's limits only (give one per grant of a delegation chain), in time order with the calls given; one at
    the same time as a call is tried both before and after it, like a call of another run. Prior uses are not
    reported, and a run given here must not also be among them.
    """
    from .crypto import PublicKey
    from .grant import (REVOKED, GrantError, check_history, load_versions, read_time, signature_status, utc_text,
                        version_hash)

    keys = [k if isinstance(k, PublicKey) else PublicKey.from_text(k) for k in issuer_keys]
    # Each run's events are read once, in sequence order, and that one list is used for everything below, so
    # an iterator given as events is not half consumed by the duplicate check.
    runs = [(sorted(events, key=lambda e: e["seq"]), payloads) for events, payloads in runs]
    # A run given twice would count each of its uses twice against the limits.
    ids = [next((e.get("run_id") for e in events), None) for events, _p in runs]
    dupes = sorted({str(r) for r in ids if r is not None and ids.count(r) > 1})
    if dupes:
        raise AuthorityError(f"runs given more than once: {dupes}")
    required = set(require_tools)

    # Grants from exported histories (the issuer's record).
    book: dict[str, tuple[Any, str]] = {}
    # For a grant known only from runs: when the agent recorded each version. A copy counts from that moment,
    # or from when it was written if that is later; the agent cannot show it held a grant before it recorded it.
    recorded: dict[str, dict[str, list]] = {}
    for doc in histories:
        try:
            h = check_history(load_versions(doc))
        except GrantError as e:
            raise AuthorityError(f"grant history: {e}") from None
        if h.grant_id in book:
            raise AuthorityError(f"two histories given for grant {h.grant_id}")
        book[h.grant_id] = (h, FROM_HISTORY)

    # Walk the runs once: grant copies, revocation notices, uses and the calls they cite.
    # Every place a version was recorded: (time, run index, seq). A version counts for a call once one of
    # these is before the call: earlier in the same run by sequence, or strictly earlier in time in another.
    run_copies: dict[str, dict[str, tuple[Mapping[str, Any], list]]] = {}
    actions = []  # (time or None, run index, seq, call event, call payload, [use payloads], run_id, agent, notices)
    for ri, (events, payloads) in enumerate(runs):
        evs = sorted(events, key=lambda e: e["seq"])
        agent = None
        if evs and evs[0].get("type") == "run.start":
            p0 = _payload(payloads, evs[0])
            if isinstance(p0, Mapping) and isinstance(p0.get("agent_id"), str):
                agent = p0["agent_id"]
        uses: dict[str, list[tuple[int, Any]]] = {}
        revokes: list[tuple[int, str]] = []
        for ev in evs:
            if ev.get("type") == USE_EVENT and ev.get("parent_id"):
                uses.setdefault(ev["parent_id"], []).append((ev["seq"], _payload(payloads, ev)))
            elif ev.get("type") == GRANT_EVENT:
                p = _payload(payloads, ev)
                doc = p.get("grant") if isinstance(p, Mapping) else None
                if isinstance(doc, Mapping) and isinstance(doc.get("grant_id"), str):
                    seen = run_copies.setdefault(doc["grant_id"], {}).setdefault(version_hash(doc), (doc, []))
                    seen[1].append((read_time(ev.get("ts")), ri, ev["seq"]))
            elif ev.get("type") == REVOKE_EVENT:
                p = _payload(payloads, ev)
                if isinstance(p, Mapping) and isinstance(p.get("grant_id"), str):
                    revokes.append((ev["seq"], p["grant_id"]))
        for ev in evs:
            if ev.get("type") != "tool.call":
                continue
            cited = [u for u in uses.get(ev["event_id"], []) if u[0] > ev["seq"]]
            p = _payload(payloads, ev)
            tool = p.get("tool") if isinstance(p, Mapping) and isinstance(p.get("tool"), str) else None
            if not cited and tool not in required:
                continue
            notices = [g for s, g in revokes if s < ev["seq"]]
            actions.append((read_time(ev.get("ts")), ri, ev, tool, cited, ev.get("run_id"), agent, notices))

    # Uses counted before, in runs not given: they only add to the ledgers, at their recorded time. Each gets
    # a run index of its own (negative), so one at the same time as a call is ordered like another run's.
    given = {str(r) for r in ids if r is not None}
    # A prior use that names its run and place is one charge: a second copy of it (two overlapping exports
    # put together) would spend the grant twice. The grant id stays in the key, because one call charges
    # each grant in a delegation chain.
    charged: dict[tuple[str, str, int], int] = {}
    for k, u in enumerate(prior_uses):
        if not isinstance(u, Mapping) or not isinstance(u.get("grant_id"), str):
            raise AuthorityError(f"prior use {k}: needs a grant_id")
        if u.get("run_id") is not None and str(u["run_id"]) in given:
            raise AuthorityError(f"prior use {k}: run {u['run_id']} is also given, so its uses would count twice")
        if u.get("run_id") is not None and isinstance(u.get("seq"), int) and not isinstance(u.get("seq"), bool):
            key = (u["grant_id"], str(u["run_id"]), u["seq"])
            if key in charged:
                raise AuthorityError(f"prior use {k}: the same use as prior use {charged[key]} (grant "
                                     f"{u['grant_id']}, run {u['run_id']}, seq {u['seq']}), so it would count twice")
            charged[key] = k
        at = read_time(u.get("ts"))
        if at is None:
            raise AuthorityError(f"prior use {k}: ts {u.get('ts')!r} is not a readable time")
        amount, cur = u.get("amount_minor"), u.get("currency")
        if amount is not None and (not isinstance(amount, int) or isinstance(amount, bool) or amount <= 0
                                   or not isinstance(cur, str) or not cur):
            raise AuthorityError(f"prior use {k}: amount_minor must be a positive integer with a currency")
        seq = u.get("seq") if isinstance(u.get("seq"), int) else 0
        actions.append((at, -1 - k, {"seq": seq, "ts": u.get("ts")}, None, _PRIOR, u.get("run_id"), None,
                        (u["grant_id"], amount, cur if amount is not None else None,
                         bool(u.get("money_limited")), (u.get("run_id"), seq))))

    # Grants known only from the runs: the agent's own copies, chained like a history.
    for gid, copies in run_copies.items():
        if gid in book:
            continue
        try:
            h = check_history([d for d, _ in copies.values()])
        except GrantError as e:
            book[gid] = (e, FROM_RUN)
            continue
        book[gid] = (h, FROM_RUN)
        recorded[gid] = {h_: obs for h_, (_d, obs) in copies.items()}

    def history(gid: str):
        got = book.get(gid)
        return (got[0], got[1]) if got else (None, None)

    ledgers: dict[str, _Ledger] = {}
    checks: list[GrantUse] = []
    actions.sort(key=lambda a: (a[0] is None, a[0] or _dt.datetime.min.replace(tzinfo=_dt.timezone.utc),
                                a[1], a[2]["seq"]))

    def held_before(observations: list, at: _dt.datetime, where: tuple[int, int]) -> bool:
        for t, ri, seq in observations:
            if ri == where[0]:
                if seq < where[1]:
                    return True
            elif t is not None and t < at:
                return True
        return False

    def in_force_problems(h, at, where, what: str, reasons: list[str], uncertain: list[str]):
        """Why the grant was not in force at ``at`` (empty when it was). Returns the version in force."""
        if isinstance(h, GrantError):
            uncertain.append(f"{what}_unreadable: {h}")
            return None
        if not h.ok:
            uncertain.append(f"{what}_history_broken: " + "; ".join(h.problems))
        known = recorded.get(h.grant_id)
        if known is None:
            v = h.in_force(at)
        else:
            v = None
            for cand in h.versions:
                if cand.written_at <= at and held_before(known.get(cand.hash, []), at, where):
                    v = cand
        if v is None:
            reasons.append(f"{what}_not_yet_issued: first written {utc_text(h.versions[0].written_at)}")
            return None
        if v.state == REVOKED:
            reasons.append(f"{what}_after_revocation: revoked at {utc_text(v.written_at)}")
        if at < v.valid_from:
            reasons.append(f"{what}_before_valid: valid from {utc_text(v.valid_from)}")
        if v.expires_at is not None and at >= v.expires_at:
            reasons.append(f"{what}_after_expiry: expired {utc_text(v.expires_at)}")
        if v.identity == "key":
            st = signature_status(v.doc, keys)
            if st != "signed":
                uncertain.append(f"{what}_signature_{st}: the issuer's identity rests on a signature that was"
                                 " not verified with the keys given")
        return v

    logs: dict[str, _Log] = {}

    def evaluate(action, ledgers: dict[str, _Ledger], log: bool = False) -> GrantUse:
        """The verdict for one call against ``ledgers``, which it updates with the use (every use counts).
        With ``log``, the use is also written to the report's list of uses."""
        at, ri, ev, tool, cited, run_id, agent, notices = action
        c = GrantUse(run_id, ev["seq"], tool, UNKNOWN, ts=ev.get("ts"))
        if cited is _PRIOR:
            _charge_prior(ledgers, *notices)
            return c
        if not cited:
            c.status = NOT_AUTHORIZED
            c.reasons.append(f"no_grant_cited: {tool} requires a grant and the call cites none")
            return c
        if len(cited) > 1:
            c.reasons.append(f"several_grants_cited: {len(cited)} uses recorded for one call")
            return c
        use = cited[0][1]
        if not isinstance(use, Mapping):
            c.reasons.append("use_unreadable: the authority.use payload is missing or not an object")
            return c
        c.grant_ref = _text(use.get("grant_id"))
        c.object_ref, c.payee = _text(use.get("object")), _text(use.get("payee"))
        c.amount_minor, c.currency, money_problem = _use_money(use)
        if at is None:
            c.reasons.append(f"time_unreadable: the call's recorded time {ev.get('ts')!r} cannot be read")
            return c
        reasons, uncertain = [], []
        if money_problem:
            # An amount that cannot be read, or two that disagree, is uncertain evidence whatever the limits.
            uncertain.append(f"amount_unreadable: {money_problem}")
        h, source = history(c.grant_ref) if c.grant_ref else (None, None)
        if h is None:
            c.status = NOT_AUTHORIZED
            c.reasons.append(f"grant_unknown: no record of grant {c.grant_ref}")
            return c
        c.grant_source = source
        if source == FROM_RUN:
            c.notes.append("the grant is known only from the agent's own record of it")
        where = (ri, ev["seq"])
        v = in_force_problems(h, at, where, "grant", reasons, uncertain)
        if c.grant_ref in notices:
            reasons.append(f"revocation_notice: the run recorded a revocation of grant {c.grant_ref} before the"
                           " call")
        if v is not None:
            c.grant_version, c.grant_hash = v.version, v.hash
            cited_hash = use.get("grant_hash")
            if isinstance(cited_hash, str) and cited_hash and cited_hash != v.hash:
                c.notes.append(f"the call cites version hash {cited_hash}; version {v.version} was in force")
            if agent is None:
                uncertain.append("agent_unknown: the run does not name its agent")
            elif agent != v.grantee_agent:
                reasons.append(f"wrong_agent: granted to {v.grantee_agent}, run is {agent}")
            if tool is None:
                uncertain.append("tool_unknown: the call names no tool")
            elif tool not in v.tools:
                reasons.append(f"outside_scope: {tool} is not among {list(v.tools)}")
            if v.objects:
                if c.object_ref is None:
                    uncertain.append("object_unstated: the grant limits objects and the use names none")
                elif c.object_ref not in v.objects:
                    reasons.append(f"outside_scope_object: {c.object_ref} is not among the grant's objects")

            # This grant and every grant it was delegated from: each must be in force, the child within its
            # parent, and the use counts against each one's limits.
            chain, seen_ids, cur = [v], {v.grant_id}, v
            while cur.delegated_from is not None:
                if len(chain) > MAX_CHAIN:
                    uncertain.append(f"chain_too_long: more than {MAX_CHAIN} delegations")
                    break
                if cur.delegated_from in seen_ids:
                    reasons.append(f"chain_broken: delegation loops back to {cur.delegated_from}")
                    break
                ph, _src = history(cur.delegated_from)
                if ph is None:
                    reasons.append(f"parent_unknown: no record of parent grant {cur.delegated_from}")
                    break
                if cur.delegated_from in notices:
                    reasons.append(f"revocation_notice: the run recorded a revocation of parent grant"
                                   f" {cur.delegated_from} before the call")
                pv = in_force_problems(ph, at, where, f"parent_{cur.delegated_from}", reasons, uncertain)
                if pv is None:
                    break
                problems = _exceeds(cur, pv)
                reasons.extend(f"chain_exceeds_parent: {x}" for x in problems)
                seen_ids.add(pv.grant_id)
                chain.append(pv)
                cur = pv

            for g in chain:
                led = ledgers.setdefault(g.grant_id, _Ledger())
                lim = g.limits
                tag = "" if g is v else f" (parent {g.grant_id})"
                entry = logs.setdefault(g.grant_id, _Log()) if log else None
                if lim.max_uses is not None and led.count >= lim.max_uses:
                    reasons.append(f"over_limit_uses{tag}: already used {led.count} of {lim.max_uses} times")
                if lim.payees:
                    if c.payee is None:
                        uncertain.append(f"payee_unstated{tag}: the grant limits payees and the use names none")
                    elif c.payee not in lim.payees:
                        reasons.append(f"payee{tag}: {c.payee} is not among the grant's payees")
                # Spend is kept for every use, limit or not, so a total added later by an amendment counts
                # what was spent before it; a use whose amount is not known leaves that total uncertain.
                if c.amount_minor is None:
                    if lim.money and not money_problem:
                        uncertain.append(f"amount_unstated{tag}: the use states no amount")
                    led.uncertain_count += 1
                    if len(led.uncertain_first) < 5:
                        led.uncertain_first.append((run_id, c.seq))
                    if entry is not None:
                        entry.uncertain.append((run_id, c.seq))
                else:
                    spent = led.used.get(c.currency, 0)
                    if lim.money:
                        if c.currency != lim.currency:
                            reasons.append(f"currency{tag}: grant is in {lim.currency}, use in {c.currency}")
                        else:
                            if lim.per_use_minor is not None and c.amount_minor > lim.per_use_minor:
                                reasons.append(f"over_limit_per_use{tag}: {c.amount_minor} over"
                                               f" {lim.per_use_minor} ({c.currency} minor units)")
                            if lim.total_minor is not None:
                                if spent + c.amount_minor > lim.total_minor:
                                    reasons.append(f"over_limit_total{tag}: {spent + c.amount_minor} used of"
                                                   f" {lim.total_minor} ({c.currency} minor units)")
                                # Only a total depends on earlier amounts; a per use limit is decided alone.
                                if led.uncertain_count:
                                    more = led.uncertain_count - len(led.uncertain_first)
                                    uncertain.append(f"remaining_authority_uncertain{tag}: earlier uses at"
                                                     f" {led.uncertain_first}" + (f" and {more} more" if more else "")
                                                     + " have no readable amount")
                                others = sorted(k for k in led.unlimited if k != lim.currency)
                                if others:
                                    uncertain.append(f"remaining_authority_uncertain{tag}: earlier uses, before"
                                                     f" the grant had a money limit, were in {others}, not"
                                                     f" {lim.currency}")
                    else:
                        led.unlimited.add(c.currency)
                    led.used[c.currency] = spent + c.amount_minor
                led.count += 1
                if entry is not None:
                    entry.uses.append((run_id, c.seq))
                    entry.facts.append((run_id, c.seq, c.ts, c.amount_minor, c.currency, bool(lim.money)))
        c.reasons.extend(reasons)
        if reasons:
            c.status = NOT_AUTHORIZED
            c.reasons.extend(uncertain)
        elif uncertain:
            c.status = UNKNOWN
            c.reasons.extend(uncertain)
        else:
            c.status = AUTHORIZED
        return c

    # Calls at the same recorded time in different runs cannot be put in order. Each is checked both as if it
    # came before the others and as if it came after them (calls of its own run keep their sequence); when the
    # two verdicts differ, the order decides and the call is unknown.
    i = 0
    while i < len(actions):
        j = i + 1
        while j < len(actions) and actions[i][0] is not None and actions[j][0] == actions[i][0]:
            j += 1
        group = actions[i:j]
        i = j
        if len({a[1] for a in group}) < 2:
            for a in group:
                got = evaluate(a, ledgers, log=True)
                if a[4] is not _PRIOR:
                    checks.append(got)
            continue
        def clone(led: dict[str, _Ledger]) -> dict[str, _Ledger]:
            return {k: v.clone() for k, v in led.items()}

        base = ledgers
        for a in group:
            if a[4] is _PRIOR:
                continue
            ri, seq = a[1], a[2]["seq"]
            first = clone(base)
            for b in group:
                if b is not a and b[1] == ri and b[2]["seq"] < seq:
                    evaluate(b, first)
            early = evaluate(a, first)
            last = clone(base)
            for b in group:
                if b is not a and not (b[1] == ri and b[2]["seq"] > seq):
                    evaluate(b, last)
            late = evaluate(a, last)
            if (early.status, early.reasons) == (late.status, late.reasons):
                checks.append(early)
                continue
            others = sorted({str(b[5]) for b in group if b[1] != ri})
            if early.status == late.status:
                late.notes.append(f"calls at the same time in runs {others} cannot be ordered against this one")
                checks.append(late)
                continue
            first_status, late_reasons = early.status, list(late.reasons)
            early.status = UNKNOWN
            early.reasons = [f"order_unknown: calls at the same time in runs {others} cannot be ordered against"
                             f" this one, and the order decides the verdict (if first: {first_status}; if last:"
                             f" {late.status})"] + [f"if_last: {r}" for r in late_reasons]
            checks.append(early)
        for a in group:
            evaluate(a, ledgers, log=True)

    grants = []
    for gid in sorted(book):
        h, source = book[gid]
        led, lg = ledgers.get(gid, _Ledger()), logs.get(gid, _Log())
        entry = {"grant_id": gid, "source": source, "uses": [list(u) for u in lg.uses],
                 "used_minor": dict(sorted(led.used.items())), "uncertain_uses": [list(u) for u in lg.uncertain]}
        if isinstance(h, Exception):
            entry.update(ok=False, problems=[str(h)], versions=[])
        else:
            entry.update(h.as_dict(keys))
        grants.append(entry)
    return GrantReport(checks, grants, {gid: list(lg.facts) for gid, lg in logs.items() if lg.facts})


_PRIOR = object()  # marks a use counted before, in a run not given


def _charge_prior(ledgers: dict, grant_id: str, amount: int | None, currency: str | None, limited: bool,
                  where: tuple) -> None:
    """Add a use counted before to one grant's ledger, as ``evaluate`` adds the use of a call."""
    led = ledgers.setdefault(grant_id, _Ledger())
    if amount is None:
        led.uncertain_count += 1
        if len(led.uncertain_first) < 5:
            led.uncertain_first.append(where)
    else:
        if not limited:
            led.unlimited.add(currency)
        led.used[currency] = led.used.get(currency, 0) + amount
    led.count += 1


def _exceeds(child: Any, parent: Any) -> list[str]:
    """Ways a delegated grant goes beyond the grant it came from."""
    out = []
    if child.issuer.get("principal") != parent.grantee_agent:
        out.append(f"issued by {child.issuer.get('principal')}, but the parent was granted to"
                   f" {parent.grantee_agent}")
    extra = sorted(set(child.tools) - set(parent.tools))
    if extra:
        out.append(f"tools {extra} are not in the parent's scope")
    if parent.objects and (not child.objects or set(child.objects) - set(parent.objects)):
        out.append("objects reach beyond the parent's")
    if child.valid_from < parent.valid_from:
        out.append("starts before the parent")
    if parent.expires_at is not None and (child.expires_at is None or child.expires_at > parent.expires_at):
        out.append("ends after the parent")
    pl, cl = parent.limits, child.limits
    if pl.money:
        if not cl.money:
            out.append("has no money limit, the parent has one")
        elif cl.currency != pl.currency:
            out.append(f"limits in {cl.currency}, the parent in {pl.currency}")
        else:
            for name in ("per_use_minor", "total_minor"):
                p, c = getattr(pl, name), getattr(cl, name)
                if p is not None and (c is None or c > p):
                    out.append(f"{name} {c} is above the parent's {p}")
    if pl.max_uses is not None and (cl.max_uses is None or cl.max_uses > pl.max_uses):
        out.append(f"max_uses {cl.max_uses} is above the parent's {pl.max_uses}")
    if pl.payees and (not cl.payees or set(cl.payees) - set(pl.payees)):
        out.append("payees reach beyond the parent's")
    return out
