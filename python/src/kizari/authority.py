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
