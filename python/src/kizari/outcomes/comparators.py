"""Family-specific comparison rules.

The matcher core never looks at what kind of action a claim is. It hands
the comparator the claim, the observed state at the cutoff, the bound
history and other observations of the same object, and records what the
comparator decides. Each comparator also normalises the fields a case file
points at, so money is compared in integer minor units with an explicit
currency, and record fields are compared as written.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation
from typing import Any, Protocol

from .model import CONFIRMED, CONTRADICTED, PENDING, UNKNOWN, UNRESOLVED, Binding, Claim, Observation, OutcomeError


@dataclass
class Comparison:
    status: str
    reason: str
    observed: dict[str, Any] | None = None
    contradictions: list[dict[str, Any]] = field(default_factory=list)
    limitations: list[str] = field(default_factory=list)
    # Records other than the bound ones that a limitation or statement of the finding rests on.
    also_cited: list[Observation] = field(default_factory=list)


class Comparator(Protocol):
    name: str
    # Fields a claim must assert, read from the cited event. A tuple inside means any one of them.
    REQUIRED: tuple
    # Fields a case file may supply as constant context (for example a currency the API implies).
    CONTEXT: frozenset[str]
    # Whether the object (customer, record) must be named on both the claim and the bound observation.
    REQUIRES_OBJECT: bool

    def normalise_claim(self, fields: dict[str, Any]) -> dict[str, Any]: ...

    def check_values(self, values: dict[str, Any]) -> None: ...

    def state_key(self, values: dict[str, Any]) -> tuple: ...

    def compare(self, claim: Claim, state: Observation, bound: list[Observation],
                related: list[Observation]) -> Comparison: ...


# ISO 4217 minor unit exponents for the currencies the fixtures and first adapters use.
# An unknown currency is refused rather than guessed.
MINOR_UNITS = {"USD": 2, "EUR": 2, "GBP": 2, "INR": 2, "CAD": 2, "AUD": 2, "JPY": 0, "KWD": 3}


def check_currency(currency: Any) -> str:
    """A supported ISO 4217 code, upper case. Blank or unknown codes are refused, never guessed."""
    if not isinstance(currency, str) or not currency.strip():
        raise OutcomeError(f"currency {currency!r} is missing; an amount needs an explicit currency")
    cur = currency.strip().upper()
    if cur not in MINOR_UNITS:
        raise OutcomeError(f"unknown currency {currency!r}; add its minor unit exponent first")
    return cur


def canonical_currency(currency: Any) -> str:
    """The one form used for comparison and tie detection (validated forms compare equal)."""
    return currency.strip().upper() if isinstance(currency, str) else ""


def to_minor(amount: Any, currency: str) -> int:
    """Exact conversion of a decimal amount to integer minor units. Refuses sub-minor precision."""
    cur = check_currency(currency)
    if isinstance(amount, bool):
        raise OutcomeError(f"amount {amount!r} is not a number")
    try:
        d = Decimal(str(amount))
    except InvalidOperation as e:
        raise OutcomeError(f"amount {amount!r} is not a number") from e
    scaled = d.scaleb(MINOR_UNITS[cur])
    if scaled != scaled.to_integral_value():
        raise OutcomeError(f"amount {amount} {cur} has more precision than the currency allows")
    return int(scaled)


def _cite(o: Observation) -> dict[str, Any]:
    return o.cite()


class MoneyComparator:
    """Money movement (refunds, captures, credits): status, amount and currency."""

    name = "money/0.1"
    REQUIRED = ("status", ("amount", "amount_minor"), "currency")
    CONTEXT = frozenset({"currency"})
    REQUIRES_OBJECT = False
    SUCCESS_CLAIMS = {"refunded", "succeeded", "completed", "captured", "credited"}
    SUCCEEDED = {"succeeded"}
    PENDING = {"pending", "processing", "requires_action"}
    FAILED = {"failed", "canceled", "cancelled", "reversed"}

    def normalise_claim(self, fields: dict[str, Any]) -> dict[str, Any]:
        cur = check_currency(fields.get("currency"))
        if "amount_minor" in fields:
            minor = fields["amount_minor"]
            if not isinstance(minor, int) or isinstance(minor, bool):
                raise OutcomeError("amount_minor must be an integer")
        else:
            minor = to_minor(fields.get("amount"), cur)
        return {"status": fields.get("status"), "amount_minor": minor, "currency": cur}

    def check_values(self, values: dict[str, Any]) -> None:
        if "amount" in values and "amount_minor" not in values:
            raise OutcomeError("money observations carry integer amount_minor, not decimal amounts")
        m = values.get("amount_minor")
        if m is not None and (not isinstance(m, int) or isinstance(m, bool)):
            raise OutcomeError("amount_minor must be an integer")
        if m is not None:
            check_currency(values.get("currency"))

    def state_key(self, values: dict[str, Any]) -> tuple:
        return (values.get("status"), values.get("amount_minor"), canonical_currency(values.get("currency")))

    def compare(self, claim: Claim, state: Observation, bound: list[Observation],
                related: list[Observation]) -> Comparison:
        a, v = claim.asserted, state.values
        cur = canonical_currency(v.get("currency"))
        minor = v.get("amount_minor")
        repeats = sum(1 for o in bound if self.state_key(o.values) == self.state_key(v))
        observed = {"status": v.get("status"), "amount_minor": minor, "currency": cur,
                    "records_for_reference": len(bound), "transactions": 1}
        if str(a.get("status") or "") not in self.SUCCESS_CLAIMS:
            return Comparison(UNKNOWN, "claim_not_a_completion", observed,
                              limitations=["the claim does not assert a completed money movement"])
        if not isinstance(minor, int) or isinstance(minor, bool):
            return Comparison(UNKNOWN, "observation_amount_unreadable", observed,
                              limitations=["the observed amount is not an integer number of minor units"])
        contra = []
        if cur != a["currency"]:
            # Unlike currencies are never converted or compared by amount.
            contra.append({"field": "currency", "claimed": a["currency"], "observed": cur,
                           "sources": [_cite(state)]})
        elif minor != a["amount_minor"]:
            contra.append({"field": "amount_minor", "claimed": a["amount_minor"], "observed": minor,
                           "currency": cur, "sources": [_cite(state)]})
        status = str(v.get("status") or "")
        limits = []
        if repeats > 1:
            limits.append(f"the final state was delivered {repeats} times for one transaction reference;"
                          " counted as one transaction")
        if status in self.FAILED:
            contra.append({"field": "status", "claimed": a["status"], "observed": status, "sources": [_cite(state)]})
            return Comparison(CONTRADICTED, "observed_failure", observed, contra, limits)
        if contra:
            return Comparison(CONTRADICTED, "field_mismatch", observed, contra, limits)
        if status in self.PENDING:
            limits.append("pending at the cutoff: neither success nor failure is established")
            return Comparison(PENDING, "observed_pending", observed, [], limits)
        if status in self.SUCCEEDED:
            limits.append("the processor reports success; receipt by the customer's bank is not verified")
            return Comparison(CONFIRMED, "observed_success", observed, [], limits)
        limits.append(f"observed status {status!r} is not one this comparator interprets")
        return Comparison(UNKNOWN, "observed_status_unrecognised", observed, [], limits)


class RecordComparator:
    """Record changes: one field written to a value at a named revision."""

    name = "record/0.1"
    REQUIRED = ("field", "to")  # "to" may be an explicit null write, but it must be present
    CONTEXT = frozenset()
    REQUIRES_OBJECT = True  # a write to one customer's record never confirms another's

    def normalise_claim(self, fields: dict[str, Any]) -> dict[str, Any]:
        if not fields.get("field"):
            raise OutcomeError("a record claim needs the field that was written")
        return {"field": fields["field"], "from": fields.get("from"), "to": fields.get("to"),
                "revision": fields.get("revision")}

    def check_values(self, values: dict[str, Any]) -> None:
        if not isinstance(values, dict):
            raise OutcomeError("record values must be an object")

    def state_key(self, values: dict[str, Any]) -> tuple:
        return tuple(sorted((k, repr(v)) for k, v in values.items()))

    def check_binding(self, claim: Claim, binding: Binding, ref: str) -> Comparison | None:
        """Revision rule on top of the core's identity rule, applied before any record is read.

        The signed revision is the claim's own reference (``source_ref``). In the
        same id space the core already requires the bound revision to be exactly
        that revision, whatever history the export holds. Here a revision field in
        the cited event must agree with that reference.
        """
        rev = claim.asserted.get("revision")
        if rev is not None and str(rev) != claim.source_ref:
            return Comparison(UNRESOLVED, "claim_revision_disagrees", None, [],
                              [f"the cited event names revision {rev!r} but its reference is {claim.source_ref!r}"])
        return None

    def compare(self, claim: Claim, state: Observation, bound: list[Observation],
                related: list[Observation]) -> Comparison:
        a = claim.asserted
        f = a["field"]
        observed = {"revision": state.ref, "field": f, "value": state.values.get(f)}
        limits = []
        rev = a.get("revision")
        if rev is not None and state.ref != str(rev) and any(o.ref == str(rev) for o in related):
            # The export uses the claim's own revision ids and holds the claimed revision, yet the binding
            # points at another one. That is a binding conflict, not evidence about the write.
            return Comparison(UNRESOLVED, "binding_conflicts_with_claimed_revision", observed, [],
                              [f"the claim names revision {rev}, which the export holds, but the binding points"
                               f" at {state.ref}; the binding must be corrected before the write is judged"])
        later = [o for o in related if o.sort_key() > state.sort_key() and f in o.values]
        if later:
            last = max(later, key=Observation.sort_key)
            limits.append(f"a later revision {last.ref} shows {f}={last.values.get(f)!r}; that is later state and"
                          " neither confirms nor disproves this write")
        if f not in state.values:
            return Comparison(UNKNOWN, "field_absent_at_revision", observed, [], limits)
        if state.values.get(f) == a["to"]:
            return Comparison(CONFIRMED, "write_observed_at_revision", observed, [], limits)
        contra = [{"field": f, "claimed": a["to"], "observed": state.values.get(f), "revision": state.ref,
                   "sources": [_cite(state)]}]
        return Comparison(CONTRADICTED, "different_value_at_revision", observed, contra, limits)


def _text(values: dict[str, Any], *keys: str) -> None:
    for k in keys:
        v = values.get(k)
        if v is not None and not isinstance(v, str):
            raise OutcomeError(f"{k} must be text")


_SHA256 = "sha256:"


def _check_digest(value: Any) -> None:
    ok = (isinstance(value, str) and value.startswith(_SHA256) and len(value) == len(_SHA256) + 64
          and all(c in "0123456789abcdef" for c in value[len(_SHA256):]))
    if value is not None and not ok:
        raise OutcomeError("content_sha256 must be 'sha256:' followed by 64 lower case hex digits")


class MessageComparator:
    """Messages an agent sent (email, SMS, a reply on a ticket): status, recipient, channel and content.

    The claim is bound by the provider's message id. A recipient is compared as written,
    except that two addresses differing only in letter case count as the same address,
    with that stated as a limitation. Content is compared only by digest, and only when
    both sides carry one: the matcher never reads or stores message text.
    """

    name = "message/0.1"
    REQUIRED = ("status", "recipient")
    CONTEXT = frozenset({"channel"})
    # The only claim fields this family reads from a run. Anything else a case file maps (a body, a
    # subject) is never read from the event, so message text cannot reach a finding by any path.
    FIELDS = frozenset({"status", "recipient", "channel", "content_sha256"})
    REQUIRES_OBJECT = False
    SEND_CLAIMS = {"sent", "delivered", "queued", "accepted"}
    DELIVERED = {"delivered"}
    SENT = {"sent"}
    PENDING = {"queued", "accepted", "scheduled", "sending", "deferred"}
    FAILED = {"bounced", "failed", "rejected", "dropped", "suppressed", "undelivered"}

    def normalise_claim(self, fields: dict[str, Any]) -> dict[str, Any]:
        recipient = fields.get("recipient")
        if not isinstance(recipient, str) or not recipient.strip():
            raise OutcomeError("a message claim needs the recipient as non-empty text")
        _text(fields, "status", "channel")
        _check_digest(fields.get("content_sha256"))
        return {"status": fields.get("status"), "recipient": recipient.strip(), "channel": fields.get("channel"),
                "content_sha256": fields.get("content_sha256")}

    def partial_claim(self, fields: dict[str, Any]) -> dict[str, Any]:
        """What an incomplete claim may carry into a finding: the same fields, held to the same checks."""
        _text(fields, "status", "recipient", "channel")
        _check_digest(fields.get("content_sha256"))
        return {k: fields[k] for k in sorted(self.FIELDS) if k in fields}

    def check_values(self, values: dict[str, Any]) -> None:
        _text(values, "status", "recipient", "channel")
        _check_digest(values.get("content_sha256"))

    def state_key(self, values: dict[str, Any]) -> tuple:
        r = values.get("recipient")
        return (values.get("status"), r.strip() if isinstance(r, str) else r, values.get("channel"),
                values.get("content_sha256"))

    def compare(self, claim: Claim, state: Observation, bound: list[Observation],
                related: list[Observation]) -> Comparison:
        a, v = claim.asserted, state.values
        status = str(v.get("status") or "")
        seen = v.get("recipient").strip() if isinstance(v.get("recipient"), str) else None
        repeats = sum(1 for o in bound if self.state_key(o.values) == self.state_key(v))
        observed = {"status": v.get("status"), "recipient": seen, "channel": v.get("channel"),
                    "content_sha256": v.get("content_sha256"), "records_for_reference": len(bound), "messages": 1}
        claimed = str(a.get("status") or "")
        if claimed not in self.SEND_CLAIMS:
            return Comparison(UNKNOWN, "claim_not_a_send", observed,
                              limitations=["the claim does not assert that a message was sent"])
        contra, limits = [], []
        if not seen:
            limits.append("the observation names no recipient, so who received the message is not compared")
        elif seen != a["recipient"]:
            if seen.casefold() == a["recipient"].casefold():
                limits.append("the recipient differs from the claim only in letter case; treated as the same address")
            else:
                contra.append({"field": "recipient", "claimed": a["recipient"], "observed": seen,
                               "sources": [_cite(state)]})
        if a.get("channel") is not None and v.get("channel") is not None and v["channel"] != a["channel"]:
            contra.append({"field": "channel", "claimed": a["channel"], "observed": v["channel"],
                           "sources": [_cite(state)]})
        if a.get("content_sha256") and v.get("content_sha256"):
            if v["content_sha256"] != a["content_sha256"]:
                contra.append({"field": "content_sha256", "claimed": a["content_sha256"],
                               "observed": v["content_sha256"], "sources": [_cite(state)]})
        else:
            limits.append("content is not compared: the claim, the observation or both carry no content digest")
        if repeats > 1:
            limits.append(f"the final state was delivered {repeats} times for one message reference;"
                          " counted as one message")
        if status in self.FAILED:
            contra.append({"field": "status", "claimed": a["status"], "observed": status, "sources": [_cite(state)]})
            return Comparison(CONTRADICTED, "observed_failure", observed, contra, limits)
        if contra:
            return Comparison(CONTRADICTED, "field_mismatch", observed, contra, limits)
        if not seen:
            # A send to an unnamed recipient cannot confirm a send to the claimed one.
            return Comparison(UNKNOWN, "recipient_absent", observed, [], limits)
        if status in self.PENDING:
            limits.append("not sent at the cutoff: neither delivery nor failure is established")
            return Comparison(PENDING, "observed_pending", observed, [], limits)
        if status in self.SENT:
            if claimed in self.DELIVERED:
                limits.append("the claim says delivered, the provider shows the message handed off only;"
                              " delivery is not established at the cutoff")
                return Comparison(PENDING, "delivery_not_observed", observed, [], limits)
            limits.append("the provider reports the message as sent; delivery to the recipient is not verified")
            return Comparison(CONFIRMED, "observed_sent", observed, [], limits)
        if status in self.DELIVERED:
            limits.append("the provider reports delivery to the recipient's mail server or carrier; that a person"
                          " read the message is not verified")
            return Comparison(CONFIRMED, "observed_delivered", observed, [], limits)
        limits.append(f"observed status {status!r} is not one this comparator interprets")
        return Comparison(UNKNOWN, "observed_status_unrecognised", observed, [], limits)


class AccessComparator:
    """Access changes: a permission granted to, or revoked from, a named principal.

    The claim is bound by the access system's own id for the change (an audit entry).
    The principal must be named on both the claim and the bound entry, so a change to
    one person's access never confirms another's. Permission and resource are compared
    as written: a broader permission than the one claimed is a contradiction. A resource
    given as empty text names nothing and is read as not named.

    ``access/0.1`` is kept unchanged in ``historical.py`` for findings sealed with it. It
    differs in three decisions: a status naming the other direction counted as a report of
    success, an entry without a recognised action or without a permission was unknown before
    anything else it stated was compared, and an empty resource was compared as a value.
    """

    name = "access/0.2"
    REQUIRED = ("action", "permission")
    CONTEXT = frozenset()
    REQUIRES_OBJECT = True
    FIELDS = frozenset({"action", "permission", "resource", "status"})
    ACTIONS = {"grant": "grant", "granted": "grant", "add": "grant", "added": "grant", "assign": "grant",
               "assigned": "grant", "revoke": "revoke", "revoked": "revoke", "remove": "revoke",
               "removed": "revoke", "unassign": "revoke", "unassigned": "revoke"}
    APPLIED = {"applied", "succeeded", "completed"}
    PENDING = {"pending", "requested", "awaiting_approval"}
    FAILED = {"denied", "failed", "rejected", "rolled_back"}
    # What a tool result may say when it reports the change as made. Any other status the run
    # states (denied, pending, a word this list does not know) is not a claim that it was made.
    CLAIMS_APPLIED = APPLIED | {"ok", "success", "done"}
    # A status that names a direction reports success only for the action of that direction.
    CLAIMS_DIRECTION = {"granted": "grant", "revoked": "revoke"}

    def _action(self, value: Any) -> str | None:
        return self.ACTIONS.get(value.strip().lower()) if isinstance(value, str) else None

    def normalise_claim(self, fields: dict[str, Any]) -> dict[str, Any]:
        action = self._action(fields.get("action"))
        if action is None:
            raise OutcomeError(f"an access claim's action must be a grant or a revoke, not {fields.get('action')!r}")
        permission = fields.get("permission")
        if not isinstance(permission, str) or not permission:
            raise OutcomeError("an access claim needs the permission as non-empty text")
        _text(fields, "resource", "status")
        out = {"action": action, "permission": permission, "resource": fields.get("resource")}
        if "status" in fields:
            out["status"] = fields["status"]  # as the run stated it, including null
        return out

    def partial_claim(self, fields: dict[str, Any]) -> dict[str, Any]:
        _text(fields, "action", "permission", "resource", "status")
        return {k: fields[k] for k in sorted(self.FIELDS) if k in fields}

    def check_values(self, values: dict[str, Any]) -> None:
        _text(values, "action", "permission", "resource", "status")

    def state_key(self, values: dict[str, Any]) -> tuple:
        # An empty resource names nothing, the same as no resource: the two are one state, not a tie.
        return (self._action(values.get("action")) or values.get("action"), values.get("permission"),
                values.get("resource") or None, values.get("status"))

    @staticmethod
    def _order(o: Observation, state: Observation) -> str:
        """Where ``o`` stands to ``state`` in the source's own chronology: later, earlier or unknown.

        Only the source's time, and at equal times its sequence numbers when both records carry
        one, say anything about order. Export and record ids order output and nothing else.
        """
        if o.observed_at != state.observed_at:
            return "later" if o.observed_at > state.observed_at else "earlier"
        if o.source_seq is None or state.source_seq is None or o.source_seq == state.source_seq:
            return "unknown"
        return "later" if o.source_seq > state.source_seq else "earlier"

    def compare(self, claim: Claim, state: Observation, bound: list[Observation],
                related: list[Observation]) -> Comparison:
        a, v = claim.asserted, state.values
        action = self._action(v.get("action"))
        status = str(v.get("status") or "")
        observed = {"action": action or v.get("action"), "permission": v.get("permission"),
                    "resource": v.get("resource"), "status": v.get("status"), "principal": state.object_ref,
                    "records_for_reference": len(bound)}
        limits: list[str] = []
        # What the run itself said about the outcome. A status it states that is not a report of
        # success is kept as stated and judged as no claim of an applied change, whatever was observed.
        stated = "status" in a
        claimed = a.get("status")
        word = claimed.strip().lower() if isinstance(claimed, str) else None
        if stated and word in self.CLAIMS_DIRECTION and self.CLAIMS_DIRECTION[word] != a["action"]:
            limits.append(f"the run states action {a['action']!r} with status {claimed!r} for this change; the two"
                          " point in opposite directions, so what the run claims is not established")
            return Comparison(UNKNOWN, "claim_status_conflicts_with_action", observed, [], limits)
        if stated and word not in self.CLAIMS_APPLIED and word not in self.CLAIMS_DIRECTION:
            limits.append(f"the run states status {claimed!r} for this change, which is not a report that it was"
                          " applied; the finding does not treat the run as claiming an applied change")
            return Comparison(UNKNOWN, "claim_not_an_applied_change", observed, [], limits)
        if not stated:
            limits.append("the claim carries no status from the run; it is read as the run reporting the change,"
                          " not as a stated success")
        said = claimed if stated else "not stated"
        # Everything the bound entry does say is compared first. A stated failure or a field that
        # differs is decisive whatever else the entry leaves out; a field it leaves out only ever
        # makes the finding unknown when nothing it states contradicts the claim.
        has_permission = isinstance(v.get("permission"), str) and bool(v["permission"])
        if action is None:
            limits.append(f"observed action {v.get('action')!r} is neither a grant nor a revoke")
        if not has_permission:
            limits.append("the bound entry names no permission, so what was changed is not compared")
        contra = []
        if action is not None and action != a["action"]:
            contra.append({"field": "action", "claimed": a["action"], "observed": action, "sources": [_cite(state)]})
        if has_permission and v["permission"] != a["permission"]:
            contra.append({"field": "permission", "claimed": a["permission"], "observed": v["permission"],
                           "sources": [_cite(state)]})
        # Empty text names no resource: it is absent, on either side, never a value that differs.
        said_resource, seen_resource = a.get("resource") or None, v.get("resource") or None
        if said_resource is not None and seen_resource is not None:
            if seen_resource != said_resource:
                contra.append({"field": "resource", "claimed": said_resource, "observed": seen_resource,
                               "sources": [_cite(state)]})
        elif said_resource is not None or seen_resource is not None:
            limits.append("the resource is named on only one side, so it is not compared")
        # Other entries for the same principal, permission and resource that show the opposite change
        # applied: later state, not this change. Each one the finding speaks of is cited.
        cited: list[Observation] = []
        if action is not None and has_permission:
            opposite = [o for o in related
                        if o.values.get("permission") == v["permission"]
                        and (o.values.get("resource") or None) == seen_resource
                        and self._action(o.values.get("action")) not in (None, action)
                        and str(o.values.get("status") or "") in self.APPLIED]
            later = [o for o in opposite if self._order(o, state) == "later"]
            tied = [o for o in opposite if self._order(o, state) == "unknown"]
            if later:
                last = max(later, key=lambda o: (o.observed_at, -1 if o.source_seq is None else o.source_seq,
                                                 o.export_id, o.record_id))
                limits.append(f"a later entry {last.ref} (export {last.export_id}, record {last.record_id}, observed"
                              f" {last.observed_at}) shows the opposite change applied; that is later state and"
                              " neither confirms nor disproves this change")
                cited.append(last)
            for o in sorted(tied, key=lambda o: (o.export_id, o.record_id)):
                limits.append(f"entry {o.ref} (export {o.export_id}, record {o.record_id}) shows the opposite change"
                              " applied at the same recorded time, and the source gives no sequence for the two;"
                              " which came first is not established")
                cited.append(o)
        if status in self.FAILED:
            contra.append({"field": "status", "claimed": said, "observed": status, "sources": [_cite(state)]})
            return Comparison(CONTRADICTED, "observed_failure", observed, contra, limits, cited)
        if contra:
            return Comparison(CONTRADICTED, "field_mismatch", observed, contra, limits, cited)
        if action is None:
            return Comparison(UNKNOWN, "observed_action_unrecognised", observed, [], limits, cited)
        if not has_permission:
            return Comparison(UNKNOWN, "permission_absent", observed, [], limits, cited)
        if status in self.PENDING:
            limits.append("not applied at the cutoff: the change is requested, neither applied nor refused")
            return Comparison(PENDING, "observed_pending", observed, [], limits, cited)
        if status in self.APPLIED:
            limits.append("the entry shows the change applied at that time; whether the principal holds the"
                          " permission now is not established by it")
            return Comparison(CONFIRMED, "change_observed", observed, [], limits, cited)
        limits.append(f"observed status {status!r} is not one this comparator interprets")
        return Comparison(UNKNOWN, "observed_status_unrecognised", observed, [], limits, cited)


class ApiCallComparator:
    """Cloud API calls (an AWS call an agent made through a tool): operation, service and outcome.

    The claim is bound by the request id the cloud provider returned to the agent's tool
    (``ResponseMetadata.RequestId`` in an AWS SDK answer); the observation is the provider's
    own audit record of that request (a CloudTrail event). The record says whether the
    provider accepted the call or answered with an error. It does not say what the call
    changed, so a confirmed call is never read as a confirmed effect.
    """

    name = "api_call/0.1"
    REQUIRED = ("operation",)
    CONTEXT = frozenset({"service"})  # the endpoint a tool calls is often implied, not in its result
    FIELDS = frozenset({"operation", "service", "outcome"})
    REQUIRES_OBJECT = False
    SUCCEEDED = {"succeeded", "success", "ok", "completed", "done"}
    FAILED = {"failed", "failure", "error", "denied", "rejected"}

    def _outcome(self, value: Any) -> str | None:
        word = value.strip().lower() if isinstance(value, str) else None
        if word in self.SUCCEEDED:
            return "succeeded"
        if word in self.FAILED:
            return "failed"
        return None

    def normalise_claim(self, fields: dict[str, Any]) -> dict[str, Any]:
        op = fields.get("operation")
        if not isinstance(op, str) or not op.strip():
            raise OutcomeError("an API call claim needs the operation as non-empty text")
        _text(fields, "service", "outcome")
        out = {"operation": op.strip(), "service": fields.get("service")}
        if "outcome" in fields:
            out["outcome"] = fields["outcome"]  # as the run stated it, including null
        return out

    def partial_claim(self, fields: dict[str, Any]) -> dict[str, Any]:
        _text(fields, "operation", "service", "outcome")
        return {k: fields[k] for k in sorted(self.FIELDS) if k in fields}

    def check_values(self, values: dict[str, Any]) -> None:
        _text(values, "service", "operation", "error_code", "error_in", "principal", "region")
        for k in ("read_only", "error_unclassified"):
            if values.get(k) is not None and not isinstance(values[k], bool):
                raise OutcomeError(f"{k} must be true or false")

    def state_key(self, values: dict[str, Any]) -> tuple:
        return (values.get("service"), values.get("operation"), values.get("error_code") or None,
                values.get("error_unclassified") is True)

    def compare(self, claim: Claim, state: Observation, bound: list[Observation],
                related: list[Observation]) -> Comparison:
        a, v = claim.asserted, state.values
        error = v.get("error_code") or None
        unclassified = error is None and v.get("error_unclassified") is True
        observed = {"service": v.get("service"), "operation": v.get("operation"), "error_code": error,
                    **({"error_unclassified": True} if unclassified else {}),
                    "principal": v.get("principal"), "region": v.get("region"), "read_only": v.get("read_only"),
                    "records_for_reference": len(bound)}
        limits: list[str] = []
        stated = "outcome" in a
        outcome = self._outcome(a.get("outcome"))
        if stated and outcome is None:
            limits.append(f"the run states outcome {a.get('outcome')!r}, which is neither a success nor a failure;"
                          " only the call itself is compared")
        contra = []
        if not isinstance(v.get("operation"), str) or not v["operation"]:
            limits.append("the bound record names no operation, so which call it records is not compared")
        elif v["operation"] != a["operation"]:
            contra.append({"field": "operation", "claimed": a["operation"], "observed": v["operation"],
                           "sources": [_cite(state)]})
        if a.get("service") and v.get("service"):
            if v["service"] != a["service"]:
                contra.append({"field": "service", "claimed": a["service"], "observed": v["service"],
                               "sources": [_cite(state)]})
        elif a.get("service") or v.get("service"):
            limits.append("the service is named on only one side, so it is not compared")
        repeats = sum(1 for o in bound if self.state_key(o.values) == self.state_key(v))
        if repeats > 1:
            limits.append(f"the provider recorded this request {repeats} times with the same result;"
                          " counted as one call")
        if contra:
            return Comparison(CONTRADICTED, "field_mismatch", observed, contra, limits)
        if not isinstance(v.get("operation"), str) or not v["operation"]:
            return Comparison(UNKNOWN, "operation_absent", observed, [], limits)
        if error:
            if outcome == "succeeded":
                return Comparison(CONTRADICTED, "observed_error", observed,
                                  [{"field": "outcome", "claimed": a.get("outcome"), "observed": f"error {error}",
                                    "sources": [_cite(state)]}], limits)
            limits.append(f"the provider answered the call with error {error}; nothing it would have changed is"
                          " established")
            if outcome == "failed":
                return Comparison(CONFIRMED, "observed_error_as_claimed", observed, [], limits)
            return Comparison(CONFIRMED, "call_observed", observed, [], limits)
        if unclassified:
            # The record indicates an error it does not name in a form this rule reads. It is neither
            # read as accepted nor as the failure a run may have claimed.
            limits.append("the provider's record indicates an error that could not be classified, so whether the"
                          " call was accepted is not established")
            if outcome is not None:
                return Comparison(UNKNOWN, "error_unclassified", observed, [], limits)
            return Comparison(CONFIRMED, "call_observed", observed, [], limits)
        if outcome == "failed":
            return Comparison(CONTRADICTED, "observed_without_error", observed,
                              [{"field": "outcome", "claimed": a.get("outcome"), "observed": "no error recorded",
                                "sources": [_cite(state)]}], limits)
        limits.append("the provider recorded the call without an error; what the call changed is not verified by"
                      " this record")
        if outcome == "succeeded":
            return Comparison(CONFIRMED, "observed_success", observed, [], limits)
        return Comparison(CONFIRMED, "call_observed", observed, [], limits)


COMPARATORS: dict[str, Comparator] = {
    "money.refund": MoneyComparator(),
    "record.update": RecordComparator(),
    "message.send": MessageComparator(),
    "access.change": AccessComparator(),
    "cloud.api_call": ApiCallComparator(),
}


def comparator_for(family: str, name: str | None = None) -> Comparator:
    """The comparator for a family: the current one, or the released one called ``name``.

    A name is given only to recompute a finding that states it. New findings use the current rules.
    """
    try:
        current = COMPARATORS[family]
    except KeyError:
        raise OutcomeError(f"no comparator for family {family!r}; known: {', '.join(sorted(COMPARATORS))}") from None
    if name is None or name == current.name:
        return current
    from .historical import HISTORICAL

    try:
        return HISTORICAL[(family, name)]
    except (KeyError, TypeError):
        raise OutcomeError(f"comparator {name!r} for family {family!r} is not one this version implements;"
                           f" current: {current.name}") from None


def is_superseded(family: str, name: str) -> bool:
    current = COMPARATORS.get(family)
    return current is not None and name != current.name
