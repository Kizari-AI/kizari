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


COMPARATORS: dict[str, Comparator] = {
    "money.refund": MoneyComparator(),
    "record.update": RecordComparator(),
}


def comparator_for(family: str) -> Comparator:
    try:
        return COMPARATORS[family]
    except KeyError:
        raise OutcomeError(f"no comparator for family {family!r}; known: {', '.join(sorted(COMPARATORS))}") from None
