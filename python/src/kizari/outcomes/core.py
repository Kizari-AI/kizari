"""The deterministic matcher. It does not know which action family it handles.

Order of checks, each of which can end the finding:

1. The claim's run must verify. An unverified claim is reported as such.
2. The binding must be scoped to the claim's tenant and account, cite the
   claim's own reference and name exactly one observed reference. A
   comparator may add an identity rule for the bound reference
   (``check_binding``), applied before any record is read.
3. Exports for another tenant or account are excluded, and so are records
   inside an export that name another tenant or account. Nothing from
   them is used or shown.
4. Only records bound to the claim, observed at or before the cutoff,
   are used. Records are ordered by source chronology (observed time, then
   the source's own sequence number), never by the order they arrived in.
5. The latest state at the cutoff goes to the family comparator. Two
   different states at the same position in the source's chronology are an
   unresolved tie, not a choice.

The result depends only on the inputs, not on their order.
"""

from __future__ import annotations

from .comparators import Comparator
from .model import (CONTRADICTED, UNKNOWN, UNRESOLVED, Binding, Claim, EVIDENCE_SIGNED, EVIDENCE_UNSIGNED_RUN,
                    Export, Finding, Observation)


def _chron(o: Observation) -> tuple:
    """Position in the source's own chronology (ties share it)."""
    return (o.observed_at, o.source_seq if o.source_seq is not None else -1)


def reconcile(claim: Claim, exports: list[Export] | None, binding: Binding, cutoff: str,
              comparator: Comparator, *, case: str = "") -> Finding:
    f = Finding(claim.family, comparator.name, claim, binding, cutoff, case=case)
    exports = sorted(exports or [], key=lambda e: (e.export_id, e.sha256))

    def end(status: str, reason: str, *limits: str) -> Finding:
        f.status, f.reason = status, reason
        f.limitations.extend(limits)
        return f

    if claim.evidence == EVIDENCE_UNSIGNED_RUN:
        f.limitations.append("the claim comes from an unsigned run: it shows what was recorded, not who recorded it")
    elif claim.evidence != EVIDENCE_SIGNED:
        return end(UNKNOWN, "claim_unverified", "the run holding the claim did not verify, so the claim is not used")

    if claim.missing:
        return end(UNKNOWN, "claim_incomplete",
                   f"the cited event does not contain {', '.join(claim.missing)}; a missing field is not read as a"
                   " null value, so the claim is not compared")

    # 2. binding
    if binding.malformed:
        return end(UNRESOLVED, "binding_malformed",
                   f"the binding has {binding.malformed} observed reference(s) that are not non-empty strings;"
                   " no reference is dropped silently")
    if binding.tenant != claim.tenant or binding.account != claim.account:
        return end(UNKNOWN, "binding_scope_mismatch",
                   "the binding is scoped to a different tenant or account than the claim; no join was made")
    if not claim.source_ref or not binding.claim_ref:
        return end(UNKNOWN, "binding_missing", "the claim has no reference to bind, so no observation can be linked")
    if binding.claim_ref != claim.source_ref:
        return end(UNRESOLVED, "binding_mismatch",
                   f"the binding cites {binding.claim_ref!r} but the claim's reference is {claim.source_ref!r}")
    if any(not isinstance(r, str) or not r for r in binding.observation_refs):
        return end(UNRESOLVED, "binding_malformed",
                   "the binding has an observed reference that is not a non-empty string")
    refs = sorted(set(binding.observation_refs))
    if not refs:
        return end(UNKNOWN, "binding_missing", "the binding names no observed reference")
    if len(refs) > 1:
        return end(UNRESOLVED, "binding_ambiguous",
                   f"the binding names {len(refs)} observed references; one must be chosen with evidence")
    ref = refs[0]
    # Identity of the link, for every family. In one id space the observed reference is the claim's own
    # reference. Linking two different ids is a claim about another system and needs stated evidence; a
    # matching record alone does not establish it.
    if binding.mapping == "cross_system":
        if not isinstance(binding.basis, str) or not binding.basis.strip():
            return end(UNRESOLVED, "cross_system_mapping_without_basis",
                       "a cross-system mapping must state, as non-blank text, the evidence that links the two ids")
    elif ref != claim.source_ref:
        return end(UNRESOLVED, "binding_not_same_id",
                   f"the binding links {claim.source_ref!r} to a different id {ref!r} without declaring a"
                   " cross_system mapping and its basis")
    check = getattr(comparator, "check_binding", None)
    if check is not None:
        verdict = check(claim, binding, ref)
        if verdict is not None:
            return end(verdict.status, verdict.reason, *verdict.limitations)

    # 3. scope
    in_scope = [e for e in exports if e.tenant == claim.tenant and e.account == claim.account]
    excluded = len(exports) - len(in_scope)
    f.exports = [e.describe() for e in in_scope]
    if excluded:
        f.limitations.append(f"{excluded} export(s) for another tenant or account excluded; nothing from them is"
                             " used or shown")
    if not exports:
        return end(UNKNOWN, "missing_export", "no export was supplied; the outcome is unknown, not negative")
    if not in_scope:
        return end(UNKNOWN, "no_export_in_scope",
                   "no export for this tenant and account was supplied; the outcome is unknown, not negative")
    dropped = sum(e.excluded_records for e in in_scope)
    invalid = sum(e.invalid_scope_records for e in exports)
    if invalid:
        f.limitations.append(f"{invalid} record(s) with an explicitly empty or invalid tenant or account excluded;"
                             " scope is inherited from the export header only when it is absent")
    records = [r for e in in_scope for r in e.records]
    scoped = [r for r in records if r.tenant == claim.tenant and r.account == claim.account]
    if len(scoped) < len(records) or dropped:
        f.limitations.append(f"{len(records) - len(scoped) + dropped} record(s) naming another tenant or account"
                             " excluded")

    # 4. bound records at the cutoff
    bound_all = sorted((r for r in scoped if r.ref == ref), key=Observation.sort_key)
    bound = [r for r in bound_all if r.observed_at <= cutoff]
    late = len(bound_all) - len(bound)
    if late:
        f.limitations.append(f"{late} bound record(s) observed after the cutoff {cutoff} not used")
    related = sorted((r for r in scoped if r.ref != ref and claim.object_ref and r.object_ref == claim.object_ref
                      and r.observed_at <= cutoff), key=Observation.sort_key)
    if not bound:
        if related:
            f.limitations.append(f"{len(related)} other record(s) of {claim.object_ref} exist but none is bound to"
                                 " this claim; they neither confirm nor disprove it")
        return end(UNKNOWN, "not_observed_by_cutoff",
                   f"no record bound to {ref!r} was observed by the cutoff; absence in an export is not a failure")

    if getattr(comparator, "REQUIRES_OBJECT", False) and (not claim.object_ref or any(not r.object_ref for r in bound)):
        f.sources = [r.cite() for r in bound]
        return end(UNKNOWN, "object_not_identified",
                   "this comparison needs the object named on both the claim and the bound record; without it a"
                   " write to another object could be mistaken for this one")
    objects = sorted({r.object_ref for r in bound if r.object_ref})
    if len(objects) > 1:
        f.sources = [r.cite() for r in bound]
        return end(UNRESOLVED, "conflicting_objects",
                   f"records bound to {ref!r} name different objects ({', '.join(objects)})")
    if objects and claim.object_ref and objects[0] != claim.object_ref:
        f.sources = [r.cite() for r in bound]
        f.contradictions.append({"field": "object_ref", "claimed": claim.object_ref, "observed": objects[0],
                                 "sources": [r.cite() for r in bound],
                                 "claim_source": {"run_id": claim.run_id, "event_seq": claim.event_seq}})
        return end(CONTRADICTED, "bound_to_other_object",
                   "the bound observation concerns a different object than the claim")

    # 5. latest state at the cutoff
    last_pos = _chron(bound[-1])
    at_last = [r for r in bound if _chron(r) == last_pos]
    states = {comparator.state_key(r.values) for r in at_last}
    f.sources = [r.cite() for r in bound]
    if len(states) > 1:
        return end(UNRESOLVED, "tie_at_cutoff",
                   f"{len(at_last)} records at the same point in the source's chronology disagree; no order is"
                   " assumed")
    cmp = comparator.compare(claim, at_last[0], bound, related)
    f.observed = cmp.observed
    # Records outside the binding that the comparison speaks of are cited too, marked as such.
    known = {(c["export_id"], c["record_id"]) for c in f.sources}
    for o in cmp.also_cited:
        if (o.export_id, o.record_id) not in known:
            known.add((o.export_id, o.record_id))
            f.sources.append({**o.cite(), "role": "related_not_bound"})
    for c in cmp.contradictions:
        f.contradictions.append({**c, "claim_source": {"run_id": claim.run_id, "event_seq": claim.event_seq}})
    return end(cmp.status, cmp.reason, *cmp.limitations)
