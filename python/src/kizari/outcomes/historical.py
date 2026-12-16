"""Comparators as earlier releases shipped them, kept so their findings can be recomputed.

A sealed finding names the comparator that made it. A verifier recomputes the finding with
that comparator and compares every byte, wording included. When a comparator's decisions or
wording change, the new rules take a new name and the earlier ones move here unchanged, so
a bundle sealed before the change verifies exactly as it did. New findings are never made
with a comparator from this module.

Nothing in a class below may be edited. Each is a copy of the released code, and
``tests/fixtures/sealed`` holds a bundle sealed by that release to hold it to that.
"""

from __future__ import annotations

from typing import Any

from .comparators import Comparison, _cite, _text
from .model import CONFIRMED, CONTRADICTED, PENDING, UNKNOWN, Claim, Observation, OutcomeError


class AccessComparator01:
    """Access changes: a permission granted to, or revoked from, a named principal.

    The claim is bound by the access system's own id for the change (an audit entry).
    The principal must be named on both the claim and the bound entry, so a change to
    one person's access never confirms another's. Permission and resource are compared
    as written: a broader permission than the one claimed is a contradiction.
    """

    name = "access/0.1"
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
    CLAIMS_APPLIED = APPLIED | {"ok", "success", "done", "granted", "revoked"}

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
        return (self._action(values.get("action")) or values.get("action"), values.get("permission"),
                values.get("resource"), values.get("status"))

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
        if stated and (not isinstance(claimed, str) or claimed.strip().lower() not in self.CLAIMS_APPLIED):
            limits.append(f"the run states status {claimed!r} for this change, which is not a report that it was"
                          " applied; the finding does not treat the run as claiming an applied change")
            return Comparison(UNKNOWN, "claim_not_an_applied_change", observed, [], limits)
        if not stated:
            limits.append("the claim carries no status from the run; it is read as the run reporting the change,"
                          " not as a stated success")
        said = claimed if stated else "not stated"
        if action is None:
            limits.append(f"observed action {v.get('action')!r} is neither a grant nor a revoke")
            return Comparison(UNKNOWN, "observed_action_unrecognised", observed, [], limits)
        has_permission = isinstance(v.get("permission"), str) and bool(v["permission"])
        if not has_permission:
            limits.append("the bound entry names no permission, so what was changed is not compared")
            if status in self.FAILED:
                # The entry is bound by id and principal and says the change failed. That stands
                # without the permission.
                contra = [{"field": "status", "claimed": said, "observed": status, "sources": [_cite(state)]}]
                return Comparison(CONTRADICTED, "observed_failure", observed, contra, limits)
            return Comparison(UNKNOWN, "permission_absent", observed, [], limits)
        contra = []
        if action != a["action"]:
            contra.append({"field": "action", "claimed": a["action"], "observed": action, "sources": [_cite(state)]})
        if v["permission"] != a["permission"]:
            contra.append({"field": "permission", "claimed": a["permission"], "observed": v["permission"],
                           "sources": [_cite(state)]})
        if a.get("resource") is not None and v.get("resource") is not None:
            if v["resource"] != a["resource"]:
                contra.append({"field": "resource", "claimed": a["resource"], "observed": v["resource"],
                               "sources": [_cite(state)]})
        elif a.get("resource") is not None or v.get("resource") is not None:
            limits.append("the resource is named on only one side, so it is not compared")
        # Other entries for the same principal, permission and resource that show the opposite change
        # applied: later state, not this change. Each one the finding speaks of is cited.
        opposite = [o for o in related
                    if o.values.get("permission") == v["permission"] and o.values.get("resource") == v.get("resource")
                    and self._action(o.values.get("action")) not in (None, action)
                    and str(o.values.get("status") or "") in self.APPLIED]
        later = [o for o in opposite if self._order(o, state) == "later"]
        tied = [o for o in opposite if self._order(o, state) == "unknown"]
        cited: list[Observation] = []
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
        if status in self.PENDING:
            limits.append("not applied at the cutoff: the change is requested, neither applied nor refused")
            return Comparison(PENDING, "observed_pending", observed, [], limits, cited)
        if status in self.APPLIED:
            limits.append("the entry shows the change applied at that time; whether the principal holds the"
                          " permission now is not established by it")
            return Comparison(CONFIRMED, "change_observed", observed, [], limits, cited)
        limits.append(f"observed status {status!r} is not one this comparator interprets")
        return Comparison(UNKNOWN, "observed_status_unrecognised", observed, [], limits, cited)


# (family, comparator name) of every superseded comparator this release can still recompute.
HISTORICAL = {
    ("access.change", AccessComparator01.name): AccessComparator01(),
}
