"""Data model for reconciling agent claims with independent observations.

Three inputs, kept separate on purpose:

* A **claim** is what a recorded run says an agent did: one event in a run,
  with the fields the case file points at. Its evidence class comes from
  verifying the run, never from the claim itself.
* An **observation** is one record in a separately authored export from a
  system of record, read at a stated cutoff. Exports are unsigned
  independent evidence unless something else proves otherwise; this module
  never upgrades them.
* A **binding** is an explicit, recomputable link from the claim's own
  reference to one reference in the observed system, scoped to a tenant
  and an account. The matcher never joins by amount, time or similarity.

The output is a **finding**: a status, the reason, cited sources, any
contradictions and the limitations a reviewer has to keep in mind.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

SCHEMA = "kizari.finding/0.1"
RULE_VERSION = "reconcile/0.1"

# Evidence classes. The claim's class is set by run verification.
EVIDENCE_SIGNED = "signed"
EVIDENCE_UNSIGNED_RUN = "unsigned_third_party"
EVIDENCE_UNVERIFIED = "unverified"
EVIDENCE_INDEPENDENT = "unsigned_independent"

# Finding statuses. "unknown" means the evidence does not decide the claim
# either way; it is never a negative finding.
CONFIRMED = "confirmed"
CONTRADICTED = "contradicted"
PENDING = "pending"
UNKNOWN = "unknown"
UNRESOLVED = "unresolved"
STATUSES = (CONFIRMED, CONTRADICTED, PENDING, UNKNOWN, UNRESOLVED)
MAPPINGS = ("same_system", "cross_system")


class OutcomeError(ValueError):
    """A case, export or binding is malformed (not a finding)."""


@dataclass(frozen=True)
class Claim:
    family: str
    tenant: str
    account: str
    run_id: str
    event_seq: int
    event_hash: str
    evidence: str
    source_ref: str | None
    object_ref: str | None
    asserted: dict[str, Any]
    # Where each asserted value came from: {"from": "event", "path": ...} for a value read from the cited
    # event (its evidence is the run's), or {"from": "case_file"} for context the case file supplies.
    provenance: dict[str, dict[str, Any]] = field(default_factory=dict)
    missing: tuple[str, ...] = ()  # required fields the cited event does not contain

    def ref(self) -> dict[str, Any]:
        return {"run_id": self.run_id, "event_seq": self.event_seq, "event_hash": self.event_hash,
                "evidence": self.evidence}


@dataclass(frozen=True)
class Observation:
    export_id: str
    record_id: str
    ref: str | None
    object_ref: str | None
    observed_at: str
    source_seq: int | None
    values: dict[str, Any]
    tenant: str
    account: str

    def sort_key(self) -> tuple:
        seq = self.source_seq if self.source_seq is not None else -1
        return (self.observed_at, seq, self.export_id, self.record_id)

    def cite(self) -> dict[str, Any]:
        return {"export_id": self.export_id, "record_id": self.record_id, "observed_at": self.observed_at}


@dataclass(frozen=True)
class Export:
    export_id: str
    source: str
    version: str
    tenant: str
    account: str
    exported_at: str
    synthetic: bool
    sha256: str
    records: tuple[Observation, ...]
    excluded_records: int = 0       # records naming another tenant or account, dropped unread at load
    invalid_scope_records: int = 0  # records with an explicitly empty or non-string tenant or account

    def describe(self) -> dict[str, Any]:
        return {"export_id": self.export_id, "source": self.source, "version": self.version,
                "exported_at": self.exported_at, "sha256": self.sha256, "synthetic": self.synthetic,
                "evidence": EVIDENCE_INDEPENDENT}


@dataclass(frozen=True)
class Binding:
    tenant: str
    account: str
    claim_ref: str | None
    observation_refs: tuple[str, ...]  # exactly one is usable; zero or several never resolve silently
    basis: Any = ""  # non-blank text when mapping is cross_system; other values never pass
    malformed: int = 0  # entries that were not non-empty strings; any makes the binding unresolved
    # "same_system": the observed reference is the claim's own id in the same id space (the default).
    # "cross_system": the claim's id maps to a different id in another system; needs a stated basis.
    mapping: str = "same_system"


    def describe(self) -> dict[str, Any]:
        return {"tenant": self.tenant, "account": self.account, "claim_ref": self.claim_ref,
                "observation_refs": sorted(self.observation_refs), "basis": self.basis, "mapping": self.mapping,
                **({"malformed_refs": self.malformed} if self.malformed else {})}


@dataclass
class Finding:
    family: str
    comparator: str
    claim: Claim
    binding: Binding
    cutoff: str
    status: str = UNKNOWN
    reason: str = ""
    observed: dict[str, Any] | None = None
    sources: list[dict[str, Any]] = field(default_factory=list)
    exports: list[dict[str, Any]] = field(default_factory=list)
    contradictions: list[dict[str, Any]] = field(default_factory=list)
    limitations: list[str] = field(default_factory=list)
    case: str = ""
    synthetic: bool = False  # set by the case file for synthetic claims or exports

    def as_dict(self) -> dict[str, Any]:
        synthetic = self.synthetic or any(e.get("synthetic") for e in self.exports)
        return {
            "schema": SCHEMA,
            "rule_version": RULE_VERSION,
            "case": self.case,
            "family": self.family,
            "comparator": self.comparator,
            "status": self.status,
            "reason": self.reason,
            "cutoff": self.cutoff,
            "claim": {**self.claim.ref(), "tenant": self.claim.tenant, "account": self.claim.account,
                      "source_ref": self.claim.source_ref, "object_ref": self.claim.object_ref,
                      "asserted": self.claim.asserted, "provenance": self.claim.provenance,
                      "missing": list(self.claim.missing)},
            "binding": self.binding.describe(),
            "observed": self.observed,
            "sources": self.sources,
            "exports": self.exports,
            "contradictions": self.contradictions,
            "limitations": self.limitations,
            "labels": {"claim": self.claim.evidence, "observations": EVIDENCE_INDEPENDENT,
                       "synthetic_inputs": synthetic},
        }
