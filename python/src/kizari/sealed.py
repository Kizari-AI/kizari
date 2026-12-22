"""Exhibits and findings sealed inside an evidence bundle (bundle format 0.2).

Format 0.1 bundles hold runs only. Format 0.2 adds two things a reviewer
needs to repeat an investigation without the vendor's help:

* **Exhibits**: imported evidence kept byte for byte, for example a
  processor export or a CRM revision history. Each is stored under
  ``exhibits/<sha256 hex>`` and described in ``manifest.exhibits`` with the
  time it was first sealed. When an exhibit was already sealed in an
  earlier bundle, the new bundle carries that first time and names the
  earlier bundle, so a later re-export cannot quietly restart the clock.
* **Findings**: the machine-readable result of a rule (reconciliation,
  authority, policy citation) together with the exact input it was computed from. Each is
  stored as ``findings/<finding_id>.json``. The input refers to runs and
  exhibits in the same bundle only, so the verifier recomputes every
  finding from the bundle and fails the bundle when the sealed result
  differs from the recomputed one.

A finding never reaches outside the bundle: no file paths, no keys, no
network. Its claim evidence class comes from verifying the bundled run.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Callable, Mapping

from .canonical import canonical_bytes, sha256_hex

KIND_RECONCILE = "reconcile"
KIND_AUTHORITY = "authority"
KIND_POLICY = "policy"
KIND_GRANT = "grant"      # calls of a run checked against standing grants of authority (rule authority/0.2)
KINDS = (KIND_RECONCILE, KIND_AUTHORITY, KIND_POLICY, KIND_GRANT)

EXHIBIT_KIND_EXPORT = "export"
EXHIBIT_KIND_POLICY = "policy-history"   # an exported policy history (kizari.policy), cited by a policy finding
EXHIBIT_KIND_GRANT = "grant-history"     # an exported grant history (kizari.grant), cited by a grant finding
EXHIBIT_KIND_VENDOR_LOG = "vendor-log"  # a model vendor's compliance API answers (kizari.vendorlog); not cited by findings yet

ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
EXHIBIT_PATH_RE = re.compile(r"^exhibits/([0-9a-f]{64})\Z")
FINDING_PATH_RE = re.compile(r"^findings/([A-Za-z0-9][A-Za-z0-9._-]{0,127})\.json\Z")


class SealError(ValueError):
    """A finding or exhibit cannot be sealed or recomputed."""

    code = "finding_not_recomputable"


class AmbiguousError(SealError):
    """An exhibit cannot be read one unambiguous way (repeated JSON keys, invalid JSON)."""

    code = "exhibit_ambiguous"


class ScopeError(SealError):
    """An exhibit holds data outside the scope of the finding that cites it."""

    code = "exhibit_out_of_scope"


@dataclass
class Exhibit:
    """Imported evidence to seal, byte for byte."""

    exhibit_id: str
    data: bytes
    kind: str = EXHIBIT_KIND_EXPORT
    media_type: str = "application/json"
    description: str = ""


@dataclass
class FindingSpec:
    """A finding to compute and seal. ``input`` refers to bundled runs and exhibits by id."""

    finding_id: str
    kind: str
    input: Mapping[str, Any]


@dataclass
class RunView:
    """What a finding may read from one bundled run."""

    events: list[Mapping[str, Any]]
    blobs: Mapping[str, bytes]
    evidence: str  # signed, unsigned_third_party or unverified, from verifying the run in this bundle


@dataclass
class Computed:
    kind: str
    rule_version: str
    run_id: str
    status: str
    exhibits: list[str]
    result: dict[str, Any]


def check_id(value: Any, what: str) -> str:
    if not isinstance(value, str) or not ID_RE.match(value):
        raise SealError(f"{what} {value!r} must be 1 to 128 letters, digits, '.', '_' or '-'")
    return value


def worst_authority_status(checks: list[Mapping[str, Any]]) -> str:
    statuses = {c.get("status") for c in checks}
    for s in ("not_authorized", "unknown"):
        if s in statuses:
            return s
    return "authorized" if checks else "no_actions"


def compute(spec: FindingSpec, runs: Mapping[str, RunView], exhibits: Mapping[str, bytes],
            comparator: str | None = None) -> Computed:
    """Compute one finding from bundled runs and exhibits only. Raises SealError.

    ``comparator`` is given only by the verifier: the comparator a sealed reconcile finding states,
    so a finding made under released rules is recomputed under those same rules."""
    check_id(spec.finding_id, "finding_id")
    inp = spec.input
    if not isinstance(inp, Mapping):
        raise SealError(f"finding {spec.finding_id}: input must be an object")
    run_id = inp.get("run_id")
    if not isinstance(run_id, str) or run_id not in runs:
        raise SealError(f"finding {spec.finding_id}: run {run_id!r} is not in this bundle")
    run = runs[run_id]
    if spec.kind == KIND_RECONCILE:
        return _reconcile(spec, inp, run_id, run, exhibits, comparator)
    if spec.kind == KIND_AUTHORITY:
        return _authority(spec, inp, run_id, run)
    if spec.kind == KIND_POLICY:
        return _policy(spec, inp, run_id, run, exhibits)
    if spec.kind == KIND_GRANT:
        return _grants(spec, inp, run_id, run, exhibits)
    raise SealError(f"finding {spec.finding_id}: unknown kind {spec.kind!r}")


def _reconcile(spec: FindingSpec, inp: Mapping[str, Any], run_id: str, run: RunView,
               exhibits: Mapping[str, bytes], comparator: str | None = None) -> Computed:
    from .outcomes import OutcomeError
    from .outcomes.case import (claim_from_run, export_from_bytes, export_json_problem, export_scope_problem,
                                reconcile_case)
    from .outcomes.model import RULE_VERSION

    allowed = {"run_id", "family", "case", "claim", "binding", "exhibits", "cutoff", "synthetic"}
    extra = sorted(set(inp) - allowed)
    if extra:
        raise SealError(f"finding {spec.finding_id}: unexpected input fields {extra}")
    ids = inp.get("exhibits")
    if not isinstance(ids, list) or not all(isinstance(i, str) for i in ids):
        raise SealError(f"finding {spec.finding_id}: exhibits must be a list of exhibit ids")
    missing = [i for i in ids if i not in exhibits]
    if missing:
        raise SealError(f"finding {spec.finding_id}: exhibits not in this bundle: {', '.join(missing)}")
    claim_spec = inp.get("claim")
    if not isinstance(claim_spec, Mapping) or set(claim_spec) - {"event_seq", "tenant", "account", "fields"}:
        raise SealError(f"finding {spec.finding_id}: claim takes event_seq, tenant, account and fields only")
    family = inp.get("family")
    tenant, account = claim_spec.get("tenant"), claim_spec.get("account")
    if not (isinstance(tenant, str) and tenant and isinstance(account, str) and account):
        raise SealError(f"finding {spec.finding_id}: claim tenant and account must be non-empty strings")
    for i in ids:
        problem = export_json_problem(exhibits[i])
        if problem:
            raise AmbiguousError(f"finding {spec.finding_id}: exhibit {i} cannot be sealed: {problem}."
                                 " A bundle keeps every byte, so content the matcher did not read would still"
                                 " reach the reviewer.")
        problem = export_scope_problem(exhibits[i], tenant, account)
        if problem:
            raise ScopeError(f"finding {spec.finding_id}: exhibit {i} cannot be sealed for this claim because"
                             f" {problem}. A bundle carries the export's bytes, so out-of-scope records would"
                             " reach the reviewer. Seal an export scoped to the claim's tenant and account.")
    try:
        claim = claim_from_run(dict(claim_spec), family, list(run.events), run.blobs, run.evidence, comparator)
        exports = [export_from_bytes(exhibits[i], i, family, claim.tenant, claim.account, comparator) for i in ids]
        f = reconcile_case(dict(inp), claim, exports, default_case=spec.finding_id, comparator=comparator)
    except (OutcomeError, KeyError, TypeError, ValueError) as e:
        raise SealError(f"finding {spec.finding_id}: {e}") from None
    return Computed(KIND_RECONCILE, RULE_VERSION, run_id, f.status, list(ids), _plain(f.as_dict()))


def _authority(spec: FindingSpec, inp: Mapping[str, Any], run_id: str, run: RunView) -> Computed:
    from .authority import RULE_VERSION, AuthorityError, check_authority

    extra = sorted(set(inp) - {"run_id", "spec"})
    if extra:
        raise SealError(f"finding {spec.finding_id}: unexpected input fields {extra}")
    if run.evidence == "unverified":
        raise SealError(f"finding {spec.finding_id}: run {run_id} does not verify; authority not checked")
    # An authority check reads every event: a payload that is withheld or missing could hold an
    # approval or an action, so the check is refused, not made over what is left.
    absent = sum(1 for e in run.events if e.get("payload_hash") not in run.blobs)
    if absent:
        raise SealError(f"finding {spec.finding_id}: {absent} payload(s) of run {run_id} are withheld or missing;"
                        " an authority check needs every payload of the run")
    try:
        rep = check_authority(list(run.events), run.blobs, inp.get("spec"))
    except (AuthorityError, KeyError, TypeError, ValueError) as e:
        raise SealError(f"finding {spec.finding_id}: {e}") from None
    result = {"run_id": run_id, "evidence": run.evidence, **rep.as_dict()}
    result = _plain(result)
    return Computed(KIND_AUTHORITY, RULE_VERSION, run_id, worst_authority_status(result["checks"]), [], result)


def _policy(spec: FindingSpec, inp: Mapping[str, Any], run_id: str, run: RunView,
            exhibits: Mapping[str, bytes]) -> Computed:
    """Which version of a policy was in force when a recorded event happened.

    The policy history is an exhibit of the bundle, so the reviewer holds the organisation's own
    words and recomputes the chain. The finding says which version had taken effect by the time
    the event records. It does not say the agent was given the policy or followed it, and it
    does not check the history's anchors: that needs a choice of timestamp roots, which a sealed
    result must not depend on (``kizari policy verify`` on the exhibit file checks them).
    """
    from .outcomes import OutcomeError
    from .outcomes.case import export_json_problem, strict_json, utc
    from .policy import CITATION_RULE_VERSION, PolicyError, check_history, parse_content

    fid = spec.finding_id
    extra = sorted(set(inp) - {"run_id", "event_seq", "exhibit"})
    if extra:
        raise SealError(f"finding {fid}: unexpected input fields {extra}")
    xid, seq = inp.get("exhibit"), inp.get("event_seq")
    if not isinstance(xid, str) or xid not in exhibits:
        raise SealError(f"finding {fid}: the policy history {xid!r} is not an exhibit of this bundle")
    if type(seq) is not int or seq < 0:
        raise SealError(f"finding {fid}: event_seq must be the number of an event of the run")
    if run.evidence == "unverified":
        raise SealError(f"finding {fid}: run {run_id} does not verify, so the time of its event cannot be used")
    event = next((e for e in run.events if type(e.get("seq")) is int and e["seq"] == seq), None)
    if event is None:
        raise SealError(f"finding {fid}: run {run_id} has no event {seq}")
    problem = export_json_problem(exhibits[xid])
    if problem:
        raise AmbiguousError(f"finding {fid}: exhibit {xid} cannot be read one way: {problem}")
    doc = strict_json(exhibits[xid])
    try:
        if not isinstance(doc, Mapping):
            raise PolicyError("not a policy history")
        chain = {k: v for k, v in doc.items() if k != "anchors"}
        res = check_history(chain)
    except PolicyError as e:
        raise SealError(f"finding {fid}: exhibit {xid}: {e}") from None
    if not res.ok:
        first = res.problems[0]
        raise SealError(f"finding {fid}: the policy history in exhibit {xid} does not check out:"
                        f" {first['problem']} ({first['detail']})")
    try:
        when = utc(event.get("ts"))
        current = None
        for v in doc["versions"]:
            if utc(v["effective_from"]) <= when:
                current = v
    except OutcomeError as e:
        raise SealError(f"finding {fid}: {e}") from None
    if current is None:
        status = "not_yet_in_force"
    elif current["state"] == "retired":
        status = "retired"
    else:
        status = "in_force"
    version = None
    if current is not None:
        version = {"version": current["version"], "hash": current["hash"], "content_hash": current["content_hash"],
                   "state": current["state"], "effective_from": current["effective_from"],
                   "created_at": current["created_at"], "title": parse_content(current["content"]).title}
    result = {"run_id": run_id, "evidence": run.evidence, "rule_version": CITATION_RULE_VERSION,
              "event": {"seq": seq, "event_id": event.get("event_id"), "type": event.get("type"),
                        "time": event.get("ts"), "time_source": "recorder"},
              "exhibit": xid,
              "policy": {"tenant_id": doc["tenant_id"], "policy_id": doc["policy_id"], "versions": res.versions,
                         "head": res.head},
              "status": status, "version": version, "anchors": "not_checked"}
    return Computed(KIND_POLICY, CITATION_RULE_VERSION, run_id, status, [xid], _plain(result))


MAX_PRIOR_USES = 10000


def _grant_terms(v: Any) -> dict[str, Any]:
    """One grant version's terms, as the report states them: who gave it to whom, for what, until when."""
    from .grant import utc_text

    lim = v.limits
    # No issuer key is trusted inside a sealed finding (a key in the bundle would vouch for itself), so the
    # issuer is what the exhibit names. A signature present is recorded as present and not checked.
    sig = v.doc.get("sig") if isinstance(v.doc, Mapping) else None
    return {"version": v.version, "hash": v.hash, "state": v.state, "written_at": utc_text(v.written_at),
            "issuer": dict(v.issuer), "issuer_verified": False,
            "issuer_signature": "present_not_checked" if sig else "none",
            "grantee": {"agent": v.grantee_agent, "org": v.grantee_org},
            "delegated_from": v.delegated_from, "tools": list(v.tools), "objects": list(v.objects),
            "limits": {"currency": lim.currency, "per_use_minor": lim.per_use_minor, "total_minor": lim.total_minor,
                       "max_uses": lim.max_uses, "payees": list(lim.payees)},
            "valid_from": utc_text(v.valid_from), "expires_at": utc_text(v.expires_at) if v.expires_at else None}


def _grants(spec: FindingSpec, inp: Mapping[str, Any], run_id: str, run: RunView,
            exhibits: Mapping[str, bytes]) -> Computed:
    """Each tool call of a run checked against the standing grant it cites (rule ``authority/0.2``).

    The grants' histories are exhibits of the bundle, so the reviewer holds the issuer's own record and
    recomputes every hash chain and every verdict. ``prior_uses`` (optional) are uses of the same grants in
    runs that are not in the bundle, as the store that counted them states them: without them a total or
    count limit is counted over this run only, and the result says which. The histories' outside
    timestamps are not checked here (``kizari grant verify`` on the exhibit file checks them).

    No issuer key is used: the issuer is the one the exhibit names, never independently verified here. A
    version whose issuer identity rests on a key (``identity: key``) therefore leaves the calls relying on it
    ``unknown`` (``*_signature_*``), as ``kizari grant check`` does without ``--issuer-key``. Check the
    signatures with ``kizari grant verify --issuer-key`` on the exhibit file.
    """
    from .authority import GRANT_RULE_VERSION, AuthorityError, check_grants
    from .grant import GrantError, check_history, load_versions
    from .outcomes.case import export_json_problem, strict_json

    fid = spec.finding_id
    extra = sorted(set(inp) - {"run_id", "exhibits", "prior_uses"})
    if extra:
        raise SealError(f"finding {fid}: unexpected input fields {extra}")
    ids = inp.get("exhibits")
    if not isinstance(ids, list) or not ids or not all(isinstance(x, str) for x in ids):
        raise SealError(f"finding {fid}: exhibits must list the grant histories it reads")
    if len(set(ids)) != len(ids):
        raise SealError(f"finding {fid}: an exhibit is listed twice")
    prior = inp.get("prior_uses", [])
    if not isinstance(prior, list) or len(prior) > MAX_PRIOR_USES or not all(isinstance(u, Mapping) for u in prior):
        raise SealError(f"finding {fid}: prior_uses must be a list of at most {MAX_PRIOR_USES} uses")
    if any(u.get("run_id") == run_id for u in prior):
        raise SealError(f"finding {fid}: prior_uses must not include uses of run {run_id} itself")
    if run.evidence == "unverified":
        raise SealError(f"finding {fid}: run {run_id} does not verify; grants not checked")
    # Like the in-run authority check: a withheld payload could hold a call or the grant it cites.
    absent = sum(1 for e in run.events if e.get("payload_hash") not in run.blobs)
    if absent:
        raise SealError(f"finding {fid}: {absent} payload(s) of run {run_id} are withheld or missing;"
                        " a grant check needs every payload of the run")
    histories, terms = [], {}
    for xid in ids:
        if xid not in exhibits:
            raise SealError(f"finding {fid}: the grant history {xid!r} is not an exhibit of this bundle")
        problem = export_json_problem(exhibits[xid])
        if problem:
            raise AmbiguousError(f"finding {fid}: exhibit {xid} cannot be read one way: {problem}")
        doc = strict_json(exhibits[xid])
        try:
            if not isinstance(doc, Mapping):
                raise GrantError("not a grant history")
            chain = {k: v for k, v in doc.items() if k != "anchors"}
            h = check_history(load_versions(chain))
        except GrantError as e:
            raise SealError(f"finding {fid}: exhibit {xid}: {e}") from None
        if not h.ok:
            raise SealError(f"finding {fid}: the grant history in exhibit {xid} does not check out: {h.problems[0]}")
        if h.grant_id in terms:
            raise SealError(f"finding {fid}: two exhibits hold grant {h.grant_id}")
        terms[h.grant_id] = {"exhibit": xid, "tenant_id": doc.get("tenant_id"),
                             "versions": [_grant_terms(v) for v in h.versions]}
        histories.append(chain)
    try:
        rep = check_grants([(list(run.events), run.blobs)], histories, prior_uses=prior)
    except (AuthorityError, KeyError, TypeError, ValueError) as e:
        raise SealError(f"finding {fid}: {e}") from None
    out = rep.as_dict()
    for g in out["grants"]:
        if g.get("grant_id") in terms:
            g["terms"] = terms[g["grant_id"]]
    result = _plain({"run_id": run_id, "evidence": run.evidence, **out, "exhibits": list(ids),
                     "prior_uses": {"count": len(prior), "source": "stated by the store that counted them"
                                    if prior else None},
                     "limits_counted_over": "this run and the prior uses given" if prior else "this run only",
                     "anchors": "not_checked",
                     "issuer_identity": "as named in the exhibits; no issuer key or signature was checked"})
    return Computed(KIND_GRANT, GRANT_RULE_VERSION, run_id, worst_authority_status(result["checks"]), list(ids),
                    result)


def _plain(obj: Any) -> Any:
    """JSON round trip, so the sealed result compares equal to what is read back."""
    return json.loads(json.dumps(obj, sort_keys=True))


def finding_document(spec: FindingSpec, c: Computed) -> dict[str, Any]:
    return {"finding_id": spec.finding_id, "kind": c.kind, "rule_version": c.rule_version,
            "input": _plain(dict(spec.input)), "result": c.result}


def finding_entry(spec: FindingSpec, c: Computed, path: str, data: bytes) -> dict[str, Any]:
    return {"finding_id": spec.finding_id, "kind": c.kind, "rule_version": c.rule_version, "path": path,
            "sha256": sha256_hex(data), "run_id": c.run_id, "status": c.status, "exhibits": c.exhibits}


def pack(exhibits: list[Exhibit], findings: list[FindingSpec], runs: Mapping[str, RunView], created_at: str,
         prior: list[tuple[str, Mapping[str, Any]]], files: dict[str, bytes]) -> tuple[list[dict], list[dict]]:
    """Add exhibit and finding files to ``files``; return the manifest entries."""
    first_seen = {h: (raw, origin) for h, (_, raw, origin) in earliest_seals(dict(prior)).items()}
    by_id: dict[str, bytes] = {}
    entries = []
    for x in exhibits:
        check_id(x.exhibit_id, "exhibit_id")
        if x.exhibit_id in by_id:
            if by_id[x.exhibit_id] != x.data:
                raise SealError(f"two different exhibits share the id {x.exhibit_id}")
            continue
        by_id[x.exhibit_id] = x.data
        h = sha256_hex(x.data)
        path = "exhibits/" + h.split(":", 1)[1]
        files[path] = x.data
        at, origin = first_seen.get(h, (created_at, None))
        entries.append({"exhibit_id": x.exhibit_id, "path": path, "sha256": h, "kind": x.kind,
                        "media_type": x.media_type, "description": x.description, "bytes": len(x.data),
                        "first_sealed_at": at, "first_sealed_bundle": origin})
    f_entries = []
    seen: set[str] = set()
    for spec in findings:
        if spec.finding_id in seen:
            raise SealError(f"finding {spec.finding_id} appears twice")
        seen.add(spec.finding_id)
        c = compute(spec, runs, by_id)
        data = canonical_bytes(finding_document(spec, c))
        path = f"findings/{spec.finding_id}.json"
        files[path] = data
        f_entries.append(finding_entry(spec, c, path, data))
    return (sorted(entries, key=lambda e: e["exhibit_id"]), sorted(f_entries, key=lambda e: e["finding_id"]))


@dataclass
class FindingCheck:
    finding_id: str
    kind: str | None
    status: str | None
    sha256: str | None
    ok: bool
    problem: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {"finding_id": self.finding_id, "kind": self.kind, "status": self.status, "sha256": self.sha256,
                "ok": self.ok, "problem": self.problem}


@dataclass
class ExhibitCheck:
    exhibit_id: str
    sha256: str | None
    first_sealed_at: str | None
    first_sealed_bundle: str | None
    history: str = "first"  # first, checked, unchecked or failed

    def as_dict(self) -> dict[str, Any]:
        return {"exhibit_id": self.exhibit_id, "sha256": self.sha256, "first_sealed_at": self.first_sealed_at,
                "first_sealed_bundle": self.first_sealed_bundle, "history": self.history}


@dataclass
class SealCheck:
    exhibits: list[ExhibitCheck] = field(default_factory=list)
    findings: list[FindingCheck] = field(default_factory=list)


def _time(value: Any) -> str | None:
    """A sealing or creation time in one comparable UTC form, or None when it is not a valid time."""
    from .outcomes import OutcomeError
    from .outcomes.case import utc

    try:
        return utc(value)
    except OutcomeError:
        return None


def _canon(value: Any) -> bytes | None:
    try:
        return canonical_bytes(value)
    except (TypeError, ValueError):
        return None


def earliest_seals(prior: Mapping[str, Mapping[str, Any]]) -> dict[str, tuple[str, str, str]]:
    """sha256 -> (utc time, raw time, bundle) of the earliest seal any supplied earlier bundle records."""
    out: dict[str, tuple[str, str, str]] = {}
    for bundle_hash, manifest in prior.items():
        for e in manifest.get("exhibits") or []:
            if not isinstance(e, Mapping) or not isinstance(e.get("sha256"), str):
                continue
            t = _time(e.get("first_sealed_at"))
            origin = e.get("first_sealed_bundle") or bundle_hash
            if t and (e["sha256"] not in out or t < out[e["sha256"]][0]):
                out[e["sha256"]] = (t, e["first_sealed_at"], origin)
    return out


def _sealed_comparator(doc: Mapping[str, Any]) -> tuple[str, str, bool | None] | None:
    """(family, comparator name, superseded) a sealed reconcile finding states, or None when it states none.

    ``superseded`` is None when this verifier has no comparator of that name for the family. The name
    only selects among released rules: the recomputed finding carries the name too, and every byte of
    it is still compared with the sealed one.
    """
    from .outcomes.comparators import OutcomeError, comparator_for, is_superseded

    result, inp = doc.get("result"), doc.get("input")
    if doc.get("kind") != KIND_RECONCILE or not isinstance(result, Mapping) or not isinstance(inp, Mapping):
        return None
    family, name = inp.get("family"), result.get("comparator")
    if not isinstance(family, str) or not isinstance(name, str):
        return None
    try:
        comparator_for(family, name)
    except OutcomeError:
        try:
            comparator_for(family)
        except OutcomeError:
            return None  # unknown family: the recomputation reports it
        return family, name, None
    return family, name, is_superseded(family, name)


def verify_sealed(manifest: Mapping[str, Any], listed: Mapping[str, str], read: Callable[[str], bytes],
                  runs: Mapping[str, RunView], prior: Mapping[str, Mapping[str, Any]] | None,
                  add_issue: Callable[[str, str, str], None]) -> SealCheck:
    """Check manifest.exhibits and manifest.findings of a 0.2 bundle. ``add_issue(severity, code, msg)``.

    ``prior`` maps bundle hashes to the manifests of earlier bundles that have already verified."""
    out = SealCheck()
    created_raw = manifest.get("created_at")
    created_at = _time(created_raw)
    if created_at is None:
        add_issue("error", "bad_manifest", "a format 0.2 bundle needs a valid created_at time")
    earliest = earliest_seals(prior) if prior is not None else {}
    exhibits: dict[str, bytes] = {}
    paths_seen: set[str] = set()
    raw_ex = manifest.get("exhibits")
    if raw_ex is None:
        raw_ex = []
    if not isinstance(raw_ex, list):
        add_issue("error", "bad_manifest", "manifest.exhibits must be a list")
        raw_ex = []
    for e in raw_ex:
        if not isinstance(e, Mapping) or not isinstance(e.get("exhibit_id"), str) or not ID_RE.match(e["exhibit_id"]):
            add_issue("error", "bad_exhibit", "an exhibit entry has no valid exhibit_id")
            continue
        xid, path, h = e["exhibit_id"], e.get("path"), e.get("sha256")
        if xid in exhibits:
            add_issue("error", "bad_exhibit", f"exhibit id {xid} appears twice")
            continue
        m = EXHIBIT_PATH_RE.match(path) if isinstance(path, str) else None
        if not m or h != "sha256:" + m.group(1) or listed.get(path) != h:
            add_issue("error", "bad_exhibit", f"exhibit {xid} is not stored under its listed hash")
            continue
        paths_seen.add(path)
        try:
            data = read(path)
        except Exception:  # reported by the manifest file check
            continue
        if sha256_hex(data) != h:
            continue  # file_mismatch already reported
        exhibits[xid] = data
        at_raw, origin = e.get("first_sealed_at"), e.get("first_sealed_bundle")
        chk = ExhibitCheck(xid, h, at_raw if isinstance(at_raw, str) else None,
                           origin if isinstance(origin, str) else None)
        out.exhibits.append(chk)
        at = _time(at_raw)

        def bad(code: str, msg: str) -> None:
            add_issue("error", code, f"exhibit {xid}: {msg}")
            chk.history = "failed"

        if at is None:
            bad("bad_exhibit", f"first_sealed_at {at_raw!r} is not a valid time with a UTC offset")
            continue
        if created_at and at > created_at:
            bad("seal_time_after_export", f"says it was first sealed at {at_raw}, after this bundle was created"
                                          f" at {created_raw}")
            continue
        if origin is None:
            if created_at and at != created_at:
                bad("seal_time_mismatch", f"says it was first sealed in this bundle, at {at_raw}, but this bundle"
                                          f" was created at {created_raw}")
                continue
        elif not isinstance(origin, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", origin):
            bad("bad_exhibit", "names an invalid first_sealed_bundle")
            continue
        seen = earliest.get(h)
        if seen and seen[0] < at:
            bad("seal_history_mismatch", f"the same bytes were already sealed at {seen[1]} in bundle {seen[2]},"
                                         f" earlier than the {at_raw} this bundle records")
            continue
        if origin is None:
            chk.history = "first"
            continue
        if prior is None or origin not in prior:
            add_issue("warning", "seal_history_unchecked",
                      f"exhibit {xid} was first sealed in bundle {origin}; supply that bundle to check the"
                      " sealing time")
            chk.history = "unchecked"
            continue
        first = [p for p in prior[origin].get("exhibits") or []
                 if isinstance(p, Mapping) and p.get("sha256") == h]
        if not first or _time(first[0].get("first_sealed_at")) != at or first[0].get("first_sealed_bundle") is not None:
            bad("seal_history_mismatch", f"bundle {origin} does not hold these bytes as first sealed at {at_raw}")
            continue
        chk.history = "checked"
    for name in listed:
        if EXHIBIT_PATH_RE.match(name) and name not in paths_seen:
            add_issue("error", "unlisted_exhibit", f"{name} is not described in manifest.exhibits")
    if out.exhibits:
        add_issue("warning", "exhibit_time_exporter_clock",
                  "exhibit sealing times rest on the exporter's clock; external anchors cover the runs only")

    raw_f = manifest.get("findings")
    if raw_f is None:
        raw_f = []
    if not isinstance(raw_f, list):
        add_issue("error", "bad_manifest", "manifest.findings must be a list")
        raw_f = []
    f_paths: set[str] = set()
    for entry in raw_f:
        fid = entry.get("finding_id") if isinstance(entry, Mapping) else None
        if not isinstance(fid, str) or not ID_RE.match(fid):
            add_issue("error", "bad_finding", "a finding entry has no valid finding_id")
            continue
        path = entry.get("path")
        kind, status = entry.get("kind"), entry.get("status")
        chk = FindingCheck(fid, kind if isinstance(kind, str) else None, status if isinstance(status, str) else None,
                           listed.get(path) if isinstance(path, str) else None, ok=False)
        out.findings.append(chk)

        def fail(code: str, msg: str) -> None:
            add_issue("error", code, f"finding {fid}: {msg}")
            chk.problem = chk.problem or code

        if path != f"findings/{fid}.json" or path in f_paths or path not in listed:
            fail("bad_finding", f"path is not findings/{fid}.json or is not listed")
            continue
        f_paths.add(path)
        if entry.get("sha256") != listed[path]:
            fail("bad_finding", "manifest entry and file list disagree on its hash")
            continue
        try:
            raw = read(path)
            doc = json.loads(raw)
        except Exception:
            fail("bad_finding", "file is not readable JSON")
            continue
        if not isinstance(doc, Mapping) or doc.get("finding_id") != fid or not isinstance(doc.get("kind"), str) \
                or doc.get("kind") != kind or doc.get("rule_version") != entry.get("rule_version"):
            fail("bad_finding", "file does not match its manifest entry")
            continue
        sealed_with = _sealed_comparator(doc)
        if sealed_with is not None and sealed_with[2] is None:
            fail("finding_rule_version", f"sealed with comparator {sealed_with[1]!r} for {sealed_with[0]!r}, which"
                                         " this verifier does not implement")
            continue
        try:
            c = compute(FindingSpec(fid, doc["kind"], doc.get("input")), runs, exhibits,
                        sealed_with[1] if sealed_with else None)
        except SealError as e:
            fail(e.code, str(e))
            continue
        except Exception as e:  # a malformed input must fail the bundle, never crash the verifier
            fail("finding_not_recomputable", f"input cannot be evaluated ({type(e).__name__})")
            continue
        run = runs.get(c.run_id)
        if run is not None and run.evidence == "unverified":
            fail("finding_run_failed", f"run {c.run_id} does not verify, so the finding cannot be trusted")
            continue
        if c.rule_version != doc.get("rule_version"):
            fail("finding_rule_version", f"sealed with {doc.get('rule_version')}, this verifier implements"
                                         f" {c.rule_version}")
            continue
        # Compare canonical JSON, not Python equality: true and 1, or 1 and 1.0, are different evidence.
        if raw != canonical_bytes(finding_document(FindingSpec(fid, c.kind, doc.get("input")), c)):
            sealed_result = _canon(doc.get("result"))
            fail("finding_mismatch", "the sealed result differs from the result recomputed from this bundle"
                 if sealed_result != canonical_bytes(c.result) else "the finding file is not in canonical form")
            continue
        summary = {"status": entry.get("status"), "run_id": entry.get("run_id"), "exhibits": entry.get("exhibits")}
        if _canon(summary) != canonical_bytes({"status": c.status, "run_id": c.run_id, "exhibits": c.exhibits}):
            fail("finding_mismatch", "manifest summary (status, run or exhibits) differs from the recomputed finding")
            continue
        chk.ok = True
        chk.status = c.status
        if sealed_with is not None and sealed_with[2]:
            add_issue("warning", "finding_superseded_rules",
                      f"finding {fid}: made and recomputed with comparator {sealed_with[1]}, which later rules"
                      f" for {sealed_with[0]} replace; the current rules may decide the same evidence differently")
    for name in listed:
        if FINDING_PATH_RE.match(name) and name not in f_paths:
            add_issue("error", "unlisted_finding", f"{name} is not described in manifest.findings")
    return out
