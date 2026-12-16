"""Case files: the recomputable input to one reconciliation.

A case file is JSON that names the claim (a run directory, an event seq and
which payload fields hold what), the binding, the exports and the cutoff.
Paths are relative to the case file. Everything a reviewer needs to rerun
the finding offline is in the case file and the files it names.

    {
      "case": "refund-success",
      "family": "money.refund",
      "claim": {
        "run": "../runs/refund-b2210", "key": "../runs/fixture-key.txt", "event_seq": 9,
        "tenant": "tn_demo", "account": "acct_northwind",
        "fields": {"source_ref": "result.refund_id", "object_ref": "result.order_id",
                   "status": "result.status", "amount": "result.amount_usd", "currency": {"const": "USD"}}
      },
      "binding": {"tenant": "tn_demo", "account": "acct_northwind", "claim_ref": "rf-0800",
                  "observation_refs": ["re_800"], "basis": "processor id returned by the refund API"},
      "exports": ["../exports/processor-success.json"],
      "cutoff": "2026-12-02T00:00:00Z"
    }
"""

from __future__ import annotations

import datetime as _dt
import json
import re
from pathlib import Path
from typing import Any

from ..canonical import sha256_hex
from ..crypto import PublicKey
from ..store import DirBlobs, read_events
from ..verify import verify_run
from .comparators import comparator_for
from .core import reconcile
from .model import (MAPPINGS, EVIDENCE_SIGNED, EVIDENCE_UNSIGNED_RUN, EVIDENCE_UNVERIFIED, Binding, Claim, Export, Finding,
                    Observation, OutcomeError)


_TIME = re.compile(r"^(?P<base>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(?P<frac>\d+))?(?P<tz>Z|z|[+-]\d{2}:\d{2})$")


def utc(ts: Any) -> str:
    """Normalise an ISO 8601 time with an explicit offset to one comparable UTC form.

    Fractions of a second are kept exactly, to nanoseconds (9 digits), so a
    time just after a cutoff never rounds onto it. Finer precision is refused.
    """
    if not isinstance(ts, str) or not ts:
        raise OutcomeError(f"time {ts!r} is missing")
    m = _TIME.match(ts.strip())
    if not m:
        raise OutcomeError(f"time {ts!r} is not ISO 8601 with seconds and a UTC offset;"
                           " a cutoff must not depend on local time")
    frac = m.group("frac") or ""
    if len(frac) > 9:
        raise OutcomeError(f"time {ts!r} has more than nanosecond precision, which is not supported")
    tz = "+00:00" if m.group("tz") in ("Z", "z") else m.group("tz")
    try:
        t = _dt.datetime.fromisoformat(m.group("base") + tz)
    except ValueError as e:
        raise OutcomeError(f"time {ts!r} is not a valid date and time") from e
    return t.astimezone(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S") + "." + frac.ljust(9, "0") + "Z"


_MISSING = object()


def _unique_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    seen: dict[str, Any] = {}
    for k, v in pairs:
        if k in seen:
            # The key is not named: it can be a value from another scope.
            raise OutcomeError("a JSON object repeats a key, so different readers could see different content")
        seen[k] = v
    return seen


def _no_constant(name: str) -> Any:
    raise OutcomeError(f"{name} is not valid JSON")


def strict_json(raw: bytes | str) -> Any:
    """Parse an export the one way every reader must agree on: no repeated keys at any depth, no NaN.

    The default decoder keeps the last of two equal keys, while the bundle keeps every byte; a repeated
    key could hide records from the matcher and still hand them to the reviewer."""
    try:
        return json.loads(raw, object_pairs_hook=_unique_keys, parse_constant=_no_constant)
    except OutcomeError:
        raise
    except ValueError as e:
        raise OutcomeError("not valid JSON") from e


def export_json_problem(raw: bytes) -> str | None:
    """Why an export's bytes cannot be read unambiguously, or None."""
    try:
        strict_json(raw)
    except OutcomeError as e:
        return str(e)
    return None


def _get(payload: Any, path: str) -> Any:
    cur = payload
    for part in path.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return _MISSING  # absent, which is different from an explicit null
        cur = cur[part]
    return cur


def load_claim(spec: dict[str, Any], family: str, base: Path) -> Claim:
    run = (base / spec["run"]).resolve()
    events = read_events(run / "events.jsonl" if run.is_dir() else run)
    blobs = DirBlobs((run if run.is_dir() else run.parent) / "blobs")
    keys = [PublicKey.from_text((base / spec["key"]).read_text().strip())] if spec.get("key") else []
    res = verify_run(events, keys=keys, payloads=blobs, require_signatures=bool(keys))
    if not res.ok:
        evidence = EVIDENCE_UNVERIFIED
    else:
        evidence = EVIDENCE_SIGNED if res.signed and keys else EVIDENCE_UNSIGNED_RUN
    return claim_from_run(spec, family, events, blobs, evidence)


def claim_from_run(spec: dict[str, Any], family: str, events: list[dict[str, Any]], blobs: Any,
                   evidence: str, comparator: str | None = None) -> Claim:
    """Build the claim from an already verified run. ``evidence`` is the run's class from that verification.

    ``comparator`` names released rules to use when a sealed finding is recomputed; see ``comparator_for``."""
    for k in ("tenant", "account"):
        if not isinstance(spec.get(k), str) or not spec[k].strip():
            raise OutcomeError(f"claim {k} must be a non-empty string; no export is read without a scope")
    seq = spec["event_seq"]
    if not isinstance(seq, int) or isinstance(seq, bool) or not 0 <= seq < len(events):
        raise OutcomeError(f"claim event_seq {seq!r} is not in the run")
    ev = events[seq]
    if ev["payload_hash"] not in blobs:
        raise OutcomeError(f"the payload of event {seq}, which the claim is read from, is not available"
                           " (withheld or missing); the claim cannot be read")
    payload = json.loads(blobs[ev["payload_hash"]])
    comp = comparator_for(family, comparator)
    values: dict[str, Any] = {}
    provenance: dict[str, dict[str, Any]] = {}
    fields_allowed = getattr(comp, "FIELDS", None)
    allowed = None if fields_allowed is None else set(fields_allowed) | {"source_ref", "object_ref"}
    for name, fspec in (spec.get("fields") or {}).items():
        if isinstance(fspec, dict) and set(fspec) == {"const"}:
            # Only context a comparator allows may come from the case file; the action reference and
            # material assertions must be read from the cited event.
            if name not in comp.CONTEXT:
                raise OutcomeError(f"claim field {name!r} must be read from the cited event, not given as a"
                                   f" constant (case-file context allowed: {sorted(comp.CONTEXT) or 'none'})")
            values[name] = fspec["const"]
            provenance[name] = {"from": "case_file", "evidence": "case_file"}
        elif isinstance(fspec, str) and fspec:
            if allowed is not None and name not in allowed:
                # Not a field this family compares. It is not read from the event at all, so its
                # value (message text, say) cannot reach the finding, complete or not.
                provenance[name] = {"from": "event", "path": fspec, "evidence": evidence, "not_read": True}
                continue
            v = _get(payload, fspec)
            if v is not _MISSING:
                values[name] = v
            provenance[name] = {"from": "event", "path": fspec, "evidence": evidence,
                                **({"absent": True} if v is _MISSING else {})}
        else:
            raise OutcomeError(f"field spec {fspec!r} must be a dotted path or {{\"const\": value}}")
    source_ref, object_ref = values.pop("source_ref", None), values.pop("object_ref", None)
    missing = [k for k in ("source_ref", "object_ref") if provenance.get(k, {}).get("absent")]
    if getattr(comp, "REQUIRES_OBJECT", False) and "object_ref" not in provenance:
        missing.append("object_ref")
    for req in comp.REQUIRED:
        names = req if isinstance(req, tuple) else (req,)
        if not any(n in values for n in names):
            missing.append("|".join(names))
    if not missing:
        asserted = comp.normalise_claim(values)
    else:
        # An incomplete claim keeps what was read, for the missing-field evidence, under the family's
        # own checks where it has them.
        partial = getattr(comp, "partial_claim", None)
        asserted = partial(values) if partial is not None else {k: values.get(k) for k in values}
    from ..events import event_hash

    return Claim(family=family, tenant=spec["tenant"], account=spec["account"], run_id=ev["run_id"],
                 event_seq=seq, event_hash=event_hash(ev), evidence=evidence,
                 source_ref=None if source_ref is None else str(source_ref),
                 object_ref=None if object_ref is None else str(object_ref),
                 asserted=asserted, provenance=dict(sorted(provenance.items())), missing=tuple(missing))


def _scope(rec: dict[str, Any], key: str, header: str) -> str | None:
    """A record's tenant or account: inherited from the header when absent, None when explicitly invalid."""
    if key not in rec:
        return header
    v = rec[key]
    return v if isinstance(v, str) and v else None


def load_export(path: Path, family: str, tenant: str | None = None, account: str | None = None) -> Export:
    """Load one export. With tenant and account given, records for any other scope are dropped before
    their values or times are read, so nothing from them can fail the run or appear in an error."""
    return export_from_bytes(path.read_bytes(), path.name, family, tenant, account)


def export_from_bytes(raw: bytes, name: str, family: str, tenant: str | None = None,
                      account: str | None = None, comparator: str | None = None) -> Export:
    """Same as :func:`load_export`, from the export's exact bytes (``name`` is only used in errors)."""
    try:
        doc = strict_json(raw)
    except OutcomeError as e:
        raise OutcomeError(f"{name}: export is not usable: {e}") from None
    if not isinstance(doc, dict):
        raise OutcomeError(f"{name}: export must be a JSON object")
    head = doc.get("export") or {}
    for k in ("export_id", "source", "tenant", "account", "exported_at"):
        if not head.get(k):
            raise OutcomeError(f"{name}: export header needs {k}")
    meta = dict(export_id=head["export_id"], source=head["source"], version=str(head.get("version") or ""),
                tenant=head["tenant"], account=head["account"], synthetic=bool(head.get("synthetic")),
                sha256=sha256_hex(raw))
    if (tenant is None) != (account is None):
        raise OutcomeError("load_export needs both tenant and account, or neither")
    scoped = tenant is not None
    if scoped and not (isinstance(tenant, str) and tenant and isinstance(account, str) and account):
        raise OutcomeError("export scope must be non-empty strings")
    if scoped and (head["tenant"] != tenant or head["account"] != account):
        # Another tenant's or account's export: nothing in it is parsed or reported.
        return Export(exported_at="", records=(), **meta)
    comp = comparator_for(family, comparator)
    recs = []
    foreign = invalid = 0
    for r in doc.get("records") or []:
        if not isinstance(r, dict):
            raise OutcomeError(f"{name}: a record is not an object")
        rt, ra = _scope(r, "tenant", head["tenant"]), _scope(r, "account", head["account"])
        if rt is None or ra is None:
            invalid += 1
            continue
        if scoped and (rt != tenant or ra != account):
            foreign += 1
            continue
        values = r.get("values") or {}
        if not isinstance(values, dict):
            raise OutcomeError(f"{name} record {r.get('record_id')}: values must be an object")
        try:
            comp.check_values(values)
            observed_at = utc(r.get("observed_at"))
        except OutcomeError as e:
            raise OutcomeError(f"{name} record {r.get('record_id')}: {e}") from None
        recs.append(Observation(
            export_id=head["export_id"], record_id=str(r["record_id"]),
            ref=None if r.get("ref") is None else str(r["ref"]),
            object_ref=None if r.get("object_ref") is None else str(r["object_ref"]),
            observed_at=observed_at, source_seq=r.get("source_seq"), values=dict(values), tenant=rt, account=ra))
    return Export(exported_at=utc(head["exported_at"]), records=tuple(recs), excluded_records=foreign,
                  invalid_scope_records=invalid, **meta)


def export_scope_problem(raw: bytes, tenant: str, account: str) -> str | None:
    """Why an export cannot be handed to a reviewer of this tenant and account, or None.

    Reconciliation drops foreign records before reading them, but a bundle carries the export's bytes.
    So an export sealed for one scope must hold nothing else: no other tenant or account in the header
    or in any record, and no record with an invalid scope. The message names no foreign value."""
    try:
        doc = strict_json(raw)
    except OutcomeError as e:
        return str(e)
    if not isinstance(doc, dict) or not isinstance(doc.get("export"), dict):
        return "it has no export header"
    head = doc["export"]
    if head.get("tenant") != tenant or head.get("account") != account:
        return "its header names another tenant or account"
    records = doc.get("records") or []
    if not isinstance(records, list):
        return "its records are not a list"
    for r in records:
        if not isinstance(r, dict):
            return "a record is not an object"
        if _scope(r, "tenant", head["tenant"]) != tenant or _scope(r, "account", head["account"]) != account:
            return "it holds records for another tenant or account, or with an invalid scope"
    return None


def run_case(path: str | Path) -> Finding:
    path = Path(path)
    base = path.parent
    doc = json.loads(path.read_text())
    family = doc["family"]
    claim = load_claim(doc["claim"], family, base)
    exports = [load_export(base / p, family, claim.tenant, claim.account) for p in doc.get("exports") or []]
    return reconcile_case(doc, claim, exports, default_case=path.stem)


def reconcile_case(doc: dict[str, Any], claim: Claim, exports: list[Export], default_case: str = "",
                   comparator: str | None = None) -> Finding:
    """The finding for a case document, given its claim and its scoped exports already loaded."""
    family = doc["family"]
    b = doc.get("binding") or {}
    refs = b.get("observation_refs")
    if refs is None:
        refs = []
    if not isinstance(refs, list):
        raise OutcomeError("binding observation_refs must be a list")
    mapping = b.get("mapping", "same_system")
    if mapping not in MAPPINGS:
        raise OutcomeError(f"binding mapping must be one of {', '.join(MAPPINGS)}")
    good = tuple(r for r in refs if isinstance(r, str) and r)
    binding = Binding(tenant=str(b.get("tenant") or ""), account=str(b.get("account") or ""),
                      claim_ref=b.get("claim_ref"), observation_refs=good, basis=b.get("basis", ""),  # kept as given: a non-text basis must not pass by coercion
                      malformed=len(refs) - len(good), mapping=mapping)
    f = reconcile(claim, exports, binding, utc(doc["cutoff"]), comparator_for(family, comparator),
                  case=str(doc.get("case") or default_case))
    f.synthetic = bool(doc.get("synthetic"))
    return f


def finding_json(f: Finding) -> str:
    return json.dumps(f.as_dict(), indent=2, sort_keys=True, ensure_ascii=False) + "\n"
