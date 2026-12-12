"""Reconciliation of recorded claims with independent exports (kizari.outcomes)."""

from __future__ import annotations

import dataclasses
import hashlib
import importlib.util
import json
import random
import shutil
from pathlib import Path

import pytest

from kizari.cli import main as cli_main
from kizari.outcomes import (CONFIRMED, CONTRADICTED, PENDING, UNKNOWN, UNRESOLVED, Binding, Claim, Observation,
                             OutcomeError, comparator_for, finding_json, load_claim, load_export, reconcile, run_case,
                             to_minor)
from kizari.outcomes.comparators import Comparison
from kizari.outcomes.model import Export

EXAMPLES = Path(__file__).resolve().parents[1] / "examples" / "reconcile"
CASES = sorted((EXAMPLES / "cases").glob("*.json"))

EXPECTED = {
    "refund-01-success": (CONFIRMED, "observed_success"),
    "refund-02-pending": (PENDING, "observed_pending"),
    "refund-03-failed": (CONTRADICTED, "observed_failure"),
    "refund-04-missing-export": (UNKNOWN, "missing_export"),
    "refund-05-repeated-notification": (CONFIRMED, "observed_success"),
    "refund-06-reversed-delivery": (PENDING, "observed_pending"),
    "refund-07-other-account": (UNKNOWN, "no_export_in_scope"),
    "refund-08-amount-mismatch": (CONTRADICTED, "field_mismatch"),
    "refund-09-currency-mismatch": (CONTRADICTED, "field_mismatch"),
    "refund-10-tie": (UNRESOLVED, "tie_at_cutoff"),
    "record-01-match": (CONFIRMED, "write_observed_at_revision"),
    "record-02-different-value": (CONTRADICTED, "different_value_at_revision"),
    "record-03-missing-source": (UNKNOWN, "missing_export"),
    "record-04-later-overwrite-only": (UNKNOWN, "not_observed_by_cutoff"),
    "record-05-later-overwrite-with-history": (CONFIRMED, "write_observed_at_revision"),
    "record-06-wrong-tenant": (UNKNOWN, "no_export_in_scope"),
    "record-07-ambiguous-binding": (UNRESOLVED, "binding_ambiguous"),
}


def _tree_digest(root: Path) -> dict[str, str]:
    return {str(p.relative_to(root)): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(root.rglob("*")) if p.is_file() and "__pycache__" not in p.parts}


# ------------------------------------------------------------------ examples and the one documented command

def test_every_case_has_an_expectation():
    assert {c.stem for c in CASES} == set(EXPECTED)


@pytest.mark.parametrize("case", CASES, ids=lambda p: p.stem)
def test_case_status_and_golden_finding(case):
    f = run_case(case)
    assert (f.status, f.reason) == EXPECTED[case.stem]
    assert finding_json(f) == (EXAMPLES / "expected" / f"{case.stem}.json").read_text(encoding="utf-8")
    assert f.as_dict()["labels"]["synthetic_inputs"] is True


def test_documented_command_recomputes_both_families(capsys):
    assert cli_main(["reconcile", *map(str, CASES), "--check", str(EXAMPLES / "expected")]) == 0
    out = capsys.readouterr().out
    assert out.count("same as expected") == len(CASES)
    assert "refund-" in out and "record-" in out


def test_check_fails_on_a_changed_expectation(tmp_path, capsys):
    exp = tmp_path / "expected"
    shutil.copytree(EXAMPLES / "expected", exp)
    p = exp / "refund-01-success.json"
    p.write_text(p.read_text().replace('"confirmed"', '"pending"'))
    assert cli_main(["reconcile", *map(str, CASES), "--check", str(exp)]) == 1
    assert "DIFFERS" in capsys.readouterr().out


def test_examples_regenerate_byte_for_byte(tmp_path, monkeypatch):
    spec = importlib.util.spec_from_file_location("make_examples", EXAMPLES / "make_examples.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    work = tmp_path / "reconcile"
    for d in ("runs", "exports", "cases"):
        shutil.copytree(EXAMPLES / d, work / d)
    monkeypatch.setattr(mod, "HERE", work)
    mod.main()
    for d in ("runs", "exports", "cases"):
        assert _tree_digest(work / d) == _tree_digest(EXAMPLES / d), d


# ------------------------------------------------------------------ the signed claim stays fixed

def test_refund_claim_is_identical_across_every_refund_case():
    claims = {json.dumps(run_case(c).as_dict()["claim"], sort_keys=True) for c in CASES if c.stem.startswith("refund-")}
    assert len(claims) == 1
    claim = json.loads(claims.pop())
    assert claim["evidence"] == "signed" and claim["asserted"] == {"amount_minor": 80000, "currency": "USD",
                                                                   "status": "refunded"}


def test_reconciling_never_changes_the_signed_run():
    before = _tree_digest(EXAMPLES / "runs")
    for c in CASES:
        run_case(c)
    assert _tree_digest(EXAMPLES / "runs") == before
    key = (EXAMPLES / "runs" / "fixture-key.txt").read_text().strip()
    assert cli_main(["verify", str(EXAMPLES / "runs" / "refund-b2210"), "--key", key]) == 0


def test_tampered_run_is_not_used_as_a_claim(tmp_path):
    work = tmp_path / "reconcile"
    for d in ("runs", "exports", "cases"):
        shutil.copytree(EXAMPLES / d, work / d)
    ev = work / "runs" / "refund-b2210" / "events.jsonl"
    lines = ev.read_text().splitlines()
    e = json.loads(lines[1])
    e["actor"] = "agent:someone-else"
    lines[1] = json.dumps(e)
    ev.write_text("\n".join(lines) + "\n")
    f = run_case(work / "cases" / "refund-01-success.json")
    assert (f.status, f.reason) == (UNKNOWN, "claim_unverified")
    assert f.claim.evidence == "unverified"


def test_imported_unsigned_run_is_never_upgraded(tmp_path):
    work = tmp_path / "reconcile"
    for d in ("runs", "exports", "cases"):
        shutil.copytree(EXAMPLES / d, work / d)
    from kizari import RunWriter
    from kizari.store import save_run

    w = RunWriter(actor="importer:test", run_id="run_imported")
    w.append("run.start", {})
    w.append("tool.result", {"tool": "issue_refund", "result": {
        "refund_id": "rf-0800", "order_id": "B2210", "amount_usd": 800.0, "status": "refunded"}})
    w.append("run.end", {})
    save_run(work / "runs" / "imported", w.events, w.blobs)
    case = json.loads((work / "cases" / "refund-01-success.json").read_text())
    del case["claim"]["key"]
    case["claim"]["run"], case["claim"]["event_seq"] = "../runs/imported", 1
    p = work / "cases" / "unsigned.json"
    p.write_text(json.dumps(case))
    f = run_case(p)
    assert f.claim.evidence == "unsigned_third_party" and f.as_dict()["labels"]["claim"] == "unsigned_third_party"
    assert any("unsigned run" in x for x in f.limitations) and f.status == CONFIRMED


def test_signed_run_without_its_key_is_not_treated_as_verified(tmp_path):
    case = json.loads((EXAMPLES / "cases" / "refund-01-success.json").read_text())
    del case["claim"]["key"]
    p = EXAMPLES / "cases" / "refund-01-success.json"
    q = tmp_path / "nokey.json"
    case["claim"]["run"] = str((p.parent / case["claim"]["run"]).resolve())
    case["exports"] = [str((p.parent / x).resolve()) for x in case["exports"]]
    q.write_text(json.dumps(case))
    f = run_case(q)
    assert (f.status, f.reason) == (UNKNOWN, "claim_unverified")


# ------------------------------------------------------------------ order, references and scope

def _inputs(case: Path):
    doc = json.loads(case.read_text())
    claim = load_claim(doc["claim"], doc["family"], case.parent)
    exports = [load_export(case.parent / p, doc["family"]) for p in doc["exports"]]
    b = doc["binding"]
    binding = Binding(b["tenant"], b["account"], b["claim_ref"], tuple(b["observation_refs"]), b.get("basis", ""),
                      mapping=b.get("mapping", "same_system"))
    from kizari.outcomes import utc

    return doc, claim, exports, binding, utc(doc["cutoff"])


@pytest.mark.parametrize("case", CASES, ids=lambda p: p.stem)
def test_input_order_does_not_change_the_finding(case):
    doc, claim, exports, binding, cutoff = _inputs(case)
    comp = comparator_for(doc["family"])
    base = finding_json(reconcile(claim, exports, binding, cutoff, comp, case=doc["case"]))
    rng = random.Random(7)
    for _ in range(10):
        shuffled = []
        for e in exports:
            recs = list(e.records)
            rng.shuffle(recs)
            shuffled.append(dataclasses.replace(e, records=tuple(recs)))
        rng.shuffle(shuffled)
        b2 = dataclasses.replace(binding, observation_refs=tuple(reversed(binding.observation_refs)))
        assert finding_json(reconcile(claim, shuffled, b2, cutoff, comp, case=doc["case"])) == base


def _refund_inputs():
    return _inputs(EXAMPLES / "cases" / "refund-01-success.json")


@pytest.mark.parametrize("refs,claim_ref,status,reason", [
    ((), "rf-0800", UNKNOWN, "binding_missing"),
    (("re_800", "re_801"), "rf-0800", UNRESOLVED, "binding_ambiguous"),
    (("re_800",), None, UNKNOWN, "binding_missing"),
    (("re_800",), "rf-9999", UNRESOLVED, "binding_mismatch"),
])
def test_null_conflicting_or_ambiguous_references_do_not_resolve(refs, claim_ref, status, reason):
    doc, claim, exports, binding, cutoff = _refund_inputs()
    b = dataclasses.replace(binding, observation_refs=refs, claim_ref=claim_ref)
    f = reconcile(claim, exports, b, cutoff, comparator_for(doc["family"]))
    assert (f.status, f.reason) == (status, reason) and f.observed is None and f.sources == []


def test_claim_without_its_own_reference_cannot_be_bound():
    doc, claim, exports, binding, cutoff = _refund_inputs()
    f = reconcile(dataclasses.replace(claim, source_ref=None), exports, binding, cutoff, comparator_for(doc["family"]))
    assert (f.status, f.reason) == (UNKNOWN, "binding_missing")


def test_binding_scoped_to_another_tenant_is_refused():
    doc, claim, exports, binding, cutoff = _refund_inputs()
    f = reconcile(claim, exports, dataclasses.replace(binding, tenant="tn_other"), cutoff,
                  comparator_for(doc["family"]))
    assert (f.status, f.reason) == (UNKNOWN, "binding_scope_mismatch") and f.sources == []


def test_records_naming_another_account_inside_an_export_are_dropped_and_not_shown():
    doc, claim, exports, binding, cutoff = _refund_inputs()
    e = exports[0]
    foreign = dataclasses.replace(e.records[0], record_id="evt_foreign", account="acct_other",
                                  values={"status": "failed", "amount_minor": 80000, "currency": "USD"},
                                  observed_at="2026-12-01T11:00:00.000000000Z")
    f = reconcile(claim, [dataclasses.replace(e, records=(*e.records, foreign))], binding, cutoff,
                  comparator_for(doc["family"]))
    assert f.status == CONFIRMED
    assert "evt_foreign" not in finding_json(f)
    assert any("another tenant or account" in x for x in f.limitations)


def test_same_reference_on_two_objects_is_unresolved():
    doc, claim, exports, binding, cutoff = _refund_inputs()
    e = exports[0]
    other = dataclasses.replace(e.records[0], record_id="evt_x", object_ref="Z9999")
    f = reconcile(claim, [dataclasses.replace(e, records=(*e.records, other))], binding, cutoff,
                  comparator_for(doc["family"]))
    assert (f.status, f.reason) == (UNRESOLVED, "conflicting_objects")


def test_bound_record_for_another_object_is_a_contradiction():
    doc, claim, exports, binding, cutoff = _refund_inputs()
    e = exports[0]
    moved = dataclasses.replace(e.records[0], object_ref="Z9999")
    f = reconcile(claim, [dataclasses.replace(e, records=(moved,))], binding, cutoff, comparator_for(doc["family"]))
    assert (f.status, f.reason) == (CONTRADICTED, "bound_to_other_object")


def test_later_state_alone_cannot_disprove_a_historical_write():
    f = run_case(EXAMPLES / "cases" / "record-04-later-overwrite-only.json")
    assert f.status == UNKNOWN and not f.contradictions
    g = run_case(EXAMPLES / "cases" / "record-05-later-overwrite-with-history.json")
    assert g.status == CONFIRMED and any("later state" in x for x in g.limitations)


def test_missing_evidence_is_distinguishable_from_a_negative_finding():
    missing = run_case(EXAMPLES / "cases" / "refund-04-missing-export.json")
    failed = run_case(EXAMPLES / "cases" / "refund-03-failed.json")
    assert missing.status == UNKNOWN and missing.reason == "missing_export" and not missing.contradictions
    assert failed.status == CONTRADICTED and failed.contradictions[0]["sources"][0]["record_id"] == "evt_2"
    assert failed.contradictions[0]["claim_source"] == {"run_id": "run_refund-b2210", "event_seq": 3}


def test_currency_mismatch_never_compares_amounts():
    f = run_case(EXAMPLES / "cases" / "refund-09-currency-mismatch.json")
    assert [c["field"] for c in f.contradictions] == ["currency"]


# ------------------------------------------------------------------ money units

def test_minor_units_are_exact():
    assert to_minor(800.0, "USD") == 80000 and to_minor("0.10", "usd") == 10 and to_minor(500, "JPY") == 500
    for bad, cur in ((0.001, "USD"), ("1.5", "JPY"), ("x", "USD"), (True, "USD"), (1, "XYZ")):
        with pytest.raises(OutcomeError):
            to_minor(bad, cur)


def test_decimal_amounts_in_exports_are_refused(tmp_path):
    p = tmp_path / "e.json"
    p.write_text(json.dumps({"export": {"export_id": "e", "source": "s", "tenant": "t", "account": "a",
                                        "exported_at": "2026-12-01T00:00:00Z"},
                             "records": [{"record_id": "r", "ref": "x", "observed_at": "2026-12-01T00:00:00Z",
                                          "values": {"status": "succeeded", "amount": "800.00", "currency": "USD"}}]}))
    with pytest.raises(OutcomeError):
        load_export(p, "money.refund")


def test_times_without_an_offset_are_refused():
    from kizari.outcomes import utc

    with pytest.raises(OutcomeError):
        utc("2026-12-01T10:00:00")
    assert utc("2026-12-01T15:30:00+05:30") == "2026-12-01T10:00:00.000000000Z"


# ------------------------------------------------------------------ the core does not branch on families

def test_core_has_no_family_specific_code():
    src = (Path(__file__).resolve().parents[1] / "src" / "kizari" / "outcomes" / "core.py").read_text().lower()
    for word in ("refund", "money", "amount", "currency", "record.update", "revision", "stripe", "processor"):
        assert word not in src, word


class _TicketComparator:
    """A third family, defined only in this test, to show the core needs nothing family-specific."""

    name = "ticket/test"

    def normalise_claim(self, fields):
        return dict(fields)

    def check_values(self, values):
        pass

    def state_key(self, values):
        return (values.get("state"),)

    def compare(self, claim, state, bound, related):
        ok = state.values.get("state") == claim.asserted["state"]
        return Comparison(CONFIRMED if ok else CONTRADICTED, "ticket_state", {"state": state.values.get("state")})


def test_a_new_family_runs_through_the_same_core():
    claim = Claim("ticket.close", "t", "a", "run_x", 1, "sha256:00", "signed", "tk-1", "T-9", {"state": "closed"})
    obs = Observation("exp", "r1", "zd-1", "T-9", "2026-12-01T10:00:00.000000000Z", None, {"state": "closed"}, "t", "a")
    exp = Export("exp", "synthetic-helpdesk", "1", "t", "a", "2026-12-02T00:00:00.000000000Z", True, "sha256:11", (obs,))
    f = reconcile(claim, [exp], Binding("t", "a", "tk-1", ("zd-1",), "helpdesk id returned for tk-1",
                                         mapping="cross_system"), "2026-12-02T00:00:00.000000000Z",
                  _TicketComparator())
    assert (f.status, f.reason) == (CONFIRMED, "ticket_state")


# ------------------------------------------------------------------ Codex review of 0612c0e

def _copy_examples(tmp_path: Path) -> Path:
    root = tmp_path / "reconcile"
    for d in ("runs", "exports", "cases"):
        shutil.copytree(EXAMPLES / d, root / d)
    return root


def _edit(path: Path, fn) -> None:
    doc = json.loads(path.read_text())
    fn(doc)
    path.write_text(json.dumps(doc))


def _finding(root: Path, case: str):
    from kizari.outcomes import run_case

    return run_case(root / "cases" / f"{case}.json")


def test_review_1_original_800_control_is_confirmed_with_signed_provenance(tmp_path):
    f = _finding(_copy_examples(tmp_path), "refund-01-success")
    d = f.as_dict()["claim"]
    assert f.status == CONFIRMED and d["asserted"]["amount_minor"] == 80000
    assert d["provenance"]["amount"] == {"from": "event", "path": "result.amount_usd", "evidence": "signed"}
    assert d["provenance"]["currency"] == {"from": "case_file", "evidence": "case_file"}


@pytest.mark.parametrize("field_name", ["amount", "status", "source_ref", "object_ref"])
def test_review_1_material_fields_cannot_be_case_file_constants(tmp_path, field_name):
    from kizari.outcomes import run_case

    root = _copy_examples(tmp_path)
    case = root / "cases" / "refund-01-success.json"
    _edit(case, lambda d: d["claim"]["fields"].__setitem__(field_name, {"const": 700}))
    with pytest.raises(OutcomeError, match="must be read from the cited event"):
        run_case(case)


def test_review_1_const_amount_with_matching_export_is_refused(tmp_path):
    from kizari.outcomes import run_case

    root = _copy_examples(tmp_path)
    case = root / "cases" / "refund-01-success.json"
    _edit(case, lambda d: d["claim"]["fields"].__setitem__("amount", {"const": 700}))
    _edit(root / "exports" / "processor-success.json",
          lambda d: [r["values"].__setitem__("amount_minor", 70000) for r in d["records"]])
    with pytest.raises(OutcomeError):
        run_case(case)
    assert cli_main(["reconcile", str(case)]) == 1


def test_review_1_run_start_event_with_constants_is_not_a_signed_refund(tmp_path):
    from kizari.outcomes import run_case

    root = _copy_examples(tmp_path)
    case = root / "cases" / "refund-01-success.json"

    def to_run_start(d):
        d["claim"]["event_seq"] = 0
        d["claim"]["fields"] = {"source_ref": {"const": "rf-0800"}, "object_ref": {"const": "B2210"},
                                "status": {"const": "refunded"}, "amount": {"const": 800},
                                "currency": {"const": "USD"}}
    _edit(case, to_run_start)
    with pytest.raises(OutcomeError):
        run_case(case)
    # Paths into run.start find nothing, so the claim is incomplete rather than confirmed.
    _edit(case, lambda d: d["claim"].__setitem__("fields", {
        "source_ref": "result.refund_id", "object_ref": "result.order_id", "status": "result.status",
        "amount": "result.amount_usd", "currency": {"const": "USD"}}))
    f = run_case(case)
    assert (f.status, f.reason) == (UNKNOWN, "claim_incomplete")


def _add_record(root: Path, rec: dict, name: str = "processor-success") -> None:
    _edit(root / "exports" / f"{name}.json", lambda d: d["records"].append(rec))


def test_review_2_malformed_foreign_record_neither_fails_nor_leaks(tmp_path, capsys):
    root = _copy_examples(tmp_path)
    _add_record(root, {"record_id": "OTHER_ACCOUNT_RECORD", "ref": "re_800", "object_ref": "B2210",
                       "account": "acct_other", "observed_at": "not a time",
                       "values": {"status": "failed", "amount_minor": "lots", "currency": "USD"}})
    assert cli_main(["reconcile", str(root / "cases" / "refund-01-success.json")]) == 0
    out = capsys.readouterr()
    assert "OTHER_ACCOUNT_RECORD" not in out.out + out.err
    f = _finding(root, "refund-01-success")
    assert f.status == CONFIRMED and any("another tenant or account" in lim for lim in f.limitations)


def test_review_2_malformed_foreign_tenant_record_is_dropped_too(tmp_path, capsys):
    root = _copy_examples(tmp_path)
    _add_record(root, {"record_id": "OTHER_TENANT_RECORD", "tenant": "tn_other", "ref": "re_800",
                       "observed_at": "2026-12-01T10:00:00Z", "values": {"amount": 1.5}})
    assert cli_main(["reconcile", str(root / "cases" / "refund-01-success.json")]) == 0
    assert "OTHER_TENANT_RECORD" not in capsys.readouterr().err


def test_review_2_foreign_export_header_is_not_parsed(tmp_path):
    root = _copy_examples(tmp_path)
    case = root / "cases" / "refund-01-success.json"
    bad = root / "exports" / "foreign.json"
    bad.write_text(json.dumps({"export": {"export_id": "x", "source": "s", "tenant": "tn_other", "account": "a",
                                          "exported_at": "2026-12-02T00:00:00Z"},
                               "records": [{"record_id": "FOREIGN", "observed_at": "nope", "values": {"amount": 1}}]}))
    _edit(case, lambda d: d["exports"].append("../exports/foreign.json"))
    f = _finding(root, "refund-01-success")
    assert f.status == CONFIRMED and "FOREIGN" not in json.dumps(f.as_dict())


@pytest.mark.parametrize("bad_scope", [None, ""])
def test_review_2_explicit_null_account_does_not_inherit_the_header(tmp_path, bad_scope):
    root = _copy_examples(tmp_path)
    _edit(root / "exports" / "processor-success.json",
          lambda d: [r.__setitem__("account", bad_scope) for r in d["records"]])
    f = _finding(root, "refund-01-success")
    assert (f.status, f.reason) == (UNKNOWN, "not_observed_by_cutoff")
    assert any("explicitly empty or invalid" in lim for lim in f.limitations)


def test_review_2_in_scope_malformed_record_still_fails(tmp_path, capsys):
    root = _copy_examples(tmp_path)
    _add_record(root, {"record_id": "MINE", "ref": "re_800", "observed_at": "2026-12-01T10:00:00Z",
                       "values": {"status": "succeeded", "amount_minor": "lots", "currency": "USD"}})
    assert cli_main(["reconcile", str(root / "cases" / "refund-01-success.json")]) == 1
    assert "MINE" in capsys.readouterr().err


def test_review_3_missing_claim_path_is_unknown_not_contradicted(tmp_path):
    root = _copy_examples(tmp_path)
    _edit(root / "cases" / "record-01-match.json", lambda d: d["claim"]["fields"].__setitem__("to", "result.missing"))
    f = _finding(root, "record-01-match")
    assert (f.status, f.reason) == (UNKNOWN, "claim_incomplete")
    assert f.as_dict()["claim"]["provenance"]["to"]["absent"] is True


def test_review_3_missing_claim_path_with_null_observation_is_not_confirmed(tmp_path):
    root = _copy_examples(tmp_path)
    _edit(root / "cases" / "record-01-match.json", lambda d: d["claim"]["fields"].__setitem__("to", "result.missing"))
    _edit(root / "exports" / "crm-match.json",
          lambda d: [r["values"].__setitem__("status", None) for r in d["records"] if r["ref"] == "rev-3"])
    assert _finding(root, "record-01-match").status == UNKNOWN


def test_review_3_explicit_null_write_is_still_compared():
    comp = comparator_for("record.update")
    claim = Claim("record.update", "t", "a", "run", 3, "sha256:00", "signed", "rev-3", "CUS-77",
                  comp.normalise_claim({"field": "status", "to": None}))
    seen = Observation("exp", "r1", "rev-3", "CUS-77", "2026-12-01T10:00:00.000000000Z", None, {"status": None},
                       "t", "a")
    other = Observation("exp", "r1", "rev-3", "CUS-77", "2026-12-01T10:00:00.000000000Z", None,
                        {"status": "closed"}, "t", "a")
    cut = "2026-12-02T00:00:00.000000000Z"
    exp = lambda o: Export("exp", "s", "1", "t", "a", cut, True, "sha256:11", (o,))  # noqa: E731
    b = Binding("t", "a", "rev-3", ("rev-3",))
    assert reconcile(claim, [exp(seen)], b, cut, comp).status == CONFIRMED
    assert reconcile(claim, [exp(other)], b, cut, comp).status == CONTRADICTED


@pytest.mark.parametrize("refs", [["re_800", None], ["re_800", ""], ["re_800", 7]])
def test_review_4_malformed_binding_entries_never_resolve(tmp_path, refs):
    root = _copy_examples(tmp_path)
    _edit(root / "cases" / "refund-01-success.json", lambda d: d["binding"].__setitem__("observation_refs", refs))
    f = _finding(root, "refund-01-success")
    assert (f.status, f.reason) == (UNRESOLVED, "binding_malformed")


def test_review_4_single_valid_reference_still_works(tmp_path):
    root = _copy_examples(tmp_path)
    _edit(root / "cases" / "refund-01-success.json",
          lambda d: d["binding"].__setitem__("observation_refs", ["re_800"]))
    assert _finding(root, "refund-01-success").status == CONFIRMED


def test_review_4_direct_binding_with_empty_ref_is_unresolved():
    comp = comparator_for("money.refund")
    claim = Claim("money.refund", "t", "a", "run", 3, "sha256:00", "signed", "rf", "B1",
                  comp.normalise_claim({"status": "refunded", "amount_minor": 100, "currency": "USD"}))
    f = reconcile(claim, [], Binding("t", "a", "rf", ("re_1", ""), "basis", mapping="cross_system"), "2026-12-02T00:00:00.000000000Z", comp)
    assert (f.status, f.reason) == (UNRESOLVED, "binding_malformed")


@pytest.mark.parametrize("fields", [
    {"status": "refunded", "amount_minor": 80000},
    {"status": "refunded", "amount_minor": 80000, "currency": ""},
    {"status": "refunded", "amount_minor": 80000, "currency": "ZZZ"},
    {"status": "refunded", "amount": 800, "currency": "ZZZ"},
])
def test_review_5_claim_currency_is_validated_on_both_paths(fields):
    with pytest.raises(OutcomeError, match="currency"):
        comparator_for("money.refund").normalise_claim(fields)


@pytest.mark.parametrize("cur", ["ZZZ", "", None])
def test_review_5_observed_currency_is_validated(cur):
    with pytest.raises(OutcomeError, match="currency"):
        comparator_for("money.refund").check_values({"status": "succeeded", "amount_minor": 1, "currency": cur})


def test_review_5_usd_vs_eur_mismatch_is_preserved():
    f = _finding(EXAMPLES, "refund-09-currency-mismatch")
    assert f.status == CONTRADICTED and f.contradictions[0]["field"] == "currency"


def test_review_6_check_and_out_cannot_name_the_same_directory(tmp_path, capsys):
    d = tmp_path / "D"
    shutil.copytree(EXAMPLES / "expected", d)
    target = d / "refund-01-success.json"
    target.write_text('{"different": true}\n')
    before = target.read_bytes()
    case = str(EXAMPLES / "cases" / "refund-01-success.json")
    assert cli_main(["reconcile", case, "--check", str(d)]) == 1
    assert cli_main(["reconcile", case, "--check", str(d), "--out", str(d)]) == 2
    assert cli_main(["reconcile", case, "--check", str(d), "--out", str(d / ".." / "D")]) == 2
    assert target.read_bytes() == before
    assert "same directory" in capsys.readouterr().err


def test_review_7_sub_microsecond_time_after_the_cutoff_is_not_counted(tmp_path):
    root = _copy_examples(tmp_path)
    _edit(root / "exports" / "processor-success.json",
          lambda d: d.__setitem__("records", [{**d["records"][-1], "observed_at": "2026-12-02T00:00:00.0000001Z"}]))
    f = _finding(root, "refund-01-success")
    assert (f.status, f.reason) == (UNKNOWN, "not_observed_by_cutoff")


def test_review_7_time_exactly_at_the_cutoff_is_counted(tmp_path):
    root = _copy_examples(tmp_path)
    _edit(root / "exports" / "processor-success.json",
          lambda d: d.__setitem__("records", [{**d["records"][-1], "observed_at": "2026-12-02T00:00:00.000000000Z"}]))
    assert _finding(root, "refund-01-success").status == CONFIRMED


def test_review_7_time_precision_is_exact_or_refused():
    from kizari.outcomes.case import utc

    assert utc("2026-12-02T00:00:00.0000001Z") > utc("2026-12-02T00:00:00Z")
    assert utc("2026-12-02T05:30:00.123456789+05:30") == "2026-12-02T00:00:00.123456789Z"
    with pytest.raises(OutcomeError, match="nanosecond"):
        utc("2026-12-02T00:00:00.1234567891Z")


# ------------------------------------------------------------------ Codex re-review of 7304bfe

def _set_rev(root: Path, export: str, rev: str, **changes) -> None:
    def fn(d):
        for r in d["records"]:
            if r["ref"] == rev:
                for k, v in changes.items():
                    if v is _DROP:
                        r.pop(k, None)
                    else:
                        r[k] = v
    _edit(root / "exports" / f"{export}.json", fn)


_DROP = object()


def test_rereview_1_wrong_customer_is_contradicted_with_the_original_mapping(tmp_path):
    root = _copy_examples(tmp_path)
    _set_rev(root, "crm-match", "rev-3", object_ref="CUS-99")
    f = _finding(root, "record-01-match")
    assert (f.status, f.reason) == (CONTRADICTED, "bound_to_other_object")


def test_rereview_1_absent_claim_object_mapping_never_confirms(tmp_path):
    root = _copy_examples(tmp_path)
    _set_rev(root, "crm-match", "rev-3", object_ref="CUS-99")
    _edit(root / "cases" / "record-01-match.json",
          lambda d: d["claim"]["fields"].__setitem__("object_ref", "result.nonexistent"))
    f = _finding(root, "record-01-match")
    assert (f.status, f.reason) == (UNKNOWN, "claim_incomplete") and "object_ref" in f.claim.missing


def test_rereview_1_unmapped_claim_object_never_confirms(tmp_path):
    root = _copy_examples(tmp_path)
    _edit(root / "cases" / "record-01-match.json", lambda d: d["claim"]["fields"].pop("object_ref"))
    assert _finding(root, "record-01-match").status == UNKNOWN


def test_rereview_1_observation_without_object_never_confirms(tmp_path):
    root = _copy_examples(tmp_path)
    _set_rev(root, "crm-match", "rev-3", object_ref=_DROP)
    f = _finding(root, "record-01-match")
    assert (f.status, f.reason) == (UNKNOWN, "object_not_identified")


def test_rereview_1_matching_control_still_confirms():
    assert _finding(EXAMPLES, "record-01-match").status == CONFIRMED


@pytest.mark.parametrize("key,value", [("tenant", None), ("account", None), ("tenant", ""), ("account", "  "),
                                       ("tenant", 7)])
@pytest.mark.parametrize("foreign", [{"account": "acct_other"}, {"tenant": "tn_other"}])
def test_rereview_2_invalid_claim_scope_is_refused_before_any_export_is_read(tmp_path, capsys, key, value, foreign):
    root = _copy_examples(tmp_path)
    _add_record(root, {"record_id": "FOREIGN_ID", "ref": "re_800", "observed_at": "2026-12-01T10:00:00Z",
                       "values": {"status": "succeeded", "amount_minor": "bad", "currency": "USD"}, **foreign})
    case = root / "cases" / "refund-01-success.json"
    _edit(case, lambda d: d["claim"].__setitem__(key, value))
    assert cli_main(["reconcile", str(case)]) == 1
    out = capsys.readouterr()
    assert "FOREIGN_ID" not in out.out and "FOREIGN_ID" not in out.err
    assert f"claim {key} must be a non-empty string" in out.err


def test_rereview_2_valid_scope_still_drops_the_foreign_record(tmp_path, capsys):
    root = _copy_examples(tmp_path)
    _add_record(root, {"record_id": "FOREIGN_ID", "ref": "re_800", "account": "acct_other",
                       "observed_at": "2026-12-01T10:00:00Z",
                       "values": {"status": "succeeded", "amount_minor": "bad", "currency": "USD"}})
    assert cli_main(["reconcile", str(root / "cases" / "refund-01-success.json")]) == 0
    out = capsys.readouterr()
    assert "FOREIGN_ID" not in out.out + out.err


def test_rereview_2_load_export_refuses_half_or_blank_scope():
    p = EXAMPLES / "exports" / "processor-success.json"
    for t, a in (("tn_demo", None), (None, "acct_northwind"), ("", "acct_northwind")):
        with pytest.raises(OutcomeError):
            load_export(p, "money.refund", t, a)


def test_rereview_3_binding_to_a_later_revision_is_a_conflict_not_a_contradiction(tmp_path):
    root = _copy_examples(tmp_path)
    assert _finding(root, "record-05-later-overwrite-with-history").status == CONFIRMED
    _edit(root / "cases" / "record-05-later-overwrite-with-history.json",
          lambda d: d["binding"].__setitem__("observation_refs", ["rev-5"]))
    f = _finding(root, "record-05-later-overwrite-with-history")
    assert (f.status, f.reason) == (UNRESOLVED, "binding_not_same_id")


def test_rereview_3_cross_system_mappings_still_work():
    # Refunds bind a claim id (rf-0800) to a different processor id (re_800).
    assert _finding(EXAMPLES, "refund-01-success").status == CONFIRMED
    # A record binding to another id space, where the export does not hold the claimed revision.
    comp = comparator_for("record.update")
    claim = Claim("record.update", "t", "a", "run", 3, "sha256:00", "signed", "rev-3", "CUS-77",
                  comp.normalise_claim({"field": "status", "to": "active", "revision": "rev-3"}))
    obs = Observation("exp", "r1", "crm-881", "CUS-77", "2026-12-01T10:00:00.000000000Z", None,
                      {"status": "active"}, "t", "a")
    cut = "2026-12-02T00:00:00.000000000Z"
    f = reconcile(claim, [Export("exp", "s", "1", "t", "a", cut, True, "sha256:11", (obs,))],
                  Binding("t", "a", "rev-3", ("crm-881",), basis="CRM sync log maps rev-3 to crm-881",
                          mapping="cross_system"), cut, comp)
    assert f.status == CONFIRMED


@pytest.mark.parametrize("cur", ["USD", "usd", " USD ", "\tusd "])
def test_rereview_4_one_canonical_currency_everywhere(tmp_path, cur):
    root = _copy_examples(tmp_path)
    _edit(root / "exports" / "processor-success.json",
          lambda d: [r["values"].__setitem__("currency", cur) for r in d["records"]])
    f = _finding(root, "refund-01-success")
    assert f.status == CONFIRMED and f.observed["currency"] == "USD"


def test_rereview_4_whitespace_variants_are_not_a_tie():
    comp = comparator_for("money.refund")
    assert comp.state_key({"status": "succeeded", "amount_minor": 1, "currency": " USD "}) == \
        comp.state_key({"status": "succeeded", "amount_minor": 1, "currency": "usd"})


def test_rereview_4_usd_vs_eur_control_still_contradicts():
    test_review_5_usd_vs_eur_mismatch_is_preserved()


# ------------------------------------------------------------------ Codex re-review of 6d88a3f

def _rebind(root: Path, case: str, **changes) -> None:
    _edit(root / "cases" / f"{case}.json", lambda d: d["binding"].update(changes))


@pytest.mark.parametrize("later", ["suspended", "active"])
def test_rereview2_later_revision_alone_never_decides_the_signed_write(tmp_path, later):
    root = _copy_examples(tmp_path)
    _set_rev(root, "crm-current-only", "rev-5", values={"status": later})
    _rebind(root, "record-04-later-overwrite-only", observation_refs=["rev-5"])
    f = _finding(root, "record-04-later-overwrite-only")
    assert (f.status, f.reason) == (UNRESOLVED, "binding_not_same_id")


@pytest.mark.parametrize("revision_spec", [None, "result.nonexistent"])
def test_rereview2_dropping_the_revision_mapping_does_not_weaken_the_rule(tmp_path, revision_spec):
    root = _copy_examples(tmp_path)
    case = "record-05-later-overwrite-with-history"
    _rebind(root, case, observation_refs=["rev-5"])

    def fields(d):
        if revision_spec is None:
            d["claim"]["fields"].pop("revision")
        else:
            d["claim"]["fields"]["revision"] = revision_spec
    _edit(root / "cases" / f"{case}.json", fields)
    f = _finding(root, case)
    assert (f.status, f.reason) == (UNRESOLVED, "binding_not_same_id")


def test_rereview2_same_revision_match_and_mismatch_controls():
    assert _finding(EXAMPLES, "record-01-match").status == CONFIRMED
    assert _finding(EXAMPLES, "record-02-different-value").status == CONTRADICTED
    assert _finding(EXAMPLES, "record-05-later-overwrite-with-history").status == CONFIRMED


def test_rereview2_signed_revision_must_agree_with_its_reference(tmp_path):
    root = _copy_examples(tmp_path)
    _edit(root / "cases" / "record-01-match.json",
          lambda d: d["claim"]["fields"].__setitem__("revision", "result.field"))
    f = _finding(root, "record-01-match")
    assert (f.status, f.reason) == (UNRESOLVED, "claim_revision_disagrees")


def _crm881(root: Path, **binding) -> object:
    _edit(root / "exports" / "crm-match.json",
          lambda d: [r.__setitem__("ref", "crm-881") for r in d["records"] if r["ref"] == "rev-3"])
    _rebind(root, "record-01-match", observation_refs=["crm-881"], **binding)
    return _finding(root, "record-01-match")


def test_rereview2_explicit_cross_system_mapping_is_supported(tmp_path):
    f = _crm881(_copy_examples(tmp_path), mapping="cross_system", basis="CRM sync log maps rev-3 to crm-881")
    assert f.status == CONFIRMED and f.binding.describe()["mapping"] == "cross_system"


def test_rereview2_missing_history_does_not_imply_a_different_id_space(tmp_path):
    f = _crm881(_copy_examples(tmp_path))
    assert (f.status, f.reason) == (UNRESOLVED, "binding_not_same_id")


def test_rereview2_cross_system_mapping_needs_a_basis(tmp_path):
    f = _crm881(_copy_examples(tmp_path), mapping="cross_system", basis=" ")
    assert (f.status, f.reason) == (UNRESOLVED, "cross_system_mapping_without_basis")


def test_rereview2_unknown_mapping_kind_is_refused(tmp_path):
    from kizari.outcomes import run_case

    root = _copy_examples(tmp_path)
    _rebind(root, "record-01-match", mapping="guess")
    with pytest.raises(OutcomeError, match="mapping"):
        run_case(root / "cases" / "record-01-match.json")


def test_rereview2_refund_examples_declare_their_cross_system_mapping():
    for c in CASES:
        doc = json.loads(c.read_text())
        if doc["family"] == "money.refund":
            assert doc["binding"]["mapping"] == "cross_system", c.stem


# ------------------------------------------------------------------ Codex note on 91de642: refund id mapping

@pytest.mark.parametrize("change", [{"mapping": "same_system"}, {"mapping": "cross_system", "basis": " "},
                                    {"mapping": "cross_system", "basis": ""}])
def test_refund_link_between_different_ids_needs_a_declared_mapping_with_basis(tmp_path, change):
    root = _copy_examples(tmp_path)
    if change["mapping"] == "same_system":
        _edit(root / "cases" / "refund-01-success.json", lambda d: d["binding"].pop("mapping"))
    else:
        _rebind(root, "refund-01-success", **change)
    f = _finding(root, "refund-01-success")
    assert f.status == UNRESOLVED
    assert f.reason == ("binding_not_same_id" if change["mapping"] == "same_system"
                        else "cross_system_mapping_without_basis")


def test_refund_declared_mapping_with_basis_still_confirms():
    f = _finding(EXAMPLES, "refund-01-success")
    assert f.status == CONFIRMED and f.binding.mapping == "cross_system" and f.binding.basis.strip()


def test_refund_same_id_space_without_mapping_confirms(tmp_path):
    # When the processor reports the claim's own refund id, no mapping is needed.
    root = _copy_examples(tmp_path)
    _edit(root / "exports" / "processor-success.json",
          lambda d: [r.__setitem__("ref", "rf-0800") for r in d["records"]])

    def same(d):
        d["binding"].pop("mapping")
        d["binding"]["observation_refs"] = ["rf-0800"]
    _edit(root / "cases" / "refund-01-success.json", same)
    assert _finding(root, "refund-01-success").status == CONFIRMED


@pytest.mark.parametrize("basis", [True, 1, [""], ["CRM log"], {"text": "x"}, None])
def test_cross_system_basis_must_be_text_in_case_files(tmp_path, basis):
    root = _copy_examples(tmp_path)
    _rebind(root, "refund-01-success", mapping="cross_system", basis=basis)
    f = _finding(root, "refund-01-success")
    assert (f.status, f.reason) == (UNRESOLVED, "cross_system_mapping_without_basis")


@pytest.mark.parametrize("basis", [True, 1, [""], None])
def test_cross_system_basis_must_be_text_through_the_api(basis):
    comp = comparator_for("money.refund")
    claim = Claim("money.refund", "t", "a", "run", 3, "sha256:00", "signed", "rf", "B1",
                  comp.normalise_claim({"status": "refunded", "amount_minor": 100, "currency": "USD"}))
    f = reconcile(claim, [], Binding("t", "a", "rf", ("re_1",), basis, mapping="cross_system"),
                  "2026-12-02T00:00:00.000000000Z", comp)
    assert (f.status, f.reason) == (UNRESOLVED, "cross_system_mapping_without_basis")


def test_text_basis_and_same_id_controls_still_confirm():
    test_refund_declared_mapping_with_basis_still_confirms()
