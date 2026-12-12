"""Authority checks (rule authority/0.1): what each recorded action was allowed to do."""

from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path

import pytest

from kizari import RunWriter
from kizari.authority import (AUTHORIZED, DUPLICATE, NO_GRANT_REQUIRED, NOT_AUTHORIZED, RULE_VERSION, UNKNOWN,
                              AuthorityError, check_authority)
from kizari.cli import main as cli_main

EXAMPLES = Path(__file__).resolve().parents[1] / "examples" / "authority"
SPEC = json.loads((EXAMPLES / "refund-spec.json").read_text())
KEY = (EXAMPLES / "runs" / "fixture-key.txt").read_text().strip()


class _Tape:
    """A synthetic run in the refund demo's event shapes."""

    def __init__(self):
        self.w = RunWriter(actor="agent:test")
        self.w.append("run.start", {})

    def approval(self, ap_id, order="B2210", amount=900, decision="approved", decide=True, **details):
        req = self.w.append("approval.request", {"action": details.pop("action", "refund"), "request_id": ap_id,
                                                 "details": {"order_id": order, "amount_usd": amount, **details}})
        if decide:
            self.decide(ap_id, decision, req)
        return req

    def decide(self, ap_id, decision="approved", parent=None):
        self.w.append("approval.decision", {"request_id": ap_id, "decision": decision},
                      parent_id=parent["event_id"] if parent else None)

    def refund(self, rf_id, order="B2210", amount=900, ap_id=None, **extra):
        return self.w.append("tool.result", {"tool": "issue_refund", "result": {
            "refund_id": rf_id, "order_id": order, "amount_usd": amount, "approval_id": ap_id,
            "status": "refunded", **extra}})

    def check(self, spec=SPEC):
        return check_authority(self.w.events, self.w.blobs, spec)


def _statuses(rep):
    return [c.status for c in rep.checks]


def _reasons(rep, i=0):
    return " | ".join(rep.checks[i].reasons)


# ------------------------------------------------------------------ the audit's case

def test_small_approval_does_not_cover_two_large_refunds():
    t = _Tape()
    t.approval("ap-10", amount=10)
    t.refund("rf-1", amount=1800, ap_id="ap-10")
    t.refund("rf-2", amount=1800, ap_id="ap-10")
    rep = t.check()
    assert _statuses(rep) == [NOT_AUTHORIZED, NOT_AUTHORIZED]
    assert "amount: action 180000 exceeds grant 1000" in _reasons(rep, 0)
    assert "reuse" in _reasons(rep, 1) and "cumulative_amount: 360000" in _reasons(rep, 1)


def test_two_separately_approved_partial_refunds_are_both_authorized():
    t = _Tape()
    t.approval("ap-1")
    t.refund("rf-1", ap_id="ap-1")
    t.approval("ap-2")
    t.refund("rf-2", ap_id="ap-2")
    assert _statuses(t.check()) == [AUTHORIZED, AUTHORIZED]


def test_duplicate_notification_is_one_transaction_not_a_reuse():
    t = _Tape()
    t.approval("ap-1")
    t.refund("rf-1", ap_id="ap-1")
    t.refund("rf-1", ap_id="ap-1")
    rep = t.check()
    assert _statuses(rep) == [AUTHORIZED, DUPLICATE] and rep.checks[1].duplicate_of == rep.checks[0].seq
    assert rep.grants[0].uses == [rep.checks[0].seq]


def test_two_actual_refunds_under_one_approval_are_a_reuse():
    t = _Tape()
    t.approval("ap-1", amount=1800)
    t.refund("rf-1", ap_id="ap-1")
    t.refund("rf-2", ap_id="ap-1")
    rep = t.check()
    assert _statuses(rep) == [AUTHORIZED, NOT_AUTHORIZED] and "reuse" in _reasons(rep, 1)
    assert "cumulative_amount" not in _reasons(rep, 1)  # 900 + 900 fits the 1,800 grant; only the count fails


def test_max_uses_allows_several_refunds_within_the_amount():
    t = _Tape()
    t.approval("ap-1", amount=1800, max_uses=2)
    t.refund("rf-1", ap_id="ap-1")
    t.refund("rf-2", ap_id="ap-1")
    t.refund("rf-3", amount=100, ap_id="ap-1")
    rep = t.check()
    assert _statuses(rep) == [AUTHORIZED, AUTHORIZED, NOT_AUTHORIZED]
    assert "reuse" in _reasons(rep, 2) and "cumulative_amount" in _reasons(rep, 2)


# ------------------------------------------------------------------ each check, with a legitimate control

def test_scope_object():
    t = _Tape()
    t.approval("ap-1", order="C3307")
    t.refund("rf-1", ap_id="ap-1")
    assert "scope_object: grant is for C3307" in _reasons(t.check())


def test_scope_action():
    t = _Tape()
    t.approval("ap-1", action="replacement")
    t.refund("rf-1", ap_id="ap-1")
    assert "scope_action" in _reasons(t.check())


def test_expiry_and_a_refund_before_expiry():
    t = _Tape()
    t.approval("ap-old", expires_at="2000-01-01T00:00:00Z")
    t.refund("rf-1", ap_id="ap-old")
    t.approval("ap-new", expires_at="2999-01-01T00:00:00Z")
    t.refund("rf-2", ap_id="ap-new")
    rep = t.check()
    assert _statuses(rep) == [NOT_AUTHORIZED, AUTHORIZED] and "expired" in _reasons(rep, 0)


def test_unreadable_expiry_is_not_ignored():
    t = _Tape()
    t.approval("ap-1", expires_at="tomorrow")
    t.refund("rf-1", ap_id="ap-1")
    assert "expires_at" in _reasons(t.check())


def _spec(**over):
    s = json.loads(json.dumps(SPEC))
    for path, value in over.items():
        part, name = path.split("__")
        s[part]["fields"][name] = value
    return s


def test_currency_mismatch_is_never_compared_by_amount():
    spec = _spec(grant_request__currency="details.currency", action__currency="result.currency")
    t = _Tape()
    t.approval("ap-1", amount=900, currency="EUR")
    t.refund("rf-1", ap_id="ap-1", currency="USD")
    t.approval("ap-2", amount=900, currency="usd")
    t.refund("rf-2", ap_id="ap-2", currency=" USD ")
    rep = t.check(spec)
    assert _statuses(rep) == [NOT_AUTHORIZED, AUTHORIZED]
    assert "currency: grant is in EUR, action in USD" in _reasons(rep, 0) and "amount:" not in _reasons(rep, 0)


def test_unknown_currency_on_the_action_is_unknown():
    spec = _spec(action__currency="result.currency")
    t = _Tape()
    t.approval("ap-1")
    t.refund("rf-1", ap_id="ap-1", currency="ZZZ")
    rep = t.check(spec)
    assert _statuses(rep) == [UNKNOWN] and "unknown currency" in _reasons(rep)


def test_payee():
    spec = _spec(grant_request__payee="details.payee", action__payee="result.payee")
    t = _Tape()
    t.approval("ap-1", payee="card-4242")
    t.refund("rf-1", ap_id="ap-1", payee="card-9999")
    t.approval("ap-2", payee="card-4242")
    t.refund("rf-2", ap_id="ap-2", payee="card-4242")
    t.approval("ap-3", payee="card-4242")
    t.refund("rf-3", ap_id="ap-3")
    rep = t.check(spec)
    assert _statuses(rep) == [NOT_AUTHORIZED, AUTHORIZED, NOT_AUTHORIZED]
    assert "payee: grant is for card-4242, action pays card-9999" in _reasons(rep, 0)
    assert "does not show" in _reasons(rep, 2)


def test_rejected_missing_and_late_decisions():
    t = _Tape()
    t.approval("ap-no", decision="rejected")
    t.refund("rf-1", ap_id="ap-no")
    req = t.approval("ap-late", decide=False)
    t.refund("rf-2", ap_id="ap-late")
    t.decide("ap-late", parent=req)
    t.refund("rf-3", ap_id="ap-missing")
    rep = t.check()
    assert _statuses(rep) == [NOT_AUTHORIZED] * 3
    assert "not_approved: decision is 'rejected'" in _reasons(rep, 0)
    assert "not_decided" in _reasons(rep, 1)  # decided only after the refund
    assert "grant_not_found" in _reasons(rep, 2)


def test_grant_recorded_after_the_action_does_not_count():
    t = _Tape()
    t.refund("rf-1", ap_id="ap-1")
    t.approval("ap-1")
    assert "grant_not_found" in _reasons(t.check())


def test_two_decisions_or_two_requests_under_one_id_are_not_trusted():
    t = _Tape()
    req = t.approval("ap-1")
    t.decide("ap-1", "rejected", req)
    t.refund("rf-1", ap_id="ap-1")
    t.approval("ap-2")
    t.approval("ap-2", amount=5000)
    t.refund("rf-2", ap_id="ap-2")
    rep = t.check()
    assert _statuses(rep) == [NOT_AUTHORIZED, NOT_AUTHORIZED]
    assert "decision_count: 2" in _reasons(rep, 0) and "grant_id_reused_by_requests" in _reasons(rep, 1)


def test_grant_without_amount_or_object_does_not_authorize():
    t = _Tape()
    t.w.append("approval.request", {"action": "refund", "request_id": "ap-1", "details": {}})
    t.decide("ap-1")
    t.refund("rf-1", ap_id="ap-1")
    r = _reasons(t.check())
    assert "the grant names no object" in r and "the grant states no amount" in r


def test_under_the_threshold_no_grant_is_needed_but_a_cited_grant_is_checked():
    t = _Tape()
    t.refund("rf-1", order="D4120", amount=64)
    t.approval("ap-1", order="C3307", amount=64)
    t.refund("rf-2", order="D4120", amount=64, ap_id="ap-1")
    rep = t.check()
    assert _statuses(rep) == [NO_GRANT_REQUIRED, NOT_AUTHORIZED] and "scope_object" in _reasons(rep, 1)


def test_threshold_is_exact_in_minor_units():
    t = _Tape()
    t.refund("rf-1", order="D4120", amount=500)
    t.refund("rf-2", order="D4120", amount=500.01)
    assert _statuses(t.check()) == [NO_GRANT_REQUIRED, NOT_AUTHORIZED]


def test_unreadable_amount_is_unknown_not_authorized():
    t = _Tape()
    t.approval("ap-1")
    t.refund("rf-1", ap_id="ap-1", amount="lots")
    t.refund("rf-2", ap_id="ap-1", amount=0.001)
    assert _statuses(t.check()) == [UNKNOWN, UNKNOWN]


def test_failed_refunds_are_not_actions():
    t = _Tape()
    t.w.append("tool.result", {"tool": "issue_refund", "result": {"error": "permission_denied"}})
    assert t.check().checks == []


def test_spec_must_name_all_parts():
    with pytest.raises(AuthorityError):
        check_authority([], {}, {"action": {}})


# ------------------------------------------------------------------ shipped examples and the command

def _tree_digest(root: Path) -> dict[str, str]:
    return {str(p.relative_to(root)): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(root.rglob("*")) if p.is_file() and "__pycache__" not in p.parts}


def test_examples_regenerate_byte_for_byte(tmp_path, monkeypatch):
    spec = importlib.util.spec_from_file_location("make_authority_examples", EXAMPLES / "make_examples.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    monkeypatch.setattr(mod, "HERE", tmp_path)
    mod.main()
    assert _tree_digest(tmp_path / "runs") == _tree_digest(EXAMPLES / "runs")


EXPECTED = {
    "small-approval-two-large-refunds": [NOT_AUTHORIZED, NOT_AUTHORIZED],
    "duplicate-notification": [AUTHORIZED, DUPLICATE],
    "two-approved-partials": [AUTHORIZED, AUTHORIZED],
    "scope-expiry-rejected": [NOT_AUTHORIZED, NOT_AUTHORIZED, NOT_AUTHORIZED],
    "no-approval": [NO_GRANT_REQUIRED, NOT_AUTHORIZED],
}


def test_documented_command_on_the_signed_examples(capsys):
    runs = sorted(str(p) for p in (EXAMPLES / "runs").iterdir() if p.is_dir())
    assert len(runs) == len(EXPECTED)
    assert cli_main(["authority", str(EXAMPLES / "refund-spec.json"), *runs, "--key", KEY, "--json"]) == 1
    out = json.loads(capsys.readouterr().out)
    got = {Path(r["run"]).name: [c["status"] for c in r["checks"]] for r in out["runs"]}
    assert got == EXPECTED
    assert all(r["evidence"] == "signed" and r["rule_version"] == RULE_VERSION for r in out["runs"])


def test_command_passes_on_a_clean_run_and_refuses_a_tampered_one(tmp_path, capsys):
    import shutil

    clean = EXAMPLES / "runs" / "two-approved-partials"
    assert cli_main(["authority", str(EXAMPLES / "refund-spec.json"), str(clean), "--key", KEY]) == 0
    bad = tmp_path / "run"
    shutil.copytree(clean, bad)
    blob = next(p for p in (bad / "blobs").iterdir() if b"rf-0004" in p.read_bytes())
    blob.write_bytes(blob.read_bytes().replace(b"900", b"100"))
    assert cli_main(["authority", str(EXAMPLES / "refund-spec.json"), str(bad), "--key", KEY]) == 1
    assert "did not verify" in capsys.readouterr().err



# ------------------------------------------------------------------ Codex review of 5e34735

def _signed(name):
    from kizari.store import DirBlobs, read_events

    d = EXAMPLES / "runs" / name
    return read_events(d / "events.jsonl"), DirBlobs(d / "blobs")


@pytest.mark.parametrize("part,field_name", [("grant_decision", "decision"), ("grant_decision", "grant_id"),
                                             ("grant_request", "amount"), ("grant_request", "object_ref"),
                                             ("grant_request", "action"), ("action", "amount"),
                                             ("action", "grant_ref")])
def test_review_1_material_fields_cannot_be_spec_constants(part, field_name):
    spec = json.loads(json.dumps(SPEC))
    spec[part]["fields"][field_name] = {"const": "approved"}
    events, blobs = _signed("scope-expiry-rejected")
    with pytest.raises(AuthorityError, match="must be read from the recorded events"):
        check_authority(events, blobs, spec)


def test_review_1_const_decision_is_refused_by_the_command(tmp_path, capsys):
    spec = json.loads(json.dumps(SPEC))
    spec["grant_decision"]["fields"]["decision"] = {"const": "approved"}
    sp = tmp_path / "spec.json"
    sp.write_text(json.dumps(spec))
    run = str(EXAMPLES / "runs" / "scope-expiry-rejected")
    assert cli_main(["authority", str(sp), run, "--key", KEY, "--json"]) == 2
    assert capsys.readouterr().out == ""  # no verdict at all


def test_review_1_unchanged_spec_still_rejects_the_rejected_approval():
    events, blobs = _signed("scope-expiry-rejected")
    rep = check_authority(events, blobs, SPEC)
    assert rep.checks[-1].status == NOT_AUTHORIZED and "not_approved" in " ".join(rep.checks[-1].reasons)


@pytest.mark.parametrize("drop", ["decision", "grant_ref", "object_ref"])
def test_review_1_required_mappings_must_be_present(drop):
    spec = json.loads(json.dumps(SPEC))
    for part in ("grant_decision", "action", "grant_request"):
        spec[part]["fields"].pop(drop, None)
    with pytest.raises(AuthorityError, match="must map"):
        check_authority([], {}, spec)


def test_review_2_same_id_with_different_facts_is_not_a_duplicate():
    t = _Tape()
    t.approval("ap-1")
    t.refund("x", ap_id="ap-1")
    t.refund("x", amount=1800)
    rep = t.check()
    assert _statuses(rep) == [AUTHORIZED, UNKNOWN]
    assert rep.checks[1].conflicts_with == rep.checks[0].seq and "conflicting_transaction" in _reasons(rep, 1)


@pytest.mark.parametrize("blank", ["", "   ", None])
def test_review_2_blank_ids_never_suppress_checks(blank):
    t = _Tape()
    t.refund(blank, order="D4120", amount=100)
    t.refund(blank, amount=1800)
    assert _statuses(t.check()) == [NO_GRANT_REQUIRED, NOT_AUTHORIZED]


def test_review_2_identical_repeat_is_still_counted_once():
    t = _Tape()
    t.approval("ap-1")
    t.refund("x", ap_id="ap-1")
    t.refund("x", ap_id="ap-1")
    assert _statuses(t.check()) == [AUTHORIZED, DUPLICATE]


def test_review_3_grant_without_action_scope_does_not_authorize():
    t = _Tape()
    t.w.append("approval.request", {"request_id": "ap-1", "details": {"order_id": "B2210", "amount_usd": 900}})
    t.decide("ap-1")
    t.refund("rf-1", ap_id="ap-1")
    t.approval("ap-2", action="exchange")
    t.refund("rf-2", ap_id="ap-2")
    t.approval("ap-3")
    t.refund("rf-3", ap_id="ap-3")
    rep = t.check()
    assert _statuses(rep) == [NOT_AUTHORIZED, NOT_AUTHORIZED, AUTHORIZED]
    assert "the grant names no action" in _reasons(rep, 0) and "'exchange'" in _reasons(rep, 1)


@pytest.mark.parametrize("bad", [-500, 0, -0.01])
def test_review_4_non_positive_amounts_never_restore_a_balance(bad):
    t = _Tape()
    t.approval("ap-1", max_uses=3)
    t.refund("rf-1", ap_id="ap-1", amount=bad)
    t.refund("rf-2", ap_id="ap-1", amount=700)
    t.refund("rf-3", ap_id="ap-1", amount=700)
    rep = t.check()
    assert rep.checks[0].status == UNKNOWN and "not positive" in _reasons(rep, 0)
    assert rep.checks[1].status == UNKNOWN  # an earlier use has no readable amount
    assert rep.checks[2].status == NOT_AUTHORIZED and "cumulative_amount: 140000" in _reasons(rep, 2)


def test_review_4_non_positive_grant_amount_is_malformed():
    t = _Tape()
    t.approval("ap-1", amount=-900)
    t.refund("rf-1", ap_id="ap-1")
    assert "grant_malformed" in _reasons(t.check())


def test_review_4_unlike_currencies_are_never_added_to_the_total():
    spec = _spec(grant_request__currency="details.currency", action__currency="result.currency")
    t = _Tape()
    t.approval("ap-1", amount=900, currency="USD", max_uses=2)
    t.refund("rf-1", ap_id="ap-1", currency="EUR")
    t.refund("rf-2", ap_id="ap-1", currency="USD")
    rep = t.check(spec)
    assert _statuses(rep) == [NOT_AUTHORIZED, AUTHORIZED]
    assert "currency" in _reasons(rep, 0)
    assert rep.grants[0].used_minor == 90000 and rep.grants[0].uses == [c.seq for c in rep.checks]


def test_review_4_positive_amounts_within_the_cap_are_authorized():
    t = _Tape()
    t.approval("ap-1", max_uses=3)
    for i, amount in enumerate((300, 300, 300)):
        t.refund(f"rf-{i}", ap_id="ap-1", amount=amount)
    assert _statuses(t.check()) == [AUTHORIZED] * 3


def test_review_5_unknown_use_still_counts_as_a_use():
    t = _Tape()
    t.approval("ap-1")
    t.refund("rf-1", ap_id="ap-1", amount=None)
    t.refund("rf-2", ap_id="ap-1")
    rep = t.check()
    assert _statuses(rep) == [UNKNOWN, NOT_AUTHORIZED] and "reuse" in _reasons(rep, 1)


def test_review_5_multi_use_grant_after_an_unknown_use_is_uncertain_not_authorized():
    t = _Tape()
    t.approval("ap-1", max_uses=2)
    t.refund("rf-1", ap_id="ap-1", amount=None)
    t.refund("rf-2", ap_id="ap-1", amount=100)
    rep = t.check()
    assert _statuses(rep) == [UNKNOWN, UNKNOWN] and "remaining_authority_uncertain" in _reasons(rep, 1)


# ------------------------------------------------------------------ Codex re-review of 917e55f: action scope

def _signed_run(tmp_path, request: dict):
    from kizari import LocalSigner
    from kizari.store import save_run

    signer = LocalSigner.from_seed(bytes(range(32)))
    w = RunWriter(actor="agent:test", signer=signer)
    w.append("run.start", {})
    req = w.append("approval.request", request)
    w.append("approval.decision", {"request_id": "ap", "decision": "approved"}, parent_id=req["event_id"])
    w.append("tool.result", {"tool": "issue_refund", "result": {"refund_id": "rf1", "order_id": "B2210",
                                                               "amount_usd": 900, "approval_id": "ap",
                                                               "status": "refunded"}})
    w.append("run.end", {"outcome": "completed"})
    d = tmp_path / "run"
    save_run(d, w.events, w.blobs)
    return str(d), signer.public_key.to_text()


_DETAILS = {"order_id": "B2210", "amount_usd": 900}


@pytest.mark.parametrize("request_", [{"request_id": "ap", "action": "exchange", "details": _DETAILS},
                                      {"request_id": "ap", "details": _DETAILS}], ids=["exchange", "no-action"])
def test_rereview_spec_without_action_mapping_is_refused_before_a_verdict(tmp_path, capsys, request_):
    run, key = _signed_run(tmp_path, request_)
    assert cli_main(["authority", str(EXAMPLES / "refund-spec.json"), run, "--key", key]) == 1
    assert "not_authorized" in capsys.readouterr().out
    spec = json.loads(json.dumps(SPEC))
    del spec["grant_request"]["fields"]["action"]
    sp = tmp_path / "spec.json"
    sp.write_text(json.dumps(spec))
    assert cli_main(["authority", str(sp), run, "--key", key]) == 2
    out = capsys.readouterr()
    assert out.out == "" and "grant_request must map action" in out.err


def test_rereview_valid_refund_approval_control_passes(tmp_path, capsys):
    run, key = _signed_run(tmp_path, {"request_id": "ap", "action": "refund", "details": _DETAILS})
    assert cli_main(["authority", str(EXAMPLES / "refund-spec.json"), run, "--key", key]) == 0
    assert ": authorized" in capsys.readouterr().out
