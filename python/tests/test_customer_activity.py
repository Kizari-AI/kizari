"""The activity record of one end customer checks offline and shows any change (end customers phase 6)."""

from __future__ import annotations

import copy
import json
from collections import Counter

import pytest

from kizari import LocalSigner
from kizari.bundle import BundleRun, KeyInfo, bundle_bytes
from kizari.cli import main as cli_main
from kizari.customer_activity import ActivityError, build_activity, check_activity, record_hash, window

from test_policy_groups import SIGNER, make_run

EXPORTER = LocalSigner.from_seed(bytes(range(100, 132)))
ACME = {"id": "acme", "kind": "organisation", "hashed": False}
PAT = {"id": "u_1", "account": "acme", "kind": "person", "hashed": False}


def entry(w, who, **over):
    return {"run_id": w.run_id, "customer": who["id"], "account": who.get("account"), "agent_id": "refund-bot",
            "agent_version": "1", "started_at": w.events[0]["ts"], "ended_at": w.events[-1]["ts"],
            "outcome": "completed", "event_count": len(w.events), "head_hash": w.head_hash,
            "events": dict(Counter(e["type"] for e in w.events)), **over}


def bundle(*ws, **kw):
    return bundle_bytes([BundleRun(events=w.events, blobs=w.blobs) for w in ws], keys=[KeyInfo(SIGNER.public_key)],
                        exporter="test", exporter_signer=EXPORTER, created_at="2026-12-22T00:00:00Z", **kw)[0]


def record(rows, signer=EXPORTER, **over):
    days = sorted(r["started_at"][:10] for r in rows)
    kw = dict(organisation={"id": "org_1", "name": "Vendor"}, customer={"key": "acme", "kind": "organisation", "hashed": False},
              first=days[0], last=days[-1], created_at="2026-12-22T00:00:00Z", runs=rows,
              stated={"name": "Acme Corp", "flags": {rows[0]["run_id"]: 1}, "cases": 0,
                      "removed": {"runs": 0, "counted_since": "2026-12-22T00:00:00Z"}}, signer=signer)
    return build_activity(**{**kw, **over})


@pytest.fixture()
def two():
    a, b = make_run(customer=ACME), make_run(customer=PAT)
    return a, b, record([entry(a, ACME), entry(b, PAT)])


def codes(res):
    return {p["problem"] for p in res.problems}


def test_a_record_checks_against_its_signature_and_its_evidence(two):
    a, b, doc = two
    res = check_activity(doc, bundles=[bundle(a, b)], exporter_keys=[EXPORTER.public_key], trusted_keys=[SIGNER.public_key])
    assert res.ok and res.signed, res.to_json()
    assert res.rechecked == sorted([a.run_id, b.run_id]) and res.not_rechecked == [] and res.warnings == []
    # With no evidence and no key the record still matches its hash, and says what was not checked.
    bare = check_activity(doc)
    assert bare.ok and not bare.signed and bare.rechecked == [] and len(bare.not_rechecked) == 2
    assert any("was not checked" in w for w in bare.warnings)
    part = check_activity(doc, bundles=[bundle(a)])
    assert part.ok and part.rechecked == [a.run_id] and part.not_rechecked == [b.run_id]


def test_any_change_to_the_record_shows(two):
    a, b, doc = two
    for change in (lambda d: d["runs"][0].update(outcome="failed"), lambda d: d["runs"].pop(),
                   lambda d: d["stated"].update(cases=3), lambda d: d["organisation"].update(name="Other")):
        bad = copy.deepcopy(doc)
        change(bad)
        res = check_activity(bad, exporter_keys=[EXPORTER.public_key])
        assert not res.ok, bad
        if len(bad["runs"]) == 2:
            assert "record_hash_mismatch" in codes(res)
        # Hashing it again does not help: the signature is over the old hash.
        bad["stated"]["flags"] = {k: v for k, v in bad["stated"]["flags"].items() if k in {r["run_id"] for r in bad["runs"]}}
        bad["record_hash"] = record_hash(bad)
        assert codes(check_activity(bad, exporter_keys=[EXPORTER.public_key])) == {"bad_signature"}
    other = LocalSigner.from_seed(bytes(32))
    assert codes(check_activity(doc, exporter_keys=[other.public_key])) == {"unknown_signer"}
    unsigned = {k: v for k, v in doc.items() if k != "signature"}
    assert check_activity(unsigned).ok
    assert codes(check_activity(unsigned, exporter_keys=[EXPORTER.public_key])) == {"not_signed"}


def test_a_record_that_does_not_match_its_evidence_is_refused(two):
    a, b, _ = two
    data = bundle(a, b)
    wrong = {"head_hash": "sha256:" + "0" * 64, "outcome": "failed", "agent_id": "other-bot",
             "events": {"run.start": 1, "tool.call": 0, "run.end": 2}, "customer": "u_2"}
    for k, v in wrong.items():
        res = check_activity(record([entry(a, ACME), entry(b, PAT, **{k: v})]), bundles=[data])
        assert codes(res) == {"run_mismatch"} and k in res.problems[0]["detail"], (k, res.problems)
    # A run of the end customer that the evidence holds and the record leaves out.
    res = check_activity(record([entry(a, ACME)]), bundles=[data])
    assert codes(res) == {"run_missing"} and res.problems[0]["run"] == b.run_id
    # Another end customer's run, or one with no label, is not this record's business.
    other, none = make_run(customer={**ACME, "id": "globex"}), make_run()
    assert check_activity(record([entry(a, ACME)]), bundles=[bundle(a, other, none)]).ok
    # A bundle that does not verify proves nothing.
    assert codes(check_activity(record([entry(a, ACME)]), bundles=[b"not a zip"])) == {"bundle_invalid"}


def test_a_listed_run_whose_label_cannot_be_read_is_not_passed():
    a = make_run(customer=ACME)
    unlabelled = make_run()
    res = check_activity(record([entry(a, ACME), entry(unlabelled, ACME)]), bundles=[bundle(a, unlabelled)])
    assert codes(res) == {"run_unreadable"} and "no end customer" in res.problems[0]["detail"]
    hidden = bundle(a, withheld={a.events[0]["payload_hash"]: "privileged"})
    res = check_activity(record([entry(a, ACME)]), bundles=[hidden])
    assert codes(res) == {"run_unreadable"} and res.rechecked == []


def test_a_record_lists_only_runs_of_its_end_customer_in_its_window(two):
    a, _, doc = two
    with pytest.raises(ActivityError, match="another end customer"):
        record([entry(a, {"id": "globex"})])
    with pytest.raises(ActivityError, match="did not start in the window"):
        record([entry(a, ACME)], first="2020-01-01", last="2020-01-31")
    with pytest.raises(ActivityError, match="listed twice"):
        record([entry(a, ACME), entry(a, ACME)])
    with pytest.raises(ActivityError, match="not well formed"):
        record([entry(a, ACME, event_count=9)])
    for first, last in [("2026-13-01", "2026-12-01"), ("2026-12-02", "2026-12-01"), ("2025-01-01", "2026-12-01"),
                        ("2026-12-1", "2026-12-02"), (None, "2026-12-02")]:
        with pytest.raises(ActivityError):
            window(first, last)
    assert not check_activity({**doc, "note": "added"}).ok
    for junk in ({**doc, "runs": None}, {**doc, "customer": []}, {**doc, "stated": 1}, {**doc, "signature": 1},
                 {**doc, "runs": [1]}, {**doc, "from": 5}):
        assert not check_activity(junk).ok
    with pytest.raises(ActivityError):
        check_activity([])


def test_an_empty_window_is_a_record_too():
    doc = record([entry(make_run(customer=ACME), ACME)], runs=[],
                 stated={"name": None, "flags": None, "cases": 0, "removed": None})
    assert check_activity(doc).ok and check_activity(doc).runs == 0


def test_cli(two, tmp_path, capsys):
    a, b, doc = two
    rec, zf = tmp_path / "activity.json", tmp_path / "evidence.zip"
    rec.write_text(json.dumps(doc))
    zf.write_bytes(bundle(a, b))
    args = ["customers", "verify", str(rec), "--bundle", str(zf), "--exporter-key", EXPORTER.public_key.to_text(),
            "--key", SIGNER.public_key.to_text()]
    assert cli_main(args) == 0
    out = capsys.readouterr().out
    assert "OK: 2 runs of acme" in out and "compared with the evidence: 2 of 2" in out and "cannot show it" in out
    assert cli_main([*args, "--json"]) == 0 and json.loads(capsys.readouterr().out)["ok"] is True
    doc["runs"][0]["outcome"] = "failed"
    rec.write_text(json.dumps(doc))
    assert cli_main(args) == 1 and "record_hash_mismatch" in capsys.readouterr().out
    rec.write_text("[]")
    assert cli_main(["customers", "verify", str(rec)]) == 2
