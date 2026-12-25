import copy
import datetime as dt
import json

import pytest
from kizari.cli import main
from kizari.crypto import LocalSigner
from kizari.policy_month import (
    ANCHOR_KIND,
    MonthError,
    anchor_subject,
    email_hash,
    build_record,
    check_record,
    month_bounds,
    previous_month,
    record_hash,
    sign_record,
    signed_bytes,
)
from test_policy import AUTHOR, POLICY, T1, T2, T3, T4, TENANT, content, history, three

JAN2 = "2027-01-02T03:00:00.000000Z"


def other():
    """A second policy of the same organisation, written in November."""
    body = content(50, text="Discounts need a reason.")
    h = history((body, "active", "2026-11-05T00:00:00.000000Z", "2026-11-04T12:00:00.000000Z", ""))
    h["policy_id"] = "pol_ffffffffffffffffffff"
    from kizari.policy import version_hash
    v = h["versions"][0]
    v["hash"] = version_hash(tenant_id=TENANT, policy_id=h["policy_id"], **{k: v[k] for k in v if k not in ("content", "hash")})
    return h


def member_ack(version=1, at="2026-12-02T10:00:00.000000Z", doc=None):
    doc = doc or three()
    return {"policy_id": POLICY, "version": version, "version_hash": doc["versions"][version - 1]["hash"],
            "actor": AUTHOR, "acked_at": at}


def december(**kw):
    h = three()
    args = dict(member_acks=[member_ack(1, doc=h), member_ack(1, "2026-11-30T23:59:59.999999Z", h)],
                customer_acks=[{"policy_id": POLICY, "version": 2, "version_hash": h["versions"][1]["hash"],
                                "email": "dana@acme.example", "organisation": "Acme", "link_id": "pal_1",
                                "acked_at": "2026-12-15T08:00:00.000000Z"}],
                flags={POLICY: {"flags": 4, "runs": 3}}, made_at=JAN2)
    args.update(kw)
    return build_record(TENANT, "2026-12", [h, other()], **args)


def test_month_bounds_and_the_month_before():
    assert month_bounds("2026-12") == ("2026-12-01T00:00:00.000000Z", "2027-01-01T00:00:00.000000Z")
    assert previous_month(dt.datetime(2027, 1, 1, 0, 5, tzinfo=dt.timezone.utc)) == "2026-12"
    assert previous_month(dt.datetime(2026, 7, 31, tzinfo=dt.timezone.utc)) == "2026-06"
    for bad in ("2026-13", "2026-1", "26-12", None):
        with pytest.raises(MonthError):
            month_bounds(bad)


def test_the_record_lists_what_applied_when_and_what_was_written():
    rec = december()
    assert [p["policy_id"] for p in rec["policies"]] == ["pol_0a1b2c3d4e5f6a7b8c9d", "pol_ffffffffffffffffffff"]
    p = rec["policies"][0]
    h = three()
    assert p["head"] == {"version": 3, "hash": h["versions"][2]["hash"]} and p["title"] == "Refund limit"
    # Nothing applied before version 1 took effect; version 3 is a retirement and is listed as one.
    assert [(s["version"], s["state"], s["from"], s["until"]) for s in p["in_force"]] == [
        (1, "active", T1, T3), (2, "active", T3, T4), (3, "retired", T4, "2027-01-01T00:00:00.000000Z")]
    assert [w["version"] for w in p["written"]] == [1, 2, 3]
    # Only acknowledgements made in the month are kept.
    assert [a["acked_at"] for a in p["acknowledgements"]["members"]] == ["2026-12-02T10:00:00.000000Z"]
    # A customer is named by a hash of the email: never the address itself, and the same for any spelling of it.
    them = p["acknowledgements"]["customers"][0]
    assert "email" not in them and "dana@acme.example" not in json.dumps(rec)
    assert them["email_hash"] == email_hash(TENANT, " Dana@Acme.example ") != email_hash("tn_other", "dana@acme.example")
    assert p["flags"] == {"flags": 4, "runs": 3}
    # The November policy applied all month and nothing was written for it.
    q = rec["policies"][1]
    assert [(s["version"], s["from"]) for s in q["in_force"]] == [(1, "2026-12-01T00:00:00.000000Z")]
    assert q["written"] == [] and q["flags"] == {"flags": 0, "runs": 0}
    assert rec["stated"] == ["acknowledgements", "flags"] and rec["record_hash"] == record_hash(rec)
    res = check_record(rec, histories=[three(), other()])
    assert res.ok, res.problems
    assert res.rechecked == sorted([POLICY, "pol_ffffffffffffffffffff"]) and res.not_rechecked == []
    assert res.timestamp is None
    # Without histories the record still checks against its hash, and says what it could not work out.
    res = check_record(rec)
    assert res.ok and res.not_rechecked == res.to_json()["not_rechecked"] == sorted(p["policy_id"] for p in rec["policies"])


def test_a_policy_with_no_version_yet_is_not_in_the_record_and_later_versions_change_nothing():
    nov = build_record(TENANT, "2026-11", [three(), other()], made_at=JAN2)
    assert [p["policy_id"] for p in nov["policies"]] == ["pol_ffffffffffffffffffff"]
    assert check_record(nov, histories=[three(), other()]).ok
    jan = build_record(TENANT, "2027-01", [three()], made_at="2027-02-01T00:00:00.000000Z")
    p = jan["policies"][0]
    assert [(s["version"], s["state"]) for s in p["in_force"]] == [(3, "retired")] and p["written"] == []
    # December's record is the same whether built from today's history or a longer one.
    jan5 = "2027-01-05T00:00:00.000000Z"
    longer = history((content(100), "active", T1, T1, ""), (content(250), "active", T3, T2, "Limit raised after review"),
                     (content(250), "retired", T4, T4, "Agent switched off"), (content(300), "active", jan5, jan5, "Back"))
    assert december()["policies"][0]["in_force"] == build_record(TENANT, "2026-12", [longer], made_at=JAN2)["policies"][0]["in_force"]


def test_a_record_cannot_be_made_early_or_from_a_bad_history():
    with pytest.raises(MonthError, match="once the month has ended"):
        december(made_at="2026-12-31T23:00:00.000000Z")
    broken = three()
    broken["versions"][1]["note"] = "rewritten"
    with pytest.raises(MonthError, match="does not check out"):
        build_record(TENANT, "2026-12", [broken], made_at=JAN2)
    foreign = three()
    foreign["tenant_id"] = "tn_other"
    with pytest.raises(MonthError, match="another organisation"):
        build_record(TENANT, "2026-12", [foreign], made_at=JAN2)
    with pytest.raises(MonthError, match="names a hash"):
        december(member_acks=[{**member_ack(1), "version_hash": "sha256:" + "0" * 64}])
    with pytest.raises(MonthError, match="whole numbers"):
        december(flags={POLICY: {"flags": 1, "runs": 2}})


@pytest.mark.parametrize("tamper, problem", [
    (lambda r: r["policies"][0]["in_force"].pop(), "policy_mismatch"),
    (lambda r: r["policies"][0]["written"].pop(0), "policy_mismatch"),
    (lambda r: r["policies"].pop(1), "policy_missing"),
    (lambda r: r["policies"][0].update(title="Something else"), "policy_mismatch"),
    (lambda r: r["policies"][0]["acknowledgements"]["members"][0].update(version=2), "acknowledgement_mismatch"),
])
def test_a_changed_record_is_found(tamper, problem):
    rec = december()
    tamper(rec)
    res = check_record(rec, histories=[three(), other()])
    assert "record_hash_mismatch" in [p["problem"] for p in res.problems]
    # Rehashed after the change, it still differs from what the histories show (or names a wrong version).
    rec["record_hash"] = record_hash(rec)
    res = check_record(rec, histories=[three(), other()])
    assert not res.ok and problem in [p["problem"] for p in res.problems] and res.timestamp is None


def test_record_fields_are_checked():
    rec = december()
    rec["until"] = "2027-02-01T00:00:00.000000Z"
    rec["record_hash"] = record_hash(rec)
    assert [p["problem"] for p in check_record(rec).problems] == ["malformed"]
    rec = december()
    rec["made_at"] = "2026-12-31T00:00:00.000000Z"
    rec["record_hash"] = record_hash(rec)
    assert [p["problem"] for p in check_record(rec).problems] == ["made_before_month_end"]
    rec = december()
    rec["policies"].reverse()
    rec["record_hash"] = record_hash(rec)
    assert [p["problem"] for p in check_record(rec).problems] == ["malformed"]
    with pytest.raises(MonthError):
        check_record({"format": "kizari-policy-history/1"})
    # Signatures sit outside the hash, like the anchors: an unreadable one is a problem of its own.
    rec = december()
    rec["signatures"] = [{"by": "someone"}]
    assert [p["problem"] for p in check_record(rec).problems] == ["bad_signature"]


# ---------------------------------------------------------------------------- timestamps

def _anchor(rec, clock, *, revision=None, head=None, tenant=TENANT, month=None):
    from kizari.anchor import TSA, Leaf, create_anchor, proof_for
    from kizari_fake_tsa import FakeTSA

    _anchor.n = getattr(_anchor, "n", 0) + 1
    tsa = FakeTSA(f"Month Test TSA {_anchor.n}", clock=dt.datetime.fromisoformat(clock))
    subject = anchor_subject(tenant, month or rec["month"])
    leaves = [Leaf("run_other", 3, "sha256:" + "ab" * 32),
              Leaf(subject, revision or rec["revision"], head or rec["record_hash"], ANCHOR_KIND)]
    a = create_anchor(leaves, tsas=[TSA("fake", "http://fake")], transport=tsa.transport, roots=[tsa.root])
    return {"format": "kizari-anchor/0.1", "anchor": a.record,
            "proofs": [proof_for(a.leaves, i) for i, lf in enumerate(a.leaves) if lf.kind == ANCHOR_KIND]}, tsa.root


def test_a_timestamp_shows_when_the_record_existed():
    rec = december()
    doc, root = _anchor(rec, "2027-01-02T04:00:00+00:00")
    rec["anchors"] = [doc]
    res = check_record(rec, histories=[three(), other()], roots=[root])
    assert res.ok, res.problems
    assert res.timestamp["existed_by"] == "2027-01-02T04:00:00Z" and res.timestamp["signers"][0]["fingerprint"]
    assert res.timestamp["anchor_id"] == doc["anchor"]["anchor_id"]


@pytest.mark.parametrize("kw, problem", [
    ({"revision": 2}, "anchor_mismatch"),
    ({"head": "sha256:" + "cd" * 32}, "anchor_mismatch"),
    ({"tenant": "tn_other"}, "anchor_not_for_this_record"),
    ({"month": "2026-11"}, "anchor_not_for_this_record"),
])
def test_an_anchor_that_does_not_fit_is_a_problem(kw, problem):
    rec = december()
    doc, root = _anchor(rec, "2027-01-02T04:00:00+00:00", **kw)
    rec["anchors"] = [doc]
    assert [p["problem"] for p in check_record(rec, roots=[root]).problems] == [problem]


def test_a_timestamp_before_the_month_ended_or_from_an_unknown_authority_is_a_problem():
    rec = december()
    doc, root = _anchor(rec, "2026-12-31T22:00:00+00:00")
    rec["anchors"] = [doc]
    assert [p["problem"] for p in check_record(rec, roots=[root]).problems] == ["timestamped_before_month_end"]
    rec = december()
    doc, _ = _anchor(rec, "2027-01-02T04:00:00+00:00")
    rec["anchors"] = [doc]
    assert [p["problem"] for p in check_record(rec).problems] == ["anchor_invalid"]


def test_cli_checks_a_record(tmp_path, capsys):
    rec = december()
    doc, root = _anchor(rec, "2027-01-02T04:00:00+00:00")
    rec["anchors"] = [doc]
    from cryptography.hazmat.primitives.serialization import Encoding
    roots = tmp_path / "roots.pem"
    roots.write_bytes(root.public_bytes(Encoding.PEM))
    f, h1, h2 = tmp_path / "rec.json", tmp_path / "h1.json", tmp_path / "h2.json"
    f.write_text(json.dumps(rec))
    h1.write_text(json.dumps(three()))
    h2.write_text(json.dumps(other()))
    assert main(["policy", "month", str(f), "--history", str(h1), "--tsa-roots", str(roots)]) == 0
    out = capsys.readouterr().out
    assert "OK: record for 2026-12, 2 policies" in out and "timestamped by 2027-01-02T04:00:00Z" in out
    assert "not worked out again: pol_ffffffffffffffffffff" in out and "as the record keeper stated" in out
    assert main(["policy", "month", str(f), "--history", str(h1), "--history", str(h2), "--tsa-roots", str(roots),
                 "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["not_rechecked"] == []
    bad = copy.deepcopy(rec)
    bad["policies"][0]["flags"]["flags"] = 0
    f.write_text(json.dumps(bad))
    assert main(["policy", "month", str(f), "--tsa-roots", str(roots)]) == 1
    assert "record_hash_mismatch" in capsys.readouterr().out
    f.write_text("{")
    assert main(["policy", "month", str(f)]) == 2


@pytest.mark.parametrize("tamper", [
    lambda p: p.update(acknowledgements="none"),
    lambda p: p["acknowledgements"].update(members={"a": 1}),
    lambda p: p["acknowledgements"]["members"].append("someone"),
    lambda p: p["acknowledgements"]["members"][0].update(version="1"),
    lambda p: p["acknowledgements"]["members"][0].update(acked_at="2027-01-01T00:00:00.000000Z"),
    lambda p: p["acknowledgements"]["customers"][0].update(email_hash="dana@acme.example"),
    lambda p: p.update(flags={"flags": -1, "runs": 0}),
    lambda p: p.update(flags={"flags": 1, "runs": 2}),
    lambda p: p["in_force"][0].update(version=True),
    lambda p: p["in_force"][0].update(**{"from": "2026-11-30T00:00:00.000000Z"}),
    lambda p: p["written"][0].update(created_at="2026-11-01T00:00:00.000000Z"),
    lambda p: p.update(head=None),
])
def test_a_malformed_entry_is_reported_with_or_without_histories(tamper):
    rec = december()
    tamper(rec["policies"][0])
    rec["record_hash"] = record_hash(rec)
    for hs in ([], [three(), other()]):
        res = check_record(rec, histories=hs)
        assert not res.ok and {p["problem"] for p in res.problems} == {"malformed"}, res.problems
        assert res.problems[0]["policy"] == POLICY


def test_an_acknowledgement_cannot_predate_the_version_it_names():
    h = three()
    early = {**member_ack(2, "2026-12-02T10:00:00.000000Z", h)}   # version 2 was written on Dec 10
    with pytest.raises(MonthError, match="before that version was written"):
        december(member_acks=[early])
    rec = december()
    rec["policies"][0]["acknowledgements"]["members"][0].update(version=2, version_hash=h["versions"][1]["hash"])
    rec["record_hash"] = record_hash(rec)
    assert check_record(rec).ok   # without the history nothing says when version 2 was written
    assert [p["problem"] for p in check_record(rec, histories=[three(), other()]).problems] == \
        ["acknowledged_before_written"]
    # Made after the version was written, the same acknowledgement is kept.
    late = member_ack(2, "2026-12-11T00:00:00.000000Z", h)
    assert december(member_acks=[late])["policies"][0]["acknowledgements"]["members"][0]["version"] == 2


# ---------------------------------------------------------------------------- signatures

KEY, OTHER_KEY = LocalSigner.from_seed(b"\x01" * 32), LocalSigner.from_seed(b"\x02" * 32)


def signed(signer=KEY, at=JAN2):
    rec = december()
    rec["signatures"] = [sign_record(rec, signer, at)]
    return rec


def problems(rec, *keys):
    res = check_record(rec, signer_keys=[k.public_key for k in keys] if keys else None)
    return res, [p["problem"] for p in res.problems]


def test_a_signature_checks_with_the_published_key_and_leaves_the_hash_alone():
    rec = signed()
    assert rec["record_hash"] == december()["record_hash"] == record_hash(rec)
    res, bad = problems(rec, KEY)
    assert res.ok and bad == []
    assert res.signed == [{"key_id": KEY.key_id, "signed_at": JAN2}] and res.signatures_not_checked == []


def test_without_a_key_the_signature_is_reported_as_not_checked():
    res, bad = problems(signed())
    assert res.ok and bad == [] and res.signed == []
    assert res.signatures_not_checked == [{"key_id": KEY.key_id, "signed_at": JAN2}]
    assert check_record(december()).ok  # an unsigned record is as valid as before


def test_a_missing_other_or_broken_signature_is_a_problem_once_a_key_is_given():
    assert problems(december(), KEY)[1] == ["not_signed"]
    assert problems(signed(OTHER_KEY), KEY)[1] == ["unknown_signer"]
    forged = signed(OTHER_KEY)
    forged["signatures"][0]["key_id"] = KEY.key_id
    assert problems(forged, KEY)[1] == ["bad_signature"]
    moved = signed()
    moved["signatures"][0]["signed_at"] = "2027-01-03T03:00:00.000000Z"
    assert problems(moved, KEY)[1] == ["bad_signature"]
    for shape in ({}, None, [1], [{"key_id": KEY.key_id, "sig": "ed25519:AA"}]):
        rec = {**december(), "signatures": shape}
        assert problems(rec)[1] == ["bad_signature"], shape


def test_a_changed_record_fails_even_with_its_hash_made_again():
    rec = signed()
    rec["policies"][0]["flags"] = {"flags": 0, "runs": 0}
    assert "record_hash_mismatch" in problems(rec, KEY)[1] and problems(rec, KEY)[0].signed == []
    rec["record_hash"] = record_hash(rec)
    assert problems(rec, KEY)[1] == ["bad_signature"]


def test_one_good_signature_is_enough_when_the_key_was_replaced():
    rec = signed(OTHER_KEY)
    rec["signatures"].append(sign_record(rec, KEY, JAN2))
    res, bad = problems(rec, KEY)
    assert res.ok and [s["key_id"] for s in res.signed] == [KEY.key_id]
    assert [s["key_id"] for s in res.signatures_not_checked] == [OTHER_KEY.key_id]
    assert len(problems(rec, KEY, OTHER_KEY)[0].signed) == 2


def test_a_record_that_does_not_match_its_hash_is_not_signed():
    rec = december()
    rec["policies"] = []
    with pytest.raises(MonthError):
        sign_record(rec, KEY, JAN2)
    with pytest.raises(MonthError):
        sign_record(december(), KEY, "2027-01-01T00:00:00.000000Z")  # before it was made


def test_the_signed_bytes_are_fixed():
    assert signed_bytes("sha256:" + "ab" * 32, JAN2) == (
        b'{"kind":"kizari-policy-month-signature/1","record_hash":"sha256:' + b"ab" * 32
        + b'","signed_at":"2027-01-02T03:00:00.000000Z"}')


def test_the_command_checks_a_signature(tmp_path, capsys):
    f = tmp_path / "rec.json"
    f.write_text(json.dumps(signed()))
    assert main(["policy", "month", str(f)]) == 0
    assert "not checked: give the record keeper's published key" in capsys.readouterr().out
    assert main(["policy", "month", str(f), "--signer-key", KEY.public_key.to_text()]) == 0
    assert f"signed by {KEY.key_id}, a key you gave" in capsys.readouterr().out
    assert main(["policy", "month", str(f), "--signer-key", OTHER_KEY.public_key.to_text()]) == 1
    assert "unknown_signer" in capsys.readouterr().out
    f.write_text(json.dumps(december()))
    assert main(["policy", "month", str(f)]) == 0
    assert "not signed by the record keeper" in capsys.readouterr().out
