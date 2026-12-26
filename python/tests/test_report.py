"""Signed report format: sign, verify, and every way a check should fail."""

import json

import pytest

from kizari import LocalSigner
from kizari.bundle import BundleRun, KeyInfo, write_bundle
from kizari.cli import main as cli_main
from kizari.canonical import canonical_bytes
from kizari.report import (AUDIENCES, REVIEW_CHECKS, attestation_bytes, decimals_as_text, find_floats, report_hash,
                           review_bytes, same_person, sign_report, sign_review, verify_report)
from kizari_runs import build_run

PDF = b"%PDF-1.4 demo report\n"


@pytest.fixture(scope="module")
def investigator():
    return LocalSigner.from_seed(bytes(range(100, 132)))


@pytest.fixture()
def bundle(tmp_path, signer):
    w = build_run(signer, run_id="01JFRUN0000000000000000001")
    path = tmp_path / "case.zip"
    h = write_bundle(path, [BundleRun(events=w.events, blobs=w.blobs)], keys=[KeyInfo(signer.public_key)],
                     case={"id": "cs_1", "title": "t"}, created_at="2026-12-14T12:00:00Z")
    return path, h


def _report(bundle_hash):
    return {"case": {"id": "cs_1", "title": "Refund incident"}, "bundle_hash": bundle_hash,
            "sections": [{"n": 1, "title": "Summary", "markdown": "It happened."}],
            "replays": [{"result": {"rate": "0.95", "n": 20}}]}


def _doc(investigator, bundle_hash, pdf=PDF, **kw):
    kw.setdefault("supersedes", None)
    return sign_report(_report(bundle_hash), pdf_bytes=pdf, bundle_hash=bundle_hash, report_id="KR-1", version=1,
                       issued_at="2026-12-14T12:00:00Z", issuer="Kizari", investigator="Ana", signer=investigator,
                       **kw)


def test_round_trip_with_everything(bundle, investigator, signer):
    path, h = bundle
    doc = _doc(investigator, h)
    res = verify_report(doc, pdf=PDF, bundle=path, trusted_keys=[investigator.public_key],
                        bundle_keys=[signer.public_key])
    assert res.ok, res.issues
    assert res.pdf_checked and res.bundle_checked and res.key_source == "supplied"
    assert res.report_hash == doc["attestation"]["report_hash"] == report_hash(doc["report"])


def test_key_from_report_is_a_warning(bundle, investigator):
    res = verify_report(_doc(investigator, bundle[1]))
    assert res.ok and any(i.code == "key_from_report" for i in res.issues)


def test_anchor_later_than_the_signature_is_a_warning(tmp_path, signer, investigator):
    from kizari.anchor import TSA, Leaf, create_anchor
    from kizari.events import event_hash
    from kizari_fake_tsa import FakeTSA
    import datetime as dt

    w = build_run(signer, run_id="01JFRUN0000000000000000001")
    tsa = FakeTSA(clock=dt.datetime(2026, 12, 14, 13, 0, tzinfo=dt.timezone.utc))  # an hour after signing
    leaf = Leaf(w.events[-1]["run_id"], w.events[-1]["seq"], event_hash(w.events[-1]))
    anchor = create_anchor([leaf], tsas=[TSA("fake", "http://fake")], transport=tsa.transport, roots=[tsa.root],
                           now=dt.datetime(2026, 12, 14, 13, 0, tzinfo=dt.timezone.utc))
    path = tmp_path / "case.zip"
    h = write_bundle(path, [BundleRun(events=w.events, blobs=w.blobs)], keys=[KeyInfo(signer.public_key)],
                     created_at="2026-12-14T12:00:00Z")
    res = verify_report(_doc(investigator, h), bundle=path, trusted_keys=[investigator.public_key],
                        anchors=[anchor.document()], tsa_roots=[tsa.root])
    assert res.ok and res.anchored_at == "2026-12-14T13:00:00Z"
    warn = [i for i in res.issues if i.code == "anchor_after_signature"]
    assert warn and warn[0].severity == "warning" and "2026-12-14T12:00:00Z" in warn[0].message
    early = FakeTSA(clock=dt.datetime(2026, 12, 14, 11, 0, tzinfo=dt.timezone.utc))
    anchor = create_anchor([leaf], tsas=[TSA("fake", "http://fake")], transport=early.transport, roots=[early.root],
                           now=dt.datetime(2026, 12, 14, 11, 0, tzinfo=dt.timezone.utc))
    res = verify_report(_doc(investigator, h), bundle=path, trusted_keys=[investigator.public_key],
                        anchors=[anchor.document()], tsa_roots=[early.root])
    assert res.ok and not any(i.code == "anchor_after_signature" for i in res.issues)


def test_edited_content_fails(bundle, investigator):
    doc = _doc(investigator, bundle[1])
    doc["report"]["sections"][0]["markdown"] = "It did not happen."
    assert "report_hash_mismatch" in verify_report(doc).codes()


@pytest.mark.parametrize("field,value", [("investigator", "Bob"), ("version", 2), ("issued_at", "2027-01-01T00:00:00Z"),
                                         ("pdf_sha256", "sha256:" + "0" * 64)])
def test_edited_attestation_fails(bundle, investigator, field, value):
    doc = _doc(investigator, bundle[1])
    doc["attestation"][field] = value
    assert "bad_signature" in verify_report(doc).codes()


def test_other_pdf_fails(bundle, investigator):
    assert "pdf_mismatch" in verify_report(_doc(investigator, bundle[1]), pdf=PDF + b" ").codes()


def test_untrusted_key_fails(bundle, investigator, attacker):
    doc = _doc(investigator, bundle[1])
    assert "unknown_key" in verify_report(doc, trusted_keys=[attacker.public_key]).codes()


def test_resigned_by_attacker_fails_against_pinned_key(bundle, investigator, attacker):
    doc = _doc(attacker, bundle[1])
    assert verify_report(doc).ok  # self-consistent, which is why the key must be pinned
    assert "unknown_key" in verify_report(doc, trusted_keys=[investigator.public_key]).codes()


def test_swapped_public_key_fails(bundle, investigator, attacker):
    doc = _doc(investigator, bundle[1])
    doc["attestation"]["public_key"] = attacker.public_key.to_text()
    assert "bad_attestation" in verify_report(doc).codes()


def test_other_bundle_fails(tmp_path, bundle, investigator, signer):
    w = build_run(signer, run_id="01JFRUN0000000000000000002")
    other = tmp_path / "other.zip"
    write_bundle(other, [BundleRun(events=w.events, blobs=w.blobs)], keys=[KeyInfo(signer.public_key)])
    assert "bundle_mismatch" in verify_report(_doc(investigator, bundle[1]), bundle=other).codes()


def test_damaged_bundle_fails(tmp_path, bundle, investigator):
    path, h = bundle
    bad = tmp_path / "bad.zip"
    data = bytearray(path.read_bytes())
    data[len(data) // 3] ^= 0xFF
    bad.write_bytes(bytes(data))
    codes = verify_report(_doc(investigator, h), bundle=bad).codes()
    assert codes & {"bundle_failed", "bundle_mismatch"}


def test_report_naming_other_bundle_is_refused(investigator):
    with pytest.raises(ValueError):
        sign_report(_report("sha256:" + "1" * 64), pdf_bytes=PDF, bundle_hash="sha256:" + "2" * 64, report_id="r",
                    version=1, issued_at="t", issuer="i", investigator="a", signer=investigator)


def test_floats_are_refused_and_converted(investigator):
    rep = _report("sha256:" + "1" * 64)
    rep["replays"][0]["result"]["rate"] = 0.95
    assert find_floats(rep) == ["$.replays[0].result.rate"]
    with pytest.raises(ValueError, match="decimal text"):
        sign_report(rep, pdf_bytes=PDF, bundle_hash=rep["bundle_hash"], report_id="r", version=1, issued_at="t",
                    issuer="i", investigator="a", signer=investigator)
    assert decimals_as_text(rep)["replays"][0]["result"]["rate"] == "0.95"
    assert decimals_as_text({"a": [1.0, 2, True, None]}) == {"a": ["1.0", 2, True, None]}


@pytest.mark.parametrize("doc", [None, [], {"format": "x"}, {"format": "kizari-report", "format_version": "9"},
                                 {"format": "kizari-report", "format_version": "0.1", "report": {},
                                  "attestation": {"format": "kizari-report-attestation/0.1"}}])
def test_garbage_never_raises(doc):
    assert not verify_report(doc).ok


def test_unreadable_file(tmp_path):
    p = tmp_path / "r.json"
    p.write_text("{nope")
    assert "bad_report_file" in verify_report(p).codes()


def test_cli(tmp_path, bundle, investigator, signer, capsys):
    path, h = bundle
    rj, rp = tmp_path / "report.json", tmp_path / "report.pdf"
    rj.write_text(json.dumps(_doc(investigator, h)))
    rp.write_bytes(PDF)
    args = ["verify-report", str(rj), "--pdf", str(rp), "--bundle", str(path), "--key",
            investigator.public_key.to_text(), "--bundle-key", signer.public_key.to_text()]
    assert cli_main(args) == 0
    assert "VERIFIED report" in capsys.readouterr().out
    rp.write_bytes(PDF + b"x")
    assert cli_main(args + ["--json"]) == 1
    out = json.loads(capsys.readouterr().out)
    assert not out["ok"] and any(i["code"] == "pdf_mismatch" for i in out["issues"])


def test_sign_without_builder_says_so(monkeypatch, capsys):
    import sys

    monkeypatch.setitem(sys.modules, "kizari_report.cli", None)
    assert cli_main(["sign", "x"]) == 2
    err = capsys.readouterr().err
    assert "kizari-report" in err and "not included in the open source package" in err


def test_closed_commands_are_not_listed_without_their_packages(monkeypatch, capsys):
    import sys

    monkeypatch.setitem(sys.modules, "kizari_report.cli", None)
    monkeypatch.setitem(sys.modules, "kizari_replay.cli", None)
    with pytest.raises(SystemExit):
        cli_main(["--help"])
    out = capsys.readouterr().out
    assert "verify" in out and "{" in out
    listed = out[out.index("{") + 1:out.index("}")].split(",")
    assert not {"sign", "replay"} & set(listed) and "review" in listed
    assert cli_main(["replay", "l0", "x"]) == 2
    assert "not included in the open source package" in capsys.readouterr().err


# ---- audience and second review ----

YES = {k: True for k in REVIEW_CHECKS}
LATER = "2026-12-14T15:00:00Z"


@pytest.fixture(scope="module")
def reviewer():
    return LocalSigner.from_seed(bytes(range(60, 92)))


def _for(investigator, audience, version=1, name="Ana"):
    h = "sha256:" + "1" * 64
    return sign_report({**_report(h), "audience": audience}, pdf_bytes=PDF, bundle_hash=h, report_id="KR-1",
                       version=version, issued_at="2026-12-14T12:00:00Z", issuer="Kizari", investigator=name,
                       signer=investigator)


def _review(doc, signer, **kw):
    args = {"reviewer": "Ben Reviewer", "decision": "approve", "checks": YES, "conflicts": "none",
            "reviewed_at": LATER, "signer": signer, **kw}
    return sign_review(doc, **args)


def _resign(review, signer, **changes):
    """A review that a holder of the key could sign without using sign_review."""
    r = {**review, **changes}
    return {**r, "sig": signer.sign(review_bytes(r))}


@pytest.mark.parametrize("audience", ["insurer", "dispute"])
def test_outside_reports_need_an_approving_review(investigator, reviewer, audience):
    doc = _for(investigator, audience)
    keys = {"trusted_keys": [investigator.public_key], "reviewer_keys": [reviewer.public_key]}
    alone = verify_report(doc, **keys)
    assert alone.codes() == {"review_missing"} and alone.review_required and not alone.review_checked
    res = verify_report(doc, pdf=PDF, review=_review(doc, reviewer), **keys)
    assert res.ok and not res.issues, res.issues
    assert (res.audience, res.review_decision, res.reviewer) == (audience, "approve", "Ben Reviewer")


@pytest.mark.parametrize("audience", ["internal", "customer"])
def test_other_audiences_need_no_review(investigator, audience):
    res = verify_report(_for(investigator, audience), trusted_keys=[investigator.public_key])
    assert res.ok and res.audience == audience and not res.review_required


def test_a_report_from_before_audiences_verifies_as_before(bundle, investigator):
    doc = _doc(investigator, bundle[1])
    assert "audience" not in doc["attestation"]
    res = verify_report(doc, trusted_keys=[investigator.public_key])
    assert res.ok and res.audience is None and not res.review_required


def test_the_audience_cannot_be_changed_or_dropped(investigator):
    doc = _for(investigator, "insurer")
    for where in ("report", "attestation"):
        for value in ("customer", None):
            bad = json.loads(json.dumps(doc))
            if value is None:
                del bad[where]["audience"]
            else:
                bad[where]["audience"] = value
            codes = verify_report(bad).codes()
            assert {"audience_mismatch" if value else "bad_audience", "review_missing"} <= codes
            assert codes & {"report_hash_mismatch", "bad_signature"}
    with pytest.raises(ValueError, match="audience"):
        _for(investigator, "press")
    for odd in ("press", None, 1, ["insurer"]):
        bad = json.loads(json.dumps(doc))
        bad["report"]["audience"] = bad["attestation"]["audience"] = odd
        assert "bad_audience" in verify_report(bad).codes()


def test_the_investigator_cannot_review_their_own_report(investigator, reviewer):
    doc = _for(investigator, "insurer")
    with pytest.raises(ValueError, match="another key"):
        _review(doc, investigator)
    with pytest.raises(ValueError, match="another person"):
        _review(doc, reviewer, reviewer=" ANA ")
    good = _review(doc, reviewer)
    same_key = _resign(good, investigator, key_id=investigator.key_id,
                       public_key=investigator.public_key.to_text())
    assert "review_not_independent" in verify_report(doc, review=same_key).codes()
    same_name = _resign(good, reviewer, reviewer="ana")
    assert verify_report(doc, review=same_name, reviewer_keys=[reviewer.public_key]).codes() == {"review_not_independent"}


def test_a_review_fits_one_signed_report_only(investigator, reviewer):
    v1, v2 = _for(investigator, "insurer"), _for(investigator, "insurer", version=2)
    assert verify_report(v2, review=_review(v1, reviewer), reviewer_keys=[reviewer.public_key]).codes() == {"review_mismatch"}
    # The same content signed again under another investigator's name is another report.
    renamed = _for(investigator, "insurer", name="Cy")
    assert renamed["attestation"]["report_hash"] == v1["attestation"]["report_hash"]
    assert verify_report(renamed, review=_review(v1, reviewer), reviewer_keys=[reviewer.public_key]).codes() == {"review_mismatch"}


def test_changed_or_untrusted_reviews_fail(investigator, reviewer):
    doc = _for(investigator, "dispute")
    good = _review(doc, reviewer)
    for change in ({"conflicts": "a tie"}, {"notes": "x"}, {"reviewed_at": "2026-12-15T00:00:00Z"},
                   {"reviewer": "Someone Else"}, {"sig": "ed25519:AAAA"}, {"extra": 1}):
        assert "bad_review_signature" in verify_report(doc, review={**good, **change}).codes(), change
    codes = verify_report(doc, review=good, reviewer_keys=[investigator.public_key]).codes()
    assert codes == {"unknown_reviewer_key"}
    # A key known only from the review shows nobody who made it: not enough when a review is required.
    res = verify_report(doc, review=good, trusted_keys=[investigator.public_key])
    assert res.codes() == {"reviewer_key_not_given"} and res.review_decision == "approve"
    assert verify_report(doc, review=good, reviewer_keys=[]).codes() == {"unknown_reviewer_key"}
    assert verify_report(doc, review=good, reviewer_keys=[reviewer.public_key]).ok
    swapped = _resign(good, reviewer, public_key=investigator.public_key.to_text())
    assert verify_report(doc, review=swapped, reviewer_keys=[reviewer.public_key]).codes() == {"bad_review"}
    # An ordinary report does not need the review, so there it stays a warning.
    plain = _for(investigator, "customer")
    res = verify_report(plain, review=_review(plain, reviewer))
    assert res.ok and any(i.code == "reviewer_key_from_review" for i in res.issues)


def test_a_returned_report_fails_with_the_reasons(investigator, reviewer):
    doc = _for(investigator, "insurer")
    checks = {**YES, "limits_stated": False}
    with pytest.raises(ValueError, match="reasons"):
        _review(doc, reviewer, decision="return", checks=checks)
    res = verify_report(doc, review=_review(doc, reviewer, decision="return", checks=checks, notes="Name the gap."),
                        reviewer_keys=[reviewer.public_key])
    assert res.codes() == {"review_returned"} and any("Name the gap." in i.message for i in res.issues)
    # A returned ordinary report does not pass as reviewed either.
    plain = _for(investigator, "customer")
    returned = _review(plain, reviewer, decision="return", notes="No.")
    assert verify_report(plain, review=returned).codes() == {"review_returned"}


def test_an_approval_needs_every_check(investigator, reviewer):
    doc = _for(investigator, "insurer")
    good = _review(doc, reviewer)
    for checks in ({**YES, "findings_follow": False}, {k: True for k in list(YES)[1:]}, {**YES, "more": True},
                   {**YES, "findings_follow": 1}):
        with pytest.raises(ValueError):
            _review(doc, reviewer, checks=checks)
        assert verify_report(doc, review=_resign(good, reviewer, checks=checks)).codes() == {"bad_review"}
    with pytest.raises(ValueError, match="conflicts"):
        _review(doc, reviewer, conflicts=" ")


def test_a_review_dated_before_the_report_is_a_warning(investigator, reviewer):
    doc = _for(investigator, "insurer")
    res = verify_report(doc, review=_review(doc, reviewer, reviewed_at="2026-12-13T00:00:00Z"),
                        reviewer_keys=[reviewer.public_key])
    assert res.ok and any(i.code == "review_before_signature" for i in res.issues)


@pytest.mark.parametrize("review", [[], "no-such-file.json", {"format": "x"}, {"format": "kizari-report-review/0.1"}, 7])
def test_garbage_reviews_never_raise(investigator, review):
    assert "bad_review" in verify_report(_for(investigator, "insurer"), review=review).codes()


@pytest.mark.parametrize("text", ["null", "false", "0", '""', "[]", "{}", "{nope"])
def test_a_review_file_with_anything_else_in_it_is_not_an_approval(tmp_path, investigator, reviewer, capsys, text):
    doc = _for(investigator, "insurer")
    rj, rv = tmp_path / "report.json", tmp_path / "review.json"
    rj.write_text(json.dumps(doc))
    rv.write_text(text)
    for path in (rv, tmp_path / "missing.json"):
        assert verify_report(doc, review=path, reviewer_keys=[reviewer.public_key]).codes() == {"bad_review"}
        assert cli_main(["verify-report", str(rj), "--review", str(path), "--reviewer-key",
                         reviewer.public_key.to_text()]) == 1
        assert "FAILED report" in capsys.readouterr().out


def _released_0_5_0_accepts(doc, key):
    """The checks of the released verifier that decide on a report.json, frozen here."""
    att = doc["attestation"]
    return (doc["format"] == "kizari-report" and doc["format_version"] == "0.1"
            and att["format"] == "kizari-report-attestation/0.1" and report_hash(doc["report"]) == att["report_hash"]
            and key.verify(b"kizari-report/0.1\n" + canonical_bytes({k: v for k, v in att.items() if k != "sig"}),
                           att["sig"]))


def test_released_verifiers_refuse_reports_that_name_an_audience(bundle, investigator):
    assert _released_0_5_0_accepts(_doc(investigator, bundle[1]), investigator.public_key)
    for audience in AUDIENCES:
        doc = _for(investigator, audience)
        assert not _released_0_5_0_accepts(doc, investigator.public_key)
        # Relabelled as the old format, the signature no longer fits, for old and new verifiers alike.
        old = json.loads(json.dumps(doc))
        old["format_version"], old["attestation"]["format"] = "0.1", "kizari-report-attestation/0.1"
        assert not _released_0_5_0_accepts(old, investigator.public_key)
        assert {"bad_signature", "bad_audience"} <= verify_report(old).codes()


def test_the_format_and_the_audience_go_together(bundle, investigator):
    # Validly signed, but by something that does not follow the format.
    def signed(doc):
        att = doc["attestation"]
        att["report_hash"] = report_hash(doc["report"])
        att["sig"] = investigator.sign(attestation_bytes(att))
        return doc

    old = _doc(investigator, bundle[1])
    old["report"]["audience"] = old["attestation"]["audience"] = "insurer"
    assert verify_report(signed(old)).codes() == {"bad_audience", "review_missing"}
    new = _for(investigator, "insurer")
    del new["report"]["audience"], new["attestation"]["audience"]
    assert verify_report(signed(new)).codes() == {"bad_audience"}
    mixed = _for(investigator, "insurer")
    mixed["format_version"] = "0.1"
    assert verify_report(mixed).codes() == {"bad_attestation"}


# The verification page is tested with the same pairs, so the two never disagree about a name.
SAME_NAMES = [("Ana Weiß", "ANA WEISS"), ("Ana WEIẞ", "ana weiß"), ("José", "JOSE\u0301"), ("Ana\u00a0 Li", " ana li\ufeff"),
              ("ΝΙΚΟΣ", "νικος"), ("Ａｎａ", "ana"), ("ﬁona", "FIONA"), ("Ana\x85Li", "ana\u2003li")]
OTHER_NAMES = [("Ana", "Anna"), ("José", "Jose"), ("Ana Li", "AnaLi")]


def test_names_are_compared_without_case_spacing_or_compatibility_forms(investigator, reviewer):
    for a, b in SAME_NAMES:
        assert same_person(a, b) and same_person(b, a), (a, b)
    for a, b in OTHER_NAMES:
        assert not same_person(a, b), (a, b)
    with pytest.raises(ValueError, match="another person"):
        _review(_for(investigator, "insurer", name="Ana Weiß"), reviewer, reviewer="ana weiss")


def test_garbage_inside_a_review_never_raises(investigator, reviewer):
    doc = _for(investigator, "insurer")
    good = _review(doc, reviewer)
    for k in list(good):
        for v in (None, 1.5, [], {}, "\ud800", True):
            assert not verify_report(doc, review={**good, k: v}).ok, (k, v)


def test_cli_checks_the_second_review(tmp_path, investigator, reviewer, capsys):
    doc = _for(investigator, "insurer")
    rj, rv = tmp_path / "report.json", tmp_path / "review.json"
    rj.write_text(json.dumps(doc))
    rv.write_text(json.dumps(_review(doc, reviewer)))
    args = ["verify-report", str(rj), "--key", investigator.public_key.to_text()]
    assert cli_main(args) == 1
    assert "review_missing" in capsys.readouterr().out
    args += ["--review", str(rv), "--reviewer-key", reviewer.public_key.to_text()]
    assert cli_main(args) == 0
    out = capsys.readouterr().out
    assert "for      insurer" in out and "approve by Ben Reviewer" in out and "VERIFIED report" in out
    assert cli_main(args + ["--json"]) == 0
    assert json.loads(capsys.readouterr().out)["review_decision"] == "approve"


# ---- kizari review: the reviewer signs with the open package alone ----

ALL = [a for c in REVIEW_CHECKS for a in ("--confirm", c)]


@pytest.fixture()
def desk(bundle, investigator, tmp_path):
    """The reviewer's folder and key file, and what they type."""
    path, h = bundle
    doc = sign_report({**_report(h), "audience": "insurer"}, pdf_bytes=PDF, bundle_hash=h, report_id="KR-1", version=1,
                      issued_at="2026-12-14T12:00:00Z", issuer="Kizari", investigator="Ana", signer=investigator)
    work = tmp_path / "desk"
    work.mkdir()
    (work / "report.json").write_text(json.dumps(doc))
    (work / "report.pdf").write_bytes(PDF)
    (work / "case.zip").write_bytes(path.read_bytes())
    key = tmp_path / "reviewer.key"
    assert cli_main(["keygen", str(key)]) == 0

    def review(*extra, decision="approve", ikey=None):
        return cli_main(["review", str(work), "--key", str(key), "--reviewer", "Ben Reviewer", "--investigator-key",
                         ikey or investigator.public_key.to_text(), "--conflicts", "none", "--decision", decision,
                         "--reviewed-at", LATER, *extra])

    return work, key, review


def test_a_review_is_signed_without_the_report_builder(desk, investigator, monkeypatch, capsys):
    import sys

    from kizari.keyd import load_key_file

    monkeypatch.setitem(sys.modules, "kizari_report", None)
    monkeypatch.setitem(sys.modules, "kizari_report.cli", None)
    work, key, review = desk
    assert review(*ALL) == 0
    assert "approved KR-1 v1 by Ben Reviewer" in capsys.readouterr().out
    check = ["verify-report", str(work / "report.json"), "--pdf", str(work / "report.pdf"), "--bundle",
             str(work / "case.zip"), "--key", investigator.public_key.to_text()]
    assert cli_main(check) == 1
    assert cli_main(check + ["--review", str(work / "review.json"), "--reviewer-key",
                             load_key_file(key).public_key.to_text()]) == 0
    assert review(*ALL) == 2 and "never overwritten" in capsys.readouterr().err


def test_a_review_is_refused_when_something_is_wrong(desk, investigator, tmp_path, capsys):
    work, _, review = desk

    def refused(text, *a, **kw):
        assert review(*a, **kw) == 2
        assert text in capsys.readouterr().err
        assert not (work / "review.json").exists()

    refused("needs every check", "--confirm", "limits_stated")
    refused("unknown check", *ALL, "--confirm", "looks_fine")
    refused("does not verify", *ALL, ikey=LocalSigner.from_seed(bytes(range(3, 35))).public_key.to_text())
    refused("review failed", *ALL, ikey="ed25519:nonsense")
    # Evidence that fails can be returned with reasons but not approved.
    (work / "case.zip").write_bytes(b"not a bundle")
    refused("cannot be approved", *ALL)
    reasons = tmp_path / "reasons.txt"
    reasons.write_text("The evidence does not verify.")
    assert review("--notes-file", str(reasons), decision="return") == 0
    assert json.loads((work / "review.json").read_text())["decision"] == "return"


def test_a_malformed_report_file_is_refused(desk, investigator, tmp_path, monkeypatch, capsys):
    from pathlib import Path as P

    work, _, review = desk
    good = json.loads((work / "report.json").read_text())
    other = tmp_path / "other.json"
    other.write_text(json.dumps(good))  # even a report that verifies must not stand in for this one
    opened = []
    real = P.read_bytes
    monkeypatch.setattr(P, "read_bytes", lambda self: opened.append(self) or real(self))
    att = good["attestation"]
    for bad in (json.dumps(str(other)), "null", "[]", "7", "{", "[" * 100_000, "{}",
                json.dumps({**good, "attestation": {**att, "key_id": ["x"]}}),
                json.dumps({**good, "attestation": {**att, "sig": {"a": 1}}}),
                json.dumps({**good, "attestation": {**att, "issued_at": 5}})):
        (work / "report.json").write_text(bad)
        assert review(*ALL) == 2
        assert "review failed: " in capsys.readouterr().err
        assert not (work / "review.json").exists()
    assert work / "report.json" in opened and other not in opened


@pytest.mark.parametrize("field", ["report_id", "report_hash", "pdf_sha256", "bundle_hash", "issued_at", "investigator",
                                   "key_id", "public_key", "sig"])
@pytest.mark.parametrize("value", [None, 5, ["x"], {"a": 1}])
def test_verify_report_does_not_raise_on_a_field_of_the_wrong_kind(investigator, field, value):
    doc = _for(investigator, "customer")
    doc["attestation"][field] = value
    for keys in (None, [investigator.public_key]):
        assert not verify_report(doc, pdf=PDF, trusted_keys=keys).ok


def test_a_signed_review_is_never_replaced(desk, tmp_path):
    import threading

    from kizari.report_review import ReviewRefused, write_review

    work, _, review = desk
    out = tmp_path / "out"
    out.mkdir()
    target = tmp_path / "elsewhere.json"
    try:
        (out / "review.json").symlink_to(target)  # points at nothing yet
    except OSError:
        pass  # Windows without the right to make links
    else:
        assert review(*ALL, "--out", str(out)) == 2 and not target.exists()
        (out / "review.json").unlink()
    (out / "review.json").write_text("kept")
    assert review(*ALL, "--out", str(out)) == 2 and (out / "review.json").read_text() == "kept"
    (out / "review.json").unlink()
    # Of many at once exactly one is written, and it stays.
    start, wrote = threading.Barrier(8), []

    def one(n):
        start.wait()
        try:
            write_review(out, {"n": n})
        except ReviewRefused:
            return
        wrote.append(n)

    threads = [threading.Thread(target=one, args=(n,)) for n in range(8)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert len(wrote) == 1 and json.loads((out / "review.json").read_text()) == {"n": wrote[0]}
