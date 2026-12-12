"""Signed report format: sign, verify, and every way a check should fail."""

import json

import pytest

from kizari import LocalSigner
from kizari.bundle import BundleRun, KeyInfo, write_bundle
from kizari.cli import main as cli_main
from kizari.report import decimals_as_text, find_floats, report_hash, sign_report, verify_report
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
    assert "sign" not in listed and "replay" not in listed
    assert cli_main(["replay", "l0", "x"]) == 2
    assert "not included in the open source package" in capsys.readouterr().err
