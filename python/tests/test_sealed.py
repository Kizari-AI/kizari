"""Bundle format 0.2: exhibits and findings sealed in the case, tamper checks and format 0.1 compatibility."""

from __future__ import annotations

import io
import json
import zipfile
from pathlib import Path

import pytest

import kizari
from kizari import LocalSigner
from kizari.bundle import (BundleError, BundleRun, KeyInfo, read_manifest, verify_bundle, write_bundle)
from kizari.canonical import canonical_bytes, sha256_hex
from kizari.cli import main as cli_main
from kizari.crypto import PublicKey
from kizari.report import sign_report, verify_report
from kizari.sealed import KIND_AUTHORITY, KIND_RECONCILE, Exhibit, FindingSpec
from kizari.store import DirBlobs, read_events

HERE = Path(__file__).resolve().parent
EXAMPLES = HERE.parent / "examples"
REC = EXAMPLES / "reconcile"
AUTH = EXAMPLES / "authority"
FIXTURES = HERE / "fixtures"
PDF = b"%PDF-1.4 sealed findings\n"
T1, T2 = "2026-12-12T10:00:00Z", "2026-12-13T10:00:00Z"


def _key(d: Path) -> PublicKey:
    return PublicKey.from_text((d / "runs" / "fixture-key.txt").read_text().strip())


def _run(d: Path) -> BundleRun:
    events = read_events(d / "events.jsonl")
    store = DirBlobs(d / "blobs")
    return BundleRun(events=events, blobs={e["payload_hash"]: store[e["payload_hash"]] for e in events})


def _case_inputs(name: str) -> tuple[FindingSpec, list[Exhibit], str]:
    """A reconcile case file, turned into bundle form the way `kizari bundle --reconcile` does."""
    doc = json.loads((REC / "cases" / f"{name}.json").read_text())
    claim = dict(doc["claim"])
    run_dir = (REC / "cases" / claim.pop("run")).resolve()
    claim.pop("key")
    rid = read_events(run_dir / "events.jsonl")[0]["run_id"]
    exhibits, ids = [], []
    for p in doc["exports"]:
        raw = (REC / "cases" / p).read_bytes()
        xid = json.loads(raw)["export"]["export_id"]
        exhibits.append(Exhibit(xid, raw))
        ids.append(xid)
    inp = {"run_id": rid, "family": doc["family"], "case": doc["case"], "claim": claim, "binding": doc["binding"],
           "exhibits": ids, "cutoff": doc["cutoff"], "synthetic": doc["synthetic"]}
    return FindingSpec(doc["case"], KIND_RECONCILE, inp), exhibits, run_dir.name


def _rec_bundle(path, cases, *, created_at=T1, prior=(), signer=None):
    specs, exhibits, run_names = [], [], set()
    for c in cases:
        s, x, r = _case_inputs(c)
        specs.append(s)
        exhibits += x
        run_names.add(r)
    runs = [_run(REC / "runs" / r) for r in sorted(run_names)]
    return write_bundle(path, runs, keys=[KeyInfo(_key(REC))], case={"id": "KZ-TEST", "title": "sealed"},
                        exhibits=exhibits, findings=specs, created_at=created_at, prior=list(prior),
                        exporter_signer=signer)


def _members(path) -> dict[str, bytes]:
    with zipfile.ZipFile(path) as z:
        return {n: z.read(n) for n in z.namelist()}


def _rewrite(path, out, *, files=None, edit=None, drop=()):
    """Forge a bundle: replace files, edit the manifest, then relist every hash as a forger would."""
    m = _members(path)
    manifest = json.loads(m.pop("manifest.json"))
    m.pop("manifest.sig", None)
    for name in drop:
        m.pop(name, None)
    for name, data in (files or {}).items():
        m[name] = data
    if edit:
        edit(manifest, m)
    manifest["files"] = {n: sha256_hex(d) for n, d in sorted(m.items())}
    m["manifest.json"] = canonical_bytes(manifest)
    with zipfile.ZipFile(out, "w") as z:
        for n in sorted(m):
            z.writestr(n, m[n])
    return out


ALL_CASES = sorted(p.stem for p in (REC / "cases").glob("*.json"))
# These two cases test that reconciliation ignores another scope's export. Their exports hold only
# another tenant's or account's records, so they must never be packaged into a bundle.
OUT_OF_SCOPE = ["record-06-wrong-tenant", "refund-07-other-account", "message-08-other-tenant", "access-09-other-tenant"]
SEALABLE = [c for c in ALL_CASES if c not in OUT_OF_SCOPE]


# ------------------------------------------------------------------ format 0.1 compatibility

def test_old_bundle_fixture_still_verifies():
    p = FIXTURES / "bundle-0.1.zip"
    res = verify_bundle(p, trusted_keys=[_key(REC)])
    assert res.ok, res.issues
    assert res.format_version == "0.1"
    assert res.bundle_hash == (FIXTURES / "bundle-0.1.sha256").read_text().strip()
    assert res.findings == [] and res.exhibits == []


def test_bundle_without_findings_is_still_written_as_0_1(tmp_path):
    """The current writer still produces format 0.1 when nothing is sealed.

    The fixture was written by verifier 0.1.0.dev0 and keeps its historical hash
    (checked above). The manifest records the writer's version, so a release
    changes the bundle hash and only that field. Everything else must match the
    fixture byte for byte.
    """
    out = tmp_path / "again.zip"
    h = write_bundle(out, [_run(REC / "runs" / "refund-b2210")], keys=[KeyInfo(_key(REC))],
                     case={"id": "KZ-FIXTURE-01", "title": "format 0.1 fixture"}, exporter="fixture",
                     created_at="2026-12-12T00:00:00Z")
    # Compare contents, not archive bytes: deflate output may differ between zlib builds.
    new, old = _members(out), _members(FIXTURES / "bundle-0.1.zip")
    new_manifest, old_manifest = json.loads(new.pop("manifest.json")), json.loads(old.pop("manifest.json"))
    assert new == old
    assert old_manifest["verifier_version"] == "0.1.0.dev0"
    assert new_manifest["verifier_version"] == kizari.__version__
    assert new_manifest["format_version"] == "0.1"
    new_manifest.pop("verifier_version"), old_manifest.pop("verifier_version")
    assert new_manifest == old_manifest
    res = verify_bundle(out, trusted_keys=[_key(REC)])
    assert res.ok and res.format_version == "0.1" and res.bundle_hash == h
    if kizari.__version__ == "0.1.0.dev0":
        assert h == (FIXTURES / "bundle-0.1.sha256").read_text().strip()


def test_format_0_1_cannot_carry_findings(tmp_path):
    b = tmp_path / "b.zip"
    _rec_bundle(b, ["refund-01-success"])

    def downgrade(m, files):
        m["format_version"] = "0.1"

    res = verify_bundle(_rewrite(b, tmp_path / "x.zip", edit=downgrade))
    assert "bad_manifest" in res.codes()

    def strip_entries(m, files):
        m["format_version"] = "0.1"
        m.pop("exhibits")
        m.pop("findings")

    res = verify_bundle(_rewrite(b, tmp_path / "y.zip", edit=strip_entries))
    assert "unexpected_file" in res.codes()  # 0.2 files are not part of format 0.1


# ------------------------------------------------------------------ positive controls

def test_all_in_scope_reconcile_cases_seal_and_recompute_to_the_expected_findings(tmp_path):
    b = tmp_path / "all.zip"
    _rec_bundle(b, SEALABLE)
    res = verify_bundle(b, trusted_keys=[_key(REC)])
    assert res.ok, [i for i in res.issues if i.severity == "error"]
    assert res.format_version == "0.2"
    assert [f.finding_id for f in res.findings] == SEALABLE
    assert all(f.ok for f in res.findings)
    m = _members(b)
    for c in SEALABLE:
        sealed = json.loads(m[f"findings/{c}.json"])
        assert sealed["result"] == json.loads((REC / "expected" / f"{c}.json").read_text()), c
    codes = {i.code for i in res.issues}
    assert "exhibit_time_exporter_clock" in codes


def test_authority_findings_seal_for_each_example_run(tmp_path):
    spec = json.loads((AUTH / "refund-spec.json").read_text())
    dirs = sorted(d for d in (AUTH / "runs").iterdir() if d.is_dir() and not d.name.startswith("__"))
    runs = [_run(d) for d in dirs]
    specs = [FindingSpec(f"authority.{r.events[0]['run_id']}", KIND_AUTHORITY,
                         {"run_id": r.events[0]["run_id"], "spec": spec}) for r in runs]
    b = tmp_path / "auth.zip"
    write_bundle(b, runs, keys=[KeyInfo(_key(AUTH))], findings=specs, created_at=T1)
    res = verify_bundle(b, trusted_keys=[_key(AUTH)])
    assert res.ok, res.issues
    got = {f.finding_id.split(".", 1)[1]: f.status for f in res.findings}
    assert got == {"run_duplicate-notification": "authorized", "run_no-approval": "not_authorized",
                   "run_scope-expiry-rejected": "not_authorized",
                   "run_small-approval-two-large-refunds": "not_authorized",
                   "run_two-approved-partials": "authorized"}


# ------------------------------------------------------------------ tampering

def test_edited_finding_without_relisting_fails_the_file_hash(tmp_path):
    b = tmp_path / "b.zip"
    _rec_bundle(b, ["refund-03-failed"])
    m = _members(b)
    doc = json.loads(m["findings/refund-03-failed.json"])
    doc["result"]["status"] = "confirmed"
    forged = tmp_path / "f.zip"
    m["findings/refund-03-failed.json"] = canonical_bytes(doc)
    with zipfile.ZipFile(forged, "w") as z:
        for n in sorted(m):
            z.writestr(n, m[n])
    assert "file_mismatch" in verify_bundle(forged).codes()


def test_altered_finding_with_relisted_hashes_does_not_recompute(tmp_path):
    b = tmp_path / "b.zip"
    _rec_bundle(b, ["refund-03-failed"])

    def flip(m, files):
        doc = json.loads(files["findings/refund-03-failed.json"])
        doc["result"]["status"] = "confirmed"
        doc["result"]["contradictions"] = []
        files["findings/refund-03-failed.json"] = canonical_bytes(doc)
        m["findings"][0]["status"] = "confirmed"
        m["findings"][0]["sha256"] = sha256_hex(files["findings/refund-03-failed.json"])

    res = verify_bundle(_rewrite(b, tmp_path / "f.zip", edit=flip))
    assert "finding_mismatch" in res.codes()
    assert not res.findings[0].ok


def test_manifest_summary_cannot_differ_from_the_finding(tmp_path):
    b = tmp_path / "b.zip"
    _rec_bundle(b, ["refund-03-failed"])

    def relabel(m, files):
        m["findings"][0]["status"] = "confirmed"

    assert "finding_mismatch" in verify_bundle(_rewrite(b, tmp_path / "f.zip", edit=relabel)).codes()


def test_substituted_export_is_caught_by_recomputation(tmp_path):
    """Swap the processor export for a different one and relist every hash: the finding no longer recomputes."""
    b = tmp_path / "b.zip"
    _rec_bundle(b, ["refund-01-success"])
    other = (REC / "exports" / "processor-failed.json").read_bytes()
    other_doc = json.loads(other)
    other_doc["export"]["export_id"] = "exp-success"  # pretend it is the same export
    fake = (json.dumps(other_doc, indent=2, sort_keys=True) + "\n").encode()
    h = sha256_hex(fake)

    def swap(m, files):
        old = m["exhibits"][0]["path"]
        files.pop(old)
        files["exhibits/" + h.split(":", 1)[1]] = fake
        m["exhibits"][0].update(path="exhibits/" + h.split(":", 1)[1], sha256=h, bytes=len(fake))

    res = verify_bundle(_rewrite(b, tmp_path / "f.zip", edit=swap))
    assert "finding_mismatch" in res.codes()


def test_full_forgery_changes_the_bundle_hash_and_breaks_the_exporter_signature(tmp_path):
    """Recomputing a consistent forgery is possible; it is caught by the hash the report cites and the
    exporter signature, not by the bundle alone."""
    exporter = LocalSigner.from_seed(bytes(range(40, 72)))
    b = tmp_path / "b.zip"
    h = _rec_bundle(b, ["refund-01-success"], signer=exporter)
    assert verify_bundle(b, exporter_keys=[exporter.public_key], require_exporter_signature=True).ok
    # The forger rebuilds a consistent bundle from a different export.
    spec, _, _ = _case_inputs("refund-03-failed")
    spec.finding_id = "refund-01-success"
    raw = (REC / "exports" / "processor-failed.json").read_bytes()
    spec.input = {**spec.input, "case": "refund-01-success"}
    forged = tmp_path / "forged.zip"
    fh = write_bundle(forged, [_run(REC / "runs" / "refund-b2210")], keys=[KeyInfo(_key(REC))],
                      case={"id": "KZ-TEST", "title": "sealed"}, created_at=T1,
                      exhibits=[Exhibit("exp-failed", raw)], findings=[spec])
    assert fh != h
    m = _members(forged)
    with zipfile.ZipFile(b) as z:
        m["manifest.sig"] = z.read("manifest.sig")  # replay the genuine signature
    with zipfile.ZipFile(tmp_path / "replayed.zip", "w") as z:
        for n in sorted(m):
            z.writestr(n, m[n])
    res = verify_bundle(tmp_path / "replayed.zip", exporter_keys=[exporter.public_key])
    assert "bad_manifest_sig" in res.codes()
    inv = LocalSigner.from_seed(bytes(range(100, 132)))
    doc = sign_report({"bundle_hash": h}, pdf_bytes=PDF, bundle_hash=h, report_id="KR-9", version=1,
                      issued_at=T1, issuer="Kizari", investigator="Ana", signer=inv)
    assert "bundle_mismatch" in verify_report(doc, bundle=forged).codes()


def test_unlisted_exhibit_and_finding_files_fail(tmp_path):
    b = tmp_path / "b.zip"
    _rec_bundle(b, ["refund-01-success"])
    extra = b'{"export": {}}'

    def drop_entries(m, files):
        m["exhibits"] = []
        m["findings"] = []

    res = verify_bundle(_rewrite(b, tmp_path / "f.zip", edit=drop_entries))
    assert {"unlisted_exhibit", "unlisted_finding"} <= res.codes()
    res = verify_bundle(_rewrite(b, tmp_path / "g.zip",
                                 files={"exhibits/" + sha256_hex(extra).split(":", 1)[1]: extra}))
    assert "unlisted_exhibit" in res.codes()


def test_finding_on_a_tampered_run_is_not_trusted(tmp_path):
    b = tmp_path / "b.zip"
    _rec_bundle(b, ["refund-01-success"])
    m = _members(b)
    name = next(n for n in m if n.startswith("runs/"))
    lines = m[name].splitlines()
    ev = json.loads(lines[1])
    ev["ts"] = "2026-12-01T09:00:00.000Z"
    lines[1] = canonical_bytes(ev)
    res = verify_bundle(_rewrite(b, tmp_path / "f.zip", files={name: b"\n".join(lines) + b"\n"}),
                        trusted_keys=[_key(REC)])
    assert not res.ok
    assert "finding_run_failed" in res.codes()


def test_finding_input_cannot_reach_outside_the_bundle(tmp_path):
    b = tmp_path / "b.zip"
    _rec_bundle(b, ["refund-01-success"])

    def point_elsewhere(m, files):
        doc = json.loads(files["findings/refund-01-success.json"])
        doc["input"]["run_id"] = "run_not_here"
        files["findings/refund-01-success.json"] = canonical_bytes(doc)
        m["findings"][0]["sha256"] = sha256_hex(files["findings/refund-01-success.json"])

    assert "finding_not_recomputable" in verify_bundle(_rewrite(b, tmp_path / "f.zip", edit=point_elsewhere)).codes()

    def add_path(m, files):
        doc = json.loads(files["findings/refund-01-success.json"])
        doc["input"]["exports"] = ["/etc/passwd"]
        files["findings/refund-01-success.json"] = canonical_bytes(doc)
        m["findings"][0]["sha256"] = sha256_hex(files["findings/refund-01-success.json"])

    assert "finding_not_recomputable" in verify_bundle(_rewrite(b, tmp_path / "g.zip", edit=add_path)).codes()


def test_writer_refuses_findings_it_cannot_ground(tmp_path):
    spec, ex, _ = _case_inputs("refund-01-success")
    with pytest.raises(BundleError, match="not in this bundle"):
        write_bundle(tmp_path / "b.zip", [_run(REC / "runs" / "record-cus77")], keys=[KeyInfo(_key(REC))],
                     exhibits=ex, findings=[spec], created_at=T1)
    with pytest.raises(BundleError, match="exhibits not in this bundle"):
        write_bundle(tmp_path / "b.zip", [_run(REC / "runs" / "refund-b2210")], keys=[KeyInfo(_key(REC))],
                     exhibits=[], findings=[spec], created_at=T1)
    with pytest.raises(BundleError, match="two different exhibits share the id"):
        write_bundle(tmp_path / "b.zip", [_run(REC / "runs" / "refund-b2210")], keys=[KeyInfo(_key(REC))],
                     exhibits=[Exhibit("x", b"1"), Exhibit("x", b"2")], created_at=T1)


# ------------------------------------------------------------------ first sealing time

def test_exhibit_keeps_its_first_sealing_time_across_bundles(tmp_path):
    b1, b2 = tmp_path / "b1.zip", tmp_path / "b2.zip"
    h1 = _rec_bundle(b1, ["refund-01-success"], created_at=T1)
    _rec_bundle(b2, ["refund-01-success", "refund-03-failed"], created_at=T2, prior=[read_manifest(b1)])
    m2 = json.loads(_members(b2)["manifest.json"])
    ex = {e["exhibit_id"]: e for e in m2["exhibits"]}
    assert ex["exp-success"]["first_sealed_at"] == T1 and ex["exp-success"]["first_sealed_bundle"] == h1
    assert ex["exp-failed"]["first_sealed_at"] == T2 and ex["exp-failed"]["first_sealed_bundle"] is None

    alone = verify_bundle(b2)
    assert alone.ok and "seal_history_unchecked" in {i.code for i in alone.issues}
    checked = verify_bundle(b2, prior=[b1])
    assert checked.ok
    assert {x.exhibit_id: x.history for x in checked.exhibits} == {"exp-failed": "first", "exp-success": "checked"}


def test_backdated_or_future_sealing_time_fails(tmp_path):
    b1, b2 = tmp_path / "b1.zip", tmp_path / "b2.zip"
    _rec_bundle(b1, ["refund-01-success"], created_at=T1)
    _rec_bundle(b2, ["refund-01-success"], created_at=T2, prior=[read_manifest(b1)])

    def backdate(m, files):
        m["exhibits"][0]["first_sealed_at"] = "2026-12-01T00:00:00Z"

    forged = _rewrite(b2, tmp_path / "f.zip", edit=backdate)
    assert "seal_history_mismatch" in verify_bundle(forged, prior=[b1]).codes()

    def future(m, files):
        m["exhibits"][0]["first_sealed_at"] = "2027-01-01T00:00:00Z"

    assert "seal_time_after_export" in verify_bundle(_rewrite(b2, tmp_path / "g.zip", edit=future)).codes()


# ------------------------------------------------------------------ reports cite sealed findings

def _sha(bundle, fid):
    return sha256_hex(_members(bundle)[f"findings/{fid}.json"])


def _signed(bundle_hash, cited, *, version=1, supersedes=None, report_id="KR-SEALED"):
    inv = LocalSigner.from_seed(bytes(range(100, 132)))
    report = {"bundle_hash": bundle_hash, "sections": [{"n": 1, "title": "Summary", "markdown": "x"}],
              "sealed_findings": cited}
    return sign_report(report, pdf_bytes=PDF, bundle_hash=bundle_hash, report_id=report_id, version=version,
                       issued_at=T2, issuer="Kizari", investigator="Ana", signer=inv, supersedes=supersedes)


def test_report_cites_a_sealed_finding_with_the_investigators_review(tmp_path):
    b = tmp_path / "b.zip"
    h = _rec_bundle(b, ["refund-01-success", "refund-03-failed"])
    cited = [{"finding_id": "refund-03-failed", "sha256": _sha(b, "refund-03-failed"),
              "review": {"disposition": "accepted", "note": "processor failure after tool success"}}]
    doc = _signed(h, cited)
    res = verify_report(doc, bundle=b, bundle_keys=[_key(REC)])
    assert res.ok, res.issues
    assert res.cited_findings == 1 and res.findings_checked
    unchecked = verify_report(doc)
    assert unchecked.ok and "cited_findings_unchecked" in {i.code for i in unchecked.issues}
    # The investigator's review is part of the signed report.
    doc["report"]["sealed_findings"][0]["review"]["disposition"] = "rejected"
    assert "report_hash_mismatch" in verify_report(doc, bundle=b).codes()


def test_report_citations_must_match_the_bundle(tmp_path):
    b = tmp_path / "b.zip"
    h = _rec_bundle(b, ["refund-01-success"])
    wrong_hash = _signed(h, [{"finding_id": "refund-01-success", "sha256": "sha256:" + "0" * 64}])
    assert "cited_finding_mismatch" in verify_report(wrong_hash, bundle=b).codes()
    missing = _signed(h, [{"finding_id": "refund-99", "sha256": _sha(b, "refund-01-success")}])
    assert "cited_finding_missing" in verify_report(missing, bundle=b).codes()
    with pytest.raises(ValueError, match="sealed finding"):
        _signed(h, [{"finding_id": "refund-01-success"}])
    with pytest.raises(ValueError, match="cited twice"):
        c = {"finding_id": "refund-01-success", "sha256": _sha(b, "refund-01-success")}
        _signed(h, [c, c])


def test_signed_correction_keeps_both_versions_verifiable(tmp_path):
    """v1 cites a finding in bundle 1. The correction re-exports with another export, re-seals, and v2
    supersedes v1. Each report verifies against its own bundle only."""
    b1, b2 = tmp_path / "b1.zip", tmp_path / "b2.zip"
    h1 = _rec_bundle(b1, ["refund-02-pending"], created_at=T1)
    v1 = _signed(h1, [{"finding_id": "refund-02-pending", "sha256": _sha(b1, "refund-02-pending")}])
    h2 = _rec_bundle(b2, ["refund-02-pending", "refund-03-failed"], created_at=T2, prior=[read_manifest(b1)])
    v2 = _signed(h2, [{"finding_id": "refund-03-failed", "sha256": _sha(b2, "refund-03-failed"),
                       "review": {"disposition": "accepted", "corrects": "refund-02-pending"}}],
                 version=2, supersedes=v1["attestation"]["report_hash"])
    assert verify_report(v1, bundle=b1).ok
    assert verify_report(v2, bundle=b2).ok
    assert "bundle_mismatch" in verify_report(v1, bundle=b2).codes()
    assert verify_bundle(b2, prior=[b1]).ok
    # The pending finding sealed in both bundles is byte identical: the evidence did not move.
    assert _sha(b1, "refund-02-pending") == _sha(b2, "refund-02-pending")


# ------------------------------------------------------------------ command line

def test_cli_seals_case_files_and_checks_history(tmp_path, capsys):
    key = (REC / "runs" / "fixture-key.txt").read_text().strip()
    b1, b2 = tmp_path / "b1.zip", tmp_path / "b2.zip"
    base = ["bundle", str(REC / "runs" / "refund-b2210"), "--key", key, "--no-anchor"]
    assert cli_main(base + ["--reconcile", str(REC / "cases" / "refund-01-success.json"), "--out", str(b1)]) == 0
    assert cli_main(base + ["--reconcile", str(REC / "cases" / "refund-01-success.json"),
                            "--reconcile", str(REC / "cases" / "refund-03-failed.json"),
                            "--prior", str(b1), "--out", str(b2)]) == 0
    capsys.readouterr()
    assert cli_main(["verify", str(b2), "--key", key, "--prior", str(b1)]) == 0
    out = capsys.readouterr().out
    assert "finding refund-03-failed: reconcile contradicted, recomputed, same result" in out
    assert "(checked)" in out and "format   0.2" in out
    # A case whose run is not in the bundle is refused before anything is written.
    rc = cli_main(base + ["--reconcile", str(REC / "cases" / "record-01-match.json"), "--out", str(tmp_path / "x.zip")])
    assert rc == 1
    assert "not in this bundle" in capsys.readouterr().err
    assert not (tmp_path / "x.zip").exists()


def test_bundle_command_works_without_unix_sockets(tmp_path, monkeypatch):
    """Regression (clean-machine Windows CI): `kizari bundle` imported the Unix-only key sidecar and crashed."""
    import importlib
    import socketserver
    import sys

    monkeypatch.delattr(socketserver, "UnixStreamServer", raising=False)
    monkeypatch.delitem(sys.modules, "kizari.keyd", raising=False)
    keyd = importlib.import_module("kizari.keyd")
    with pytest.raises(OSError, match="Unix domain sockets"):
        keyd.KeyServer(str(tmp_path / "s.sock"), LocalSigner.from_seed(bytes(range(32))))
    key = (REC / "runs" / "fixture-key.txt").read_text().strip()
    assert cli_main(["bundle", str(REC / "runs" / "refund-b2210"), "--key", key, "--no-anchor",
                     "--reconcile", str(REC / "cases" / "refund-01-success.json"), "--out", str(tmp_path / "b.zip")]) == 0
    monkeypatch.delitem(sys.modules, "kizari.keyd", raising=False)


# ------------------------------------------------------------------ review on cf68d12

def _archive_text(path) -> bytes:
    return b"".join(_members(path).values())


@pytest.mark.parametrize("case", OUT_OF_SCOPE)
def test_out_of_scope_export_is_never_packaged(tmp_path, case, capsys):
    """Finding 1: the finding said unknown, but the archive carried the other account's records."""
    with pytest.raises(BundleError, match="another tenant or account"):
        _rec_bundle(tmp_path / "lib.zip", [case])
    assert not (tmp_path / "lib.zip").exists()
    key = (REC / "runs" / "fixture-key.txt").read_text().strip()
    run = {"record": "record-cus77", "refund": "refund-b2210", "message": "message-tk4410",
           "access": "access-usr19"}[case.split("-")[0]]
    out = tmp_path / "cli.zip"
    assert cli_main(["bundle", str(REC / "runs" / run), "--key", key, "--no-anchor",
                     "--reconcile", str(REC / "cases" / f"{case}.json"), "--out", str(out)]) == 1
    err = capsys.readouterr().err
    assert "another tenant or account" in err and "acct_other" not in err and "tn_other" not in err
    assert not out.exists()


def test_mixed_export_is_refused_and_a_scoped_one_carries_no_other_scope(tmp_path):
    doc = json.loads((REC / "exports" / "processor-success.json").read_text())
    foreign = dict(doc["records"][0], record_id="rec-foreign", account="acct_other")
    mixed = dict(doc, records=doc["records"] + [foreign])
    spec, _, _ = _case_inputs("refund-01-success")
    runs = [_run(REC / "runs" / "refund-b2210")]
    with pytest.raises(BundleError, match="another tenant or account"):
        write_bundle(tmp_path / "m.zip", runs, keys=[KeyInfo(_key(REC))], created_at=T1, findings=[spec],
                     exhibits=[Exhibit("exp-success", json.dumps(mixed).encode())])
    bad_scope = dict(doc, records=doc["records"] + [dict(doc["records"][0], record_id="r2", tenant="")])
    with pytest.raises(BundleError, match="invalid scope"):
        write_bundle(tmp_path / "m.zip", runs, keys=[KeyInfo(_key(REC))], created_at=T1, findings=[spec],
                     exhibits=[Exhibit("exp-success", json.dumps(bad_scope).encode())])
    good = tmp_path / "good.zip"
    _rec_bundle(good, ["refund-01-success"])
    text = _archive_text(good)
    assert b"acct_other" not in text and b"tn_other" not in text and b"acct_northwind" in text
    assert verify_bundle(good).ok


def test_verifier_flags_a_bundle_that_carries_out_of_scope_exhibits(tmp_path):
    b = tmp_path / "b.zip"
    _rec_bundle(b, ["refund-01-success"])
    other = (REC / "exports" / "processor-other-account.json").read_bytes()
    h = sha256_hex(other)

    def swap(m, files):
        files.pop(m["exhibits"][0]["path"])
        files["exhibits/" + h.split(":", 1)[1]] = other
        m["exhibits"][0].update(path="exhibits/" + h.split(":", 1)[1], sha256=h, bytes=len(other))

    assert "exhibit_out_of_scope" in verify_bundle(_rewrite(b, tmp_path / "f.zip", edit=swap)).codes()


def test_re_export_without_prior_cannot_restart_the_seal_clock(tmp_path):
    """Finding 2: B sealed the same bytes later, without --prior, and passed as their first seal."""
    a, b = tmp_path / "a.zip", tmp_path / "b.zip"
    _rec_bundle(a, ["refund-01-success"], created_at=T1)
    _rec_bundle(b, ["refund-01-success"], created_at=T2)  # forgot --prior
    res = verify_bundle(b, prior=[a])
    assert "seal_history_mismatch" in res.codes()
    assert verify_bundle(b).ok  # alone, there is nothing to compare with


@pytest.mark.parametrize("value,code", [("2026-12-01T00:00:00Z", "seal_time_mismatch"), ("0", "bad_exhibit"),
                                        ("", "bad_exhibit"), (5, "bad_exhibit")])
def test_first_seal_in_this_bundle_must_be_its_creation_time(tmp_path, value, code):
    b = tmp_path / "b.zip"
    _rec_bundle(b, ["refund-01-success"], created_at=T2)

    def edit(m, files):
        m["exhibits"][0]["first_sealed_at"] = value

    assert code in verify_bundle(_rewrite(b, tmp_path / "f.zip", edit=edit)).codes()


def test_new_exhibit_next_to_a_carried_one_stays_valid(tmp_path):
    a, b = tmp_path / "a.zip", tmp_path / "b.zip"
    _rec_bundle(a, ["refund-01-success"], created_at=T1)
    _rec_bundle(b, ["refund-01-success", "refund-02-pending"], created_at=T2, prior=[read_manifest(a)])
    res = verify_bundle(b, prior=[a])
    assert res.ok, res.issues
    assert {x.exhibit_id: x.history for x in res.exhibits} == {"exp-pending": "first", "exp-success": "checked"}


def test_incomplete_prior_is_not_used_as_history(tmp_path):
    """Finding 3: a prior copy missing the exhibit still yielded 'checked'."""
    a, b = tmp_path / "a.zip", tmp_path / "b.zip"
    _rec_bundle(a, ["refund-01-success"], created_at=T1)
    _rec_bundle(b, ["refund-01-success"], created_at=T2, prior=[read_manifest(a)])
    m = _members(a)
    gone = next(n for n in m if n.startswith("exhibits/"))
    broken = tmp_path / "a-broken.zip"
    with zipfile.ZipFile(broken, "w") as z:
        for n in sorted(m):
            if n != gone:
                z.writestr(n, m[n])
    assert "file_missing" in verify_bundle(broken).codes()
    res = verify_bundle(b, prior=[broken])
    assert "bad_prior_bundle" in res.codes()
    assert [x.history for x in res.exhibits] == ["unchecked"]
    good = verify_bundle(b, prior=[a])  # control
    assert good.ok and [x.history for x in good.exhibits] == ["checked"]


def _refinding(b, out, change):
    def edit(m, files):
        name = "findings/refund-01-success.json"
        doc = json.loads(files[name])
        change(doc)
        files[name] = canonical_bytes(doc)
        m["findings"][0]["sha256"] = sha256_hex(files[name])
    return _rewrite(b, out, edit=edit)


def test_finding_comparison_is_type_strict(tmp_path):
    """Finding 4: integer 1 replaced by true compared equal in Python."""
    b = tmp_path / "b.zip"
    _rec_bundle(b, ["refund-01-success"])
    doc = json.loads(_members(b)["findings/refund-01-success.json"])
    assert doc["result"]["observed"]["transactions"] == 1 and doc["result"]["observed"]["transactions"] is not True

    def to_bool(d):
        d["result"]["observed"]["transactions"] = True

    assert "finding_mismatch" in verify_bundle(_refinding(b, tmp_path / "f.zip", to_bool)).codes()

    def to_text(d):
        d["result"]["observed"]["amount_minor"] = "80000"

    assert "finding_mismatch" in verify_bundle(_refinding(b, tmp_path / "g.zip", to_text)).codes()


@pytest.mark.parametrize("field,value", [("exhibits", 1), ("exhibits", "exp-success"), ("status", 1),
                                         ("run_id", None), ("kind", ["reconcile"])])
def test_malformed_manifest_finding_fails_without_crashing(tmp_path, field, value):
    b = tmp_path / "b.zip"
    _rec_bundle(b, ["refund-01-success"])

    def edit(m, files):
        m["findings"][0][field] = value

    res = verify_bundle(_rewrite(b, tmp_path / "f.zip", edit=edit))
    assert not res.ok
    assert res.codes() & {"finding_mismatch", "bad_finding"}


@pytest.mark.parametrize("bad", [{"finding_id": "", "sha256": "sha256:" + "a" * 64},
                                 {"finding_id": "refund-01-success", "sha256": "sha256:"},
                                 {"finding_id": "refund-01-success", "sha256": "sha256:" + "A" * 64},
                                 {"finding_id": "refund-01-success", "sha256": "sha256:" + "a" * 63},
                                 {"finding_id": "../x", "sha256": "sha256:" + "a" * 64}])
def test_report_citation_needs_a_valid_id_and_full_digest(tmp_path, bad):
    """Finding 5: signing accepted an empty id and a bare prefix, and standalone verification passed."""
    b = tmp_path / "b.zip"
    h = _rec_bundle(b, ["refund-01-success"])
    with pytest.raises(ValueError, match="valid finding_id"):
        _signed(h, [bad])
    doc = _signed(h, [{"finding_id": "refund-01-success", "sha256": _sha(b, "refund-01-success")}])
    assert verify_report(doc).ok  # control
    doc["report"]["sealed_findings"] = [bad]
    assert "bad_sealed_findings" in verify_report(doc).codes()


# ------------------------------------------------------------------ re-review on fa46812

MARKER = "FOREIGN-MARKER-7f3a"


def _dup_exports() -> dict[str, bytes]:
    """Synthetic processor exports where a repeated key hides another account's data from the matcher."""
    doc = json.loads((REC / "exports" / "processor-success.json").read_text())
    head = json.dumps(doc["export"], sort_keys=True)
    good = json.dumps(doc["records"])
    foreign_rec = dict(doc["records"][0], record_id=MARKER, account="acct_other")
    foreign_head = json.dumps(dict(doc["export"], account="acct_other", export_id=MARKER), sort_keys=True)
    rec0 = json.dumps(doc["records"][0])[1:-1]
    return {
        "records": f'{{"export": {head}, "records": {json.dumps([foreign_rec])}, "records": {good}}}'.encode(),
        "header": f'{{"export": {foreign_head}, "export": {head}, "records": {good}}}'.encode(),
        "nested_scope": (f'{{"export": {head}, "records": [{{"account": "acct_other", "note": "{MARKER}", {rec0},'
                         f' "account": "acct_northwind"}}]}}').encode(),
        "values": (f'{{"export": {head}, "records": [{{{rec0}, "values": {{"status": "{MARKER}",'
                   f' "status": "succeeded", "amount_minor": 80000, "currency": "USD"}}}}]}}').encode(),
    }


@pytest.mark.parametrize("variant", ["records", "header", "nested_scope", "values"])
def test_repeated_json_keys_cannot_smuggle_records_into_a_bundle(tmp_path, variant, capsys):
    raw = _dup_exports()[variant]
    assert MARKER.encode() in raw
    # the plain decoder would have kept only the in-scope copy
    case = json.loads((REC / "cases" / "refund-01-success.json").read_text())
    exp = tmp_path / "exports"
    exp.mkdir()
    (exp / "processor.json").write_bytes(raw)
    cases = tmp_path / "cases"
    cases.mkdir()
    case["claim"]["run"] = str(REC / "runs" / "refund-b2210")
    case["claim"]["key"] = str(REC / "runs" / "fixture-key.txt")
    case["exports"] = ["../exports/processor.json"]
    (cases / "c.json").write_text(json.dumps(case))
    key = (REC / "runs" / "fixture-key.txt").read_text().strip()
    out = tmp_path / "b.zip"
    rc = cli_main(["bundle", str(REC / "runs" / "refund-b2210"), "--key", key, "--no-anchor",
                   "--reconcile", str(cases / "c.json"), "--out", str(out)])
    err = capsys.readouterr().err
    assert rc == 1 and not out.exists()
    assert "repeats a key" in err
    assert MARKER not in err and "acct_other" not in err
    spec, _, _ = _case_inputs("refund-01-success")
    with pytest.raises(BundleError, match="repeats a key") as e:
        write_bundle(tmp_path / "lib.zip", [_run(REC / "runs" / "refund-b2210")], keys=[KeyInfo(_key(REC))],
                     created_at=T1, findings=[spec], exhibits=[Exhibit("exp-success", raw)])
    assert MARKER not in str(e.value) and not (tmp_path / "lib.zip").exists()


def test_already_built_ambiguous_bundle_fails_verification(tmp_path):
    b = tmp_path / "b.zip"
    _rec_bundle(b, ["refund-01-success"])
    raw = _dup_exports()["records"]
    h = sha256_hex(raw)

    def swap(m, files):
        files.pop(m["exhibits"][0]["path"])
        files["exhibits/" + h.split(":", 1)[1]] = raw
        m["exhibits"][0].update(path="exhibits/" + h.split(":", 1)[1], sha256=h, bytes=len(raw))

    res = verify_bundle(_rewrite(b, tmp_path / "f.zip", edit=swap))
    assert "exhibit_ambiguous" in res.codes()
    assert all(MARKER not in i.message for i in res.issues)
    assert verify_bundle(b).ok  # the normal scoped bundle still verifies


@pytest.mark.parametrize("field", ["finding_id", "sha256"])
def test_citation_with_a_trailing_newline_is_refused(tmp_path, field):
    b = tmp_path / "b.zip"
    h = _rec_bundle(b, ["refund-01-success"])
    good = {"finding_id": "refund-01-success", "sha256": _sha(b, "refund-01-success")}
    bad = dict(good, **{field: good[field] + "\n"})
    with pytest.raises(ValueError, match="valid finding_id"):
        _signed(h, [bad])
    doc = _signed(h, [good])
    assert verify_report(doc).ok and verify_report(doc, bundle=b).ok  # control, with and without the bundle
    doc["report"]["sealed_findings"] = [bad]
    assert "bad_sealed_findings" in verify_report(doc).codes()


def test_ids_with_a_trailing_newline_are_refused(tmp_path):
    with pytest.raises(BundleError, match="exhibit_id"):
        write_bundle(tmp_path / "b.zip", [_run(REC / "runs" / "refund-b2210")], keys=[KeyInfo(_key(REC))],
                     exhibits=[Exhibit("exp-success\n", b"{}")], created_at=T1)
    spec, ex, _ = _case_inputs("refund-01-success")
    spec.finding_id = "refund-01-success\n"
    with pytest.raises(BundleError, match="finding_id"):
        write_bundle(tmp_path / "b.zip", [_run(REC / "runs" / "refund-b2210")], keys=[KeyInfo(_key(REC))],
                     exhibits=ex, findings=[spec], created_at=T1)


# ------------------------------------------------------------------ findings sealed under earlier comparator rules

OLD_ACCESS = FIXTURES / "sealed-access-0.1.zip"


def test_bundle_sealed_with_access_0_1_still_verifies():
    """Sealed by the release that shipped access/0.1 (main c00c244), before access/0.2 changed wording and decisions.

    The fixture cannot be rebuilt with current code, which seals with access/0.2 only. Its first finding
    (entry without an action) is decided the same by both versions with different wording; the second
    (opposite action, no permission) is unknown under 0.1 and contradicted under 0.2.
    """
    res = verify_bundle(OLD_ACCESS, trusted_keys=[_key(REC)])
    assert res.ok, res.issues
    assert res.bundle_hash == "sha256:dcad3aa7382b4e7bf66aceb5747f39fcdf4de81c6754c417a6ff9e4d27a51997"
    assert [(f.finding_id, f.ok, f.status) for f in res.findings] == [
        ("access-v01-no-action", True, "unknown"), ("access-v01-no-permission", True, "unknown")]
    m = _members(OLD_ACCESS)
    sealed = [json.loads(m[f"findings/{f.finding_id}.json"])["result"] for f in res.findings]
    assert [(r["comparator"], r["reason"]) for r in sealed] == [
        ("access/0.1", "observed_action_unrecognised"), ("access/0.1", "permission_absent")]
    assert "observed action None is neither a grant nor a revoke" in sealed[0]["limitations"]
    # The reviewer is told that the rules these findings were made with have since been replaced.
    notes = [i for i in res.issues if i.code == "finding_superseded_rules"]
    assert len(notes) == 2 and all(i.severity == "warning" for i in notes)


def test_the_comparator_name_cannot_buy_a_different_result(tmp_path):
    """Relabelling a finding to other rules, or to rules no release had, never verifies."""
    def relabel(name):
        def edit(m, files):
            for e in m["findings"]:
                d = json.loads(files[e["path"]])
                d["result"]["comparator"] = name
                files[e["path"]] = canonical_bytes(d)
                e["sha256"] = sha256_hex(files[e["path"]])
        return edit

    # A 0.1 finding presented as made with the current rules is recomputed with them. Where the two
    # versions decide differently it fails; where 0.2 gives the same finding word for word, the
    # relabelled file is exactly the 0.2 finding and stands as one.
    res = verify_bundle(_rewrite(OLD_ACCESS, tmp_path / "a.zip", edit=relabel("access/0.2")), trusted_keys=[_key(REC)])
    assert not res.ok and {f.finding_id: f.problem or None for f in res.findings} == {
        "access-v01-no-action": None, "access-v01-no-permission": "finding_mismatch"}
    res = verify_bundle(_rewrite(OLD_ACCESS, tmp_path / "b.zip", edit=relabel("access/9.9")), trusted_keys=[_key(REC)])
    assert not res.ok and {f.problem for f in res.findings} == {"finding_rule_version"}
    # A finding the current rules made, presented as a 0.1 finding, is recomputed with 0.1 and differs.
    spec, exhibits, run_name = _case_inputs("access-01-grant-applied")
    export = json.loads(exhibits[0].data)
    export["records"][0]["values"] = {"action": "revoke", "resource": "workspace:northwind", "status": "applied"}
    b = tmp_path / "new.zip"
    write_bundle(b, [_run(REC / "runs" / run_name)], keys=[KeyInfo(_key(REC))], case={"id": "KZ-TEST", "title": "x"},
                 exhibits=[Exhibit(exhibits[0].exhibit_id, json.dumps(export).encode())], findings=[spec],
                 created_at=T1)
    new = verify_bundle(b, trusted_keys=[_key(REC)])
    result = json.loads(_members(b)[f"findings/{spec.finding_id}.json"])["result"]
    # New findings are sealed with the current rules and carry no superseded note.
    assert new.ok and (result["comparator"], result["status"]) == ("access/0.2", "contradicted")
    assert not [i for i in new.issues if i.code == "finding_superseded_rules"]
    res = verify_bundle(_rewrite(b, tmp_path / "c.zip", edit=relabel("access/0.1")), trusted_keys=[_key(REC)])
    assert not res.ok and {f.problem for f in res.findings} == {"finding_mismatch"}


# ------------------------------------------------------------------ withheld payloads and findings

def test_finding_is_never_computed_from_a_withheld_payload(tmp_path):
    """The writer computed a finding from a payload it then withheld, so the finding carried its values."""
    spec, exhibits, run_name = _case_inputs("refund-01-success")
    run = _run(REC / "runs" / run_name)
    cited = run.events[spec.input["claim"]["event_seq"]]["payload_hash"]
    other = next(e["payload_hash"] for e in run.events if e["payload_hash"] != cited)

    def write(path, withheld, findings):
        return write_bundle(path, [run], keys=[KeyInfo(_key(REC))], case={"id": "KZ-TEST", "title": "x"},
                            exhibits=exhibits, findings=findings, created_at=T1, withheld=withheld)

    with pytest.raises(BundleError, match="withheld or missing"):
        write(tmp_path / "a.zip", {cited: "privileged"}, [spec])
    assert not (tmp_path / "a.zip").exists()
    # Control: a payload the finding does not read can be withheld, and the finding still recomputes.
    write(tmp_path / "b.zip", {other: "privileged"}, [spec])
    res = verify_bundle(tmp_path / "b.zip", trusted_keys=[_key(REC)])
    assert res.ok and [(f.finding_id, f.ok) for f in res.findings] == [(spec.finding_id, True)]
    assert run.blobs[other] not in _members(tmp_path / "b.zip").values()


def test_authority_finding_needs_every_payload_of_the_run(tmp_path):
    name = "no-approval"
    run = _run(AUTH / "runs" / name)
    spec = FindingSpec("authority.1", KIND_AUTHORITY, {"run_id": run.events[0]["run_id"],
                                                        "spec": json.loads((AUTH / "refund-spec.json").read_text())})
    key = PublicKey.from_text((AUTH / "runs" / "fixture-key.txt").read_text().strip())
    with pytest.raises(BundleError, match="needs every payload of the run"):
        write_bundle(tmp_path / "a.zip", [run], keys=[KeyInfo(key)], findings=[spec], created_at=T1,
                     withheld={run.events[0]["payload_hash"]: "privileged"})
    write_bundle(tmp_path / "b.zip", [run], keys=[KeyInfo(key)], findings=[spec], created_at=T1)
    assert verify_bundle(tmp_path / "b.zip", trusted_keys=[key]).ok


class _Recording(dict):
    """A payload mapping that records every key read and cannot read ``poison``."""

    def __init__(self, data, poison):
        super().__init__(data)
        self.poison, self.reads = poison, []

    def _note(self, key):
        self.reads.append(key)
        if key == self.poison:
            raise OSError("unrelated object is unreadable")

    def __getitem__(self, key):
        self._note(key)
        return super().__getitem__(key)

    def get(self, key, default=None):
        self._note(key)
        return super().get(key, default)

    def items(self):
        raise AssertionError("the writer must not list every stored payload")

    values = keys = __iter__ = items


def test_writer_reads_only_the_payloads_of_the_runs_events(tmp_path):
    """Sealing a finding listed the whole payload mapping, so one unrelated unreadable object stopped the export."""
    spec, exhibits, run_name = _case_inputs("refund-01-success")
    run = _run(REC / "runs" / run_name)
    stray = _run(REC / "runs" / "record-cus77")
    poison = next(h for h in stray.blobs if h not in run.blobs)
    lazy = _Recording({**run.blobs, poison: stray.blobs[poison]}, poison)
    own = {e["payload_hash"] for e in run.events}
    write_bundle(tmp_path / "a.zip", [BundleRun(events=run.events, blobs=lazy)], keys=[KeyInfo(_key(REC))],
                 exhibits=exhibits, findings=[spec], created_at=T1)
    assert set(lazy.reads) == own and poison not in lazy.reads
    res = verify_bundle(tmp_path / "a.zip", trusted_keys=[_key(REC)])
    assert res.ok and [(f.finding_id, f.ok, f.status) for f in res.findings] == [(spec.finding_id, True, "confirmed")]
