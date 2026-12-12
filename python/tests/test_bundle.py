"""F8: evidence bundles verify offline and catch any change."""

import io
import json
import zipfile

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from kizari import LocalSigner, canonical_bytes, sha256_hex
from kizari.bundle import (
    BundleError,
    BundleRun,
    KeyInfo,
    bundle_bytes,
    verify_bundle,
    write_bundle,
)
from kizari.cli import main as cli_main
from kizari.events import event_hash
from kizari.importers import IMPORTERS
from kizari.store import save_run
from kizari_runs import build_run

from pathlib import Path

FIXTURES = Path(__file__).parent / "fixtures"
CREATED = "2026-12-14T12:00:00Z"


@pytest.fixture(scope="module")
def exporter():
    return LocalSigner.from_seed(bytes(range(64, 96)))


def _runs(signer, n=2):
    ws = [build_run(signer, run_id=f"01JFRUN000000000000000000{i}") for i in range(1, n + 1)]
    return ws, [BundleRun(events=w.events, blobs=w.blobs) for w in ws]


def _bundle(signer, exporter=None, **kw):
    _, runs = _runs(signer)
    kw.setdefault("keys", [KeyInfo(signer.public_key, label="agent key")])
    data, h = bundle_bytes(runs, case={"id": "cs_demo", "title": "Refund incident"}, exporter="test",
                           exporter_signer=exporter, created_at=CREATED, **kw)
    return data, h


def _files(data: bytes) -> dict[str, bytes]:
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        return {i.filename: z.read(i) for i in z.infolist()}


def _zip(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, content in files.items():
            z.writestr(name, content)
    return buf.getvalue()


def _check(data: bytes, **kw):
    return verify_bundle(io.BytesIO(data), **kw)


def _reseal(files: dict[str, bytes]) -> dict[str, bytes]:
    """What a careful attacker does: recompute every manifest hash after an edit."""
    m = json.loads(files["manifest.json"])
    m["files"] = {n: sha256_hex(b) for n, b in sorted(files.items()) if n not in ("manifest.json", "manifest.sig")}
    files = dict(files)
    files["manifest.json"] = canonical_bytes(m)
    files.pop("manifest.sig", None)
    return files


# ------------------------------------------------------------------ happy paths

def test_round_trip_with_trusted_key(signer):
    data, h = _bundle(signer)
    res = _check(data, trusted_keys=[signer.public_key])
    assert res.ok, [str(i) for i in res.issues] + [str(i) for r in res.runs for i in r.result.issues]
    assert res.bundle_hash == h
    assert res.keys_source == "supplied"
    assert len(res.runs) == 2 and all(r.result.signed for r in res.runs)
    assert res.case == {"id": "cs_demo", "title": "Refund incident"}
    warn = {i.code for i in res.issues}
    assert "keys_from_bundle" not in warn and "not_anchored" in warn


def test_bundled_keys_are_flagged(signer):
    data, _ = _bundle(signer)
    res = _check(data)
    assert res.ok
    assert res.keys_source == "bundle"
    flag = [i for i in res.issues if i.code == "keys_from_bundle"]
    assert flag and signer.key_id in flag[0].message


def test_wrong_trusted_key_fails(signer, attacker):
    data, _ = _bundle(signer)
    res = _check(data, trusted_keys=[attacker.public_key])
    assert not res.ok and "unknown_key" in res.codes()


def test_output_is_reproducible(signer, exporter):
    a, ha = _bundle(signer, exporter)
    b, hb = _bundle(signer, exporter)
    assert a == b and ha == hb


def test_manifest_lists_every_file(signer):
    data, h = _bundle(signer)
    files = _files(data)
    m = json.loads(files["manifest.json"])
    assert sha256_hex(files["manifest.json"]) == h
    assert set(m["files"]) == set(files) - {"manifest.json"}
    assert m["format"] == "kizari-bundle" and m["format_version"] == "0.1"
    assert m["verifier_version"]
    for r in m["runs"]:
        events = [json.loads(x) for x in files[r["path"]].splitlines()]
        assert r["head_hash"] == event_hash(events[-1]) and r["event_count"] == len(events)


def test_write_to_path_and_cli(tmp_path, signer, exporter, capsys):
    ws, _ = _runs(signer)
    dirs = [save_run(tmp_path / w.run_id, w.events, w.blobs) for w in ws]
    seed = tmp_path / "export.seed"
    seed.write_bytes(bytes(range(64, 96)))
    seed.chmod(0o600)
    out = tmp_path / "case.zip"
    assert cli_main(["bundle", "--no-anchor", *map(str, dirs), "--out", str(out), "--key", signer.public_key.to_text(),
                     "--case-id", "cs_1", "--title", "t", "--sign-key", str(seed)]) == 0
    capsys.readouterr()
    assert cli_main(["verify", str(out), "--key", signer.public_key.to_text(),
                     "--exporter-key", exporter.public_key.to_text(), "--require-exporter-signature"]) == 0
    text = capsys.readouterr().out
    assert "VERIFIED bundle: 2 runs, 0 failed" in text and "signature verified" in text
    assert cli_main(["verify", str(out), "--json"]) == 0
    doc = json.loads(capsys.readouterr().out)
    assert doc["ok"] and doc["keys_source"] == "bundle" and doc["exporter_signed"]

    files = _files(out.read_bytes())
    name = next(n for n in files if n.startswith("blobs/"))
    files[name] = files[name] + b" "
    out.write_bytes(_zip(files))
    assert cli_main(["verify", str(out)]) == 1
    assert "FAILED bundle" in capsys.readouterr().out


def test_cli_refuses_world_readable_seed(tmp_path, signer):
    w = build_run(signer)
    d = save_run(tmp_path / "r", w.events, w.blobs)
    seed = tmp_path / "s"
    seed.write_bytes(bytes(32))
    seed.chmod(0o644)
    assert cli_main(["bundle", str(d), "--out", str(tmp_path / "b.zip"), "--sign-key", str(seed)]) == 2


def test_run_directory_verify_still_works(tmp_path, signer):
    w = build_run(signer)
    d = save_run(tmp_path / "r", w.events, w.blobs)
    assert cli_main(["verify", str(d), "--key", signer.public_key.to_text()]) == 0


# ------------------------------------------------------------------ exporter signature

def test_exporter_signature(signer, exporter, attacker):
    data, _ = _bundle(signer, exporter)
    res = _check(data, trusted_keys=[signer.public_key], exporter_keys=[exporter.public_key],
                 require_exporter_signature=True)
    assert res.ok and res.exporter_signed
    res = _check(data, exporter_keys=[attacker.public_key])
    assert "unknown_exporter_key" in res.codes()
    res = _check(data)
    assert res.ok and "exporter_key_from_bundle" in {i.code for i in res.issues}


def test_exporter_signature_breaks_on_any_manifest_change(signer, exporter):
    data, _ = _bundle(signer, exporter)
    files = _files(data)
    m = json.loads(files["manifest.json"])
    m["case"]["title"] = "Something else"
    files["manifest.json"] = canonical_bytes(m)
    res = _check(_zip(files), exporter_keys=[exporter.public_key])
    assert "bad_manifest_sig" in res.codes()


def test_missing_exporter_signature(signer):
    data, _ = _bundle(signer)
    assert "manifest_unsigned" in _check(data, require_exporter_signature=True).codes()


def test_exporter_key_must_match_signer(signer, exporter, attacker):
    _, runs = _runs(signer)
    with pytest.raises(BundleError):
        write_bundle(io.BytesIO(), runs, keys=[signer.public_key], exporter_signer=exporter,
                     exporter_key=attacker.public_key)


# ------------------------------------------------------------------ tampering

def test_every_file_byte_change_is_caught(signer, exporter):
    data, _ = _bundle(signer, exporter)
    files = _files(data)
    for name in files:
        changed = dict(files)
        changed[name] = files[name][:-1] + bytes([files[name][-1] ^ 1])
        res = _check(_zip(changed), trusted_keys=[signer.public_key], exporter_keys=[exporter.public_key])
        assert not res.ok, name


def test_every_file_deletion_is_caught(signer, exporter):
    data, _ = _bundle(signer, exporter)
    files = _files(data)
    for name in files:
        changed = {n: b for n, b in files.items() if n != name}
        res = _check(_zip(changed), trusted_keys=[signer.public_key], exporter_keys=[exporter.public_key],
                     require_exporter_signature=True)
        assert not res.ok, name


def test_extra_file_is_caught(signer):
    data, _ = _bundle(signer)
    files = _files(data)
    files["notes.txt"] = b"hello"
    assert "unlisted_file" in _check(_zip(files)).codes()
    files = _reseal({**_files(data), "notes.txt": b"hello"})
    assert "unexpected_file" in _check(_zip(files)).codes()


def test_resealed_event_edit_is_caught(signer):
    data, _ = _bundle(signer)
    files = _files(data)
    path = next(n for n in files if n.startswith("runs/"))
    events = [json.loads(x) for x in files[path].splitlines()]
    events[3]["ts"] = "2026-12-14T09:00:00.000Z"
    files[path] = b"".join(canonical_bytes(e) + b"\n" for e in events)
    res = _check(_zip(_reseal(files)), trusted_keys=[signer.public_key])
    assert {"bad_signature", "chain_broken"} <= res.codes()


def test_resealed_event_drop_is_caught(signer):
    data, _ = _bundle(signer)
    files = _files(data)
    path = next(n for n in files if n.startswith("runs/"))
    lines = files[path].splitlines(keepends=True)
    files[path] = b"".join(lines[:-1])
    res = _check(_zip(_reseal(files)), trusted_keys=[signer.public_key])
    assert {"head_mismatch", "count_mismatch"} <= res.codes()


def test_rebuilt_bundle_with_attacker_key(signer, attacker):
    """Someone who rewrites a run and signs it again cannot pass trusted-key checks."""
    w = build_run(attacker)
    forged, _ = bundle_bytes([BundleRun(w.events, w.blobs)], keys=[attacker.public_key], created_at=CREATED)
    res = _check(forged, trusted_keys=[signer.public_key])
    assert not res.ok and "unknown_key" in res.codes()
    loose = _check(forged)
    assert loose.ok  # self-consistent, so the bundle's own keys accept it...
    flag = next(i for i in loose.issues if i.code == "keys_from_bundle")
    assert attacker.key_id in flag.message and signer.key_id not in flag.message  # ...but the key id gives it away


def test_payload_swap_is_caught(signer):
    data, _ = _bundle(signer)
    files = _files(data)
    names = [n for n in files if n.startswith("blobs/")]
    a, b = names[0], names[1]
    files[a], files[b] = files[b], files[a]
    res = _check(_zip(_reseal(files)), trusted_keys=[signer.public_key])
    assert "blob_name_mismatch" in res.codes() and "payload_mismatch" in res.codes()


def test_manifest_head_edit_is_caught(signer):
    data, _ = _bundle(signer)
    files = _files(data)
    m = json.loads(files["manifest.json"])
    m["runs"][0]["head_hash"] = "sha256:" + "0" * 64
    files["manifest.json"] = canonical_bytes(m)
    assert "head_mismatch" in _check(_zip(files)).codes()


def test_evidence_class_lie_is_caught(signer):
    data, _ = _bundle(signer)
    files = _files(data)
    m = json.loads(files["manifest.json"])
    m["runs"][0]["evidence"] = "unsigned_third_party"
    files["manifest.json"] = canonical_bytes(m)
    assert "evidence_class_mismatch" in _check(_zip(files)).codes()


def test_unlisted_run_is_caught(signer):
    data, _ = _bundle(signer)
    files = _files(data)
    m = json.loads(files["manifest.json"])
    m["runs"] = m["runs"][:1]
    files["manifest.json"] = canonical_bytes(m)
    assert "unlisted_run" in _check(_zip(files)).codes()


# ------------------------------------------------------------------ withheld, unsigned, building

def test_withheld_payload_is_a_warning(signer):
    w = build_run(signer)
    target = w.events[2]["payload_hash"]
    blobs = {h: b for h, b in w.blobs.items() if h != target}
    data, _ = bundle_bytes([BundleRun(w.events, blobs)], keys=[signer.public_key],
                           withheld={target: "privileged"}, created_at=CREATED)
    res = _check(data, trusted_keys=[signer.public_key])
    assert res.ok
    assert res.withheld == [{"payload_hash": target, "reason": "privileged"}]
    assert any(i.code == "payload_withheld" for r in res.runs for i in r.result.issues)


def test_undeclared_missing_payload_fails(signer):
    data, _ = _bundle(signer)
    files = _files(data)
    victim = next(n for n in files if n.startswith("blobs/"))
    del files[victim]
    res = _check(_zip(_reseal(files)), trusted_keys=[signer.public_key])
    assert "payload_missing" in res.codes()


def test_builder_refuses_missing_payload(signer):
    w = build_run(signer)
    with pytest.raises(BundleError, match="missing payload"):
        write_bundle(io.BytesIO(), [BundleRun(w.events, {})], keys=[signer.public_key])


def test_builder_refuses_unknown_key_and_duplicates(signer):
    w = build_run(signer)
    with pytest.raises(BundleError, match="keys not supplied"):
        write_bundle(io.BytesIO(), [BundleRun(w.events, w.blobs)])
    with pytest.raises(BundleError, match="twice"):
        write_bundle(io.BytesIO(), [BundleRun(w.events, w.blobs)] * 2, keys=[signer.public_key])


def test_imported_run_is_unsigned_third_party():
    runs = IMPORTERS["langsmith"](FIXTURES / "langsmith_runs.json")
    data, _ = bundle_bytes([BundleRun(r.events, r.blobs) for r in runs], created_at=CREATED)
    res = _check(data)
    assert res.ok
    assert all(r.evidence == "unsigned_third_party" for r in res.runs)
    assert "no_signed_runs" in _check(data, require_signed=True).codes()


def test_revoked_key_warns(signer):
    _, runs = _runs(signer, 1)
    data, _ = bundle_bytes(runs, keys=[KeyInfo(signer.public_key, revoked_at="2026-12-14T10:00:02.000Z")],
                           created_at=CREATED)
    res = _check(data)
    assert res.ok and any(i.code == "key_revoked" for i in res.runs[0].result.issues)


# ------------------------------------------------------------------ hostile archives

def test_not_a_zip():
    assert "not_a_bundle" in _check(b"hello").codes()


def test_path_traversal(signer):
    files = _files(_bundle(signer)[0])
    files["../evil"] = b"x"
    assert "unsafe_path" in _check(_zip(files)).codes()


def test_zip_bomb_rejected(signer):
    files = _files(_bundle(signer)[0])
    files["blobs/" + "0" * 64] = b"\0" * (8 << 20)
    assert "suspicious_compression" in _check(_zip(files)).codes()


def test_size_limit(signer):
    data, _ = _bundle(signer)
    assert "bundle_too_large" in _check(data, max_total=1000).codes()


def test_bad_manifest_values(signer):
    files = _files(_bundle(signer)[0])
    for bad in (b"[]", b"{", json.dumps({"format": "other"}).encode(),
                json.dumps({"format": "kizari-bundle", "format_version": "9"}).encode(),
                json.dumps({"format": "kizari-bundle", "format_version": "0.1", "files": []}).encode()):
        res = _check(_zip({**files, "manifest.json": bad}))
        assert not res.ok


@settings(max_examples=150, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture])
@given(st.data())
def test_random_corruption_never_passes_silently(signer, exporter, data):
    """Flip bytes anywhere in the archive: the verifier never crashes, and if it says
    VERIFIED then every file it read is exactly what was exported."""
    raw, _ = _bundle(signer, exporter)
    original = _files(raw)
    buf = bytearray(raw)
    for _ in range(data.draw(st.integers(1, 4))):
        pos = data.draw(st.integers(0, len(buf) - 1))
        buf[pos] ^= data.draw(st.integers(1, 255))
    res = _check(bytes(buf), trusted_keys=[signer.public_key], exporter_keys=[exporter.public_key],
                 require_exporter_signature=True)
    if res.ok:
        assert _files(bytes(buf)) == original
