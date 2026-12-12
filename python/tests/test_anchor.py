"""F7: anchors prove when a run existed, checked offline against public roots."""

import base64
import copy
import datetime as dt
import hashlib
import http.server
import io
import json
import threading
import zipfile

import pytest
from cryptography.hazmat.primitives.serialization import Encoding
from kizari import LocalSigner
from kizari.anchor import (
    TSA,
    AnchorError,
    Leaf,
    check_anchor,
    check_proof,
    check_run_anchor,
    create_anchor,
    default_roots,
    inclusion_path,
    leaf_hash,
    merkle_root,
    message_for,
    root_from_path,
)
from kizari.bundle import BundleRun, KeyInfo, bundle_bytes, verify_bundle
from kizari.cli import main as cli_main
from kizari.events import event_hash
from kizari.store import save_run
from kizari_fake_tsa import FakeTSA
from kizari_runs import build_run

SIGNER = LocalSigner.from_seed(bytes(range(32)))
WHEN = dt.datetime(2026, 12, 11, 17, 0, 0, tzinfo=dt.timezone.utc)


@pytest.fixture(scope="module")
def tsa():
    return FakeTSA(clock=WHEN)


@pytest.fixture()
def tsa2():
    return FakeTSA("Second TSA", clock=WHEN + dt.timedelta(seconds=3))


def _anchor(tsa, runs, **kw):
    leaves = [Leaf(w.events[-1]["run_id"], w.events[-1]["seq"], event_hash(w.events[-1])) for w in runs]
    return create_anchor(leaves, tsas=[TSA("fake", "http://fake")], transport=tsa.transport, roots=[tsa.root],
                         now=WHEN, **kw)


def _runs(n=2):
    return [build_run(SIGNER, run_id=f"01JFRUN000000000000000000{i}") for i in range(1, n + 1)]


# ---------------------------------------------------------------------------- Merkle tree

@pytest.mark.parametrize("n", list(range(1, 18)) + [31, 32, 33, 100])
def test_every_inclusion_path_verifies(n):
    leaves = [leaf_hash(f"r{i}", i, f"sha256:{i:064x}") for i in range(n)]
    root = merkle_root(leaves)
    for i in range(n):
        path = inclusion_path(i, leaves)
        assert root_from_path(leaves[i], i, n, path) == root
        assert root_from_path(leaves[(i + 1) % n], i, n, path) != root or n == 1
        if n > 1:
            assert root_from_path(leaves[i], i, n, path[:-1]) != root
            assert root_from_path(leaves[i], i, n, path + [leaves[0]]) is None


def test_leaf_and_node_hashes_are_domain_separated():
    a, b = leaf_hash("r1", 0, "sha256:" + "a" * 64), leaf_hash("r2", 0, "sha256:" + "b" * 64)
    two = merkle_root([a, b])
    assert two == hashlib.sha256(b"\x01" + a + b).digest()
    assert merkle_root([two]) == two  # one leaf: the leaf hash itself, which starts from 0x00
    assert a == hashlib.sha256(b"\x00" + b'{"head":"sha256:' + b"a" * 64 + b'","run_id":"r1","seq":0}').digest()


def test_pinned_roots_load():
    names = {c.subject.rfc4514_string() for c in default_roots()}
    assert any("DigiCert Trusted Root G4" in n for n in names)
    assert any("USERTrust RSA Certification Authority" in n for n in names)


# ---------------------------------------------------------------------------- timestamps

def test_anchor_verifies_and_proves_each_run(tsa):
    runs = _runs(3)
    a = _anchor(tsa, runs)
    check = check_anchor(a.record, roots=[tsa.root])
    assert check.ok and check.time == "2026-12-11T17:00:00Z" and check.authorities == ["fake"]
    doc = a.document()
    assert [p["run_id"] for p in doc["proofs"]] == sorted(w.events[0]["run_id"] for w in runs)
    for w in runs:
        got, err = check_run_anchor(doc, w.events, roots=[tsa.root])
        assert err is None and got.complete and got.time == "2026-12-11T17:00:00Z"


def test_untrusted_root_fails(tsa):
    a = _anchor(tsa, _runs(1))
    check = check_anchor(a.record, roots=[FakeTSA().root])
    assert not check.ok and "certificate" in check.tokens[0].error.lower()
    assert not check_anchor(a.record).ok  # the pinned public roots do not trust the test authority


@pytest.mark.parametrize("mode", ["imprint", "signature", "status"])
def test_bad_answers_are_refused_when_anchoring(mode):
    t = FakeTSA(clock=WHEN)
    t.tamper = mode
    with pytest.raises(AnchorError):
        _anchor(t, _runs(1))


def test_one_authority_down_still_anchors(tsa, tsa2):
    leaves = [Leaf("r1", 3, "sha256:" + "c" * 64)]

    def down(url, body, timeout):
        raise OSError("connection refused")

    a = create_anchor(leaves, tsas=[TSA("down", "http://down"), TSA("fake", "http://f")],
                      transport=lambda u, b, t: down(u, b, t) if "down" in u else tsa.transport(u, b, t),
                      roots=[tsa.root])
    assert len(a.record["timestamps"]) == 1 and "down" in a.errors[0]
    with pytest.raises(AnchorError, match="no timestamp authority"):
        create_anchor(leaves, tsas=[TSA("down", "http://down")], transport=down, roots=[tsa.root])
    with pytest.raises(AnchorError):
        create_anchor(leaves, tsas=[TSA("down", "http://down"), TSA("fake", "http://f")], min_timestamps=2,
                      transport=lambda u, b, t: down(u, b, t) if "down" in u else tsa.transport(u, b, t),
                      roots=[tsa.root])


def test_two_authorities_and_one_bad_token(tsa, tsa2):
    leaves = [Leaf("r1", 3, "sha256:" + "c" * 64)]
    a = create_anchor(leaves, tsas=[TSA("one", "http://one"), TSA("two", "http://two")],
                      transport=lambda u, b, t: (tsa if "one" in u else tsa2).transport(u, b, t),
                      roots=[tsa.root, tsa2.root])
    check = check_anchor(a.record, roots=[tsa.root, tsa2.root])
    assert check.ok and check.authorities == ["one", "two"] and check.time == "2026-12-11T17:00:00Z"
    rec = copy.deepcopy(a.record)
    rec["timestamps"][1]["token"] = rec["timestamps"][0]["token"][:-8] + "AAAAAAA="
    check = check_anchor(rec, roots=[tsa.root, tsa2.root])
    assert check.ok and check.authorities == ["one"]


def test_edited_record_fails(tsa):
    a = _anchor(tsa, _runs(2))
    rec = copy.deepcopy(a.record)
    rec["merkle_root"] = "0" * 64  # the tokens cover the real root
    assert not check_anchor(rec, roots=[tsa.root]).ok
    rec = copy.deepcopy(a.record)
    rec["timestamps"][0]["gen_time"] = "2026-01-01T00:00:00Z"  # claims an earlier time than the token
    assert not check_anchor(rec, roots=[tsa.root]).ok
    rec = copy.deepcopy(a.record)
    rec["timestamps"][0]["token"] = "not base64!"
    assert not check_anchor(rec, roots=[tsa.root]).ok
    assert not check_anchor({"anchor_id": "x"}, roots=[tsa.root]).ok


def test_token_is_a_standard_rfc3161_response(tsa):
    a = _anchor(tsa, _runs(1))
    from rfc3161_client import decode_timestamp_response

    resp = decode_timestamp_response(base64.b64decode(a.record["timestamps"][0]["token"]))
    assert resp.tst_info.message_imprint.message == hashlib.sha256(message_for(a.record["merkle_root"])).digest()


# ---------------------------------------------------------------------------- runs

def test_changed_event_breaks_the_anchor(tsa):
    w = _runs(1)[0]
    doc = _anchor(tsa, [w]).document()
    events = copy.deepcopy(w.events)
    events[-1]["ts"] = "2027-01-01T00:00:00.000Z"
    got, err = check_run_anchor(doc, events, roots=[tsa.root])
    assert got is None and "changed after anchor" in err


def test_events_after_the_anchor_are_partial(tsa):
    w = _runs(1)[0]
    early = w.events[:5]
    leaves = [Leaf(early[-1]["run_id"], early[-1]["seq"], event_hash(early[-1]))]
    a = create_anchor(leaves, tsas=[TSA("fake", "x")], transport=tsa.transport, roots=[tsa.root])
    got, err = check_run_anchor(a.document(), w.events, roots=[tsa.root])
    assert err is None and got.through_seq == 4 and not got.complete


def test_proof_for_another_run_does_not_fit(tsa):
    runs = _runs(2)
    a = _anchor(tsa, runs)
    p = copy.deepcopy(a.document()["proofs"][0])
    p["head"] = a.document()["proofs"][1]["head"]
    assert not check_proof(p, a.record)
    p = copy.deepcopy(a.document()["proofs"][0])
    p["leaf_index"] = 1
    assert not check_proof(p, a.record)


# ---------------------------------------------------------------------------- bundles

def _bundle_with(runs, anchors=()):
    data, h = bundle_bytes([BundleRun(events=w.events, blobs=w.blobs) for w in runs],
                           keys=[KeyInfo(SIGNER.public_key)], created_at="2026-12-14T12:00:00Z", anchors=anchors)
    return data, h


def test_anchored_bundle_verifies(tsa):
    runs = _runs(2)
    data, _ = _bundle_with(runs, [_anchor(tsa, runs).document()])
    res = verify_bundle(io.BytesIO(data), tsa_roots=[tsa.root])
    assert res.ok and res.anchored, res.as_dict()
    assert all(r.anchored_at == "2026-12-11T17:00:00Z" for r in res.runs)
    codes = {i.code for i in res.issues}
    assert "not_anchored" not in codes and "run_not_anchored" not in codes
    d = res.as_dict()
    assert d["anchored"] and d["runs"][0]["anchors"][0]["authorities"] == ["fake"]
    names = zipfile.ZipFile(io.BytesIO(data)).namelist()
    assert sum(n.startswith("anchors/") for n in names) == 1


def test_bundle_keeps_only_its_runs_proofs(tsa):
    runs = _runs(3)
    doc = _anchor(tsa, runs).document()
    data, _ = _bundle_with(runs[:1], [doc])
    files = {n: zipfile.ZipFile(io.BytesIO(data)).read(n) for n in zipfile.ZipFile(io.BytesIO(data)).namelist()}
    inner = json.loads(next(v for k, v in files.items() if k.startswith("anchors/")))
    assert [p["run_id"] for p in inner["proofs"]] == [runs[0].events[0]["run_id"]]
    assert verify_bundle(io.BytesIO(data), tsa_roots=[tsa.root]).anchored


def test_untrusted_or_forged_anchor_fails_the_bundle(tsa):
    runs = _runs(1)
    data, _ = _bundle_with(runs, [_anchor(tsa, runs).document()])
    res = verify_bundle(io.BytesIO(data))  # pinned public roots only
    assert not res.ok and "anchor_invalid" in res.codes() and not res.anchored
    doc = _anchor(tsa, runs).document()
    doc["proofs"][0]["head"] = "sha256:" + "0" * 64
    data, _ = _bundle_with(runs, [doc])
    res = verify_bundle(io.BytesIO(data), tsa_roots=[tsa.root])
    assert not res.ok and "anchor_invalid" in res.codes()


def test_unanchored_bundle_says_so():
    data, _ = _bundle_with(_runs(1))
    res = verify_bundle(io.BytesIO(data))
    assert res.ok and not res.anchored and "not_anchored" in {i.code for i in res.issues}


def test_detached_anchor_for_a_signed_bundle(tsa):
    runs = _runs(2)
    data, h = _bundle_with(runs)
    doc = _anchor(tsa, runs).document()
    res = verify_bundle(io.BytesIO(data), tsa_roots=[tsa.root], extra_anchors=[doc])
    assert res.ok and res.anchored and res.bundle_hash == h  # the bundle itself is unchanged


# ---------------------------------------------------------------------------- command line

class _Handler(http.server.BaseHTTPRequestHandler):
    tsa: FakeTSA

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        out = self.tsa.respond(body)
        self.send_response(200)
        self.send_header("Content-Type", "application/timestamp-reply")
        self.end_headers()
        self.wfile.write(out)

    def log_message(self, *a):
        pass


@pytest.fixture()
def tsa_server(tsa):
    handler = type("H", (_Handler,), {"tsa": tsa})
    srv = http.server.HTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}/"
    srv.shutdown()


def test_cli_anchor_bundle_and_verify(tmp_path, tsa, tsa_server, capsys):
    roots = tmp_path / "roots.pem"
    roots.write_bytes(tsa.root.public_bytes(Encoding.PEM))
    dirs = []
    for w in _runs(2):
        dirs.append(str(save_run(tmp_path / w.events[0]["run_id"], w.events, w.blobs)))
    args = ["anchor", *dirs, "--tsa-url", f"local={tsa_server}", "--tsa-url", "dead=http://127.0.0.1:9/",
            "--tsa-roots", str(roots)]
    assert cli_main(args) == 0  # one authority down: the other one is enough
    out = capsys.readouterr()
    assert "timestamped by local 2026-12-11T17:00:00Z" in out.out and "warning: dead" in out.err
    key = SIGNER.public_key.to_text()
    assert cli_main(["verify", dirs[0], "--key", key, "--tsa-roots", str(roots)]) == 0
    assert "anchored at 2026-12-11T17:00:00Z by local (all events)" in capsys.readouterr().out
    assert cli_main(["verify", dirs[0], "--key", key]) == 1  # pinned public roots: the test authority is not trusted
    capsys.readouterr()

    zip_path = tmp_path / "case.zip"
    assert cli_main(["bundle", "--no-anchor", *dirs, "--out", str(zip_path), "--key", SIGNER.public_key.to_text()]) == 0
    capsys.readouterr()
    assert cli_main(["verify", str(zip_path), "--tsa-roots", str(roots)]) == 0
    text = capsys.readouterr().out
    assert text.count("anchored at 2026-12-11T17:00:00Z") == 2 and "VERIFIED" in text

    # detached anchor for an existing bundle
    plain = tmp_path / "plain.zip"
    assert cli_main(["bundle", "--no-anchor", dirs[0], "--out", str(plain), "--key", SIGNER.public_key.to_text()]) == 0
    capsys.readouterr()
    assert cli_main(["anchor", "--bundle", str(plain), "--tsa-url", f"local={tsa_server}",
                     "--tsa-roots", str(roots)]) == 0
    written = [line.split(" ", 1)[1] for line in capsys.readouterr().out.splitlines() if line.startswith("wrote ")]
    assert len(written) == 1 and written[0].endswith(".anchor.json")
    assert cli_main(["verify", str(plain), "--anchor", written[0], "--tsa-roots", str(roots), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["anchored"] is True


def test_bundle_anchors_at_export_by_default(tmp_path, tsa, tsa_server, capsys):
    roots = tmp_path / "roots.pem"
    roots.write_bytes(tsa.root.public_bytes(Encoding.PEM))
    dirs = [str(save_run(tmp_path / w.events[0]["run_id"], w.events, w.blobs)) for w in _runs(2)]
    out = tmp_path / "case.zip"
    assert cli_main(["bundle", *dirs, "--out", str(out), "--key", SIGNER.public_key.to_text(),
                     "--tsa-url", f"local={tsa_server}", "--tsa-roots", str(roots)]) == 0
    text = capsys.readouterr().out
    assert "timestamped by local 2026-12-11T17:00:00Z" in text and "not anchored" not in text
    assert sum(n.startswith("anchors/") for n in zipfile.ZipFile(out).namelist()) == 1  # inside the bundle
    assert cli_main(["verify", str(out), "--tsa-roots", str(roots)]) == 0
    text = capsys.readouterr().out
    assert text.count("anchored at 2026-12-11T17:00:00Z") == 2 and "VERIFIED" in text


def test_bundle_without_a_timestamp_is_not_written(tmp_path, capsys):
    d = str(save_run(tmp_path / "r", _runs(1)[0].events, _runs(1)[0].blobs))
    out, key = tmp_path / "case.zip", ["--key", SIGNER.public_key.to_text()]
    assert cli_main(["bundle", d, *key, "--out", str(out), "--tsa-url", "dead=http://127.0.0.1:9/"]) == 1
    err = capsys.readouterr().err
    assert "anchor failed" in err and "--no-anchor" in err and not out.exists()
    assert cli_main(["bundle", d, *key, "--out", str(out), "--no-anchor"]) == 0
    assert "not anchored: --no-anchor" in capsys.readouterr().out and out.exists()


def test_bundle_refuses_an_unknown_authority(tmp_path, capsys):
    d = str(save_run(tmp_path / "r", _runs(1)[0].events, _runs(1)[0].blobs))
    assert cli_main(["bundle", d, "--out", str(tmp_path / "b.zip"), "--tsa", "nobody"]) == 2
    assert "unknown timestamp authority" in capsys.readouterr().err


def test_cli_refuses_a_broken_run(tmp_path, capsys):
    w = _runs(1)[0]
    events = copy.deepcopy(w.events)
    events[3]["ts"] = "2027-01-01T00:00:00.000Z"
    d = save_run(tmp_path / "bad", events, w.blobs)
    assert cli_main(["anchor", str(d), "--tsa-url", "x=http://127.0.0.1:9/"]) == 1
    assert "does not verify" in capsys.readouterr().err


def test_certificates_in_chain_order_are_accepted():
    # DigiCert and Sectigo send the certificate bag unsorted (BER); the signature does not cover it.
    from rfc3161_client import decode_timestamp_response

    from kizari.anchor import normalize_token

    t = FakeTSA(clock=WHEN)
    t.chain_order = True
    a = _anchor(t, _runs(1))
    raw = base64.b64decode(a.record["timestamps"][0]["token"])
    with pytest.raises(Exception, match="InvalidSetOrdering"):
        decode_timestamp_response(raw)
    assert normalize_token(raw) != raw and normalize_token(normalize_token(raw)) == normalize_token(raw)
    assert check_anchor(a.record, roots=[t.root]).ok  # the stored token is the one the authority sent
    assert not check_anchor(a.record, roots=[FakeTSA().root]).ok
    assert normalize_token(b"\x30\x03garbage") == b"\x30\x03garbage"
