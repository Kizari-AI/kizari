"""The TypeScript recorder (@kizari/recorder) writes runs this package verifies.

Runs node on the golden fixture, then checks, byte for byte, that:
* canonical JSON matches for keys sorted by code point, escapes and numbers;
* each envelope, rebuilt here from the same ids, times and payload bytes with
  the same seed, is identical, signature included (Ed25519 is deterministic);
* the run passes verify_run and the `kizari verify` command.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest
from kizari.canonical import canonical_bytes
from kizari.cli import main
from kizari.crypto import LocalSigner, PublicKey
from kizari.events import RunWriter
from kizari.store import DirBlobs, read_events
from kizari.verify import verify_run

def _js_root() -> Path | None:
    """The TypeScript package next to this one: js/ in the public repo, kizari-js/ in the monorepo."""
    if os.environ.get("KIZARI_JS_DIR"):
        return Path(os.environ["KIZARI_JS_DIR"]).resolve()
    parent = Path(__file__).resolve().parents[2]
    for name in ("js", "kizari-js"):
        if (parent / name / "src" / "index.ts").is_file():
            return parent / name
    return None


ROOT = _js_root()
SEED = bytes([7]) * 32


def _node_ok() -> bool:
    node = shutil.which("node")
    if not node:
        return False
    out = subprocess.run([node, "--version"], capture_output=True, text=True).stdout.strip()
    m = re.match(r"v(\d+)\.(\d+)", out)
    # type stripping is on by default from Node 22.18 / 23.6
    return bool(m) and (int(m[1]), int(m[2])) >= (22, 18) and (int(m[1]) != 23 or int(m[2]) >= 6)


pytestmark = [
    pytest.mark.skipif(not _node_ok(), reason="needs Node 22.18 or later"),
    pytest.mark.skipif(ROOT is None, reason="TypeScript sources not found next to this package (set KIZARI_JS_DIR)"),
]


@pytest.fixture(scope="module")
def golden(tmp_path_factory) -> Path:
    out = tmp_path_factory.mktemp("golden")
    subprocess.run(["node", str(ROOT / "test/fixtures/golden.ts"), str(out)], check=True, cwd=ROOT)
    return out


def test_canonical_json_matches(golden):
    for line in (golden / "values.jsonl").read_bytes().splitlines():
        assert canonical_bytes(json.loads(line)) == line


def test_envelopes_are_identical(golden):
    run_dir = next((golden / "runs").iterdir())
    events = read_events(run_dir / "events.jsonl")
    blobs = DirBlobs(run_dir / "blobs")
    ids = iter(e["event_id"] for e in events)
    times = iter(e["ts"] for e in events)
    w = RunWriter(actor="unused", signer=LocalSigner.from_seed(SEED), run_id=events[0]["run_id"],
                  clock=lambda: next(times), id_factory=lambda: next(ids))
    for e in events:
        data = blobs[e["payload_hash"]]
        assert canonical_bytes(json.loads(data)) == data, f"{e['type']} payload is not canonical"
        w.append(e["type"], None, actor=e["actor"], parent_id=e["parent_id"], payload_bytes=data)
    assert [canonical_bytes(e) for e in w.events] == [canonical_bytes(e) for e in events]


def test_run_verifies(golden, capsys):
    run_dir = next((golden / "runs").iterdir())
    key = (golden / "public_key.txt").read_text().strip()
    assert key == LocalSigner.from_seed(SEED).public_key.to_text()
    res = verify_run(read_events(run_dir / "events.jsonl"), keys=[PublicKey.from_text(key)],
                     payloads=DirBlobs(run_dir / "blobs"))
    assert res.ok and res.signed, [str(i) for i in res.issues]
    assert main(["verify", str(run_dir), "--key", key]) == 0
    assert "VERIFIED" in capsys.readouterr().out


def test_redaction_markers_match(golden):
    run_dir = next((golden / "runs").iterdir())
    events = read_events(run_dir / "events.jsonl")
    blobs = DirBlobs(run_dir / "blobs")
    from kizari.recorder.redact import check_disclosure

    call = next(json.loads(blobs[e["payload_hash"]]) for e in events if e["type"] == "tool.call")
    assert check_disclosure(call["args"]["password"], "hunter2")
    req = next(json.loads(blobs[e["payload_hash"]]) for e in events if e["type"] == "model.request")
    token = re.search(r"\[redacted:email:sha256:[0-9a-f]{64}\]", req["messages"][0]["content"]).group(0)
    assert check_disclosure(token, "bob@example.com")


@pytest.mark.skipif(not hasattr(__import__("socket"), "AF_UNIX"), reason="Unix sockets")
def test_keyd_signs_for_the_typescript_recorder(tmp_path, capsys):
    """The TS SocketSigner talks to the real `kizari keyd` server."""
    import tempfile
    import threading

    from kizari.keyd import KeyServer

    sock = Path(tempfile.mkdtemp()) / "k.sock"  # pytest's tmp_path is too long for AF_UNIX on macOS
    signer = LocalSigner.from_seed(SEED)
    server = KeyServer(str(sock), signer)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        script = f"""
import {{ Recorder, FileSink, SocketSigner }} from {json.dumps(str(ROOT / 'src/index.ts'))};
const signer = await SocketSigner.connect({json.dumps(str(sock))});
const rec = new Recorder({{ agentId: "keyd-agent", signer, sink: new FileSink({json.dumps(str(tmp_path / 'runs'))}) }});
await rec.run({{ trigger: "keyd" }}, (run) => {{ run.record("x.step", {{ n: 1 }}); }});
signer.close();
console.log(signer.publicKey.toText());
"""
        out = subprocess.run(["node", "--input-type=module", "-e", script], capture_output=True, text=True,
                             check=True, timeout=60).stdout.strip()
    finally:
        server.shutdown()
        server.server_close()
    assert out == signer.public_key.to_text()
    run_dir = next((tmp_path / "runs").iterdir())
    assert main(["verify", str(run_dir), "--key", out]) == 0
    assert "VERIFIED" in capsys.readouterr().out
