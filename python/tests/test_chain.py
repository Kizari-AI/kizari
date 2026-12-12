import json
from pathlib import Path

import jsonschema
import pytest

from kizari import EVENT_TYPES, LocalSigner, PublicKey, RunWriter, event_hash, genesis_hash, verify_run
from kizari.canonical import canonical_bytes
from kizari.cli import main as cli_main
from kizari.store import DirBlobs, read_events, save_run

SCHEMA = json.loads((Path(__file__).parents[1] / "src/kizari/schema/event-0.1.json").read_text())


def test_clean_run_verifies(run, signer):
    res = verify_run(run.events, keys=[signer.public_key], payloads=run.blobs)
    assert res.ok, [str(i) for i in res.issues]
    assert res.signed
    assert res.head_hash == run.head_hash
    assert res.issues == []


def test_chain_links(run):
    assert run.events[0]["prev_hash"] == genesis_hash(run.run_id)
    for a, b in zip(run.events, run.events[1:]):
        assert b["prev_hash"] == event_hash(a)
    assert [e["seq"] for e in run.events] == list(range(len(run.events)))


def test_every_event_matches_json_schema(run):
    validator = jsonschema.Draft202012Validator(SCHEMA)
    for ev in run.events:
        validator.validate(ev)
        payload = json.loads(run.blobs[ev["payload_hash"]])
        jsonschema.Draft202012Validator(SCHEMA["$defs"]["payloads"][ev["type"]]).validate(payload)


def test_schema_covers_every_event_type():
    assert set(SCHEMA["$defs"]["payloads"]) == set(EVENT_TYPES)
    assert set(SCHEMA["properties"]["type"]["anyOf"][0]["enum"]) == set(EVENT_TYPES)


def test_canonical_bytes_are_stable():
    assert canonical_bytes({"b": 1, "a": [1, "é"]}) == '{"a":[1,"é"],"b":1}'.encode()
    with pytest.raises(ValueError):
        canonical_bytes({"x": float("nan")})


def test_unknown_type_rejected_at_write(signer):
    w = RunWriter(actor="a", signer=signer)
    with pytest.raises(ValueError):
        w.append("model.reqest", {})
    w.append("x.custom.thing", {"ok": True})


def test_untrusted_key_fails(run):
    other = LocalSigner()
    res = verify_run(run.events, keys=[other.public_key])
    assert not res.ok and "unknown_key" in res.codes()


def test_unsigned_run_is_flagged(signer):
    from kizari_runs import build_run
    w = build_run(signer=None)
    strict = verify_run(w.events)
    assert not strict.ok and "unsigned_events" in strict.codes()
    lenient = verify_run(w.events, require_signatures=False)
    assert lenient.ok and not lenient.signed
    assert any(i.code == "unsigned_events" for i in lenient.warnings)


def test_open_run(run, signer):
    events = run.events[:-1]
    assert "missing_run_end" in verify_run(events, keys=[signer.public_key]).codes()
    res = verify_run(events, keys=[signer.public_key], require_complete=False)
    assert res.ok and res.warnings


def test_public_key_roundtrip(signer):
    assert PublicKey.from_text(signer.public_key.to_text()) == signer.public_key


def test_files_and_cli(tmp_path, run, signer, capsys):
    d = save_run(tmp_path / "run", run.events, run.blobs)
    assert read_events(d / "events.jsonl") == run.events
    assert verify_run(read_events(d / "events.jsonl"), keys=[signer.public_key], payloads=DirBlobs(d / "blobs")).ok
    key = signer.public_key.to_text()
    assert cli_main(["verify", str(d), "--key", key]) == 0
    assert "VERIFIED" in capsys.readouterr().out
    lines = (d / "events.jsonl").read_text().splitlines()
    ev = json.loads(lines[3]); ev["actor"] = "agent:someone-else"
    lines[3] = json.dumps(ev)
    (d / "events.jsonl").write_text("\n".join(lines) + "\n")
    assert cli_main(["verify", str(d), "--key", key]) == 1
    assert "FAILED" in capsys.readouterr().out


def test_cli_detects_blob_tampering(tmp_path, run, signer):
    d = save_run(tmp_path / "run", run.events, run.blobs)
    blob = d / "blobs" / run.events[5]["payload_hash"].split(":")[1]
    blob.write_bytes(blob.read_bytes().replace(b"lookup", b"refund"))
    assert cli_main(["verify", str(d), "--key", signer.public_key.to_text()]) == 1
