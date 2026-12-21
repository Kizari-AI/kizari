"""End customer labels on runs (run.start key ``customer``), keyed hashing and the CLI key command."""

from __future__ import annotations

import json

import pytest

import kizari
from kizari import LocalSigner, verify_run
from kizari.cli import main as cli_main
from kizari.customers import CustomerError, label
from kizari.recorder import MemorySink, Recorder

SALT = "kizari-test-salt-0001"
# Shared with the TypeScript recorder's test (test/customers.test.ts there).
VECTORS = {
    "u_991": "h1:a22e7629a214ec07d63d4f366f1ab347bc6e2091b0088842292deb6a6485227f",
    "acct_acmé": "h1:9bf090afa44bbf03f564983d6fa968c6859cf2004895d76ec622179c8cc13e3d",
}


@pytest.fixture(autouse=True)
def _no_salt_in_env(monkeypatch):
    monkeypatch.delenv("KIZARI_CUSTOMER_SALT", raising=False)


SIGNER = LocalSigner.from_seed(bytes(range(32)))


def _events(sink: MemorySink) -> list[dict]:
    return [e for evs in sink.runs.values() for e in evs]


def _starts(sink: MemorySink) -> list[dict]:
    return [json.loads(sink.blobs[e["payload_hash"]]) for e in _events(sink) if e["type"] == "run.start"]


def _start(sink: MemorySink) -> dict:
    return _starts(sink)[0]


def _rec(**kw) -> tuple[Recorder, MemorySink]:
    sink = MemorySink()
    return Recorder(agent_id="support-bot", sink=sink, signer=SIGNER, **kw), sink


def test_a_run_without_a_customer_has_no_customer_key():
    rec, sink = _rec()
    with rec.run(trigger="chat"):
        pass
    rec.flush()
    assert "customer" not in _start(sink)
    rec.shutdown()


def test_a_b2c_person_and_a_b2b_user_are_recorded_as_given():
    rec, sink = _rec()
    with rec.run(customer="acct_acme"):
        pass
    with rec.run(customer=kizari.Customer(id="u_991", account="acct_acme")):
        pass
    rec.flush()
    starts = _starts(sink)
    assert starts[0]["customer"] == {"id": "acct_acme", "kind": "organisation", "hashed": False}
    assert starts[1]["customer"] == {"id": "u_991", "account": "acct_acme", "kind": "person", "hashed": False}
    rec.shutdown()


def test_the_label_is_sealed_in_the_chain_and_a_changed_label_fails_verification():
    rec, sink = _rec()
    with rec.run(customer="acct_acme"):
        pass
    rec.flush()
    events = _events(sink)
    assert verify_run(events, keys=[SIGNER.public_key], payloads=sink.blobs).ok
    forged = json.dumps({**_start(sink), "customer": {"id": "acct_other", "kind": "organisation",
                                                     "hashed": False}}).encode()
    blobs = {**sink.blobs, events[0]["payload_hash"]: forged}
    bad = verify_run(events, keys=[SIGNER.public_key], payloads=blobs)
    assert not bad.ok and {i.code for i in bad.issues} & {"payload_mismatch", "payload_hash_mismatch"}
    rec.shutdown()


def test_with_a_salt_ids_and_accounts_are_keyed_hashes_and_the_raw_id_is_not_sent():
    rec, sink = _rec(customer_salt=SALT)
    with rec.run(customer={"id": "u_991", "account": "acct_acmé"}):
        pass
    rec.flush()
    c = _start(sink)["customer"]
    assert c == {"id": VECTORS["u_991"], "account": VECTORS["acct_acmé"], "kind": "person", "hashed": True}
    assert all(b"u_991" not in blob and "acct_acmé".encode() not in blob for blob in sink.blobs.values())
    rec.shutdown()


def test_the_salt_can_come_from_the_environment(monkeypatch):
    monkeypatch.setenv("KIZARI_CUSTOMER_SALT", SALT)
    rec, sink = _rec()
    with rec.run(customer="u_991"):
        pass
    rec.flush()
    assert _start(sink)["customer"]["id"] == VECTORS["u_991"]
    rec.shutdown()


def test_a_short_salt_is_refused_when_the_recorder_is_made():
    with pytest.raises(CustomerError, match="at least 16 bytes"):
        Recorder(agent_id="a", customer_salt="short")


def test_a_customer_block_labels_runs_started_inside_it_and_an_explicit_customer_wins():
    rec, sink = _rec()
    with kizari.customer("u_1", account="acct_a"):
        with rec.run():
            pass
        with kizari.customer("u_2"):
            with rec.run():
                pass
        with rec.run(customer="u_3"):
            pass
    with rec.run():
        pass
    rec.flush()
    starts = _starts(sink)
    assert [s.get("customer", {}).get("id") for s in starts] == ["u_1", "u_2", "u_3", None]
    assert starts[0]["customer"]["account"] == "acct_a"
    rec.shutdown()


@pytest.mark.parametrize("bad, match", [
    ("", "non-empty"),
    ("x" * 129, "longer than 128"),
    ("u\n1", "control character"),
    ({"id": "u_1", "email": "a@b.test"}, "unknown key"),
    ({"id": "u_1", "kind": "robot"}, "organisation' or 'person"),
    ({"id": "a", "account": "a"}, "differ"),
    (42, "must be an id"),
])
def test_a_malformed_label_is_refused_before_the_run_starts(bad, match):
    with pytest.raises(CustomerError, match=match):
        label(bad)


def test_the_cli_prints_keys_with_the_salt_from_the_environment(monkeypatch, capsys):
    assert cli_main(["customers", "key", "u_991"]) == 2
    assert "not set" in capsys.readouterr().err
    monkeypatch.setenv("KIZARI_CUSTOMER_SALT", SALT)
    assert cli_main(["customers", "key", "u_991", "acct_acmé"]) == 0
    assert capsys.readouterr().out.split() == [VECTORS["u_991"], VECTORS["acct_acmé"]]


def test_labelled_run_starts_match_the_published_payload_schema():
    jsonschema = pytest.importorskip("jsonschema")
    from pathlib import Path
    schema = json.loads((Path(__file__).parents[1] / "src/kizari/schema/event-0.1.json").read_text())
    validator = jsonschema.Draft202012Validator(schema["$defs"]["payloads"]["run.start"])
    rec, sink = _rec(customer_salt=SALT)
    with rec.run(customer={"id": "u_991", "account": "acct_acmé"}):
        pass
    rec.flush()
    validator.validate(_start(sink))
    with pytest.raises(jsonschema.ValidationError):
        validator.validate({**_start(sink), "customer": {"id": "u_1", "kind": "robot", "hashed": False}})
    rec.shutdown()
