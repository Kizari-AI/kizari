"""The agent inventory: a signed statement of the agents a recorder is attached to."""

from __future__ import annotations

import copy

import pytest

from kizari.crypto import LocalSigner
from kizari.inventory import (FORMAT, InventoryError, agent_entry, build_inventory, inventory_hash, parse_inventory,
                              tool_names, verify_inventory)

SIGNER = LocalSigner.from_seed(b"\x07" * 32)
OTHER = LocalSigner.from_seed(b"\x08" * 32)
AT = "2026-12-16T10:00:00.000Z"


def doc(**kw):
    return build_inventory([{"agent_id": "support-bot", "agent_version": "3", "framework": "langgraph",
                             "tools": ["lookup_order", "issue_refund", "issue_refund"]},
                            {"agent_id": "billing-bot", "tools": []}], declared_at=AT, **kw)


def test_an_inventory_lists_agents_sorted_with_tools_as_a_set():
    d = doc()
    assert d["format"] == FORMAT and d["declared_at"] == AT and d["sig"] is None and d["key_id"] is None
    assert [(a["agent_id"], a["agent_version"], a["framework"], a["tools"]) for a in d["agents"]] == [
        ("billing-bot", "0", "", []), ("support-bot", "3", "langgraph", ["issue_refund", "lookup_order"])]
    assert parse_inventory(copy.deepcopy(d)) == d
    assert inventory_hash(d) == inventory_hash(doc())          # the same statement, the same hash


def test_a_signed_inventory_verifies_only_with_the_declarers_key():
    d = doc(signer=SIGNER)
    assert verify_inventory(d, [SIGNER.public_key])["signature"] == "valid"
    assert verify_inventory(d, [OTHER.public_key])["signature"] == "unknown_key"
    assert verify_inventory(d)["signature"] == "unknown_key"
    assert verify_inventory(doc())["signature"] == "unsigned"
    out = verify_inventory(d, {SIGNER.key_id: SIGNER.public_key})
    assert out["time_source"] == "declarer" and out["hash"] == inventory_hash(d)
    assert out["agents"] == [{"agent_id": "billing-bot", "agent_version": "0", "tools": 0},
                             {"agent_id": "support-bot", "agent_version": "3", "tools": 2}]


@pytest.mark.parametrize("change", [
    lambda d: d["agents"][1]["tools"].append("wire_money"),
    lambda d: d["agents"][1].__setitem__("agent_id", "support-bot2"),
    lambda d: d.__setitem__("declared_at", "2026-12-17T10:00:00.000Z"),
    lambda d: d["agents"].pop(0),
])
def test_any_change_to_a_signed_inventory_is_seen(change):
    d = doc(signer=SIGNER)
    before = inventory_hash(d)
    change(d)
    assert verify_inventory(d, [SIGNER.public_key])["signature"] == "invalid"
    assert inventory_hash(d) != before


def test_a_signature_under_another_keys_name_does_not_verify():
    d = doc(signer=OTHER)
    d["key_id"] = SIGNER.key_id
    assert verify_inventory(d, [SIGNER.public_key, OTHER.public_key])["signature"] == "invalid"


@pytest.mark.parametrize("break_it, says", [
    (lambda d: d.__setitem__("extra", 1), "unknown: extra"),
    (lambda d: d.pop("sig"), "exactly the fields"),
    (lambda d: d.__setitem__("format", "kizari-agent-inventory/2"), "format must be"),
    (lambda d: d.__setitem__("declared_at", "yesterday"), "declared_at"),
    (lambda d: d.__setitem__("agents", []), "at least one agent"),
    (lambda d: d["agents"].append(dict(d["agents"][0])), "listed twice"),
    (lambda d: d["agents"].reverse(), "sorted by agent_id"),
    (lambda d: d["agents"][1]["tools"].reverse(), "sorted and not repeated"),
    (lambda d: d["agents"][1]["tools"].append("lookup_order"), "sorted and not repeated"),
    (lambda d: d["agents"][0].__setitem__("agent_id", ""), "must not be empty"),
    (lambda d: d["agents"][0].__setitem__("agent_id", 7), "must be text"),
    (lambda d: d["agents"][0].__setitem__("agent_id", "a\nb"), "control characters"),
    (lambda d: d["agents"][0].__setitem__("agent_id", "a" * 201), "longer than 200"),
    (lambda d: d["agents"][0].__setitem__("note", "x"), "exactly the fields agent_id"),
    (lambda d: d["agents"][0].__setitem__("tools", "issue_refund"), "tools must be a list"),
    (lambda d: d.__setitem__("key_id", "ed25519:abc"), "together or not at all"),
])
def test_a_malformed_inventory_is_refused_not_repaired(break_it, says):
    d = doc()
    break_it(d)
    with pytest.raises(InventoryError, match=says):
        parse_inventory(d)


def test_names_are_kept_exactly_as_given():
    d = build_inventory([{"agent_id": "order42 "}, {"agent_id": "order42"}, {"agent_id": "Order42"}], declared_at=AT)
    assert [a["agent_id"] for a in d["agents"]] == ["Order42", "order42", "order42 "]
    with pytest.raises(InventoryError, match="not one text"):
        agent_entry("a", tools="issue_refund")


def test_limits():
    with pytest.raises(InventoryError, match="more than 200 agents"):
        build_inventory([{"agent_id": f"a{i}"} for i in range(201)], declared_at=AT)
    with pytest.raises(InventoryError, match="more than 500 tools"):
        build_inventory([{"agent_id": "a", "tools": [f"t{i}" for i in range(501)]}], declared_at=AT)


def test_tool_names_reads_only_names_and_calls_nothing():
    class Tool:
        name = "from_attribute"

        def __call__(self):  # pragma: no cover - must never run
            raise AssertionError("a tool was called")

    def plain_function():  # pragma: no cover - must never run
        raise AssertionError("a tool was called")

    got = tool_names([Tool(), plain_function, "by_text", {"name": "by_mapping"},
                      {"type": "function", "function": {"name": "nested"}}, {"no": "name"}, 7, None, "by_text"])
    assert got == ["by_mapping", "by_text", "from_attribute", "nested", "plain_function"]
    assert tool_names(None) == []


# ------------------------------------------------------------------ the recorder declares its own agent

def test_a_recorder_declares_its_own_agent_through_its_sink_signed_with_its_key():
    from kizari.recorder import MemorySink, Recorder

    sink = MemorySink()
    rec = Recorder(agent_id="support-bot", agent_version="3", signer=SIGNER, sink=sink, clock=lambda: AT)
    sent = rec.declare(["lookup_order", {"name": "issue_refund"}], framework="langgraph")
    assert rec.flush()
    assert sink.inventories == [sent] and rec.stats.declared == 1 and rec.stats.declare_failures == 0
    assert sent["agents"] == [{"agent_id": "support-bot", "agent_version": "3", "framework": "langgraph",
                               "tools": ["issue_refund", "lookup_order"]}]
    assert verify_inventory(sent, [SIGNER.public_key])["signature"] == "valid"
    assert sink.runs == {}            # declaring records no run and no event
    rec.shutdown()


def test_declaring_never_raises_into_the_agent_and_a_run_still_records():
    from kizari.recorder import MemorySink, Recorder

    class Broken(MemorySink):
        def declare(self, inventory):
            raise OSError("the store is not answering")

    class Plain:
        def __init__(self):
            self.events = []

        def write(self, events, blobs):
            self.events += events

    for sink, says in ((Broken(), "not answering"), (Plain(), "does not take agent inventories")):
        rec = Recorder(agent_id="support-bot", sink=sink, clock=lambda: AT)
        assert rec.declare(["issue_refund"]) is not None
        with rec.run():
            pass
        assert rec.flush()
        assert rec.stats.declared == 0 and rec.stats.declare_failures == 1 and says in rec.stats.last_error
        assert rec.stats.uploaded == 2 and rec.healthy        # run.start and run.end went through
        rec.shutdown()
    rec = Recorder(agent_id="a" * 201, sink=MemorySink(), clock=lambda: AT)
    assert rec.declare() is None and rec.stats.declare_failures == 1
    rec.shutdown()


def test_the_file_sink_keeps_an_inventory_beside_the_runs(tmp_path):
    import json

    from kizari.recorder import FileSink, Recorder

    rec = Recorder(agent_id="support-bot", signer=SIGNER, sink=FileSink(tmp_path), clock=lambda: AT)
    sent = rec.declare(["issue_refund"])
    assert rec.flush()
    files = list((tmp_path / "agents").iterdir())
    assert [f.name for f in files] == [inventory_hash(sent).split(":", 1)[1] + ".json"]
    assert verify_inventory(json.loads(files[0].read_text()), [SIGNER.public_key])["signature"] == "valid"
    rec.shutdown()


def test_nothing_is_sent_unless_declare_is_called():
    from kizari.recorder import MemorySink, Recorder

    sink = MemorySink()
    rec = Recorder(agent_id="support-bot", sink=sink)
    with rec.run():
        pass
    assert rec.flush() and sink.inventories == [] and rec.stats.declared == 0
    rec.shutdown()


# ------------------------------------------------------------------ the command

def cli(capsys, *args):
    from kizari.cli import main

    capsys.readouterr()
    code = main(list(args))
    io = capsys.readouterr()
    return code, io.out, io.err


def test_the_command_writes_a_signed_inventory_and_sends_nothing_by_itself(tmp_path, capsys, monkeypatch):
    import json
    import urllib.request

    def no_network(*a, **kw):  # pragma: no cover - must never run
        raise AssertionError("the command contacted a server without --send")

    monkeypatch.setattr(urllib.request, "urlopen", no_network)
    key = tmp_path / "agent.key"
    key.write_bytes(b"\x07" * 32)
    key.chmod(0o600)
    out = tmp_path / "inventory.json"
    code, _, err = cli(capsys, "agents", "declare", "--agent", "support-bot", "--agent-version", "3", "--framework",
                       "langgraph", "--tool", "issue_refund", "--tool", "lookup_order", "--sign-key", str(key),
                       "--out", str(out))
    assert code == 0 and "not sent" in err
    d = json.loads(out.read_text())
    assert d["agents"] == [{"agent_id": "support-bot", "agent_version": "3", "framework": "langgraph",
                            "tools": ["issue_refund", "lookup_order"]}]
    code, text, _ = cli(capsys, "agents", "verify", str(out), "--key", SIGNER.public_key.to_text())
    assert code == 0 and "signature valid" in text and "does not show that the list is complete" in text
    assert cli(capsys, "agents", "verify", str(out), "--key", OTHER.public_key.to_text())[0] == 1
    d["agents"][0]["tools"].append("wire_money")
    out.write_text(json.dumps(d))
    code, text, _ = cli(capsys, "agents", "verify", str(out), "--key", SIGNER.public_key.to_text())
    assert code == 1 and "SIGNATURE DOES NOT MATCH" in text


def test_the_command_refuses_what_it_cannot_state(tmp_path, capsys):
    assert cli(capsys, "agents", "declare")[0] == 2
    code, _, err = cli(capsys, "agents", "declare", "--agent", "a", "--agent", "b", "--tool", "t")
    assert code == 2 and "describe one agent" in err
    code, out, err = cli(capsys, "agents", "declare", "--agent", "a")
    assert code == 0 and '"sig": null' in out and "unsigned" in err
    bad = tmp_path / "bad.json"
    bad.write_text('{"format": "kizari-agent-inventory/1", "format": "x"}')
    assert cli(capsys, "agents", "verify", str(bad))[0] == 2


def test_a_declaration_that_hangs_holds_up_no_event_and_takes_no_room_in_the_event_queue():
    import threading
    import time

    from kizari.recorder import MemorySink, Recorder

    gate, entered = threading.Event(), threading.Event()

    class Slow(MemorySink):
        def declare(self, inventory):
            entered.set()
            gate.wait(20)
            super().declare(inventory)

    sink = Slow()
    rec = Recorder(agent_id="support-bot", sink=sink, clock=lambda: AT, max_queue=3, batch_size=1,
                   fail_closed_tools={"issue_refund"})
    try:
        assert rec.declare(["issue_refund"]) is not None
        assert entered.wait(5)                              # the delivery is under way and stays pending
        with rec.run() as run:
            for i in range(4):
                run.record("tool.call", {"tool": "issue_refund", "args": {"i": i}})
                rec.check_tool("issue_refund")              # a fail closed tool is not refused
                time.sleep(0.03)
        assert rec.flush(timeout=2)                         # events are flushed while the declaration waits
        assert rec.stats.uploaded == 6 and rec.stats.dropped == 0 and rec.healthy
        assert sink.inventories == [] and rec.stats.declared == 0
    finally:
        gate.set()
    rec.shutdown()
    assert len(sink.inventories) == 1 and rec.stats.declared == 1


def test_waiting_declarations_are_bounded_and_the_overflow_is_counted_not_raised():
    import threading

    from kizari.recorder import MemorySink, Recorder
    from kizari.recorder.core import MAX_PENDING_DECLARES

    gate, entered = threading.Event(), threading.Event()

    class Slow(MemorySink):
        def declare(self, inventory):
            entered.set()
            gate.wait(20)
            super().declare(inventory)

    sink = Slow()
    rec = Recorder(agent_id="support-bot", sink=sink, clock=lambda: AT)
    try:
        assert rec.declare(["a"]) is not None and entered.wait(5)
        queued = [rec.declare(["a"]) for _ in range(MAX_PENDING_DECLARES + 3)]
        assert sum(d is not None for d in queued) == MAX_PENDING_DECLARES
        assert rec.stats.declare_failures == 3
    finally:
        gate.set()
    rec.shutdown()
    assert len(sink.inventories) == MAX_PENDING_DECLARES + 1


def test_one_tool_given_by_itself_is_one_tool_never_its_characters_or_its_keys():
    from kizari.recorder import MemorySink, Recorder

    assert tool_names("issue_refund") == ["issue_refund"]
    assert tool_names({"name": "issue_refund", "description": "sample"}) == ["issue_refund"]
    assert tool_names({"type": "function", "function": {"name": "issue_refund"}}) == ["issue_refund"]
    assert tool_names(["lookup_order", {"name": "issue_refund", "description": "sample"}]) == ["issue_refund", "lookup_order"]

    def lookup_order():
        pass

    # A registry: only values that name themselves are tools. Keys and text values are never read.
    assert tool_names({"a": lookup_order, "b": {"name": "issue_refund"}, "description": "private words", "n": 5}) == \
        ["issue_refund", "lookup_order"]
    # A descriptor without a name gives nothing: its type and description are not names.
    assert tool_names({"type": "web_search", "description": "synthetic private context"}) == []
    assert tool_names([{"type": "web_search", "description": "synthetic private context"}, "lookup_order"]) == ["lookup_order"]
    sink = MemorySink()
    rec = Recorder(agent_id="support-bot", sink=sink, signer=SIGNER, clock=lambda: AT)
    sent = rec.declare({"type": "web_search", "description": "synthetic private context"})
    rec.shutdown()
    assert sent["agents"][0]["tools"] == [] and sink.inventories == [sent]
    assert "synthetic private context" not in str(sink.inventories) and "web_search" not in str(sink.inventories)
    assert tool_names(None) == [] and tool_names(5) == []
    for given in ("issue_refund", {"name": "issue_refund", "description": "sample"}):
        sink = MemorySink()
        rec = Recorder(agent_id="support-bot", sink=sink, signer=SIGNER, clock=lambda: AT)
        sent = rec.declare(given)
        rec.shutdown()
        assert sent["agents"][0]["tools"] == ["issue_refund"] and sink.inventories == [sent]
