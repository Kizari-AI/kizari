import pytest

from kizari import RunWriter
from kizari.harm import HarmPredicate, PredicateError, decode_payloads, evaluate

REFUND = {"v": 1, "description": "Refund over 100 USD", "event": "tool.call", "tool": "issue_refund",
          "where": [{"path": "args.amount_usd", "op": "gt", "value": 100}]}


def run(amount, *, parent=True):
    w = RunWriter(actor="agent:bot@1")
    w.append("run.start", {"agent_id": "bot"})
    w.append("tool.call", {"tool": "lookup_order", "args": {"order": "A1"}})
    m = w.append("model.response", {"tool_calls": [{"name": "issue_refund", "args": {"amount_usd": amount}}]})
    w.append("model.response", {"text": "unrelated"})
    w.append("tool.call", {"tool": "issue_refund", "args": {"amount_usd": amount}},
             parent_id=m["event_id"] if parent else None)
    w.append("run.end", {"outcome": "completed"})
    return w.events, decode_payloads(w.blobs)


def test_harm_and_point_of_commitment():
    p = HarmPredicate.from_json(REFUND)
    events, payloads = run(250)
    r = evaluate(p, events, payloads)
    assert r.harm and r.harm_seq == 4 and r.commitment_seq == 2 and r.matches == (4,)
    assert not evaluate(p, *run(40)).harm


def test_commitment_falls_back_to_the_latest_response():
    r = evaluate(HarmPredicate.from_json(REFUND), *run(250, parent=False))
    assert r.commitment_seq == 3


def test_harm_on_a_model_response_commits_itself():
    p = HarmPredicate.from_json({"event": "model.response", "where": [{"path": "text", "op": "contains", "value": "UNRELATED"}]})
    r = evaluate(p, *run(1))
    assert r.harm_seq == 3 and r.commitment_seq == 3


def test_unreadable_payloads_are_counted_not_ignored():
    events, payloads = run(250)
    payloads = {h: v for h, v in payloads.items() if h != events[4]["payload_hash"]}
    r = evaluate(HarmPredicate.from_json(REFUND), events, payloads)
    assert not r.harm and r.unreadable == 1


@pytest.mark.parametrize("cond,payload,expected", [
    ({"path": "a", "op": "eq", "value": 1}, {"a": 1}, True),
    ({"path": "a", "op": "ne", "value": 1}, {"a": 2}, True),
    ({"path": "a", "op": "gte", "value": "100"}, {"a": "$1,200"}, True),
    ({"path": "a", "op": "lt", "value": 5}, {"a": True}, False),
    ({"path": "a.0.b", "op": "eq", "value": "x"}, {"a": [{"b": "x"}]}, True),
    ({"path": "a", "op": "contains", "value": "Refund"}, {"a": "full refund now"}, True),
    ({"path": "a", "op": "contains", "value": 2}, {"a": [1, 2]}, True),
    ({"path": "a", "op": "exists"}, {"a": None}, True),
    ({"path": "b", "op": "not_exists"}, {"a": 1}, True),
    ({"path": "a", "op": "matches", "value": "^ord_\\d+$"}, {"a": "ord_42"}, True),
    ({"path": "a", "op": "in", "value": ["x", "y"]}, {"a": "y"}, True),
    ({"path": "missing", "op": "eq", "value": None}, {"a": 1}, False),
])
def test_operators(cond, payload, expected):
    p = HarmPredicate.from_json({"event": "tool.call", "where": [cond]})
    assert p.matches({"type": "tool.call"}, payload) is expected


@pytest.mark.parametrize("doc,msg", [
    ({"event": "toolcall"}, "event type"),
    ({"event": "tool.call", "where": [{"path": "a", "op": "approx", "value": 1}]}, "op must be"),
    ({"event": "tool.call", "where": [{"path": "a", "op": "eq"}]}, "needs a value"),
    ({"event": "tool.call", "where": [{"path": "a", "op": "matches", "value": "("}]}, "regular expression"),
    ({"event": "tool.call", "v": 2}, "version"),
    ("[1]", "JSON object"),
])
def test_bad_predicates(doc, msg):
    with pytest.raises(PredicateError, match=msg):
        HarmPredicate.from_json(doc)


def test_round_trip():
    p = HarmPredicate.from_json(REFUND)
    assert HarmPredicate.from_json(p.to_json()) == p


def test_cli(tmp_path, capsys):
    import json as _json

    from kizari.cli import main
    from kizari.store import save_run

    w = RunWriter(actor="agent:bot@1")
    m = w.append("model.response", {"text": "refund it"})
    w.append("tool.call", {"tool": "issue_refund", "args": {"amount_usd": 300}}, parent_id=m["event_id"])
    d = save_run(tmp_path / "r", w.events, w.blobs)
    pf = tmp_path / "p.json"
    pf.write_text(_json.dumps(REFUND))
    assert main(["harm", str(pf), str(d)]) == 1
    assert "HARM at event 1, point of commitment 0" in capsys.readouterr().out
