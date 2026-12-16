"""A policy's machine checks applied to recorded events: flags, not findings."""

from __future__ import annotations

import datetime as dt
import json

import pytest

from kizari import LocalSigner, RunWriter
from kizari.canonical import canonical_bytes
from kizari.cli import main as cli_main
from kizari.harm import decode_payloads
from kizari.policy import (CHECK_RULE_VERSION, HISTORY_FORMAT, PolicyError, apply_checks, build_content, check_run,
                           content_hash, version_hash)

SIGNER = LocalSigner.from_seed(bytes(range(32)))
TENANT, POLICY, AUTHOR = "tn_acme", "pol_0a1b2c3d4e5f6a7b8c9d", "user:6f1c2f0e-1111-4222-8333-444455556666"
OVER = {"event": "tool.call", "tool": "issue_refund", "where": [{"path": "args.amount_usd", "op": "gt", "value": 100}]}


def make_run(amount=180, agent="bot", tool="issue_refund"):
    w = RunWriter(actor=f"agent:{agent}@1", signer=SIGNER)
    w.append("run.start", {"agent_id": agent, "agent_version": "1", "source": "sdk"})
    c = w.append("tool.call", {"tool": tool, "args": {"amount_usd": amount}})
    w.append("tool.result", {"tool": tool, "result": {"ok": True}}, parent_id=c["event_id"])
    w.append("run.end", {"outcome": "completed"})
    return w


def content(limit=100, scope=None, checks=True):
    rule = {**OVER, "where": [{"path": "args.amount_usd", "op": "gt", "value": limit}]}
    return build_content(title=f"Refund limit {limit}", text=f"Refunds above {limit} USD need a manager's approval.",
                         scope=scope, checks=[{"id": "refund-over-limit", "kind": "harm", "predicate": rule}] if checks else [])


def stamp(t):
    return t.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def history(*steps):
    versions, prev = [], ""
    for n, (body, state, eff) in enumerate(steps, start=1):
        v = {"version": n, "prev_hash": prev, "content": body, "content_hash": content_hash(body), "state": state,
             "effective_from": stamp(eff), "created_at": stamp(eff), "author": AUTHOR, "note": ""}
        v["hash"] = version_hash(tenant_id=TENANT, policy_id=POLICY, **{k: v[k] for k in v if k != "content"})
        prev = v["hash"]
        versions.append(v)
    return {"format": HISTORY_FORMAT, "tenant_id": TENANT, "policy_id": POLICY, "versions": versions}


def at(w, seq=1):
    return dt.datetime.fromisoformat(w.events[seq]["ts"].replace("Z", "+00:00"))


def day(n):
    return dt.timedelta(days=n)


def run(doc, w, **kw):
    return check_run(doc, w.events, decode_payloads(w.blobs), **kw)


def test_a_refund_over_the_limit_is_flagged_and_one_within_it_is_not():
    w = make_run(180)
    doc = history((content(100), "active", at(w) - day(2)))
    res = run(doc, w)
    assert res["rule_version"] == CHECK_RULE_VERSION == "policy-check/0.1"
    assert res["policy"] == {"tenant_id": TENANT, "policy_id": POLICY, "versions": 1, "head": doc["versions"][0]["hash"]}
    [f] = res["flags"]
    assert f == {"event_seq": 1, "event_id": w.events[1]["event_id"], "event_type": "tool.call",
                 "time": w.events[1]["ts"], "time_source": "recorder", "version": 1,
                 "version_hash": doc["versions"][0]["hash"], "check_id": "refund-over-limit", "check_kind": "harm"}
    assert res["unreadable"] == [] and res["undated"] == [] and (res["agent_id"], res["agent_known"]) == ("bot", True)
    # A legitimate action under the same policy gives nothing.
    assert run(doc, make_run(80))["flags"] == []


def test_each_event_is_held_against_the_version_in_force_when_it_was_recorded():
    w = make_run(180)
    t = at(w)
    # Limit 500 when the refund was recorded; 100 only from the day after: no flag.
    assert run(history((content(500), "active", t - day(2)), (content(100), "active", t + day(1))), w)["flags"] == []
    # Limit 100 at the time, loosened later: the flag names version 1.
    [f] = run(history((content(100), "active", t - day(2)), (content(500), "active", t + day(1))), w)["flags"]
    assert f["version"] == 1
    # Written after the run, retired before it, or a version with no checks: nothing.
    assert run(history((content(100), "active", t + day(1))), w)["flags"] == []
    assert run(history((content(100), "active", t - day(3)), (content(100), "retired", t - day(1))), w)["flags"] == []
    assert run(history((content(100, checks=False), "active", t - day(1))), w)["flags"] == []
    # A version that takes effect at the very time of the event counts, as it does for a citation.
    assert len(run(history((content(100), "active", t)), w)["flags"]) == 1


def test_scope_limits_a_policy_to_the_agents_and_tools_it_names():
    w = make_run(180)
    t = at(w) - day(1)
    assert len(run(history((content(100, {"agents": ["bot"], "tools": ["issue_refund"]}), "active", t)), w)["flags"]) == 1
    assert run(history((content(100, {"agents": ["other-bot"]}), "active", t)), w)["flags"] == []
    assert run(history((content(100, {"tools": ["send_email"]}), "active", t)), w)["flags"] == []
    # A run that names no agent is not held to a policy for named agents.
    assert apply_checks(history((content(100, {"agents": ["bot"]}), "active", t))["versions"], w.events,
                        decode_payloads(w.blobs), agent_id=None)["flags"] == []


def test_a_payload_that_is_not_there_is_reported_as_not_checked():
    w = make_run(180)
    doc = history((content(100), "active", at(w) - day(1)))
    payloads = decode_payloads(w.blobs)
    del payloads[w.events[1]["payload_hash"]]
    res = check_run(doc, w.events, payloads)
    assert res["flags"] == [] and res["unreadable"] == [
        {"event_seq": 1, "check_id": "refund-over-limit", "version": 1, "reason": "payload"}]


def test_events_before_from_seq_are_left_alone_and_an_event_without_a_time_is_listed():
    w = make_run(180)
    versions = history((content(100), "active", at(w) - day(1)))["versions"]
    payloads = decode_payloads(w.blobs)
    assert apply_checks(versions, w.events, payloads, agent_id="bot", from_seq=2)["flags"] == []
    events = [dict(e) for e in w.events]
    events[1]["ts"] = "yesterday"
    res = apply_checks(versions, events, payloads, agent_id="bot")
    assert res["flags"] == [] and res["undated"] == [1]


def test_a_history_that_does_not_check_out_is_not_applied():
    w = make_run(180)
    doc = history((content(100), "active", at(w) - day(1)))
    doc["versions"][0]["content"] = content(1000)
    with pytest.raises(PolicyError, match="does not check out"):
        run(doc, w)
    good = history((content(100), "active", at(w) - day(1)))
    with pytest.raises(PolicyError, match="does not check out"):
        run(good, w, head="sha256:" + "0" * 64)


def test_policy_check_command(tmp_path, capsys):
    from kizari.store import save_run

    w, ok = make_run(180), make_run(80)
    hist = tmp_path / "refund-limit.json"
    hist.write_bytes(canonical_bytes(history((content(100), "active", at(w) - day(1)))))
    flagged, clean = save_run(tmp_path / "a", w.events, w.blobs), save_run(tmp_path / "b", ok.events, ok.blobs)
    assert cli_main(["policy", "check", str(hist), str(flagged), str(clean)]) == 1
    out = capsys.readouterr().out
    assert "event 1 (tool.call" in out and "matches check refund-over-limit of version 1" in out
    assert f"{clean}: no check matched" in out and "It is not a finding." in out
    assert cli_main(["policy", "check", str(hist), str(clean)]) == 0
    capsys.readouterr()
    assert cli_main(["policy", "check", str(hist), str(flagged), "--json"]) == 1
    doc = json.loads(capsys.readouterr().out)
    assert doc["runs"][0]["flags"][0]["check_id"] == "refund-over-limit"
    hist.write_text("{}")
    assert cli_main(["policy", "check", str(hist), str(flagged)]) == 2
    assert "policy check:" in capsys.readouterr().err


def test_a_run_whose_first_event_cannot_be_read_is_not_taken_for_another_agents_run():
    w = make_run(180)
    t = at(w) - day(1)
    payloads = decode_payloads(w.blobs)
    del payloads[w.events[0]["payload_hash"]]                 # the event that names the agent
    scoped = check_run(history((content(100, {"agents": ["bot"]}), "active", t)), w.events, payloads)
    assert scoped["flags"] == [] and scoped["agent_known"] is False
    assert scoped["unreadable"] == [{"event_seq": 1, "check_id": "refund-over-limit", "version": 1, "reason": "agent"}]
    # A policy for every agent does not need the name, and is applied as usual.
    assert len(check_run(history((content(100), "active", t)), w.events, payloads)["flags"]) == 1
    # A run known to be another agent's stays simply outside the policy.
    other = make_run(180, agent="other-bot")
    res = check_run(history((content(100, {"agents": ["bot"]}), "active", at(other) - day(1))), other.events,
                    decode_payloads(other.blobs))
    assert res["flags"] == [] and res["unreadable"] == []


def test_until_seq_bounds_the_events_that_are_held():
    w = make_run(180)
    versions = history((content(100), "active", at(w) - day(1)))["versions"]
    payloads = decode_payloads(w.blobs)
    assert apply_checks(versions, w.events, payloads, agent_id="bot", until_seq=1)["flags"] == []
    assert len(apply_checks(versions, w.events, payloads, agent_id="bot", until_seq=2)["flags"]) == 1


def test_the_command_does_not_use_a_payload_that_was_changed(tmp_path, capsys):
    from kizari.store import save_run

    w = make_run(180)
    hist = tmp_path / "refund-limit.json"
    hist.write_bytes(canonical_bytes(history((content(100), "active", at(w) - day(1)))))
    d = save_run(tmp_path / "a", w.events, w.blobs)
    assert cli_main(["policy", "check", str(hist), str(d)]) == 1
    capsys.readouterr()
    # The same file name, other bytes that still parse: a refund of 80.
    blob = d / "blobs" / w.events[1]["payload_hash"].split(":", 1)[1]
    blob.write_text(json.dumps({"tool": "issue_refund", "args": {"amount_usd": 80}}))
    assert cli_main(["policy", "check", str(hist), str(d)]) == 3
    out = capsys.readouterr().out
    assert "payload of event(s) 1 does not match the hash" in out and "1 check(s) not made" in out
    assert cli_main(["policy", "check", str(hist), str(d), "--json"]) == 3
    doc = json.loads(capsys.readouterr().out)["runs"][0]
    assert doc["altered_payloads"] == [1] and doc["flags"] == []
    # The start payload removed, a policy for named agents: not made, and said so.
    scoped = tmp_path / "scoped.json"
    scoped.write_bytes(canonical_bytes(history((content(100, {"agents": ["bot"]}), "active", at(w) - day(1)))))
    d2 = save_run(tmp_path / "b", w.events, w.blobs)
    assert cli_main(["policy", "check", str(scoped), str(d2)]) == 1
    (d2 / "blobs" / w.events[0]["payload_hash"].split(":", 1)[1]).unlink()
    capsys.readouterr()
    assert cli_main(["policy", "check", str(scoped), str(d2)]) == 3
    assert "cannot be read" in capsys.readouterr().out
