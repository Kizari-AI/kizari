"""Policies whose scope names agent groups and environments (groups phase 3)."""

from __future__ import annotations

import json

import pytest

from kizari import RunWriter
from kizari.canonical import canonical_bytes
from kizari.cli import main as cli_main
from kizari.groups import build_group, group_hash
from kizari.harm import decode_payloads
from kizari.policy import PolicyError, apply_checks, build_content, group_histories, parse_content

from test_policy_checks import OVER, SIGNER, at, day, history, run, stamp


def make_run(agent="refund-bot", amount=180, **said):
    w = RunWriter(actor=f"agent:{agent}@1", signer=SIGNER)
    w.append("run.start", {"agent_id": agent, "agent_version": "1", "source": "sdk", **said})
    w.append("tool.call", {"tool": "issue_refund", "args": {"amount_usd": amount}})
    w.append("run.end", {"outcome": "completed"})
    return w


def content(scope):
    return build_content(title="Refund limit", text="Refunds above 100 USD need a manager's approval.", scope=scope,
                         checks=[{"id": "refund-over-limit", "kind": "harm", "predicate": OVER}])


def group(slug, *steps):
    """A group history: (when, rules) per version; rules None retires it."""
    versions = []
    for n, (when, rules) in enumerate(steps, start=1):
        body = build_group(name=slug.title(), **(rules or {}))
        versions.append({"version": n, "created_at": stamp(when), "content": body, "content_hash": group_hash(body),
                         "state": "retired" if rules is None else "active"})
    return {"slug": slug, "versions": versions}


def test_scope_keys_are_optional_and_checked():
    plain = content({"agents": ["bot"]})
    assert '"groups"' not in plain and '"environments"' not in plain
    both = content({"groups": ["refunds"], "environments": ["production"]})
    assert parse_content(both).scope == {"agents": (), "tools": (), "groups": ("refunds",),
                                         "environments": ("production",)}
    assert content({"agents": ["bot"], "groups": []}) == plain     # empty lists are left out
    for bad, msg in [({"groups": ["Not A Slug"]}, "scope.groups"), ({"environments": ["prod\n"]}, "scope.environments"),
                     ({"groups": ["a", "a"]}, "twice"), ({"teams": ["x"]}, "unknown key 'teams'")]:
        with pytest.raises(PolicyError, match=msg):
            content(bad)
    with pytest.raises(PolicyError, match="left out when empty"):
        parse_content(json.dumps({**json.loads(plain), "scope": {"agents": [], "tools": [], "groups": []}}))


def test_a_member_of_a_named_group_is_held_and_the_flag_cites_the_group_version():
    w, other = make_run("refund-bot"), make_run("billing-bot")
    t = at(w)
    doc = history((content({"groups": ["refunds"]}), "active", t - day(2)))
    g = group_histories([group("refunds", (t - day(3), {"agents": ["refund-bot"]}))])
    [f] = run(doc, w, groups=g)["flags"]
    assert f["groups"] == [{"group": "refunds", "version": 1}]
    assert run(doc, other, groups=g)["flags"] == []
    # Named directly as well: the flag cites no group.
    [f] = run(history((content({"agents": ["refund-bot"], "groups": ["refunds"]}), "active", t - day(2))), w,
              groups=g)["flags"]
    assert f["groups"] == []
    # A version without groups keeps the flag it always had.
    assert "groups" not in run(history((content({}), "active", t - day(2))), w)["flags"][0]


def test_membership_is_read_with_the_group_version_in_force_when_the_event_was_recorded():
    w = make_run("refund-bot")
    t = at(w)
    doc = history((content({"groups": ["refunds"]}), "active", t - day(5)))
    joined_later = group_histories([group("refunds", (t - day(3), {"agents": ["x"]}), (t + day(1), {"agents": ["refund-bot"]}))])
    assert run(doc, w, groups=joined_later)["flags"] == []
    left_later = group_histories([group("refunds", (t - day(3), {"agents": ["refund-bot"]}), (t + day(1), {"agents": ["x"]}))])
    assert run(doc, w, groups=left_later)["flags"][0]["groups"] == [{"group": "refunds", "version": 1}]
    retired = group_histories([group("refunds", (t - day(3), {"agents": ["refund-bot"]}), (t - day(1), None))])
    assert run(doc, w, groups=retired)["flags"] == []
    created_after = group_histories([group("refunds", (t + day(1), {"agents": ["refund-bot"]}))])
    assert run(doc, w, groups=created_after)["flags"] == []


def test_labels_and_environments_come_from_the_runs_start():
    t_run = make_run("support-bot", groups=["refunds"], environment="production")
    t = at(t_run)
    g = group_histories([group("refunds", (t - day(3), {"patterns": ["nothing-*"]}))])
    doc = history((content({"groups": ["refunds"]}), "active", t - day(2)))
    assert run(doc, t_run, groups=g)["flags"][0]["groups"] == [{"group": "refunds", "version": 1}]   # its label joins
    prod = history((content({"environments": ["production"]}), "active", t - day(2)))
    assert len(run(prod, t_run)["flags"]) == 1
    assert run(prod, make_run("support-bot", environment="staging"))["flags"] == []
    assert run(prod, make_run("support-bot"))["flags"] == []       # a run that stated no environment is outside
    both = history((content({"groups": ["refunds"], "environments": ["staging"]}), "active", t - day(2)))
    assert run(both, t_run, groups=g)["flags"] == []


def test_a_group_whose_history_is_missing_or_altered_makes_the_check_not_made():
    w = make_run("refund-bot")
    t = at(w)
    doc = history((content({"groups": ["refunds"]}), "active", t - day(2)))
    res = run(doc, w)
    assert res["flags"] == [] and [(u["reason"], u["groups"]) for u in res["unreadable"]] == [("group", ["refunds"])]
    altered = group("refunds", (t - day(3), {"agents": ["refund-bot"]}))
    altered["versions"][0]["content"] = build_group(name="Refunds", agents=["refund-bot", "other"])
    assert group_histories([altered]) == {}
    # Named directly, the agent is held whatever the group says.
    res = run(history((content({"agents": ["refund-bot"], "groups": ["refunds"]}), "active", t - day(2))), w)
    assert len(res["flags"]) == 1 and res["unreadable"] == []
    # An agent outside the named agents and in no group that was given: not made, not passed.
    doc2 = history((content({"agents": ["x"], "groups": ["refunds", "ops"]}), "active", t - day(2)))
    g = group_histories([group("ops", (t - day(3), {"agents": ["y"]}))])
    assert [u["groups"] for u in run(doc2, w, groups=g)["unreadable"]] == [["refunds"]]


def test_an_unknown_agent_is_not_taken_for_a_member():
    w = make_run("refund-bot")
    doc = history((content({"environments": ["production"]}), "active", at(w) - day(2)))
    res = apply_checks(doc["versions"], w.events, decode_payloads(w.blobs), agent_id=None, agent_known=False)
    assert res["flags"] == [] and res["unreadable"][0]["reason"] == "agent"


def test_policy_check_command_takes_group_histories(tmp_path, capsys):
    from kizari.store import save_run

    w = make_run("refund-bot")
    t = at(w)
    hist = tmp_path / "policy.json"
    hist.write_bytes(canonical_bytes(history((content({"groups": ["refunds"]}), "active", t - day(2)))))
    gfile = tmp_path / "refunds.json"
    gfile.write_text(json.dumps(group("refunds", (t - day(3), {"agents": ["refund-bot"]}))))
    saved = save_run(tmp_path / "r", w.events, w.blobs)
    assert cli_main(["policy", "check", str(hist), str(saved)]) == 3
    assert "the history of refunds was not given" in capsys.readouterr().out
    assert cli_main(["policy", "check", str(hist), str(saved), "--group", str(gfile)]) == 1
    assert "agent in group refunds version 1" in capsys.readouterr().out
    bad = json.loads(gfile.read_text())
    bad["versions"][0]["content_hash"] = "sha256:" + "0" * 64
    gfile.write_text(json.dumps(bad))
    assert cli_main(["policy", "check", str(hist), str(saved), "--group", str(gfile)]) == 3
    assert "do not match their hashes" in capsys.readouterr().err
