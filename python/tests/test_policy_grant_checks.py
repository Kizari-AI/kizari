"""Policies that say a tool call needs a grant of authority (kizari-policy/2, rule policy-grant/0.1)."""

from __future__ import annotations

import datetime as dt
import json

import pytest

from kizari import LocalSigner, RunWriter
from kizari.cli import main as cli_main
from kizari.harm import decode_payloads
from kizari.policy import (CONTENT_FORMAT, CONTENT_FORMAT_2, GRANT_CHECK_RULE_VERSION, HISTORY_FORMAT, PolicyError,
                           apply_checks, apply_grant_checks, build_content, check_run, content_hash, parse_content,
                           version_hash)

SIGNER = LocalSigner.from_seed(bytes(range(32)))
TENANT, POLICY, AUTHOR = "tn_acme", "pol_0a1b2c3d4e5f6a7b8c9d", "user:6f1c2f0e-1111-4222-8333-444455556666"
OVER = {"event": "tool.call", "tool": "issue_refund", "where": [{"path": "args.amount_usd", "op": "gt", "value": 100}]}


def needs_grant(pred=OVER, extra=()):
    return build_content(title="Refunds over 100 USD need a grant", text="A refund above 100 USD cites a grant.",
                         checks=[{"id": "refund-needs-grant", "kind": "requires_grant", "predicate": pred}, *extra])


def make_run(amount=180, *, cite=None, later=False, end=True, tool="issue_refund"):
    w = RunWriter(actor="agent:bot@1", signer=SIGNER)
    w.append("run.start", {"agent_id": "bot", "agent_version": "1", "source": "sdk"})
    c = w.append("tool.call", {"tool": tool, "args": {"amount_usd": amount}})
    if cite and not later:
        w.append("authority.use", {"grant_id": cite}, parent_id=c["event_id"])
    w.append("tool.result", {"tool": tool, "result": {"ok": True}}, parent_id=c["event_id"])
    if cite and later:
        w.append("authority.use", {"grant_id": cite}, parent_id=c["event_id"])
    if end:
        w.append("run.end", {"outcome": "completed"})
    return w


def stamp(t):
    return t.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def history(body, eff):
    v = {"version": 1, "prev_hash": "", "content": body, "content_hash": content_hash(body), "state": "active",
         "effective_from": stamp(eff), "created_at": stamp(eff), "author": AUTHOR, "note": ""}
    v["hash"] = version_hash(tenant_id=TENANT, policy_id=POLICY, **{k: v[k] for k in v if k != "content"})
    return {"format": HISTORY_FORMAT, "tenant_id": TENANT, "policy_id": POLICY, "versions": [v]}


def before(w):
    return dt.datetime.fromisoformat(w.events[0]["ts"].replace("Z", "+00:00")) - dt.timedelta(days=1)


def grant_check(w, body=None, **kw):
    doc = history(body or needs_grant(), before(w))
    return apply_grant_checks(doc["versions"], w.events, decode_payloads(w.blobs), agent_id="bot", **kw)


def test_format_2_only_when_a_check_needs_a_grant():
    body = needs_grant()
    assert json.loads(body)["format"] == CONTENT_FORMAT_2 == "kizari-policy/2"
    assert parse_content(body).checks[0].kind == "requires_grant"
    plain = build_content(title="Refund limit", text="t", checks=[{"id": "c", "kind": "harm", "predicate": OVER}])
    assert json.loads(plain)["format"] == CONTENT_FORMAT == "kizari-policy/1"
    # A /2 version without such a check is still read.
    parse_content(plain.replace(CONTENT_FORMAT, CONTENT_FORMAT_2))


def test_a_grant_check_needs_format_2_and_a_tool_call():
    doc = json.loads(needs_grant())
    doc["format"] = CONTENT_FORMAT
    with pytest.raises(PolicyError, match="needs the format kizari-policy/2"):
        parse_content(json.dumps(doc))
    with pytest.raises(PolicyError, match="matches tool.call events"):
        needs_grant({"event": "model.response", "where": [{"path": "text", "op": "exists"}]})
    with pytest.raises(PolicyError, match="format must be"):
        parse_content(json.dumps({**doc, "format": "kizari-policy/3"}))


def test_a_call_that_needs_a_grant_and_cites_none_is_flagged_once_the_run_ends():
    w = make_run(180)
    res = grant_check(w)
    assert res["rule_version"] == GRANT_CHECK_RULE_VERSION == "policy-grant/0.1" and res["closed"] is True
    [f] = res["flags"]
    assert (f["event_seq"], f["check_id"], f["check_kind"], f["reason"]) == (1, "refund-needs-grant", "requires_grant",
                                                                            "no_grant_cited")
    assert res["waiting"] == [] and res["cited"] == []


def test_a_call_that_cites_a_grant_is_left_to_the_authority_rule():
    for later in (False, True):
        res = grant_check(make_run(180, cite="g_refunds", later=later))
        assert res["flags"] == [] and res["waiting"] == [] and [f["event_seq"] for f in res["cited"]] == [1]


def test_a_call_outside_the_check_needs_nothing():
    assert grant_check(make_run(80))["flags"] == []
    assert grant_check(make_run(180, tool="lookup_order"))["flags"] == []


def test_an_open_run_waits_instead_of_flagging():
    w = make_run(180, end=False)
    res = grant_check(w)
    assert res["closed"] is False and res["flags"] == [] and [f["event_seq"] for f in res["waiting"]] == [1]
    # A store that has waited long enough may close it itself.
    assert [f["event_seq"] for f in grant_check(w, closed=True)["flags"]] == [1]


def test_a_use_written_before_its_call_does_not_count():
    w = RunWriter(actor="agent:bot@1", signer=SIGNER)
    w.append("run.start", {"agent_id": "bot", "agent_version": "1", "source": "sdk"})
    w.append("tool.call", {"tool": "issue_refund", "args": {"amount_usd": 180}})
    w.append("run.end", {"outcome": "completed"})
    events = [dict(e) for e in w.events]
    events.append({**events[2], "seq": 0, "type": "authority.use", "parent_id": events[1]["event_id"]})
    doc = history(needs_grant(), before(w))
    res = apply_grant_checks(doc["versions"], events, decode_payloads(w.blobs), agent_id="bot")
    assert [f["event_seq"] for f in res["flags"]] == [1]


def test_harm_checks_leave_grant_checks_alone_and_the_other_way_round():
    harm = {"id": "big-refund", "kind": "harm", "predicate": OVER}
    w = make_run(180)
    doc = history(needs_grant(extra=[harm]), before(w))
    plain = apply_checks(doc["versions"], w.events, decode_payloads(w.blobs), agent_id="bot")
    assert [(f["check_id"], f["check_kind"]) for f in plain["flags"]] == [("big-refund", "harm")]
    grants = apply_grant_checks(doc["versions"], w.events, decode_payloads(w.blobs), agent_id="bot")
    assert [f["check_id"] for f in grants["flags"]] == ["refund-needs-grant"]


def test_a_missing_payload_is_not_made_not_flagged():
    w = make_run(180)
    doc = history(needs_grant(), before(w))
    res = apply_grant_checks(doc["versions"], w.events, {}, agent_id="bot")
    assert res["flags"] == [] and [u["reason"] for u in res["unreadable"]] == ["payload"]


def test_check_run_and_the_cli_report_calls_without_a_grant(tmp_path, capsys):
    w = make_run(180)
    doc = history(needs_grant(), before(w))
    res = check_run(doc, w.events, decode_payloads(w.blobs))
    assert res["flags"] == [] and [f["event_seq"] for f in res["grant_flags"]] == [1]
    assert res["grant_rule_version"] == "policy-grant/0.1" and res["grant_waiting"] == []

    from kizari.store import save_run

    run_dir = save_run(tmp_path / "run", w.events, w.blobs)
    (tmp_path / "policy.json").write_text(json.dumps(doc))
    assert cli_main(["policy", "check", str(tmp_path / "policy.json"), str(run_dir)]) == 1
    assert "needs a grant under check refund-needs-grant" in capsys.readouterr().out
    # With a grant cited, nothing matches.
    ok = make_run(180, cite="g_refunds")
    ok_dir = save_run(tmp_path / "ok", ok.events, ok.blobs)
    (tmp_path / "policy2.json").write_text(json.dumps(history(needs_grant(), before(ok))))
    assert cli_main(["policy", "check", str(tmp_path / "policy2.json"), str(ok_dir)]) == 0
