"""Grants of authority (kizari-grant/1) and rule authority/0.2: standing grants, revocation, delegation."""

from __future__ import annotations

import json
from pathlib import Path

import jsonschema
import pytest

from kizari import LocalSigner, RunWriter, verify_run
from kizari.authority import (AUTHORIZED, GRANT_RULE_VERSION, NOT_AUTHORIZED, UNKNOWN, AuthorityError,
                              check_grants)
from kizari.cli import main as cli_main
from kizari.grant import (GrantError, build_grant, check_history, history_doc, load_versions, next_version,
                          parse_version, revoke, sign_version, signature_status, version_hash)
from kizari.recorder import MemorySink, Recorder, record_grant, record_revoke, record_tool, record_use, use_grant
from kizari.store import save_run

SCHEMA = json.loads((Path(__file__).parents[1] / "src/kizari/schema/event-0.1.json").read_text())
ISSUER = {"org": "acme", "principal": "maria@acme.example", "kind": "human", "identity": "stated"}
ISSUER_KEY = LocalSigner.from_seed(bytes([9]) * 32)
OTHER_KEY = LocalSigner.from_seed(bytes([10]) * 32)
RUN_KEY = LocalSigner.from_seed(bytes([11]) * 32)


def grant(gid="g1", agent="refund-bot", tools=("issue_refund",), *, written="2027-01-01T09:00:00Z",
          valid="2027-01-01T09:00:00Z", expires="2027-03-31T00:00:00Z", **kw):
    return build_grant(grant_id=gid, issuer=kw.pop("issuer", ISSUER), agent=agent, tools=tools, valid_from=valid,
                       expires_at=expires, written_at=written, **kw)


class Tape:
    """One synthetic run: run.start, then tool calls at chosen times, each optionally citing a grant."""

    def __init__(self, agent="refund-bot"):
        self.w = RunWriter(actor=f"agent:{agent}", signer=RUN_KEY)
        self.w.append("run.start", {"agent_id": agent}, ts="2027-01-01T00:00:00Z")

    def call(self, ts, tool="issue_refund", grant_id=None, **facts):
        ev = self.w.append("tool.call", {"tool": tool, "args": {}}, ts=ts)
        if grant_id is not None:
            self.w.append("authority.use", {"grant_id": grant_id, **facts}, parent_id=ev["event_id"], ts=ts)
        return ev

    def record_grant(self, doc, ts):
        self.w.append("authority.grant", {"grant": doc, "grant_hash": version_hash(doc)}, ts=ts)

    def revoke_notice(self, gid, ts):
        self.w.append("authority.revoke", {"grant_id": gid, "reason": "token refused"}, ts=ts)

    def saved(self, path, ts="2027-12-31T00:00:00Z"):
        """The run with its run.end, written to ``path`` (the writer keeps going without it)."""
        w = RunWriter(actor=self.w.actor, signer=RUN_KEY, run_id=self.w.run_id, events=list(self.w.events),
                      blobs=dict(self.w.blobs))
        w.append("run.end", {"outcome": "completed"}, ts=ts)
        return save_run(path, w.events, w.blobs)

    @property
    def run(self):
        return (self.w.events, self.w.blobs)


def check(tapes, histories=(), **kw):
    return check_grants([t.run for t in tapes], [history_doc(h) for h in histories], **kw)


def statuses(rep):
    return [c.status for c in rep.checks]


def why(rep, i=0):
    return " | ".join(rep.checks[i].reasons)


# --------------------------------------------------------------------------------------------- the basics

def test_call_inside_a_standing_grant_is_authorized():
    g = grant()
    t = Tape()
    t.call("2027-01-05T10:00:00Z", grant_id="g1")
    rep = check([t], [[g]])
    assert statuses(rep) == [AUTHORIZED]
    c = rep.checks[0]
    assert (c.grant_version, c.grant_hash, c.grant_source) == (1, version_hash(g), "history")
    assert rep.as_dict()["rule_version"] == GRANT_RULE_VERSION == "authority/0.2"


def test_call_after_expiry_is_not_authorized():
    t = Tape()
    t.call("2027-04-01T10:00:00Z", grant_id="g1")
    rep = check([t], [[grant()]])
    assert statuses(rep) == [NOT_AUTHORIZED]
    assert "grant_after_expiry: expired 2027-03-31T00:00:00.000000Z" in why(rep)


def test_revocation_ends_authority_from_its_time_only():
    g1 = grant()
    g2 = revoke(g1, written_at="2027-02-01T00:00:00Z", note="vendor offboarded")
    t = Tape()
    t.call("2027-01-31T23:59:59Z", grant_id="g1")
    t.call("2027-02-01T00:00:01Z", grant_id="g1")
    rep = check([t], [[g1, g2]])
    assert statuses(rep) == [AUTHORIZED, NOT_AUTHORIZED]
    assert "grant_after_revocation: revoked at 2027-02-01T00:00:00.000000Z" in why(rep, 1)
    assert rep.checks[1].grant_version == 2


def test_before_issued_and_before_valid_are_both_caught():
    g = grant(written="2027-01-10T00:00:00Z", valid="2027-01-15T00:00:00Z")
    t = Tape()
    t.call("2027-01-09T00:00:00Z", grant_id="g1")
    t.call("2027-01-12T00:00:00Z", grant_id="g1")
    t.call("2027-01-16T00:00:00Z", grant_id="g1")
    rep = check([t], [[g]])
    assert statuses(rep) == [NOT_AUTHORIZED, NOT_AUTHORIZED, AUTHORIZED]
    assert "grant_not_yet_issued" in why(rep, 0)
    assert "grant_before_valid" in why(rep, 1)


def test_scope_and_agent_are_checked():
    g = grant(objects=["B2210"])
    t = Tape()
    t.call("2027-01-05T00:00:00Z", tool="delete_account", grant_id="g1", object="B2210")
    t.call("2027-01-05T00:00:01Z", grant_id="g1", object="B9999")
    t.call("2027-01-05T00:00:02Z", grant_id="g1")
    other = Tape(agent="sales-bot")
    other.call("2027-01-05T00:00:03Z", grant_id="g1", object="B2210")
    rep = check([t, other], [[g]])
    assert statuses(rep) == [NOT_AUTHORIZED, NOT_AUTHORIZED, UNKNOWN, NOT_AUTHORIZED]
    assert "outside_scope: delete_account" in why(rep, 0)
    assert "outside_scope_object: B9999" in why(rep, 1)
    assert "object_unstated" in why(rep, 2)
    assert "wrong_agent: granted to refund-bot, run is sales-bot" in why(rep, 3)


def test_unknown_grant_and_required_tool_without_grant():
    t = Tape()
    t.call("2027-01-05T00:00:00Z", grant_id="nope")
    t.call("2027-01-05T00:00:01Z")  # cites nothing, tool required below
    t.call("2027-01-05T00:00:02Z", tool="lookup_order")  # cites nothing, not required: not reported
    rep = check([t], [], require_tools=["issue_refund"])
    assert statuses(rep) == [NOT_AUTHORIZED, NOT_AUTHORIZED]
    assert "grant_unknown" in why(rep, 0)
    assert "no_grant_cited" in why(rep, 1)
    assert [c.tool for c in rep.checks] == ["issue_refund", "issue_refund"]


def test_nothing_is_reported_for_calls_that_need_and_cite_no_grant():
    t = Tape()
    t.call("2027-01-05T00:00:00Z")
    assert check([t]).checks == []


# ------------------------------------------------------------------------------------------------ limits

LIMITS = {"currency": "USD", "per_use_minor": 50000, "total_minor": 80000, "max_uses": 3}


def test_limits_count_across_runs_in_time_order():
    g = grant(limits=LIMITS)
    a, b = Tape(), Tape()
    a.call("2027-01-05T00:00:00Z", grant_id="g1", amount_minor=40000, currency="USD")
    b.call("2027-01-06T00:00:00Z", grant_id="g1", amount_minor=30000, currency="USD")
    a.call("2027-01-07T00:00:00Z", grant_id="g1", amount_minor=20000, currency="USD")
    rep = check([a, b], [[g]])
    # Ordered by time across the two runs: 400 + 300 fit, the third use would bring the total to 900.
    assert [c.ts for c in rep.checks] == ["2027-01-05T00:00:00Z", "2027-01-06T00:00:00Z", "2027-01-07T00:00:00Z"]
    assert statuses(rep) == [AUTHORIZED, AUTHORIZED, NOT_AUTHORIZED]
    assert "over_limit_total: 90000 used of 80000" in why(rep, 2)
    assert rep.grants[0]["used_minor"] == {"USD": 90000} and len(rep.grants[0]["uses"]) == 3


def test_per_use_amount_currency_and_count():
    g = grant(limits=LIMITS)
    t = Tape()
    t.call("2027-01-05T00:00:00Z", grant_id="g1", amount_minor=60000, currency="USD")
    t.call("2027-01-05T00:00:01Z", grant_id="g1", amount="10.00", currency="EUR")
    t.call("2027-01-05T00:00:02Z", grant_id="g1", amount="1.00", currency="USD")
    t.call("2027-01-05T00:00:03Z", grant_id="g1", amount="1.00", currency="USD")
    rep = check([t], [[g]])
    # Every use counts, authorized or not: the refused 600 USD counts against the total, the EUR use against
    # the count. The third use (60,100 of 80,000, use 3 of 3) fits; the fourth is one use too many.
    assert statuses(rep) == [NOT_AUTHORIZED, NOT_AUTHORIZED, AUTHORIZED, NOT_AUTHORIZED]
    assert "over_limit_per_use: 60000 over 50000" in why(rep, 0)
    assert "currency: grant is in USD, use in EUR" in why(rep, 1)
    assert "over_limit_uses: already used 3 of 3 times" in why(rep, 3)
    assert rep.grants[0]["used_minor"] == {"EUR": 1000, "USD": 60200}  # never added across currencies


def test_missing_amount_under_a_money_limit_is_unknown_and_taints_later_balance():
    g = grant(limits={"currency": "USD", "total_minor": 80000})
    t = Tape()
    t.call("2027-01-05T00:00:00Z", grant_id="g1")
    t.call("2027-01-05T00:00:01Z", grant_id="g1", amount_minor=100, currency="USD")
    rep = check([t], [[g]])
    assert statuses(rep) == [UNKNOWN, UNKNOWN]
    assert "amount_unstated" in why(rep, 0)
    assert "remaining_authority_uncertain" in why(rep, 1)


def test_payee_limit():
    g = grant(limits={"payees": ["acct_1"]})
    t = Tape()
    t.call("2027-01-05T00:00:00Z", grant_id="g1", payee="acct_1")
    t.call("2027-01-05T00:00:01Z", grant_id="g1", payee="acct_2")
    rep = check([t], [[g]])
    assert statuses(rep) == [AUTHORIZED, NOT_AUTHORIZED]


# --------------------------------------------------------------------------------- run copies and notices

def test_grant_known_only_from_the_run_is_labelled_and_counts_from_when_recorded():
    g = grant()
    t = Tape()
    t.call("2027-01-05T00:00:00Z", grant_id="g1")  # before the agent recorded the grant
    t.record_grant(g, "2027-01-05T00:00:05Z")
    t.call("2027-01-05T00:00:10Z", grant_id="g1")
    rep = check([t])
    assert statuses(rep) == [NOT_AUTHORIZED, AUTHORIZED]
    assert rep.checks[1].grant_source == "run"
    assert "the grant is known only from the agent's own record of it" in rep.checks[1].notes
    assert rep.grants[0]["source"] == "run"


def test_issuer_history_wins_over_the_agents_copy():
    g1 = grant()
    g2 = revoke(g1, written_at="2027-01-03T00:00:00Z")
    t = Tape()
    t.record_grant(g1, "2027-01-01T10:00:00Z")  # the agent only ever recorded the active version
    t.call("2027-01-05T00:00:00Z", grant_id="g1")
    rep = check([t], [[g1, g2]])
    assert statuses(rep) == [NOT_AUTHORIZED]
    assert rep.checks[0].grant_source == "history"
    assert "grant_after_revocation" in why(rep)


def test_revocation_notice_in_the_run():
    t = Tape()
    t.revoke_notice("g1", "2027-01-05T00:00:00Z")
    t.call("2027-01-05T00:00:01Z", grant_id="g1")
    rep = check([t], [[grant()]])
    assert statuses(rep) == [NOT_AUTHORIZED]
    assert "revocation_notice" in why(rep)


def test_outdated_version_cited_is_noted_and_the_current_version_rules():
    g1 = grant(limits={"currency": "USD", "per_use_minor": 50000})
    g2 = next_version(g1, written_at="2027-01-02T00:00:00Z", limits={"currency": "USD", "per_use_minor": 100})
    t = Tape()
    t.call("2027-01-05T00:00:00Z", grant_id="g1", grant_hash=version_hash(g1), amount_minor=200, currency="USD")
    rep = check([t], [[g1, g2]])
    assert statuses(rep) == [NOT_AUTHORIZED]
    assert rep.checks[0].grant_version == 2
    assert any("version 2 was in force" in n for n in rep.checks[0].notes)


def test_two_uses_on_one_call_are_undecidable():
    t = Tape()
    ev = t.call("2027-01-05T00:00:00Z", grant_id="g1")
    t.w.append("authority.use", {"grant_id": "g1"}, parent_id=ev["event_id"], ts="2027-01-05T00:00:00Z")
    rep = check([t], [[grant()]])
    assert statuses(rep) == [UNKNOWN]
    assert "several_grants_cited" in why(rep)


def test_unreadable_call_time_is_unknown():
    t = Tape()
    t.call("not a time", grant_id="g1")
    assert statuses(check([t], [[grant()]])) == [UNKNOWN]


# ------------------------------------------------------------------------------------------------ delegation

DELEGATOR = {"org": "vendor", "principal": "orchestrator", "kind": "agent", "identity": "stated"}


def parent_and_child(**child_kw):
    parent = grant("gp", agent="orchestrator", tools=("issue_refund", "lookup_order"),
                   limits={"currency": "USD", "total_minor": 100000})
    kw = {"limits": {"currency": "USD", "total_minor": 50000}, "expires": "2027-03-01T00:00:00Z",
          "issuer": DELEGATOR}
    kw.update(child_kw)
    child = grant("gc", agent="refund-bot", delegated_from="gp",
                  written="2027-01-02T00:00:00Z", valid="2027-01-02T00:00:00Z", **kw)
    return parent, child


def test_delegated_grant_within_its_parent_is_authorized_and_counts_against_both():
    parent, child = parent_and_child()
    t = Tape()
    t.call("2027-01-05T00:00:00Z", grant_id="gc", amount_minor=10000, currency="USD")
    rep = check([t], [[parent], [child]])
    assert statuses(rep) == [AUTHORIZED]
    used = {g["grant_id"]: g["used_minor"] for g in rep.grants}
    assert used == {"gc": {"USD": 10000}, "gp": {"USD": 10000}}


def test_delegated_grant_beyond_its_parent():
    parent, child = parent_and_child(tools=("issue_refund", "delete_account"),
                                     limits={"currency": "USD", "total_minor": 500000},
                                     expires="2027-12-01T00:00:00Z")
    t = Tape()
    t.call("2027-01-05T00:00:00Z", grant_id="gc", amount_minor=100, currency="USD")
    rep = check([t], [[parent], [child]])
    assert statuses(rep) == [NOT_AUTHORIZED]
    r = why(rep)
    assert "chain_exceeds_parent: tools ['delete_account']" in r
    assert "chain_exceeds_parent: ends after the parent" in r
    assert "chain_exceeds_parent: total_minor 500000 is above the parent's 100000" in r


def test_revoking_the_parent_ends_the_child():
    parent, child = parent_and_child()
    t = Tape()
    t.call("2027-01-05T00:00:00Z", grant_id="gc")
    rep = check([t], [[parent, revoke(parent, written_at="2027-01-04T00:00:00Z")], [child]])
    assert statuses(rep) == [NOT_AUTHORIZED]
    assert "parent_gp_after_revocation" in why(rep)


def test_parent_unknown_and_wrong_delegator():
    parent, child = parent_and_child(issuer={**DELEGATOR, "principal": "someone-else"})
    t = Tape()
    t.call("2027-01-05T00:00:00Z", grant_id="gc", amount_minor=1, currency="USD")
    assert "parent_unknown: no record of parent grant gp" in why(check([t], [[child]]))
    assert "issued by someone-else, but the parent was granted to orchestrator" in why(check([t], [[parent], [child]]))


# --------------------------------------------------------------------------------- the record itself

def test_history_chain_detects_tampering_gaps_forks_and_life_after_revocation():
    g1 = grant()
    g2 = next_version(g1, written_at="2027-01-02T00:00:00Z", note="raise limit", limits={"max_uses": 5})
    g3 = revoke(g2, written_at="2027-01-03T00:00:00Z")
    assert check_history([g1, g2, g3]).ok

    tampered = dict(g1, scope={"tools": ["issue_refund", "delete_account"], "objects": []})
    assert "chain: version 2 does not name the hash of version 1" in check_history([tampered, g2]).problems
    assert check_history([g1, g3]).problems[0].startswith("gap")
    other2 = next_version(g1, written_at="2027-01-02T00:00:00Z", note="other")
    assert any(p.startswith("fork") for p in check_history([g1, g2, other2]).problems)
    after = dict(g3, version=4, prev=version_hash(g3), state="active", written_at="2027-01-04T00:00:00.000000Z")
    assert any(p.startswith("after_revocation") for p in check_history([g1, g2, g3, after]).problems)
    with pytest.raises(GrantError):
        next_version(g3, written_at="2027-01-05T00:00:00Z")


def test_broken_history_makes_uses_undecidable_not_authorized_by_default():
    g1 = grant()
    g2 = next_version(g1, written_at="2027-01-02T00:00:00Z", note="x")
    t = Tape()
    t.call("2027-01-05T00:00:00Z", grant_id="g1")
    rep = check([t], [[dict(g1, conditions="edited later"), g2]])
    assert statuses(rep) == [UNKNOWN]
    assert "grant_history_broken" in why(rep)


@pytest.mark.parametrize("change, message", [
    ({"expires_at": None}, "expires_at is required"),
    ({"surprise": 1}, "unknown keys"),
    ({"limits": {"per_use_minor": 5}}, "limits.currency"),
    ({"limits": {"currency": "usd", "per_use_minor": 5}}, "must be written 'USD'"),
    ({"scope": {"tools": []}}, "scope.tools must name at least 1"),
    ({"state": "revoked"}, "version 1 must be active"),
    ({"valid_from": "2027-01-01T09:00:00"}, "has no zone"),
    ({"expires_at": "2026-01-01T00:00:00Z"}, "expires_at must be after valid_from"),
    ({"issuer": {**ISSUER, "identity": "trust me"}}, "issuer.identity"),
])
def test_malformed_versions_are_refused(change, message):
    with pytest.raises(GrantError, match=message):
        parse_version({**grant(), **change})


def test_a_grant_with_no_end_must_say_so():
    g = grant(expires=None)
    assert g["no_expiry"] is True and g["expires_at"] is None
    t = Tape()
    t.call("2030-01-01T00:00:00Z", grant_id="g1")
    assert statuses(check([t], [[g]])) == [AUTHORIZED]


def test_signed_grants_verify_and_a_key_identity_needs_a_verified_signature():
    g = sign_version(grant(issuer={**ISSUER, "identity": "key"}), ISSUER_KEY)
    assert version_hash(g) == version_hash({k: v for k, v in g.items() if k != "sig"})
    assert signature_status(g, [ISSUER_KEY.public_key]) == "signed"
    assert signature_status(g, [OTHER_KEY.public_key]) == "unknown_key"
    assert signature_status(dict(g, note="changed"), [ISSUER_KEY.public_key]) == "bad_signature"
    t = Tape()
    t.call("2027-01-05T00:00:00Z", grant_id="g1")
    assert statuses(check([t], [[g]], issuer_keys=[ISSUER_KEY.public_key])) == [AUTHORIZED]
    rep = check([t], [[g]])
    assert statuses(rep) == [UNKNOWN]
    assert "grant_signature_unknown_key" in why(rep)


def test_two_histories_for_one_grant_are_refused():
    with pytest.raises(AuthorityError):
        check([Tape()], [[grant()], [grant()]])


# ------------------------------------------------------------------------------------------------- recorder

def test_recorder_helpers_write_uses_as_children_of_tool_calls():
    sink = MemorySink()
    rec = Recorder("refund-bot", sink=sink, signer=RUN_KEY, flush_interval=0.05)
    g = grant()

    @record_tool
    def issue_refund(order_id):
        return {"status": "refunded"}

    @record_tool
    def lookup_order(order_id):
        return {}

    with rec.run():
        record_grant(g, source="workbench")
        with use_grant("g1", grant_hash=version_hash(g), object="B2210", amount_minor=900, currency="USD"):
            issue_refund("B2210")
        lookup_order("B2210")  # outside the block: cites nothing
        record_revoke("g1", reason="token refused")
    rec.shutdown()
    (events,) = sink.runs.values()
    assert verify_run(events, keys=[RUN_KEY.public_key], payloads=sink.blobs).ok
    types = [e["type"] for e in events]
    assert types.count("authority.use") == 1
    use = next(e for e in events if e["type"] == "authority.use")
    call = next(e for e in events if e["event_id"] == use["parent_id"])
    assert json.loads(sink.blobs[call["payload_hash"]])["tool"] == "issue_refund"
    assert json.loads(sink.blobs[use["payload_hash"]]) == {"grant_id": "g1", "grant_hash": version_hash(g),
                                                          "object": "B2210", "amount_minor": 900, "currency": "USD"}
    for ev in events:
        jsonschema.Draft202012Validator(SCHEMA["$defs"]["payloads"][ev["type"]]).validate(
            json.loads(sink.blobs[ev["payload_hash"]]))
    with pytest.raises(GrantError):
        record_grant({**g, "surprise": 1})


def test_record_use_for_a_call_recorded_elsewhere():
    sink = MemorySink()
    rec = Recorder("refund-bot", sink=sink, flush_interval=0.05)
    with rec.run() as r:
        call = r.record("tool.call", {"tool": "issue_refund", "args": {}})
        record_use(call, "g1", amount_minor=5, currency="USD")
        with pytest.raises(ValueError):
            record_use(call, "g1", amount_usd=5)
    rec.shutdown()
    (events,) = sink.runs.values()
    assert [e["type"] for e in events][-2:] == ["authority.use", "run.end"]


# --------------------------------------------------------------------------------------------------- CLI

def test_cli_grant_verify_and_check(tmp_path, capsys):
    g1 = sign_version(grant(issuer={**ISSUER, "identity": "key"}), ISSUER_KEY)
    g2 = sign_version(revoke(g1, written_at="2027-02-01T00:00:00Z"), ISSUER_KEY)
    hist = tmp_path / "g1.json"
    hist.write_text(json.dumps(history_doc([g1, g2])))
    key = ISSUER_KEY.public_key.to_text()

    assert cli_main(["grant", "verify", str(hist), "--issuer-key", key]) == 0
    assert "chain ok" in capsys.readouterr().out
    assert cli_main(["grant", "verify", str(hist)]) == 1  # identity rests on a key that was not given
    bad = tmp_path / "bad.json"
    bad.write_text("{}")
    assert cli_main(["grant", "verify", str(bad)]) == 2
    capsys.readouterr()

    t = Tape()
    t.call("2027-01-05T00:00:00Z", grant_id="g1")
    good = t.saved(tmp_path / "good")
    run_key = RUN_KEY.public_key.to_text()
    assert cli_main(["grant", "check", str(good), "--grants", str(hist), "--issuer-key", key, "--key", run_key]) == 0
    capsys.readouterr()
    t.call("2027-02-05T00:00:00Z", grant_id="g1")
    late = t.saved(tmp_path / "late")
    assert cli_main(["grant", "check", str(late), "--grants", str(hist), "--issuer-key", key, "--key", run_key,
                     "--json"]) == 1
    out = json.loads(capsys.readouterr().out)
    assert out["rule_version"] == "authority/0.2"
    assert out["summary"] == {"authorized": 1, "not_authorized": 1, "unknown": 0}


# ------------------------------------------------------------------------- review of f0264c7 (PR 101)

def test_run_copies_count_from_their_earliest_recording_whatever_the_input_order():
    a, b = Tape(), Tape()
    a.record_grant(grant(), "2027-01-03T00:00:00Z")
    a.call("2027-01-04T00:00:00Z", grant_id="g1")
    b.record_grant(grant(), "2027-01-05T00:00:00Z")
    assert statuses(check([a, b])) == statuses(check([b, a])) == [AUTHORIZED]
    late = Tape()
    late.call("2027-01-04T00:00:00Z", grant_id="g1")
    assert statuses(check([late, b])) == statuses(check([b, late])) == [NOT_AUTHORIZED]


def test_same_timestamp_copy_counts_only_when_recorded_before_the_call():
    after = Tape()
    after.call("2027-01-04T00:00:00Z", grant_id="g1")
    after.record_grant(grant(), "2027-01-04T00:00:00Z")
    assert "grant_not_yet_issued" in why(check([after]))
    before = Tape()
    before.record_grant(grant(), "2027-01-04T00:00:00Z")
    before.call("2027-01-04T00:00:00Z", grant_id="g1")
    assert statuses(check([before])) == [AUTHORIZED]
    other = Tape()  # another run at the very same time cannot be ordered against the call
    other.record_grant(grant(), "2027-01-04T00:00:00Z")
    assert statuses(check([after, other])) == [NOT_AUTHORIZED]


def test_revocation_notice_for_a_parent_ends_the_delegated_grant():
    parent, child = parent_and_child()
    t = Tape()
    t.revoke_notice("gp", "2027-01-03T00:00:00Z")
    t.call("2027-01-04T00:00:00Z", grant_id="gc", amount_minor=1, currency="USD")
    rep = check([t], [[parent], [child]])
    assert statuses(rep) == [NOT_AUTHORIZED]
    assert "revocation of parent grant gp before the call" in why(rep)
    later = Tape()
    later.call("2027-01-04T00:00:00Z", grant_id="gc", amount_minor=1, currency="USD")
    later.revoke_notice("gp", "2027-01-05T00:00:00Z")
    assert statuses(check([later], [[parent], [child]])) == [AUTHORIZED]


def test_currency_of_a_grant_cannot_change_and_spend_is_never_relabelled():
    g1 = grant(limits={"currency": "USD", "total_minor": 1000})
    with pytest.raises(GrantError, match="cannot change the currency"):
        next_version(g1, written_at="2027-01-02T00:00:00Z", limits={"currency": "EUR", "total_minor": 1000})
    g2 = dict(g1, version=2, prev=version_hash(g1), written_at="2027-01-02T00:00:00.000000Z",
              limits={"currency": "EUR", "total_minor": 1000})
    assert any(p.startswith("currency_change") for p in check_history([g1, g2]).problems)
    t = Tape()
    t.call("2027-01-01T12:00:00Z", grant_id="g1", amount_minor=900, currency="USD")
    t.call("2027-01-03T00:00:00Z", grant_id="g1", amount_minor=200, currency="EUR")
    rep = check([t], [[g1, g2]])
    assert statuses(rep) == [UNKNOWN, UNKNOWN]
    assert "currency_change" in why(rep, 1) and "over_limit_total" not in why(rep, 1)
    assert rep.grants[0]["used_minor"] == {"EUR": 200, "USD": 900}


def test_conflicting_amount_fields_are_unknown_and_taint_the_balance():
    g = grant(limits={"currency": "USD", "per_use_minor": 1000, "total_minor": 5000})
    t = Tape()
    t.call("2027-01-05T00:00:00Z", grant_id="g1", amount="200.00", amount_minor=1, currency="USD")
    t.call("2027-01-05T00:00:01Z", grant_id="g1", amount="2.00", amount_minor=200, currency="USD")
    rep = check([t], [[g]])
    assert statuses(rep) == [UNKNOWN, UNKNOWN]
    assert "conflicting amounts: amount '200.00' is 20000 USD minor units, amount_minor is 1" in why(rep, 0)
    assert "remaining_authority_uncertain" in why(rep, 1)
    assert rep.checks[0].amount_minor is None


def test_missing_amount_does_not_taint_a_per_use_only_limit():
    g = grant(limits={"currency": "USD", "per_use_minor": 1000})
    t = Tape()
    t.call("2027-01-05T00:00:00Z", grant_id="g1")
    t.call("2027-01-05T00:00:01Z", grant_id="g1", amount_minor=200, currency="USD")
    assert statuses(check([t], [[g]])) == [UNKNOWN, AUTHORIZED]


# ------------------------------------------------------------------------- review of 6c5f81c (PR 101)

def test_calls_at_the_same_time_in_different_runs_are_unknown_when_their_order_decides():
    g = grant(limits={"max_uses": 1})
    a, b = Tape(), Tape()
    a.call("2027-01-05T00:00:00Z", grant_id="g1")
    b.call("2027-01-05T00:00:00Z", grant_id="g1")
    for order in ([a, b], [b, a]):
        rep = check(order, [[g]])
        assert statuses(rep) == [UNKNOWN, UNKNOWN]
        assert all("order_unknown" in why(rep, i) for i in (0, 1))
        assert "if first: authorized; if last: not_authorized" in why(rep, 0)
    # The same two calls a second apart are ordered: the first is authorized, the second is one use too many.
    c = Tape()
    c.call("2027-01-05T00:00:01Z", grant_id="g1")
    assert statuses(check([a, c], [[g]])) == statuses(check([c, a], [[g]])) == [AUTHORIZED, NOT_AUTHORIZED]


def test_a_tie_that_does_not_change_the_verdict_keeps_it():
    g = grant(limits={"max_uses": 5})
    a, b = Tape(), Tape()
    a.call("2027-01-05T00:00:00Z", grant_id="g1")
    b.call("2027-01-05T00:00:00Z", grant_id="g1")
    rep = check([a, b], [[g]])
    assert statuses(rep) == [AUTHORIZED, AUTHORIZED]
    assert len(rep.grants[0]["uses"]) == 2


def test_tied_calls_in_one_run_keep_their_sequence():
    g = grant(limits={"max_uses": 1})
    t = Tape()
    t.call("2027-01-05T00:00:00Z", grant_id="g1")
    t.call("2027-01-05T00:00:00Z", grant_id="g1")
    other = Tape()
    other.call("2027-01-04T00:00:00Z", tool="lookup_order")  # another run, nothing cited, not reported
    assert statuses(check([t, other], [[g]])) == [AUTHORIZED, NOT_AUTHORIZED]


def test_a_total_added_by_amendment_counts_earlier_spend():
    g1 = grant()
    g2 = next_version(g1, written_at="2027-01-04T00:00:00Z", limits={"currency": "USD", "total_minor": 1000})
    t = Tape()
    t.call("2027-01-03T00:00:00Z", grant_id="g1", amount_minor=900, currency="USD")
    t.call("2027-01-05T00:00:00Z", grant_id="g1", amount_minor=200, currency="USD")
    rep = check([t], [[g1, g2]])
    assert statuses(rep) == [AUTHORIZED, NOT_AUTHORIZED]
    assert "over_limit_total: 1100 used of 1000" in why(rep, 1)
    assert rep.grants[0]["used_minor"] == {"USD": 1100}
    # An earlier use with no amount, or one in another currency, leaves the new total uncertain.
    for facts in ({}, {"amount_minor": 5, "currency": "EUR"}):
        u = Tape()
        u.call("2027-01-03T00:00:00Z", grant_id="g1", **facts)
        u.call("2027-01-05T00:00:00Z", grant_id="g1", amount_minor=200, currency="USD")
        rep = check([u], [[g1, g2]])
        assert statuses(rep) == [AUTHORIZED, UNKNOWN]
        assert "remaining_authority_uncertain" in why(rep, 1)


def test_a_run_given_twice_is_refused(tmp_path, capsys):
    t = Tape()
    t.call("2027-01-05T00:00:00Z", grant_id="g1")
    with pytest.raises(AuthorityError, match="runs given more than once"):
        check([t, t], [[grant()]])
    hist = tmp_path / "g1.json"
    hist.write_text(json.dumps(history_doc([grant()])))
    d = t.saved(tmp_path / "run")
    key = RUN_KEY.public_key.to_text()
    assert cli_main(["grant", "check", str(d), "--grants", str(hist), "--key", key]) == 0
    assert cli_main(["grant", "check", str(d), str(d), "--grants", str(hist), "--key", key]) == 2
    assert "runs given more than once" in capsys.readouterr().err


def test_conflicting_amounts_are_unknown_even_without_money_limits():
    t = Tape()
    t.call("2027-01-05T00:00:00Z", grant_id="g1", amount="200.00", amount_minor=1, currency="USD")
    t.call("2027-01-05T00:00:01Z", grant_id="g1")  # no amount at all: fine without money limits
    t.call("2027-01-05T00:00:02Z", grant_id="g1", amount="2.00", amount_minor=200, currency="USD")
    rep = check([t], [[grant()]])
    assert statuses(rep) == [UNKNOWN, AUTHORIZED, AUTHORIZED]
    assert why(rep, 0).startswith("amount_unreadable: conflicting amounts")


# ------------------------------------------------------------------------- review of f313373 (PR 101)

@pytest.mark.parametrize("agent, expected", [("refund-bot", AUTHORIZED), ("wrong-agent", NOT_AUTHORIZED)])
def test_events_given_as_an_iterator_give_the_same_verdict_as_a_list(agent, expected):
    t = Tape(agent=agent)
    t.call("2027-01-05T00:00:00Z", grant_id="g1")
    events, payloads = t.run
    history = [history_doc([grant()])]
    as_list = check_grants([(events, payloads)], history)
    as_iter = check_grants([(iter(events), payloads)], history)
    assert statuses(as_list) == statuses(as_iter) == [expected]
    assert as_list.as_dict() == as_iter.as_dict()


def test_many_ties_stay_linear():
    import time as _time
    g = grant(limits={"currency": "USD", "total_minor": 10**9})
    a, b = Tape(), Tape()
    for i in range(800):
        ts = f"2027-01-05T{i // 3600:02d}:{i // 60 % 60:02d}:{i % 60:02d}Z"
        a.call(ts, grant_id="g1", amount_minor=1, currency="USD")
        b.call(ts, grant_id="g1", amount_minor=1, currency="USD")
    t0 = _time.perf_counter()
    rep = check([a, b], [[g]])
    elapsed = _time.perf_counter() - t0
    assert set(statuses(rep)) == {AUTHORIZED} and len(rep.grants[0]["uses"]) == 1600
    assert rep.grants[0]["used_minor"] == {"USD": 1600}
    assert elapsed < 5, elapsed  # generous bound: copying the whole history per tie was quadratic


# ---------------------------------------------------------------------------- timestamps (anchors)

def _registry_history(tenant="tn_acme"):
    """A history as a hosted registry exports it: three versions and the organisation's id."""
    v1 = grant(written="2027-01-01T09:00:00Z")
    v2 = next_version(v1, written_at="2027-01-02T09:00:00Z", scope={"tools": ["issue_refund", "void_refund"]})
    v3 = next_version(v2, written_at="2027-01-03T09:00:00Z", state="revoked", note="Agent retired")
    return history_doc([v1, v2, v3], tenant_id=tenant)


def _grant_anchor(doc, versions, clock, name="Grant Test TSA", subject=None, every_proof=False):
    import datetime as dt

    from kizari.anchor import TSA, Leaf, create_anchor, proof_for
    from kizari.grant import ANCHOR_KIND, anchor_subject
    from kizari.policy import ANCHOR_KIND as POLICY_KIND
    from kizari_fake_tsa import FakeTSA

    tsa = FakeTSA(name, clock=dt.datetime.fromisoformat(clock))
    subject = subject or anchor_subject(doc["tenant_id"], doc["grant_id"])
    leaves = [Leaf("run_other", 3, "sha256:" + "ab" * 32), Leaf(subject, 1, "sha256:" + "cd" * 32, POLICY_KIND)]
    leaves += [Leaf(subject, n, version_hash(doc["versions"][n - 1]), ANCHOR_KIND) for n in versions]
    a = create_anchor(leaves, tsas=[TSA("fake", "http://fake")], transport=tsa.transport, roots=[tsa.root])
    return {"format": "kizari-anchor/0.1", "anchor": a.record,
            "proofs": [proof_for(a.leaves, i) for i, lf in enumerate(a.leaves)
                       if lf.kind == ANCHOR_KIND or (every_proof and lf.kind == POLICY_KIND)]}, tsa


def test_registry_anchors_show_by_when_each_version_existed(tmp_path):
    from kizari.grant import check_history_anchors

    doc = _registry_history()
    first, tsa1 = _grant_anchor(doc, [1], "2027-01-01T10:00:00+00:00", "Grant TSA one")
    last, tsa2 = _grant_anchor(doc, [3], "2027-01-03T10:00:00+00:00", "Grant TSA two")
    doc["anchors"] = [first, last]
    stamps, problems = check_history_anchors(doc, roots=[tsa1.root, tsa2.root])
    assert problems == []
    assert [(s["version"], s["direct"], s.get("through_version")) for s in stamps] == [
        (1, True, None), (2, False, 3), (3, True, None)]
    assert stamps[0]["existed_by"].startswith("2027-01-01T10:00:00")
    # The chain still checks out with the extra keys, and so does the CLI.
    assert check_history(load_versions(doc)).ok
    path = tmp_path / "history.json"
    path.write_text(json.dumps(doc))
    roots = tmp_path / "roots.pem"
    roots.write_bytes(tsa1.root_pem + tsa2.root_pem)
    assert cli_main(["grant", "verify", str(path), "--tsa-roots", str(roots)]) == 0
    # Without the roots, the anchors do not verify and the file is not accepted.
    assert cli_main(["grant", "verify", str(path)]) == 1


def test_registry_anchors_that_do_not_fit_are_problems():
    from kizari.grant import anchor_subject, check_history_anchors

    doc = _registry_history()
    a, tsa = _grant_anchor(doc, [2], "2027-01-02T10:00:00+00:00")
    doc["anchors"] = [a]
    # A version changed after the anchor no longer matches it.
    edited = json.loads(json.dumps(doc))
    edited["versions"][1]["note"] = "edited"
    _, problems = check_history_anchors(edited, roots=[tsa.root])
    assert [p["problem"] for p in problems] == ["anchor_mismatch"]
    # Another organisation's grant of the same id is another subject.
    moved = dict(doc, tenant_id="tn_other")
    _, problems = check_history_anchors(moved, roots=[tsa.root])
    assert [p["problem"] for p in problems] == ["anchor_not_for_this_grant"]
    # A policy leaf under the same name is never taken for a grant version.
    pol = _registry_history()
    b, tsa_b = _grant_anchor(pol, [], "2027-01-02T10:00:00+00:00", subject=anchor_subject("tn_acme", "g1"),
                             every_proof=True)
    assert [p["kind"] for p in b["proofs"]] == ["policy-version"]
    pol["anchors"] = [b]
    _, problems = check_history_anchors(pol, roots=[tsa_b.root])
    assert [p["problem"] for p in problems] == ["anchor_not_for_this_grant"]
    # A version that says it was written well after an authority saw its hash.
    late, tsa_l = _grant_anchor(doc, [3], "2027-01-03T08:00:00+00:00", "Early TSA")
    doc["anchors"] = [late]
    _, problems = check_history_anchors(doc, roots=[tsa_l.root])
    assert [p["problem"] for p in problems] == ["written_after_timestamp"]
    # Anchors need the organisation's id to name the grant.
    no_tenant = {k: v for k, v in doc.items() if k != "tenant_id"}
    _, problems = check_history_anchors(no_tenant, roots=[tsa_l.root])
    assert [p["problem"] for p in problems] == ["anchor_malformed"]
    # A history without anchors has nothing to check.
    assert check_history_anchors(_registry_history()) == ([], [])


def test_history_documents_take_only_known_keys():
    doc = _registry_history()
    assert len(load_versions(doc)) == 3
    with pytest.raises(GrantError, match="optionally tenant_id and anchors"):
        load_versions({**doc, "extra": 1})


def test_an_anchor_time_does_not_cross_a_broken_link(tmp_path):
    from kizari.grant import check_history_anchors

    doc = _registry_history()
    a, tsa = _grant_anchor(doc, [3], "2027-01-03T10:00:00+00:00")
    doc["anchors"] = [a]
    stamps, problems = check_history_anchors(doc, roots=[tsa.root])
    assert problems == [] and [s["version"] for s in stamps] == [1, 2, 3]       # intact: inherited
    doc["versions"][1]["note"] = "edited after the anchor"
    stamps, problems = check_history_anchors(doc, roots=[tsa.root])
    assert problems == [] and [s["version"] for s in stamps] == [3]             # v2 and v1 no longer
    path = tmp_path / "h.json"
    path.write_text(json.dumps(doc))
    roots = tmp_path / "roots.pem"
    roots.write_bytes(tsa.root_pem)
    assert cli_main(["grant", "verify", str(path), "--tsa-roots", str(roots), "--json"]) == 1


def test_the_json_ok_flag_is_the_exit_code(tmp_path, capsys):
    doc = _registry_history()
    a, tsa = _grant_anchor(doc, [3], "2027-01-03T10:00:00+00:00")
    doc["anchors"] = [a]
    roots = tmp_path / "roots.pem"
    roots.write_bytes(tsa.root_pem)
    good, moved = tmp_path / "good.json", tmp_path / "moved.json"
    good.write_text(json.dumps(doc))
    moved.write_text(json.dumps(dict(doc, tenant_id="tn_other")))
    assert cli_main(["grant", "verify", str(good), str(moved), "--tsa-roots", str(roots), "--json"]) == 1
    out = {h["file"]: h for h in json.loads(capsys.readouterr().out)["histories"]}
    assert (out[str(good)]["ok"], out[str(good)]["chain_ok"]) == (True, True)
    assert (out[str(moved)]["ok"], out[str(moved)]["chain_ok"]) == (False, True)
    assert [p["problem"] for p in out[str(moved)]["anchor_problems"]] == ["anchor_not_for_this_grant"]


@pytest.mark.parametrize("kw, message", [
    ({"limits": {"payees": "acme"}}, "payees"),
    ({"limits": {"payees": 5}}, "payees"),
    ({"limits": False}, "limits"),
    ({"evidence": ["ticket"]}, "evidence"),
])
def test_the_builder_refuses_wrong_shapes_instead_of_converting_them(kw, message):
    with pytest.raises(GrantError, match=message):
        grant(**kw)
    assert grant(limits={"payees": ["acme"]})["limits"]["payees"] == ["acme"]


@pytest.mark.parametrize("edited_first", [False, True])
def test_a_forked_version_gets_no_time_and_carries_none(tmp_path, capsys, edited_first):
    from kizari.grant import check_history_anchors

    doc = _registry_history()
    a, tsa = _grant_anchor(doc, [3], "2027-01-03T10:00:00+00:00")
    doc["anchors"] = [a]
    edited, v3 = dict(doc["versions"][1], note="edited"), doc["versions"][2]
    doc["versions"] = ([doc["versions"][0], edited, doc["versions"][1], doc["versions"][2]] if edited_first
                       else doc["versions"] + [edited])
    stamps, problems = check_history_anchors(doc, roots=[tsa.root])
    assert problems == []
    assert [(s["version"], s["hash"]) for s in stamps] == [(3, version_hash(v3))]
    path, roots = tmp_path / "h.json", tmp_path / "roots.pem"
    path.write_text(json.dumps(doc))
    roots.write_bytes(tsa.root_pem)
    assert cli_main(["grant", "verify", str(path), "--tsa-roots", str(roots), "--json"]) == 1
    out = json.loads(capsys.readouterr().out)["histories"][0]
    assert any(p.startswith("fork") for p in out["problems"])
    assert {v["version"]: v["existed_by"] for v in out["versions"]}[2] is None
    assert [v["version"] for v in out["versions"] if v["existed_by"]] == [3]


def test_the_same_version_given_twice_keeps_its_time():
    from kizari.grant import check_history_anchors

    doc = _registry_history()
    a, tsa = _grant_anchor(doc, [3], "2027-01-03T10:00:00+00:00")
    doc["anchors"] = [a]
    doc["versions"].append(dict(doc["versions"][1]))
    stamps, problems = check_history_anchors(doc, roots=[tsa.root])
    assert problems == [] and [s["version"] for s in stamps] == [1, 2, 3]


def test_evidence_may_be_any_iterable_of_objects():
    items = [{"kind": "ticket", "ref": "T-1"}]
    assert grant(evidence=iter(items)) == grant(evidence=items) == grant(evidence=tuple(items))
    with pytest.raises(GrantError, match="evidence"):
        grant(evidence="ticket")


# ------------------------------------------------------------------- uses counted before (a store's ledger)

def _split(tapes, histories, given):
    """Check the runs one at a time, oldest arrival first, each with the uses kept from those before it."""
    kept, out = [], {}
    for t in tapes:
        rep = check([t], histories, prior_uses=list(kept))
        kept.extend(rep.prior_uses(t.w.run_id))
        out[t.w.run_id] = rep
    return out[given.w.run_id]


def test_prior_uses_give_the_verdicts_of_checking_the_runs_together():
    g = grant(limits=LIMITS)
    a, b, c = Tape(), Tape(), Tape()
    a.call("2027-01-05T00:00:00Z", grant_id="g1", amount_minor=40000, currency="USD")
    b.call("2027-01-06T00:00:00Z", grant_id="g1", amount_minor=30000, currency="USD")
    c.call("2027-01-07T00:00:00Z", grant_id="g1", amount_minor=20000, currency="USD")
    together = check([a, b, c], [[g]])
    alone = _split([a, b, c], [[g]], c)
    assert statuses(alone) == [NOT_AUTHORIZED] == statuses(together)[2:]
    assert alone.checks[0].reasons == together.checks[2].reasons
    assert "over_limit_total: 90000 used of 80000" in why(alone)
    assert alone.prior_uses() == [{"grant_id": "g1", "run_id": c.w.run_id, "seq": 1, "ts": "2027-01-07T00:00:00Z",
                                   "amount_minor": 20000, "currency": "USD", "money_limited": True}]


def test_a_prior_use_later_than_the_call_does_not_count_and_one_at_the_same_time_is_tried_both_ways():
    g = grant(limits={"max_uses": 1})
    t = Tape()
    t.call("2027-01-05T00:00:00Z", grant_id="g1")
    later = {"grant_id": "g1", "run_id": "r_later", "seq": 3, "ts": "2027-01-06T00:00:00Z"}
    assert statuses(check([t], [[g]], prior_uses=[later])) == [AUTHORIZED]
    earlier = {**later, "ts": "2027-01-04T00:00:00Z"}
    rep = check([t], [[g]], prior_uses=[earlier])
    assert statuses(rep) == [NOT_AUTHORIZED] and "over_limit_uses: already used 1 of 1 times" in why(rep)
    same = {**later, "ts": "2027-01-05T00:00:00Z"}
    rep = check([t], [[g]], prior_uses=[same])
    assert statuses(rep) == [UNKNOWN] and "order_unknown" in why(rep) and "r_later" in why(rep)


def test_a_prior_use_without_an_amount_leaves_a_total_uncertain():
    g = grant(limits={"currency": "USD", "total_minor": 80000})
    t = Tape()
    t.call("2027-01-05T00:00:00Z", grant_id="g1", amount_minor=100, currency="USD")
    prior = {"grant_id": "g1", "run_id": "r0", "seq": 4, "ts": "2027-01-04T00:00:00Z", "money_limited": True}
    rep = check([t], [[g]], prior_uses=[prior])
    assert statuses(rep) == [UNKNOWN] and "remaining_authority_uncertain: earlier uses at [('r0', 4)]" in why(rep)


def test_prior_uses_count_against_a_parent_through_the_childs_entries():
    parent, child = parent_and_child(limits={"currency": "USD", "total_minor": 90000})
    a, b, c = Tape(), Tape(), Tape()
    a.call("2027-01-05T00:00:00Z", grant_id="gc", amount_minor=40000, currency="USD")
    b.call("2027-01-06T00:00:00Z", grant_id="gc", amount_minor=40000, currency="USD")
    c.call("2027-01-07T00:00:00Z", grant_id="gc", amount_minor=30000, currency="USD")
    together = check([a, b, c], [[parent], [child]])
    alone = _split([a, b, c], [[parent], [child]], c)
    assert statuses(alone) == [NOT_AUTHORIZED] == statuses(together)[2:]
    assert alone.checks[0].reasons == together.checks[2].reasons
    assert "over_limit_total (parent gp): 110000 used of 100000" in why(alone)
    assert sorted(u["grant_id"] for u in check([a], [[parent], [child]]).prior_uses()) == ["gc", "gp"]


@pytest.mark.parametrize("prior, message", [
    ({"ts": "2027-01-04T00:00:00Z"}, "needs a grant_id"),
    ({"grant_id": "g1", "ts": "soon"}, "not a readable time"),
    ({"grant_id": "g1", "ts": "2027-01-04T00:00:00Z", "amount_minor": -5, "currency": "USD"}, "positive integer"),
    ({"grant_id": "g1", "ts": "2027-01-04T00:00:00Z", "amount_minor": 5}, "with a currency"),
])
def test_malformed_prior_uses_are_refused(prior, message):
    t = Tape()
    t.call("2027-01-05T00:00:00Z", grant_id="g1")
    with pytest.raises(AuthorityError, match=message):
        check([t], [[grant()]], prior_uses=[prior])


def test_a_run_given_and_among_the_prior_uses_is_refused():
    t = Tape()
    t.call("2027-01-05T00:00:00Z", grant_id="g1")
    first = check([t], [[grant()]])
    with pytest.raises(AuthorityError, match="would count twice"):
        check([t], [[grant()]], prior_uses=first.prior_uses())


def test_the_same_prior_use_given_twice_is_refused_and_a_chain_charge_is_not_a_repeat():
    g = grant(limits={"max_uses": 2})
    a, b = Tape(), Tape()
    a.call("2027-01-05T00:00:00Z", grant_id="g1")
    b.call("2027-01-06T00:00:00Z", grant_id="g1")
    assert statuses(check([a, b], [[g]]))[1] == AUTHORIZED
    p = check([a], [[g]]).prior_uses()
    assert statuses(check([b], [[g]], prior_uses=p)) == [AUTHORIZED]
    with pytest.raises(AuthorityError, match="the same use as prior use 0"):
        check([b], [[g]], prior_uses=p + p)
    # One call through a child charges the child and its parent: same run and seq, two grants, both kept.
    parent, child = parent_and_child()
    c, d = Tape(), Tape()
    c.call("2027-01-05T00:00:00Z", grant_id="gc", amount_minor=40000, currency="USD")
    d.call("2027-01-06T00:00:00Z", grant_id="gc", amount_minor=20000, currency="USD")
    chain = check([c], [[parent], [child]]).prior_uses()
    assert sorted(u["grant_id"] for u in chain) == ["gc", "gp"]
    together = check([c, d], [[parent], [child]])
    alone = check([d], [[parent], [child]], prior_uses=chain)
    assert alone.checks[0].reasons == together.checks[1].reasons
    assert statuses(alone) == statuses(together)[1:] == [NOT_AUTHORIZED]
    assert "over_limit_total: 60000 used of 50000" in why(alone)
