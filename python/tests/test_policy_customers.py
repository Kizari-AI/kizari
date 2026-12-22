"""Policies whose scope names end customers and segments (end customers phase 5)."""

from __future__ import annotations

import json

import pytest

from kizari.canonical import canonical_bytes
from kizari.cli import main as cli_main
from kizari.customers import read_customer
from kizari.harm import decode_payloads
from kizari.policy import PolicyError, apply_checks, parse_content, segment_histories

from test_policy_checks import at, day, history, run, stamp
from test_policy_groups import content, group, group_histories, make_run

ACME = {"id": "acme", "kind": "organisation", "hashed": False}
PAT = {"id": "u_1", "account": "acme", "kind": "person", "hashed": False}


def segs(key, *steps):
    return {"format": "kizari-customer-segments/1", "customer": key,
            "segments": [{"changed_at": stamp(when), "segment": s} for when, s in steps]}


def test_scope_keys_are_optional_and_checked():
    plain = content({"agents": ["bot"]})
    assert '"customers"' not in plain and '"segments"' not in plain
    assert content({"agents": ["bot"], "customers": [], "segments": []}) == plain
    both = parse_content(content({"customers": ["acme, inc"], "segments": ["Enterprise EU"]}))
    assert both.scope["customers"] == ("acme, inc",) and both.scope["segments"] == ("Enterprise EU",)
    for bad, msg in [({"customers": ["x" * 129]}, "scope.customers"), ({"customers": ["a\nb"]}, "scope.customers"),
                     ({"segments": ["x" * 65]}, "scope.segments"), ({"segments": [" "]}, "scope.segments"),
                     ({"segments": ["a", "a"]}, "twice")]:
        with pytest.raises(PolicyError, match=msg):
            content(bad)
    with pytest.raises(PolicyError, match="left out when empty"):
        parse_content(json.dumps({**json.loads(plain), "scope": {"agents": [], "tools": [], "customers": []}}))


def test_a_policy_for_an_end_customer_holds_its_runs_and_its_peoples():
    business, person, other, none = (make_run(customer=ACME), make_run(customer=PAT),
                                     make_run(customer={**ACME, "id": "globex"}), make_run())
    doc = history((content({"customers": ["acme"]}), "active", at(business) - day(2)))
    for w in (business, person):
        [f] = run(doc, w)["flags"]
        assert f["customers"] == [{"customer": "acme"}]
    for w in (other, none):         # another end customer, and a run that recorded none, are outside
        res = run(doc, w)
        assert res["flags"] == [] and res["unreadable"] == []
    only_pat = history((content({"customers": ["u_1"]}), "active", at(business) - day(2)))
    assert run(only_pat, business)["flags"] == []
    assert run(only_pat, person)["flags"][0]["customers"] == [{"customer": "u_1"}]
    # A version that names neither keeps the flag it always had.
    assert "customers" not in run(history((content({}), "active", at(person) - day(2))), person)["flags"][0]


def test_a_segment_is_read_as_it_was_when_the_event_was_recorded():
    w = make_run(customer=PAT)
    t = at(w)
    doc = history((content({"segments": ["enterprise"]}), "active", t - day(9)))
    acme = lambda *steps: segment_histories([segs("u_1"), segs("acme", *steps)])  # noqa: E731
    [f] = run(doc, w, segments=acme((t - day(3), "trial"), (t - day(1), "enterprise"), (t + day(1), "trial")))["flags"]
    assert f["customers"] == [{"customer": "acme", "segment": "enterprise", "since": stamp(t - day(1))}]
    for steps in ([(t + day(1), "enterprise")], [(t - day(3), "enterprise"), (t - day(1), None)], [(t - day(3), "Enterprise")], []):
        res = run(doc, w, segments=acme(*steps))
        assert res["flags"] == [] and res["unreadable"] == []
    # The person's own segment counts as well as the account's.
    own = segment_histories([segs("u_1", (t - day(3), "enterprise")), segs("acme", (t - day(3), "trial"))])
    assert run(doc, w, segments=own)["flags"][0]["customers"][0]["customer"] == "u_1"


def test_segments_that_were_not_given_make_the_check_not_made():
    w = make_run(customer=PAT)
    t = at(w)
    doc = history((content({"segments": ["enterprise"]}), "active", t - day(9)))
    assert [(u["reason"], u["customers"]) for u in run(doc, w)["unreadable"]] == [("segment", ["u_1", "acme"])]
    part = segment_histories([segs("u_1", (t - day(3), "trial"))])
    assert [u["customers"] for u in run(doc, w, segments=part)["unreadable"]] == [["acme"]]
    # Named directly, or already matched, the run is held whatever is missing.
    named = history((content({"customers": ["acme"], "segments": ["enterprise"]}), "active", t - day(9)))
    assert len(run(named, w)["flags"]) == 1
    # Outside for another reason: nothing depends on the segment.
    elsewhere = history((content({"agents": ["x"], "segments": ["enterprise"]}), "active", t - day(9)))
    assert run(elsewhere, w)["unreadable"] == []
    assert run(doc, make_run())["unreadable"] == []


def test_customers_narrow_agents_groups_and_environments():
    w = make_run(customer=ACME, environment="production")
    t = at(w)
    hit = lambda scope, **kw: len(run(history((content(scope), "active", t - day(2))), w, **kw)["flags"])  # noqa: E731
    assert hit({"agents": ["refund-bot"], "customers": ["acme"], "environments": ["production"]}) == 1
    assert hit({"agents": ["other"], "customers": ["acme"]}) == 0
    assert hit({"customers": ["acme"], "environments": ["staging"]}) == 0
    assert hit({"agents": ["refund-bot"], "customers": ["globex"]}) == 0
    # A missing group does not matter for a run that is outside by its end customer.
    res = run(history((content({"groups": ["refunds"], "customers": ["globex"]}), "active", t - day(2))), w)
    assert res["flags"] == [] and res["unreadable"] == []
    g = group_histories([group("refunds", (t - day(3), {"agents": ["refund-bot"]}))])
    [f] = run(history((content({"groups": ["refunds"], "customers": ["acme"]}), "active", t - day(2))), w, groups=g)["flags"]
    assert f["groups"] and f["customers"]


def test_a_run_whose_first_event_cannot_be_read_is_not_made_not_passed():
    w = make_run(customer=ACME)
    for scope in ({"customers": ["acme"]}, {"segments": ["enterprise"]}):
        doc = history((content(scope), "active", at(w) - day(2)))
        res = apply_checks(doc["versions"], w.events, decode_payloads(w.blobs), agent_id=None, agent_known=False)
        assert res["flags"] == [] and [u["reason"] for u in res["unreadable"]] == ["agent"]


def test_a_malformed_label_is_no_end_customer():
    assert read_customer(PAT) == PAT
    assert read_customer({"id": "acme"}) == {**ACME, "account": None}
    for bad in (None, "acme", {}, {"id": ""}, {"id": 7}, {"id": "a", "account": "a"}, {"id": "a", "kind": "team"}):
        assert read_customer(bad) is None


def test_segment_histories_are_checked():
    t = at(make_run())
    good = segs("acme", (t, "trial"), (t + day(1), None))
    assert segment_histories([good])["acme"][1]["segment"] is None
    for bad, msg in [({**good, "format": "x"}, "not an end customer"), ({**good, "customer": ""}, "not an end customer"),
                     (segs("acme", (t + day(1), "a"), (t, "b")), "order of time"),
                     ({**good, "segments": [{"changed_at": stamp(t)}]}, "cannot be read"),
                     ({**good, "segments": [{"changed_at": "yesterday", "segment": "a"}]}, "")]:
        with pytest.raises(PolicyError, match=msg):
            segment_histories([bad])
    with pytest.raises(PolicyError, match="given twice"):
        segment_histories([good, good])


def test_policy_check_command_takes_segment_histories(tmp_path, capsys):
    from kizari.store import save_run

    w = make_run(customer=ACME)
    t = at(w)
    hist = tmp_path / "policy.json"
    hist.write_bytes(canonical_bytes(history((content({"segments": ["enterprise"]}), "active", t - day(2)))))
    saved = save_run(tmp_path / "r", w.events, w.blobs)
    assert cli_main(["policy", "check", str(hist), str(saved)]) == 3
    assert "segment history of acme was not given" in capsys.readouterr().out
    file = tmp_path / "acme.json"
    file.write_text(json.dumps(segs("acme", (t - day(1), "enterprise"))))
    assert cli_main(["policy", "check", str(hist), str(saved), "--customer", str(file)]) == 1
    assert "end customer acme in segment enterprise since" in capsys.readouterr().out
    file.write_text("{}")
    assert cli_main(["policy", "check", str(hist), str(saved), "--customer", str(file)]) == 2
