"""Agent groups (kizari-group/1): strict reading, membership rules, the version in force, suggestions."""

from __future__ import annotations

import json

import pytest

from kizari.groups import (GroupError, build_group, group_hash, matches, members_at, parse_group, stem, suggest,
                           version_at)

REFUNDS = build_group(name="Refunds", agents=["refund-bot"], patterns=["*-refund-*"], labels=["money"],
                      exclude_agents=["refund-bot-sandbox", "acme-refund-test"])


def test_build_is_canonical_and_parse_reads_it_back():
    c = parse_group(REFUNDS)
    assert (c.name, c.agents, c.patterns, c.labels, c.exclude_agents) == \
        ("Refunds", ("refund-bot",), ("*-refund-*",), ("money",), ("refund-bot-sandbox", "acme-refund-test"))
    assert build_group(name="Refunds", agents=["refund-bot"], patterns=["*-refund-*"], labels=["money"],
                       exclude_agents=["refund-bot-sandbox", "acme-refund-test"]) == REFUNDS
    assert group_hash(REFUNDS).startswith("sha256:") and len(group_hash(REFUNDS)) == 71
    assert "exclude" not in json.loads(build_group(name="X"))


@pytest.mark.parametrize("doc", [
    {"format": "kizari-group/2", "name": "x"},
    {"format": "kizari-group/1", "name": ""},
    {"format": "kizari-group/1", "name": "x", "owner": "me"},
    {"format": "kizari-group/1", "name": "x", "match": {"tools": ["a"]}},
    {"format": "kizari-group/1", "name": "x", "match": {"agents": ["a", "a"]}},
    {"format": "kizari-group/1", "name": "x", "match": {"labels": ["Not A Slug"]}},
    {"format": "kizari-group/1", "name": "x", "match": {"environments": ["prod\n"]}},
    {"format": "kizari-group/1", "name": "x", "exclude": {"patterns": ["*"]}},
    {"format": "kizari-group/1", "name": "x", "match": {"agents": "refund-bot"}},
])
def test_a_document_that_cannot_be_used_is_refused(doc):
    with pytest.raises(GroupError):
        parse_group(json.dumps(doc))


@pytest.mark.parametrize("agent, env, labels, expected", [
    ("refund-bot", None, None, (True, "agent")),
    ("acme-refund-v2", None, None, (True, "pattern")),
    ("support-bot", None, ["money"], (True, "label")),
    ("support-bot", None, ["refunds"], (True, "label")),          # the group's own slug is a label
    ("support-bot", None, ["support"], (False, None)),
    ("refund-bot-sandbox", None, ["refunds"], (False, None)),     # exclude wins over a label
    ("acme-refund-test", None, None, (False, None)),              # and over a pattern
    ("acme-refundx", None, None, (False, None)),
    (None, None, ["refunds"], (False, None)),
])
def test_who_is_a_member(agent, env, labels, expected):
    assert matches("refunds", parse_group(REFUNDS), agent, env, labels) == expected


def test_environments_narrow_every_rule():
    c = parse_group(build_group(name="Prod refunds", agents=["refund-bot"], environments=["production"]))
    assert matches("prod-refunds", c, "refund-bot", "production") == (True, "agent")
    assert matches("prod-refunds", c, "refund-bot", "staging") == (False, None)
    assert matches("prod-refunds", c, "refund-bot", None) == (False, None)
    assert matches("prod-refunds", c, "x", "staging", ["prod-refunds"]) == (False, None)


def test_a_pattern_has_only_the_star_special():
    c = parse_group(build_group(name="Dots", patterns=["bot.v[1]*"]))
    assert matches("dots", c, "bot.v[1]-a")[0] and not matches("dots", c, "botxv1-a")[0]


def test_membership_follows_the_version_in_force_when_the_run_happened():
    history = [
        {"version": 1, "created_at": "2026-12-01T00:00:00.000Z", "content": build_group(name="R", agents=["a"])},
        {"version": 2, "created_at": "2026-12-10T00:00:00.000Z", "content": build_group(name="R", agents=["b"])},
        {"version": 3, "created_at": "2026-12-20T00:00:00.000Z", "content": build_group(name="R"), "state": "retired"},
    ]
    assert version_at(history, "2026-11-30T00:00:00.000Z") is None
    assert members_at("r", history, "2026-12-05T00:00:00.000Z", "a") == (True, "agent")
    assert members_at("r", history, "2026-12-05T00:00:00.000Z", "b") == (False, None)
    assert members_at("r", history, "2026-12-15T00:00:00.000Z", "b") == (True, "agent")
    assert members_at("r", history, "2026-12-21T00:00:00.000Z", "b") == (False, None)


def test_suggestions_group_ids_by_job_and_cover_them_with_one_pattern():
    ids = ["acme-synthetic-issue-0c8a88312389", "acme-synthetic-issue-1f1235c1f337", "acme-staging-issue-5d23c212ade4",
           "acme-synthetic-marketing_export-1f1235c1f337", "acme-staging-marketing_export-0ed65c9dd983",
           "acme-chat-staging", "refund-bot"]
    assert stem("acme-synthetic-issue-0c8a88312389") == "acme-issue"
    out = suggest(ids)
    assert [(s["slug"], s["pattern"], len(s["agents"])) for s in out] == [
        ("acme-issue", "acme-*-issue-*", 3), ("acme-marketing-export", "acme-*-marketing_export-*", 2)]
    assert suggest(ids, taken=["acme-issue"])[0]["slug"] == "acme-marketing-export"
    # The pattern a suggestion offers puts exactly its own agents in the group.
    for s in out:
        c = parse_group(build_group(name=s["name"], patterns=[s["pattern"]]))
        assert sorted(a for a in ids if matches(s["slug"], c, a)[0]) == s["agents"]
    assert suggest(["refund-bot", "support-bot"]) == []


def test_build_group_reads_generators_once():
    text = build_group(name="Refunds", agents=(a for a in ["refund-bot"]), labels=(x for x in ["refunds"]),
                       exclude_agents=(x for x in ["refund-bot-legacy"]))
    c = parse_group(text)
    assert c.agents == ("refund-bot",) and c.labels == ("refunds",)
    assert c.exclude_agents == ("refund-bot-legacy",)
    assert text == build_group(name="Refunds", agents=["refund-bot"], labels=["refunds"],
                               exclude_agents=["refund-bot-legacy"])


@pytest.mark.parametrize("change, run, version", [
    # A change at half a second past the minute is after a run on the whole second ...
    ("2026-12-21T10:00:00.500Z", "2026-12-21T10:00:00Z", 1),
    ("2026-12-21T10:00:00.500000Z", "2026-12-21T10:00:00.499999Z", 1),
    # ... and before a run a microsecond later, whatever precision either side is written in.
    ("2026-12-21T10:00:00.5Z", "2026-12-21T10:00:00.500001Z", 2),
    ("2026-12-21T10:00:00Z", "2026-12-21T10:00:00.000Z", 2),
    ("2026-12-21T10:00:00.123456Z", "2026-12-21T11:00:00.1234567+01:00", 2),
])
def test_version_at_compares_instants(change, run, version):
    one = build_group(name="Refunds", agents=["refund-bot"])
    two = build_group(name="Refunds", agents=["billing-bot"])
    history = [{"version": 1, "created_at": "2026-12-21T09:00:00Z", "content": one, "state": "active"},
               {"version": 2, "created_at": change, "content": two, "state": "active"}]
    assert version_at(history, run)["version"] == version
    assert members_at("refunds", history, run, "refund-bot")[0] is (version == 1)


def test_version_at_refuses_a_time_without_offset():
    with pytest.raises(GroupError):
        version_at([{"version": 1, "created_at": "2026-12-21T09:00:00Z"}], "2026-12-21T10:00:00")
