import copy
import json

import pytest

from kizari.cli import main
from kizari.policy import (
    HISTORY_FORMAT,
    PolicyError,
    build_content,
    check_history,
    content_hash,
    in_force,
    parse_content,
    version_hash,
)

REFUND = {"v": 1, "description": "Refund over 100 USD", "event": "tool.call", "tool": "issue_refund",
          "where": [{"path": "args.amount_usd", "op": "gt", "value": 100}]}
TENANT, POLICY, AUTHOR = "tn_acme", "pol_0a1b2c3d4e5f6a7b8c9d", "user:6f1c2f0e-1111-4222-8333-444455556666"


def content(limit=100, text="Refunds above the limit need a manager's approval."):
    rule = copy.deepcopy(REFUND)
    rule["where"][0]["value"] = limit
    return build_content(title="Refund limit", text=text, scope={"agents": ["support-bot"], "tools": ["issue_refund"]},
                         checks=[{"id": "refund-over-limit", "kind": "harm", "predicate": rule}])


def history(*steps):
    """steps: (content, state, effective_from, created_at, note)."""
    versions, prev = [], ""
    for n, (body, state, eff, made, note) in enumerate(steps, start=1):
        v = {"version": n, "prev_hash": prev, "content": body, "content_hash": content_hash(body), "state": state,
             "effective_from": eff, "created_at": made, "author": AUTHOR, "note": note}
        v["hash"] = version_hash(tenant_id=TENANT, policy_id=POLICY, **{k: v[k] for k in v if k != "content"})
        prev = v["hash"]
        versions.append(v)
    return {"format": HISTORY_FORMAT, "tenant_id": TENANT, "policy_id": POLICY, "versions": versions}


T1, T2, T3, T4 = ("2026-12-01T09:00:00.000000Z", "2026-12-10T09:00:00.000000Z",
                  "2026-12-12T00:00:00.000000Z", "2026-12-20T09:00:00.000000Z")


def three():
    return history((content(100), "active", T1, T1, ""),
                   (content(250), "active", T3, T2, "Limit raised after review"),
                   (content(250), "retired", T4, T4, "Agent switched off"))


def test_content_is_canonical_and_validated():
    c = content()
    assert c == json.dumps(json.loads(c), sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    p = parse_content(c)
    assert p.title == "Refund limit" and p.checks[0].id == "refund-over-limit" and p.scope["tools"] == ("issue_refund",)
    assert content_hash(c).startswith("sha256:") and content_hash(c) != content_hash(content(101))


@pytest.mark.parametrize("change, message", [
    (lambda d: d.update(title="x"), "title"),
    (lambda d: d.update(text=5), "text"),
    (lambda d: d.update(format="kizari-policy/9"), "format"),
    (lambda d: d.update(extra=1), "unknown"),
    (lambda d: d["checks"][0].update(kind="block"), "kind"),
    (lambda d: d["checks"][0]["predicate"].update(event="nope"), "event"),
    (lambda d: d["checks"].append(dict(d["checks"][0])), "twice"),
    (lambda d: d["scope"].update(tools="issue_refund"), "scope"),
])
def test_bad_content_is_refused(change, message):
    d = json.loads(content())
    change(d)
    with pytest.raises(PolicyError, match=message):
        parse_content(json.dumps(d))


def test_the_builder_refuses_a_scope_it_would_otherwise_drop_or_split():
    # A misspelled key must not vanish: empty scope reads as "applies to all".
    with pytest.raises(PolicyError, match="unknown key 'agent'"):
        build_content(title="Refunds", text="Check each refund", scope={"agent": ["support-bot"]})
    # A bare string must not become one agent per character.
    with pytest.raises(PolicyError, match="scope.agents"):
        build_content(title="Refunds", text="Check each refund", scope={"agents": "bot"})
    with pytest.raises(PolicyError, match="scope"):
        build_content(title="Refunds", text="Check each refund", scope=["bot"])
    with pytest.raises(PolicyError, match="checks"):
        build_content(title="Refunds", text="Check each refund", checks={"id": "x"})
    with pytest.raises(PolicyError, match="check 1"):
        build_content(title="Refunds", text="Check each refund", checks=["refund-over-limit"])
    one = parse_content(build_content(title="Refunds", text="Check each refund", scope={"agents": ["bot"]}))
    assert one.scope == {"agents": ("bot",), "tools": ()}
    assert parse_content(build_content(title="Refunds", text="Check each refund", scope={"tools": ("a", "b")})).scope["tools"] == ("a", "b")
    assert parse_content(build_content(title="Refunds", text="Check each refund")).scope == {"agents": (), "tools": ()}


def test_a_text_only_policy_is_allowed():
    c = build_content(title="Tone", text="Never promise a delivery date.")
    assert parse_content(c).checks == ()


def test_history_checks_out_and_names_the_version_in_force():
    h = three()
    res = check_history(h)
    assert res.ok and res.problems == [] and res.head == h["versions"][-1]["hash"] and res.versions == 3
    assert in_force(h, "2026-11-30T00:00:00.000000Z") is None
    assert in_force(h, T1)["version"] == 1
    # Version 2 was written on Dec 10 but only took effect on Dec 12.
    assert in_force(h, "2026-12-11T00:00:00.000000Z")["version"] == 1
    assert in_force(h, T3)["version"] == 2
    assert in_force(h, "2026-12-25T00:00:00.000000Z") is None      # retired
    assert in_force(h, "2026-12-25T00:00:00.000000Z", include_retired=True)["version"] == 3


@pytest.mark.parametrize("tamper, problem", [
    (lambda h: h["versions"][0].update(content=content(5000)), "content_hash_mismatch"),
    (lambda h: h["versions"][1].update(effective_from=T1), "version_hash_mismatch"),
    (lambda h: h["versions"][1].update(note="quietly"), "version_hash_mismatch"),
    (lambda h: h["versions"][1].update(author="user:someone-else"), "version_hash_mismatch"),
    (lambda h: h["versions"].pop(1), "version_number"),
    (lambda h: h.update(policy_id="pol_other"), "version_hash_mismatch"),
    (lambda h: h.update(tenant_id="tn_other"), "version_hash_mismatch"),
    (lambda h: h["versions"].reverse(), "version_number"),
])
def test_tampering_is_found(tamper, problem):
    h = three()
    tamper(h)
    res = check_history(h)
    assert not res.ok and problem in {p["problem"] for p in res.problems}


@pytest.mark.parametrize("number", [True, 1.0, "1", None])
def test_a_version_number_must_be_an_integer(number, tmp_path):
    h = three()
    head = h["versions"][-1]["hash"]
    assert check_history(h, head=head).ok and type(h["versions"][0]["version"]) is int      # the control
    h["versions"][0]["version"] = number
    res = check_history(h, head=head)
    assert not res.ok and "version_number" in {p["problem"] for p in res.problems}
    with pytest.raises(PolicyError):
        in_force(h, "2099-01-01T00:00:00Z")
    f = tmp_path / "policy.json"
    f.write_text(json.dumps(h))
    assert main(["policy", "verify", str(f), "--head", head, "--at", "2099-01-01T00:00:00Z", "--json"]) == 1


@pytest.mark.parametrize("field", ["effective_from", "created_at"])
@pytest.mark.parametrize("when", ["2026-12-32T00:00:00.000000Z", "2026-13-01T00:00:00.000000Z",
                                  "2026-02-30T00:00:00.000000Z", "2026-12-01T24:00:00.000000Z",
                                  "2026-12-01T00:60:00.000000Z", "0000-01-01T00:00:00.000000Z"])
def test_a_time_must_be_a_real_date_even_when_every_hash_agrees(field, when):
    made = when if field == "created_at" else "2026-12-01T00:00:00.000000Z"
    eff = when if field == "effective_from" else "2026-12-31T00:00:00.000000Z"
    h = history((content(), "active", eff, made, ""))           # hashes computed over the impossible time
    res = check_history(h)
    assert not res.ok and {p["problem"] for p in res.problems} == {"malformed"}
    assert check_history(history((content(), "active", "2026-12-31T00:00:00.000000Z", "2026-12-01T00:00:00.000000Z", ""))).ok
    assert check_history(history((content(), "active", "2028-02-29T00:00:00.000000Z", "2026-12-01T00:00:00.000000Z", ""))).ok


def test_a_hash_field_must_be_a_hash():
    h = three()
    h["versions"][1]["prev_hash"] = ""
    assert "malformed" in {p["problem"] for p in check_history(h).problems}


def test_a_rewritten_chain_fails_against_a_head_kept_elsewhere():
    h = three()
    head = h["versions"][-1]["hash"]
    forged = history((content(5000), "active", T1, T1, ""), (content(250), "active", T3, T2, ""),
                     (content(250), "retired", T4, T4, ""))
    assert check_history(forged).ok                         # consistent with itself
    res = check_history(forged, head=head)
    assert not res.ok and res.problems[-1]["problem"] == "head_mismatch"
    # A history cut short is also consistent with itself; the head shows it.
    cut = copy.deepcopy(h)
    cut["versions"].pop()
    assert check_history(cut).ok and not check_history(cut, head=head).ok
    assert check_history(h, head=head).ok


def test_backdating_and_disorder_are_problems_even_with_valid_hashes():
    back = history((content(), "active", "2026-11-01T00:00:00.000000Z", T1, ""))
    assert "effective_before_written" in {p["problem"] for p in check_history(back).problems}
    order = history((content(100), "active", T3, T1, ""), (content(250), "active", T3, T2, ""))
    assert "effective_not_after_previous" in {p["problem"] for p in check_history(order).problems}
    clock = history((content(100), "active", T2, T2, ""), (content(250), "active", T4, T1, ""))
    assert "written_before_previous" in {p["problem"] for p in check_history(clock).problems}
    retired = history((content(100), "active", T1, T1, ""), (content(999), "retired", T2, T2, ""))
    assert "retired_changes_content" in {p["problem"] for p in check_history(retired).problems}
    with pytest.raises(PolicyError):
        in_force(back, T1)


def test_cli_verifies_a_history_file(tmp_path, capsys):
    f = tmp_path / "policy.json"
    h = three()
    f.write_text(json.dumps(h))
    assert main(["policy", "verify", str(f)]) == 0
    assert "3 versions" in capsys.readouterr().out
    assert main(["policy", "verify", str(f), "--at", "2026-12-15T00:00:00Z", "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] and out["in_force"]["version"] == 2 and out["head"] == h["versions"][-1]["hash"]
    assert main(["policy", "verify", str(f), "--head", "sha256:" + "0" * 64]) == 1
    h["versions"][0]["content"] = content(5000)
    f.write_text(json.dumps(h))
    assert main(["policy", "verify", str(f)]) == 1
    f.write_text("{")
    assert main(["policy", "verify", str(f)]) == 2


# ---------------------------------------------------------------------------- timestamps (anchors)

def _anchored(doc, versions, clock, extra=()):
    """One anchor over the given versions of ``doc`` plus unrelated leaves, from a stand-in authority."""
    import datetime as dt

    from kizari.anchor import TSA, Leaf, create_anchor, proof_for
    from kizari.policy import ANCHOR_KIND, anchor_subject
    from kizari_fake_tsa import FakeTSA

    _anchored.n = getattr(_anchored, "n", 0) + 1   # each authority has its own name and root
    tsa = FakeTSA(f"Policy Test TSA {_anchored.n}", clock=dt.datetime.fromisoformat(clock))
    subject = anchor_subject(doc["tenant_id"], doc["policy_id"])
    leaves = [Leaf("run_other", 3, "sha256:" + "ab" * 32)]
    leaves += [Leaf(subject, n, doc["versions"][n - 1]["hash"], ANCHOR_KIND) for n in versions] + list(extra)
    a = create_anchor(leaves, tsas=[TSA("fake", "http://fake")], transport=tsa.transport, roots=[tsa.root])
    return {"format": "kizari-anchor/0.1", "anchor": a.record,
            "proofs": [proof_for(a.leaves, i) for i, lf in enumerate(a.leaves)
                       if lf.kind == ANCHOR_KIND and lf.run_id == subject]}, tsa.root


def test_an_anchor_shows_by_when_each_version_existed():
    doc = three()
    first, root1 = _anchored(doc, [1], "2026-12-01T10:00:00+00:00")
    last, root2 = _anchored(doc, [3], "2026-12-20T10:00:00+00:00")
    doc["anchors"] = [first, last]
    res = check_history(doc, roots=[root1, root2])
    assert res.ok, res.problems
    by = {t["version"]: t for t in res.timestamps}
    assert by[1]["existed_by"] == "2026-12-01T10:00:00Z" and by[1]["direct"] and by[1]["labels"] == ["fake"]
    assert len(by[1]["signers"]) == 1 and by[1]["signers"][0]["fingerprint"]
    # Version 2 was replaced before an hourly run saw it: it is covered through version 3, which names its hash.
    assert by[2]["existed_by"] == "2026-12-20T10:00:00Z" and not by[2]["direct"] and by[2]["through_version"] == 3
    assert by[3]["direct"] and by[3]["anchor_id"] == last["anchor"]["anchor_id"]
    assert res.to_json()["timestamps"] == res.timestamps
    # Without anchors nothing is claimed.
    plain = three()
    assert check_history(plain).ok and check_history(plain).timestamps == []


def test_an_anchor_that_does_not_fit_is_a_problem():
    doc = three()
    good, root = _anchored(doc, [3], "2026-12-20T10:00:00+00:00")

    def problems(anchors, roots=(root,), history=None):
        d = copy.deepcopy(history or doc)
        d["anchors"] = anchors
        res = check_history(d, roots=list(roots))
        assert not res.ok and res.timestamps == []
        return [p["problem"] for p in res.problems]

    # A different authority than the ones trusted.
    _, other_root = _anchored(doc, [3], "2026-12-20T10:00:00+00:00")
    assert problems([good], roots=[other_root]) == ["anchor_invalid"]
    # The proof names a hash the history does not have for that version.
    wrong = copy.deepcopy(good)
    wrong["proofs"][0]["head"] = "sha256:" + "00" * 32
    assert problems([wrong]) == ["anchor_mismatch"]
    # The right hash, a path that does not lead to the anchor's root.
    off = copy.deepcopy(good)
    off["proofs"][0]["leaf_index"] = 0 if good["proofs"][0]["leaf_index"] else 1
    assert problems([off]) == ["anchor_not_in_tree"]
    # An anchor for another policy, and something that is not an anchor file.
    other = history((content(100), "active", T1, T1, ""))
    other["policy_id"] = "pol_ffffffffffffffffffff"
    other["versions"][0]["hash"] = version_hash(tenant_id=TENANT, policy_id=other["policy_id"],
                                                **{k: v for k, v in other["versions"][0].items() if k not in ("content", "hash")})
    foreign, froot = _anchored(other, [1], "2026-12-20T10:00:00+00:00")
    assert problems([foreign], roots=[froot]) == ["anchor_not_for_this_policy"]
    assert problems(["nope"]) == ["anchor_malformed"]
    assert problems("nope") == ["anchor_malformed"]
    # A history edited after the anchor: the version hash no longer matches what was timestamped.
    edited = three()
    edited["versions"][2]["note"] = "Rewritten later"
    assert "anchor_mismatch" in problems([good], history=edited) or "version_hash_mismatch" in problems([good], history=edited)
    # A version that says it was written after an authority had already seen its hash.
    early, eroot = _anchored(doc, [3], "2026-12-19T09:00:00+00:00")
    assert problems([early], roots=[eroot]) == ["written_after_timestamp"]


def test_policy_verify_prints_the_timestamps(tmp_path, capsys):
    from cryptography.hazmat.primitives import serialization

    doc = three()
    a, root = _anchored(doc, [3], "2026-12-20T10:00:00+00:00")
    doc["anchors"] = [a]
    f = tmp_path / "history.json"
    f.write_text(json.dumps(doc))
    pem = tmp_path / "root.pem"
    pem.write_bytes(root.public_bytes(serialization.Encoding.PEM))
    assert main(["policy", "verify", str(f), "--tsa-roots", str(pem)]) == 0
    out = capsys.readouterr().out
    assert "version 3: existed by 2026-12-20T10:00:00Z (signed by " in out and "; anchor anc_" in out
    assert "version 1: existed by 2026-12-20T10:00:00Z" in out and "through version 3" in out
    # With the pinned public roots the stand-in authority is not trusted.
    assert main(["policy", "verify", str(f)]) == 1
    assert "anchor_invalid" in capsys.readouterr().out
    plain = tmp_path / "plain.json"
    plain.write_text(json.dumps(three()))
    assert main(["policy", "verify", str(plain)]) == 0
    assert "no timestamp from outside" in capsys.readouterr().out


def test_the_policy_in_force_is_looked_up_with_the_chosen_timestamp_roots(tmp_path, capsys):
    from cryptography.hazmat.primitives import serialization

    doc = three()
    a, root = _anchored(doc, [3], "2026-12-20T10:00:00+00:00")
    _, unrelated = _anchored(three(), [3], "2026-12-20T10:00:00+00:00")
    doc["anchors"] = [a]
    f = tmp_path / "history.json"
    f.write_text(json.dumps(doc))
    pem, other = tmp_path / "root.pem", tmp_path / "other.pem"
    pem.write_bytes(root.public_bytes(serialization.Encoding.PEM))
    other.write_bytes(unrelated.public_bytes(serialization.Encoding.PEM))
    at = doc["versions"][0]["effective_from"]
    want = in_force(three(), at)
    assert want is not None
    # Text and JSON, with the root that signed the anchor.
    assert main(["policy", "verify", str(f), "--tsa-roots", str(pem), "--at", at]) == 0
    assert f"in force at {at}: version {want['version']} ({want['hash']})" in capsys.readouterr().out
    assert main(["policy", "verify", str(f), "--tsa-roots", str(pem), "--at", at, "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] and out["in_force"]["version"] == want["version"] and out["timestamps"]
    # An unrelated root: refused as a failed check (exit 1), in words and as JSON, never a crash.
    assert main(["policy", "verify", str(f), "--tsa-roots", str(other), "--at", at]) == 1
    assert "anchor_invalid" in capsys.readouterr().out
    assert main(["policy", "verify", str(f), "--tsa-roots", str(other), "--at", at, "--json"]) == 1
    out = json.loads(capsys.readouterr().out)
    assert not out["ok"] and out["in_force"] is None
    # In code the same roots go to both.
    assert in_force(doc, at, roots=[root])["version"] == want["version"]
    with pytest.raises(PolicyError):
        in_force(doc, at, roots=[unrelated])
    with pytest.raises(PolicyError):
        in_force(doc, at)                      # the pinned public roots do not know the stand-in


def test_a_run_named_like_a_policy_cannot_stand_in_for_it():
    """A run may be called anything, also exactly what a policy is called in an anchor."""
    import datetime as dt

    from kizari.anchor import TSA, Leaf, check_proof, create_anchor, proof_for
    from kizari.policy import ANCHOR_KIND, anchor_subject
    from kizari_fake_tsa import FakeTSA

    doc = three()
    subject = anchor_subject(TENANT, POLICY)
    head = doc["versions"][2]["hash"]
    tsa = FakeTSA("Collision TSA", clock=dt.datetime(2026, 12, 20, 10, tzinfo=dt.timezone.utc))
    # The same name, number and hash, once as a run and once as a policy version, in one tree.
    a = create_anchor([Leaf(subject, 3, head), Leaf(subject, 3, head, ANCHOR_KIND), Leaf("run_other", 1, "sha256:" + "cd" * 32)],
                      tsas=[TSA("fake", "http://fake")], transport=tsa.transport, roots=[tsa.root])
    assert len({lf.hash() for lf in a.leaves}) == 3
    proofs = [proof_for(a.leaves, i) for i in range(3)]
    as_run = next(p for p in proofs if p.get("run_id") == subject)
    as_policy = next(p for p in proofs if p.get("kind") == ANCHOR_KIND)
    assert "run_id" not in as_policy and "kind" not in as_run
    assert check_proof(as_run, a.record) and check_proof(as_policy, a.record)
    # Only the policy leaf timestamps the policy.
    doc["anchors"] = [{"format": "kizari-anchor/0.1", "anchor": a.record, "proofs": [as_run]}]
    res = check_history(doc, roots=[tsa.root])
    assert [p["problem"] for p in res.problems] == ["anchor_not_for_this_policy"]
    # Nor does relabelling the run's proof help: its place in the tree is a run's.
    forged = {**as_run, "kind": ANCHOR_KIND, "subject": subject}
    forged.pop("run_id")
    doc["anchors"] = [{"format": "kizari-anchor/0.1", "anchor": a.record, "proofs": [forged]}]
    assert [p["problem"] for p in check_history(doc, roots=[tsa.root]).problems] == ["anchor_not_in_tree"]
    assert not check_proof({**as_policy, "run_id": subject}, a.record)
    doc["anchors"] = [{"format": "kizari-anchor/0.1", "anchor": a.record, "proofs": [as_policy]}]
    assert check_history(doc, roots=[tsa.root]).ok


def test_a_token_repeated_under_two_names_is_one_signer(tmp_path, capsys):
    from cryptography.hazmat.primitives import serialization

    doc = three()
    a, root = _anchored(doc, [3], "2026-12-20T10:00:00+00:00")
    stamp = a["anchor"]["timestamps"][0]
    a["anchor"]["timestamps"] = [{**stamp, "tsa": "Example A"}, {**stamp, "tsa": "Example B"}]
    doc["anchors"] = [a]
    res = check_history(doc, roots=[root])
    assert res.ok, res.problems
    t = res.to_json()["timestamps"][2]
    assert len(t["signers"]) == 1 and len(t["signers"][0]["fingerprint"]) == 64
    assert t["labels"] == ["Example A", "Example B"] and "authorities" not in t
    f, pem = tmp_path / "history.json", tmp_path / "root.pem"
    f.write_text(json.dumps(doc))
    pem.write_bytes(root.public_bytes(serialization.Encoding.PEM))
    assert main(["policy", "verify", str(f), "--tsa-roots", str(pem)]) == 0
    line = next(ln for ln in capsys.readouterr().out.splitlines() if ln.startswith("version 3:"))
    assert line.count(t["signers"][0]["name"]) == 1 and "Example" not in line
    assert main(["policy", "verify", str(f), "--tsa-roots", str(pem), "--json"]) == 0
    assert len(json.loads(capsys.readouterr().out)["timestamps"][2]["signers"]) == 1
