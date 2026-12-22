"""A sealed grant finding: each call of a run checked against the standing grant it cites (authority/0.2)."""

from __future__ import annotations

import io
import json
import zipfile

import pytest

from kizari import LocalSigner, RunWriter
from kizari.bundle import BundleError, BundleRun, KeyInfo, bundle_bytes, verify_bundle
from kizari.canonical import canonical_bytes
from kizari.grant import build_grant, history_doc, revoke, sign_version
from kizari.sealed import EXHIBIT_KIND_GRANT, KIND_GRANT, Exhibit, FindingSpec

RUN_KEY = LocalSigner.from_seed(bytes([11]) * 32)
ISSUER = {"org": "acme", "principal": "maria@acme.example", "kind": "human", "identity": "workbench"}
LIMITS = {"currency": "USD", "per_use_minor": 50000, "total_minor": 80000, "max_uses": 3}


def grant(gid="g1", **kw):
    return build_grant(grant_id=gid, issuer=ISSUER, agent="refund-bot", tools=("issue_refund",),
                       valid_from="2027-01-01T09:00:00Z", expires_at="2027-03-31T00:00:00Z",
                       written_at="2027-01-01T09:00:00Z", **kw)


def run(*calls):
    """calls: (ts, grant_id, amount_minor)."""
    w = RunWriter(actor="agent:refund-bot", signer=RUN_KEY)
    w.append("run.start", {"agent_id": "refund-bot"}, ts="2027-01-01T00:00:00Z")
    for ts, gid, amount in calls:
        ev = w.append("tool.call", {"tool": "issue_refund", "args": {}}, ts=ts)
        if gid:
            w.append("authority.use", {"grant_id": gid, "amount_minor": amount, "currency": "USD"},
                     parent_id=ev["event_id"], ts=ts)
    w.append("run.end", {"outcome": "completed"}, ts="2027-12-31T00:00:00Z")
    return w


def make(w, histories, *, prior=None, inp=None, raw=None):
    exhibits = [Exhibit(f"grant-history.{i}", raw if raw is not None else canonical_bytes(h), kind=EXHIBIT_KIND_GRANT)
                for i, h in enumerate(histories)]
    spec_inp = inp or {"run_id": w.run_id, "exhibits": [x.exhibit_id for x in exhibits]}
    if prior is not None:
        spec_inp["prior_uses"] = prior
    data = bundle_bytes([BundleRun(events=w.events, blobs=dict(w.blobs))], keys=[KeyInfo(RUN_KEY.public_key)],
                        findings=[FindingSpec("grants", KIND_GRANT, spec_inp)], exhibits=exhibits)[0]
    z = zipfile.ZipFile(io.BytesIO(data))
    return data, json.loads(z.read("manifest.json")), json.loads(z.read("findings/grants.json"))


def test_calls_are_checked_against_the_sealed_history_and_the_terms_are_kept(tmp_path):
    g = grant(limits=LIMITS)
    w = run(("2027-01-05T10:00:00Z", "g1", 40000), ("2027-01-06T10:00:00Z", "g1", 60000))
    data, manifest, doc = make(w, [history_doc([g], tenant_id="tn_acme")])
    r = doc["result"]
    assert doc["kind"] == KIND_GRANT and doc["rule_version"] == "authority/0.2"
    assert [c["status"] for c in r["checks"]] == ["authorized", "not_authorized"]
    assert any(x.startswith("over_limit_per_use") for x in r["checks"][1]["reasons"])
    [entry] = manifest["findings"]
    assert entry["status"] == "not_authorized" and entry["exhibits"] == ["grant-history.0"]
    terms = r["grants"][0]["terms"]
    assert terms["exhibit"] == "grant-history.0" and terms["tenant_id"] == "tn_acme"
    v = terms["versions"][0]
    assert v["issuer"]["principal"] == "maria@acme.example" and v["grantee"]["agent"] == "refund-bot"
    assert v["limits"]["total_minor"] == 80000 and v["expires_at"].startswith("2027-03-31T00:00:00")
    assert r["limits_counted_over"] == "this run only" and r["anchors"] == "not_checked"
    assert (v["issuer_verified"], v["issuer_signature"]) == (False, "none")
    assert r["issuer_identity"].startswith("as named in the exhibits")
    p = tmp_path / "case.zip"
    p.write_bytes(data)
    rep = verify_bundle(str(p))
    assert rep.ok, rep.problems


def test_a_grant_whose_issuer_is_known_by_a_key_stays_unknown_even_when_signed():
    # A sealed finding trusts no issuer key: a key in the bundle would vouch for itself. A version whose
    # identity rests on a key is therefore never treated as verified, signed or not, and the calls relying on
    # it are unknown, as `kizari grant check` without --issuer-key decides. `kizari grant verify --issuer-key`
    # on the exhibit file checks the signature.
    issuer_key = LocalSigner.from_seed(bytes([9]) * 32)
    keyed = {**ISSUER, "identity": "key"}
    signed = sign_version(build_grant(grant_id="g1", issuer=keyed, agent="refund-bot", tools=("issue_refund",),
                                      valid_from="2027-01-01T09:00:00Z", expires_at="2027-03-31T00:00:00Z",
                                      written_at="2027-01-01T09:00:00Z"), issuer_key)
    w = run(("2027-01-05T10:00:00Z", "g1", 100))
    data, manifest, doc = make(w, [history_doc([signed])])
    [c] = doc["result"]["checks"]
    assert c["status"] == "unknown"
    assert any("signature_unknown_key" in x for x in c["reasons"]), c["reasons"]
    v = doc["result"]["grants"][0]["terms"]["versions"][0]
    assert (v["issuer"]["identity"], v["issuer_verified"], v["issuer_signature"]) == ("key", False,
                                                                                      "present_not_checked")
    assert verify_bundle(io.BytesIO(data)).ok


def test_a_revocation_in_the_history_ends_authority_from_its_time():
    g = grant()
    w = run(("2027-01-05T10:00:00Z", "g1", 100), ("2027-02-05T10:00:00Z", "g1", 100))
    _, _, doc = make(w, [history_doc([g, revoke(g, written_at="2027-02-01T00:00:00Z", note="ended early")])])
    checks = doc["result"]["checks"]
    assert [c["status"] for c in checks] == ["authorized", "not_authorized"]
    assert any("revoked" in x for x in checks[1]["reasons"])
    assert [v["state"] for v in doc["result"]["grants"][0]["terms"]["versions"]] == ["active", "revoked"]


def test_prior_uses_from_the_store_count_against_the_total_and_are_said_to_be_stated():
    g = grant(limits=LIMITS)
    w = run(("2027-01-09T10:00:00Z", "g1", 30000))
    prior = [{"grant_id": "g1", "run_id": "run_other", "seq": 1, "ts": "2027-01-05T10:00:00Z", "amount_minor": 45000,
              "currency": "USD", "money_limited": True},
             {"grant_id": "g1", "run_id": "run_other", "seq": 3, "ts": "2027-01-06T10:00:00Z", "amount_minor": 10000,
              "currency": "USD", "money_limited": True}]
    _, _, alone = make(w, [history_doc([g])])
    assert alone["result"]["checks"][0]["status"] == "authorized"
    _, _, doc = make(w, [history_doc([g])], prior=prior)
    r = doc["result"]
    assert r["checks"][0]["status"] == "not_authorized"
    assert r["prior_uses"] == {"count": 2, "source": "stated by the store that counted them"}
    assert r["limits_counted_over"] == "this run and the prior uses given"


def test_uses_of_the_run_itself_cannot_be_given_as_prior_uses():
    w = run(("2027-01-09T10:00:00Z", "g1", 100))
    prior = [{"grant_id": "g1", "run_id": w.run_id, "seq": 1, "ts": "2027-01-05T10:00:00Z", "amount_minor": 1,
              "currency": "USD", "money_limited": True}]
    with pytest.raises(BundleError, match="must not include uses of run"):
        make(w, [history_doc([grant()])], prior=prior)


def test_a_tampered_history_is_refused_and_a_tampered_sealed_result_fails_verification(tmp_path):
    g = grant()
    h = history_doc([g, revoke(g, written_at="2027-02-01T00:00:00Z")])
    h["versions"][0]["note"] = "changed after the fact"     # the next version's prev no longer matches
    w = run(("2027-01-05T10:00:00Z", "g1", 100))
    with pytest.raises(BundleError, match="does not check out"):
        make(w, [h])
    data, _, _ = make(w, [history_doc([g])])
    # Rewrite the sealed finding to say the call was authorized differently: the verifier recomputes it.
    src = zipfile.ZipFile(io.BytesIO(data))
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as dst:
        for name in src.namelist():
            body = src.read(name)
            if name == "findings/grants.json":
                d = json.loads(body)
                d["result"]["checks"][0]["status"] = "not_authorized"
                body = canonical_bytes(d)
            dst.writestr(name, body)
    p = tmp_path / "tampered.zip"
    p.write_bytes(out.getvalue())
    assert not verify_bundle(str(p)).ok


def test_input_must_name_histories_that_are_exhibits():
    w = run(("2027-01-05T10:00:00Z", "g1", 100))
    with pytest.raises(BundleError, match="exhibits must list"):
        make(w, [history_doc([grant()])], inp={"run_id": w.run_id, "exhibits": []})
    with pytest.raises(BundleError, match="not an exhibit of this bundle"):
        make(w, [history_doc([grant()])], inp={"run_id": w.run_id, "exhibits": ["nope"]})
    with pytest.raises(BundleError, match="unexpected input fields"):
        make(w, [history_doc([grant()])], inp={"run_id": w.run_id, "exhibits": ["grant-history.0"], "spec": {}})


def test_bundle_cli_seals_a_grant_check_for_each_run_that_cites_a_grant(tmp_path, capsys):
    from kizari.cli import main as cli_main
    from kizari.store import save_run

    citing = run(("2027-01-05T10:00:00Z", "g1", 100))
    plain = run(("2027-01-05T11:00:00Z", None, None))
    dirs = [save_run(tmp_path / "a", citing.events, citing.blobs), save_run(tmp_path / "b", plain.events, plain.blobs)]
    hist = tmp_path / "g1.json"
    hist.write_bytes(canonical_bytes(history_doc([grant()])))
    out = tmp_path / "case.zip"
    key = RUN_KEY.public_key.to_text()
    assert cli_main(["bundle", *map(str, dirs), "--out", str(out), "--key", key, "--no-anchor",
                     "--grants", str(hist), "--grants", str(hist)]) == 0, capsys.readouterr()
    res = verify_bundle(out)
    assert res.ok and [(c.finding_id, c.kind, c.status) for c in res.findings] == \
        [(f"grants.{citing.run_id}", "grant", "authorized")]
    assert cli_main(["bundle", str(dirs[1]), "--out", str(tmp_path / "x.zip"), "--key", key, "--no-anchor",
                     "--grants", str(hist)]) == 1
    assert "no bundled run has a call that cites a grant" in capsys.readouterr().err
