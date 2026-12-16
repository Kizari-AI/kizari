"""A sealed policy citation: which version of a policy was in force when a recorded event happened."""

from __future__ import annotations

import datetime as dt
import io
import json
import zipfile

import pytest

from kizari import LocalSigner, RunWriter
from kizari.bundle import BundleError, BundleRun, KeyInfo, bundle_bytes, verify_bundle
from kizari.canonical import canonical_bytes, sha256_hex
from kizari.cli import main as cli_main
from kizari.policy import CITATION_RULE_VERSION, HISTORY_FORMAT, build_content, content_hash, version_hash
from kizari.sealed import EXHIBIT_KIND_POLICY, KIND_POLICY, Exhibit, FindingSpec

SIGNER = LocalSigner.from_seed(bytes(range(32)))
TENANT, POLICY, AUTHOR = "tn_acme", "pol_0a1b2c3d4e5f6a7b8c9d", "user:6f1c2f0e-1111-4222-8333-444455556666"
XID = "policy-history.one"


def make_run():
    w = RunWriter(actor="agent:bot@1", signer=SIGNER)
    w.append("run.start", {"agent_id": "bot", "agent_version": "1", "source": "sdk"})
    c = w.append("tool.call", {"tool": "issue_refund", "args": {"amount_usd": 180}})
    w.append("tool.result", {"tool": "issue_refund", "result": {"ok": True}}, parent_id=c["event_id"])
    w.append("run.end", {"outcome": "completed"})
    return w


def stamp(t: dt.datetime) -> str:
    return t.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def content(limit):
    return build_content(title=f"Refund limit {limit}", text=f"Refunds above {limit} USD need a manager's approval.")


def history(*steps):
    """steps: (content, state, effective_from, created_at)."""
    versions, prev = [], ""
    for n, (body, state, eff, made) in enumerate(steps, start=1):
        v = {"version": n, "prev_hash": prev, "content": body, "content_hash": content_hash(body), "state": state,
             "effective_from": stamp(eff), "created_at": stamp(made), "author": AUTHOR, "note": ""}
        v["hash"] = version_hash(tenant_id=TENANT, policy_id=POLICY, **{k: v[k] for k in v if k != "content"})
        prev = v["hash"]
        versions.append(v)
    return {"format": HISTORY_FORMAT, "tenant_id": TENANT, "policy_id": POLICY, "versions": versions}


def at(w, seq=1) -> dt.datetime:
    return dt.datetime.fromisoformat(w.events[seq]["ts"].replace("Z", "+00:00"))


def day(n):
    return dt.timedelta(days=n)


def bundle(w, doc, *, seq=1, raw=None, inp=None, findings=None):
    run = BundleRun(events=w.events, blobs=dict(w.blobs))
    raw = canonical_bytes(doc) if raw is None else raw
    specs = findings or [FindingSpec("policy-at-refund", KIND_POLICY,
                                     inp or {"run_id": w.run_id, "event_seq": seq, "exhibit": XID})]
    return bundle_bytes([run], keys=[KeyInfo(SIGNER.public_key)], findings=specs,
                        exhibits=[Exhibit(XID, raw, kind=EXHIBIT_KIND_POLICY)])[0]


def sealed(data):
    z = zipfile.ZipFile(io.BytesIO(data))
    return json.loads(z.read("manifest.json")), json.loads(z.read("findings/policy-at-refund.json"))


def test_the_version_in_force_at_the_event_is_sealed_and_recomputed():
    w = make_run()
    t = at(w)
    doc = history((content(100), "active", t - day(30), t - day(30)),
                  (content(250), "active", t - day(2), t - day(9)),
                  (content(500), "active", t + day(3), t - day(1)))      # written before, takes effect after
    data = bundle(w, doc)
    manifest, f = sealed(data)
    r = f["result"]
    assert f["rule_version"] == CITATION_RULE_VERSION == r["rule_version"]
    assert r["status"] == "in_force" and r["version"]["version"] == 2
    assert r["version"]["hash"] == doc["versions"][1]["hash"] and r["version"]["title"] == "Refund limit 250"
    assert r["policy"] == {"tenant_id": TENANT, "policy_id": POLICY, "versions": 3, "head": doc["versions"][2]["hash"]}
    assert r["event"] == {"seq": 1, "event_id": w.events[1]["event_id"], "type": "tool.call",
                          "time": w.events[1]["ts"], "time_source": "recorder"}
    assert r["evidence"] == "signed" and r["anchors"] == "not_checked"
    entry = manifest["findings"][0]
    assert (entry["kind"], entry["status"], entry["exhibits"], entry["run_id"]) == ("policy", "in_force", [XID], w.run_id)
    assert manifest["exhibits"][0]["kind"] == "policy-history"
    res = verify_bundle(io.BytesIO(data))
    assert res.ok, res.as_dict()
    assert [(c.finding_id, c.status, c.ok) for c in res.findings] == [("policy-at-refund", "in_force", True)]


def test_before_the_first_version_and_after_retirement():
    w = make_run()
    t = at(w)
    early = history((content(100), "active", t + day(1), t - day(1)))
    _, f = sealed(bundle(w, early))
    assert f["result"]["status"] == "not_yet_in_force" and f["result"]["version"] is None
    gone = history((content(100), "active", t - day(30), t - day(30)),
                   (content(100), "retired", t - day(1), t - day(2)))
    data = bundle(w, gone)
    _, f = sealed(data)
    assert f["result"]["status"] == "retired" and f["result"]["version"]["version"] == 2
    assert f["result"]["version"]["state"] == "retired"
    assert verify_bundle(io.BytesIO(data)).ok


def test_a_version_that_takes_effect_at_the_very_time_of_the_event_counts():
    w = make_run()
    t = at(w)
    doc = history((content(100), "active", t, t - day(1)))
    assert sealed(bundle(w, doc))[1]["result"]["status"] == "in_force"
    doc = history((content(100), "active", t + dt.timedelta(microseconds=1000), t - day(1)))
    assert sealed(bundle(w, doc))[1]["result"]["status"] == "not_yet_in_force"


def test_a_history_that_does_not_check_out_is_not_sealed():
    w = make_run()
    t = at(w)
    doc = history((content(100), "active", t - day(3), t - day(3)), (content(250), "active", t - day(1), t - day(2)))
    doc["versions"][0]["content"] = content(999)                     # text changed after it was written
    with pytest.raises(BundleError, match="does not check out"):
        bundle(w, doc)
    backdated = history((content(100), "active", t - day(3), t - day(1)))   # takes effect before it was written
    with pytest.raises(BundleError, match="effective_before_written"):
        bundle(w, backdated)
    good = history((content(100), "active", t - day(3), t - day(3)))
    twice = canonical_bytes(good)[:-1] + b',"policy_id":"pol_other"}'  # a repeated key: two readers, two policies
    with pytest.raises(BundleError, match="cannot be read one way"):
        bundle(w, good, raw=twice)
    with pytest.raises(BundleError, match="not a policy history"):
        bundle(w, good, raw=b'{"export": {}}')


@pytest.mark.parametrize("change, message", [
    (lambda i: i.update(event_seq=99), "has no event 99"),
    (lambda i: i.update(event_seq=True), "event_seq"),
    (lambda i: i.update(event_seq="1"), "event_seq"),
    (lambda i: i.update(exhibit="missing"), "not an exhibit of this bundle"),
    (lambda i: i.update(run_id="run_other"), "not in this bundle"),
    (lambda i: i.update(path="/etc/passwd"), "unexpected input fields"),
])
def test_bad_inputs_are_refused(change, message):
    w = make_run()
    t = at(w)
    inp = {"run_id": w.run_id, "event_seq": 1, "exhibit": XID}
    change(inp)
    with pytest.raises(BundleError, match=message):
        bundle(w, history((content(100), "active", t - day(3), t - day(3))), inp=inp)


def _rewrite(data, edit):
    """Change files and relist their hashes in the manifest, as a forger without the exporter key would."""
    zin = zipfile.ZipFile(io.BytesIO(data))
    files = {n: zin.read(n) for n in zin.namelist()}
    edit(files)
    m = json.loads(files["manifest.json"])
    m["files"] = {path: sha256_hex(files[path]) for path in m["files"]}
    for e in m.get("findings", []):
        e["sha256"] = sha256_hex(files[e["path"]])
    files["manifest.json"] = json.dumps(m).encode()
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        for n, b in files.items():
            z.writestr(n, b)
    return out.getvalue()


def test_a_sealed_citation_changed_afterwards_does_not_recompute():
    w = make_run()
    t = at(w)
    doc = history((content(100), "active", t - day(30), t - day(30)), (content(250), "active", t - day(2), t - day(9)))
    data = bundle(w, doc)

    def other_version(files):
        f = json.loads(files["findings/policy-at-refund.json"])
        v1 = doc["versions"][0]
        f["result"]["version"].update(version=1, hash=v1["hash"], content_hash=v1["content_hash"],
                                      effective_from=v1["effective_from"], created_at=v1["created_at"],
                                      title="Refund limit 100")
        files["findings/policy-at-refund.json"] = canonical_bytes(f)

    res = verify_bundle(io.BytesIO(_rewrite(data, other_version)))
    assert not res.ok and "finding_mismatch" in res.codes()

    def other_status(files):
        m = json.loads(files["manifest.json"])
        m["findings"][0]["status"] = "retired"
        files["manifest.json"] = json.dumps(m).encode()

    res = verify_bundle(io.BytesIO(_rewrite(data, other_status)))
    assert not res.ok and "finding_mismatch" in res.codes()


def test_anchors_in_the_history_are_kept_and_not_part_of_the_verdict():
    """The exhibit keeps the anchor files byte for byte. The finding does not depend on which
    timestamp roots a verifier trusts, so an anchor it could not check changes nothing."""
    w = make_run()
    t = at(w)
    doc = history((content(100), "active", t - day(3), t - day(3)))
    plain = sealed(bundle(w, doc))[1]["result"]
    doc["anchors"] = [{"format": "kizari-anchor/0.1", "anchor": {"anchor_id": "anc_x"}, "proofs": []}]
    data = bundle(w, doc)
    with_anchors = sealed(data)[1]["result"]
    assert with_anchors == plain and with_anchors["anchors"] == "not_checked"
    assert verify_bundle(io.BytesIO(data)).ok
    z = zipfile.ZipFile(io.BytesIO(data))
    assert json.loads(z.read(json.loads(z.read("manifest.json"))["exhibits"][0]["path"]))["anchors"] == doc["anchors"]


def test_a_run_that_does_not_verify_gives_no_citation():
    w = make_run()
    t = at(w)
    doc = history((content(100), "active", t - day(3), t - day(3)))
    run = BundleRun(events=w.events, blobs=dict(w.blobs))
    other = LocalSigner.from_seed(bytes(range(1, 33)))
    with pytest.raises(BundleError):
        bundle_bytes([run], keys=[KeyInfo(other.public_key)], exhibits=[Exhibit(XID, canonical_bytes(doc))],
                     findings=[FindingSpec("policy-at-refund", KIND_POLICY,
                                           {"run_id": w.run_id, "event_seq": 1, "exhibit": XID})])


def test_bundle_cli_seals_a_citation(tmp_path, capsys):
    from kizari.store import save_run

    w = make_run()
    t = at(w)
    run_dir = save_run(tmp_path / "run", w.events, w.blobs)
    key = SIGNER.public_key.to_text()
    (tmp_path / "refund-limit.json").write_bytes(canonical_bytes(
        history((content(100), "active", t - day(3), t - day(3)))))
    cite = tmp_path / "policy-at-refund.json"
    cite.write_text(json.dumps({"history": "refund-limit.json", "run_id": w.run_id, "event_seq": 1}))
    out = tmp_path / "case.zip"
    assert cli_main(["bundle", str(run_dir), "--out", str(out), "--key", str(key), "--no-anchor",
                     "--policy", str(cite)]) == 0, capsys.readouterr()
    res = verify_bundle(out)
    assert res.ok and [(c.finding_id, c.kind, c.status) for c in res.findings] == [("policy-at-refund", "policy", "in_force")]
    assert res.exhibits[0].exhibit_id.startswith("policy-history.")
    # The sealed exhibit is the history file itself, so the policy command checks it as it is.
    z = zipfile.ZipFile(out)
    hist = tmp_path / "from-bundle.json"
    hist.write_bytes(z.read(json.loads(z.read("manifest.json"))["exhibits"][0]["path"]))
    assert cli_main(["policy", "verify", str(hist)]) == 0
    # A run that is not in the bundle is refused before anything is written.
    cite.write_text(json.dumps({"history": "refund-limit.json", "run_id": "run_other", "event_seq": 1}))
    assert cli_main(["bundle", str(run_dir), "--out", str(tmp_path / "x.zip"), "--key", str(key), "--no-anchor",
                     "--policy", str(cite)]) == 1
    assert "not in this bundle" in capsys.readouterr().err


@pytest.mark.parametrize("text, message", [
    ('{"history": "refund-limit.json", "run_id": "RUN", "event_seq": 1, "event_seq": 2}', "repeats a key"),
    ('{"history": "refund-limit.json", "run_id": "RUN", "run_id": "RUN", "event_seq": 1}', "repeats a key"),
    ('{"history": "refund-limit.json", "run_id": "RUN", "event_seq": 1, "policy_id": "pol_a"}', "unknown field(s) policy_id"),
    ('{"history": "refund-limit.json", "run_id": "RUN", "event_seq": "1"}', "event_seq must be"),
    ('{"history": "refund-limit.json", "run_id": "RUN", "event_seq": true}', "event_seq must be"),
    ('{"history": "refund-limit.json", "run_id": "RUN", "event_seq": 1.0}', "event_seq must be"),
    ('{"history": "refund-limit.json", "run_id": "RUN", "event_seq": -1}', "event_seq must be"),
    ('{"history": "refund-limit.json", "run_id": "RUN"}', "event_seq must be"),
    ('{"history": "refund-limit.json", "run_id": 7, "event_seq": 1}', "run_id must be"),
    ('{"history": "", "run_id": "RUN", "event_seq": 1}', "names the exported history file"),
    ('{"history": "refund-limit.json", "run_id": "RUN", "event_seq": 1, "finding_id": 3}', "finding_id must be"),
    ('["refund-limit.json"]', "JSON object"),
])
def test_bundle_cli_refuses_a_citation_file_that_can_be_read_two_ways(tmp_path, capsys, text, message):
    """One file, one meaning: a key given twice, a field this command does not read, or a value of
    the wrong kind stops the command before a bundle is written."""
    from kizari.store import save_run

    w = make_run()
    t = at(w)
    run_dir = save_run(tmp_path / "run", w.events, w.blobs)
    (tmp_path / "refund-limit.json").write_bytes(canonical_bytes(
        history((content(100), "active", t - day(3), t - day(3)))))
    cite = tmp_path / "policy-at-refund.json"
    cite.write_text(text.replace("RUN", w.run_id))
    out = tmp_path / "case.zip"
    assert cli_main(["bundle", str(run_dir), "--out", str(out), "--key", SIGNER.public_key.to_text(), "--no-anchor",
                     "--policy", str(cite)]) == 1
    assert message in capsys.readouterr().err
    assert not out.exists()
