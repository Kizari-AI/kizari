"""kizari policy push: policy files from a repository to the hosted registry, against a fake server."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from kizari.canonical import canonical_bytes
from kizari.cli import main

KEY = "kz_pol_" + "a" * 43
SHA = "0123456789abcdef0123456789abcdef01234567"


def policy(title="Refund limit", **over):
    doc = {"format": "kizari-policy/1", "title": title, "text": "Refunds above 100 USD need approval.",
           "scope": {"agents": [], "tools": ["issue_refund"]}, "checks": []}
    doc.update(over)
    return doc


class Fake(BaseHTTPRequestHandler):
    bodies: list = []
    answer: tuple = (200, None)

    def log_message(self, *a):
        pass

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))))
        if self.path != "/v1/policies/sync" or self.headers.get("Authorization") != f"Bearer {KEY}":
            self.send_response(401)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        Fake.bodies.append(body)
        status, out = Fake.answer
        out = out or {"policies": [{"path": p["path"], "policy_id": f"pol_{i}", "status": "created", "version": 1}
                                   for i, p in enumerate(body["policies"])],
                      "created": len(body["policies"]), "updated": 0, "unchanged": 0, "retired": 0}
        data = json.dumps(out).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


@pytest.fixture()
def server(monkeypatch, tmp_path):
    Fake.bodies, Fake.answer = [], (200, None)
    httpd = HTTPServer(("127.0.0.1", 0), Fake)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    monkeypatch.setenv("KIZARI_CONFIG_DIR", str(tmp_path / "cfg"))
    monkeypatch.setenv("KIZARI_API_KEY", KEY)
    monkeypatch.setenv("KIZARI_INGEST_URL", f"http://127.0.0.1:{httpd.server_address[1]}")
    for name in ("GITHUB_REPOSITORY", "GITHUB_SHA", "GITHUB_REF"):
        monkeypatch.delenv(name, raising=False)
    yield
    httpd.shutdown()


@pytest.fixture()
def repo(tmp_path, monkeypatch):
    root = tmp_path / "repo"
    (root / "policies" / "payments").mkdir(parents=True)
    # Written with spaces and keys out of order: what is sent is the canonical text.
    (root / "policies" / "refunds.json").write_text(json.dumps(policy(), indent=4))
    (root / "policies" / "payments" / "limits.json").write_text(json.dumps(policy("Payment limits"), indent=1))
    (root / "policies" / "README.md").write_text("not a policy")
    monkeypatch.chdir(root)
    return root


def test_github_actions_environment_names_the_source(server, repo, monkeypatch, capsys):
    monkeypatch.setenv("GITHUB_REPOSITORY", "acme/policies")
    monkeypatch.setenv("GITHUB_SHA", SHA.upper())
    monkeypatch.setenv("GITHUB_REF", "refs/heads/main")
    assert main(["policy", "push", "policies"]) == 0
    sent = Fake.bodies[0]
    assert sent["source"] == {"repo": "acme/policies", "commit": SHA, "ref": "refs/heads/main"}
    assert sent["retire_missing"] is False
    assert [p["path"] for p in sent["policies"]] == ["policies/payments/limits.json", "policies/refunds.json"]
    assert sent["policies"][1]["content"] == canonical_bytes(policy()).decode()
    out = capsys.readouterr().out
    assert "created   policies/refunds.json  pol_1 version 1" in out and "2 created, 0 updated" in out


def test_flags_win_and_retire_missing_is_passed_on(server, repo):
    assert main(["policy", "push", "policies/refunds.json", "--repo", "acme/other", "--commit", SHA, "--ref", "v1",
                 "--retire-missing"]) == 0
    sent = Fake.bodies[0]
    assert sent["source"] == {"repo": "acme/other", "commit": SHA, "ref": "v1"} and sent["retire_missing"] is True
    assert [p["path"] for p in sent["policies"]] == ["policies/refunds.json"]


def test_a_bad_file_stops_the_push_before_anything_is_sent(server, repo, capsys):
    (repo / "policies" / "broken.json").write_text(json.dumps({"format": "kizari-policy/1", "title": "x"}))
    assert main(["policy", "push", "policies", "--repo", "acme/policies", "--commit", SHA]) == 2
    assert "policies/broken.json" in capsys.readouterr().err and Fake.bodies == []


def test_nothing_found_is_never_sent_even_to_retire(server, repo, capsys):
    (repo / "empty").mkdir()
    assert main(["policy", "push", "empty", "--repo", "acme/policies", "--commit", SHA, "--retire-missing"]) == 2
    assert Fake.bodies == []


def test_a_file_outside_the_root_is_refused(server, repo, tmp_path, capsys):
    outside = tmp_path / "elsewhere.json"
    outside.write_text(json.dumps(policy()))
    assert main(["policy", "push", str(outside), "--repo", "acme/policies", "--commit", SHA]) == 2
    assert "outside" in capsys.readouterr().err


def test_source_is_required(server, repo, monkeypatch, capsys):
    monkeypatch.setattr("kizari.cli._git_head", lambda root: None)
    assert main(["policy", "push", "policies", "--repo", "acme/policies"]) == 2
    assert "--commit" in capsys.readouterr().err


def test_dry_run_sends_nothing(server, repo, capsys):
    assert main(["policy", "push", "policies", "--repo", "acme/policies", "--commit", SHA, "--dry-run", "--json"]) == 0
    plan = json.loads(capsys.readouterr().out)
    assert len(plan["policies"]) == 2 and plan["policies"][0]["content_hash"].startswith("sha256:")
    assert Fake.bodies == []


def test_a_refusal_from_the_server_exits_1(server, repo, capsys):
    Fake.answer = (409, {"error": "plan_limit", "message": "policies/refunds.json: three policies in force"})
    assert main(["policy", "push", "policies", "--repo", "acme/policies", "--commit", SHA]) == 1
    assert "plan_limit" in capsys.readouterr().err


def test_an_unreadable_directory_stops_the_push(server, repo, monkeypatch, capsys):
    # os.walk reports a directory it cannot list through onerror; rglob would skip it silently,
    # and --retire-missing would then retire the policies inside it.
    real = __import__("os").scandir

    def scandir(path="."):
        if str(path).endswith("payments"):
            raise PermissionError(13, "Permission denied", str(path))
        return real(path)

    monkeypatch.setattr("os.scandir", scandir)
    assert main(["policy", "push", "policies", "--repo", "acme/policies", "--commit", SHA, "--retire-missing"]) == 2
    err = capsys.readouterr().err
    assert "payments" in err and "nothing was sent" in err and Fake.bodies == []


@pytest.mark.skipif(not hasattr(__import__("os"), "geteuid") or __import__("os").geteuid() == 0,
                    reason="file permissions do not stop root")
def test_an_unreadable_directory_on_disk_stops_the_push(server, repo, capsys):
    sub = repo / "policies" / "payments"
    sub.chmod(0)
    try:
        assert main(["policy", "push", "policies", "--repo", "acme/policies", "--commit", SHA, "--retire-missing"]) == 2
    finally:
        sub.chmod(0o755)
    assert "payments" in capsys.readouterr().err and Fake.bodies == []


def test_a_folder_that_lists_but_cannot_be_searched_stops_the_push(server, repo, monkeypatch, capsys):
    # Mode 0400: the names can be listed, but nothing inside can be looked at. The policy file
    # in it must not drop out of the push (and be retired) next to a readable sibling.
    import os

    real = os.stat

    def stat(path, *a, **kw):
        if "payments" in str(path) and str(path).endswith(".json"):
            raise PermissionError(13, "Permission denied", str(path))
        return real(path, *a, **kw)

    monkeypatch.setattr("os.stat", stat)
    assert main(["policy", "push", "policies", "--repo", "acme/policies", "--commit", SHA, "--retire-missing"]) == 2
    err = capsys.readouterr().err
    assert "limits.json" in err and "nothing was sent" in err and Fake.bodies == []


@pytest.mark.skipif(not hasattr(__import__("os"), "geteuid") or __import__("os").geteuid() == 0,
                    reason="file permissions do not stop root")
def test_a_folder_in_mode_0400_on_disk_stops_the_push(server, repo, capsys):
    sub = repo / "policies" / "payments"
    sub.chmod(0o400)
    try:
        assert main(["policy", "push", "policies", "--repo", "acme/policies", "--commit", SHA, "--retire-missing"]) == 2
    finally:
        sub.chmod(0o755)
    assert Fake.bodies == []


def test_a_dangling_link_that_is_not_a_policy_is_ignored(server, repo):
    (repo / "policies" / "notes.md").symlink_to(repo / "missing.md")
    assert main(["policy", "push", "policies", "--repo", "acme/policies", "--commit", SHA]) == 0
    assert len(Fake.bodies[0]["policies"]) == 2
