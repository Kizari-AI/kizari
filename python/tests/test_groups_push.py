"""kizari groups push: agent group files from a repository to the hosted registry, against a fake server."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from kizari.canonical import canonical_bytes
from kizari.cli import main

KEY = "kz_pol_" + "a" * 43
SHA = "0123456789abcdef0123456789abcdef01234567"


def group(name="Refunds", agents=("refund-bot",)):
    return {"name": name, "match": {"agents": list(agents)}, "format": "kizari-group/1"}


class Fake(BaseHTTPRequestHandler):
    bodies: list = []

    def log_message(self, *a):
        pass

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))))
        if self.path != "/v1/groups/sync" or self.headers.get("Authorization") != f"Bearer {KEY}":
            self.send_response(401)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        Fake.bodies.append(body)
        out = {"groups": [{"path": g["path"], "slug": g["path"].rsplit("/", 1)[-1][:-5], "status": "created",
                           "version": 1} for g in body["groups"]],
               "created": len(body["groups"]), "updated": 0, "unchanged": 0, "retired": 0}
        data = json.dumps(out).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


@pytest.fixture()
def server(monkeypatch, tmp_path):
    Fake.bodies = []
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
    (root / "groups").mkdir(parents=True)
    (root / "groups" / "refunds.json").write_text(json.dumps(group(), indent=4))
    (root / "groups" / "billing.json").write_text(json.dumps(group("Billing", ["billing-bot"])))
    monkeypatch.chdir(root)
    return root


def test_files_are_sent_canonically_with_their_source(server, repo, capsys):
    rc = main(["groups", "push", "groups", "--repo", "acme/policies", "--commit", SHA, "--ref", "refs/heads/main",
               "--retire-missing"])
    assert rc == 0, capsys.readouterr().err
    [body] = Fake.bodies
    assert body["source"] == {"repo": "acme/policies", "commit": SHA, "ref": "refs/heads/main"}
    assert body["retire_missing"] is True
    sent = {g["path"]: g["content"] for g in body["groups"]}
    assert sent["groups/refunds.json"] == canonical_bytes(group()).decode()
    assert "2 created" in capsys.readouterr().out


def test_dry_run_sends_nothing_and_names_each_group(server, repo, capsys):
    assert main(["groups", "push", "groups", "--repo", "acme/policies", "--commit", SHA, "--dry-run"]) == 0
    assert Fake.bodies == []
    out = capsys.readouterr().out
    assert "would send groups/refunds.json as group refunds" in out and "nothing sent" in out


@pytest.mark.parametrize("name,text", [
    ("Refunds.json", json.dumps(group())),           # not a short name
    ("new.json", json.dumps(group())),               # kept for the Workbench
    ("bad.json", json.dumps({"format": "kizari-group/1"})),
    ("broken.json", "{"),
])
def test_a_bad_file_stops_the_push_before_anything_is_sent(server, repo, capsys, name, text):
    (repo / "groups" / name).write_text(text)
    assert main(["groups", "push", "groups", "--repo", "acme/policies", "--commit", SHA]) == 2
    assert Fake.bodies == []
    assert name in capsys.readouterr().err


def test_two_files_for_one_group_are_refused(server, repo, capsys):
    (repo / "teams").mkdir()
    (repo / "teams" / "refunds.json").write_text(json.dumps(group()))
    assert main(["groups", "push", "groups", "teams", "--repo", "acme/policies", "--commit", SHA]) == 2
    assert "is the group refunds too" in capsys.readouterr().err


def test_no_files_is_never_a_push(server, tmp_path, monkeypatch, capsys):
    (tmp_path / "empty").mkdir()
    monkeypatch.chdir(tmp_path)
    assert main(["groups", "push", "empty", "--repo", "acme/policies", "--commit", SHA, "--retire-missing"]) == 2
    err = capsys.readouterr().err
    assert Fake.bodies == [] and "no .json group files" in err and "retire it on its page in the Workbench" in err
