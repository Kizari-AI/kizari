"""kizari login / whoami / push / logout and HttpSink credentials, against a fake ingest server."""

from __future__ import annotations

import io
import json
import os
import stat
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from kizari import RunWriter
from kizari.account import AccountError, load_credentials
from kizari.cli import main
from kizari.recorder import HttpSink
from kizari.store import save_run

KEY = "kz_ing_" + "a" * 43


class Fake(BaseHTTPRequestHandler):
    batches: list = []

    def log_message(self, *a):
        pass

    def _ok(self, body):
        data = json.dumps(body).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _authed(self):
        if self.headers.get("Authorization") != f"Bearer {KEY}":
            self.send_response(401)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return False
        return True

    def do_GET(self):
        if self._authed():
            self._ok({"tenant_id": "tn_1", "tenant_name": "Acme", "role": "ingest", "label": "laptop"})

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0))
        body = json.loads(self.rfile.read(n))
        if self._authed():
            Fake.batches.append(body)
            self._ok({"accepted": len(body["events"])})


@pytest.fixture()
def server():
    Fake.batches = []
    httpd = HTTPServer(("127.0.0.1", 0), Fake)
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{httpd.server_address[1]}"
    httpd.shutdown()


@pytest.fixture(autouse=True)
def config(tmp_path, monkeypatch):
    monkeypatch.setenv("KIZARI_CONFIG_DIR", str(tmp_path / "cfg"))
    monkeypatch.delenv("KIZARI_API_KEY", raising=False)
    monkeypatch.delenv("KIZARI_INGEST_URL", raising=False)
    return tmp_path / "cfg"


def login(monkeypatch, url, key=KEY):
    monkeypatch.setattr("sys.stdin", io.StringIO(key + "\n"))
    return main(["login", "--url", url, "--key-stdin"])


def test_login_saves_a_private_file_and_whoami_uses_it(server, monkeypatch, config, capsys):
    assert login(monkeypatch, server) == 0
    assert "logged in to Acme" in capsys.readouterr().out
    f = config / "credentials.json"
    assert json.loads(f.read_text()) == {"url": server, "api_key": KEY}
    if os.name == "posix":
        assert stat.S_IMODE(f.stat().st_mode) == 0o600
    assert main(["whoami"]) == 0
    out = capsys.readouterr().out
    assert "Acme" in out and KEY not in out and KEY[:11] in out


def test_wrong_key_is_not_saved(server, monkeypatch, config, capsys):
    assert login(monkeypatch, server, "kz_ing_" + "b" * 43) == 1
    assert "did not accept" in capsys.readouterr().err
    assert not (config / "credentials.json").exists()


def test_not_a_key(server, monkeypatch, capsys):
    assert login(monkeypatch, server, "sk-ant-something") == 1
    assert "start with kz_" in capsys.readouterr().err


def test_plain_http_only_for_localhost(monkeypatch, capsys):
    assert login(monkeypatch, "http://ingest.example") == 1
    assert "https" in capsys.readouterr().err


def test_env_wins_over_file(server, monkeypatch):
    login(monkeypatch, server)
    monkeypatch.setenv("KIZARI_API_KEY", "kz_ing_env")
    c = load_credentials()
    assert c.api_key == "kz_ing_env" and c.url == server and c.source == "mixed"


def test_env_key_without_url_is_an_error(monkeypatch):
    monkeypatch.setenv("KIZARI_API_KEY", KEY)
    with pytest.raises(AccountError, match="no ingest address"):
        load_credentials()


def test_push_sends_runs_in_batches(server, monkeypatch, tmp_path, capsys):
    login(monkeypatch, server)
    monkeypatch.setattr("kizari.account.PUSH_BATCH_EVENTS", 4)
    w = RunWriter(actor="agent:bot@1")
    for i in range(5):
        w.append("tool.call", {"tool": "t", "args": {"i": i}})
    d = save_run(tmp_path / "run", w.events, w.blobs)
    assert main(["push", str(d)]) == 0
    assert f"pushed {w.run_id} (5 events)" in capsys.readouterr().out
    assert [len(b["events"]) for b in Fake.batches] == [4, 1]
    assert all(set(b["blobs"]) == {e["payload_hash"] for e in b["events"]} for b in Fake.batches)


def test_push_without_login(tmp_path, capsys):
    assert main(["push", str(tmp_path)]) == 1
    assert "not logged in" in capsys.readouterr().err


def test_logout(server, monkeypatch, config):
    login(monkeypatch, server)
    assert main(["logout"]) == 0
    assert not (config / "credentials.json").exists()
    assert load_credentials() is None


def test_http_sink_uses_saved_login(server, monkeypatch):
    login(monkeypatch, server)
    sink = HttpSink()
    assert sink.url == server + "/v1/events" and sink.api_key == KEY
    with pytest.raises(RuntimeError, match="kizari login"):
        main(["logout"])
        HttpSink()
