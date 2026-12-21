"""kizari grant issue, amend and revoke: an organisation's own system writes grants with a grant key,
against a fake server."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from kizari.cli import main

KEY = "kz_gra_" + "a" * 43


class Fake(BaseHTTPRequestHandler):
    calls: list = []
    answer: tuple = (200, None)

    def log_message(self, *a):
        pass

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))))
        if self.headers.get("Authorization") != f"Bearer {KEY}":
            self.send_response(401)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        Fake.calls.append((self.path, body))
        status, out = Fake.answer
        out = out or {"grant_id": body.get("grant_id", "g_new"), "version": 1, "hash": "sha256:" + "0" * 64,
                      "state": "revoked" if self.path.endswith("/revoke") else "active",
                      "recorded_at": "2026-12-20T10:00:00.000Z"}
        data = json.dumps(out).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


@pytest.fixture()
def server(monkeypatch, tmp_path):
    Fake.calls, Fake.answer = [], (200, None)
    httpd = HTTPServer(("127.0.0.1", 0), Fake)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    monkeypatch.setenv("KIZARI_CONFIG_DIR", str(tmp_path / "cfg"))
    monkeypatch.setenv("KIZARI_API_KEY", KEY)
    monkeypatch.setenv("KIZARI_INGEST_URL", f"http://127.0.0.1:{httpd.server_address[1]}")
    yield
    httpd.shutdown()


def write(tmp_path, name, doc):
    p = tmp_path / name
    p.write_text(json.dumps(doc) if not isinstance(doc, str) else doc)
    return str(p)


TERMS = {"grant_id": "g_refunds", "agent": "refund-bot", "tools": ["issue_refund"], "no_expiry": True,
         "limits": {"currency": "USD", "per_use_minor": 50000}, "evidence": [{"kind": "ticket", "ref": "OPS-118"}]}


def test_issue_sends_the_terms_with_who_approved(server, tmp_path, capsys):
    f = write(tmp_path, "g.json", TERMS)
    assert main(["grant", "issue", f, "--by", "jane@acme.example"]) == 0
    path, body = Fake.calls[0]
    assert path == "/v1/authority/grants"
    assert body == {**TERMS, "issuer": {"principal": "jane@acme.example", "kind": "human"}}
    assert "g_refunds version 1" in capsys.readouterr().out


def test_without_by_the_file_issuer_or_none_is_sent(server, tmp_path):
    f = write(tmp_path, "g.json", {**TERMS, "issuer": {"principal": "ops-bot", "kind": "system"}})
    assert main(["grant", "issue", f]) == 0
    assert Fake.calls[0][1]["issuer"] == {"principal": "ops-bot", "kind": "system"}
    f = write(tmp_path, "h.json", TERMS)
    assert main(["grant", "issue", f]) == 0
    assert "issuer" not in Fake.calls[1][1]


def test_amend_and_revoke(server, tmp_path, capsys):
    f = write(tmp_path, "c.json", {"limits": {"currency": "USD", "per_use_minor": 75000}})
    assert main(["grant", "amend", "g_refunds", f, "--note", "Raised in OPS-130", "--by", "ops-bot",
                 "--by-kind", "system", "--json"]) == 0
    assert Fake.calls[0] == ("/v1/authority/grants/amend", {
        "grant_id": "g_refunds", "changes": {"limits": {"currency": "USD", "per_use_minor": 75000}},
        "note": "Raised in OPS-130", "issuer": {"principal": "ops-bot", "kind": "system"}})
    assert json.loads(capsys.readouterr().out)["grant_id"] == "g_refunds"
    assert main(["grant", "revoke", "g_refunds", "--note", "Agent retired"]) == 0
    assert Fake.calls[1] == ("/v1/authority/grants/revoke", {"grant_id": "g_refunds", "note": "Agent retired"})


@pytest.mark.parametrize("content", ["not json", "[1, 2]", "{}",
                                     # A key given twice would keep only the last: here, no spending limit.
                                     '{"agent": "a", "tools": ["t"], "limits": {"currency": "USD", "per_use_minor": 5000}, "limits": {}}',
                                     '{"limits": {"currency": "USD", "currency": "EUR"}}'])
def test_a_file_that_is_not_terms_stops_before_anything_is_sent(server, tmp_path, capsys, content):
    f = write(tmp_path, "g.json", content)
    assert main(["grant", "issue", f]) == 2
    assert main(["grant", "amend", "g_refunds", f]) == 2
    assert Fake.calls == []
    assert "grant" in capsys.readouterr().err


def test_a_missing_file_stops_before_anything_is_sent(server, tmp_path, capsys):
    assert main(["grant", "issue", str(tmp_path / "nope.json")]) == 2
    assert Fake.calls == []


def test_a_refusal_from_the_server_exits_1(server, tmp_path, capsys):
    Fake.answer = (409, {"error": "plan_limit", "message": "The Free plan keeps 10 grants active."})
    assert main(["grant", "issue", write(tmp_path, "g.json", TERMS)]) == 1
    assert "409" in capsys.readouterr().err


def test_not_logged_in_exits_2(monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("KIZARI_CONFIG_DIR", str(tmp_path / "cfg"))
    monkeypatch.delenv("KIZARI_API_KEY", raising=False)
    monkeypatch.delenv("KIZARI_INGEST_URL", raising=False)
    assert main(["grant", "revoke", "g_refunds"]) == 2
    assert "not logged in" in capsys.readouterr().err
