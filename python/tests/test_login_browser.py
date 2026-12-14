"""`kizari login` in the browser, and the sign-up hint after verify and bundle.

The CLI makes the API key itself and gives the Workbench only its sha256 and
display prefix; the fake ingest here accepts a key once its hash is approved.
"""

from __future__ import annotations

import hashlib
import json
import threading
from pathlib import Path
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

import pytest

from kizari import LocalSigner
from kizari.account import load_credentials, login_code
from kizari.cli import main
from kizari.crypto import PublicKey
from kizari.store import save_run

APP = "http://127.0.0.1:1/app"


class Fake(BaseHTTPRequestHandler):
    approved: set = set()
    seen: list = []

    def log_message(self, *a):
        pass

    def do_GET(self):
        secret = (self.headers.get("Authorization") or "").removeprefix("Bearer ")
        Fake.seen.append(self.path)
        if hashlib.sha256(secret.encode()).hexdigest() not in Fake.approved:
            self.send_response(401)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        data = json.dumps({"tenant_id": "tn_1", "tenant_name": "Acme", "role": "ingest", "label": "laptop"}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


@pytest.fixture()
def server():
    Fake.approved, Fake.seen = set(), []
    httpd = HTTPServer(("127.0.0.1", 0), Fake)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{httpd.server_address[1]}"
    httpd.shutdown()


@pytest.fixture(autouse=True)
def config(tmp_path, monkeypatch):
    monkeypatch.setenv("KIZARI_CONFIG_DIR", str(tmp_path / "cfg"))
    for name in ("KIZARI_API_KEY", "KIZARI_INGEST_URL", "KIZARI_APP_URL", "KIZARI_NO_HINTS", "CI"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr("kizari.account.LOGIN_POLL_SECONDS", 0.01)
    return tmp_path / "cfg"


@pytest.fixture()
def browser(monkeypatch):
    """Stands in for the person: records the link and, by default, approves it."""
    opened: list = []

    def open_(url, *a, **k):
        opened.append(url)
        if browser_approves[0]:
            Fake.approved.add(parse_qs(urlsplit(url).query)["h"][0])
        return True

    browser_approves = [True]
    monkeypatch.setattr("webbrowser.open", open_)
    return opened, browser_approves


def test_browser_login_keeps_the_secret_on_this_machine(server, browser, config, capsys):
    opened, _ = browser
    assert main(["login", "--url", server, "--app-url", APP, "--label", "my laptop"]) == 0
    out = capsys.readouterr()
    saved = json.loads((config / "credentials.json").read_text())
    key = saved["api_key"]
    assert saved["url"] == server and key.startswith("kz_ing_") and len(key) == 7 + 43
    (link,) = opened
    u = urlsplit(link)
    q = parse_qs(u.query)
    assert link.startswith(APP + "/cli/login?")
    assert q == {"h": [hashlib.sha256(key.encode()).hexdigest()], "p": [key[:11]], "label": ["my laptop"]}
    # Only the hash and the display prefix leave the machine; the key is never printed.
    assert key not in link and key not in out.out and key not in out.err
    assert link in out.out and login_code(q["h"][0], key[:11]) in out.out
    assert "logged in to Acme" in out.out
    assert main(["whoami"]) == 0


def test_browser_login_can_register_the_agent_signing_key(server, browser, tmp_path, capsys):
    opened, _ = browser
    pub = LocalSigner().public_key.to_text()
    f = tmp_path / "agent.pub"
    f.write_text(pub + "\n")
    assert main(["login", "--url", server, "--app-url", APP, "--signing-key", str(f)]) == 0
    q = parse_qs(urlsplit(opened[0]).query)
    assert q["pk"] == [pub]
    # The code covers the signing key, and the terminal names the key that will be registered.
    out = capsys.readouterr().out
    assert login_code(q["h"][0], q["p"][0], pub) in out and login_code(q["h"][0], q["p"][0]) not in out
    assert PublicKey.from_text(pub).key_id in out
    # A private seed file is refused before anything is opened or sent.
    seed = tmp_path / "agent.key"
    seed.write_bytes(b"\x01" * 32)
    assert main(["login", "--url", server, "--app-url", APP, "--signing-key", str(seed)]) == 2
    assert "public key" in capsys.readouterr().err and len(opened) == 1


def test_browser_login_that_is_never_approved_saves_nothing(server, browser, config, capsys):
    opened, approves = browser
    approves[0] = False
    assert main(["login", "--url", server, "--app-url", APP, "--timeout", "0.2"]) == 1
    assert "not approved" in capsys.readouterr().err
    assert not (config / "credentials.json").exists() and len(Fake.seen) >= 2


def test_no_browser_prints_the_link_only(server, browser, capsys, monkeypatch):
    opened, _ = browser
    assert main(["login", "--url", server, "--app-url", APP, "--no-browser", "--timeout", "0.1"]) == 1
    assert opened == [] and APP + "/cli/login?" in capsys.readouterr().out


def test_another_ingest_address_needs_its_app_address(server, browser, capsys):
    opened, _ = browser
    assert main(["login", "--url", server]) == 2
    assert "--app-url" in capsys.readouterr().err and opened == []


def test_hint_after_verify_only_for_a_person_who_is_not_logged_in(tmp_path, monkeypatch, capsys, config, run, signer):
    d, key = save_run(tmp_path / "run", run.events, run.blobs), signer.public_key.to_text()
    tty = [True]
    monkeypatch.setattr("kizari.cli._interactive", lambda: tty[0])

    assert main(["verify", str(d), "--key", key]) == 0
    err = capsys.readouterr().err
    assert "kizari login" in err and "KIZARI_NO_HINTS" in err and err.count("\n") == 1

    out = tmp_path / "case.zip"
    assert main(["bundle", str(d), "--no-anchor", "--key", key, "--out", str(out)]) == 0
    assert "kizari login" in capsys.readouterr().err

    # Checking a bundle is what a reviewer of someone else's evidence does: no advert there.
    assert main(["verify", str(out), "--key", key]) == 0
    assert "kizari login" not in capsys.readouterr().err

    # A failed check gets no advert.
    assert main(["verify", str(d), "--key", LocalSigner().public_key.to_text()]) == 1
    assert "kizari login" not in capsys.readouterr().err

    tty[0] = False  # piped output, scripts and CI
    assert main(["verify", str(d), "--key", key]) == 0
    assert "kizari login" not in capsys.readouterr().err

    tty[0] = True
    monkeypatch.setenv("KIZARI_NO_HINTS", "1")
    assert main(["verify", str(d), "--key", key]) == 0
    assert "kizari login" not in capsys.readouterr().err

    monkeypatch.delenv("KIZARI_NO_HINTS")
    config.mkdir(parents=True, exist_ok=True)
    (config / "credentials.json").write_text(json.dumps({"url": "https://x.example", "api_key": "kz_ing_x"}))
    assert main(["verify", str(d), "--key", key]) == 0
    assert "kizari login" not in capsys.readouterr().err
    assert load_credentials() is not None


def test_hint_makes_no_network_call(tmp_path, monkeypatch, capsys, run, signer):
    d, key = save_run(tmp_path / "run", run.events, run.blobs), signer.public_key.to_text()
    monkeypatch.setattr("kizari.cli._interactive", lambda: True)

    def boom(*a, **k):
        raise AssertionError("network call")

    monkeypatch.setattr("urllib.request.urlopen", boom)
    monkeypatch.setattr("socket.create_connection", boom)
    assert main(["verify", str(d), "--key", key]) == 0
    assert "kizari login" in capsys.readouterr().err


def test_code_vectors_shared_with_the_workbench():
    data = json.loads((Path(__file__).parent / "fixtures" / "cli_login_codes.json").read_text())
    for v in data["vectors"]:
        assert login_code(v["hash"], v["prefix"], v["public_key"] or None) == v["code"], v["name"]
    codes = {v["name"]: v["code"] for v in data["vectors"]}
    assert len(set(codes.values())) == len(codes)  # absent, changed key and changed prefix all differ


class _NoRead:
    def readline(self):
        raise AssertionError("stdin was read")

    def isatty(self):
        return False


@pytest.mark.parametrize("argv, needs", [
    # A custom Workbench with the hosted ingest: the new key would go to the wrong deployment.
    (["login", "--app-url", "https://workbench.example.test", "--no-browser", "--timeout", "0"], "--url"),
    # An existing key with no destination: it would be sent to hosted Kizari.
    (["login", "--key-stdin"], "--url"),
    (["login", "--paste"], "--url"),
    (["login", "--url", "https://ingest.example.test", "--no-browser", "--timeout", "0"], "--app-url"),
])
def test_incomplete_destination_sends_nothing_and_reads_nothing(argv, needs, browser, monkeypatch, capsys, config):
    opened, _ = browser
    calls = []
    monkeypatch.setattr("urllib.request.urlopen", lambda *a, **k: calls.append(a) or (_ for _ in ()).throw(AssertionError("request")))
    monkeypatch.setattr("sys.stdin", _NoRead())
    monkeypatch.setattr("getpass.getpass", lambda *a, **k: (_ for _ in ()).throw(AssertionError("prompt")))
    assert main(argv) == 2
    out = capsys.readouterr()
    assert needs in out.err and calls == [] and opened == [] and "/cli/login" not in out.out
    assert not (config / "credentials.json").exists()


def test_env_destinations_must_also_come_as_a_pair(browser, monkeypatch, capsys):
    opened, _ = browser
    monkeypatch.setenv("KIZARI_APP_URL", "https://workbench.example.test")
    assert main(["login", "--no-browser", "--timeout", "0"]) == 2
    assert "--url" in capsys.readouterr().err and opened == []
    # Naming the hosted address explicitly is not a custom deployment.
    monkeypatch.setenv("KIZARI_APP_URL", "https://app.kizari.us/")
    monkeypatch.setattr("kizari.cli._login_wait", lambda url, key, timeout: (_ for _ in ()).throw(SystemExit(url)))
    with pytest.raises(SystemExit, match="^https://api.kizari.us$"):
        main(["login", "--no-browser", "--timeout", "0"])
