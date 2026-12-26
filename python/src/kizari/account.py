"""Hosted Kizari account: API key, ingest address, and uploading runs.

Recording locally and verifying evidence never need an account. Sending runs
to the hosted evidence store does: an organisation owner makes an API key in
the Workbench, then

    kizari login --paste --url https://<ingest address>

reads the key from a hidden prompt (or stdin), checks it with the server, and
saves it to ``~/.config/kizari/credentials.json`` with mode 0600. The
environment wins over the file: ``KIZARI_API_KEY`` and ``KIZARI_INGEST_URL``.

Plain ``kizari login`` does the same through the browser. The key is made
here and never leaves this machine: the Workbench is given its sha256 and its
display prefix, a signed-in owner or admin approves it for one organisation,
and this process waits until the server accepts the key.
"""

from __future__ import annotations

import base64
import hashlib
import http.client
import json
import os
import secrets
import stat
import sys
import time
import urllib.parse
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ._version import __version__

USER_AGENT = f"kizari/{__version__}"
PUSH_BATCH_EVENTS = 500
DEFAULT_INGEST_URL = "https://api.kizari.us"
DEFAULT_APP_URL = "https://app.kizari.us"
LOGIN_POLL_SECONDS = 2.0
LOGIN_TIMEOUT_SECONDS = 600.0


class AccountError(RuntimeError):
    """``status`` and ``code`` are the server's answer, when there was one. ``stored`` is how many
    events of a run the server had taken when a later batch of it failed."""

    stored = 0

    def __init__(self, message: str, *, status: int | None = None, code: str | None = None):
        super().__init__(message)
        self.status, self.code = status, code


@dataclass(frozen=True)
class Credentials:
    url: str
    api_key: str
    source: str  # "env", "file" or "mixed"

    def masked(self) -> str:
        return self.api_key[:11] + "…" if len(self.api_key) > 11 else "…"


def config_dir() -> Path:
    base = os.environ.get("KIZARI_CONFIG_DIR")
    if base:
        return Path(base)
    xdg = os.environ.get("XDG_CONFIG_HOME")
    return (Path(xdg) if xdg else Path.home() / ".config") / "kizari"


def credentials_path() -> Path:
    return config_dir() / "credentials.json"


def _read_file() -> dict[str, str]:
    p = credentials_path()
    if not p.is_file():
        return {}
    try:
        data = json.loads(p.read_text())
    except (OSError, ValueError) as e:
        raise AccountError(f"cannot read {p}: {e}") from e
    return {k: v for k, v in data.items() if isinstance(v, str)} if isinstance(data, dict) else {}


def load_credentials() -> Credentials | None:
    """Return the key and ingest address to use, or None when there is no key."""
    f = _read_file()
    env_key, env_url = os.environ.get("KIZARI_API_KEY"), os.environ.get("KIZARI_INGEST_URL")
    key = env_key or f.get("api_key")
    url = env_url or f.get("url")
    if not key:
        return None
    if not url:
        raise AccountError("no ingest address: set KIZARI_INGEST_URL or run `kizari login --url ...`")
    if env_key and env_url:
        source = "env"
    elif not env_key and not env_url:
        source = "file"
    else:
        source = "mixed"
    return Credentials(url=url.rstrip("/"), api_key=key, source=source)


def save_credentials(url: str, api_key: str) -> Path:
    d = config_dir()
    d.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(d, 0o700)
    except OSError:
        pass
    p = credentials_path()
    tmp = p.with_suffix(".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, stat.S_IRUSR | stat.S_IWUSR)
    with os.fdopen(fd, "w") as f:
        json.dump({"url": url.rstrip("/"), "api_key": api_key}, f)
    os.replace(tmp, p)
    return p


def delete_credentials() -> bool:
    p = credentials_path()
    if p.exists():
        p.unlink()
        return True
    return False


class _NotAccepted(AccountError):
    """The server answered 401 for this key."""


def _request(method: str, url: str, api_key: str, body: Any = None, timeout: float = 30.0) -> Any:
    data = json.dumps(body).encode() if body is not None else None
    headers = {"Authorization": f"Bearer {api_key}", "Accept": "application/json", "User-Agent": USER_AGENT}
    if data is not None:
        headers["Content-Type"] = "application/json"
    if not url.startswith(("https://", "http://127.0.0.1", "http://localhost", "http://[::1]")):
        raise AccountError("the ingest address must use https (http only for localhost)")
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 - scheme checked above
            return json.loads(resp.read() or b"null")
    except urllib.error.HTTPError as e:
        raw = e.read()
        detail = raw[:500].decode("utf-8", "replace")
        if e.code == 401:
            raise _NotAccepted("the server did not accept this API key (wrong, revoked, or for another"
                               " Kizari deployment)", status=401) from None
        try:
            code = json.loads(raw).get("error")
        except (ValueError, AttributeError):
            code = None
        raise AccountError(f"{method} {url} returned {e.code}: {detail}", status=e.code,
                           code=code if isinstance(code, str) else None) from None
    except (OSError, http.client.HTTPException) as e:  # URLError, and a connection lost during the answer
        raise AccountError(f"cannot reach {url}: {getattr(e, 'reason', None) or e or type(e).__name__}") from None
    except ValueError:
        raise AccountError(f"{method} {url} did not answer with JSON") from None


def whoami(creds: Credentials) -> dict:
    return _request("GET", creds.url + "/v1/whoami", creds.api_key)


def push_policies(creds: Credentials, source: dict, policies: list[dict], *, retire_missing: bool = False) -> dict:
    """Send an organisation's policy files to POST /v1/policies/sync with a policy key.

    ``source`` is ``{"repo", "commit", "ref"}`` as the CI states them; ``policies`` is a list of
    ``{"path", "content"}``. All or nothing on the server: a refused file writes no version.
    """
    body = {"source": source, "policies": policies, "retire_missing": retire_missing}
    return _request("POST", creds.url + "/v1/policies/sync", creds.api_key, body, timeout=60.0)


def push_groups(creds: Credentials, source: dict, groups: list[dict], *, retire_missing: bool = False) -> dict:
    """Send an organisation's agent group files to POST /v1/groups/sync with a policy key.

    ``groups`` is a list of ``{"path", "content"}``; each file name without ``.json`` is the
    group's short name. All or nothing on the server: a refused file writes no version.
    """
    body = {"source": source, "groups": groups, "retire_missing": retire_missing}
    return _request("POST", creds.url + "/v1/groups/sync", creds.api_key, body, timeout=60.0)


def write_grant(creds: Credentials, action: str, body: dict) -> dict:
    """Issue, amend or revoke a grant of authority with a grant key (POST /v1/authority/grants,
    /amend, /revoke). Ingest builds the version with kizari.grant and keeps it in the registry."""
    path = {"issue": "", "amend": "/amend", "revoke": "/revoke"}[action]
    return _request("POST", creds.url + "/v1/authority/grants" + path, creds.api_key, body)


def push_run(creds: Credentials, run_dir: str | Path) -> dict:
    """Upload a recorded run directory (events.jsonl plus blobs/) to the hosted store.

    Batches keep chain order; the server is idempotent on event ids, so a
    push that stopped half way can simply be repeated.
    """
    from .store import DirBlobs, read_events

    d = Path(run_dir)
    events_file = d / "events.jsonl" if d.is_dir() else d
    if not events_file.is_file():
        raise AccountError(f"{run_dir}: no events.jsonl")
    events = read_events(events_file)
    if not events:
        raise AccountError(f"{run_dir}: no events")
    return push_events(creds, events, DirBlobs(events_file.parent / "blobs"))


def push_events(creds: Credentials, events: list[dict], blobs: Any) -> dict:
    """Upload one run's events and their payloads, in batches (see :func:`push_run`)."""
    sent = 0
    result: dict = {}
    for i in range(0, len(events), PUSH_BATCH_EVENTS):
        chunk = events[i:i + PUSH_BATCH_EVENTS]
        payloads = {}
        for e in chunk:
            h = e["payload_hash"]
            try:
                payloads[h] = blobs[h]
            except KeyError:
                continue  # the server says payload_missing if it does not already have it
        body = {"events": chunk, "blobs": {h: base64.b64encode(b).decode("ascii") for h, b in payloads.items()}}
        try:
            result = _request("POST", creds.url + "/v1/events", creds.api_key, body, timeout=120.0) or {}
        except AccountError as e:
            e.stored = sent
            raise
        sent += len(chunk)
    return {"run_id": events[0]["run_id"], "events": sent, **({"server": result} if result else {})}


def push_inventory(creds: Credentials, inventory: dict) -> dict:
    """Send an agent inventory (:mod:`kizari.inventory`) to the hosted store."""
    return _request("POST", creds.url + "/v1/agents", creds.api_key, {"inventory": inventory}) or {}


SYNC_BATCH = 1000


def push_customers(creds: Credentials, rows: list[dict], *, dry_run: bool = False) -> dict:
    """Send end customer rows (:mod:`kizari.customer_list`) to the hosted store, in batches.

    Each batch is applied on its own, so a refused batch leaves the earlier ones applied; the
    totals say what was done. A dry run writes nothing."""
    total = {"created": 0, "updated": 0, "unchanged": 0, "refused": [], "kept": [], "not_linked": [], "batches": 0}
    for i in range(0, len(rows), SYNC_BATCH):
        out = _request("POST", creds.url + "/v1/customers", creds.api_key,
                       {"customers": rows[i:i + SYNC_BATCH], "dry_run": dry_run, "source": "csv"}) or {}
        for k in ("created", "updated", "unchanged"):
            total[k] += int(out.get(k, 0))
        total["refused"] += out.get("refused", [])
        total["kept"] += out.get("kept", [])
        total["not_linked"] += out.get("not_linked", [])
        total["batches"] += 1
        total["cap"], total["listed"] = out.get("cap"), out.get("listed")
    return total


def read_key_interactively(stdin: bool) -> str:
    if stdin:
        key = sys.stdin.readline().strip()
    else:
        import getpass

        key = getpass.getpass("Kizari API key (from the Workbench, input hidden): ").strip()
    if not key.startswith("kz_"):
        raise AccountError("that does not look like a Kizari API key (they start with kz_)")
    return key


@dataclass(frozen=True)
class LoginRequest:
    """A key made on this machine, and the link that asks the Workbench to accept it."""

    api_key: str   # stays here
    link: str      # carries the key's sha256 and display prefix, never the key
    code: str      # shown here and on the approval page, so the person can compare
    signing_key_id: str | None = None


def login_code(key_hash: str, prefix: str, public_key: str | None = None) -> str:
    """The code shown in the terminal and on the approval page.

    It covers everything the approval makes permanent: the key's hash, its display prefix and
    the agent signing key that is registered with it (empty when there is none). The Workbench
    computes the same value; the shared test vectors are
    in tests/fixtures/cli_login_codes.json.
    """
    material = f"kizari-cli-login/1\n{key_hash}\n{prefix}\n{public_key or ''}"
    d = hashlib.sha256(material.encode()).hexdigest().upper()
    return f"{d[:4]}-{d[4:8]}-{d[8:12]}"


def read_public_key_file(path: str | Path) -> str:
    """The text of a public key file such as the one `kizari keygen` prints."""
    from .crypto import PublicKey

    try:
        text = Path(path).read_text(encoding="ascii").strip()
        return PublicKey.from_text(text).to_text()
    except (OSError, ValueError) as e:
        raise AccountError(f"{path} is not a public key file (expected one line starting with ed25519:,"
                           f" as printed by `kizari keygen`): {e}") from None


def new_login_request(app_url: str, label: str, public_key: str | None = None) -> LoginRequest:
    app_url = app_url.rstrip("/")
    if not app_url.startswith(("https://", "http://127.0.0.1", "http://localhost", "http://[::1]")):
        raise AccountError("the Workbench address must use https (http only for localhost)")
    key = "kz_ing_" + secrets.token_urlsafe(32)
    digest = hashlib.sha256(key.encode()).hexdigest()
    query = {"h": digest, "p": key[:11], "label": " ".join(label.split())[:60] or "kizari login"}
    if public_key:
        query["pk"] = public_key
    key_id = None
    if public_key:
        from .crypto import PublicKey

        key_id = PublicKey.from_text(public_key).key_id
    return LoginRequest(api_key=key, link=f"{app_url}/cli/login?{urllib.parse.urlencode(query)}",
                        code=login_code(digest, key[:11], public_key), signing_key_id=key_id)


def wait_for_approval(url: str, api_key: str, timeout: float = LOGIN_TIMEOUT_SECONDS) -> dict:
    """Ask the server who this key is until it is accepted, or give up."""
    creds = Credentials(url=url.rstrip("/"), api_key=api_key, source="file")
    deadline = time.monotonic() + timeout
    while True:
        try:
            return whoami(creds)
        except _NotAccepted:
            if time.monotonic() >= deadline:
                raise AccountError("the sign-in was not approved in time; nothing was saved."
                                   " Run `kizari login` again") from None
        time.sleep(LOGIN_POLL_SECONDS)
