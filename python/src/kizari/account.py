"""Hosted Kizari account: API key, ingest address, and uploading runs.

Recording locally and verifying evidence never need an account. Sending runs
to the hosted evidence store does: an organisation owner makes an API key in
the Workbench, then

    kizari login --url https://<ingest address>

reads the key from a hidden prompt (or stdin), checks it with the server, and
saves it to ``~/.config/kizari/credentials.json`` with mode 0600. The
environment wins over the file: ``KIZARI_API_KEY`` and ``KIZARI_INGEST_URL``.
"""

from __future__ import annotations

import base64
import json
import os
import stat
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ._version import __version__

USER_AGENT = f"kizari/{__version__}"
PUSH_BATCH_EVENTS = 500


class AccountError(RuntimeError):
    pass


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
        detail = e.read()[:500].decode("utf-8", "replace")
        if e.code == 401:
            raise AccountError("the server did not accept this API key (wrong, revoked, or for another"
                               " Kizari deployment)") from None
        raise AccountError(f"{method} {url} returned {e.code}: {detail}") from None
    except urllib.error.URLError as e:
        raise AccountError(f"cannot reach {url}: {e.reason}") from None


def whoami(creds: Credentials) -> dict:
    return _request("GET", creds.url + "/v1/whoami", creds.api_key)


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
    blobs = DirBlobs(events_file.parent / "blobs")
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
        result = _request("POST", creds.url + "/v1/events", creds.api_key, body, timeout=120.0) or {}
        sent += len(chunk)
    return {"run_id": events[0]["run_id"], "events": sent, **({"server": result} if result else {})}


def read_key_interactively(stdin: bool) -> str:
    if stdin:
        key = sys.stdin.readline().strip()
    else:
        import getpass

        key = getpass.getpass("Kizari API key (from the Workbench, input hidden): ").strip()
    if not key.startswith("kz_"):
        raise AccountError("that does not look like a Kizari API key (they start with kz_)")
    return key
