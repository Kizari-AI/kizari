"""Where recorded batches go.

* MemorySink: in-process, for tests and demos
* FileSink: append-only ``<dir>/<run_id>/events.jsonl`` plus ``blobs/``
* HttpSink: batched POST to the Kizari ingest API (F6)

Each sink also takes an agent inventory (``declare``, :mod:`kizari.inventory`):
MemorySink keeps it, FileSink writes ``<dir>/agents/<hash>.json``, HttpSink posts
it to ``{url}/v1/agents``. A custom sink without ``declare`` simply gets none.

Ingest protocol v0 (subject to F6): ``POST {url}/v1/events`` with JSON
``{"events": [...], "blobs": {"sha256:<hex>": "<base64>"}}`` and header
``Authorization: Bearer <api key>``. 2xx means stored. The server rejects
batches whose chain does not continue from the stored head, and is
idempotent on event_id.
"""

from __future__ import annotations

import base64
import json
import threading
import urllib.request
from collections import defaultdict
from pathlib import Path
from typing import Mapping, Protocol

from ..canonical import canonical_bytes


class Sink(Protocol):
    def write(self, events: list[dict], blobs: Mapping[str, bytes]) -> None: ...


class MemorySink:
    def __init__(self) -> None:
        self.runs: dict[str, list[dict]] = defaultdict(list)
        self.blobs: dict[str, bytes] = {}
        self.batches = 0
        self.inventories: list[dict] = []
        self._lock = threading.Lock()

    def declare(self, inventory: dict) -> None:
        with self._lock:
            self.inventories.append(dict(inventory))

    def write(self, events: list[dict], blobs: Mapping[str, bytes]) -> None:
        with self._lock:
            self.batches += 1
            for e in events:
                self.runs[e["run_id"]].append(dict(e))
            self.blobs.update(blobs)


class FileSink:
    def __init__(self, directory: str | Path):
        self.dir = Path(directory)

    def declare(self, inventory: dict) -> None:
        from ..inventory import inventory_hash

        d = self.dir / "agents"
        d.mkdir(parents=True, exist_ok=True)
        (d / (inventory_hash(inventory).split(":", 1)[1] + ".json")).write_bytes(canonical_bytes(inventory) + b"\n")

    def write(self, events: list[dict], blobs: Mapping[str, bytes]) -> None:
        by_run: dict[str, list[dict]] = defaultdict(list)
        for e in events:
            by_run[e["run_id"]].append(e)
        for run_id, evs in by_run.items():
            d = self.dir / run_id
            (d / "blobs").mkdir(parents=True, exist_ok=True)
            for e in evs:
                p = d / "blobs" / e["payload_hash"].split(":", 1)[1]
                if not p.exists():
                    p.write_bytes(blobs[e["payload_hash"]])
            with open(d / "events.jsonl", "ab") as f:
                for e in evs:
                    f.write(canonical_bytes(e) + b"\n")


class HttpSink:
    """POST batches to hosted Kizari.

    With no arguments it uses the key saved by ``kizari login``, or
    ``KIZARI_API_KEY`` and ``KIZARI_INGEST_URL`` from the environment.
    """

    def __init__(self, url: str | None = None, api_key: str | None = None, timeout: float = 10.0):
        if url is None or api_key is None:
            from ..account import load_credentials

            creds = load_credentials()
            if creds is None and api_key is None:
                raise RuntimeError("no Kizari API key: run `kizari login` or set KIZARI_API_KEY")
            url = url or (creds.url if creds else None)
            api_key = api_key or (creds.api_key if creds else None)
            if not url:
                raise RuntimeError("no ingest address: set KIZARI_INGEST_URL or run `kizari login`")
        self.url = url.rstrip("/") + "/v1/events"
        self.agents_url = url.rstrip("/") + "/v1/agents"
        self.api_key = api_key
        self.timeout = timeout

    def write(self, events: list[dict], blobs: Mapping[str, bytes]) -> None:
        body = json.dumps({
            "events": events,
            "blobs": {h: base64.b64encode(b).decode("ascii") for h, b in blobs.items()},
        }).encode()
        req = urllib.request.Request(self.url, data=body, method="POST", headers={
            "Content-Type": "application/json", "Authorization": f"Bearer {self.api_key}"})
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:  # noqa: S310 - fixed scheme from config
            if resp.status // 100 != 2:
                raise RuntimeError(f"ingest returned {resp.status}")

    def declare(self, inventory: dict) -> None:
        req = urllib.request.Request(self.agents_url, data=json.dumps({"inventory": inventory}).encode(), method="POST",
                                     headers={"Content-Type": "application/json", "Authorization": f"Bearer {self.api_key}"})
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:  # noqa: S310 - fixed scheme from config
            if resp.status // 100 != 2:
                raise RuntimeError(f"ingest returned {resp.status}")
