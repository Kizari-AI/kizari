"""Plain file layout for a run: ``events.jsonl`` plus ``blobs/<hex>``.

This is the working layout used by the demo agent, the importers and
tests. The evidence bundle format (F8) builds on it.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Iterable, Mapping

from .canonical import canonical_bytes


def write_events(path: str | Path, events: Iterable[Mapping[str, Any]]) -> None:
    with open(path, "wb") as f:
        for ev in events:
            f.write(canonical_bytes(dict(ev)) + b"\n")


def read_events(path: str | Path) -> list[dict[str, Any]]:
    out = []
    with open(path, "rb") as f:
        for line in f:
            line = line.strip()
            if line:
                out.append(json.loads(line))
    return out


def write_blobs(directory: str | Path, blobs: Mapping[str, bytes]) -> None:
    d = Path(directory)
    d.mkdir(parents=True, exist_ok=True)
    for h, data in blobs.items():
        (d / h.split(":", 1)[1]).write_bytes(data)


class DirBlobs(Mapping[str, bytes]):
    """Read-only view of a ``blobs/`` directory keyed by ``sha256:<hex>``."""

    def __init__(self, directory: str | Path):
        self.dir = Path(directory)

    def __getitem__(self, key: str) -> bytes:
        if not key.startswith("sha256:"):
            raise KeyError(key)
        p = self.dir / key.split(":", 1)[1]
        if not p.is_file():
            raise KeyError(key)
        return p.read_bytes()

    def __iter__(self):
        return ("sha256:" + p.name for p in self.dir.iterdir() if p.is_file())

    def __len__(self) -> int:
        return sum(1 for _ in self)


def save_run(directory: str | Path, events: list[Mapping[str, Any]], blobs: Mapping[str, bytes]) -> Path:
    d = Path(directory)
    d.mkdir(parents=True, exist_ok=True)
    write_events(d / "events.jsonl", events)
    write_blobs(d / "blobs", {e["payload_hash"]: blobs[e["payload_hash"]] for e in events})
    return d


def load_payload(blobs: Mapping[str, bytes], event: Mapping[str, Any]) -> Any:
    return json.loads(blobs[event["payload_hash"]])
