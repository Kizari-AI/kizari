"""Event envelope, event types and the hash chain writer (schema v0.1)."""

from __future__ import annotations

import datetime as _dt
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Mapping, MutableMapping

from .canonical import canonical_bytes, hash_obj, sha256_hex
from .crypto import Signer
from .ids import new_ulid

SCHEMA_VERSION = "0.1"

EVENT_TYPES: frozenset[str] = frozenset(
    {
        "run.start",
        "run.end",
        "config.snapshot",
        "model.request",
        "model.response",
        "tool.call",
        "tool.result",
        "retrieval.result",
        "memory.read",
        "memory.write",
        "approval.request",
        "approval.decision",
        "authority.grant",
        "authority.use",
        "authority.revoke",
        "nondeterminism",
        "gap",
    }
)
EXTENSION_PREFIX = "x."

ENVELOPE_FIELDS: tuple[str, ...] = (
    "v",
    "event_id",
    "run_id",
    "parent_id",
    "seq",
    "ts",
    "type",
    "actor",
    "payload_hash",
    "payload_ref",
    "prev_hash",
    "key_id",
    "sig",
)

BLOB_SCHEME = "blob://"


def is_known_type(event_type: str) -> bool:
    return event_type in EVENT_TYPES or (
        event_type.startswith(EXTENSION_PREFIX) and len(event_type) > len(EXTENSION_PREFIX)
    )


def genesis_hash(run_id: str) -> str:
    """prev_hash of the first event. Binds the chain to its run_id."""
    return hash_obj({"kizari": "genesis", "run_id": run_id, "v": SCHEMA_VERSION})


def signing_bytes(envelope: Mapping[str, Any]) -> bytes:
    """Bytes that are hashed and signed: the envelope without ``sig``."""
    return canonical_bytes({k: v for k, v in envelope.items() if k != "sig"})


def event_hash(envelope: Mapping[str, Any]) -> str:
    return sha256_hex(signing_bytes(envelope))


def blob_ref(payload_hash: str) -> str:
    return BLOB_SCHEME + payload_hash


def utc_now() -> str:
    now = _dt.datetime.now(_dt.timezone.utc)
    return now.strftime("%Y-%m-%dT%H:%M:%S.") + f"{now.microsecond // 1000:03d}Z"


class MemoryBlobStore(dict):
    """Content-addressed payload store keyed by ``sha256:<hex>``."""

    def put(self, data: bytes) -> str:
        h = sha256_hex(data)
        self.setdefault(h, data)
        return h


@dataclass
class RunWriter:
    """Builds one run's hash chain.

    Each appended event links to the previous one by ``prev_hash`` and,
    when a signer is given, is signed over its canonical bytes. Payloads
    are stored as canonical JSON bytes in ``blobs`` and referenced by hash.
    """

    actor: str
    signer: Signer | None = None
    run_id: str = field(default_factory=new_ulid)
    blobs: MutableMapping[str, bytes] = field(default_factory=MemoryBlobStore)
    clock: Callable[[], str] = utc_now
    id_factory: Callable[[], str] = new_ulid
    events: list[dict[str, Any]] = field(default_factory=list)

    @property
    def head_hash(self) -> str:
        if not self.events:
            return genesis_hash(self.run_id)
        return event_hash(self.events[-1])

    def append(
        self,
        event_type: str,
        payload: Any,
        *,
        actor: str | None = None,
        parent_id: str | None = None,
        ts: str | None = None,
        payload_bytes: bytes | None = None,
    ) -> dict[str, Any]:
        if not is_known_type(event_type):
            raise ValueError(f"unknown event type: {event_type!r}")
        data = payload_bytes if payload_bytes is not None else canonical_bytes(payload)
        p_hash = sha256_hex(data)
        self.blobs.setdefault(p_hash, data)
        envelope: dict[str, Any] = {
            "v": SCHEMA_VERSION,
            "event_id": self.id_factory(),
            "run_id": self.run_id,
            "parent_id": parent_id,
            "seq": len(self.events),
            "ts": ts or self.clock(),
            "type": event_type,
            "actor": actor or self.actor,
            "payload_hash": p_hash,
            "payload_ref": blob_ref(p_hash),
            "prev_hash": self.head_hash,
            "key_id": self.signer.key_id if self.signer else None,
            "sig": None,
        }
        if self.signer is not None:
            envelope["sig"] = self.signer.sign(signing_bytes(envelope))
        self.events.append(envelope)
        return envelope

    def extend(self, items: Iterable[tuple[str, Any]]) -> None:
        for event_type, payload in items:
            self.append(event_type, payload)
