"""Canonical JSON encoding and hashing.

Every hash and signature in Kizari is computed over canonical bytes:
UTF-8 JSON with sorted keys, no insignificant whitespace, and no NaN or
Infinity. Envelopes contain only strings, integers and nulls, so this
encoding is stable across languages without needing full RFC 8785.
Payloads are hashed as the exact bytes that were stored, so their
encoding only has to be fixed once, at capture time.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

HASH_PREFIX = "sha256:"


def canonical_bytes(obj: Any) -> bytes:
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return HASH_PREFIX + hashlib.sha256(data).hexdigest()


def hash_obj(obj: Any) -> str:
    return sha256_hex(canonical_bytes(obj))
