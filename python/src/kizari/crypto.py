"""Ed25519 signing.

The recorder signs through the ``Signer`` interface so that production
deployments can keep the private key outside the agent process (a
sidecar or a KMS signing call). ``LocalSigner`` holds the key in memory
and is meant for tests, demos and the investigator's own tooling.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass
from typing import Protocol

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from .canonical import sha256_hex

SIG_PREFIX = "ed25519:"


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _unb64(text: str) -> bytes:
    pad = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + pad)


class Signer(Protocol):
    @property
    def key_id(self) -> str: ...

    def sign(self, message: bytes) -> str:
        """Return a signature string of the form ``ed25519:<base64url>``."""
        ...


@dataclass(frozen=True)
class PublicKey:
    raw: bytes

    @property
    def key_id(self) -> str:
        return sha256_hex(self.raw)[: len("sha256:") + 16]

    def to_text(self) -> str:
        return SIG_PREFIX + _b64(self.raw)

    @classmethod
    def from_text(cls, text: str) -> "PublicKey":
        if not text.startswith(SIG_PREFIX):
            raise ValueError("public key must start with 'ed25519:'")
        raw = _unb64(text[len(SIG_PREFIX):])
        if len(raw) != 32:
            raise ValueError("Ed25519 public key must be 32 bytes")
        return cls(raw)

    def verify(self, message: bytes, sig: str) -> bool:
        if not isinstance(sig, str) or not sig.startswith(SIG_PREFIX):
            return False
        try:
            raw_sig = _unb64(sig[len(SIG_PREFIX):])
            Ed25519PublicKey.from_public_bytes(self.raw).verify(raw_sig, message)
            return True
        except (InvalidSignature, ValueError):
            return False


class LocalSigner:
    """In-memory Ed25519 signer. Not for production agent processes."""

    def __init__(self, private_key: Ed25519PrivateKey | None = None):
        self._key = private_key or Ed25519PrivateKey.generate()
        raw = self._key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        self.public_key = PublicKey(raw)

    @classmethod
    def from_seed(cls, seed: bytes) -> "LocalSigner":
        return cls(Ed25519PrivateKey.from_private_bytes(seed))

    @property
    def key_id(self) -> str:
        return self.public_key.key_id

    def sign(self, message: bytes) -> str:
        return SIG_PREFIX + _b64(self._key.sign(message))
