"""Redaction that keeps hashes.

Redaction runs in the agent process, before a payload is queued, so the
redacted value never leaves the process. Each redacted value is replaced
by a marker holding the SHA-256 of the original value's canonical bytes:

    {"$redacted": "sha256:...", "rule": "field:password"}

Inside strings, each match is replaced by ``[redacted:<rule>:sha256:...]``.

The event's payload_hash covers the redacted bytes, so the chain and
signatures verify as normal. If the original value is later disclosed
(for example to an investigator under a legal hold), ``check_disclosure``
proves it is the value that was recorded.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable

from ..canonical import canonical_bytes, sha256_hex

DEFAULT_FIELDS = frozenset({
    "password", "passwd", "secret", "api_key", "apikey", "access_token", "refresh_token",
    "authorization", "ssn", "card_number", "cvv", "cvc",
})

PATTERNS: dict[str, str] = {
    "email": r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}",
    "card": r"\b(?:\d[ -]?){13,19}\b",
    "us_ssn": r"\b\d{3}-\d{2}-\d{4}\b",
    "phone": r"(?<!\d)\+?1?[ .-]?\(?\d{3}\)?[ .-]?\d{3}[ .-]?\d{4}(?!\d)",
}

Hook = Callable[[str, Any], Any]


def value_hash(value: Any) -> str:
    return sha256_hex(canonical_bytes(value))


def marker(value: Any, rule: str) -> dict:
    return {"$redacted": value_hash(value), "rule": rule}


def check_disclosure(redacted: Any, original: Any) -> bool:
    """True if ``original`` is the value a redaction marker or token stands for."""
    if isinstance(redacted, dict) and "$redacted" in redacted:
        return redacted["$redacted"] == value_hash(original)
    if isinstance(redacted, str):
        m = re.fullmatch(r"\[redacted:[^:\]]+:(sha256:[0-9a-f]{64})\]", redacted)
        return bool(m) and m.group(1) == value_hash(original)
    return False


@dataclass
class Redactor:
    """Field-name and pattern redaction, plus custom hooks.

    fields:   keys whose values are always redacted (case-insensitive)
    patterns: names from PATTERNS, or (name, regex) pairs, applied inside strings
    hooks:    callables (event_type, payload) -> payload, run after the rules;
              use ``marker(value, rule)`` inside a hook to redact a value
    """

    fields: Iterable[str] = DEFAULT_FIELDS
    patterns: Iterable[str | tuple[str, str]] = ()
    hooks: list[Hook] = field(default_factory=list)

    def __post_init__(self) -> None:
        self._fields = {f.lower() for f in self.fields}
        compiled = []
        for p in self.patterns:
            name, rx = (p, PATTERNS[p]) if isinstance(p, str) else p
            compiled.append((name, re.compile(rx)))
        self._patterns = compiled

    def apply(self, event_type: str, value: Any) -> Any:
        out = self._walk(value)
        for hook in self.hooks:
            out = hook(event_type, out)
        return out

    def _walk(self, v: Any) -> Any:
        if isinstance(v, dict):
            if "$redacted" in v:
                return v
            return {k: (marker(x, f"field:{k.lower()}") if k.lower() in self._fields and x is not None
                        else self._walk(x)) for k, x in v.items()}
        if isinstance(v, list):
            return [self._walk(x) for x in v]
        if isinstance(v, str) and self._patterns:
            for name, rx in self._patterns:
                v = rx.sub(lambda m: f"[redacted:{name}:{value_hash(m.group(0))}]", v)
            return v
        return v
