"""End customers: whom a run served.

A company that sells an agent to businesses and to people can label each run with the end
customer it was for: the company's own id for a business account or a person, and for a person
inside a business, that business as its account. The label is written into the run's first event
(``run.start``, key ``customer``), so it is part of the sealed record and cannot be changed later
without the run failing verification.

The label is optional and needs no Kizari account. Hashing is off unless a salt is given: with a
salt (``Recorder(customer_salt=...)`` or the ``KIZARI_CUSTOMER_SALT`` environment variable) every
id and account is replaced, on this machine, by ``h1:`` and the hex HMAC-SHA256 of the id under
the salt. The salt never leaves the process. A plain hash is not used, because a plain hash of an
email address or a short user id can be found again by hashing guesses.

What a label shows: that the recorder said the run was for this end customer. It is not a
finding that every run for that customer was labelled.
"""

from __future__ import annotations

import contextlib
import contextvars
import hashlib
import hmac
import os
from dataclasses import dataclass
from typing import Any, Iterator, Mapping

SALT_ENV = "KIZARI_CUSTOMER_SALT"
KINDS = ("organisation", "person")
MAX_ID = 128
MIN_SALT = 16
HASH_PREFIX = "h1:"


class CustomerError(ValueError):
    """The end customer label cannot be recorded as given."""


@dataclass(frozen=True)
class Customer:
    """An end customer: ``id`` is the company's own id; ``account`` is the business a person
    belongs to (leave it out for a business, or for a person who buys on their own)."""

    id: str
    account: str | None = None
    kind: str | None = None


_current: contextvars.ContextVar["Customer | None"] = contextvars.ContextVar("kizari_customer", default=None)


def _check_id(value: Any, what: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise CustomerError(f"customer {what} must be a non-empty string")
    if len(value) > MAX_ID:
        raise CustomerError(f"customer {what} is longer than {MAX_ID} characters")
    if any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise CustomerError(f"customer {what} has a control character")
    return value


def as_customer(value: Any) -> Customer:
    """A ``Customer`` from what a caller passed: a string id, a mapping with ``id``, ``account`` and
    ``kind``, or a ``Customer``."""
    if isinstance(value, Customer):
        c = value
    elif isinstance(value, str):
        c = Customer(value)
    elif isinstance(value, Mapping):
        unknown = sorted(set(value) - {"id", "account", "kind"}, key=str)
        if unknown:
            raise CustomerError(f"customer has an unknown key {unknown[0]!r}; it may give id, account and kind")
        c = Customer(value.get("id"), value.get("account"), value.get("kind"))  # type: ignore[arg-type]
    else:
        raise CustomerError("customer must be an id (a string), a mapping or kizari.Customer")
    _check_id(c.id, "id")
    if c.account is not None:
        _check_id(c.account, "account")
        if c.account == c.id:
            raise CustomerError("customer account must differ from its id")
    if c.kind is not None and c.kind not in KINDS:
        raise CustomerError("customer kind must be 'organisation' or 'person'")
    return c


def salt_bytes(salt: str | bytes | None) -> bytes | None:
    """The salt to hash with: the one given, else ``KIZARI_CUSTOMER_SALT``, else None (no hashing)."""
    if salt is None:
        salt = os.environ.get(SALT_ENV) or None
    if salt is None:
        return None
    raw = salt.encode() if isinstance(salt, str) else bytes(salt)
    if len(raw) < MIN_SALT:
        raise CustomerError(f"the customer salt must be at least {MIN_SALT} bytes")
    return raw


def customer_key(raw_id: str, salt: str | bytes) -> str:
    """The key an id is recorded under when hashing is on: ``h1:`` and the hex HMAC-SHA256 of the
    id's UTF-8 bytes under the salt. The same id and salt always give the same key."""
    key = salt_bytes(salt)
    assert key is not None
    _check_id(raw_id, "id")
    return HASH_PREFIX + hmac.new(key, raw_id.encode("utf-8"), hashlib.sha256).hexdigest()


def label(value: Any, salt: str | bytes | None = None) -> dict:
    """The ``customer`` object written into run.start: ``id``, ``account`` when there is one,
    ``kind`` and ``hashed``. With no salt (given or in the environment) the ids are written as
    they are."""
    c = as_customer(value)
    key = salt_bytes(salt)
    kind = c.kind or ("person" if c.account is not None else "organisation")

    def put(v: str) -> str:
        return v if key is None else customer_key(v, key)

    out: dict = {"id": put(c.id), "kind": kind, "hashed": key is not None}
    if c.account is not None:
        out["account"] = put(c.account)
    return out


def read_customer(value: Any) -> dict | None:
    """The end customer in a stored run.start: ``id``, ``account`` (None without one), ``kind`` and
    ``hashed``. None when there is no label or it is not well formed: the recorders refuse such a
    label before a run starts, so one is only found in a run from another sender."""
    if not isinstance(value, Mapping):
        return None
    try:
        c = as_customer({k: value.get(k) for k in ("id", "account", "kind")})
    except CustomerError:
        return None
    return {"id": c.id, "account": c.account, "kind": c.kind or ("person" if c.account is not None else "organisation"),
            "hashed": value.get("hashed") is True}


@contextlib.contextmanager
def customer(id: Any, *, account: str | None = None, kind: str | None = None) -> Iterator[Customer]:  # noqa: A002
    """Runs started inside this block, by ``Recorder.run`` or by a framework integration, are for
    this end customer unless they name another. Blocks nest; the inner one wins."""
    c = as_customer(id) if account is None and kind is None else as_customer(
        {"id": id, "account": account, "kind": kind})
    token = _current.set(c)
    try:
        yield c
    finally:
        _current.reset(token)


def current_customer() -> Customer | None:
    return _current.get()
