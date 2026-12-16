"""Agent inventory: what a recorder says about the agents it is attached to.

An inventory is a small signed statement, made by the recorder inside the
process where an agent runs: this agent id, this version, built on this
framework, configured with these tools. A hosted store can list the declared
agents before any of them has recorded a run, so a policy can be written for
an agent by picking it instead of typing its name.

What an inventory is and is not:

* It lists only the agents the declaring process names. Nothing here looks at
  the machine, other processes or the network for agents.
* It is what the declarer said, not a finding that the list is complete or
  that the agent really has exactly these tools. The recorded runs show what
  an agent actually called.
* It leaves the process only through a sink the user configured (a hosted
  sink, a directory) or an explicit ``kizari agents declare``. The package
  sends nothing by itself.
* ``declared_at`` is the declarer's clock.

The document (``kizari-agent-inventory/1``) is canonical JSON. ``hash`` is the
sha256 of the document without ``sig``; a signature is over the same bytes,
by the key the recorder signs its runs with, so a store that knows that key
can tell who declared.
"""

from __future__ import annotations

import re
from typing import Any, Iterable, Mapping

from .canonical import canonical_bytes, sha256_hex
from .crypto import PublicKey, Signer
from .events import utc_now

FORMAT = "kizari-agent-inventory/1"
MAX_AGENTS = 200
MAX_TOOLS = 500
MAX_NAME = 200
MAX_DOC_BYTES = 256_000

_TIME = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,6})?Z")
_FIELDS = {"format", "declared_at", "agents", "key_id", "sig"}
_AGENT_FIELDS = {"agent_id", "agent_version", "framework", "tools"}


class InventoryError(ValueError):
    """The document is not a well formed inventory."""


def _name(value: Any, what: str, *, empty: bool = False) -> str:
    # Names are kept exactly as given: ids that differ by a space are different ids elsewhere
    # in Kizari, so nothing is trimmed or folded here either.
    if not isinstance(value, str):
        raise InventoryError(f"{what} must be text")
    if not value and not empty:
        raise InventoryError(f"{what} must not be empty")
    if len(value) > MAX_NAME:
        raise InventoryError(f"{what} is longer than {MAX_NAME} characters")
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in value):
        raise InventoryError(f"{what} must not hold control characters")
    return value


def agent_entry(agent_id: str, agent_version: str = "0", *, framework: str = "", tools: Iterable[str] = ()) -> dict:
    """One agent of an inventory. Tools are a set: order and repeats carry no meaning."""
    if isinstance(tools, (str, bytes)):
        raise InventoryError("tools must be a list of tool names, not one text")
    names = sorted({_name(t, "a tool name") for t in tools})
    if len(names) > MAX_TOOLS:
        raise InventoryError(f"more than {MAX_TOOLS} tools for one agent")
    return {"agent_id": _name(agent_id, "agent_id"), "agent_version": _name(agent_version, "agent_version"),
            "framework": _name(framework, "framework", empty=True), "tools": names}


def build_inventory(agents: Iterable[Mapping[str, Any]], *, declared_at: str | None = None,
                    signer: Signer | None = None) -> dict:
    """An inventory of these agents, signed when a signer is given."""
    entries = [agent_entry(a["agent_id"], a.get("agent_version", "0"), framework=a.get("framework", ""),
                           tools=a.get("tools", ())) for a in agents]
    entries.sort(key=lambda a: (a["agent_id"], a["agent_version"]))
    doc: dict[str, Any] = {"format": FORMAT, "declared_at": declared_at or utc_now(), "agents": entries,
                           "key_id": None, "sig": None}
    if signer is not None:
        doc["key_id"] = signer.key_id
        doc["sig"] = signer.sign(signing_bytes(doc))
    return parse_inventory(doc)


def signing_bytes(doc: Mapping[str, Any]) -> bytes:
    """The bytes the hash and the signature are over: the document without ``sig``."""
    return canonical_bytes({k: v for k, v in doc.items() if k != "sig"})


def inventory_hash(doc: Mapping[str, Any]) -> str:
    return sha256_hex(signing_bytes(doc))


def parse_inventory(doc: Any) -> dict:
    """Check the shape of a document and return it. Raises :class:`InventoryError`.

    The check is strict: unknown fields, repeated agents, tools out of order or repeated are
    refused rather than repaired, so two parties who accept a document read the same thing.
    """
    if not isinstance(doc, dict):
        raise InventoryError("an inventory is a JSON object")
    extra = set(doc) - _FIELDS
    if extra or set(doc) != _FIELDS:
        raise InventoryError("an inventory has exactly the fields format, declared_at, agents, key_id, sig"
                             + (f" (unknown: {', '.join(sorted(map(str, extra)))})" if extra else ""))
    if doc["format"] != FORMAT:
        raise InventoryError(f"format must be {FORMAT}")
    if not isinstance(doc["declared_at"], str) or not _TIME.fullmatch(doc["declared_at"]):
        raise InventoryError("declared_at must be a UTC time like 2026-01-31T09:30:00.000Z")
    agents = doc["agents"]
    if not isinstance(agents, list) or not agents:
        raise InventoryError("agents must be a list with at least one agent")
    if len(agents) > MAX_AGENTS:
        raise InventoryError(f"more than {MAX_AGENTS} agents in one inventory")
    seen = set()
    for a in agents:
        if not isinstance(a, dict) or set(a) != _AGENT_FIELDS:
            raise InventoryError("an agent has exactly the fields agent_id, agent_version, framework, tools")
        if not isinstance(a["tools"], list):
            raise InventoryError("tools must be a list")
        if agent_entry(a["agent_id"], a["agent_version"], framework=a["framework"], tools=a["tools"]) != a:
            raise InventoryError("tools must be sorted and not repeated")
        key = (a["agent_id"], a["agent_version"])
        if key in seen:
            raise InventoryError(f"agent {a['agent_id']!r} version {a['agent_version']!r} is listed twice")
        seen.add(key)
    if [(a["agent_id"], a["agent_version"]) for a in agents] != sorted(seen):
        raise InventoryError("agents must be sorted by agent_id, then agent_version")
    key_id, sig = doc["key_id"], doc["sig"]
    if (key_id is None) != (sig is None):
        raise InventoryError("key_id and sig are given together or not at all")
    if key_id is not None and (not isinstance(key_id, str) or not isinstance(sig, str) or not key_id or not sig):
        raise InventoryError("key_id and sig must be text")
    if len(canonical_bytes(doc)) > MAX_DOC_BYTES:
        raise InventoryError(f"the inventory is larger than {MAX_DOC_BYTES} bytes")
    return doc


def verify_inventory(doc: Any, keys: Iterable[PublicKey] | Mapping[str, PublicKey] = ()) -> dict:
    """Check an inventory against the keys the caller trusts.

    ``signature`` is ``valid`` (signed by one of ``keys``), ``unsigned``, ``unknown_key`` (signed
    by a key that was not given) or ``invalid`` (the signature does not match the document).
    Only ``valid`` says who declared, and it says nothing about whether the list is complete.
    """
    parse_inventory(doc)
    by_id = dict(keys) if isinstance(keys, Mapping) else {k.key_id: k for k in keys}
    if doc["sig"] is None:
        state = "unsigned"
    elif doc["key_id"] not in by_id:
        state = "unknown_key"
    else:
        state = "valid" if by_id[doc["key_id"]].verify(signing_bytes(doc), doc["sig"]) else "invalid"
    return {"format": FORMAT, "hash": inventory_hash(doc), "signature": state, "key_id": doc["key_id"],
            "declared_at": doc["declared_at"], "time_source": "declarer",
            "agents": [{"agent_id": a["agent_id"], "agent_version": a["agent_version"], "tools": len(a["tools"])}
                       for a in doc["agents"]]}


def _named(t: Mapping) -> str | None:
    """The name a descriptor mapping states for itself: ``name``, or ``function.name``. Nothing else of it is read."""
    fn = t.get("function")
    name = t.get("name") or (fn.get("name") if isinstance(fn, Mapping) else None)
    return name if isinstance(name, str) and name else None


def tool_names(tools: Iterable[Any]) -> list[str]:
    """Names of tool objects as frameworks hand them over: text, a mapping with ``name``
    (also under ``function``), or an object with ``name`` or ``__name__``. Anything without a
    usable name is left out; nothing is called and no attribute other than the name is read.

    One tool given by itself (a name, or one descriptor mapping) is one tool: its characters
    or its keys are never read as tool names. A mapping without a ``name`` is taken as a
    registry of tools, as some frameworks keep them: only values that are themselves named
    objects or descriptors are read. Its keys and its text values are never read, so no
    description or other text of a descriptor can end up in an inventory.
    """
    registry = False
    if tools is None:
        return []
    if isinstance(tools, (str, bytes)):
        tools = [tools]
    elif isinstance(tools, Mapping):
        if _named(tools) is not None:
            tools = [tools]
        else:
            tools, registry = list(tools.values()), True
    else:
        try:
            tools = list(tools)
        except TypeError:
            tools = [tools]
    out: set[str] = set()
    for t in tools:
        name: Any = None
        if isinstance(t, str):
            name = None if registry else t
        elif isinstance(t, Mapping):
            name = _named(t)
        else:
            name = getattr(t, "name", None) or getattr(t, "__name__", None)
        if isinstance(name, str) and name and len(name) <= MAX_NAME:
            out.add(name)
    return sorted(out)
