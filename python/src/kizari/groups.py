"""Agent groups: an organisation's named sets of agents, by the job they do.

A group is kept as versions of a small JSON document (``kizari-group/1``). Each version says
which agents belong to the group by rule, so a new agent that fits is a member from its first
run and nobody edits anything:

.. code-block:: json

    {"format": "kizari-group/1", "name": "Refunds",
     "match": {"agents": ["refund-bot"], "patterns": ["*-refund-*"],
               "labels": ["refunds"], "environments": ["production"]},
     "exclude": {"agents": ["refund-bot-sandbox"]}}

An agent (with the environment and labels one run stated) is a member when:

1. it is named in ``match.agents``, matches one of ``match.patterns`` (``*`` stands for any
   run of characters, nothing else is special), or one of its run's labels is in
   ``match.labels``; and
2. ``match.environments`` is empty or names the run's environment; and
3. it is not named in ``exclude.agents``.

A group's own slug always counts as a label: a recorder that says ``groups=["refunds"]`` joins
the group ``refunds`` (Sid's decision of Dec 21 2026: labels join automatically, and can only
add an agent, never take it out). ``exclude.agents`` is the one way to keep a labelled agent
out, and only a person writing a version can set it.

Membership is decided by the version in force when the run happened (:func:`version_at`), so
moving an agent into a group today does not change what was true of last week's runs. A group
is what the organisation said its agents are, not proof that every agent doing the job is in
it.
"""

from __future__ import annotations

import datetime as _dt
import hashlib
import json
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from .canonical import canonical_bytes

FORMAT = "kizari-group/1"
MAX_NAME = 80
MAX_LIST = 200          # entries in any one list
MAX_ENTRY = 200         # characters in one agent id or pattern
MAX_CONTENT_BYTES = 32 * 1024

_SLUG = re.compile(r"[a-z0-9][a-z0-9_-]{0,39}")
_ENV = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,63}")


class GroupError(ValueError):
    """A group document that cannot be used."""


@dataclass(frozen=True)
class GroupContent:
    name: str
    agents: tuple[str, ...]
    patterns: tuple[str, ...]
    labels: tuple[str, ...]
    environments: tuple[str, ...]
    exclude_agents: tuple[str, ...]


def is_slug(value: object) -> bool:
    return isinstance(value, str) and _SLUG.fullmatch(value) is not None


def _list(doc: Mapping, key: str, where: str, check=None) -> tuple[str, ...]:
    raw = doc.get(key, [])
    if not isinstance(raw, list) or len(raw) > MAX_LIST:
        raise GroupError(f"{where}.{key} must be a list of at most {MAX_LIST} entries")
    out: list[str] = []
    for v in raw:
        if not isinstance(v, str) or not v or len(v) > MAX_ENTRY or "\x00" in v:
            raise GroupError(f"{where}.{key} entries must be text of 1 to {MAX_ENTRY} characters")
        if check is not None and not check(v):
            raise GroupError(f"{where}.{key} has an entry that is not allowed: {v!r}")
        if v in out:
            raise GroupError(f"{where}.{key} names {v!r} twice")
        out.append(v)
    return tuple(out)


def parse_group(text: str | bytes) -> GroupContent:
    """Read a stored version strictly: unknown keys, wrong types or an unknown format are refused."""
    if isinstance(text, bytes):
        text = text.decode("utf-8")
    if len(text.encode("utf-8")) > MAX_CONTENT_BYTES:
        raise GroupError(f"a group version is at most {MAX_CONTENT_BYTES} bytes")
    try:
        doc = json.loads(text)
    except ValueError:
        raise GroupError("a group version must be JSON") from None
    if not isinstance(doc, dict):
        raise GroupError("a group version must be a JSON object")
    if doc.get("format") != FORMAT:
        raise GroupError(f"format must be {FORMAT}")
    unknown = sorted(set(doc) - {"format", "name", "match", "exclude"})
    if unknown:
        raise GroupError(f"unknown key {unknown[0]!r}")
    name = doc.get("name")
    if not isinstance(name, str) or not name.strip() or len(name) > MAX_NAME:
        raise GroupError(f"name must be 1 to {MAX_NAME} characters")
    match = doc.get("match", {})
    exclude = doc.get("exclude", {})
    if not isinstance(match, dict) or set(match) - {"agents", "patterns", "labels", "environments"}:
        raise GroupError("match may name agents, patterns, labels and environments")
    if not isinstance(exclude, dict) or set(exclude) - {"agents"}:
        raise GroupError("exclude may name agents")
    return GroupContent(
        name=name,
        agents=_list(match, "agents", "match"),
        patterns=_list(match, "patterns", "match"),
        labels=_list(match, "labels", "match", is_slug),
        environments=_list(match, "environments", "match", lambda v: _ENV.fullmatch(v) is not None),
        exclude_agents=_list(exclude, "agents", "exclude"),
    )


def build_group(*, name: str, agents: Iterable[str] = (), patterns: Iterable[str] = (),
                labels: Iterable[str] = (), environments: Iterable[str] = (),
                exclude_agents: Iterable[str] = ()) -> str:
    """The canonical text of a version, checked by :func:`parse_group`. Empty lists are left out."""
    # Each iterable is read once, so a generator gives the same rules as a list.
    rules = {k: list(v) for k, v in (("agents", agents), ("patterns", patterns), ("labels", labels),
                                     ("environments", environments))}
    match = {k: v for k, v in rules.items() if v}
    doc: dict[str, Any] = {"format": FORMAT, "name": name, "match": match}
    excluded = list(exclude_agents)
    if excluded:
        doc["exclude"] = {"agents": excluded}
    text = canonical_bytes(doc).decode("utf-8")
    parse_group(text)
    return text


def group_hash(text: str | bytes) -> str:
    data = text.encode("utf-8") if isinstance(text, str) else text
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _pattern(p: str) -> re.Pattern:
    return re.compile("".join(".*" if part == "*" else re.escape(part) for part in re.split(r"(\*)", p)), re.DOTALL)


def matches(slug: str, content: GroupContent, agent_id: str | None, environment: str | None = None,
            labels: Sequence[str] | None = None) -> tuple[bool, str | None]:
    """Whether one agent, as one run described it, is in the group, and the rule that put it there.

    The reason is ``agent``, ``pattern``, ``label`` or None when not a member."""
    if not agent_id or agent_id in content.exclude_agents:
        return False, None
    if content.environments and environment not in content.environments:
        return False, None
    if agent_id in content.agents:
        return True, "agent"
    if any(_pattern(p).fullmatch(agent_id) for p in content.patterns):
        return True, "pattern"
    said = set(labels or ())
    if said & (set(content.labels) | {slug}):
        return True, "label"
    return False, None


_RFC3339 = re.compile(r"(\d{4}-\d{2}-\d{2})[Tt ](\d{2}:\d{2}:\d{2})(?:\.(\d+))?([Zz]|[+-]\d{2}:\d{2})")


def _instant(ts: str) -> _dt.datetime:
    """An RFC 3339 time as an aware instant, so times of any precision compare by when they are.
    Fractions past microseconds are cut (Python 3.10 reads only 3 or 6 digits itself)."""
    m = _RFC3339.fullmatch(ts) if isinstance(ts, str) else None
    if m is None:
        raise GroupError(f"time {ts!r} is not an RFC 3339 time with an offset")
    day, clock, frac, off = m.groups()
    off = "+00:00" if off in ("Z", "z") else off
    return _dt.datetime.fromisoformat(f"{day}T{clock}.{(frac or '').ljust(6, '0')[:6]}{off}")


def version_at(history: Sequence[Mapping[str, Any]], ts: str) -> Mapping[str, Any] | None:
    """The version in force at ``ts`` (an RFC 3339 time): the latest whose ``created_at`` is
    not after it, or None before the first. Times are compared as instants, not as text, so
    ``10:00:00.500Z`` is after ``10:00:00Z``. A retired version (``state`` "retired") is in force
    and means the group had no members then."""
    at = _instant(ts)
    best = None
    for v in history:
        if _instant(v["created_at"]) <= at and (best is None or v["version"] > best["version"]):
            best = v
    return best


def members_at(slug: str, history: Sequence[Mapping[str, Any]], ts: str, agent_id: str | None,
               environment: str | None = None, labels: Sequence[str] | None = None) -> tuple[bool, str | None]:
    """:func:`matches` with the version in force at ``ts``."""
    v = version_at(history, ts)
    if v is None or v.get("state") == "retired":
        return False, None
    return matches(slug, parse_group(v["content"]), agent_id, environment, labels)


# --------------------------------------------------------------------------- suggestions
_ENV_WORDS = {"prod", "production", "staging", "stage", "stg", "dev", "development", "test", "testing", "qa",
              "sandbox", "synthetic", "preview", "local", "demo"}
_HEX = re.compile(r"[0-9a-f]{8,}", re.IGNORECASE)
_UUID = re.compile(r"[0-9a-f]{8}-?[0-9a-f]{4}-?[0-9a-f]{4}-?[0-9a-f]{4}-?[0-9a-f]{12}", re.IGNORECASE)
_DIGITS = re.compile(r"[0-9]{6,}")


def stem(agent_id: str) -> str:
    """An agent id without environment words and per session parts: the job it likely does.

    ``acme-synthetic-issue-0c8a88312389`` -> ``acme-issue``. A hint for suggestions only."""
    s = _UUID.sub("", agent_id)
    parts = [x for x in re.split(r"[-_.:]", s) if x]
    kept = [x for x in parts if x.lower() not in _ENV_WORDS
            and not (_HEX.fullmatch(x) and any(c.isdigit() for c in x)) and not _DIGITS.fullmatch(x)]
    return "-".join(kept).lower()


def suggest(agent_ids: Iterable[str], *, taken: Iterable[str] = (), minimum: int = 2) -> list[dict]:
    """Groups worth offering: agent ids that share a stem, at least ``minimum`` of them.

    Each suggestion has a slug (from the stem), the agent ids and a pattern that covers them
    when one simple pattern does. Stems already used as a group slug (``taken``) are left out.
    Plain rules, no model: the same ids always give the same suggestions."""
    by: dict[str, list[str]] = {}
    for a in agent_ids:
        s = stem(a)
        if s:
            by.setdefault(s, []).append(a)
    taken = set(taken)
    out = []
    for s, ids in sorted(by.items()):
        slug = re.sub(r"[^a-z0-9_-]", "-", s)[:40].strip("-_") or "group"
        if len(ids) < minimum or slug in taken:
            continue
        out.append({"slug": slug, "name": s.replace("-", " ").replace("_", " ").strip().capitalize(),
                    "agents": sorted(ids), "pattern": _cover(sorted(ids))})
    return out


def _template(agent_id: str) -> str:
    """The id with each environment word and per session part replaced by ``*``."""
    out = []
    for tok in re.split(r"([-_.:])", _UUID.sub("*", agent_id)):
        drop = tok.lower() in _ENV_WORDS or (_HEX.fullmatch(tok) and any(c.isdigit() for c in tok)) \
            or _DIGITS.fullmatch(tok)
        out.append("*" if drop else tok)
    return re.sub(r"\*+", "*", "".join(out))


def _cover(ids: list[str]) -> str | None:
    """A pattern that fits every id: their ids with environment words and per session parts
    replaced by ``*``, when all of them give the same one. None otherwise."""
    shapes = {_template(i) for i in ids}
    if len(shapes) != 1:
        return None
    p = shapes.pop()
    if p.strip("*-_.:") == "" or "*" not in p:
        return None
    return p if all(_pattern(p).fullmatch(i) for i in ids) else None
