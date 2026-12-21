"""Who ran: the parts of an agent's identity that are not its id.

A run names its agent with ``agent_id`` and ``agent_version``. Three optional fields sit
next to them on run.start, each with one job:

* ``environment``: where the run happened, such as ``production``, ``staging`` or
  ``synthetic``. Lets a reviewer keep test runs apart from production ones.
* ``instance``: which copy of the agent ran, such as a session, pod or deployment id.
  Many instances are still one agent.
* ``groups``: labels for the agent's job, such as ``refunds`` or ``support``. A label adds
  the agent to the organisation's group of that name; it never takes it out of one.

The id itself should stay the same across sessions, deployments and customers. A part of
the id that changes per session belongs in ``instance``; a part that names the company's own
customer belongs in the ``customer`` label (see :mod:`kizari.recorder`). :func:`suffix_hint`
spots ids that look like they carry such a part, so a recorder can say so once.

These fields are what the recorder said. They are not proof of where or for what the agent
ran, and Kizari never blocks a run over them.
"""

from __future__ import annotations

import re
from collections.abc import Iterable

MAX_LABEL = 64       # characters in an environment or instance
MAX_GROUPS = 10      # group labels on one run
MAX_GROUP = 40       # characters in one group label

_GROUP = re.compile(r"^[a-z0-9][a-z0-9_-]{0,39}$")
_LABEL = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,63}$")
_UUID = re.compile(r"[0-9a-fA-F]{8}-?[0-9a-fA-F]{4}-?[0-9a-fA-F]{4}-?[0-9a-fA-F]{4}-?[0-9a-fA-F]{12}$")
_HEX = re.compile(r"^[0-9a-fA-F]{8,}$")
_DIGITS = re.compile(r"^[0-9]{6,}$")


class IdentityError(ValueError):
    """An environment, instance or group label that cannot be recorded."""


def clean_label(value: object, what: str) -> str | None:
    """An environment or instance as it will be recorded, or None when not given.

    Raises IdentityError for a value that is not a short plain string."""
    if value is None or value == "":
        return None
    if not isinstance(value, str) or not _LABEL.fullmatch(value):
        raise IdentityError(f"{what} must be 1 to {MAX_LABEL} letters, digits or . _ : / - and start with a"
                            " letter or digit")
    return value


def clean_groups(values: object) -> tuple[str, ...]:
    """Group labels as they will be recorded: lower case, unique, in the order given.

    Raises IdentityError for anything but a list of short slugs."""
    if values is None:
        return ()
    if isinstance(values, str):
        values = (values,)
    if not isinstance(values, Iterable):
        raise IdentityError("groups must be a list of names")
    out: list[str] = []
    for v in values:
        if not isinstance(v, str) or not _GROUP.fullmatch(v.lower()):
            raise IdentityError(f"group {v!r} must be 1 to {MAX_GROUP} lower case letters, digits, _ or -,"
                                " starting with a letter or digit")
        if v.lower() not in out:
            out.append(v.lower())
    if len(out) > MAX_GROUPS:
        raise IdentityError(f"a run may name at most {MAX_GROUPS} groups")
    return tuple(out)


def read_label(value: object) -> str | None:
    """An environment or instance read from a stored run.start, or None when it is not usable.

    The store uses this: a value it cannot use is left out, never a reason to refuse the run."""
    try:
        return clean_label(value, "value")
    except IdentityError:
        return None


def read_groups(values: object) -> list[str] | None:
    """Group labels read from a stored run.start, or None when absent or not usable."""
    try:
        out = clean_groups(values)
    except IdentityError:
        return None
    return list(out) or None


def suffix_hint(agent_id: str) -> str | None:
    """The last part of an agent id when it looks like a per session or per customer part.

    Looks only at the end of the id, after a ``-``, ``_``, ``.`` or ``:``: a UUID, 8 or more hex
    characters with at least one digit, or 6 or more digits. Returns None for an id that looks
    stable. A hint, not a rule: ``build-20261221`` is a fine id that this flags."""
    if not isinstance(agent_id, str) or not agent_id:
        return None
    m = _UUID.search(agent_id)
    if m and m.start() > 0 and agent_id[m.start() - 1] in "-_.:":
        return m.group(0)
    tail = re.split(r"[-_.:]", agent_id)[-1]
    if tail == agent_id:
        return None
    if _DIGITS.fullmatch(tail) or (_HEX.fullmatch(tail) and any(c.isdigit() for c in tail)):
        return tail
    return None


def suffix_warning(agent_id: str) -> str | None:
    """The one line a recorder logs when :func:`suffix_hint` finds something, else None."""
    tail = suffix_hint(agent_id)
    if tail is None:
        return None
    return (f"kizari: agent_id {agent_id!r} ends in {tail!r}, which looks like a per session or per customer"
            " part. Each distinct id is listed as its own agent. Keep agent_id the same for every run and"
            " pass the changing part as instance= (a session, pod or deployment) or customer= (your"
            " customer; see the end customers guide).")
