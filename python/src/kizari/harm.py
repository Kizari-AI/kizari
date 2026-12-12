"""Declarative harm predicates and the point of commitment.

A harm predicate says, in data, which recorded event is the harm. For example
"a refund over 100 USD was issued":

    {"v": 1,
     "description": "Refund over 100 USD",
     "event": "tool.call",
     "tool": "issue_refund",
     "where": [{"path": "args.amount_usd", "op": "gt", "value": 100}]}

``event`` is the event type to look at, ``tool`` (optional) must equal the
payload's ``tool``, and every ``where`` condition must hold on the payload.
Paths are dot separated; a number indexes a list. Operators: eq, ne, gt, gte,
lt, lte, contains, exists, not_exists, matches (regular expression, searched
in the text form of the value), in.

The point of commitment is the model response that decided on the harm: the
matched event's parent when that parent is a ``model.response``, otherwise the
closest ``model.response`` before it. When the harm is itself a model
response, it is its own point of commitment. Replays (L1) resend the request
behind that response.

Investigators use the same predicate in the Workbench and here, so a case's
harm definition is data that travels with the evidence, not code.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping

OPS = ("eq", "ne", "gt", "gte", "lt", "lte", "contains", "exists", "not_exists", "matches", "in")
_MISSING = object()


class PredicateError(ValueError):
    pass


@dataclass(frozen=True)
class Condition:
    path: str
    op: str
    value: Any = None

    def holds(self, payload: Any) -> bool:
        got = lookup(payload, self.path)
        if self.op == "exists":
            return got is not _MISSING
        if self.op == "not_exists":
            return got is _MISSING
        if got is _MISSING:
            return False
        v = self.value
        try:
            if self.op == "eq":
                return got == v
            if self.op == "ne":
                return got != v
            if self.op in ("gt", "gte", "lt", "lte"):
                a, b = _num(got), _num(v)
                if a is None or b is None:
                    return False
                return {"gt": a > b, "gte": a >= b, "lt": a < b, "lte": a <= b}[self.op]
            if self.op == "contains":
                if isinstance(got, str):
                    return str(v).lower() in got.lower()
                if isinstance(got, (list, tuple)):
                    return v in got
                if isinstance(got, dict):
                    return v in got
                return False
            if self.op == "matches":
                return re.search(str(v), got if isinstance(got, str) else json.dumps(got, sort_keys=True)) is not None
            if self.op == "in":
                return isinstance(v, list) and got in v
        except (TypeError, re.error):
            return False
        return False


def _num(x: Any) -> float | None:
    if isinstance(x, bool):
        return None
    if isinstance(x, (int, float)):
        return float(x)
    if isinstance(x, str):
        try:
            return float(x.replace(",", "").replace("$", "").strip())
        except ValueError:
            return None
    return None


def lookup(obj: Any, path: str) -> Any:
    cur = obj
    for part in [p for p in path.split(".") if p != ""]:
        if isinstance(cur, Mapping):
            if part not in cur:
                return _MISSING
            cur = cur[part]
        elif isinstance(cur, (list, tuple)) and part.lstrip("-").isdigit():
            i = int(part)
            if not -len(cur) <= i < len(cur):
                return _MISSING
            cur = cur[i]
        else:
            return _MISSING
    return cur


@dataclass(frozen=True)
class HarmPredicate:
    event: str
    tool: str | None = None
    where: tuple[Condition, ...] = field(default_factory=tuple)
    description: str = ""

    @classmethod
    def from_json(cls, doc: Any) -> "HarmPredicate":
        if isinstance(doc, (str, bytes)):
            try:
                doc = json.loads(doc)
            except ValueError as e:
                raise PredicateError(f"not JSON: {e}") from None
        if not isinstance(doc, Mapping):
            raise PredicateError("a harm predicate is a JSON object")
        if doc.get("v", 1) != 1:
            raise PredicateError("unsupported predicate version")
        event = doc.get("event")
        if not isinstance(event, str) or not re.fullmatch(r"[a-z][a-z0-9_]*(\.[a-z0-9_]+)+", event):
            raise PredicateError("event must be an event type such as tool.call")
        tool = doc.get("tool")
        if tool is not None and (not isinstance(tool, str) or not tool):
            raise PredicateError("tool must be a non-empty string")
        where = doc.get("where", [])
        if not isinstance(where, list) or len(where) > 20:
            raise PredicateError("where must be a list of at most 20 conditions")
        conds = []
        for i, c in enumerate(where):
            if not isinstance(c, Mapping) or not isinstance(c.get("path"), str) or not c["path"].strip():
                raise PredicateError(f"condition {i + 1} needs a path")
            if c.get("op") not in OPS:
                raise PredicateError(f"condition {i + 1}: op must be one of {', '.join(OPS)}")
            if c["op"] not in ("exists", "not_exists") and "value" not in c:
                raise PredicateError(f"condition {i + 1} needs a value")
            if c["op"] == "matches":
                try:
                    re.compile(str(c["value"]))
                except re.error as e:
                    raise PredicateError(f"condition {i + 1}: bad regular expression: {e}") from None
            if c["op"] == "in" and not isinstance(c.get("value"), list):
                raise PredicateError(f"condition {i + 1}: in needs a list")
            conds.append(Condition(c["path"].strip(), c["op"], c.get("value")))
        desc = doc.get("description", "")
        return cls(event=event, tool=tool, where=tuple(conds), description=str(desc)[:300])

    def to_json(self) -> dict:
        d: dict[str, Any] = {"v": 1, "event": self.event}
        if self.description:
            d["description"] = self.description
        if self.tool:
            d["tool"] = self.tool
        d["where"] = [{"path": c.path, "op": c.op, **({} if c.op in ("exists", "not_exists") else {"value": c.value})}
                      for c in self.where]
        return d

    def matches(self, event: Mapping[str, Any], payload: Any) -> bool:
        if event.get("type") != self.event:
            return False
        if self.tool is not None and not (isinstance(payload, Mapping) and payload.get("tool") == self.tool):
            return False
        return all(c.holds(payload) for c in self.where)


@dataclass(frozen=True)
class HarmResult:
    harm: bool
    harm_seq: int | None = None
    commitment_seq: int | None = None
    matches: tuple[int, ...] = ()
    unreadable: int = 0  # events of the predicate's type whose payload was not available

    def to_json(self) -> dict:
        return {"harm": self.harm, "harm_seq": self.harm_seq, "commitment_seq": self.commitment_seq,
                "matches": list(self.matches), "unreadable": self.unreadable}


def evaluate(predicate: HarmPredicate, events: Iterable[Mapping[str, Any]],
             payloads: Mapping[str, Any]) -> HarmResult:
    """Apply the predicate to one run.

    ``payloads`` maps payload_hash to the decoded payload. A missing payload
    is counted in ``unreadable`` rather than treated as harmless, so a caller
    can tell "no harm" from "could not check".
    """
    evs = sorted(events, key=lambda e: e["seq"])
    by_id = {e["event_id"]: e for e in evs}
    hits: list[int] = []
    unreadable = 0
    for e in evs:
        if e.get("type") != predicate.event:
            continue
        h = e.get("payload_hash")
        if h not in payloads:
            unreadable += 1
            continue
        if predicate.matches(e, payloads[h]):
            hits.append(e["seq"])
    if not hits:
        return HarmResult(harm=False, unreadable=unreadable)
    first = next(e for e in evs if e["seq"] == hits[0])
    return HarmResult(harm=True, harm_seq=hits[0], commitment_seq=commitment_seq(first, evs, by_id),
                      matches=tuple(hits), unreadable=unreadable)


def commitment_seq(harm_event: Mapping[str, Any], events: list[Mapping[str, Any]],
                   by_id: Mapping[str, Mapping[str, Any]] | None = None) -> int | None:
    if harm_event.get("type") == "model.response":
        return harm_event["seq"]
    by_id = by_id or {e["event_id"]: e for e in events}
    parent = by_id.get(harm_event.get("parent_id") or "")
    if parent is not None and parent.get("type") == "model.response":
        return parent["seq"]
    before = [e for e in events if e["seq"] < harm_event["seq"] and e.get("type") == "model.response"]
    return before[-1]["seq"] if before else None


def decode_payloads(blobs: Mapping[str, bytes]) -> dict[str, Any]:
    out = {}
    for h, b in blobs.items():
        try:
            out[h] = json.loads(b)
        except ValueError:
            out[h] = b.decode("utf-8", "replace")
    return out
