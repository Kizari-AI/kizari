"""Vendor logs: a model vendor's own record of conversations, kept as evidence.

ChatGPT Enterprise and Claude Enterprise run their agents on the vendor's
servers, where no Kizari recorder can sit. Both vendors let an organisation's
admins read back conversations through a compliance API. A vendor log is what
such a read returned, kept byte for byte, so that anyone can see how Kizari
read it and read it again the same way.

A vendor log is the vendor's account of what happened. It is not a recording:

* Kizari did not see the conversation happen. It holds what the vendor's API
  answered when it was asked, and when it was asked.
* The vendor decides what its API returns. Thinking, system prompts, tool
  definitions, images and long tool inputs can be left out or shortened, and
  deleted content comes back empty. Every such gap that the answers show is
  listed; a gap the answers do not show cannot be listed.
* Nothing in a vendor log is signed by the agent's operator. A seal that
  Kizari adds when it stores the file fixes the bytes it received and the time,
  nothing more.

The file is one JSON object, keys never repeated at any depth::

    {
      "vendor_log": {
        "format": "kizari-vendor-log/0.1",
        "log_id": "vl-claude-20261219T120000Z-1a2b3c4d",
        "source": "claude-enterprise",
        "api_version": "2026-10-21",
        "tenant": "tn_acme",
        "subject": {"email": "dana@acme.example"},
        "window": {"from": "2026-12-18T00:00:00Z", "to": "2026-12-19T00:00:00Z"},
        "imported_at": "2026-12-19T12:00:00Z",
        "imported_by": "user:...",
        "synthetic": false
      },
      "responses": [
        {"seq": 0, "method": "GET", "path": "/v1/compliance/apps/chats",
         "query": [["limit", "1000"]], "status": 200, "at": "2026-12-19T12:00:01Z",
         "body": "{...the answer, as text...}"}
      ]
    }

``responses`` is every request made for the log, in order, with the answer's
text exactly as received. Conversations are read from those answers by
:func:`read_vendor_log`, never stored a second time, so there is one copy of
what the vendor said. Requests never carry the key.

Sources read today:

* ``claude-enterprise``: Anthropic's Compliance API (chats and local sessions
  such as Cowork and Claude Code). The subject is a member's email.
* ``aws-bedrock``: Amazon Bedrock model invocation logs, the files Bedrock
  writes to the customer's S3 bucket. The subject is the AWS account. Each
  response is one log file: ``GET /<bucket>/<key>`` when Kizari read it from
  the bucket (``delivery: "s3"``), or ``FILE <name>`` when the customer gave
  the file (``delivery: "upload"``). A gzipped file is kept as its text, with
  ``encoding: "gzip"`` and the ``sha256`` of the bytes as received, so the
  text can be checked against the object in the bucket. Each logged call
  becomes one conversation of kind ``model_invocation``.
"""

from __future__ import annotations

import datetime as _dt
import json
import re
from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping

from .sealed import EXHIBIT_KIND_VENDOR_LOG as EXHIBIT_KIND

FORMAT = "kizari-vendor-log/0.1"
__all__ = ["EXHIBIT_KIND", "FORMAT", "SOURCE_BEDROCK", "SOURCE_CLAUDE", "Response", "VendorLog", "VendorLogError", "make_vendor_log", "read_vendor_log"]
SOURCE_CLAUDE = "claude-enterprise"
SOURCE_BEDROCK = "aws-bedrock"
SOURCES = (SOURCE_CLAUDE, SOURCE_BEDROCK)
BEDROCK_DELIVERIES = ("s3", "upload")
_ACCOUNT_RE = re.compile(r"^[0-9]{12}\Z")
_SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}\Z")

ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
_CHAT_MESSAGES = re.compile(r"^/v1/compliance/apps/chats/([A-Za-z0-9_.-]{1,200})/messages\Z")
_LOCAL_MESSAGES = re.compile(r"^/v1/compliance/apps/sessions/local/([A-Za-z0-9_.-]{1,200})/messages\Z")
CHAT_LIST = "/v1/compliance/apps/chats"
LOCAL_LIST = "/v1/compliance/apps/sessions/local"


class VendorLogError(ValueError):
    """A vendor log cannot be read one unambiguous way."""


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise VendorLogError(f"the key {k!r} appears twice in one object")
        out[k] = v
    return out


def _no_constant(name: str) -> Any:
    raise VendorLogError(f"{name} is not a JSON value")


def strict_json(raw: bytes | str) -> Any:
    """Parse JSON with no repeated keys at any depth and no NaN or Infinity."""
    try:
        return json.loads(raw, object_pairs_hook=_unique, parse_constant=_no_constant)
    except VendorLogError:
        raise
    except (ValueError, UnicodeDecodeError) as e:
        raise VendorLogError("not valid JSON") from e


def _time(value: Any) -> _dt.datetime | None:
    if not isinstance(value, str) or not value:
        return None
    s = value.strip()
    if s.endswith(("Z", "z")):
        s = s[:-1] + "+00:00"
    head, dot, rest = s.partition(".")
    if dot:  # Python reads at most 6 fractional digits
        digits = len(rest) - len(rest.lstrip("0123456789"))
        s = head + "." + rest[:min(digits, 6)] + rest[digits:]
    try:
        t = _dt.datetime.fromisoformat(s)
    except ValueError:
        return None
    return t if t.tzinfo else None


# ---------------------------------------------------------------- the model


@dataclass
class Gap:
    """Something the vendor's answers show is missing or shortened. ``what`` is a short code."""

    what: str
    detail: str = ""
    conversation: str | None = None
    message: str | None = None

    def to_json(self) -> dict:
        d: dict[str, Any] = {"what": self.what}
        if self.detail:
            d["detail"] = self.detail
        if self.conversation:
            d["conversation"] = self.conversation
        if self.message:
            d["message"] = self.message
        return d


@dataclass
class Message:
    message_id: str
    role: str
    created_at: str | None
    blocks: list[dict]
    files: list[dict] = field(default_factory=list)
    model: str | None = None
    deleted_at: str | None = None
    response: int | None = None          # the seq of the response it was read from

    def to_json(self) -> dict:
        d = {"message_id": self.message_id, "role": self.role, "created_at": self.created_at,
             "blocks": self.blocks, "files": self.files, "response": self.response}
        if self.model:
            d["model"] = self.model
        if self.deleted_at:
            d["deleted_at"] = self.deleted_at
        return d


@dataclass
class Conversation:
    conversation_id: str
    kind: str                            # "chat" or "local_session"
    title: str = ""
    model: str | None = None
    product_surface: str | None = None
    user_email: str | None = None
    user_id: str | None = None
    created_at: str | None = None
    updated_at: str | None = None
    deleted_at: str | None = None
    href: str | None = None
    messages: list[Message] = field(default_factory=list)
    details: dict = field(default_factory=dict)  # source specific facts (account, tokens); left out when empty

    @property
    def tool_calls(self) -> int:
        return sum(1 for m in self.messages for b in m.blocks if b.get("type") == "tool_use")

    def to_json(self) -> dict:
        return {"conversation_id": self.conversation_id, "kind": self.kind, "title": self.title,
                "model": self.model, "product_surface": self.product_surface, "user_email": self.user_email,
                "user_id": self.user_id, "created_at": self.created_at, "updated_at": self.updated_at,
                "deleted_at": self.deleted_at, "href": self.href, "tool_calls": self.tool_calls,
                "messages": [m.to_json() for m in self.messages],
                **({"details": self.details} if self.details else {})}


@dataclass
class VendorLog:
    header: dict
    conversations: list[Conversation]
    gaps: list[Gap]
    requests: int

    def to_json(self) -> dict:
        return {"vendor_log": self.header, "requests": self.requests,
                "conversations": [c.to_json() for c in self.conversations],
                "gaps": [g.to_json() for g in self.gaps],
                "evidence": "vendor_record"}

    def summary(self) -> dict:
        return {"log_id": self.header.get("log_id"), "source": self.header.get("source"),
                "subject": self.header.get("subject"), "window": self.header.get("window"),
                "imported_at": self.header.get("imported_at"), "requests": self.requests,
                "conversations": len(self.conversations),
                "messages": sum(len(c.messages) for c in self.conversations),
                "tool_calls": sum(c.tool_calls for c in self.conversations),
                "gaps": len(self.gaps), "evidence": "vendor_record"}


@dataclass
class Response:
    """One request made for the log and the answer received."""

    seq: int
    method: str
    path: str
    query: list[tuple[str, str]]
    status: int
    at: str
    body: str
    encoding: str | None = None  # "gzip": the bytes received were gzipped; body is their text
    sha256: str | None = None    # "sha256:<hex>" of the bytes as received, when they differ from body
    # Set when body holds only the in-scope records of the file received: counts of the file's records
    # and of those left out for another account or outside the window. Left out records are not kept.
    scoped: dict | None = None

    def to_json(self) -> dict:
        d = {"seq": self.seq, "method": self.method, "path": self.path,
             "query": [[k, v] for k, v in self.query], "status": self.status, "at": self.at,
             "body": self.body}
        if self.encoding:
            d["encoding"] = self.encoding
        if self.sha256:
            d["sha256"] = self.sha256
        if self.scoped is not None:
            d["scoped"] = dict(self.scoped)
        return d

    def param(self, name: str) -> str | None:
        for k, v in self.query:
            if k == name:
                return v
        return None


# ---------------------------------------------------------------- reading


def _header_problem(h: Any) -> str | None:
    if not isinstance(h, dict):
        return "the file needs a vendor_log header object"
    if h.get("format") != FORMAT:
        return f"the header's format must be {FORMAT}"
    if not isinstance(h.get("log_id"), str) or not ID_RE.match(h["log_id"]):
        return "the header needs a log_id of 1 to 128 letters, digits, '.', '_' or '-'"
    if h.get("source") not in SOURCES:
        return "the header's source must be one of: " + ", ".join(SOURCES)
    for k in ("tenant", "imported_at", "api_version"):
        if not isinstance(h.get(k), str) or not h[k]:
            return f"the header needs {k}"
    if _time(h["imported_at"]) is None:
        return "imported_at must be a time with an offset"
    w = h.get("window")
    if not isinstance(w, dict) or _time(w.get("from")) is None or _time(w.get("to")) is None:
        return "the header needs a window with from and to, each a time with an offset"
    if h["source"] != SOURCE_BEDROCK and _time(w["from"]) >= _time(w["to"]):
        return "the window's from must be before its to"
    s = h.get("subject")
    if h["source"] == SOURCE_BEDROCK:
        start, end = _exact(w["from"]), _exact(w["to"])
        if start is None or end is None or start >= end:
            return "the window's from and to must be exact times with an offset, from before to"
        if not isinstance(s, dict) or not isinstance(s.get("account"), str) or not _ACCOUNT_RE.match(s["account"]):
            return "the header needs a subject with the AWS account: 12 digits"
        if h.get("delivery") not in BEDROCK_DELIVERIES:
            return "the header's delivery must be one of: " + ", ".join(BEDROCK_DELIVERIES)
    elif not isinstance(s, dict) or not isinstance(s.get("email"), str) or "@" not in s["email"]:
        return "the header needs a subject with an email"
    if not isinstance(h.get("synthetic", False), bool):
        return "synthetic must be true or false"
    d = h.get("discovery")
    if d is not None and (not isinstance(d, dict) or not isinstance(d.get("kept"), bool)):
        return "discovery, when given, must say whether the list answers were kept (kept: true or false)"
    return None


def _responses(items: Any, header: Mapping[str, Any] | None = None) -> list[Response]:
    if not isinstance(items, list):
        raise VendorLogError("responses must be a list")
    header = header or {"source": SOURCE_CLAUDE}
    bedrock = header.get("source") == SOURCE_BEDROCK
    method_wanted = "FILE" if bedrock and header.get("delivery") == "upload" else "GET"
    out = []
    for i, r in enumerate(items):
        if not isinstance(r, dict):
            raise VendorLogError(f"response {i} is not an object")
        if r.get("seq") != i:
            raise VendorLogError(f"response {i} must have seq {i}: responses are kept in the order they were made")
        if r.get("method") != method_wanted:
            if method_wanted == "FILE":
                raise VendorLogError(f"response {i}: a log of uploaded files holds FILE entries only")
            raise VendorLogError(f"response {i}: only GET requests are made for a vendor log")
        path, query, status, at, body = r.get("path"), r.get("query"), r.get("status"), r.get("at"), r.get("body")
        if bedrock:
            ok = isinstance(path, str) and 0 < len(path) <= 1100 and not any(ord(c) < 32 for c in path)
            if ok and method_wanted == "GET":
                ok = path.startswith("/") and "/" in path[1:]
            if not ok:
                raise VendorLogError(f"response {i} needs the object or file it was read from")
        elif not isinstance(path, str) or not path.startswith("/v1/"):
            raise VendorLogError(f"response {i} needs the path it was read from")
        encoding, digest, scoped = r.get("encoding"), r.get("sha256"), r.get("scoped")
        if (encoding is not None or digest is not None or scoped is not None) and not bedrock:
            raise VendorLogError(f"response {i}: encoding, sha256 and scoped are kept for log files only")
        if scoped is not None:
            keys = ("records", "other_account", "outside_window")
            if not isinstance(scoped, dict) or set(scoped) != set(keys) or not all(
                    isinstance(scoped[k], int) and not isinstance(scoped[k], bool) and scoped[k] >= 0 for k in keys) \
                    or scoped["other_account"] + scoped["outside_window"] > scoped["records"]:
                raise VendorLogError(f"response {i}: scoped must count records, other_account and outside_window")
            if digest is None:
                raise VendorLogError(f"response {i}: a file kept in part needs the sha256 of the bytes received")
        if encoding not in (None, "gzip"):
            raise VendorLogError(f"response {i}: encoding, when given, must be gzip")
        if digest is not None and (not isinstance(digest, str) or not _SHA256_RE.match(digest)):
            raise VendorLogError(f"response {i}: sha256 must be 'sha256:' and 64 lower case hex digits")
        if encoding and digest is None:
            raise VendorLogError(f"response {i}: a gzipped file needs the sha256 of the bytes received")
        if not isinstance(query, list) or not all(isinstance(q, list) and len(q) == 2
                                                  and all(isinstance(x, str) for x in q) for q in query):
            raise VendorLogError(f"response {i}: query must be a list of [name, value] text pairs")
        if not isinstance(status, int) or isinstance(status, bool) or not 100 <= status <= 599:
            raise VendorLogError(f"response {i} needs the HTTP status received")
        if _time(at) is None:
            raise VendorLogError(f"response {i} needs the time it was received, with an offset")
        if not isinstance(body, str):
            raise VendorLogError(f"response {i} needs the body received, as text")
        out.append(Response(i, method_wanted, path, [(q[0], q[1]) for q in query], status, at, body,
                            encoding, digest, dict(scoped) if scoped is not None else None))
    return out


def _body(r: Response, gaps: list[Gap], conversation: str | None = None) -> dict | None:
    if r.status != 200:
        gaps.append(Gap("request_failed", f"response {r.seq} ({r.path}) answered {r.status}", conversation))
        return None
    try:
        doc = strict_json(r.body)
    except VendorLogError as e:
        gaps.append(Gap("unreadable_answer", f"response {r.seq}: {e}", conversation))
        return None
    if not isinstance(doc, dict):
        gaps.append(Gap("unreadable_answer", f"response {r.seq} is not a JSON object", conversation))
        return None
    return doc


def _s(v: Any) -> str | None:
    return v if isinstance(v, str) else None


def _block(b: Any, gaps: list[Gap], cid: str, mid: str) -> dict:
    if not isinstance(b, dict):
        gaps.append(Gap("unreadable_block", "a content block is not an object", cid, mid))
        return {"type": "unreadable"}
    t = b.get("type")
    truncated = b.get("truncated") is True
    if t == "text":
        out = {"type": "text", "text": _s(b.get("text")) or ""}
        if b.get("added_as_context") is True:
            out["added_as_context"] = True
            if not out["text"]:
                gaps.append(Gap("app_note_withheld", "the app added a note to this message that the vendor does"
                                " not export", cid, mid))
        if b.get("thinking_redacted") is True:
            out["thinking_redacted"] = True
            gaps.append(Gap("thinking_removed", "the vendor removed reasoning from this text", cid, mid))
        if truncated:
            out["truncated"] = True
            gaps.append(Gap("truncated", "text shortened by the vendor", cid, mid))
        return out
    if t == "tool_use":
        out = {"type": "tool_use", "id": _s(b.get("id")), "name": _s(b.get("name")) or "",
               "input": _s(b.get("input")) or ""}
        for k in ("integration_name", "mcp_server_url"):
            if _s(b.get(k)):
                out[k] = b[k]
        if truncated:
            out["truncated"] = True
            gaps.append(Gap("truncated", f"input of tool call {out['name']} shortened by the vendor", cid, mid))
        return out
    if t == "tool_result":
        items = b.get("content") if isinstance(b.get("content"), list) else []
        texts = [i.get("text") for i in items if isinstance(i, dict) and isinstance(i.get("text"), str)]
        out = {"type": "tool_result", "tool_use_id": _s(b.get("tool_use_id")), "name": _s(b.get("name")) or "",
               "is_error": b.get("is_error") is True, "text": "\n".join(texts)}
        for k in ("integration_name", "mcp_server_url"):
            if _s(b.get(k)):
                out[k] = b[k]
        if truncated:
            out["truncated"] = True
            gaps.append(Gap("truncated", f"result of tool call {out['name']} shortened by the vendor", cid, mid))
        return out
    gaps.append(Gap("unknown_block", f"a content block of type {t!r} is kept but not read", cid, mid))
    return {"type": "unknown", "vendor_type": t if isinstance(t, str) else None}


def _files(m: Mapping[str, Any], gaps: list[Gap], cid: str, mid: str) -> list[dict]:
    out = []
    for key, kind in (("files", "upload"), ("generated_files", "generated"), ("artifacts", "artifact")):
        items = m.get(key)
        if not isinstance(items, list):
            continue
        for f in items:
            if not isinstance(f, dict):
                continue
            entry = {"kind": kind, "id": _s(f.get("id")),
                     "name": _s(f.get("filename")) or _s(f.get("title")) or ""}
            for k in ("md5", "mime_type", "size_bytes", "version_id", "artifact_type"):
                if f.get(k) is not None:
                    entry[k] = f[k]
            out.append(entry)
            gaps.append(Gap("file_not_imported", f"{kind} {entry['name'] or entry['id']}: listed, content not"
                                                 " imported", cid, mid))
    return out


def _within(created: str | None, window: tuple[_dt.datetime, _dt.datetime]) -> bool:
    t = _time(created)
    return t is None or window[0] <= t < window[1]


def _chats(responses: list[Response], gaps: list[Gap], window) -> list[Conversation]:
    by_id: dict[str, Conversation] = {}
    pages: dict[str, list[Response]] = {}
    for r in responses:
        m = _CHAT_MESSAGES.match(r.path)
        if m:
            pages.setdefault(m.group(1), []).append(r)
    for cid, rs in pages.items():
        conv = by_id.setdefault(cid, Conversation(cid, "chat"))
        seen: set[str] = set()
        last_more = False
        for r in rs:
            doc = _body(r, gaps, cid)
            if doc is None:
                continue
            if doc.get("id") != cid:
                gaps.append(Gap("mismatched_answer", f"response {r.seq} is about {doc.get('id')!r}, not this chat",
                                cid))
                continue
            conv.title = _s(doc.get("name")) or conv.title
            conv.model = _s(doc.get("model")) or conv.model
            conv.href = _s(doc.get("href")) or conv.href
            conv.created_at = _s(doc.get("created_at")) or conv.created_at
            conv.updated_at = _s(doc.get("updated_at")) or conv.updated_at
            if _s(doc.get("deleted_at")):
                conv.deleted_at = doc["deleted_at"]
            user = doc.get("user")
            if isinstance(user, dict):
                conv.user_email = _s(user.get("email_address")) or conv.user_email
                conv.user_id = _s(user.get("id")) or conv.user_id
            for raw in doc.get("chat_messages") or []:
                if not isinstance(raw, dict) or not isinstance(raw.get("id"), str):
                    gaps.append(Gap("unreadable_message", f"response {r.seq} holds a message without an id", cid))
                    continue
                mid = raw["id"]
                if mid in seen:
                    continue
                seen.add(mid)
                if not _within(_s(raw.get("created_at")), window):
                    continue
                msg = Message(mid, _s(raw.get("role")) or "", _s(raw.get("created_at")),
                              [_block(b, gaps, cid, mid) for b in (raw.get("content") or [])],
                              _files(raw, gaps, cid, mid), deleted_at=_s(raw.get("deleted_at")), response=r.seq)
                if msg.deleted_at:
                    gaps.append(Gap("deleted", "the message was deleted; the vendor returns it without content",
                                    cid, mid))
                conv.messages.append(msg)
            last_more = doc.get("has_more") is True
        if last_more:
            gaps.append(Gap("pages_missing", "the vendor said more messages exist; they were not read", cid))
        if conv.deleted_at:
            gaps.append(Gap("deleted", "the chat was deleted; the vendor returns its messages without content", cid))
    return list(by_id.values())


def _local_sessions(responses: list[Response], gaps: list[Gap], window) -> list[Conversation]:
    by_id: dict[str, Conversation] = {}
    pages: dict[str, list[Response]] = {}
    for r in responses:
        m = _LOCAL_MESSAGES.match(r.path)
        if m:
            pages.setdefault(m.group(1), []).append(r)
    for sid, rs in pages.items():
        conv = by_id.setdefault(sid, Conversation(sid, "local_session"))
        seen: set[str] = set()
        last_next = None
        for r in rs:
            doc = _body(r, gaps, sid)
            if doc is None:
                continue
            sess = doc.get("session")
            if isinstance(sess, dict) and sess.get("id") not in (None, sid):
                gaps.append(Gap("mismatched_answer", f"response {r.seq} is about {sess.get('id')!r}, not this"
                                                     " session", sid))
                continue
            if isinstance(sess, dict):
                conv.product_surface = _s(sess.get("product_surface")) or conv.product_surface
                conv.created_at = _s(sess.get("created_at")) or conv.created_at
                conv.updated_at = _s(sess.get("updated_at")) or conv.updated_at
                user = sess.get("user")
                if isinstance(user, dict):
                    conv.user_id = _s(user.get("id")) or conv.user_id
                if sess.get("truncated") is True:
                    gaps.append(Gap("session_truncated", "the session has more calls than the vendor returns", sid))
            for raw in doc.get("data") or []:
                if not isinstance(raw, dict) or not isinstance(raw.get("id"), str):
                    gaps.append(Gap("unreadable_message", f"response {r.seq} holds a message without an id", sid))
                    continue
                mid = raw["id"]
                if mid in seen:
                    continue
                seen.add(mid)
                if not _within(_s(raw.get("created_at")), window):
                    continue
                msg = Message(mid, _s(raw.get("role")) or "", _s(raw.get("created_at")),
                              [_block(b, gaps, sid, mid) for b in (raw.get("content") or [])],
                              model=_s(raw.get("model")), response=r.seq)
                prov = raw.get("provenance")
                if isinstance(prov, dict):
                    if prov.get("type") == "content_unavailable":
                        gaps.append(Gap("content_unavailable", _s(prov.get("reason")) or "", sid, mid))
                    elif isinstance(prov.get("type"), str):
                        msg.blocks.insert(0, {"type": "provenance", "value": prov["type"]})
                conv.messages.append(msg)
            last_next = _s(doc.get("next_page"))
        if last_next:
            gaps.append(Gap("pages_missing", "the vendor said more of the session exists; it was not read", sid))
    return list(by_id.values())


def _listing_gaps(responses: list[Response], gaps: list[Gap], discovery: Any = None) -> dict[str, dict]:
    """Conversation metadata from the list answers; a listing that stopped early is a gap.

    A log made by hosted Kizari keeps no list answers: the lists hold other members' conversations.
    Its header says so under ``discovery``, with whether the lists were read to their end."""
    meta: dict[str, dict] = {}
    if isinstance(discovery, dict) and discovery.get("kept") is False:
        if discovery.get("incomplete") is not False:
            gaps.append(Gap("listing_incomplete", "the lists used to find the member's conversations stopped before"
                                                  " their end, or whether they did is not stated"))
        return meta
    for path, key in ((CHAT_LIST, "chat"), (LOCAL_LIST, "local_session")):
        lists = [r for r in responses if r.path == path]
        if not lists:
            gaps.append(Gap("not_listed", f"no {key.replace('_', ' ')}s were listed for this log"))
            continue
        last = None
        for r in lists:
            doc = _body(r, gaps)
            if doc is None:
                continue
            for item in doc.get("data") or []:
                if isinstance(item, dict) and isinstance(item.get("id"), str):
                    meta[item["id"]] = item
            last = doc
        if last is not None and (last.get("has_more") is True or _s(last.get("next_page"))):
            gaps.append(Gap("listing_incomplete", f"the list of {key.replace('_', ' ')}s stopped before its end"))
    return meta


# ---------------------------------------------------------------- Amazon Bedrock invocation logs


def _records(r: Response, gaps: list[Gap]) -> list[Any]:
    """The records in one log file: JSON lines, a JSON array, or one object."""
    if r.status != 200:
        gaps.append(Gap("request_failed", f"response {r.seq} ({r.path}) answered {r.status}"))
        return []
    text = r.body.strip()
    if not text:
        return []
    try:
        doc = strict_json(text)
        return doc if isinstance(doc, list) else [doc]
    except VendorLogError:
        pass
    out = []
    # Records are separated by LF only: U+2028 and other characters str.splitlines() breaks on can sit
    # unescaped inside a JSON string.
    for n, line in enumerate(text.split("\n"), 1):
        if not line.strip():
            continue
        try:
            out.append(strict_json(line))
        except VendorLogError as e:
            gaps.append(Gap("unreadable_answer", f"response {r.seq} line {n}: {e}"))
    return out


def _json_text(v: Any) -> str:
    return v if isinstance(v, str) else json.dumps(v, ensure_ascii=False, sort_keys=True)


def _bedrock_block(b: Any, gaps: list[Gap], rid: str, mid: str) -> dict:
    """One content block, in the Converse shape or the Anthropic Messages shape, read into the vendor log's shape."""
    if isinstance(b, str):
        return {"type": "text", "text": b}
    if not isinstance(b, dict):
        gaps.append(Gap("unreadable_block", "a content block is not an object", rid, mid))
        return {"type": "unreadable"}
    t = b.get("type")
    if t == "text" or (t is None and isinstance(b.get("text"), str) and len(b) == 1):
        return {"type": "text", "text": _s(b.get("text")) or ""}
    if t == "tool_use":
        return {"type": "tool_use", "id": _s(b.get("id")), "name": _s(b.get("name")) or "",
                "input": _json_text(b.get("input", ""))}
    if isinstance(b.get("toolUse"), dict):
        u = b["toolUse"]
        return {"type": "tool_use", "id": _s(u.get("toolUseId")), "name": _s(u.get("name")) or "",
                "input": _json_text(u.get("input", ""))}
    if t == "tool_result" or isinstance(b.get("toolResult"), dict):
        u = b if t == "tool_result" else b["toolResult"]
        content = u.get("content")
        items = [content] if isinstance(content, str) else content if isinstance(content, list) else []
        texts = []
        for i in items:
            if isinstance(i, str):
                texts.append(i)
            elif isinstance(i, dict) and isinstance(i.get("text"), str):
                texts.append(i["text"])
            elif isinstance(i, dict) and "json" in i:
                texts.append(_json_text(i["json"]))
            else:
                gaps.append(Gap("unknown_block", "part of a tool result that is not text is kept in the file but"
                                " not read", rid, mid))
        return {"type": "tool_result", "tool_use_id": _s(u.get("tool_use_id")) or _s(u.get("toolUseId")),
                "name": "", "is_error": u.get("is_error") is True or u.get("status") == "error",
                "text": "\n".join(texts)}
    kind = t if isinstance(t, str) else next((k for k in b if isinstance(k, str)), None)
    gaps.append(Gap("unknown_block", f"a content block of type {kind!r} is kept in the file but not read", rid, mid))
    return {"type": "unknown", "vendor_type": kind}


def _bedrock_content(content: Any, gaps: list[Gap], rid: str, mid: str) -> list[dict]:
    if isinstance(content, str):
        return [{"type": "text", "text": content}]
    if isinstance(content, list):
        return [_bedrock_block(b, gaps, rid, mid) for b in content]
    gaps.append(Gap("unreadable_message", "a message has no readable content", rid, mid))
    return []


def _bedrock_input(body: Any, rid: str, at: str | None, seq: int, gaps: list[Gap]) -> list[Message]:
    if not isinstance(body, dict):
        gaps.append(Gap("body_not_read", "the request body is not a JSON object; it is kept in the file", rid))
        return []
    out: list[Message] = []
    system = body.get("system")
    if isinstance(system, str) and system:
        out.append(Message(f"{rid}.system", "system", at, [{"type": "text", "text": system}], response=seq))
    elif isinstance(system, list) and system:
        mid = f"{rid}.system"
        out.append(Message(mid, "system", at, _bedrock_content(system, gaps, rid, mid), response=seq))
    messages = body.get("messages")
    if isinstance(messages, list):
        for n, m in enumerate(messages):
            mid = f"{rid}.in{n}"
            if not isinstance(m, dict):
                gaps.append(Gap("unreadable_message", "a request message is not an object", rid, mid))
                continue
            out.append(Message(mid, _s(m.get("role")) or "", at, _bedrock_content(m.get("content"), gaps, rid, mid),
                               response=seq))
        return out
    for key in ("prompt", "inputText"):
        if isinstance(body.get(key), str):
            out.append(Message(f"{rid}.in0", "user", at, [{"type": "text", "text": body[key]}], response=seq))
            return out
    gaps.append(Gap("body_not_read", "the request body is in a form this reader does not know; it is kept in the"
                                     " file", rid))
    return out


def _bedrock_output(body: Any, rid: str, at: str | None, seq: int, gaps: list[Gap]) -> list[Message]:
    mid = f"{rid}.out"
    if isinstance(body, list):
        gaps.append(Gap("stream_not_assembled", "the answer was streamed; its chunks are kept in the file but not"
                                                " put together", rid, mid))
        return []
    if not isinstance(body, dict):
        gaps.append(Gap("body_not_read", "the answer body is not a JSON object; it is kept in the file", rid, mid))
        return []
    conv = body.get("output")
    if isinstance(conv, dict) and isinstance(conv.get("message"), dict):  # Converse
        m = conv["message"]
        return [Message(mid, _s(m.get("role")) or "assistant", at, _bedrock_content(m.get("content"), gaps, rid, mid),
                        response=seq)]
    if body.get("type") == "message" and "content" in body:  # Anthropic Messages
        return [Message(mid, _s(body.get("role")) or "assistant", at,
                        _bedrock_content(body.get("content"), gaps, rid, mid), response=seq)]
    results = body.get("results")
    if isinstance(results, list) and results and isinstance(results[0], dict) \
            and isinstance(results[0].get("outputText"), str):  # Titan text
        return [Message(mid, "assistant", at, [{"type": "text", "text": results[0]["outputText"]}], response=seq)]
    if isinstance(body.get("generation"), str):  # Llama
        return [Message(mid, "assistant", at, [{"type": "text", "text": body["generation"]}], response=seq)]
    gaps.append(Gap("body_not_read", "the answer body is in a form this reader does not know; it is kept in the"
                                     " file", rid, mid))
    return []


def _int(v: Any) -> int | None:
    return v if isinstance(v, int) and not isinstance(v, bool) else None


def _exact(value: Any) -> str | None:
    """A time in the outcomes package's exact UTC form (nanoseconds kept), or None."""
    from .outcomes.case import utc
    from .outcomes.model import OutcomeError

    try:
        return utc(value)
    except OutcomeError:
        return None


def _invocations(responses: list[Response], gaps: list[Gap], window: tuple[str, str],
                 account: str) -> list[Conversation]:
    by_id: dict[str, tuple[Conversation, Any]] = {}
    other_account = outside = 0
    for r in responses:
        if r.scoped and (r.scoped["other_account"] or r.scoped["outside_window"]):
            gaps.append(Gap("left_out_when_kept", f"file {r.path}: {r.scoped['other_account']} record(s) for another"
                            f" account and {r.scoped['outside_window']} outside the window were left out when the file"
                            f" was kept; the bytes received have {r.sha256}"))
        for n, rec in enumerate(_records(r, gaps)):
            if not isinstance(rec, dict) or rec.get("schemaType") != "ModelInvocationLog":
                gaps.append(Gap("unreadable_record", f"response {r.seq} record {n} is not a model invocation"
                                                     " record"))
                continue
            rid = rec.get("requestId")
            if not isinstance(rid, str) or not ID_RE.match(rid):
                gaps.append(Gap("unreadable_record", f"response {r.seq} record {n} has no usable requestId"))
                continue
            if rec.get("accountId") != account:
                other_account += 1
                continue
            at = _s(rec.get("timestamp"))
            exact = _exact(at)
            if exact is None:
                gaps.append(Gap("unreadable_record", f"response {r.seq} record {n} has no time with an offset", rid))
                continue
            if not window[0] <= exact < window[1]:
                outside += 1
                continue
            if rid in by_id:
                if by_id[rid][1] != rec:
                    gaps.append(Gap("conflicting_copies", f"response {r.seq} holds a different record for this"
                                                          " request; the first one read is shown", rid))
                continue
            ident = rec.get("identity") if isinstance(rec.get("identity"), dict) else {}
            inp = rec.get("input") if isinstance(rec.get("input"), dict) else {}
            outp = rec.get("output") if isinstance(rec.get("output"), dict) else {}
            conv = Conversation(rid, "model_invocation", title=_s(rec.get("operation")) or "",
                                model=_s(rec.get("modelId")), user_id=_s(ident.get("arn")), created_at=at)
            conv.details = {k: v for k, v in (
                ("operation", _s(rec.get("operation"))), ("account", account), ("region", _s(rec.get("region"))),
                ("principal", _s(ident.get("arn"))), ("input_tokens", _int(inp.get("inputTokenCount"))),
                ("output_tokens", _int(outp.get("outputTokenCount"))),
                ("schema_version", _s(rec.get("schemaVersion"))), ("error_code", _s(rec.get("errorCode"))),
                ("file", r.seq)) if v is not None}
            if _s(inp.get("inputBodyS3Path")) and "inputBodyJson" not in inp:
                gaps.append(Gap("body_elsewhere", "the request was over Bedrock's size limit and was written to a"
                                                  " separate object, which this log does not hold", rid))
            else:
                conv.messages.extend(_bedrock_input(inp.get("inputBodyJson"), rid, at, r.seq, gaps))
            if _s(outp.get("outputBodyS3Path")) and "outputBodyJson" not in outp:
                gaps.append(Gap("body_elsewhere", "the answer was over Bedrock's size limit and was written to a"
                                                  " separate object, which this log does not hold", rid))
            elif "outputBodyJson" in outp:
                conv.messages.extend(_bedrock_output(outp["outputBodyJson"], rid, at, r.seq, gaps))
            else:
                gaps.append(Gap("no_answer", "the record holds no answer body", rid))
            by_id[rid] = (conv, rec)
    if other_account:
        gaps.append(Gap("other_account", f"{other_account} record(s) for another AWS account were left out unread"))
    if outside:
        gaps.append(Gap("outside_window", f"{outside} record(s) outside the log's window were left out"))
    return [c for c, _ in by_id.values()]


NOT_IN_RECORD = {
    SOURCE_CLAUDE: "the vendor never returns thinking, system prompts, tool definitions or images; tool results"
                   " hold their text only",
    SOURCE_BEDROCK: "Bedrock logs only calls to the model runtime (InvokeModel, Converse and their streaming forms),"
                    " and only while invocation logging is on; agent, knowledge base and flow calls are not in it,"
                    " and images, documents and tool definitions are kept in the file but not read",
}


def read_vendor_log(raw: bytes | str) -> VendorLog:
    """Read a vendor log file. Raises VendorLogError when the file itself is not well formed.

    What the vendor's answers leave out does not raise: it is listed in ``gaps``.
    """
    doc = strict_json(raw)
    if not isinstance(doc, dict) or set(doc) - {"vendor_log", "responses"}:
        raise VendorLogError("a vendor log holds only vendor_log and responses")
    problem = _header_problem(doc.get("vendor_log"))
    if problem:
        raise VendorLogError(problem)
    header = doc["vendor_log"]
    responses = _responses(doc.get("responses"), header)
    window = (_time(header["window"]["from"]), _time(header["window"]["to"]))
    gaps: list[Gap] = []
    if header["source"] == SOURCE_BEDROCK:
        if not responses:
            gaps.append(Gap("not_listed", "the log holds no files"))
        convs = _invocations(responses, gaps, (_exact(header["window"]["from"]), _exact(header["window"]["to"])),
                             header["subject"]["account"])
        gaps.append(Gap("not_in_vendor_record", NOT_IN_RECORD[SOURCE_BEDROCK]))
        convs.sort(key=lambda c: (c.created_at or "", c.conversation_id))
        return VendorLog(dict(header), convs, gaps, len(responses))
    meta = _listing_gaps(responses, gaps, header.get("discovery"))
    convs = _chats(responses, gaps, window) + _local_sessions(responses, gaps, window)
    for c in convs:
        m = meta.get(c.conversation_id)
        if not m:
            continue
        user = m.get("user")
        if isinstance(user, dict):
            c.user_email = c.user_email or _s(user.get("email_address"))
            c.user_id = c.user_id or _s(user.get("id"))
        c.product_surface = c.product_surface or _s(m.get("product_surface"))
        c.title = c.title or _s(m.get("name")) or ""
    gaps.append(Gap("not_in_vendor_record", NOT_IN_RECORD[SOURCE_CLAUDE]))
    convs.sort(key=lambda c: (c.created_at or "", c.conversation_id))
    return VendorLog(dict(header), convs, gaps, len(responses))


def make_vendor_log(header: Mapping[str, Any], responses: Iterable[Response]) -> bytes:
    """The file's bytes: the header and the responses in order, as one JSON object."""
    doc = {"vendor_log": dict(header), "responses": [r.to_json() for r in responses]}
    raw = json.dumps(doc, ensure_ascii=False, separators=(",", ":"), sort_keys=False).encode()
    read_vendor_log(raw)  # never write a file the reader refuses
    return raw
