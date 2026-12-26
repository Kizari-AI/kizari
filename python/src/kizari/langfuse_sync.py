"""``kizari sync langfuse``: finished Langfuse traces sent to your Kizari organisation as runs.

This runs on your side, next to a Langfuse Cloud project or a self-hosted Langfuse v4 server
(v3 does not have the read this uses). It talks to two addresses only: the Langfuse host you
name and the Kizari address you logged in to. The Langfuse key is sent to Langfuse alone.

Observations are listed through ``GET /api/public/v2/observations`` in time windows, oldest
first, from where the last sync stopped. A trace is sent once nothing in it has started or
ended for 30 minutes. It is read with no lower time bound and built into one run with
:mod:`kizari.importers.langfuse`: unsigned third-party evidence. The run id follows from the
organisation, the project and the trace id, the same way the hosted Langfuse Cloud sync names
its runs, and so does every event id. Sending a trace again is therefore a repeat the server
accepts, not a second run.

What was done is kept in a small state file (ids and times, no content), saved after every
trace, so a sync that stopped half way goes on from there. One sync of a project runs at a
time on a machine.

A run of more than one batch can be stored in part when an upload breaks off, and Langfuse may
show more of the trace by the next sync. So the exact run is written to a private file before it
is sent, sent again from that file until the server has all of it, and then deleted. The same
file answers a refusal that does not say why (``not_accepted``, which a send only key gets for
anything that depends on stored runs).
"""

from __future__ import annotations

import base64
import contextlib
import datetime as dt
import errno
import hashlib
import json
import os
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Callable, Iterable, Iterator, Mapping

from ._version import __version__
from .events import event_hash

STATE_FORMAT = "kizari-langfuse-sync/1"
LIST_FIELDS = "core"
TRACE_FIELDS = "core,basic,time,io,metadata,model,usage,trace_context"
PAGE_SIZE = 1000
MAX_BODY = 32 * 1024 * 1024          # one page of observations
MAX_LIST_ROWS = 20_000               # listed in one window before the window is narrowed
MAX_TRACE_ROWS = 20_000              # observations of one trace
MAX_TRACE_BYTES = 128 * 1024 * 1024  # all pages of one trace together
SETTLE = dt.timedelta(minutes=30)    # a trace is sent once nothing in it started or ended for this long
MARGIN = dt.timedelta(minutes=15)    # each sync also lists this far back, for observations shown late
BACKFILL = dt.timedelta(days=1)      # how far the first sync looks back
SPAN = dt.timedelta(hours=6)         # longest interval listed at once
MIN_PIECE = dt.timedelta(seconds=1)
KEEP_DONE = dt.timedelta(days=30)    # how long a finished trace is remembered, to notice late activity
MAX_TRIES = 5                        # syncs that send a run again after a 409 that does not say why
# What an answer about one trace means. These statuses judge the batch alone, so sending it again
# changes nothing.
BATCH_REFUSED = (400, 413, 422)
# 409 with one of these codes: another version of the run is stored. Any other 409 can be two
# writers at once or another version; a send only key is told "not_accepted" for both.
OTHER_VERSION = ("event_id_conflict", "chain_broken", "mixed_signing", "unsigned_events")
# Anything else (no answer, a key that may not send, the plan's limit, a server fault) stops the sync.


class LangfuseSyncError(RuntimeError):
    pass


class SyncRunning(LangfuseSyncError):
    """Another sync of the same project is running on this machine."""


class _TooMany(Exception):
    pass


class _TooLarge(Exception):
    pass


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """The key goes only to the host that was named, never to where a redirect points."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401
        return None


def iso(t: dt.datetime) -> str:
    return t.astimezone(dt.timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def parse_time(value: Any) -> dt.datetime | None:
    if not isinstance(value, str) or not value:
        return None
    s = value.strip().replace(" ", "T", 1)
    if s.endswith(("Z", "z")):
        s = s[:-1] + "+00:00"
    head, dot, rest = s.partition(".")
    if dot:  # Python 3.10 reads exactly 3 or 6 fractional digits
        digits = len(rest) - len(rest.lstrip("0123456789"))
        s = head + "." + rest[:min(digits, 6)].ljust(6, "0") + rest[digits:]
    try:
        t = dt.datetime.fromisoformat(s)
    except ValueError:
        return None
    return t if t.tzinfo else t.replace(tzinfo=dt.timezone.utc)


def _one_spelling(u: urllib.parse.SplitResult) -> str:
    """An http(s) address without a default port, a final dot or slash, or a user and password."""
    name = (u.hostname or "").rstrip(".")
    if ":" in name:
        name = f"[{name}]"
    if u.port is not None and u.port != {"https": 443, "http": 80}.get(u.scheme):
        name += f":{u.port}"
    return f"{u.scheme}://{name}{u.path.rstrip('/')}"


def check_host(host: str, *, allow_http: bool = False) -> str:
    """The host as it is used and named, or an error. The Langfuse key travels to it."""
    h = (host or "").strip().rstrip("/")
    if h and "://" not in h:
        h = "https://" + h
    try:
        u = urllib.parse.urlsplit(h)
        _ = u.port  # raises when it is not a port
    except ValueError:
        raise LangfuseSyncError(f"{host!r} is not an address") from None
    if u.scheme not in ("http", "https") or not u.hostname or u.query or u.fragment or u.username or u.password:
        raise LangfuseSyncError("give the address of your Langfuse, for example https://cloud.langfuse.com")
    if u.scheme == "http" and u.hostname not in ("localhost", "127.0.0.1", "::1") and not allow_http:
        raise LangfuseSyncError("the Langfuse address must use https, or add --allow-http if the network between"
                                " this machine and Langfuse is yours (the key is sent unencrypted)")
    return _one_spelling(u)  # runs are named after it


def run_id_for(tenant_id: str, host: str, project_id: str, trace_id: str) -> str:
    """The run a trace is stored as. The hosted sync uses the same rule (a test compares them)."""
    digest = hashlib.sha256("\0".join((tenant_id, host, project_id, trace_id)).encode()).hexdigest()
    return "lf_" + digest[:32]


class LangfuseReader:
    """Reads one Langfuse project. ``user`` is its project id or public key, ``secret`` its secret key."""

    def __init__(self, host: str, user: str, secret: str, *, timeout: float = 60.0):
        self.host = host
        self._auth = "Basic " + base64.b64encode(f"{user}:{secret}".encode()).decode()
        self.timeout = timeout
        self.last_size = 0
        self._opener = urllib.request.build_opener(_NoRedirect())

    def _get(self, path: str, params: Mapping[str, Any] | None = None) -> dict:
        url = self.host + path + (f"?{urllib.parse.urlencode(params)}" if params else "")
        req = urllib.request.Request(url, headers={"Authorization": self._auth, "Accept": "application/json",
                                                   "User-Agent": f"kizari/{__version__}"})
        try:
            with self._opener.open(req, timeout=self.timeout) as resp:
                body = resp.read(MAX_BODY + 1)
        except urllib.error.HTTPError as e:
            if e.code in (401, 403):
                raise LangfuseSyncError("Langfuse refused the key for this project") from None
            if e.code == 404 and path.startswith("/api/public/v2/"):
                raise LangfuseSyncError("this Langfuse does not offer the observations read of version 4."
                                        " Self-hosted Langfuse needs version 4 or later") from None
            if e.code == 429:
                raise LangfuseSyncError("Langfuse asked to slow down; run the sync again later") from None
            if 300 <= e.code < 400:
                raise LangfuseSyncError("Langfuse answered with a redirect, which is not followed;"
                                        " give the address it redirects to") from None
            raise LangfuseSyncError(f"Langfuse answered {e.code}") from None
        except OSError as e:  # URLError, timeouts and connection errors
            raise LangfuseSyncError(f"cannot reach Langfuse at {self.host}: {getattr(e, 'reason', e)}") from None
        if len(body) > MAX_BODY:
            raise _TooLarge()
        self.last_size = len(body)
        try:
            data = json.loads(body)
        except ValueError:
            data = None
        if not isinstance(data, dict) or not isinstance(data.get("data"), list):
            raise LangfuseSyncError("Langfuse did not answer as expected; check the address")
        return data

    def project_id(self) -> str:
        rows = self._get("/api/public/projects")["data"]
        if len(rows) != 1 or not isinstance(rows[0], dict) or not rows[0].get("id"):
            raise LangfuseSyncError("this key does not belong to one project; use a project's key")
        return str(rows[0]["id"])

    def observations(self, start: dt.datetime | None, end: dt.datetime, *, trace_id: str | None = None,
                     fields: str = LIST_FIELDS, max_rows: int = MAX_LIST_ROWS,
                     max_bytes: int | None = None) -> list[dict]:
        """Every observation that started in [start, end), across pages (a page may be empty and not the last).

        With no ``start`` Langfuse returns everything its plan and retention still show.
        """
        params: dict[str, Any] = {"toStartTime": iso(end), "fields": fields, "limit": PAGE_SIZE}
        if start is not None:
            params["fromStartTime"] = iso(start)
        if trace_id is not None:
            params["traceId"] = trace_id
        rows: list[dict] = []
        seen: set[str] = set()
        total = 0
        while True:
            try:
                page = self._get("/api/public/v2/observations", params)
            except _TooLarge:
                if params["limit"] <= 1:
                    raise
                params["limit"] = max(1, params["limit"] // 2)
                continue
            total += self.last_size
            if max_bytes is not None and total > max_bytes:
                raise _TooLarge()
            rows += [r for r in page["data"] if isinstance(r, dict) and r.get("traceId") is not None]
            if len(rows) > max_rows:
                raise _TooMany()
            meta = page.get("meta")
            cursor = meta.get("cursor") if isinstance(meta, dict) else None
            if not cursor:
                return rows
            if cursor in seen:
                raise LangfuseSyncError("Langfuse repeated a page, so the list of observations is not complete")
            seen.add(cursor)
            params["cursor"] = cursor


def _span(rows: Iterable[Mapping[str, Any]]) -> dict[str, tuple[dt.datetime, dt.datetime]]:
    """trace id -> (first start, latest start or end) over the rows given."""
    out: dict[str, tuple[dt.datetime, dt.datetime]] = {}
    for r in rows:
        start = parse_time(r.get("startTime"))
        if start is None:
            continue
        last = max(start, parse_time(r.get("endTime")) or start)
        tid = str(r["traceId"])
        a, b = out.get(tid, (start, last))
        out[tid] = (min(a, start), max(b, last))
    return out


def _write_private(path: Path, data: bytes) -> None:
    """Replace ``path`` in one step, readable by this user only."""
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, tmp = tempfile.mkstemp(prefix=path.stem + ".", suffix=".tmp", dir=path.parent)  # mode 0600
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


@contextlib.contextmanager
def only_one(path: Path) -> Iterator[None]:
    """Held for a whole sync, from before ``path`` is read. Raises SyncRunning when another one holds it.

    The system releases the lock when the process ends, however it ends. The lock file stays.
    """
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    with open(path.with_suffix(".lock"), "a+b") as f:
        try:
            if os.name == "nt":
                import msvcrt

                f.seek(0)
                msvcrt.locking(f.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl

                fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as e:
            if e.errno in (errno.EAGAIN, errno.EACCES, errno.EDEADLK):
                raise SyncRunning("another sync of this project is still running; nothing was done") from None
            raise LangfuseSyncError(f"cannot lock {path.parent}: {e}. Choose a folder on a local disk"
                                    " with --state") from None
        try:
            yield
        finally:
            if os.name == "nt":
                f.seek(0)
                msvcrt.locking(f.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                fcntl.flock(f, fcntl.LOCK_UN)


def _head(run: Any) -> str:
    """The hash of the last event. It covers every event before it, with its time and payload hash."""
    return event_hash(run.events[-1])


class SyncState:
    """How far a project was listed, the traces still waiting, the runs whose upload is not
    confirmed, and the traces dealt with. The runs themselves are in files next to it."""

    def __init__(self, path: Path, data: dict | None = None):
        self.path = path
        self.folder = path.with_suffix(".unsent")
        d = data or {}
        self.synced_to: dt.datetime | None = parse_time(d.get("synced_to"))
        self.pending: dict[str, str] = dict(d.get("pending") or {})
        self.unsent: dict[str, dict] = dict(d.get("unsent") or {})
        self.done: dict[str, dict] = dict(d.get("done") or {})

    @classmethod
    def load(cls, path: Path) -> "SyncState":
        if not path.exists():
            return cls(path)
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if data.get("format") != STATE_FORMAT:
                raise ValueError("not a sync state file")
            return cls(path, data)
        except (OSError, ValueError, AttributeError, TypeError) as e:
            raise LangfuseSyncError(f"cannot read {path}: {e}. Move it away to start again, and name how far back"
                                    " to look with --since: runs already sent are not added twice, but a trace"
                                    " that was waiting is found again only if --since reaches it") from None

    def save(self, now: dt.datetime) -> None:
        self.done = {k: v for k, v in self.done.items() if (parse_time(v.get("at")) or now) > now - KEEP_DONE}
        _write_private(self.path, json.dumps(
            {"format": STATE_FORMAT, "synced_to": iso(self.synced_to) if self.synced_to else None,
             "pending": self.pending, "unsent": self.unsent, "done": self.done}, indent=1).encode())

    def run_file(self, tid: str) -> Path:
        return self.folder / (hashlib.sha256(tid.encode()).hexdigest()[:32] + ".json")

    def keep_run(self, tid: str, run: Any, only: str | None = None) -> str | None:
        """Write the exact run to be sent; returns the hash of the file.

        With ``only``, nothing is written and None returned unless the file has that hash.
        """
        data = json.dumps({"events": run.events, "blobs": {h: base64.b64encode(b).decode("ascii")
                                                           for h, b in sorted(run.blobs.items())}}).encode()
        sha256 = hashlib.sha256(data).hexdigest()
        if only is not None and sha256 != only:
            return None
        _write_private(self.run_file(tid), data)
        return sha256

    def kept_run(self, tid: str, sha256: str) -> Any:
        """The run as it was first sent, or None when the file is gone or not the one written."""
        try:
            data = self.run_file(tid).read_bytes()
        except OSError:
            return None
        if hashlib.sha256(data).hexdigest() != sha256:
            return None
        d = json.loads(data)
        return SimpleNamespace(events=d["events"], blobs={h: base64.b64decode(b) for h, b in d["blobs"].items()})

    def tidy(self) -> None:
        """Delete run files nothing refers to any more."""
        wanted = {self.run_file(t).name for t in (*self.unsent, *(t for t, d in self.done.items() if d.get("sha256")))}
        if self.folder.is_dir():
            for f in self.folder.iterdir():
                if f.name not in wanted:
                    f.unlink(missing_ok=True)
            with contextlib.suppress(OSError):  # not empty
                self.folder.rmdir()


def sync(reader: Any, *, tenant_id: str, host: str, project_id: str, state: SyncState,
         send: Callable[[Any], Any] | None, now: dt.datetime, since: dt.datetime | None = None,
         retry_failed: bool = False, say: Callable[[str], None] = lambda _m: None) -> dict:
    """One sync. ``send`` uploads a run (its ``events`` and ``blobs``); without it nothing is sent or written.

    Returns counts. Errors that would repeat for every trace are raised after the state so far is
    saved: the next sync goes on with the trace that was not sent. Hold :func:`only_one` around
    loading the state and this call.
    """
    from .account import AccountError
    from .importers.langfuse import import_langfuse

    counts = {"sent": 0, "empty": 0, "failed": 0, "late": 0, "unconfirmed": 0, "waiting": 0}
    settle_before = now - SETTLE
    cursor = state.synced_to or now - BACKFILL
    if since is not None and (state.synced_to is None or since < cursor):
        cursor = since
    # Kept before anything is read, so a sync that fails part way starts from the same point next
    # time, not from a later "now".
    state.synced_to = cursor

    def save() -> None:
        if send is not None:
            state.save(now)

    def read(tid: str, first: dt.datetime) -> tuple[str, Any, dt.datetime, dt.datetime]:
        """The trace as Langfuse shows it now: (outcome, run or why not, first start, last activity)."""
        try:
            rows = reader.observations(None, now, trace_id=tid, fields=TRACE_FIELDS,
                                       max_rows=MAX_TRACE_ROWS, max_bytes=MAX_TRACE_BYTES)
        except (_TooMany, _TooLarge):
            return "failed", "too large to read", first, now
        rows = [r for r in rows if str(r["traceId"]) == tid]
        first, last = _span(rows).get(tid, (first, first))
        if last >= settle_before:
            return "active", None, first, last
        run_id = run_id_for(tenant_id, host, project_id, tid)
        try:
            runs = import_langfuse(rows, run_id_for=lambda _t: run_id)
        except (ValueError, TypeError, KeyError) as e:
            return "failed", f"unreadable ({type(e).__name__})", first, last
        if not runs:
            return "empty", None, first, last
        ids = {r.get("id") for r in rows}
        lost = {r["parentObservationId"] for r in rows if r.get("parentObservationId")} - ids
        if lost:
            say(f"trace {tid}: {len(lost)} observations that others belong to are not in what Langfuse returned;"
                " the run holds what it did return")
        return "run", runs[0], first, last

    def handle(tid: str, first: dt.datetime) -> None:
        outcome, got, first, last = read(tid, first)
        if outcome == "active":
            state.pending[tid] = iso(first)
        elif outcome != "run":
            finish(tid, first, last, outcome, got)
        elif send is None:
            finish(tid, first, last, "sent", None)
        else:
            state.unsent[tid] = {"run_id": got.events[0]["run_id"], "first": iso(first), "last": iso(last),
                                 "sha256": state.keep_run(tid, got), "tries": 0}
            state.pending.pop(tid, None)
            save()
            upload(tid, got)

    def resume(tid: str) -> None:
        """Go on with a run an earlier sync began to send, exactly as it was then or not at all."""
        u = state.unsent[tid]
        run = state.kept_run(tid, u["sha256"])
        if run is None:
            say(f"trace {tid}: the saved copy of its run is gone, so the trace is read again")
            outcome, run, _, _ = read(tid, parse_time(u["first"]) or cursor)
            if outcome == "active":
                counts["waiting"] += 1
                return
            if outcome != "run" or state.keep_run(tid, run, only=u["sha256"]) is None:
                return set_aside(tid, f"run {u['run_id']} may be stored in part, its saved copy is gone, and Langfuse no"
                                      " longer shows the trace as it was. What is stored stays as it is. To complete it,"
                                      f" put {state.run_file(tid)} back from a backup and use --retry-failed")
        upload(tid, run, again=True)

    def upload(tid: str, run: Any, again: bool = False) -> None:
        """Send the kept run. It is dealt with only when the server has all of it, or never will.

        ``again``: found in ``state.unsent``, so an earlier sync may have stored some of it. That
        sync may have been killed before it could note anything.
        """
        u = state.unsent[tid]
        first, last = parse_time(u["first"]) or now, parse_time(u["last"]) or now
        try:
            send(run)
        except AccountError as e:
            what = e.code or e.status
            answered = e.status is not None and e.status < 500 and e.status != 409
            if answered and not again and not e.stored:
                # Nothing of this run is stored, so it can be read afresh later.
                state.unsent.pop(tid)
                if e.status in BATCH_REFUSED:
                    return finish(tid, first, last, "failed", f"refused by the server ({what}); nothing of it is stored")
                state.pending[tid] = iso(first)
                raise
            if e.status in BATCH_REFUSED:
                return set_aside(tid, f"refused by the server ({what}) part way; it may be stored in part")
            if e.status == 409 and e.code in OTHER_VERSION:
                return set_aside(tid, f"another version of its run is already stored ({what})")
            if e.status != 409:
                raise
            u["tries"] += 1
            if u["tries"] >= MAX_TRIES:
                return set_aside(tid, f"not accepted {u['tries']} times ({what}); its run may be stored in part,"
                                      " or in another version")
            counts["unconfirmed"] += 1
            say(f"trace {tid}: not accepted ({what}); the same run is sent again with the next sync")
            return save()
        state.unsent.pop(tid)
        # Sent from the file: Langfuse may show more of the trace since. ``check`` says to look.
        finish(tid, first, last, "sent", None, run_id=u["run_id"], **({"check": _head(run)} if again else {}))

    def set_aside(tid: str, why: str) -> None:
        u = state.unsent.pop(tid)
        finish(tid, parse_time(u["first"]) or now, parse_time(u["last"]) or now, "failed", why,
               run_id=u["run_id"], sha256=u["sha256"])

    def finish(tid: str, first: dt.datetime, last: dt.datetime, status: str, why: str | None, **more: str) -> None:
        counts[status] += 1
        state.pending.pop(tid, None)
        state.done[tid] = {"first": iso(first), "last": iso(last), "at": iso(now), "status": status, **more,
                           **({"why": why} if why else {})}
        if status == "failed":
            say(f"trace {tid}: {why}")
        save()
        if send is not None:
            state.tidy()

    def late(tid: str, d: dict) -> None:
        if not d.get("late"):
            d["late"] = True
            counts["late"] += 1
            say(f"trace {tid}: Langfuse shows it differently since it was dealt with; it was not sent again")

    if send is not None:
        save()
        state.tidy()
    if retry_failed:
        for tid, d in [(t, d) for t, d in state.done.items() if d["status"] == "failed"]:
            del state.done[tid]
            if d.get("sha256"):
                state.unsent[tid] = {**{k: d[k] for k in ("run_id", "first", "last", "sha256")}, "tries": 0}
            else:
                state.pending[tid] = d["first"]
        save()

    try:
        # First what an earlier sync began to send, exactly as it was then.
        for tid, _u in sorted(state.unsent.items(), key=lambda kv: (kv[1]["first"], kv[0])):
            if send is None:
                counts["sent"] += 1
                continue
            resume(tid)
        if send is not None:
            for tid, d in [(t, d) for t, d in state.done.items() if d.get("check")]:
                outcome, got, _, _ = read(tid, parse_time(d["first"]) or cursor)
                if outcome != "run" or _head(got) != d["check"]:
                    late(tid, d)
                del d["check"]
                save()
        for tid, first in sorted(state.pending.items(), key=lambda kv: (kv[1], kv[0])):
            handle(tid, parse_time(first) or cursor)
        start, length = cursor - MARGIN, SPAN
        while start < settle_before:
            end = min(start + length, settle_before)
            try:
                rows = reader.observations(start, end)
            except (_TooMany, _TooLarge):
                if end - start <= MIN_PIECE:
                    raise LangfuseSyncError("too many observations in one second to list") from None
                length = (end - start) / 2
                continue
            for tid, (first, last) in sorted(_span(rows).items(), key=lambda kv: (kv[1][0], kv[0])):
                if tid in state.done:
                    if iso(last) > state.done[tid]["last"]:
                        late(tid, state.done[tid])
                elif tid in state.pending or tid in state.unsent:
                    continue
                elif last >= settle_before:
                    state.pending[tid] = iso(first)
                else:
                    handle(tid, first)
            # Everything that started before ``end`` is now done or waiting.
            state.synced_to = max(state.synced_to, end)
            save()
            start, length = end, min(length * 2, SPAN)
    finally:
        save()
        if send is not None:
            state.tidy()
    counts["waiting"] += len(state.pending)
    return counts


def state_path(folder: Path, server: str, tenant_id: str, host: str, project_id: str) -> Path:
    """``server`` is the Kizari address: what one server has says nothing about another, even when
    a copied database gives both the same organisation."""
    server = _one_spelling(urllib.parse.urlsplit(server))
    name = hashlib.sha256("\0".join((server, tenant_id, host, project_id)).encode()).hexdigest()[:24]
    return folder / f"{name}.json"
