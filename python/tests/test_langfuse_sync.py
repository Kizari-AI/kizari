"""`kizari sync langfuse`, against a stand-in Langfuse and a stand-in ingest on localhost."""

from __future__ import annotations

import base64
import copy
import datetime as dt
import json
import os
import socket
import stat
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest

from kizari import langfuse_sync as ls
from kizari.cli import main
from kizari.events import event_hash
from kizari.verify import verify_run

FIX = Path(__file__).parent / "fixtures" / "langfuse_trace.json"
SECRET = "sk-lf-not-a-real-key"
NOW = dt.datetime.now(dt.timezone.utc)
HOUR = dt.timedelta(hours=1)


def rows_of(trace_id: str, start: dt.datetime) -> list[dict]:
    """The fixture trace as v2 observation rows, moved to start at ``start``."""
    obs = copy.deepcopy(json.loads(FIX.read_text())["observations"])
    delta = start - min(ls.parse_time(o["startTime"]) for o in obs)
    for o in obs:
        for k in ("startTime", "endTime", "completionStartTime"):
            if o.get(k):
                o[k] = ls.iso(ls.parse_time(o[k]) + delta)
        o.update(traceId=trace_id, traceName="refund-bot", projectId="proj-1", id=f"{trace_id}:{o['id']}")
        if o.get("parentObservationId"):
            o["parentObservationId"] = f"{trace_id}:{o['parentObservationId']}"
    return obs


class World:
    """One Langfuse project and one Kizari organisation."""

    def __init__(self):
        self.rows: list[dict] = []
        self.v3 = self.redirect = False
        self.page = 3                       # small pages, so every read uses the cursor
        self.auth: set[str] = set()         # every Authorization header Langfuse saw
        self.ingest_auth: set[str] = set()
        self.events: dict[str, dict] = {}   # event id -> event
        self.blobs: dict[str, bytes] = {}
        self.refuse: dict[str, tuple[int, str]] = {}  # trace id -> answer
        self.limit: int | None = None       # runs the plan still takes
        self.break_at: dict[int, object] = {}  # nth upload -> (status, code), or "lost": stored, no answer
        self.posts = 0
        self.send_only = False              # a login key: one answer for all that depends on stored runs
        self.queries: list[dict] = []

    @property
    def runs(self) -> dict[str, list[dict]]:
        out: dict[str, list[dict]] = {}
        for e in self.events.values():
            out.setdefault(e["run_id"], []).append(e)
        return {k: sorted(v, key=lambda e: e["seq"]) for k, v in out.items()}


def serve(handler_get, handler_post=None):
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def answer(self, status, body, headers=()):
            raw = json.dumps(body).encode()
            self.send_response(status)
            for k, v in headers:
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self):
            handler_get(self)

        def do_POST(self):
            handler_post(self, json.loads(self.rfile.read(int(self.headers["Content-Length"]))))

    httpd = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=httpd.serve_forever, args=(0.01,), daemon=True).start()
    return httpd


@pytest.fixture()
def world(monkeypatch, tmp_path):
    w = World()

    def langfuse(h):
        w.auth.add(h.headers.get("Authorization", ""))
        u = urlsplit(h.path)
        q = {k: v[0] for k, v in parse_qs(u.query).items()}
        if w.redirect:
            return h.answer(302, {}, [("Location", w.kizari + "/stolen")])
        user, _, secret = base64.b64decode(h.headers["Authorization"][6:]).decode().partition(":")
        if secret != SECRET or user not in ("pk-lf-test", "proj-1"):
            return h.answer(401, {"message": "no"})
        if u.path == "/api/public/projects":
            return h.answer(200, {"data": [{"id": "proj-1", "name": "p"}]})
        if u.path != "/api/public/v2/observations" or w.v3:
            return h.answer(404, {"message": "not found"})
        w.queries.append(q)
        a = ls.parse_time(q.get("fromStartTime")) or dt.datetime.min.replace(tzinfo=dt.timezone.utc)
        b = ls.parse_time(q["toStartTime"])
        hits = sorted((r for r in w.rows if a <= ls.parse_time(r["startTime"]) < b
                       and q.get("traceId") in (None, r["traceId"])), key=lambda r: r["startTime"], reverse=True)
        at = int(q.get("cursor", 0))
        if at == 0 and hits and "cursor" not in q:   # Langfuse may give an empty page that is not the last
            return h.answer(200, {"data": [], "meta": {"cursor": "0"}})
        more = at + w.page < len(hits)
        return h.answer(200, {"data": hits[at:at + w.page], "meta": {"cursor": str(at + w.page)} if more else {}})

    def kizari_get(h):
        w.ingest_auth.add(h.headers.get("Authorization", ""))
        h.answer(200, {"tenant_id": "tn_1", "tenant_name": "Acme", "role": "ingest", "label": "x"})

    def kizari_post(h, body):
        w.ingest_auth.add(h.headers.get("Authorization", ""))
        run_id = body["events"][0]["run_id"]
        w.posts += 1
        broken = w.break_at.get(w.posts)
        if isinstance(broken, tuple):
            return h.answer(broken[0], {"error": broken[1], "message": "no"})
        for tid, (status, code) in w.refuse.items():
            if run_id == ls.run_id_for("tn_1", w.host, "proj-1", tid):
                return h.answer(status, {"error": code, "message": "no"})
        if w.limit is not None and run_id not in w.runs and len(w.runs) >= w.limit:
            return h.answer(429, {"error": "plan_limit", "message": "over the plan"})
        for e in body["events"]:
            if e["event_id"] in w.events and w.events[e["event_id"]] != e:
                return h.answer(409, {"error": "not_accepted" if w.send_only else "event_id_conflict", "message": "no"})
        kept = w.runs.get(run_id, [])
        new = [e for e in body["events"] if e["event_id"] not in w.events]
        if new and (new[0]["seq"] != len(kept) or (kept and new[0]["prev_hash"] != event_hash(kept[-1]))):
            return h.answer(409, {"error": "not_accepted" if w.send_only else "chain_broken", "message": "no"})
        w.events.update((e["event_id"], e) for e in body["events"])
        w.blobs.update((k, base64.b64decode(v)) for k, v in body["blobs"].items())
        if broken == "lost":
            h.close_connection = True
            return h.connection.shutdown(socket.SHUT_RDWR)
        return h.answer(200, {"accepted": len(body["events"])})

    lf, kz = serve(langfuse), serve(kizari_get, kizari_post)
    w.host = f"http://127.0.0.1:{lf.server_address[1]}"
    w.kizari = f"http://127.0.0.1:{kz.server_address[1]}"
    for k in ("LANGFUSE_HOST", "LANGFUSE_PROJECT_ID"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("LANGFUSE_BASE_URL", w.host)
    monkeypatch.setenv("LANGFUSE_PUBLIC_KEY", "pk-lf-test")
    monkeypatch.setenv("LANGFUSE_SECRET_KEY", SECRET)
    monkeypatch.setenv("KIZARI_API_KEY", "kz_ing_test")
    monkeypatch.setenv("KIZARI_INGEST_URL", w.kizari)
    monkeypatch.setenv("KIZARI_CONFIG_DIR", str(tmp_path / "cfg"))
    yield w
    lf.shutdown()
    kz.shutdown()


def run(capsys, *args) -> tuple[int, dict, str]:
    rc = main(["sync", "langfuse", "--json", *args])
    out = capsys.readouterr()
    return rc, json.loads(out.out) if out.out.strip() else {}, out.err


def test_a_finished_trace_becomes_one_run_and_a_second_sync_adds_nothing(world, capsys, tmp_path):
    world.rows = rows_of("tr-1", NOW - 3 * HOUR)
    rc, out, _ = run(capsys)
    assert rc == 0 and out["sent"] == 1 and out["project_id"] == "proj-1"
    (run_id, events), = world.runs.items()
    assert run_id == ls.run_id_for("tn_1", world.host, "proj-1", "tr-1")
    assert verify_run(events, payloads=world.blobs, require_signatures=False).ok
    before = dict(world.events)
    rc, out, _ = run(capsys)
    assert rc == 0 and out["sent"] == 0 and world.events == before
    # Even with the progress lost, the same trace is the same run.
    for f in (tmp_path / "cfg" / "langfuse-sync").iterdir():
        f.unlink()
    rc, out, _ = run(capsys)
    assert rc == 0 and out["sent"] == 1 and world.events == before


def test_each_key_goes_only_to_its_own_server_and_no_content_is_kept(world, capsys, tmp_path):
    world.rows = rows_of("tr-1", NOW - 3 * HOUR)
    assert run(capsys)[0] == 0
    assert world.auth == {"Basic " + base64.b64encode(f"pk-lf-test:{SECRET}".encode()).decode()}
    assert world.ingest_auth == {"Bearer kz_ing_test"}
    text = "".join(f.read_text() for f in (tmp_path / "cfg" / "langfuse-sync").iterdir())
    assert "tr-1" in text and SECRET not in text and "kz_ing" not in text and "refund" not in text
    world.redirect = True
    rc, _, err = run(capsys)
    assert rc == 1 and "redirect" in err
    assert not any("Basic" in a for a in world.ingest_auth)


def test_an_active_trace_waits_and_is_sent_whole_later(world, monkeypatch, capsys):
    world.rows = rows_of("tr-1", NOW - 3 * HOUR)
    world.rows[0]["endTime"] = ls.iso(NOW - dt.timedelta(minutes=10))
    rc, out, _ = run(capsys)
    assert rc == 0 and (out["sent"], out["waiting"]) == (0, 1) and not world.events

    class Later(dt.datetime):
        @classmethod
        def now(cls, tz=None):
            return NOW + 30 * HOUR
    monkeypatch.setattr(dt, "datetime", Later)
    rc, out, _ = run(capsys)
    assert rc == 0 and (out["sent"], out["waiting"]) == (1, 0) and len(world.runs) == 1


def test_a_refused_trace_does_not_stop_the_others(world, capsys):
    for i in (1, 2, 3):
        world.rows += rows_of(f"tr-{i}", NOW - (6 - i) * HOUR)
    world.refuse = {"tr-2": (422, "bad_event")}
    rc, out, err = run(capsys)
    assert rc == 1 and (out["sent"], out["failed"]) == (2, 1)
    assert "tr-2" in err and "bad_event" in err and len(world.runs) == 2


@pytest.mark.parametrize("answer", [(503, "database_busy"), (403, "forbidden")])
def test_a_stop_loses_no_trace(world, capsys, answer):
    for i in (1, 2, 3):
        world.rows += rows_of(f"tr-{i}", NOW - (6 - i) * HOUR)
    world.refuse = {"tr-2": answer}
    rc, _, err = run(capsys)
    assert rc == 1 and str(answer[0]) in err and len(world.runs) == 1
    world.refuse = {}
    rc, out, _ = run(capsys)
    assert rc == 0 and out["sent"] == 2 and len(world.runs) == 3


def test_the_plan_limit_stops_the_sync_and_the_rest_goes_next_time(world, capsys):
    for i in (1, 2):
        world.rows += rows_of(f"tr-{i}", NOW - (6 - i) * HOUR)
    world.limit = 1
    rc, _, err = run(capsys)
    assert rc == 1 and "plan_limit" in err and len(world.runs) == 1
    world.limit = None
    rc, out, _ = run(capsys)
    assert rc == 0 and out["sent"] == 1 and len(world.runs) == 2


def test_a_first_sync_that_fails_keeps_its_starting_point(world, capsys, tmp_path):
    world.rows = rows_of("tr-1", NOW - 3 * HOUR)
    world.v3 = True
    rc, _, err = run(capsys)
    assert rc == 1 and "version 4" in err
    state = json.loads(next((tmp_path / "cfg" / "langfuse-sync").glob("*.json")).read_text())
    assert ls.parse_time(state["synced_to"]) < NOW - 23 * HOUR


def test_more_recorded_after_a_trace_was_sent_is_said_once_and_the_run_stays(world, capsys):
    world.rows = rows_of("tr-1", NOW - 3 * HOUR)
    assert run(capsys)[0] == 0
    before = dict(world.events)
    late = dict(world.rows[0], id="tr-1:late", startTime=ls.iso(NOW - dt.timedelta(minutes=40)), endTime=None)
    world.rows.append(late)
    rc, out, err = run(capsys, "--since", "1d")
    assert rc == 0 and out["late"] == 1 and "tr-1" in err and world.events == before
    assert run(capsys, "--since", "1d")[1]["late"] == 0


def test_how_far_back(world, capsys):
    world.rows = rows_of("old", NOW - 100 * HOUR) + rows_of("new", NOW - 3 * HOUR)
    assert run(capsys)[1]["sent"] == 1
    assert run(capsys, "--since", "7d")[1]["sent"] == 1
    assert len(world.runs) == 2
    assert run(capsys, "--since", "soon")[0] == 2


def test_a_dry_run_sends_and_keeps_nothing(world, capsys, tmp_path):
    world.rows = rows_of("tr-1", NOW - 3 * HOUR)
    rc, out, _ = run(capsys, "--dry-run")
    assert rc == 0 and out["sent"] == 1 and out["dry_run"] is True
    assert not world.events and not (tmp_path / "cfg" / "langfuse-sync").exists()
    assert run(capsys)[1]["sent"] == 1


def test_a_busy_window_is_read_in_smaller_pieces(world, capsys, monkeypatch):
    for i in range(6):
        world.rows += rows_of(f"tr-{i}", NOW - (10 - i) * HOUR)
    monkeypatch.setattr(ls.LangfuseReader.observations, "__kwdefaults__",
                        {**ls.LangfuseReader.observations.__kwdefaults__, "max_rows": len(rows_of("x", NOW)) + 1})
    rc, out, _ = run(capsys)
    assert rc == 0 and out["sent"] == 6


def test_what_is_refused_before_anything_is_read(world, capsys, monkeypatch):
    assert run(capsys, "--host", "http://langfuse.internal")[0] == 2
    assert ls.check_host("http://langfuse.internal", allow_http=True) == "http://langfuse.internal"
    assert ls.check_host("Langfuse.Example.com/") == "https://langfuse.example.com"
    # Runs are named after the address, so one address has one spelling; another port is another server.
    for same in ("https://cloud.langfuse.com:443", "HTTPS://CLOUD.LANGFUSE.COM/", "cloud.langfuse.com.", "cloud.langfuse.com:443/"):
        assert ls.run_id_for("tn", ls.check_host(same), "p", "t") == ls.run_id_for("tn", "https://cloud.langfuse.com", "p", "t")
    assert ls.check_host("http://localhost:80/lf/") == "http://localhost/lf"
    assert ls.check_host("https://lf.example.com:8443") == "https://lf.example.com:8443"
    assert ls.check_host("http://[::1]:3000") == "http://[::1]:3000"
    for bad in ("", "ftp://x", "https://user:pw@x", "https://x/?a=1", "https://x:port", "https://[x"):
        with pytest.raises(ls.LangfuseSyncError):
            ls.check_host(bad)
    monkeypatch.setenv("LANGFUSE_SECRET_KEY", "sk-lf-wrong")
    rc, _, err = run(capsys)
    assert rc == 1 and "refused the key" in err and "sk-lf-wrong" not in err
    monkeypatch.delenv("LANGFUSE_SECRET_KEY")
    assert run(capsys)[0] == 2


def folder(tmp_path) -> Path:
    return tmp_path / "cfg" / "langfuse-sync"


def saved(tmp_path) -> dict:
    return json.loads(next(folder(tmp_path).glob("*.json")).read_text())


def run_files(tmp_path) -> list[Path]:
    return list(folder(tmp_path).glob("*.unsent/*"))


def long_trace(trace_id: str, start: dt.datetime) -> list[dict]:
    """A trace whose run needs more than one upload."""
    rows = rows_of(trace_id, start)
    tool = next(r for r in rows if r["type"] == "TOOL")
    return rows + [dict(tool, id=f"{trace_id}:x{i}") for i in range(300)]


@pytest.mark.parametrize("answer", ["lost", (503, "database_busy"), (409, "not_accepted"), (409, "conflict")])
def test_an_upload_that_broke_off_is_finished_as_it_was_begun(world, capsys, tmp_path, answer):
    """The second of two batches fails, and Langfuse shows more of the trace before the next sync."""
    world.send_only = True
    world.rows = long_trace("tr-1", NOW - 5 * HOUR) + rows_of("tr-2", NOW - 3 * HOUR)
    world.break_at = {2: answer}
    rc, _, err = run(capsys)
    rid = ls.run_id_for("tn_1", world.host, "proj-1", "tr-1")
    assert rc == 1 and err
    assert "tr-1" in saved(tmp_path)["unsent"] and "tr-1" not in saved(tmp_path)["done"]
    (file,) = run_files(tmp_path)
    whole = json.loads(file.read_text())["events"]
    assert len(whole) > 500 and (len(world.runs[rid]) == 500 or answer == "lost")
    if os.name != "nt":
        assert stat.S_IMODE(file.stat().st_mode) == 0o600
    if answer[0] == 409:  # about this trace only: the next one was sent
        assert len(world.runs) == 2
    world.rows.append(dict(world.rows[0], id="tr-1:early", startTime=ls.iso(NOW - 5 * HOUR + dt.timedelta(seconds=1))))
    rc, out, err = run(capsys)
    assert rc == 0 and len(world.runs) == 2
    assert world.runs[rid] == whole                      # complete, and what was first read
    assert verify_run(world.runs[rid], payloads=world.blobs, require_signatures=False).ok
    assert out["late"] == 1 and "tr-1" in err            # and the change is not passed over in silence
    assert not run_files(tmp_path) and not saved(tmp_path)["unsent"]
    assert run(capsys)[1]["late"] == 0


def test_the_same_retry_without_a_change_says_nothing(world, capsys):
    world.rows = long_trace("tr-1", NOW - 5 * HOUR)
    world.break_at = {2: "lost"}
    assert run(capsys)[0] == 1
    rc, out, err = run(capsys)
    assert (rc, out["sent"], out["late"], err) == (0, 1, 0, "")


def test_a_run_stored_in_another_version_is_never_called_sent(world, capsys, tmp_path):
    """A login key is told only "not accepted": tried a few times, then set aside with its run kept."""
    world.send_only = True
    world.rows = rows_of("tr-1", NOW - 3 * HOUR)
    assert run(capsys)[0] == 0
    before = dict(world.events)
    for f in folder(tmp_path).glob("*.json"):
        f.unlink()
    world.rows.append(dict(world.rows[0], id="tr-1:early", startTime=ls.iso(NOW - 3 * HOUR + dt.timedelta(seconds=1))))
    world.rows += rows_of("tr-2", NOW - 2 * HOUR)
    for n in range(1, ls.MAX_TRIES + 1):
        rc, out, err = run(capsys)
        assert rc == 1 and "tr-1" in err and out["sent"] == (1 if n == 1 else 0)
        assert (out["unconfirmed"], out["failed"]) == ((1, 0) if n < ls.MAX_TRIES else (0, 1))
    d = saved(tmp_path)["done"]["tr-1"]
    assert d["status"] == "failed" and "another version" in d["why"] and len(run_files(tmp_path)) == 1
    assert run(capsys)[0] == 0                            # not asked for again on its own
    assert {k: world.events[k] for k in before} == before
    # Once the other version is gone (deleted in the Workbench), it can be sent.
    world.events = {k: e for k, e in world.events.items() if k not in before}
    rc, out, _ = run(capsys, "--retry-failed")
    assert rc == 0 and out["sent"] == 1 and len(world.runs) == 2 and not run_files(tmp_path)


def test_a_refused_batch_after_a_stored_one_is_said_to_be_partial(world, capsys, tmp_path):
    world.rows = long_trace("tr-1", NOW - 5 * HOUR)
    world.break_at = {2: (422, "bad_event")}
    rc, out, err = run(capsys)
    assert rc == 1 and out["failed"] == 1 and "stored in part" in err and len(run_files(tmp_path)) == 1
    assert run(capsys, "--retry-failed")[1]["sent"] == 1


def test_a_plan_limit_keeps_no_copy_and_the_trace_is_read_afresh(world, capsys, tmp_path):
    world.rows = rows_of("tr-1", NOW - 3 * HOUR)
    world.limit = 0
    assert run(capsys)[0] == 1
    assert not run_files(tmp_path) and "tr-1" in saved(tmp_path)["pending"]


def test_a_lost_copy_is_read_again_and_a_changed_one_is_not_sent(world, capsys, tmp_path):
    world.rows = long_trace("tr-1", NOW - 5 * HOUR)
    world.break_at = {2: "lost"}
    assert run(capsys)[0] == 1
    run_files(tmp_path)[0].write_text('{"events": [], "blobs": {}}')
    rc, out, err = run(capsys)
    assert rc == 0 and out["sent"] == 1 and "read again" in err and len(world.runs) == 1


def test_two_syncs_at_once_do_not_share_the_progress(world, capsys, tmp_path):
    """The second starts while the first is uploading, and one trace of the first is left over."""
    world.rows = long_trace("tr-1", NOW - 5 * HOUR) + rows_of("tr-2", NOW - 3 * HOUR)
    world.rows += [dict(r, id=r["id"] + "w", traceId="tr-wait") for r in rows_of("tr-wait", NOW - 2 * HOUR)]
    world.rows[-1]["endTime"] = ls.iso(NOW - dt.timedelta(minutes=5))
    world.break_at = {1: (409, "not_accepted")}
    cmd = [sys.executable, "-m", "kizari.cli", "sync", "langfuse", "--json"]
    state = ls.state_path(folder(tmp_path), world.kizari, "tn_1", world.host, "proj-1")
    with ls.only_one(state):
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
        assert p.returncode == 0 and "still running" in p.stderr and json.loads(p.stdout)["skipped"]
        assert not world.events and not state.exists()
        dry = subprocess.run([*cmd, "--dry-run"], capture_output=True, text=True, timeout=60)
        assert dry.returncode == 0 and json.loads(dry.stdout)["sent"] == 2 and not state.exists()
    both = [subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) for _ in range(2)]
    outs = [p.communicate(timeout=60) for p in both]
    assert all("Traceback" not in e for _, e in outs)
    s = saved(tmp_path)
    assert set(s["pending"]) == {"tr-wait"} and not list(folder(tmp_path).glob("*.tmp"))
    assert {*s["unsent"], *s["done"]} == {"tr-1", "tr-2"}
    assert run(capsys)[0] == 0 and len(world.runs) == 2


def test_the_lock_ends_with_the_process(world, capsys, tmp_path):
    state = ls.state_path(folder(tmp_path), world.kizari, "tn_1", world.host, "proj-1")
    code = f"import time, pathlib\nfrom kizari import langfuse_sync as ls\nwith ls.only_one(pathlib.Path({str(state)!r})):\n print('held', flush=True)\n time.sleep(60)"
    p = subprocess.Popen([sys.executable, "-c", code], stdout=subprocess.PIPE, text=True)
    assert p.stdout.readline().strip() == "held"
    with pytest.raises(ls.SyncRunning), ls.only_one(state):
        pass
    p.kill()
    p.wait(10)
    for _ in range(50):
        try:
            with ls.only_one(state):
                return
        except ls.SyncRunning:
            time.sleep(0.05)
    raise AssertionError("the lock outlived its process")


def test_a_trace_that_began_days_before_is_read_from_its_beginning(world, capsys):
    """Found through one late observation, the first ones being far outside the window listed."""
    world.rows = rows_of("tr-1", NOW - 100 * HOUR)
    world.rows.append(dict(world.rows[0], id="tr-1:late", startTime=ls.iso(NOW - 3 * HOUR), endTime=None))
    rc, out, err = run(capsys)
    assert rc == 0 and out["sent"] == 1 and not err
    assert all("fromStartTime" not in q for q in world.queries if "traceId" in q)
    (events,) = world.runs.values()
    assert events[0]["ts"] < ls.iso(NOW - 99 * HOUR)


def test_observations_langfuse_no_longer_shows_are_mentioned(world, capsys):
    rows = rows_of("tr-1", NOW - 3 * HOUR)
    world.rows = [r for r in rows if r.get("parentObservationId")]
    rc, out, err = run(capsys)
    assert rc == 0 and out["sent"] == 1 and "not in what Langfuse returned" in err


def killed_after(monkeypatch, n: int) -> None:
    """A sync whose process ends right after its nth upload was stored, before it can write anything down."""
    from kizari import account

    class Killed(BaseException):
        pass

    def killed(*_a):
        raise Killed()

    real, posts = account._request, []
    with monkeypatch.context() as m:
        def request(method, url, *a, **k):
            out = real(method, url, *a, **k)
            posts.extend([url] if method == "POST" else [])
            if len(posts) == n:
                m.setattr(ls, "_write_private", killed)
                killed()
            return out

        m.setattr(account, "_request", request)
        with pytest.raises(Killed):
            main(["sync", "langfuse", "--json"])


@pytest.mark.parametrize("answer", [(403, "forbidden"), (429, "plan_limit"), (422, "bad_event")])
def test_a_killed_sync_keeps_its_run_whatever_the_next_answer_is(world, monkeypatch, capsys, tmp_path, answer):
    """Batch one is stored, the process is killed, and the next sync is refused at its first batch."""
    world.send_only = True
    world.rows = long_trace("tr-1", NOW - 5 * HOUR)
    killed_after(monkeypatch, 1)
    capsys.readouterr()
    rid = ls.run_id_for("tn_1", world.host, "proj-1", "tr-1")
    (file,) = run_files(tmp_path)
    data = file.read_bytes()
    assert len(world.runs[rid]) == 500 and "tr-1" in saved(tmp_path)["unsent"]
    world.break_at = {world.posts + 1: answer}
    rc, _, err = run(capsys)
    assert rc == 1 and "nothing of it is stored" not in err
    assert [f.read_bytes() for f in run_files(tmp_path)] == [data] and not saved(tmp_path)["pending"]
    if answer[0] == 422:
        assert "stored in part" in err
    world.rows.append(dict(world.rows[0], id="tr-1:early", startTime=ls.iso(NOW - 5 * HOUR + dt.timedelta(seconds=1))))
    rc, out, _ = run(capsys, "--retry-failed")
    assert rc == 0 and (out["sent"], out["late"]) == (1, 1)
    assert world.runs[rid] == json.loads(data)["events"] and not run_files(tmp_path)


def edited_after_the_stored_part(rows):
    """The last observation changes. What the first batch stored stays the same."""
    last = max((r for r in rows if r["type"] == "TOOL"), key=lambda r: r["id"])
    last["output"] = {"edited": True}
    return rows


@pytest.mark.parametrize("lost", ["deleted", "corrupt"])
@pytest.mark.parametrize("now_shown", ["nothing", "unreadable", "edited"])
def test_a_half_stored_run_whose_copy_is_lost_is_never_replaced_or_called_empty(world, capsys, tmp_path, lost, now_shown):
    original = long_trace("tr-1", NOW - 5 * HOUR)
    world.rows = copy.deepcopy(original) + rows_of("tr-2", NOW - 3 * HOUR)
    world.break_at = {2: (503, "database_busy")}
    assert run(capsys)[0] == 1
    rid = ls.run_id_for("tn_1", world.host, "proj-1", "tr-1")
    half, expected = world.runs[rid], saved(tmp_path)["unsent"]["tr-1"]["sha256"]
    (file,) = run_files(tmp_path)
    data = file.read_bytes()
    file.unlink() if lost == "deleted" else file.write_bytes(data[:-9])
    if now_shown == "edited":
        world.rows = edited_after_the_stored_part(copy.deepcopy(original)) + rows_of("tr-2", NOW - 3 * HOUR)
    else:
        world.rows = rows_of("tr-2", NOW - 3 * HOUR)
        if now_shown == "unreadable":
            world.rows += [dict(o, startTime=ls.iso(NOW - 5 * HOUR), type=["no"]) for o in original[:1]]
    rc, out, err = run(capsys)
    assert rc == 1 and (out["sent"], out["empty"], out["failed"]) == (1, 0, 1)   # tr-2 went
    assert rid in err and "stored in part" in err and file.name in err
    d = saved(tmp_path)["done"]["tr-1"]
    assert (d["status"], d["sha256"]) == ("failed", expected) and world.runs[rid] == half
    assert run(capsys)[0] == 0                           # said once, not asked for again on its own
    rc, out, _ = run(capsys, "--retry-failed")
    assert rc == 1 and out["failed"] == 1 and world.runs[rid] == half
    assert saved(tmp_path)["done"]["tr-1"]["sha256"] == expected
    # With the file put back, the run is completed as it was begun.
    file.parent.mkdir(exist_ok=True)
    file.write_bytes(data)
    rc, out, _ = run(capsys, "--retry-failed")
    assert rc == 0 and out["sent"] == 1 and world.runs[rid] == json.loads(data)["events"]


def test_a_half_stored_run_waits_while_its_trace_is_active(world, capsys, tmp_path):
    world.rows = long_trace("tr-1", NOW - 5 * HOUR)
    world.break_at = {2: "lost"}
    assert run(capsys)[0] == 1
    run_files(tmp_path)[0].unlink()
    before = saved(tmp_path)["unsent"]
    world.rows.append(dict(world.rows[0], id="tr-1:now", startTime=ls.iso(NOW - dt.timedelta(minutes=5)), endTime=None))
    rc, out, _ = run(capsys)
    assert rc == 0 and out["waiting"] == 1 and saved(tmp_path)["unsent"] == before
    world.rows.pop()
    assert run(capsys)[1]["sent"] == 1                   # the same again, so it is completed


@pytest.mark.parametrize("change", ["output", "time"])
def test_an_edit_that_leaves_the_event_ids_alone_is_noticed_after_a_retry(world, capsys, change):
    world.rows = long_trace("tr-1", NOW - 5 * HOUR)
    world.break_at = {2: "lost"}
    assert run(capsys)[0] == 1
    tool = next(r for r in world.rows if r["type"] == "TOOL")
    if change == "output":
        tool["output"] = {"edited": True}
    else:
        tool["endTime"] = ls.iso(ls.parse_time(tool["endTime"]) + dt.timedelta(milliseconds=1))
    rc, out, err = run(capsys)
    assert rc == 0 and (out["sent"], out["late"]) == (1, 1) and "tr-1" in err
    (events,) = world.runs.values()
    assert verify_run(events, payloads=world.blobs, require_signatures=False).ok
    assert b'{"edited":true}' not in world.blobs.values()


def test_each_kizari_server_has_its_own_progress(world, monkeypatch, capsys, tmp_path):
    """A copied database shares the organisation's id. Its address decides what was sent to it."""
    world.rows = long_trace("tr-1", NOW - 5 * HOUR)
    world.break_at = {2: "lost"}
    assert run(capsys)[0] == 1
    (kept,) = run_files(tmp_path)
    before = kept.read_bytes()
    got: list[dict] = []
    other = serve(lambda h: h.answer(200, {"tenant_id": "tn_1", "tenant_name": "Acme", "role": "ingest", "label": "x"}),
                  lambda h, body: (got.extend(body["events"]), h.answer(200, {"accepted": len(body["events"])})))
    world.rows.append(dict(world.rows[0], id="tr-1:early", startTime=ls.iso(NOW - 5 * HOUR + dt.timedelta(seconds=1))))
    try:
        monkeypatch.setenv("KIZARI_INGEST_URL", f"http://127.0.0.1:{other.server_address[1]}")
        rc, out, _ = run(capsys)
    finally:
        other.shutdown()
    assert rc == 0 and (out["sent"], out["late"]) == (1, 0)
    assert len(got) > len(json.loads(before)["events"])   # read afresh for this server
    assert kept.read_bytes() == before                    # and the other one's run waits untouched
    monkeypatch.setenv("KIZARI_INGEST_URL", world.kizari)
    assert run(capsys)[1]["sent"] == 1
    (events,) = world.runs.values()
    assert events == json.loads(before)["events"]


def test_one_kizari_server_under_one_name(tmp_path):
    def name(url):
        return ls.state_path(tmp_path, url, "tn_1", "https://cloud.langfuse.com", "proj-1")

    assert len({name(u) for u in ("https://api.kizari.us", "https://API.kizari.us:443/", "https://api.kizari.us.")}) == 1
    assert name("https://api.kizari.us") != name("https://staging.kizari.us")
    assert name("https://u:secret@api.kizari.us") == name("https://api.kizari.us")
