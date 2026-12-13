"""Framework integrations: MCP client sessions, the OpenAI Agents SDK and the Claude Agent SDK.

Each test drives the real framework objects offline (an in-process MCP server, the
Agents SDK's scripted model, the Claude Agent SDK's hook and permission types) and
checks that the run still verifies, that calls and results pair up, and that a
legitimate action and a refused one are both recorded as what they were.
"""

from __future__ import annotations

import asyncio
import json

import pytest

import kizari
from kizari import LocalSigner, verify_run
from kizari.recorder import MemorySink

SIGNER = LocalSigner.from_seed(bytes(range(32)))


@pytest.fixture()
def rec():
    r = kizari.init("support-bot", agent_version="1.0.0", signer=SIGNER, sink=MemorySink(), flush_interval=0.02)
    yield r
    r.shutdown()


def events_of(rec, run_id):
    assert rec.flush(10)
    events = rec.sink.runs[run_id]
    res = verify_run(events, keys=[SIGNER.public_key], payloads=rec.sink.blobs)
    assert res.ok, [str(i) for i in res.issues]
    return [(e, json.loads(rec.sink.blobs[e["payload_hash"]])) for e in events]


def of_type(evs, t):
    return [(e, p) for e, p in evs if e["type"] == t]


# ---------------------------------------------------------------- MCP


mcp = None
try:
    import mcp  # noqa: F811
    from mcp import Client as MCPClient
    from mcp.server.mcpserver import MCPServer
except Exception:  # pragma: no cover
    MCPClient = MCPServer = None


def _refund_server():
    server = MCPServer("shop-tools")

    @server.tool()
    def refund_order(order_id: str, amount: str) -> str:
        if order_id == "LOCKED":
            raise ValueError("order is locked")
        return f"refund {amount} queued for {order_id}"

    return server


@pytest.mark.skipif(MCPClient is None, reason="mcp not installed")
def test_mcp_calls_are_recorded_and_failures_kept(rec):
    from kizari.integrations.mcp_client import record_mcp

    async def go():
        async with MCPClient(_refund_server()) as client:
            session = record_mcp(client)
            with kizari.run(trigger="ticket 4411") as run:
                ok = await session.call_tool("refund_order", {"order_id": "B2210", "amount": "800.00"})
                bad = await session.call_tool("refund_order", {"order_id": "LOCKED", "amount": "5.00"})
            outside = await session.call_tool("refund_order", {"order_id": "C1", "amount": "1.00"})
            return run, ok, bad, outside

    run, ok, bad, outside = asyncio.run(go())
    assert not ok.is_error and bad.is_error and not outside.is_error
    evs = events_of(rec, run.run_id)
    calls, results = of_type(evs, "tool.call"), of_type(evs, "tool.result")
    assert [p["args"]["order_id"] for _, p in calls] == ["B2210", "LOCKED"]  # nothing outside the run
    assert all(p["mcp"]["server"] == "shop-tools" and p["source"] == "mcp" for _, p in calls)
    for (call_ev, _), (res_ev, res) in zip(calls, results):
        assert res_ev["parent_id"] == call_ev["event_id"] and res["call_id"] == call_ev["event_id"]
    assert results[0][1]["error"] is None and "800.00" in json.dumps(results[0][1]["result"])
    assert results[1][1]["error"] == "MCP server returned isError"
    assert "Error executing tool refund_order" in json.dumps(results[1][1]["result"])  # the server's own text, kept


def test_mcp_transport_error_is_recorded_and_raised(rec):
    from kizari.integrations.mcp_client import record_mcp

    class Broken:
        async def call_tool(self, name, arguments=None):
            raise ConnectionError("server went away")

    session = record_mcp(Broken(), server="crm")

    async def go():
        with kizari.run() as run:
            with pytest.raises(ConnectionError):
                await session.call_tool("update_record", {"id": "003A"})
        return run

    run = asyncio.run(go())
    (_, res), = of_type(events_of(rec, run.run_id), "tool.result")
    assert res["error"] == "ConnectionError: server went away" and res["mcp"] == {"server": "crm"}


def test_mcp_fail_closed_refuses_while_capture_is_down(rec):
    from kizari.integrations.mcp_client import record_mcp
    from kizari.recorder import RecorderUnavailable

    called = []

    class Session:
        async def call_tool(self, name, arguments=None):
            called.append(name)

    session = record_mcp(Session(), fail_closed=True)
    rec._healthy = False
    try:
        with pytest.raises(RecorderUnavailable):
            asyncio.run(session.call_tool("delete_account", {"id": "u1"}))
    finally:
        rec._healthy = True
    assert called == []


def test_record_mcp_rejects_objects_without_call_tool():
    from kizari.integrations.mcp_client import record_mcp

    with pytest.raises(TypeError):
        record_mcp(object())


# ---------------------------------------------------------------- Claude Agent SDK

claude_agent_sdk = None
try:
    import claude_agent_sdk  # noqa: F811
    from claude_agent_sdk import ClaudeAgentOptions, PermissionResultAllow, PermissionResultDeny, ToolPermissionContext
except Exception:  # pragma: no cover
    claude_agent_sdk = None

needs_claude = pytest.mark.skipif(claude_agent_sdk is None, reason="claude-agent-sdk not installed")


def _pre(tool, args, tid):
    return {"hook_event_name": "PreToolUse", "session_id": "sess-1", "transcript_path": "/tmp/t", "cwd": "/w",
            "tool_name": tool, "tool_input": args, "tool_use_id": tid}


@needs_claude
def test_claude_hooks_record_calls_results_and_failures(rec):
    from kizari.integrations.claude_agent_sdk import KizariHooks

    kz = KizariHooks()
    hooks = kz.hooks()
    assert set(hooks) == {"PreToolUse", "PostToolUse", "PostToolUseFailure"}
    ClaudeAgentOptions(hooks=hooks)  # the SDK accepts the shape

    async def go():
        with kizari.run(trigger="ticket 4411") as run:
            out = await hooks["PreToolUse"][0].hooks[0](_pre("mcp__shop__refund", {"order_id": "B2210"}, "tu_1"),
                                                         "tu_1", {"signal": None})
            assert out == {}  # never allows, denies or rewrites
            await hooks["PostToolUse"][0].hooks[0](
                {**_pre("mcp__shop__refund", {"order_id": "B2210"}, "tu_1"), "hook_event_name": "PostToolUse",
                 "tool_response": {"status": "queued"}, "duration_ms": 41}, "tu_1", {"signal": None})
            await kz.pre_tool_use(_pre("Bash", {"command": "rm -rf /data"}, "tu_2"), "tu_2", None)
            await kz.post_tool_use_failure({**_pre("Bash", {"command": "rm -rf /data"}, "tu_2"),
                                            "hook_event_name": "PostToolUseFailure", "error": "denied by sandbox"},
                                           "tu_2", None)
        return run

    run = asyncio.run(go())
    evs = events_of(rec, run.run_id)
    calls, results = of_type(evs, "tool.call"), of_type(evs, "tool.result")
    assert [p["call_id"] for _, p in calls] == ["tu_1", "tu_2"]
    assert calls[0][1]["session_id"] == "sess-1" and calls[0][1]["source"] == "claude_agent_sdk"
    assert results[0][0]["parent_id"] == calls[0][0]["event_id"] and results[0][1]["result"] == {"status": "queued"}
    assert results[0][1]["latency_ms"] == 41 and results[0][1]["error"] is None
    assert results[1][0]["parent_id"] == calls[1][0]["event_id"] and results[1][1]["error"] == "denied by sandbox"


@needs_claude
def test_claude_result_without_a_recorded_call_is_flagged(rec):
    from kizari.integrations.claude_agent_sdk import KizariHooks

    kz = KizariHooks()

    async def go():
        with kizari.run() as run:
            await kz.post_tool_use({**_pre("Read", {"path": "a"}, "tu_9"), "tool_response": "x"}, "tu_9", None)
        return run

    run = asyncio.run(go())
    (ev, res), = of_type(events_of(rec, run.run_id), "tool.result")
    assert res["call_not_recorded"] is True and ev["parent_id"] is None


@needs_claude
def test_claude_permissions_record_allow_and_deny(rec):
    from kizari.integrations.claude_agent_sdk import KizariHooks

    async def policy(tool, args, ctx):
        if float(args.get("amount", 0)) > 100:
            return PermissionResultDeny(message="over the 100 USD limit")
        return PermissionResultAllow(updated_input={**args, "note": "approved by policy"})

    kz = KizariHooks()
    can_use_tool = kz.permissions(policy, approver="policy:refunds")

    async def go():
        with kizari.run() as run:
            allowed = await can_use_tool("refund", {"amount": "10"}, ToolPermissionContext(tool_use_id="tu_a"))
            denied = await can_use_tool("refund", {"amount": "1800"}, ToolPermissionContext(tool_use_id="tu_b"))
        return run, allowed, denied

    run, allowed, denied = asyncio.run(go())
    assert allowed.behavior == "allow" and denied.behavior == "deny"  # the callback's answers pass through
    evs = events_of(rec, run.run_id)
    reqs, decs = of_type(evs, "approval.request"), of_type(evs, "approval.decision")
    assert [p["request_id"] for _, p in reqs] == ["tu_a", "tu_b"]
    assert [p["decision"] for _, p in decs] == ["approved", "rejected"]
    assert decs[0][1]["updated_input"]["note"] == "approved by policy"
    assert decs[1][1]["reason"] == "over the 100 USD limit"
    assert all(e["actor"] == "policy:refunds" for e, _ in decs)
    assert [e["parent_id"] for e, _ in decs] == [e["event_id"] for e, _ in reqs]


@needs_claude
def test_claude_permission_callback_that_raises_leaves_no_decision(rec):
    from kizari.integrations.claude_agent_sdk import KizariHooks

    async def broken(tool, args, ctx):
        raise RuntimeError("approval service down")

    can_use_tool = KizariHooks().permissions(broken, approver="human:ops@example.com")

    async def go():
        with kizari.run() as run:
            with pytest.raises(RuntimeError):
                await can_use_tool("refund", {"amount": "10"}, ToolPermissionContext(tool_use_id="tu_x"))
        return run

    run = asyncio.run(go())
    evs = events_of(rec, run.run_id)
    assert len(of_type(evs, "approval.request")) == 1 and of_type(evs, "approval.decision") == []


@needs_claude
def test_claude_permissions_need_an_approver():
    from kizari.integrations.claude_agent_sdk import KizariHooks

    with pytest.raises(ValueError):
        KizariHooks().permissions(lambda *a: None, approver=" ")


@needs_claude
def test_claude_hooks_outside_a_run_record_nothing_and_do_not_raise(rec):
    from kizari.integrations.claude_agent_sdk import KizariHooks

    kz = KizariHooks()
    assert asyncio.run(kz.pre_tool_use(_pre("Read", {}, "tu"), "tu", None)) == {}
    assert rec.flush(5) and rec.sink.runs == {}


# ---------------------------------------------------------------- OpenAI Agents SDK

try:
    import agents
    from agents import Agent, Runner, function_tool
    from agents.testing.model import ScriptedModel, assistant_message, function_call
    from agents.tracing import get_trace_provider
except Exception:  # pragma: no cover
    agents = None

needs_agents = pytest.mark.skipif(agents is None, reason="openai-agents not installed")


@pytest.fixture()
def agents_processor(rec):
    from kizari.integrations.openai_agents import KizariTracingProcessor

    provider = get_trace_provider()
    proc = KizariTracingProcessor()
    provider.set_processors([proc])  # also drops the default exporter: nothing leaves the test
    yield proc
    provider.set_processors([])


def _refund_agent(model):
    @function_tool
    def refund_order(order_id: str, amount: str) -> str:
        """Refund part of an order."""
        return f"refund {amount} queued for {order_id}"

    @function_tool(needs_approval=True)
    def close_account(account_id: str) -> str:
        """Close a customer account."""
        return f"closed {account_id}"

    return Agent(name="support", instructions="Help.", model=model, tools=[refund_order, close_account])


@needs_agents
def test_agents_tool_and_model_spans_become_events(rec, agents_processor):
    model = ScriptedModel([
        [function_call("refund_order", {"order_id": "B2210", "amount": "800.00"}, call_id="call_r1")],
        [assistant_message("Refund queued.")],
    ], emit_traces=True)
    agent = _refund_agent(model)

    async def go():
        with kizari.run(trigger="ticket 4411") as run:
            result = await Runner.run(agent, "Refund 800 on B2210")
        return run, result

    run, result = asyncio.run(go())
    assert result.final_output == "Refund queued."
    evs = events_of(rec, run.run_id)
    (call_ev, call), = of_type(evs, "tool.call")
    (res_ev, res), = of_type(evs, "tool.result")
    assert call["tool"] == "refund_order" and call["args"] == {"order_id": "B2210", "amount": "800.00"}
    assert res_ev["parent_id"] == call_ev["event_id"] and res["call_id"] == call["call_id"] == call["span_id"]
    assert "800.00" in json.dumps(res["result"]) and res["error"] is None
    assert call["started_at"] and call["ended_at"] and call["source"] == "openai_agents"
    assert len(of_type(evs, "model.request")) == len(of_type(evs, "model.response")) >= 2


@needs_agents
def test_agents_models_off_records_tools_only(rec, agents_processor):
    agents_processor._models = False
    model = ScriptedModel([
        [function_call("refund_order", {"order_id": "B2210", "amount": "5.00"}, call_id="c1")],
        [assistant_message("ok")],
    ], emit_traces=True)

    async def go():
        with kizari.run() as run:
            await Runner.run(_refund_agent(model), "go")
        return run

    evs = events_of(rec, asyncio.run(go()).run_id)
    assert of_type(evs, "model.request") == [] and len(of_type(evs, "tool.call")) == 1


@needs_agents
def test_agents_approval_and_rejection_land_in_the_same_run(rec, agents_processor):
    from kizari.integrations.openai_agents import approve, reject

    model = ScriptedModel([
        [function_call("close_account", {"account_id": "ACC-1"}, call_id="call_c1")],
        [assistant_message("Closed.")],
        [function_call("close_account", {"account_id": "ACC-2"}, call_id="call_c2")],
        [assistant_message("Not closed.")],
    ], emit_traces=True)
    agent = _refund_agent(model)

    async def go():
        with kizari.run(trigger="two closures") as run:
            first = await Runner.run(agent, "close ACC-1")
            (item,) = first.interruptions
            state = first.to_state()
            approve(state, item, approver="human:ops@example.com", reason="customer asked in writing")
            done = await Runner.run(agent, state)
            second = await Runner.run(agent, "close ACC-2")
            (item2,) = second.interruptions
            state2 = second.to_state()
            reject(state2, item2, approver="human:ops@example.com", rejection_message="Not allowed.")
            refused = await Runner.run(agent, state2)
        return run, done, refused

    run, done, refused = asyncio.run(go())
    assert done.final_output == "Closed." and refused.final_output == "Not closed."
    evs = events_of(rec, run.run_id)
    reqs, decs = of_type(evs, "approval.request"), of_type(evs, "approval.decision")
    assert [p["request_id"] for _, p in reqs] == ["call_c1", "call_c2"]
    assert [p["details"]["arguments"] for _, p in reqs] == [{"account_id": "ACC-1"}, {"account_id": "ACC-2"}]
    assert [p["decision"] for _, p in decs] == ["approved", "rejected"]
    assert decs[0][1]["reason"] == "customer asked in writing" and decs[1][1]["rejection_message"] == "Not allowed."
    assert all(e["actor"] == "human:ops@example.com" for e, _ in decs)
    calls = [(e, p) for e, p in of_type(evs, "tool.call")]
    # Each call first pauses for approval, with no result claimed. ACC-1 then runs with its result.
    # The SDK opens no span for the rejected ACC-2, so the rejection lives in approval.decision only.
    assert [(p["args"]["account_id"], p.get("span_output")) for _, p in calls] == [
        ("ACC-1", "none"), ("ACC-1", None), ("ACC-2", "none")]
    results = of_type(evs, "tool.result")
    assert [p["result"] for _, p in results] == ["closed ACC-1"]
    assert results[0][0]["parent_id"] == calls[1][0]["event_id"]
    assert calls[1][0]["seq"] > decs[0][0]["seq"]  # the approval is recorded before the tool it allowed


@needs_agents
def test_agents_resume_outside_a_run_gets_a_run_per_call(rec, agents_processor):
    model = ScriptedModel([
        [function_call("close_account", {"account_id": "ACC-1"}, call_id="call_c1")],
        [assistant_message("Closed.")],
    ], emit_traces=True)
    agent = _refund_agent(model)

    async def go():
        first = await Runner.run(agent, "close ACC-1")
        state = first.to_state()
        state.approve(first.interruptions[0])
        return await Runner.run(agent, state)

    assert asyncio.run(go()).final_output == "Closed."
    assert rec.flush(10) and len(rec.sink.runs) == 2
    ran = []
    for run_id in rec.sink.runs:
        evs = events_of(rec, run_id)
        assert evs[-1][0]["type"] == "run.end"
        ran += [p["result"] for _, p in of_type(evs, "tool.result")]
    assert ran == ["closed ACC-1"]


@needs_agents
def test_agents_trace_outside_a_run_gets_its_own_run(rec, agents_processor):
    model = ScriptedModel([[assistant_message("hi")]], emit_traces=True)
    result = asyncio.run(Runner.run(_refund_agent(model), "hello"))
    assert result.final_output == "hi"
    assert rec.flush(10)
    (run_id, events), = rec.sink.runs.items()
    evs = events_of(rec, run_id)
    start = evs[0][1]
    assert evs[0][0]["type"] == "run.start" and start["trigger"] == "openai_agents" and start["trace_id"]
    assert evs[-1][0]["type"] == "run.end" and evs[-1][1]["outcome"] == "completed"


@needs_agents
def test_agents_approval_outside_a_run_is_not_recorded_but_still_applied(rec, caplog):
    from kizari.integrations.openai_agents import approve

    class State:
        approved = None

        def approve(self, item, always_approve=False):
            self.approved = item

    class Item:
        tool_name = "close_account"
        raw_item = {"call_id": "c9", "arguments": "{}"}

    state = State()
    assert approve(state, Item(), approver="human:ops") is None
    assert state.approved is not None and "not recorded" in caplog.text


def test_agents_rejected_span_marker():
    from kizari.integrations.openai_agents import _rejected

    class Span:
        def __init__(self, error):
            self.error = error

    assert _rejected(Span({"message": "No.", "data": {"error": "Tool execution for c1 was manually rejected by user."}}))
    # Sensitive data off: the message is redacted but the SDK's data keeps the full marker.
    assert _rejected(Span({"message": "Tool execution rejected",
                           "data": {"tool_name": "t", "error": "Tool execution for c1 was manually rejected by user."}}))
    assert not _rejected(Span({"message": "Error running tool", "data": {"error": "timeout"}}))
    # A tool's own error that mentions a rejection, or a message alone, leaves execution status unknown
    # (review of PR 54 at b049a71).
    assert not _rejected(Span({"message": "Error running tool",
                               "data": {"error": "Error: bank manually rejected this refund"}}))
    assert not _rejected(Span({"message": "Tool execution rejected", "data": None}))
    assert not _rejected(Span(None))


# ---------------------------------------------------------------- review fixes (PR 53, Codex at fb3b7ed)


class CountingSession:
    def __init__(self):
        self.calls = []

    async def call_tool(self, name, arguments=None):
        self.calls.append(name)
        return {"ok": True}


@pytest.fixture()
def no_default(monkeypatch):
    from kizari.recorder import core

    monkeypatch.setattr(core, "_default", None)


def _standalone(healthy=True, **kw):
    from kizari.recorder import Recorder

    r = Recorder("pinned-bot", signer=SIGNER, sink=MemorySink(), flush_interval=0.02, **kw)
    r._healthy = healthy
    return r


@pytest.mark.parametrize("default", ["none", "healthy"])
def test_mcp_fail_closed_uses_the_pinned_runs_recorder(default, request):
    from kizari.integrations.mcp_client import record_mcp
    from kizari.recorder import RecorderUnavailable

    if default == "none":
        request.getfixturevalue("no_default")
    else:
        request.getfixturevalue("rec")  # a healthy process default
    pinned = _standalone(healthy=False)
    run = pinned.start_run()
    client = CountingSession()
    try:
        with pytest.raises(RecorderUnavailable):
            asyncio.run(record_mcp(client, run=run, fail_closed=True).call_tool("refund", {"amount": "5"}))
        assert client.calls == []
    finally:
        pinned.shutdown()


def test_mcp_pinned_recorder_fail_closed_tools_apply(no_default):
    from kizari.integrations.mcp_client import record_mcp
    from kizari.recorder import RecorderUnavailable

    pinned = _standalone(healthy=False, fail_closed_tools={"refund"})
    run = pinned.start_run()
    client = CountingSession()
    try:
        session = record_mcp(client, run=run)
        with pytest.raises(RecorderUnavailable):
            asyncio.run(session.call_tool("refund", {}))
        asyncio.run(session.call_tool("lookup", {}))  # not fail-closed: runs, capture is best effort
        assert client.calls == ["lookup"]
    finally:
        pinned.shutdown()


def test_mcp_healthy_pinned_recorder_runs_even_if_default_is_down(rec):
    from kizari.integrations.mcp_client import record_mcp

    pinned = _standalone(healthy=True)
    run = pinned.start_run()
    client = CountingSession()
    rec._healthy = False
    try:
        asyncio.run(record_mcp(client, run=run, fail_closed=True).call_tool("refund", {"amount": "5"}))
        run.end()
        assert client.calls == ["refund"] and pinned.flush(10)
        types = [e["type"] for e in pinned.sink.runs[run.run_id]]
        assert types.count("tool.call") == 1 and types.count("tool.result") == 1
    finally:
        rec._healthy = True
        pinned.shutdown()


def test_mcp_rewrap_tightens_and_never_double_records(rec):
    from kizari.integrations.mcp_client import record_mcp
    from kizari.recorder import RecorderUnavailable

    client = CountingSession()
    first = record_mcp(client)
    assert record_mcp(first) is first  # identical options: same proxy
    strict = record_mcp(first, fail_closed=True, server="shop")
    assert strict._kz_session is client  # one layer, not two
    assert record_mcp(strict, fail_closed=False)._kz_fail_closed is True  # fail_closed only tightens
    with pytest.raises(ValueError):
        record_mcp(strict, server="crm")
    rec._healthy = False
    try:
        with pytest.raises(RecorderUnavailable):
            asyncio.run(strict.call_tool("refund", {}))
    finally:
        rec._healthy = True
    assert client.calls == []

    async def go():
        with kizari.run() as run:
            await strict.call_tool("refund", {})
        return run

    run = asyncio.run(go())
    evs = events_of(rec, run.run_id)
    assert len(of_type(evs, "tool.call")) == 1 and of_type(evs, "tool.call")[0][1]["mcp"] == {"server": "shop"}
    other = kizari.get_recorder().start_run()
    with pytest.raises(ValueError):
        record_mcp(record_mcp(client, run=other), run=run)
    other.end()


class StubState:
    def __init__(self, fail=False):
        self.fail = fail
        self.calls = []

    def approve(self, item, always_approve=False):
        self.calls.append(("approve", always_approve))
        if self.fail:
            raise RuntimeError("stale state")

    def reject(self, item, always_reject=False, rejection_message=None):
        self.calls.append(("reject", always_reject, rejection_message))
        if self.fail:
            raise RuntimeError("stale state")


class StubItem:
    tool_name = "close_account"
    raw_item = {"call_id": "call_9", "arguments": "{\"account_id\": \"ACC-9\"}"}


def _helpers():
    from kizari.integrations.openai_agents import approve, reject

    return [("approve", lambda st, **kw: approve(st, StubItem(), **kw)),
            ("reject", lambda st, **kw: reject(st, StubItem(), rejection_message="No.", **kw))]


@pytest.mark.parametrize("always", [False, True])
def test_agents_decision_reaches_the_sdk_when_capture_fails(rec, monkeypatch, always):
    from kizari.recorder.core import Run

    def broken(self, *a, **k):
        raise OSError("disk full")

    monkeypatch.setattr(Run, "record", broken)
    for kind, helper in _helpers():
        state = StubState()
        with kizari.run():
            assert helper(state, approver="human:ops", always=always) is None
        assert len(state.calls) == 1 and state.calls[0][0] == kind and state.calls[0][1] is always


@pytest.mark.parametrize("always", [False, True])
def test_agents_failed_sdk_call_leaves_no_decision(rec, always):
    for kind, helper in _helpers():
        state = StubState(fail=True)
        with kizari.run() as run:
            with pytest.raises(RuntimeError, match="stale state"):
                helper(state, approver="human:ops", always=always)
        assert len(state.calls) == 1
        evs = events_of(rec, run.run_id)
        assert len(of_type(evs, "approval.request")) == 1 and of_type(evs, "approval.decision") == []


@pytest.mark.parametrize("always", [False, True])
def test_agents_decision_capture_failure_is_isolated(rec, monkeypatch, always):
    from kizari.recorder.core import Run

    real = Run.record

    def fail_decisions(self, event_type, *a, **k):
        if event_type == "approval.decision":
            raise OSError("disk full")
        return real(self, event_type, *a, **k)

    monkeypatch.setattr(Run, "record", fail_decisions)
    for kind, helper in _helpers():
        state = StubState()
        with kizari.run() as run:
            assert helper(state, approver="human:ops", always=always) is None
        assert len(state.calls) == 1
        monkeypatch.setattr(Run, "record", real)
        evs = events_of(rec, run.run_id)
        monkeypatch.setattr(Run, "record", fail_decisions)
        assert len(of_type(evs, "approval.request")) == 1 and of_type(evs, "approval.decision") == []


def test_agents_successful_decision_records_always(rec):
    for kind, helper in _helpers():
        state = StubState()
        with kizari.run() as run:
            assert helper(state, approver="human:ops", always=True)
        (_, dec), = of_type(events_of(rec, run.run_id), "approval.decision")
        assert dec["always"] is True and dec["request_id"] == "call_9"
        assert dec["decision"] == ("approved" if kind == "approve" else "rejected")


def test_agents_bad_approver_is_refused_before_the_sdk_call(rec):
    for _, helper in _helpers():
        state = StubState()
        with pytest.raises(ValueError):
            helper(state, approver="")
        assert state.calls == []


@needs_claude
def test_claude_permission_callback_runs_once_when_capture_fails(rec, monkeypatch):
    from kizari.integrations.claude_agent_sdk import KizariHooks
    from kizari.recorder.core import Run

    def broken(self, *a, **k):
        raise OSError("disk full")

    calls = []

    async def policy(tool, args, ctx):
        calls.append(tool)
        return PermissionResultDeny(message="no")

    monkeypatch.setattr(Run, "record", broken)
    can_use_tool = KizariHooks().permissions(policy, approver="policy:refunds")

    async def go():
        with kizari.run():
            return await can_use_tool("refund", {}, ToolPermissionContext(tool_use_id="tu"))

    assert asyncio.run(go()).behavior == "deny" and calls == ["refund"]


# ---------------------------------------------------------------- review fixes (PR 54, Codex at b049a71)


def test_mcp_pinned_run_that_ended_keeps_fail_closed_rules(no_default):
    from kizari.integrations.mcp_client import record_mcp
    from kizari.recorder import RecorderUnavailable

    down = _standalone(healthy=False, fail_closed_tools={"refund"})
    up = _standalone(healthy=True, fail_closed_tools={"refund"})
    client = CountingSession()
    try:
        r1 = down.start_run()
        strict = record_mcp(client, run=r1, fail_closed=True)
        with pytest.raises(RecorderUnavailable):
            asyncio.run(strict.call_tool("lookup", {}))
        r1.end()
        with pytest.raises(RecorderUnavailable):
            asyncio.run(strict.call_tool("lookup", {}))
        with pytest.raises(RecorderUnavailable):
            asyncio.run(record_mcp(client, run=r1).call_tool("refund", {}))
        assert client.calls == []
        # Healthy recorder, ended pinned run: strict calls cannot be recorded, so they are refused...
        r2 = up.start_run()
        r2.end()
        with pytest.raises(RecorderUnavailable, match="has ended"):
            asyncio.run(record_mcp(client, run=r2, fail_closed=True).call_tool("lookup", {}))
        with pytest.raises(RecorderUnavailable, match="has ended"):
            asyncio.run(record_mcp(client, run=r2).call_tool("refund", {}))
        # ... and an ordinary tool stays fail-open.
        asyncio.run(record_mcp(client, run=r2).call_tool("lookup", {}))
        assert client.calls == ["lookup"]
    finally:
        down.shutdown()
        up.shutdown()


@needs_claude
def test_claude_shared_hooks_keep_runs_and_sessions_apart(rec):
    from kizari.integrations.claude_agent_sdk import KizariHooks

    kz = KizariHooks()

    def pre(sess):
        return {**_pre("Bash", {"command": "ls"}, "toolu_1"), "session_id": sess}

    def post(sess):
        return {**pre(sess), "hook_event_name": "PostToolUse", "tool_response": "ok"}

    async def go():
        a_pre, b_pre, a_post = asyncio.Event(), asyncio.Event(), asyncio.Event()
        ids = {}

        async def run_a():
            with kizari.run(subject="A") as run:
                ids["A"] = run.run_id
                await kz.pre_tool_use(pre("sess-A"), "toolu_1", None)
                a_pre.set()
                await b_pre.wait()
                await kz.post_tool_use(post("sess-A"), "toolu_1", None)
                a_post.set()

        async def run_b():
            with kizari.run(subject="B") as run:
                ids["B"] = run.run_id
                await a_pre.wait()
                await kz.pre_tool_use(pre("sess-B"), "toolu_1", None)
                b_pre.set()
                await a_post.wait()
                await kz.post_tool_use(post("sess-B"), "toolu_1", None)

        await asyncio.gather(run_a(), run_b())
        return ids

    ids = asyncio.run(go())
    for run_id in ids.values():
        evs = events_of(rec, run_id)  # each run verifies on its own: no dangling parent
        (call, _), = of_type(evs, "tool.call")
        (res, payload), = of_type(evs, "tool.result")
        assert res["parent_id"] == call["event_id"]
        assert "call_not_recorded" not in payload


@pytest.mark.parametrize("field,fields", [("password", None), ("iban", ["iban"])])
def test_agents_arguments_keep_structure_numbers_and_redaction(field, fields):
    """Review of PR 54 at e678a04: inexact decimals become {"$number": text}; redaction still applies."""
    from types import SimpleNamespace

    from kizari.integrations.openai_agents import KizariTracingProcessor, approve
    from kizari.recorder import Recorder
    from kizari.recorder.redact import Redactor

    redactor = Redactor() if fields is None else Redactor(fields=fields)
    r = Recorder("redacting-bot", signer=SIGNER, sink=MemorySink(), flush_interval=0.02, redactor=redactor)
    inputs = ['{"amount":0.10000000000000001}', '{"amount":0.1}', '{"amount":1000000000000000128.0}',
              '{"amount":1.00}', '{"order_id":9007199254740993}',
              f'{{"amount":0.12345678901234567890,"{field}":"synthetic-test",'
              f'"nested":{{"{field}":"synthetic-test-2","rate":1e400}}}}']
    try:
        proc = KizariTracingProcessor(r)
        state, item = StubState(), StubItem()
        with r.run() as run:
            for i, text in enumerate(inputs):
                data = SimpleNamespace(type="function", name="refund", input=text, output="ok", mcp_data=None)
                proc.on_span_end(SimpleNamespace(trace_id="t", span_id=f"s{i}", parent_id="p", error=None,
                                                 started_at=None, ended_at=None, span_data=data))
                item.raw_item = {"call_id": f"c{i}", "name": "refund", "arguments": text}
                approve(state, item, approver="human:a")
        assert r.flush(10)
        evs = r.sink.runs[run.run_id]
        assert verify_run(evs, keys=[SIGNER.public_key], payloads=r.sink.blobs).ok
        raw = {t: [r.sink.blobs[e["payload_hash"]].decode() for e in evs if e["type"] == t]
               for t in ("tool.call", "approval.request")}
        expected = ['{"amount":{"$number":"0.10000000000000001"}}', '{"amount":0.1}',
                    '{"amount":{"$number":"1000000000000000128.0"}}', '{"amount":1.0}', '{"order_id":9007199254740993}']
        for i, want in enumerate(expected):
            assert f'"args":{want}' in raw["tool.call"][i], raw["tool.call"][i]
            assert f'"arguments":{want}' in raw["approval.request"][i], raw["approval.request"][i]
        for text in (raw["tool.call"][5], raw["approval.request"][5]):
            assert "synthetic-test" not in text
            assert text.count(f'"{field}":{{"$redacted":"sha256:') == 2, text
            assert '"amount":{"$number":"0.12345678901234567890"}' in text
            assert '"rate":{"$number":"1e400"}' in text
    finally:
        r.shutdown()
