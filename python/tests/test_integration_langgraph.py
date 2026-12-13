"""LangGraph integration, driven offline against the real LangGraph and LangChain packages.

A scripted chat model stands in for a provider. Each test checks that the run still
verifies, that calls and results pair up, and that an approved action and a refused
one are both recorded as what they were.
"""

from __future__ import annotations

import asyncio
import json
import threading

import pytest

pytest.importorskip("langgraph")

from langchain_core.language_models.fake_chat_models import GenericFakeChatModel  # noqa: E402
from langchain_core.messages import AIMessage, HumanMessage  # noqa: E402
from langchain_core.tools import tool  # noqa: E402
from langgraph.checkpoint.memory import InMemorySaver  # noqa: E402
from langgraph.graph import END, START, MessagesState, StateGraph  # noqa: E402
from langgraph.prebuilt import ToolNode  # noqa: E402
from langgraph.types import Command, Send, interrupt  # noqa: E402

import kizari  # noqa: E402
from kizari import LocalSigner, verify_run  # noqa: E402
from kizari.integrations.langgraph import KizariCallbackHandler, ask_approval, respond  # noqa: E402
from kizari.recorder import MemorySink  # noqa: E402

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


def tc(call_id, order, amount=5):
    return {"name": "refund", "args": {"order": order, "amount": amount}, "id": call_id}


def shop(executed):
    @tool
    def refund(order: str, amount: float) -> str:
        """Refund an order."""
        if order == "LOCKED":
            raise ValueError("order is locked")
        executed.append(order)
        return f"refunded {order}"

    return refund


def agent_graph(replies, tools, *, gate=None, checkpointer=None, handle_tool_errors=False):
    model = GenericFakeChatModel(messages=iter(replies))

    def agent(state):
        return {"messages": [model.invoke(state["messages"])]}

    g = StateGraph(MessagesState)
    g.add_node("agent", agent)
    g.add_node("tools", ToolNode(tools, handle_tool_errors=handle_tool_errors))
    g.add_edge(START, "agent")
    if gate is None:
        g.add_edge("agent", "tools")
    else:
        g.add_node("gate", gate)
        g.add_node("refused", lambda state: {})
        g.add_edge("agent", "gate")
        g.add_edge("refused", END)
    g.add_edge("tools", END)
    return g.compile(checkpointer=checkpointer)


def test_model_and_tool_events_are_linked_with_graph_position(rec):
    executed = []
    app = agent_graph([AIMessage(content="", tool_calls=[tc("tc1", "A1"), tc("tc2", "LOCKED")])], [shop(executed)],
                      handle_tool_errors=True)
    with kizari.run(trigger="ticket 4411") as run:
        app.invoke({"messages": [HumanMessage("go")]},
                   {"configurable": {"thread_id": "th1"}, "callbacks": [KizariCallbackHandler()]})
    evs = events_of(rec, run.run_id)
    (req, reqp), = of_type(evs, "model.request")
    (resp, respp), = of_type(evs, "model.response")
    assert resp["parent_id"] == req["event_id"] and respp["call_id"] == reqp["call_id"]
    assert reqp["source"] == "langgraph" and reqp["node"] == "agent" and reqp["endpoint"] == "chat"
    assert reqp["messages"][0]["content"] == "go"
    assert [c["id"] for c in respp["content"][0]["tool_calls"]] == ["tc1", "tc2"]
    calls, results = of_type(evs, "tool.call"), of_type(evs, "tool.result")
    by_id = {p["call_id"]: (e, p) for e, p in calls}
    c1, p1 = by_id["tc1"]
    assert p1["tool"] == "refund" and p1["args"] == {"order": "A1", "amount": 5}
    assert p1["node"] == "tools" and p1["model_response_event"] == resp["event_id"]
    res = {p["call_id"]: (e, p) for e, p in results}
    assert res["tc1"][0]["parent_id"] == c1["event_id"]
    assert res["tc1"][1]["result"] == "refunded A1" and res["tc1"][1]["error"] is None
    assert res["tc1"][0]["actor"] == "tool:refund"
    assert res["tc2"][0]["parent_id"] == by_id["tc2"][0]["event_id"]
    assert res["tc2"][1]["error"] == "ValueError: order is locked" and res["tc2"][1]["result"] is None
    assert executed == ["A1"]


def test_async_graph_and_models_off(rec):
    executed = []
    model = GenericFakeChatModel(messages=iter([AIMessage(content="", tool_calls=[tc("tc1", "A1")])]))

    async def agent(state):
        return {"messages": [await model.ainvoke(state["messages"])]}

    g = StateGraph(MessagesState)
    g.add_node("agent", agent)
    g.add_node("tools", ToolNode([shop(executed)]))
    g.add_edge(START, "agent")
    g.add_edge("agent", "tools")
    g.add_edge("tools", END)
    app = g.compile()

    async def go():
        with kizari.run() as run:
            await app.ainvoke({"messages": [HumanMessage("go")]}, {"callbacks": [KizariCallbackHandler(models=False)]})
        return run

    run = asyncio.run(go())
    evs = events_of(rec, run.run_id)
    assert not of_type(evs, "model.request") and not of_type(evs, "model.response")
    (call, cp), = of_type(evs, "tool.call")
    (result, rp), = of_type(evs, "tool.result")
    assert result["parent_id"] == call["event_id"] and rp["result"] == "refunded A1"
    assert "model_response_event" not in cp  # origin unknown when no response was recorded


def gate_node(state):
    call = state["messages"][-1].tool_calls[0]
    answer = ask_approval(call["name"], {"input": call["args"]}, request_id=call["id"])
    return Command(goto="tools" if answer["approved"] else "refused")


def test_approval_gate_records_one_request_and_the_decision_before_the_tool_runs(rec):
    executed = []
    app = agent_graph([AIMessage(content="", tool_calls=[tc("tc1", "B1", 800)])], [shop(executed)], gate=gate_node,
                      checkpointer=InMemorySaver())
    config = {"configurable": {"thread_id": "th1"}, "callbacks": [KizariCallbackHandler()]}
    with kizari.run() as run:
        result = app.invoke({"messages": [HumanMessage("go")]}, config)
        (item,) = result["__interrupt__"]
        assert item.value == {"type": "kizari.approval", "action": "refund",
                              "details": {"input": {"order": "B1", "amount": 800}}, "request_id": "tc1"}
        assert executed == []
        answer = respond(item, approved=True, approver="human:ops@example.com", reason="receipt checked")
        assert answer == {"approved": True, "approver": "human:ops@example.com", "reason": "receipt checked"}
        app.invoke(Command(resume={item.id: answer}), config)
    assert executed == ["B1"]
    evs = events_of(rec, run.run_id)
    (req, reqp), = of_type(evs, "approval.request")  # the node ran twice, the request is recorded once
    (dec, decp), = of_type(evs, "approval.decision")
    assert reqp["action"] == "refund" and reqp["request_id"] == "tc1" and reqp["interrupt_id"] == item.id
    assert reqp["source"] == "langgraph.interrupt" and "approver" not in reqp
    assert dec["parent_id"] == req["event_id"] and dec["actor"] == "human:ops@example.com"
    assert decp["decision"] == "approved" and decp["reason"] == "receipt checked" and decp["interrupt_id"] == item.id
    order = [e["event_id"] for e, _ in evs]
    (call, _), = of_type(evs, "tool.call")
    assert order.index(req["event_id"]) < order.index(dec["event_id"]) < order.index(call["event_id"])


def test_a_rejected_approval_is_recorded_and_the_tool_does_not_run(rec):
    executed = []
    app = agent_graph([AIMessage(content="", tool_calls=[tc("tc1", "B1", 800)])], [shop(executed)], gate=gate_node,
                      checkpointer=InMemorySaver())
    config = {"configurable": {"thread_id": "th1"}, "callbacks": [KizariCallbackHandler()]}
    with kizari.run() as run:
        (item,) = app.invoke({"messages": [HumanMessage("go")]}, config)["__interrupt__"]
        app.invoke(Command(resume=respond(item, approved=False, approver="ops")), config)
    evs = events_of(rec, run.run_id)
    (dec, decp), = of_type(evs, "approval.decision")
    assert decp["decision"] == "rejected" and dec["actor"] == "human:ops"
    assert executed == [] and not of_type(evs, "tool.call")


def fan_out_graph(orders):
    """One gate task per order, all pending at once."""
    def gate(state):
        answer = ask_approval("refund", {"input": {"order": state["order"]}}, request_id="t1")
        return {"messages": [AIMessage(content=f"{state['order']}:{answer['approved']}")]}

    g = StateGraph(MessagesState)
    g.add_node("gate", gate)
    g.add_conditional_edges(START, lambda state: [Send("gate", {"order": o}) for o in orders], ["gate"])
    g.add_edge("gate", END)
    return g.compile(checkpointer=InMemorySaver())


def test_answers_given_out_of_order_link_to_their_own_requests(rec):
    app = fan_out_graph(["A", "B"])
    config = {"configurable": {"thread_id": "th1"}}
    with kizari.run() as run:
        pending = {i.value["details"]["input"]["order"]: i for i in app.invoke({"messages": []}, config)["__interrupt__"]}
        b = respond(pending["B"], approved=True, approver="human:b@example.com")
        # Resuming B alone makes LangGraph raise A's pending interrupt again; that is not a new request.
        again = app.invoke(Command(resume={pending["B"].id: b}), config)["__interrupt__"]
        assert [i.id for i in again] == [pending["A"].id]
        a = respond(pending["A"], approved=False, approver="human:a@example.com")
        out = app.invoke(Command(resume={pending["A"].id: a}), config)
    assert sorted(m.content for m in out["messages"]) == ["A:False", "B:True"]
    evs = events_of(rec, run.run_id)
    reqs = {e["event_id"]: p for e, p in of_type(evs, "approval.request")}
    assert len(reqs) == 2  # same request_id and action, told apart by interrupt id
    decisions = of_type(evs, "approval.decision")
    assert len(decisions) == 2
    for e, p in decisions:
        order = reqs[e["parent_id"]]["details"]["input"]["order"]
        assert (order, p["decision"]) in {("B", "approved"), ("A", "rejected")}
        assert "association" not in p


def test_interrupt_inside_a_tool_and_reexecution_on_resume_are_recorded(rec):
    executed = []

    @tool
    def refund(order: str) -> str:
        """Refund an order after a person approves."""
        answer = ask_approval("refund", {"input": {"order": order}})
        if not answer["approved"]:
            return "refused"
        executed.append(order)
        return f"refunded {order}"

    app = agent_graph([AIMessage(content="", tool_calls=[{"name": "refund", "args": {"order": "C1"}, "id": "tc1"}])],
                      [refund], checkpointer=InMemorySaver())
    config = {"configurable": {"thread_id": "th1"}, "callbacks": [KizariCallbackHandler()]}
    with kizari.run() as run:
        (item,) = app.invoke({"messages": [HumanMessage("go")]}, config)["__interrupt__"]
        app.invoke(Command(resume=respond(item, approved=True, approver="human:ops@example.com")), config)
    assert executed == ["C1"]
    evs = events_of(rec, run.run_id)
    calls, results = of_type(evs, "tool.call"), of_type(evs, "tool.result")
    assert len(calls) == 2 and len(results) == 2  # LangGraph ran the tool again from its first line
    assert [r["parent_id"] for r, _ in results] == [c["event_id"] for c, _ in calls]
    paused, done = results[0][1], results[1][1]
    assert paused["interrupted"] is True and paused["interrupt_ids"] == [item.id]
    assert paused["result"] is None and paused["error"] is None
    assert done["result"] == "refunded C1" and "interrupted" not in done
    (req, reqp), = of_type(evs, "approval.request")
    assert reqp["request_id"].startswith("req_")  # derived from action and details when none is given
    assert of_type(evs, "approval.decision")[0][0]["parent_id"] == req["event_id"]


def test_the_same_question_asked_in_a_later_step_is_a_new_request(rec):
    def gate(state):
        answer = ask_approval("refund", {"input": {"order": "A"}}, request_id="t1")
        return {"messages": [AIMessage(content=str(answer["approved"]))]}

    g = StateGraph(MessagesState)
    g.add_node("gate", gate)
    g.add_edge(START, "gate")
    g.add_conditional_edges("gate", lambda state: "gate" if len(state["messages"]) < 2 else END)
    app = g.compile(checkpointer=InMemorySaver())
    config = {"configurable": {"thread_id": "th1"}}
    with kizari.run() as run:
        (first,) = app.invoke({"messages": []}, config)["__interrupt__"]
        (second,) = app.invoke(Command(resume=respond(first, approved=False, approver="human:a")), config)["__interrupt__"]
        assert second.id != first.id and second.value == first.value
        app.invoke(Command(resume=respond(second, approved=True, approver="human:a")), config)
    evs = events_of(rec, run.run_id)
    reqs, decs = of_type(evs, "approval.request"), of_type(evs, "approval.decision")
    assert [p["interrupt_id"] for _, p in reqs] == [first.id, second.id]  # a rejection does not hide the retry
    assert [(d["parent_id"], p["decision"]) for d, p in decs] == [(reqs[0][0]["event_id"], "rejected"),
                                                                   (reqs[1][0]["event_id"], "approved")]


def test_a_decision_without_a_recorded_request_carries_its_own(rec):
    def gate(state):
        answer = interrupt({"question": "refund A?"})  # not through ask_approval
        return {"messages": [AIMessage(content=str(answer))]}

    def asked(state):
        ask_approval("refund", {"input": {"order": "A"}}, request_id="t1")
        return {}

    def build(node):
        g = StateGraph(MessagesState)
        g.add_node("gate", node)
        g.add_edge(START, "gate")
        g.add_edge("gate", END)
        return g.compile(checkpointer=InMemorySaver())

    plain, ours = build(gate), build(asked)
    config = {"configurable": {"thread_id": "th1"}}
    with kizari.run() as first:
        (item,) = plain.invoke({"messages": []}, config)["__interrupt__"]
        assert respond(item, approved=True, approver="human:a", resume="yes") == "yes"
        (earlier,) = ours.invoke({"messages": []}, config)["__interrupt__"]
    with kizari.run() as second:  # answered in a later run: the request event is not in this one
        respond(earlier, approved=False, approver="human:a")
    evs = events_of(rec, first.run_id)
    reqs = of_type(evs, "approval.request")
    (dec, decp), = of_type(evs, "approval.decision")
    own = next((e, p) for e, p in reqs if p["source"] == "langgraph.respond")
    assert dec["parent_id"] == own[0]["event_id"] and decp["resume"] == "yes"
    assert own[1]["action"] == "interrupt" and own[1]["details"] == {"value": {"question": "refund A?"}}
    assert own[1]["interrupt_id"] == item.id
    evs2 = events_of(rec, second.run_id)
    (req2, req2p), = of_type(evs2, "approval.request")
    (dec2, dec2p), = of_type(evs2, "approval.decision")
    assert req2p["source"] == "langgraph.respond" and req2p["details"] == {"input": {"order": "A"}}
    assert dec2["parent_id"] == req2["event_id"] and dec2p["decision"] == "rejected"


def test_outside_a_run_nothing_is_recorded_and_nothing_raises(rec, caplog):
    executed = []
    app = agent_graph([AIMessage(content="", tool_calls=[tc("tc1", "A1")])], [shop(executed)], gate=gate_node,
                      checkpointer=InMemorySaver())
    config = {"configurable": {"thread_id": "th1"}, "callbacks": [KizariCallbackHandler()]}
    (item,) = app.invoke({"messages": [HumanMessage("go")]}, config)["__interrupt__"]
    with caplog.at_level("WARNING", logger="kizari"):
        answer = respond(item, approved=True, approver="human:a")
    assert "no current run" in caplog.text
    app.invoke(Command(resume=answer), config)
    assert executed == ["A1"] and rec.sink.runs == {}
    with pytest.raises(ValueError):
        respond(item, approved=True, approver=" ")
    with pytest.raises(TypeError):
        respond(item, approved="yes", approver="human:a")
    with pytest.raises(ValueError):
        ask_approval("")


def test_a_shared_handler_keeps_concurrent_runs_apart(rec):
    handler = KizariCallbackHandler()
    runs = {}

    def one(order):
        executed = []
        app = agent_graph([AIMessage(content="", tool_calls=[tc("tc1", order)])], [shop(executed)])
        with kizari.run(subject=order) as run:
            app.invoke({"messages": [HumanMessage("go")]}, {"callbacks": [handler]})
        runs[order] = run.run_id

    threads = [threading.Thread(target=one, args=(o,)) for o in ("D1", "D2")]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    for order, run_id in runs.items():
        evs = events_of(rec, run_id)
        (call, cp), = of_type(evs, "tool.call")
        (result, rp), = of_type(evs, "tool.result")
        (resp, _), = of_type(evs, "model.response")
        assert cp["args"]["order"] == order and result["parent_id"] == call["event_id"]
        assert rp["result"] == f"refunded {order}" and cp["model_response_event"] == resp["event_id"]


def test_a_result_without_a_recorded_call_is_flagged(rec):
    handler = KizariCallbackHandler()
    with kizari.run() as run:
        handler.on_tool_end("late", run_id="r-unknown", name="refund")
    (_, p), = of_type(events_of(rec, run.run_id), "tool.result")
    assert p["call_not_recorded"] is True and p["tool"] == "refund"


def test_concurrent_async_runs_with_a_shared_handler_stay_apart(rec):
    handler = KizariCallbackHandler()

    async def one(order):
        model = GenericFakeChatModel(messages=iter([AIMessage(content="", tool_calls=[tc("tc1", order)])]))

        async def agent(state, config):
            await asyncio.sleep(0)
            # Before Python 3.11 an async node must pass config on, or LangChain gives the model no callbacks.
            return {"messages": [await model.ainvoke(state["messages"], config)]}

        g = StateGraph(MessagesState)
        g.add_node("agent", agent)
        g.add_node("tools", ToolNode([shop([])]))
        g.add_edge(START, "agent")
        g.add_edge("agent", "tools")
        g.add_edge("tools", END)
        with kizari.run(subject=order) as run:
            await g.compile().ainvoke({"messages": [HumanMessage("go")]}, {"callbacks": [handler]})
        return order, run.run_id

    async def go():
        return await asyncio.gather(one("E1"), one("E2"))

    for order, run_id in asyncio.run(go()):
        evs = events_of(rec, run_id)
        (call, cp), = of_type(evs, "tool.call")
        (result, rp), = of_type(evs, "tool.result")
        (resp, _), = of_type(evs, "model.response")
        assert cp["args"]["order"] == order and result["parent_id"] == call["event_id"]
        assert rp["result"] == f"refunded {order}" and cp["model_response_event"] == resp["event_id"]


def test_an_answer_whose_value_differs_from_the_recorded_request_is_flagged(rec):
    def asked(state):
        ask_approval("refund", {"input": {"order": "A"}}, request_id="t1")
        return {}

    g = StateGraph(MessagesState)
    g.add_node("gate", asked)
    g.add_edge(START, "gate")
    g.add_edge("gate", END)
    app = g.compile(checkpointer=InMemorySaver())

    class Changed:  # same interrupt id, other order
        def __init__(self, item):
            self.id = item.id
            self.value = {**item.value, "details": {"input": {"order": "B"}}}

    with kizari.run() as run:
        (item,) = app.invoke({"messages": []}, {"configurable": {"thread_id": "th1"}})["__interrupt__"]
        respond(Changed(item), approved=True, approver="human:a")
    evs = events_of(rec, run.run_id)
    reqs = of_type(evs, "approval.request")
    (dec, decp), = of_type(evs, "approval.decision")
    recorded = next(e for e, p in reqs if p["source"] == "langgraph.interrupt")
    own, ownp = next((e, p) for e, p in reqs if e["event_id"] == dec["parent_id"])
    assert own["event_id"] != recorded["event_id"]  # B's answer is not attached to A's request
    assert ownp["details"] == {"input": {"order": "B"}} and ownp["association"] == "mismatch"
    assert ownp["candidate_requests"] == [recorded["event_id"]] and decp["association"] == "mismatch"


def test_default_request_id_matches_the_typescript_package():
    from kizari.integrations.langgraph import _default_request_id

    assert _default_request_id("refund", {"input": {"order": "C1"}}) == "req_901d43b438584a43"


# ---------------------------------------------------------------- review of 4df360c


@pytest.mark.parametrize("fields,field", [(None, "password"), (["iban"], "iban")])
def test_raw_provider_arguments_on_messages_are_redacted_too(fields, field):
    from langchain_core.outputs import ChatGeneration, LLMResult

    from kizari.recorder import Redactor

    redactor = Redactor() if fields is None else Redactor(fields=fields)
    rec = kizari.init("support-bot", signer=SIGNER, sink=MemorySink(), flush_interval=0.02, redactor=redactor)
    try:
        secret = "fixture-private"
        raw = json.dumps({field: secret, "order": "A1"})
        message = AIMessage(
            content="", tool_calls=[{"name": "refund", "args": {field: secret, "order": "A1"}, "id": "tc1"}],
            additional_kwargs={"tool_calls": [{"id": "tc1", "type": "function",
                                               "function": {"name": "refund", "arguments": raw}}],
                               "function_call": {"name": "refund", "arguments": raw}})
        handler = KizariCallbackHandler()
        with kizari.run() as run:
            handler.on_chat_model_start({"name": "Fake"}, [[HumanMessage("go")]], run_id="m1", metadata={})
            handler.on_llm_end(LLMResult(generations=[[ChatGeneration(message=message)]]), run_id="m1")
            handler.on_chat_model_start({"name": "Fake"}, [[HumanMessage("go"), message]], run_id="m2", metadata={})  # history
        assert rec.flush(10)
        events = rec.sink.runs[run.run_id]
        assert verify_run(events, keys=[SIGNER.public_key], payloads=rec.sink.blobs).ok
        stored = {e["type"] + str(i): rec.sink.blobs[e["payload_hash"]].decode() for i, e in enumerate(events)}
        for name, text in stored.items():
            assert secret not in text, name
        response = next(json.loads(t) for n, t in stored.items() if n.startswith("model.response"))
        kept = response["content"][0]["additional_kwargs"]["tool_calls"][0]["function"]["arguments"]
        assert kept["order"] == "A1" and field in kept  # parsed, structure kept, the field masked
    finally:
        rec.shutdown()


def test_a_model_response_from_another_graph_thread_is_not_the_origin(rec):
    from langchain_core.outputs import ChatGeneration, LLMResult

    handler = KizariCallbackHandler()
    message = AIMessage(content="", tool_calls=[tc("tc1", "A")])
    with kizari.run() as run:
        handler.on_chat_model_start({}, [[HumanMessage("go")]], run_id="m1", metadata={"thread_id": "A"})
        handler.on_llm_end(LLMResult(generations=[[ChatGeneration(message=message)]]), run_id="m1")
        for lc_run, thread in (("t-b", "B"), ("t-a", "A")):
            handler.on_tool_start({"name": "refund"}, "", run_id=lc_run, metadata={"thread_id": thread},
                                  inputs={"order": "A", "amount": 5}, tool_call_id="tc1")
            handler.on_tool_end("ok", run_id=lc_run)
    evs = events_of(rec, run.run_id)
    (resp, _), = of_type(evs, "model.response")
    other, same = [p for _, p in of_type(evs, "tool.call")]
    assert other["thread_id"] == "B" and "model_response_event" not in other and "model_response_candidates" not in other
    assert same["thread_id"] == "A" and same["model_response_event"] == resp["event_id"]


def test_a_string_tool_input_is_recorded_as_the_string_it_was(rec):
    seen = []

    @tool
    def echo(text: str) -> str:
        """Echo."""
        seen.append(text)
        return text

    with kizari.run() as run:
        config = {"callbacks": [KizariCallbackHandler()]}
        for text in ("true", "null", '{"a": 1}'):
            echo.run(text, **config)  # a plain string input: LangChain passes no structured inputs
        echo.invoke({"text": "structured"}, config)
    assert seen == ["true", "null", '{"a": 1}', "structured"]
    args = [p["args"] for _, p in of_type(events_of(rec, run.run_id), "tool.call")]
    assert args == ["true", "null", '{"a": 1}', {"text": "structured"}]


def test_a_structured_tool_message_error_keeps_its_text_and_stays_redactable():
    from langchain_core.messages import ToolMessage

    from kizari.recorder import Redactor

    rec = kizari.init("support-bot", signer=SIGNER, sink=MemorySink(), flush_interval=0.02, redactor=Redactor())
    try:
        handler = KizariCallbackHandler()
        content = [{"type": "text", "text": "card declined", "password": "fixture-private"}]
        with kizari.run() as run:
            handler.on_tool_start({"name": "refund"}, "", run_id="t1", inputs={"order": "A"}, tool_call_id="tc1")
            handler.on_tool_end(ToolMessage(content=content, tool_call_id="tc1", status="error"), run_id="t1")
            handler.on_tool_start({"name": "refund"}, "", run_id="t2", inputs={"order": "A"}, tool_call_id="tc2")
            handler.on_tool_end(ToolMessage(content="plain failure", tool_call_id="tc2", status="error"), run_id="t2")
        assert rec.flush(10)
        events = rec.sink.runs[run.run_id]
        assert verify_run(events, keys=[SIGNER.public_key], payloads=rec.sink.blobs).ok
        results = [rec.sink.blobs[e["payload_hash"]].decode() for e in events if e["type"] == "tool.result"]
        assert all("fixture-private" not in text for text in results)
        first, second = (json.loads(t) for t in results)
        assert first["error"] == "tool error (structured content, see error_content)" and first["result"] is None
        assert first["error_content"][0]["text"] == "card declined" and "password" in first["error_content"][0]
        assert second["error"] == "plain failure" and "error_content" not in second
    finally:
        rec.shutdown()


def all_calls_gate(state):
    """The documented gate: a decision for every call on the message before routing to tools."""
    calls = state["messages"][-1].tool_calls
    answers = [ask_approval(c["name"], {"input": c["args"]}, request_id=c["id"]) for c in calls]
    return Command(goto="tools" if all(a["approved"] for a in answers) else "refused")


@pytest.mark.parametrize("second_answer,ran", [(True, ["A", "B"]), (False, [])])
def test_two_calls_need_two_decisions_before_any_tool_runs(rec, second_answer, ran):
    executed = []
    app = agent_graph([AIMessage(content="", tool_calls=[tc("c0", "A"), tc("c1", "B")])], [shop(executed)],
                      gate=all_calls_gate, checkpointer=InMemorySaver())
    config = {"configurable": {"thread_id": "th1"}, "callbacks": [KizariCallbackHandler()]}
    with kizari.run() as run:
        (first,) = app.invoke({"messages": [HumanMessage("go")]}, config)["__interrupt__"]
        assert first.value["request_id"] == "c0"
        result = app.invoke(Command(resume={first.id: respond(first, approved=True, approver="human:a")}), config)
        assert executed == []  # approving the first call alone runs nothing
        (second,) = result["__interrupt__"]
        assert second.value["request_id"] == "c1"
        app.invoke(Command(resume={second.id: respond(second, approved=second_answer, approver="human:a")}), config)
    assert sorted(executed) == ran
    evs = events_of(rec, run.run_id)
    reqs, decs = of_type(evs, "approval.request"), of_type(evs, "approval.decision")
    assert [p["request_id"] for _, p in reqs] == ["c0", "c1"]
    assert [(d["parent_id"], p["decision"]) for d, p in decs] == [
        (reqs[0][0]["event_id"], "approved"), (reqs[1][0]["event_id"], "approved" if second_answer else "rejected")]
    order = [e["event_id"] for e, _ in evs]
    for call, _ in of_type(evs, "tool.call"):
        assert order.index(call["event_id"]) > order.index(decs[1][0]["event_id"])


# ---------------------------------------------------------------- review of d41446d


@pytest.mark.parametrize("fields,field", [(None, "password"), (["iban"], "iban")])
def test_a_dict_a_tool_returns_is_redacted_in_the_result_and_in_history(fields, field):
    from kizari.recorder import Redactor

    secret = "fixture-private"

    @tool
    def lookup(order: str) -> dict:
        """Look up an order."""
        return {"order": order, field: secret}

    @tool
    def note(order: str) -> str:
        """Plain text control."""
        return f"order {order} is fine"

    redactor = Redactor() if fields is None else Redactor(fields=fields)
    rec = kizari.init("support-bot", signer=SIGNER, sink=MemorySink(), flush_interval=0.02, redactor=redactor)
    try:
        calls = [{"name": "lookup", "args": {"order": "A"}, "id": "tc1"}, {"name": "note", "args": {"order": "A"}, "id": "tc2"}]
        model = GenericFakeChatModel(messages=iter([AIMessage(content="", tool_calls=calls), AIMessage(content="done")]))

        def agent(state):
            return {"messages": [model.invoke(state["messages"])]}

        g = StateGraph(MessagesState)
        g.add_node("agent", agent)
        g.add_node("tools", ToolNode([lookup, note]))
        g.add_edge(START, "agent")
        g.add_conditional_edges("agent", lambda s: "tools" if s["messages"][-1].tool_calls else END)
        g.add_edge("tools", "agent")
        with kizari.run() as run:
            out = g.compile().invoke({"messages": [HumanMessage("go")]}, {"callbacks": [KizariCallbackHandler()]})
        # The graph itself still holds what LangChain produced.
        assert any(secret in str(m.content) for m in out["messages"])
        assert rec.flush(10)
        events = rec.sink.runs[run.run_id]
        assert verify_run(events, keys=[SIGNER.public_key], payloads=rec.sink.blobs).ok
        stored = [(e["type"], rec.sink.blobs[e["payload_hash"]].decode()) for e in events]
        for kind, text in stored:
            assert secret not in text, kind
        results = {p["call_id"]: p for p in (json.loads(t) for k, t in stored if k == "tool.result")}
        assert results["tc1"]["result"]["order"] == "A" and field in results["tc1"]["result"]
        assert results["tc1"]["result_from_json_text"] is True
        assert results["tc2"]["result"] == "order A is fine" and "result_from_json_text" not in results["tc2"]
        assert len([1 for k, _ in stored if k == "model.request"]) == 2  # the second one carries the tool messages
    finally:
        rec.shutdown()


def test_a_structured_error_copies_no_field_into_the_summary():
    from langchain_core.messages import ToolMessage

    from kizari.recorder import Redactor

    rec = kizari.init("support-bot", signer=SIGNER, sink=MemorySink(), flush_interval=0.02, redactor=Redactor(fields=["text"]))
    try:
        handler = KizariCallbackHandler()
        with kizari.run() as run:
            for i, content in enumerate(([{"type": "text", "text": "fixture-private"}], '{"text": "fixture-private"}')):
                handler.on_tool_start({"name": "refund"}, "", run_id=f"t{i}", inputs={"order": "A"}, tool_call_id=f"tc{i}")
                handler.on_tool_end(ToolMessage(content=content, tool_call_id=f"tc{i}", status="error"), run_id=f"t{i}")
        assert rec.flush(10)
        events = rec.sink.runs[run.run_id]
        assert verify_run(events, keys=[SIGNER.public_key], payloads=rec.sink.blobs).ok
        for e in events:
            assert "fixture-private" not in rec.sink.blobs[e["payload_hash"]].decode(), e["type"]
        results = [json.loads(rec.sink.blobs[e["payload_hash"]]) for e in events if e["type"] == "tool.result"]
        assert all(r["error"] == "tool error (structured content, see error_content)" for r in results)
        assert "text" in results[0]["error_content"][0] and "text" in results[1]["error_content"]
    finally:
        rec.shutdown()
