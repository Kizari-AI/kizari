# Agent frameworks (Python)

Five integrations record what a framework's tools did without changing the agent's code paths. Install the extra for the one you use. Each records inside `kizari.run()` and never allows, denies or rewrites a call.

**MCP client sessions** (`pip install 'kizari[mcp]'`). Wrap the session; every `call_tool` becomes tool.call and tool.result with the server's name and version. A result the server marks `isError` is kept and named in `error`.

```python
from kizari.integrations.mcp_client import record_mcp

session = record_mcp(session)                 # mcp.ClientSession or mcp.Client
with kizari.run(trigger="ticket 4411"):
    await session.call_tool("lookup_order", {"order_id": "A1042"})
```

**OpenAI Agents SDK** (`pip install 'kizari[openai-agents]'`). A trace processor turns function, response, generation, handoff and guardrail spans into events. Record approvals with `approve()` and `reject()`, which call the `RunState` methods for you.

```python
from agents import Runner, add_trace_processor
from kizari.integrations.openai_agents import KizariTracingProcessor, approve

add_trace_processor(KizariTracingProcessor())  # models=False if the client is already kizari.wrap-ped
with kizari.run(trigger="ticket 4411"):
    result = await Runner.run(agent, "Close account ACC-1")
    if result.interruptions:
        state = result.to_state()
        approve(state, result.interruptions[0], approver="human:ops@example.com")
        result = await Runner.run(agent, state)
```

**Claude Agent SDK** (`pip install 'kizari[claude-agent-sdk]'`). Hooks record tool calls; a wrapper around your `can_use_tool` callback records each permission decision.

```python
from claude_agent_sdk import ClaudeAgentOptions, query
from kizari.integrations.claude_agent_sdk import KizariHooks

kz = KizariHooks()
options = ClaudeAgentOptions(hooks=kz.hooks(),
                             can_use_tool=kz.permissions(my_policy, approver="policy:refunds"))
with kizari.run(trigger="ticket 4411"):
    async for message in query(prompt="Close account ACC-1", options=options):
        ...
```

**LangGraph** (`pip install 'kizari[langgraph]'`). A LangChain callback handler records model calls and tool runs with their graph position. `ask_approval()` pauses the graph with LangGraph's `interrupt` and records the request; `respond()` records the person's decision and returns the value to resume with.

```python
from langgraph.types import Command
from kizari.integrations.langgraph import KizariCallbackHandler, ask_approval, respond

def approval_gate(state):  # a node in your graph
    # ToolNode runs every call on the message, so ask about every one before routing there.
    calls = state["messages"][-1].tool_calls
    answers = [ask_approval(c["name"], {"input": c["args"]}, request_id=c["id"]) for c in calls]
    return Command(goto="tools" if all(a["approved"] for a in answers) else "refused")

with kizari.run(trigger="ticket 4411"):
    config = {"configurable": {"thread_id": "4411"}, "callbacks": [KizariCallbackHandler()]}
    result = graph.invoke({"messages": [("user", "Close account ACC-1")]}, config)
    while result.get("__interrupt__"):
        item = result["__interrupt__"][0]
        approved = ask_operator(item.value)  # your own review step; returns True or False
        answer = respond(item, approved=approved, approver="human:ops@example.com")
        result = graph.invoke(Command(resume={item.id: answer}), config)
```

The gate asks one question per tool call and sends the message to the tools only when every call is approved. A gate that asks about the first call only would let the others run unreviewed.

**OpenTelemetry GenAI spans** (`pip install 'kizari[otel]'`). For any library that already emits spans in the OpenTelemetry GenAI semantic conventions. A span processor records model, tool, retrieval and memory spans as they end, with the same mapping as `kizari import otel`. Other spans are left alone.

```python
from opentelemetry.sdk.trace import TracerProvider
from kizari.integrations.otel import KizariSpanProcessor

provider = TracerProvider()
provider.add_span_processor(KizariSpanProcessor())  # directly, next to your exporter's processor
with kizari.run(trigger="ticket 4411"):
    agent.handle(ticket)
```

## Limits to know

* These events are the agent runtime's own account: what it attempted, what its tools returned and what the approval callback decided. They are not independent evidence that the action happened; that comes from an export of the system of record (see [Reconciliation](../guides/reconcile.md)).
* `approver` must say who decides. A policy callback is `policy:<name>`; use `human:<id>` only when a person actually answered.
* The OpenAI Agents SDK fills in a function span during the call, so spans are recorded when they end, with their own start and end times. A span that ends with neither output nor error (a call paused for approval, a tool that returned None, or any call with `trace_include_sensitive_data` off) is recorded as tool.call alone. A call rejected on resume opens no span, so its rejection appears only as the approval.decision written by `reject()`.
* Tool arguments that arrive as JSON text are parsed without changing a number: a decimal the recorder would write differently (`0.10000000000000001`, `1e400`) is kept as `{"$number": "<original text>"}`. The structure stays, so redaction still applies to every field. Only the SDK's exact rejection marker counts as a rejection; a tool's own error never does.
* `record_mcp(..., run=run)` keeps that run's recorder rules after the run ends: a fail-closed call on an ended run is refused, because it could not be recorded.
* Use either `kizari.wrap` on the model client or the processor's model events (`models=False` turns them off), not both, or each model call is recorded twice.
* Claude Agent SDK hooks run on the SDK's own tasks. If the client is created outside `kizari.run()`, pass `KizariHooks(run=run)`.
* LangGraph runs a node again from its first line when the graph resumes after an interrupt. A tool that already ran in that node runs again, and each execution is recorded as its own `tool.call` and `tool.result`. A tool that pauses at an interrupt gets a `tool.result` with `interrupted: true` and no result or error.
* LangGraph approvals are matched by LangGraph's interrupt id, so the same question asked again later is a new request. `respond()` records a decision for any interrupt. When the request is not in this run (asked in an earlier process, or raised with a plain `interrupt`), the decision carries a request built from the interrupt itself, marked `source: langgraph.respond`; when a recorded request with that id has a different value, both are flagged `association: "mismatch"`. A graph resumed without `respond()` leaves the request with no decision. Prebuilt human-in-the-loop middleware raises its own interrupts: record its decisions with `respond(..., resume=<the value it expects>)`.
* On Python 3.10, LangChain does not pass callbacks into calls made inside an async node unless the node hands its `config` on (`await model.ainvoke(messages, config)`). Without that the model call is not recorded there; from Python 3.11 it is.
* LangChain messages carry the provider's raw copy of tool arguments as JSON text. The LangGraph handler parses that text before recording, so field redaction covers it like the parsed `tool_calls`. LangChain also turns a dict or list a tool returns into JSON text; that text is parsed in the `tool.result` (marked `result_from_json_text: true`) and in message history, so redaction covers it too. Only the recorded copy changes. A `ToolMessage` with `status="error"` and plain text is recorded with that text in `error`; structured error content goes whole into `error_content` and `error` is a fixed description, so no field is copied past the redactor. A tool that takes one string is recorded with that string, never parsed.
* A LangGraph `tool.call` names the `model.response` that asked for it (`model_response_event`) only when exactly one recorded response from the same graph thread has a tool call with the same id, tool and arguments. The field is absent when none does, and `model_response_candidates` lists them when several do.
* The OpenTelemetry processor records only what a span says. Message content is opt in for most instrumentations: a model span without messages, a tool span without arguments and a tool span that ended without a result attribute are recorded with `content_captured: false`. A span the sampler dropped is never seen, and attribute limits on the tracer provider can shorten values first. A span marked as failed is recorded as an error even when it carries no message, also on retrieval and memory events, so a failed search or a failed memory write never reads as one that worked. The request and the response of a model call each say for themselves whether their content was captured.
* The OpenTelemetry processor reads the current run when a span ends, so add it to the tracer provider itself, never behind a batching exporter. Outside any run, a trace that has agent events gets a run of its own, from its first such span until its local root span ends (`run_per_trace=False` turns this off); with several local roots in one trace the run ends with the last, and a span that ends after that is not recorded. `run.start` and `run.end` are not redacted, so such a run puts no span text there: each root span's name and status message go into an `x.otel.root` event, which is redacted like any other, and `run.end` only says whether a root failed. `force_flush()` and `shutdown()` wait for the recorders the processor wrote to and return or log a flush that did not finish; they never shut a recorder down. Events are written at span end, so a tool span that contains other spans comes after them; `otel.span_id` and `otel.parent_span_id` keep the nesting.
* OpenTelemetry carries messages, tool arguments and results as JSON text. The processor parses object and array text wherever it sits, also inside a message, in model parameters and in error text, so field redaction applies to it. Where the schema wants text (a retrieval query, a memory key, a document's content, an error), structured JSON goes whole under `<field>_structured` and the text field is left empty or holds a fixed description. Use one source per call: when a framework integration above already records the same tools or models, the same call would be recorded twice (`models=False` turns the model events off).

## Which one to use

| Your agent uses | Use |
| --- | --- |
| The OpenAI or Anthropic client directly | `kizari.wrap(client)` and `@kizari.record_tool`, see [Recorder](recorder.md) |
| Tools served over MCP | `record_mcp(session)` |
| OpenAI Agents SDK | `KizariTracingProcessor` |
| Claude Agent SDK | `KizariHooks` |
| LangGraph or LangChain | `KizariCallbackHandler` |
| Something that already emits OpenTelemetry GenAI spans | `KizariSpanProcessor` |
| Something else | `run.record(...)` directly, see [Recorder](recorder.md) |
