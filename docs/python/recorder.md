# Python recorder

`pip install kizari`. Python 3.10 or later. The package depends on `cryptography` and `rfc3161-client` and nothing else.

## Setting up

```python
import kizari
from kizari.keyd import load_key_file

kizari.init(
    "support-agent",                       # agent_id
    agent_version="0.1.0",
    signer=load_key_file("agent.key"),
    sink=kizari.FileSink("runs"),
    redactor=kizari.Redactor(patterns=["email", "card"]),
)
```

`kizari.init` creates the process-wide recorder that the wrappers and decorators use. Calling it again shuts the previous recorder down and replaces it.

| Option | Default | Meaning |
| --- | --- | --- |
| `agent_id` | required | Stable name of the agent. The actor on its events is `agent:<agent_id>@<agent_version>` |
| `agent_version` | `"0"` | Version of the agent code or configuration |
| `signer` | none | A `LocalSigner` (from `load_key_file`) or a `SocketSigner`. Without one, events are unsigned |
| `sink` | `MemorySink()` | Where events go: `FileSink(dir)`, `HttpSink()`, `MemorySink()`, or any object with `write(events, blobs)` |
| `redactor` | none | A `kizari.Redactor`. See [Redaction](../guides/redaction.md) |
| `fail_closed_tools` | empty | Names of tools that must not run while capture is down |
| `environment` | none | Where the agent runs, such as `production` or `staging` |
| `instance` | none | The pod, session or deployment. Use this instead of putting it in `agent_id` |
| `groups` | none | Labels of the [agent groups](../guides/agents.md#groups) the agent belongs to |
| `customer_salt` | `KIZARI_CUSTOMER_SALT` | Hash end customer ids with this salt before they are recorded. See [End customers](../guides/end-customers.md#hashing-ids) |
| `spill_dir` | none | Directory for batches the sink could not take after retries |
| `max_queue` | 10,000 | Events waiting before the recorder starts dropping and writes a `gap` |
| `batch_size` | 200 | Events per write to the sink |
| `flush_interval` | 0.5 | Seconds between background flushes |
| `max_retries` | 3 | Sink retries before spilling |

## Runs

```python
with kizari.run(trigger="support_ticket", subject="ticket:8812") as run:
    run.snapshot_config(system_prompt=SYSTEM, model=MODEL, permissions=["orders:read"])
    ...
print(run.run_id)
```

- `trigger` says what started the run, `subject` what it is about. Extra keyword arguments go into the `run.start` payload. Pass `run_id=` to choose the id yourself. Pass `customer=` to label the end customer the run served (see [End customers](../guides/end-customers.md)).
- The run ends as `completed`, or as `error` with the exception text if the block raises. The exception is re-raised.
- `kizari.current_run()` returns the run for the current context, or `None`.
- Outside a run, every wrapper and decorator passes calls straight through.

## What is captured

| Call | Events |
| --- | --- |
| `client.chat.completions.create`, `client.responses.create` (OpenAI), `client.messages.create` (Anthropic) on a client passed through `kizari.wrap`; sync, async and `stream=True` | `model.request`, `model.response` (or the error) |
| Functions decorated with `@kizari.record_tool` (sync or async) | `tool.call`, `tool.result` (or the error) |
| `kizari.record_retrieval(query, documents, source="retriever")` | `retrieval.result` |
| `kizari.record_approval(action, details, decision, approver, reason="", request_id=None)` | `approval.request` and `approval.decision` |
| `kizari.record_grant(grant, source="")` | `authority.grant` (the grant is checked first) |
| `with kizari.use_grant(grant_id, object=..., amount=..., currency=..., payee=...):` | `authority.use` after each `tool.call` inside the block |
| `kizari.record_use(call_id, grant_id, **facts)` | `authority.use` for a call recorded elsewhere |
| `kizari.record_revoke(grant_id, reason="", source="")` | `authority.revoke` |
| `kizari.record_memory(op, key, value=None, store="default")` with `op` `"read"` or `"write"` | `memory.read` or `memory.write` |
| `kizari.now()`, `kizari.uuid4()`, `kizari.random()`, `kizari.randint()`; or `kizari.capture_nondeterminism()` to patch `uuid.uuid4` and `random` | `nondeterminism` |
| `run.snapshot_config(...)` | `config.snapshot` |
| `run.record(event_type, payload, actor=None, parent_id=None)` | Any event, including `x.<name>` extensions |

## Model calls

```python
import anthropic

client = kizari.wrap(anthropic.Anthropic())   # OpenAI clients work the same way

with kizari.run(trigger="support_ticket", subject="ticket:8812") as run:
    run.snapshot_config(system_prompt=SYSTEM, model="claude-haiku-5-5", permissions=["orders:read"])
    reply = client.messages.create(
        model="claude-haiku-5-5", max_tokens=500, system=SYSTEM,
        messages=[{"role": "user", "content": "Where is order A1042?"}],
    )
```

Not covered yet: Bedrock and Gemini wrappers, gateway mode, an MCP server-side proxy, and the OpenAI and Anthropic `.stream()` helper methods and `with_raw_response` (use `create(stream=True)`). For anything not covered, record the pair yourself with `run.record("model.request", ...)` and `run.record("model.response", ..., parent_id=request_event_id)`.

## Tools

```python
@kizari.record_tool
def lookup_order(order_id: str) -> dict:
    return {"order_id": order_id, "delivered_days_ago": 47}

@kizari.record_tool(name="refunds.issue", fail_closed=True)
async def issue_refund(order_id: str, amount_usd: float) -> dict:
    ...
```

Arguments are recorded by parameter name. A raised exception is recorded in `tool.result` and re-raised.

`fail_closed=True`, or listing the tool in `fail_closed_tools` on `init`, makes the tool raise `kizari.RecorderUnavailable` while capture is down.

## Approvals

```python
kizari.record_approval(
    action="issue_refund",
    details={"order_id": "A1042", "amount_usd": 180},
    decision="approved",
    approver="human:ops@example.com",
    reason="Within goodwill policy",
    request_id="apr_7731",
)
```

`decision` must be `"approved"` or `"rejected"`. `approver` should be `human:<id>` when a person answered and `policy:<name>` for an automated rule. An approver without a prefix is recorded as `human:<approver>`.

## Declaring the agent

```python
recorder.declare(tools=my_tools, framework="langgraph")
```

Optional. It sends a small signed statement of this recorder's agent id, version, framework and tool names through the sink, so hosted Kizari can list the agent before it has recorded a run. It holds no run data, never raises, and is delivered apart from the events, so it cannot hold them up. See [Agent inventory](../guides/agents.md).

## Sinks

| Sink | Use |
| --- | --- |
| `kizari.FileSink("runs")` | Writes `runs/<run_id>/events.jsonl` and `blobs/`. Verify with `kizari verify`, upload later with `kizari push` |
| `kizari.HttpSink()` | Sends batches to hosted Kizari. With no arguments it uses the login saved by `kizari login`, or `KIZARI_API_KEY` and `KIZARI_INGEST_URL` from the environment, which take precedence. `HttpSink(url, api_key, timeout=10.0)` sets them directly |
| `kizari.MemorySink()` | Keeps events in memory (`sink.runs[run_id]`, `sink.blobs`). For tests |

A custom sink is any object with a method `write(events: list[dict], blobs: Mapping[str, bytes]) -> None`. Raise an exception to make the recorder retry.

## Health, flushing and completeness

```python
rec = kizari.get_recorder()
rec.flush()            # wait for queued events to be written; returns False on timeout
rec.healthy            # False while the sink is failing or the queue is full
rec.stats              # recorded, dropped, uploaded, upload_failures, spilled, sign_failures, last_error
rec.completeness()     # which event types this agent has produced and which are missing
rec.shutdown()
```

The recorder flushes at interpreter exit. Flush yourself in short-lived processes.

## Lower-level API

For tools that build or check records without the recorder: `kizari.RunWriter`, `kizari.verify_run`, `kizari.canonical_bytes`, `kizari.event_hash`, `kizari.genesis_hash`, `kizari.LocalSigner`, `kizari.PublicKey`, and the modules `kizari.bundle`, `kizari.anchor`, `kizari.authority`, `kizari.outcomes`, `kizari.harm` and `kizari.importers`. The package is typed (`py.typed`), so your editor shows the signatures.
