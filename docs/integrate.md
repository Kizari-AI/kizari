# Integration guide

This page is a checklist for adding Kizari to an agent that already exists. It is written so that a developer, or an AI coding assistant working in your repository, can follow it from top to bottom. Each step says what to do, how to check it worked, and what not to do.

The examples are Python. The TypeScript equivalents are on the [TypeScript recorder](typescript/recorder.md) page, and the steps are the same.

## Before you start: decide four things

| Decision | Options | Default to pick if unsure |
| --- | --- | --- |
| What is one run? | One user request, one ticket, one job, one conversation turn | The smallest unit someone could later dispute: one ticket or one request |
| Where do records go? | Files on disk (`FileSink`), hosted Kizari (`HttpSink`), or files first and `kizari push` later | `FileSink` while you integrate, then `HttpSink` |
| Who holds the signing key? | The agent process (`load_key_file`), or a sidecar the agent cannot read (`SocketSigner`) | Key file in development, sidecar in production |
| What must never leave the process? | Field names and patterns to redact | The default fields plus `email` and `card` patterns |

## Step 1. Install

```bash
pip install kizari            # add the extra for your framework, for example 'kizari[langgraph]'
```

Extras: `mcp`, `openai-agents`, `claude-agent-sdk`, `langgraph`, `otel`. Add `kizari` to your dependency file with a version floor of `0.4.0`. [Configuration](reference/configuration.md#versions-and-compatibility) lists what each release adds.

## Step 2. Create a signing key

```bash
kizari keygen agent.key > agent.pub
```

- `agent.key` is secret. Add `*.key` to `.gitignore`. In deployment, supply it as a secret file, never as a committed file.
- `agent.pub` is public. Commit it or publish it, so reviewers can check signatures against a key you announced in advance.
- Use a different key for each environment (development, staging, production).

See [Signing keys](guides/keys.md) for the sidecar setup.

## Step 3. Initialise the recorder once, at process start

Put this where the application starts, before any agent code runs. Call it once per process.

```python
import os
import kizari
from kizari.keyd import load_key_file

recorder = kizari.init(
    "refund-agent",                                  # a stable id for this agent
    agent_version=os.environ.get("APP_VERSION", "dev"),
    signer=load_key_file(os.environ["KIZARI_KEY_FILE"]),
    sink=kizari.FileSink("runs"),
    redactor=kizari.Redactor(patterns=["email", "card"]),
    fail_closed_tools={"issue_refund"},              # see step 7
)
```

Keep the agent id the same for every run of the same agent. If you run it in several places, add `environment="production"`, `instance=os.environ.get("POD_NAME")` or `groups=["refunds"]` to `init` instead of putting them in the id, because policies and the Agents page go by the id. See [One agent, many runs](guides/agents.md#one-agent-many-runs-keep-the-id-stable).

Do not call `kizari.init` inside a request handler. A second call shuts the first recorder down and replaces it.

Optionally, declare the agent right after `init`, with the names of the tools it is configured with:

```python
recorder.declare(tools=["lookup_order", "issue_refund"], framework="langgraph")
```

This sends only the agent id, version, framework and tool names, signed with the same key, through the same sink. On hosted Kizari the agent then appears on the Agents page and in the policy form before it records a run. It never raises and never delays an event. See [Agent inventory](guides/agents.md).

## Step 4. Open a run around each unit of work

```python
def handle_ticket(ticket):
    with kizari.run(trigger="support_ticket", subject=f"ticket:{ticket.id}") as run:
        run.snapshot_config(
            system_prompt=SYSTEM_PROMPT, model=MODEL,
            tools=[t.__name__ for t in TOOLS], permissions=["orders:read", "refunds:write"],
        )
        return agent.handle(ticket)
```

- Everything recorded inside the `with` block belongs to this run. Outside a run, the wrappers pass calls straight through and record nothing.
- `snapshot_config` records the configuration the agent ran with: prompt, model, tools, permissions, feature flags. Reviewers need it to explain a decision.
- If the block raises, the run ends with outcome `error` and the exception is re-raised. Kizari never swallows your errors.
- If the agent serves your customers, label the run with the one it served: `kizari.run(..., customer="acct_acme")`. Use an id that does not identify a person, never an email address. See [End customers](guides/end-customers.md).
- Store `run.run_id` next to your own records (the ticket, the order, the job row), so you can find the run when someone disputes the action.

## Step 5. Record model calls

If you call OpenAI or Anthropic through their Python clients, wrap the client once:

```python
client = kizari.wrap(anthropic.Anthropic())   # or openai.OpenAI()
```

Use `client` exactly as before. `messages.create`, `chat.completions.create` and `responses.create` are recorded as `model.request` and `model.response`, in sync, async and `stream=True` forms.

If you use a framework, use its integration instead ([Agent frameworks](python/frameworks.md)). Use one source per call. If both the wrapped client and a framework integration record model calls, each call is recorded twice; the integrations take `models=False` for that case.

Not covered yet: Bedrock and Gemini wrappers, and the `.stream()` helper methods and `with_raw_response` of the OpenAI and Anthropic clients. For those, record the call yourself:

```python
req = run.record("model.request", {"provider": "bedrock", "model": MODEL, "messages": messages})
run.record("model.response", {"provider": "bedrock", "model": MODEL, "response": response}, parent_id=req)
```

## Step 6. Record tool calls

Decorate every function the agent can call as a tool:

```python
@kizari.record_tool
def issue_refund(order_id: str, amount_usd: float, approval_id: str | None = None) -> dict:
    ...
```

Each call becomes `tool.call` (name and arguments) and `tool.result` (return value or error, with latency). Async functions work the same way. `@kizari.record_tool(name="refunds.issue")` sets the recorded name.

Decorate the function that performs the action, not a wrapper far above it. The arguments recorded should be the ones that reach the system you act on.

## Step 7. Make high-risk tools fail closed

By default the recorder fails open: if capture is down, the agent keeps working and the record shows a `gap`. For actions you would not want to happen unrecorded (payments, deletions, account changes), choose fail closed:

```python
@kizari.record_tool(fail_closed=True)
def issue_refund(...): ...
```

or list them in `fail_closed_tools` on `init`. While capture is down, those tools raise `kizari.RecorderUnavailable` instead of running. Catch it where you handle tool errors and tell the user the action could not be completed.

## Step 8. Record approvals, retrieval and memory

Approvals are the evidence of what was authorised. Record every one, and say who decided.

```python
kizari.record_approval(
    action="issue_refund",
    details={"order_id": "A1042", "amount_usd": 180},
    decision="approved",                 # or "rejected"
    approver="human:ops@example.com",    # a person
    reason="Within goodwill policy",
    request_id="apr_7731",
)
```

- `approver` is `human:<id>` only when a person actually answered. An automated rule is `policy:<name>`.
- Pass the approval's `request_id` to the tool that uses it and keep it in the tool's arguments. [Authority checks](guides/authority.md) link an action to the grant it cites. They never guess a link from similar amounts or times.

If the agent acts under a standing grant (a manager allows refunds up to a limit for a quarter), cite the grant around the call:

```python
with kizari.use_grant("g_refunds_q1", object="A1042", amount="180.00", currency="USD"):
    issue_refund("A1042", 180)
```

This records which grant the call relied on. It does not check or block the call. See [Standing grants](guides/authority.md#standing-grants).

Retrieval and memory, if your agent has them:

```python
kizari.record_retrieval(query, documents, source="kb")
kizari.record_memory("write", key="customer:42:notes", value=notes)
```

## Step 9. Record nondeterminism the agent depends on

If agent logic reads the clock, random numbers or new ids, read them through Kizari so a replay can reproduce the run:

```python
order_ref = kizari.uuid4()
started = kizari.now()
```

Or call `kizari.capture_nondeterminism()` once to patch `uuid.uuid4` and `random` for code inside a run.

## Step 10. Flush on shutdown

The recorder writes on a background thread and flushes at interpreter exit. In short-lived processes (serverless functions, scripts, workers that are killed), flush before you return:

```python
kizari.get_recorder().flush()
```

## Step 11. Verify in development and in CI

After a test run of the agent:

```bash
kizari verify runs/<run_id> --key "$(cat agent.pub)"
```

Add a check to your test suite that runs the agent once against stubs and asserts the run verifies and has the events you expect:

```python
import kizari
from kizari import MemorySink, verify_run

def test_refund_run_is_recorded(agent_key):
    sink = MemorySink()
    kizari.init("refund-agent", signer=agent_key, sink=sink)
    run_id = handle_ticket(make_ticket())
    kizari.get_recorder().flush()
    events = sink.runs[run_id]
    types = [e["type"] for e in events]
    assert types[0] == "run.start" and types[-1] == "run.end"
    assert "tool.call" in types and "approval.decision" in types
    result = verify_run(events, keys=[agent_key.public_key], payloads=sink.blobs)
    assert result.ok, result.issues
```

Also check `kizari.get_recorder().completeness()`. It lists which event types this agent has produced and which are missing.

## Step 12. Send runs to hosted Kizari (optional)

Create an organisation at [app.kizari.us](https://app.kizari.us), register `agent.pub` under Settings, Signing keys, and create an API key under Settings, API keys. In the agent's environment set:

```bash
KIZARI_API_KEY=<the key>
KIZARI_INGEST_URL=https://api.kizari.us
```

and change the sink:

```python
sink=kizari.HttpSink(),          # reads KIZARI_API_KEY and KIZARI_INGEST_URL
spill_dir="/var/lib/kizari/spill",
```

`spill_dir` is where batches go if the network is down after the retries. Upload them later with `kizari push`. Details are on [Sending runs](hosted/sending-runs.md).

Hosted Kizari rejects signed events from a key that is not registered to the organisation. Register the public key before the first run.

## Production checklist

- [ ] `kizari.init` runs once per process, before agent code.
- [ ] Every unit of work is inside `kizari.run(...)`, and the run id is stored with your own record of the work.
- [ ] `snapshot_config` records prompt, model, tools and permissions.
- [ ] The agent id is the same in every process. Session, pod and environment go in `instance` and `environment`.
- [ ] Runs that serve a customer carry a `customer` label that does not identify a person.
- [ ] Optional: the recorder declares the agent and its tool names once at start.
- [ ] Every model call is recorded once (wrapped client or framework integration, not both).
- [ ] Every tool that acts on another system is decorated with `@kizari.record_tool`.
- [ ] High-risk tools are fail closed and the agent handles `RecorderUnavailable`.
- [ ] Every approval is recorded with an honest `approver` and a `request_id` the action cites.
- [ ] Redaction covers the fields and patterns your policies require, and a test proves a known secret does not appear in recorded payloads.
- [ ] The signing key is a secret, is different in each environment, and in production is held by the `kizari keyd` sidecar.
- [ ] The public key is published where reviewers can find it, and registered in the Workbench if you use hosted Kizari.
- [ ] Short-lived processes call `flush()` before they exit.
- [ ] A test verifies a recorded run with `verify_run` or `kizari verify`.

## What the record is, and is not

These events are the agent's own account: what it attempted, what its tools returned and what the approval step decided. They are not independent evidence that the action took effect in the other system. That comes from comparing the record with an export from the system of record. See [Reconciliation](guides/reconcile.md).

## Common mistakes

| Mistake | Effect | Fix |
| --- | --- | --- |
| Calling tools or the model outside `kizari.run()` | Nothing is recorded | Open the run at the entry point of the unit of work |
| Recording model calls through two sources | Every call appears twice | Keep one, or pass `models=False` to the integration |
| Labelling an automated rule as `human:` | The record claims a person approved something | Use `policy:<name>` |
| One run for a whole long-lived process | Runs that cannot be reviewed or disputed one at a time | One run per ticket, request or job |
| A session, pod or customer id inside `agent_id` | One agent shows as many, and policies that name it miss runs | Keep the id stable; use `instance`, `environment` and `customer` |
| Committing `agent.key` | Anyone can sign as the agent | Rotate the key, register the new public key, revoke the old one |
| Forgetting `flush()` in serverless handlers | Runs without `run.end`, or missing entirely | Flush before returning |
| Sending to hosted Kizari before registering the public key | Events rejected with `unknown_key` | Register the key under Settings, Signing keys, or use `kizari login --signing-key agent.pub` |
