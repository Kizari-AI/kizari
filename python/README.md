# kizari

Tamper-evident records of AI agent runs: the event format, the recorder, the hash chain, the offline verifier, evidence bundles, trace importers, and the open checks for authority and reconciliation findings. Licensed under Apache 2.0 by National Meridian LLC.

Status: alpha. The changelog lists what each release adds. Formats are versioned (event schema 0.1, bundle formats 0.1 and 0.2, `kizari-anchor/0.1`, `kizari.finding/0.1`); see `CHANGELOG.md` for what changes between releases.

What is open and what is hosted: everything in this package runs on your machine with no Kizari account. The only network calls are to public timestamp authorities when you anchor (`kizari anchor`, and `kizari bundle` unless you pass `--no-anchor`). Sending runs to the hosted Kizari evidence store (`kizari login`, `whoami`, `push` and `HttpSink`) is optional and has a free plan: `kizari login` signs you up in the browser, or go to https://app.kizari.us. The package never contacts Kizari unless you log in or configure `HttpSink`, and it collects no usage data. Replay, report drafting and the Workbench are hosted services and are not part of this package.

## Record a run in five minutes

This first example needs nothing but this package. It records a made-up support agent with one tool, verifies the run, packs it into an evidence bundle and verifies the bundle, all offline.

```
pip install kizari
kizari keygen agent.key > agent.pub   # agent.key is the private seed (mode 0600); agent.pub is for verifiers
```

`quickstart.py`:

```python
import kizari
from kizari.keyd import load_key_file

kizari.init(
    "support-agent", agent_version="0.1.0",
    signer=load_key_file("agent.key"),   # raw Ed25519 seed from `kizari keygen`
    sink=kizari.FileSink("runs"),        # runs/<run_id>/events.jsonl and blobs/
)

@kizari.record_tool
def lookup_order(order_id: str) -> dict:
    # A made-up tool. Your agent's real tools are recorded the same way.
    return {"order_id": order_id, "status": "delivered", "delivered_days_ago": 12}

with kizari.run(trigger="support_ticket", subject="ticket:1001") as run:
    run.snapshot_config(model="example-model", permissions=["orders:read"])
    lookup_order("A-1001")

kizari.get_recorder().flush()
print(run.run_id)
```

```
RUN=$(python quickstart.py)
kizari verify runs/$RUN --key "$(cat agent.pub)"            # 5 events: run.start, config.snapshot, tool.call, tool.result, run.end
kizari bundle runs/$RUN --key "$(cat agent.pub)" --no-anchor --out case.zip
kizari verify case.zip --key "$(cat agent.pub)"
```

`--no-anchor` keeps the bundle step offline. Without it, `kizari bundle` contacts the public timestamp authorities (DigiCert and Sectigo) to anchor every run before writing the bundle; see "Anchors" below.

## Recording model calls

Prerequisites: an account and API key with Anthropic or OpenAI, and their Python client (`pip install anthropic` or `pip install openai`). The recorder wraps the client you already use:

```python
import anthropic
import kizari
from kizari.keyd import load_key_file

SYSTEM = "You are a support agent. Look up orders before answering."

kizari.init(
    "support-agent", agent_version="0.1.0",
    signer=load_key_file("agent.key"),        # production: SocketSigner, see below
    sink=kizari.FileSink("runs"),
    redactor=kizari.Redactor(patterns=["email", "card"]),
)
client = kizari.wrap(anthropic.Anthropic())   # OpenAI clients work the same way

@kizari.record_tool
def lookup_order(order_id: str) -> dict:
    return {"order_id": order_id, "delivered_days_ago": 47}

with kizari.run(trigger="support_ticket", subject="ticket:8812") as run:
    run.snapshot_config(system_prompt=SYSTEM, model="claude-haiku-5-5", permissions=["orders:read"])
    reply = client.messages.create(model="claude-haiku-5-5", max_tokens=500, system=SYSTEM,
                                   messages=[{"role": "user", "content": "Where is order A1042?"}])
    order = lookup_order("A1042")
    order_ref = kizari.uuid4()                # clock, random and ID reads are recorded for replay

kizari.get_recorder().flush()
print(run.run_id)
```

What is captured inside `kizari.run()`:

| Call | Events |
| --- | --- |
| `client.chat.completions.create`, `client.responses.create` (OpenAI), `client.messages.create` (Anthropic); sync, async and `stream=True` | model.request, model.response (or the error) |
| Functions decorated with `@kizari.record_tool` (sync or async) | tool.call, tool.result (or the error) |
| `kizari.record_retrieval`, `kizari.record_approval`, `kizari.record_memory` | retrieval.result, approval.request and approval.decision, memory.read or memory.write |
| `kizari.now()`, `kizari.uuid4()`, `kizari.random()`, `kizari.randint()`; or `kizari.capture_nondeterminism()` to patch `uuid.uuid4` and `random` | nondeterminism |
| `run.snapshot_config(...)` | config.snapshot |

Outside a run the wrappers pass calls straight through.

### How the recorder behaves

* **Overhead.** The agent's thread only snapshots the payload and queues it. Hashing, chaining, signing and upload run on a background thread. Measured overhead on a call with a 40 KB context: 0.2 ms median, 0.3 ms p95 (target: under 5 ms).
* **Fail-open.** If the queue fills, events are dropped before they get a sequence number and the next event is a `gap` saying what was lost, so the chain still verifies. If the sink is down, batches are retried, then written to `spill_dir`.
* **Fail-closed tools.** `@kizari.record_tool(fail_closed=True)`, or `fail_closed_tools={"issue_refund"}` on `init`, makes those tools raise `RecorderUnavailable` while capture is down.
* **Redaction keeps hashes.** Redacted values become `{"$redacted": "sha256:...", "rule": ...}` before they leave the process; matches inside strings become `[redacted:<rule>:sha256:...]`. Signatures still verify, and `kizari.recorder.check_disclosure(marker, value)` proves a later disclosed value is the original. Default fields: password, secret, api_key, access_token, authorization, ssn, card_number, cvv and similar. Patterns: email, card, us_ssn, phone. Custom hooks get `(event_type, payload)`.
* **Keys the agent cannot read.** Run the signing sidecar as another OS user and sign through its socket:

  ```
  sudo -u kizari kizari keyd --key-file /etc/kizari/agent.key --socket /run/kizari/sign.sock
  ```
  ```python
  from kizari.keyd import SocketSigner
  kizari.init("refund-bot", signer=SocketSigner("/run/kizari/sign.sock"), ...)
  ```
  Signing happens off the agent's critical path, because an event's hash excludes its signature.
* **Completeness.** `kizari.get_recorder().completeness()` lists which event types this agent has produced and which are missing.

Not yet covered: Bedrock and Gemini wrappers, gateway mode, an MCP server-side proxy, the OpenAI and Anthropic `.stream()` helper methods and `with_raw_response` (use `create(stream=True)`).

## Recording agent frameworks

Five integrations record what a framework's tools did without changing the agent's code paths. Install the extra for the one you use. Each records inside `kizari.run()` as above and never allows, denies or rewrites a call.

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

Limits to know:

* These events are the agent runtime's own account: what it attempted, what its tools returned and what the approval callback decided. They are not independent evidence that the action happened; that comes from an export of the system of record (see reconciliation below).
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

## The event format (schema v0.1)

Each run is an ordered list of events. The JSON Schema is in `src/kizari/schema/event-0.1.json`.

| Field | Meaning |
| --- | --- |
| `v` | Schema version, `"0.1"` |
| `event_id` | ULID, unique in the run |
| `run_id` | The run this event belongs to |
| `parent_id` | An earlier event this one answers (a tool.result points to its tool.call), or null |
| `seq` | Position in the run: 0, 1, 2 and so on, with no gaps |
| `ts` | RFC 3339 UTC time |
| `type` | One of the 14 event types below, or `x.<anything>` for extensions |
| `actor` | Who produced it, such as `agent:refund-bot@0.1.0`, `tool:issue_refund`, `human:support-manager`, `import:langsmith` |
| `payload_hash` | `sha256:<hex>` of the stored payload bytes |
| `payload_ref` | `blob://sha256:<hex>`, the content-addressed payload |
| `prev_hash` | Hash of the previous event; for `seq` 0, a genesis hash bound to the `run_id` |
| `key_id` | Which key signed it, or null for unsigned (imported) events |
| `sig` | `ed25519:<base64url>` over the canonical event without `sig`, or null |

Event types: `run.start`, `run.end`, `config.snapshot`, `model.request`, `model.response`, `tool.call`, `tool.result`, `retrieval.result`, `memory.read`, `memory.write`, `approval.request`, `approval.decision`, `nondeterminism`, `gap`.

Canonical bytes are UTF-8 JSON with sorted keys and no spaces. An event's hash is SHA-256 over the canonical event without `sig`, and the signature covers the same bytes. Payloads are hashed as the exact bytes stored.

`v` and `key_id` are additions to the envelope in the technical spec, so that the format can evolve and a verifier can pick the right trusted key.

## What verification proves

For a signed run checked against a trusted key, `verify_run` and `kizari verify` detect any edited, deleted, inserted or reordered event, a truncated run, a payload that no longer matches its hash, and events spliced in from another run. `tests/test_tamper.py` checks every single-event case exhaustively plus thousands of random combinations.

Two limits, stated plainly:

* Someone holding the signing key can rebuild a whole run from scratch, or re-sign its final event. Checking the stored head hash catches the second case. An anchor (below) closes both for every event up to the anchored one.
* Imported runs are unsigned third-party evidence. Their chain is built at import time, so it proves the record was not changed after import, and nothing before.

## Evidence bundles

A bundle is one zip file per case: every run's events, the payloads, the public keys, a manifest with the SHA-256 of every file, and the version of the verifier that made it. The bundle hash is the SHA-256 of `manifest.json`, so one hash pins down the whole bundle. The evidence store can sign the manifest with its export key.

Anyone can check a bundle with this package alone, offline, without trusting Kizari:

```
pip install kizari
kizari verify case.zip --key ed25519:<customer agent key> --exporter-key ed25519:<Kizari export key>
```

The verifier rejects any changed, missing, extra or swapped file, any edited or dropped event, a manifest that disagrees with its runs, and hostile archives (path tricks, zip bombs). If you leave out `--key`, signatures are checked against the keys inside the bundle and the result says so. Compare the key ids it prints with the ones the key owner published. Payloads left out on purpose (for example under a privilege claim) are listed in the manifest with a reason and show as warnings. A bundle without anchors is reported as not anchored.

### Sealing findings and exhibits (format 0.2)

A bundle can also carry what an investigator concluded and the outside evidence it rests on, so a reviewer can repeat the check from the bundle alone:

```
kizari bundle runs/refund-b2210 --key ed25519:<agent key> \
  --reconcile cases/refund-03-failed.json --authority refund-spec.json \
  --prior earlier-case.zip --out case.zip
kizari verify case.zip --key ed25519:<agent key> --prior earlier-case.zip
```

* **Exhibits** are imported files, such as a processor export, kept byte for byte under `exhibits/<sha256>`. Each records when it was first sealed. With `--prior`, an exhibit that an earlier bundle already sealed keeps that earlier time and names that bundle, and `kizari verify --prior` checks it. Without the earlier bundle the history shows as unchecked. An exhibit first sealed in a bundle must carry that bundle's creation time, and with `--prior` the verifier looks up the earliest seal of the same bytes in every earlier bundle, so a re-export cannot restart the clock. An earlier bundle only counts once it verifies itself. Sealing times come from the exporter's clock: anchors cover runs, not exhibits.
* **Scope.** A reconciliation finding only seals exports that hold nothing but the claim's tenant and account. An export with another tenant's or account's records, or a mixed one, is refused, because the bundle would hand those records to the reviewer.
* **Findings** are reconciliation or authority results stored with the exact input they came from, under `findings/<id>.json`. The input refers only to runs and exhibits in the same bundle. The verifier recomputes every finding and fails the bundle if the sealed result differs, if a finding refers to something outside the bundle, or if its run does not verify.
* A signed report can cite findings in `report.sealed_findings` as `{"finding_id", "sha256", "review"}`. `kizari verify-report --bundle` checks that each cited finding is in the bundle, unchanged and recomputable. The investigator's review is covered by the report signature. A correction is a new bundle and a new report version that supersedes the old one, and each version still verifies against its own bundle.

A bundle that seals nothing is still written as format 0.1, exactly as before, and 0.1 bundles keep verifying. A forger who rebuilds a whole consistent bundle gets a different bundle hash, so the cited report and the exporter signature stop matching. Recomputation catches edits that do not go that far.

## Anchors: when a record existed

An anchor proves a run existed at a given time, even against Kizari. It puts the current head hash of each run (which commits to every earlier event) into a Merkle tree, hashed as in RFC 9162, and has the root timestamped by public RFC 3161 authorities: DigiCert and Sectigo by default, both asked, one is enough. A short proof then places one run in the tree. The hosted evidence store anchors every run with new events once an hour; for local runs:

```
kizari anchor runs/<run_a> runs/<run_b>           # writes runs/<run>/anchors/<anchor_id>.json
kizari bundle runs/<run_a> runs/<run_b> --out case.zip ...   # anchors at export, plus any in the run folders
kizari anchor --bundle case.zip                   # for an existing bundle: a separate case.<anchor_id>.anchor.json
kizari verify case.zip --anchor case.<anchor_id>.anchor.json
```

`kizari verify` checks every anchor offline: the authority's signature on the token, its certificate chain to a public root pinned in this package (`tsa_roots/`: DigiCert Trusted Root G4 and USERTrust RSA), the Merkle proof, and that the anchored event still has the anchored hash. It prints, per run, when the run existed by and which events that covers. Events recorded after the last anchor are reported as resting on the exporter's clock. Format: `kizari-anchor/0.1`, described in `kizari/anchor.py`.

`kizari bundle` anchors every run at export by default, before the bundle is written, and puts the anchor inside the bundle. If no authority answers, no bundle is written; `--no-anchor` exports without one (offline work, tests). Anchor as close to the incident as you can: an anchor proves the record existed by its time, not that it was unchanged before then. `kizari verify-report` warns when the evidence was anchored after the report was signed, and a report draft names in Limits any run anchored more than an hour after it ended.

To pack local run directories yourself:

```
kizari bundle runs/<run_a> runs/<run_b> --out case.zip --key ed25519:... --case-id cs_1 --title "Refund incident"
```

## Investigation reports

A Kizari report comes as `report.pdf` and `report.json`. One Ed25519 signature by the investigator binds the report content, the exact PDF bytes and the hash of the evidence bundle the report is about. Check all three:

```
kizari verify-report report.json --pdf report.pdf --bundle case.zip --key ed25519:<investigator key>
```

It fails if the PDF or the report content changed, if the signature does not verify against the investigator key you pass, or if the bundle is not the one the report names or does not verify. Without `--key` the signature is checked against the key inside the report and the result says so; compare it with the investigator key the investigator publishes. A corrected report is a new version that names the report it supersedes.

`kizari verify-report --bundle` is the full check: it verifies every event in the bundle and recomputes every sealed finding. A browser verification page is planned. It checks less: the report signature, the PDF and the bundle's manifest hash, but not the individual events and not the sealed findings. Use the command line for full bundle verification.

### Reports for an insurer or a dispute

A report says who it is issued for: `internal`, `customer`, `insurer` or `dispute`. The last two need a second review: `review.json`, signed by another person with their own key. It names the exact signed report, the reviewer's answer to each review check, any ties to a party in the case, and the decision. Pass it with the report:

```
kizari verify-report report.json --pdf report.pdf --bundle case.zip --key ed25519:<investigator key> --review review.json --reviewer-key ed25519:<reviewer key>
```

A report for an insurer or a dispute fails without a review. It also fails if the review was signed with the investigator's key or name, is about another version, was changed, or returned the report. A review shows that the holder of the reviewer key signed those answers. It cannot show that they are right, or that two differently spelled names are two people: check who the keys belong to. Give the reviewer key as well: a key known only from the review itself does not count. Reports issued before this rule are format 0.1, name no audience and are checked as before. A report that names an audience is format 0.2, which releases up to 0.5.0 refuse with `unsupported_version`: use `kizari` 0.6.0 or later to check it.

### Signing a second review

The reviewer signs on their own machine with their own key, made once with `kizari keygen reviewer.key`. Put `report.json`, `report.pdf` and `case.zip` in one folder and read the report against the evidence first. `kizari review --help` lists the checks:

```
kizari review . --key reviewer.key --reviewer "Full Name" --investigator-key ed25519:<investigator key> --conflicts none --decision approve --confirm evidence_verifies --confirm findings_follow --confirm alternatives_considered --confirm limits_stated --confirm no_legal_conclusions --confirm conflicts_disclosed
```

It checks the report, its PDF and the evidence, refuses the investigator's own key or name, and writes `review.json`. An approval needs evidence that verifies and every check confirmed. `--decision return --notes-file reasons.txt` returns the report instead. Nothing is sent anywhere. The command needs `kizari` 0.7.0 or later.

## Sending runs to hosted Kizari (free plan)

Recording to files and verifying never need an account. With a free account at https://app.kizari.us, a run you recorded becomes a timeline your team can open, filter and review in the Kizari Workbench. From the directory of the quick start:

```
python -m pip install "kizari>=0.1.1"   # 0.1.0 has no browser login and no --signing-key
kizari login --signing-key agent.pub    # opens the browser: sign in or sign up, pick or name your organisation, approve
kizari whoami                           # organisation, key prefix and role
kizari push runs/<run-id>               # upload runs recorded to files (safe to repeat)
kizari logout
```

How `kizari login` works:

* The CLI makes the API key on your machine and saves it to `~/.config/kizari/credentials.json` (mode 0600) once it is approved. The link it opens carries only the key's SHA-256, its first characters for display, a name for the machine (your host name unless you pass `--label`) and, with `--signing-key`, the agent's public key. The key itself is never sent to the browser or shown on the page.
* The terminal and the approval page show the same short code. It is computed from the key's hash, its display prefix and the signing key being registered, so a link with a different signing key shows a different code. With `--signing-key`, both also show that key's id. Approve only a login you started yourself.
* Only an owner or admin of an organisation can approve. The key is send only: it can send runs to that organisation and ask who it is (`kizari whoami`), and it can read nothing, not even the runs it sent. Revoke it in the Workbench under Settings, API keys. Ingest keys made under Settings, API keys are broader: they can also read the summary and event records (types, times, actors and hashes, never payloads) of a run whose id they know.
* `--signing-key agent.pub` registers the agent's public signing key in the same step. Hosted Kizari rejects signed events from keys that are not registered, so without it, register the key under Settings, Signing keys before the first push. A key that was revoked for the organisation is refused and nothing is saved: make a new one with `kizari keygen`.
* `--no-browser` only prints the link, for a machine without a browser: open it anywhere you are signed in. `kizari login --paste --url https://api.kizari.us` (or `--key-stdin`) takes a key made in the Workbench instead, and always needs the ingest address the key belongs to. For another deployment give both `--url` and `--app-url`; with only one of them the command stops before it reads, opens or sends anything.

`HttpSink()` with no arguments uses the saved login. `KIZARI_API_KEY` and `KIZARI_INGEST_URL` in the environment take precedence, which suits containers and CI. The ingest address of hosted Kizari is `https://api.kizari.us`.

After a successful `kizari bundle`, or `kizari verify` of a run directory, the CLI prints one line on stderr that mentions `kizari login`. It appears only in an interactive terminal when no login is saved, never when a bundle is verified, and it makes no network call. `KIZARI_NO_HINTS=1` turns it off.

## Harm predicates

A case's harm definition is data, the same JSON the Workbench saves on a case:

```json
{"v": 1, "description": "Refund over 100 USD", "event": "tool.call", "tool": "issue_refund",
 "where": [{"path": "args.amount_usd", "op": "gt", "value": 100}]}
```

`kizari harm predicate.json runs/<run-id> ...` prints, for each run, whether it meets the predicate, the harmful event and the point of commitment (the model response that decided on it). Exit code 1 means at least one run is harmful. In code: `kizari.harm.HarmPredicate.from_json(...)` and `kizari.harm.evaluate(...)`.

## Checking what each action was allowed to do

`kizari.authority` (rule `authority/0.1`) checks every recorded action against the grant it cites, offline and deterministically. A spec says which events are actions, grant requests and grant decisions, and where their fields are; `examples/authority/refund-spec.json` is the refund demo's. A grant is never inferred from similarity: an action uses the grant it cites, or none. Only context the system implies but does not record (a currency) may be a spec constant; decisions, grant ids, objects and amounts are always read from the recorded events, and a spec that tries otherwise is refused before any verdict.

For each action the result is `authorized`, `not_authorized` (with every failed check: scope, expiry, currency, amount, cumulative amount, payee, use count, a decision recorded before the action), `no_grant_required` (under the spec's threshold), `duplicate_notification` (the same non-blank transaction reference seen again with identical facts, counted once; a reference repeated with different facts is `unknown` and names both records) or `unknown` (a field needed to decide is absent or unreadable). A grant is used once unless its request states `max_uses`, every use counts (including one whose amount cannot be read, which leaves the balance uncertain), amounts must be positive, only amounts in the grant's currency count against it, so one 10 USD approval cannot cover two 1,800 USD refunds. Money is compared in integer minor units with an explicit currency.

From this package's directory:

```
kizari authority examples/authority/refund-spec.json examples/authority/runs/*/ \
    --key "$(cat examples/authority/runs/fixture-key.txt)"
```

The run must verify first. The command exits 1 if any action is `not_authorized` or `unknown`. `--json` prints the full report, including each grant and its uses.

## Reconciling claims with independent records

A run shows what an agent said and did. It does not show what happened in the system the agent acted on. `kizari.outcomes` compares the two, offline and deterministically:

* **Claim.** One event in a run, plus the fields that hold the claim (for example the refund id, order, amount and status in a tool result). The claim's evidence class comes from verifying the run: `signed`, `unsigned_third_party` for imported runs, or `unverified`, in which case the claim is not used. The action reference, the object and every material assertion are read from the cited event; a case file may only add context a comparator allows (a currency the API implies), and the finding records where each asserted value came from. A field the event does not contain makes the claim incomplete (`unknown`); it is never read as an explicit null.
* **Observation.** Records in a separately authored export from a system of record (a payment processor, a CRM), read at a stated cutoff. Exports are `unsigned_independent` evidence and are never upgraded.
* **Binding.** An explicit link from the claim's own reference to exactly one reference in the observed system, scoped to a tenant and an account. Nothing is joined by amount, time or similarity. By default the observed reference must be the claim's own id (`"mapping": "same_system"`). Linking two different ids, such as a refund id to a processor id, must be declared with `"mapping": "cross_system"` and a `basis` stating the evidence for the link; a matching record alone does not establish it. A missing, mismatched, malformed or multi-valued binding stays visible as `unknown` or `unresolved`. Records for another tenant or account are dropped before they are read, so they cannot fail a run or appear in its errors. Times keep their precision to the nanosecond.

The result is a finding (`kizari.finding/0.1`, rule `reconcile/0.1`). It carries a status (`confirmed`, `contradicted`, `pending`, `unknown`, `unresolved`), a reason code, the cited records, contradictions with both sources, the exports used (with SHA-256) and limitations. `unknown` never means the action failed. A finding is the same for the same inputs, whatever order the records and exports arrive in.

The matcher core does not branch on the kind of action. Family comparators handle the comparison:

* `money.refund` compares status, amount in integer minor units and an explicit currency. Unlike currencies are never compared by amount.
* `record.update` compares the written value at the linked revision. The record must be named on both the claim and the bound observation. A later revision is reported as later state and never disproves a historical write, and in the same id space only the signed revision itself can confirm or contradict the write, whatever history the export holds. 
* `message.send` compares the status, the recipient and, when both sides carry one, the channel and a digest of the content. A provider's `sent` confirms a handoff only, a bounce contradicts, and message text is never read or put in a finding.
* `access.change` compares a grant or revoke of one permission for one principal. The principal must be named on both sides. A different permission, resource or action contradicts the claim; a later reversal is reported as later state.

Adapters that fetch exports from real systems are not part of this package.

Recompute the shipped synthetic examples (10 refund, 7 record, 10 message and 10 access cases) and compare them with the expected findings (from this package's directory):

```
kizari reconcile examples/reconcile/cases/*.json --check examples/reconcile/expected
```

The export file format, and the field mappings for Stripe refunds and Zendesk ticket audits, are in [docs/outcome-exports.md](docs/outcome-exports.md).

`--out DIR` writes one finding per case; it may not be the `--check` directory. With a single case and no flags, the finding is printed. Case files are described in `kizari/outcomes/case.py`, and `examples/reconcile/make_examples.py` regenerates the examples byte for byte.

## Command line

```
kizari verify case.zip --key ed25519:...            # an evidence bundle
kizari verify runs/<run_id> --key ed25519:...       # a run directory with events.jsonl and blobs/
kizari verify runs/<run_id> --allow-unsigned        # imported runs
kizari import otel export.json --out runs/imported  # also: langsmith, langfuse
kizari sync langfuse --dry-run                     # read a Langfuse project from your side
kizari bundle runs/<run_id> --key ed25519:... --out case.zip   # anchors at export; --no-anchor stays offline
kizari verify-report report.json --pdf report.pdf --bundle case.zip --key ed25519:...
kizari reconcile cases/*.json --out findings/      # claims vs independent exports
```

## Importers

| Source | Input | Maps |
| --- | --- | --- |
| OpenTelemetry | OTLP/JSON with GenAI semantic convention spans (hex or base64 ids, content as strings or structured values) | `chat` and similar to model.request and model.response, `execute_tool` to tool.call and tool.result, `retrieval`, memory operations, `invoke_agent` |
| LangSmith | JSON or JSONL of runs from `list_runs` or a bulk export | `llm`, `tool` and `retriever` runs; the root run sets the run bounds |
| Langfuse | Traces with observations from the public API, or blob storage export rows | `GENERATION`, `TOOL`, `RETRIEVER`, `EVENT`, `GUARDRAIL`, root `AGENT` |

Every imported run gets a completeness score: the share of eight core event types present (`config.snapshot`, `model.request`, `model.response`, `tool.call`, `tool.result`, `retrieval.result`, `approval.decision`, `nondeterminism`). The missing types, and any content the source did not capture, are listed in a `gap` event.

The importer fixtures in `tests/fixtures` are generated by `make_fixtures.py`. The OpenTelemetry one comes from the real OpenTelemetry SDK and OTLP encoder. The LangSmith and Langfuse ones follow their published export formats; they should be checked against real exports from the first prospects.

Other packages can add import sources: an entry point in the `kizari.importers` group that names a `kizari.importers.ImportSource`. Built-in source names cannot be replaced. Plugins are loaded only by `kizari import`, and only the selected source registers its options, so a plugin cannot change another source or command. `kizari import SOURCE --help` shows a plugin source's options.

## Tests

```
pip install -e '.[dev]'
pytest
```

`tests/test_js_compat.py` also runs the TypeScript recorder from source when Node 22.18 or later is installed and the TypeScript package sits next to this one (or `KIZARI_JS_DIR` points to it); otherwise those tests are skipped.

## Licence

Apache 2.0, see `LICENSE` and `NOTICE`. The Kizari name and logo are not covered by the licence.
