# TypeScript recorder

```bash
npm install @kizari/recorder
```

No runtime dependencies. Node 20 or later. The package is ESM and ships its own types.

It records runs in the same format as the Python package. A run written here verifies with `kizari verify` and goes into an evidence bundle with `kizari bundle`, both from the Python package (`pip install kizari`).

## Setting up

```ts
import { FileSink, LocalSigner, Recorder, Redactor } from "@kizari/recorder";

const recorder = new Recorder({
  agentId: "support-agent",
  agentVersion: "2026.12.1",
  signer: LocalSigner.fromKeyFile("./agent.key"),
  sink: new FileSink("./runs"),
  redactor: new Redactor({ patterns: ["email", "card"] }),
});
```

Create one recorder per process and share it.

| Option | Default | Meaning |
| --- | --- | --- |
| `agentId` | required | Stable name of the agent |
| `agentVersion` | | Version of the agent code or configuration |
| `signer` | none | `LocalSigner` or `SocketSigner`. Without one, runs are unsigned and `kizari verify` needs `--allow-unsigned` |
| `sink` | | `FileSink`, `HttpSink`, `MemorySink`, or any object with `write(events, blobs)` |
| `redactor` | none | See [Redaction](../guides/redaction.md) |
| `failClosedTools` | empty | Names of tools that must not run while capture is down |
| `environment` | none | Where the agent runs, such as `production` or `staging` |
| `instance` | none | The pod, session or deployment. Use this instead of putting it in `agentId` |
| `groups` | none | Labels of the [agent groups](../guides/agents.md#groups) the agent belongs to |
| `customerSalt` | `KIZARI_CUSTOMER_SALT` | Hash end customer ids with this salt before they are recorded. See [End customers](../guides/end-customers.md#hashing-ids) |
| `batchSize` | 200 | Flush automatically once this many events are waiting |
| `maxRetries` | | Sink retries |

## Runs

```ts
const result = await recorder.run({ trigger: "api", subject: "ticket-1001" }, async (run) => {
  run.snapshotConfig({ model: "example-model", tools: ["orders.lookup"] });
  const id = run.record("model.request", { provider: "example", model: "example-model", messages });
  run.record("model.response", { provider: "example", model: "example-model", response }, { parentId: id });
  const order = await run.recordTool("orders.lookup", { order: "A-1001" }, () => lookupOrder("A-1001"));
  run.recordApproval({ action: "orders.refund", decision: "approved", approver: "human:reviewer-1" });
  return order;
});
```

`recorder.run()` ends the run as `completed` or `error`, flushes it and returns what your function returned. An error thrown inside is recorded and re-thrown.

Inside the function, `currentRun()` (exported from the package) returns the run for the current async context, so code deeper in your agent can record without passing `run` around.

To label the end customer a run served, pass `customer` (an id, or `{ id, account }`) or wrap the work in `withCustomer()`. See [End customers](../guides/end-customers.md).

For a run that spans callbacks you cannot wrap in one function, use `recorder.startRun({...})`, then `run.end()` and `await recorder.flush()`.

## Run methods

| Method | Events |
| --- | --- |
| `run.snapshotConfig(config)` | `config.snapshot` |
| `run.record(type, payload, { actor?, parentId? })` | Any event, including `x.<name>` extensions. Returns the event id |
| `run.recordTool(tool, args, fn)` | `tool.call`, then `tool.result` with the result or error and latency. Returns what `fn` returned |
| `run.recordApproval({ action, details?, decision, approver, reason?, requestId? })` | `approval.request` and `approval.decision` |
| `run.recordRetrieval(query, documents, source?)` | `retrieval.result` |
| `run.recordMemory(op, key, value?, store?)` | `memory.read` or `memory.write` |
| `run.end(outcome?, error?)` | `run.end` |

Model calls: this version has no wrappers for the OpenAI and Anthropic JavaScript SDKs. Record `model.request` and `model.response` yourself as above, or use one of the [framework integrations](frameworks.md) (the Vercel AI SDK, OpenAI Agents SDK, LangGraph and OpenTelemetry integrations all record model calls).

## Signing

- `LocalSigner.fromKeyFile(path)` holds the key in the process. It refuses a key file that group or others can read.
- `SocketSigner.connect("/run/kizari/sign.sock")` asks the `kizari keyd` sidecar to sign, so the agent process never holds the key. Run keyd as a different OS user. See [Signing keys](../guides/keys.md).

Signing and writing happen in `flush()`, off the agent's own call.

## Sinks

| Sink | Use |
| --- | --- |
| `new FileSink("./runs")` | Writes `<run_id>/events.jsonl` and `blobs/` |
| `new HttpSink()` | Sends runs to hosted Kizari. Reads `KIZARI_INGEST_URL` and `KIZARI_API_KEY` from the environment, or takes `new HttpSink(url, apiKey, { timeoutMs })`. The address must be https |
| `new MemorySink()` | Keeps events in memory, for tests |

The TypeScript `HttpSink` does not read the login saved by `kizari login`. Set the two environment variables. See [Sending runs](../hosted/sending-runs.md).

## Flushing

There is no background flush timer in this version. `recorder.run()` flushes when the run ends. If you use `startRun` yourself, call `await recorder.flush()`.

## Verifying in code

```ts
import { verifyRun } from "@kizari/recorder";
```

`verifyRun` checks a run's chain and signatures in Node, for tests. For bundles, anchors and reports use the `kizari` command line.

## Not in this version

Wrappers for the OpenAI and Anthropic JavaScript SDKs, gateway mode, a background flush timer, helpers for [grants of authority](../guides/authority.md#standing-grants) (record the events yourself with `run.record`), and agent declaration. To declare a TypeScript agent, run `kizari agents declare` from the Python package (see [Agent inventory](../guides/agents.md)).
