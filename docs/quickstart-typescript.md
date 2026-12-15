# Quick start (TypeScript)

`@kizari/recorder` records runs in the same format as the Python package, byte for byte. It has no runtime dependencies and needs Node 20 or later.

Verification, bundling and the rest of the command line live in the Python package, so install both.

## 1. Install and make a key

```bash
npm install @kizari/recorder
pip install kizari
kizari keygen agent.key > agent.pub
```

`agent.key` is the private signing seed (mode 0600). `agent.pub` is the public key for verifiers.

## 2. Record a run

Save this as `quickstart.mjs`:

```js
import { FileSink, LocalSigner, Recorder } from "@kizari/recorder";

const recorder = new Recorder({
  agentId: "support-agent",
  agentVersion: "0.1.0",
  signer: LocalSigner.fromKeyFile("./agent.key"), // raw seed from `kizari keygen`
  sink: new FileSink("./runs"),                   // runs/<run_id>/events.jsonl and blobs/
});

// A made-up tool. Your agent's real tools are recorded the same way.
const lookupOrder = (orderId) => ({ order_id: orderId, status: "delivered", delivered_days_ago: 12 });

let runId;
await recorder.run({ trigger: "support_ticket", subject: "ticket:1001" }, async (run) => {
  runId = run.runId;
  run.snapshotConfig({ model: "example-model", permissions: ["orders:read"] });
  await run.recordTool("lookup_order", { order_id: "A-1001" }, () => lookupOrder("A-1001"));
});
console.log(runId);
```

`recorder.run()` ends the run as `completed` or `error` and writes it before it returns.

## 3. Verify it

```bash
RUN=$(node quickstart.mjs)
kizari verify runs/$RUN --key "$(cat agent.pub)"
kizari bundle runs/$RUN --key "$(cat agent.pub)" --no-anchor --out case.zip
kizari verify case.zip --key "$(cat agent.pub)"
```

## Next

- The full recorder API: [TypeScript recorder](typescript/recorder.md).
- MCP, OpenAI Agents SDK, Claude Agent SDK, Vercel AI SDK, LangGraph and OpenTelemetry: [Agent frameworks](typescript/frameworks.md).
- Send runs to the Workbench with `HttpSink`: [Sending runs](hosted/sending-runs.md).
