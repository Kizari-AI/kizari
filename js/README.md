# @kizari/recorder

The Kizari recorder for TypeScript. It records an AI agent's runs as signed,
hash-chained Kizari events (schema v0.1), the same format as the Python
package `kizari`. A run written here verifies offline with `kizari verify`
and goes into an evidence bundle with `kizari bundle`.

No runtime dependencies. The built package needs Node 20 or later. Running
the tests from source needs Node 22.18 or later.

```bash
npm install @kizari/recorder
```

## Record a run

The example below uses a made-up support agent. Replace the model call and
the tool with your own.

```ts
import { FileSink, LocalSigner, Recorder } from "@kizari/recorder";

const recorder = new Recorder({
  agentId: "support-agent",
  agentVersion: "2026.12.1",
  signer: LocalSigner.fromKeyFile("./agent.key"), // raw seed from `kizari keygen`, mode 0600
  sink: new FileSink("./kizari-runs"),            // <run_id>/events.jsonl + blobs/
});

await recorder.run({ trigger: "api", subject: "ticket-1001" }, async (run) => {
  run.snapshotConfig({ model: "example-model", tools: ["orders.lookup"] });
  const id = run.record("model.request", { provider: "example", model: "example-model", messages });
  run.record("model.response", { provider: "example", model: "example-model", response }, { parentId: id });
  await run.recordTool("orders.lookup", { order: "A-1001" }, () => lookupOrder("A-1001"));
  run.recordApproval({ action: "orders.refund", decision: "approved", approver: "reviewer-1" });
});
```

`run()` ends the run as `completed` or `error` and writes it before
returning. Then, with the Python package installed (`pip install kizari`):

```bash
kizari verify ./kizari-runs/<run_id> --key "$(cat agent.pub)"
```

## Signing

- `LocalSigner.fromKeyFile(path)` holds the key in the process. It refuses a
  key file that group or others can read.
- `SocketSigner.connect("/run/kizari/sign.sock")` asks the `kizari keyd`
  sidecar to sign, so the agent process never holds the key. Run keyd as a
  different OS user.
- Without a signer, runs are recorded unsigned; `kizari verify` then needs
  `--allow-unsigned`.

Signing and writing happen in `flush()`, off the agent's own call; each
event's hash excludes its signature, so the chain is built first.

## Redaction

```ts
new Recorder({ ..., redactor: new Redactor({ patterns: ["email", "card", "us_ssn", "phone"] }) });
```

Fields named like `password`, `api_key` or `authorization` are replaced by
`{"$redacted": "sha256:...", "rule": "field:password"}`; pattern matches in
strings become `[redacted:email:sha256:...]`. The hash is over the original
value, so a later disclosure can be checked with `checkDisclosure`. Same
markers as the Python recorder. `run.start` is not redacted.

## Sending runs to hosted Kizari (early access)

`HttpSink` sends runs to the hosted Kizari evidence store. It needs an
ingest address and an API key from an organisation in the Kizari
Workbench, which is available to invited organisations only for now.
Recording to files and verifying never need an account.

## Compatibility with the Python package

The Python package's `tests/test_js_compat.py` runs this package from Node
and checks, byte for byte, that canonical JSON, envelopes, hash chains and
Ed25519 signatures are identical to the Python recorder's, that the runs pass
`kizari verify`, and that `SocketSigner` works with `kizari keyd`.

One difference that cannot affect verification: payload floats are written
the JavaScript way (`3` for 3.0, `1e-7` for 1e-07). Payloads are hashed as the
stored bytes, so this changes nothing about the chain.

Not in this version: wrappers for the OpenAI and Anthropic JavaScript SDKs,
gateway mode, and a background flush timer (call `flush()` or use `run()`).

## Develop

```bash
npm test            # node --test on the sources, Node 22.18+
npm run typecheck   # needs `npm install` for typescript and @types/node
npm run build       # removes dist/, then compiles src/ into it
```

## Licence

Apache 2.0, see `LICENSE`. The Kizari name and logo are not covered by the
licence.
