# How Kizari works

## Runs and events

A **run** is one unit of agent work: one ticket, one request, one job. A run is an ordered list of **events**. An event says that one thing happened: the run started, the model was asked something, the model answered, a tool was called, a tool returned, a person approved an action.

Each event has two parts:

- An **envelope**: a small JSON object with the event's id, its position in the run, its type, who produced it, a hash of its payload, the hash of the previous event and a signature.
- A **payload**: the content (the prompt, the tool arguments, the result), stored separately as a content-addressed blob and referenced from the envelope by its SHA-256.

On disk a run is a directory:

```
runs/<run_id>/
  events.jsonl        one envelope per line, in order
  blobs/<sha256>      one file per distinct payload
  anchors/            optional timestamp proofs
```

## The hash chain

Every event carries `prev_hash`, the hash of the event before it. The first event carries a genesis hash derived from the run id. Changing, removing, inserting or reordering any event breaks the chain from that point on, and the verifier reports where.

Because each event's hash covers everything before it, the hash of the last event (the **head hash**) commits to the whole run. Storing or timestamping that one value is enough to pin the run down.

## Signatures

The recorder signs each event with an Ed25519 key. The signature covers the canonical bytes of the envelope without the `sig` field. A verifier that trusts the matching public key can tell that the events came from the holder of that key and were not altered since.

The signing key can live in a separate process (`kizari keyd`) that the agent cannot read, so a compromised agent cannot forge its own history. See [Signing keys](../guides/keys.md).

## Evidence classes

Kizari keeps different kinds of evidence distinct and never upgrades one into another.

| Class | What it is |
| --- | --- |
| `signed` | Events recorded by the recorder and signed with a key the verifier trusts |
| `unsigned_third_party` | Runs imported from another tracing system. The chain is built at import, so it proves nothing about the time before import |
| `unsigned_independent` | Exports from a system of record (a payment processor, a CRM), used in reconciliation |
| `unverified` | A run that does not verify. Its claims are not used |

Within a signed run, the record still separates what the agent said, what a tool returned and what an approver decided. Those are different sources and a reviewer weighs them differently.

## From a run to a finding

1. **Record.** The recorder captures events as the agent works. See the [Python](../python/recorder.md) and [TypeScript](../typescript/recorder.md) recorders.
2. **Verify.** `kizari verify` checks the chain, the payloads and the signatures, offline. See [What verification proves](verification.md).
3. **Anchor.** A public timestamp authority signs the head hash, which proves the run existed by that time. See [Anchors](../guides/anchors.md).
4. **Bundle.** Runs, payloads, keys and anchors go into one zip with a manifest, so one hash identifies the whole case file. See [Evidence bundles](../guides/bundles.md).
5. **Check authority.** Each recorded action is compared with the approval it cites. See [Authority checks](../guides/authority.md).
6. **Reconcile.** What the agent claimed is compared with an independent export from the system it acted on. See [Reconciliation](../guides/reconcile.md).
7. **Report.** An investigator signs a report that is bound to the bundle. See [Investigation reports](../guides/reports.md).

Steps 1 to 6 are in the open source package and run on your machine. Hosted Kizari adds a store that anchors hourly, the Workbench for review, replay of recorded runs and report drafting. See [Hosted Kizari](../hosted/overview.md).

## How the recorder behaves in production

- **Low overhead.** The agent's thread only snapshots the payload and queues it. Hashing, chaining, signing and upload happen on a background thread. Measured overhead on a call with a 40 KB context is 0.2 ms median and 0.3 ms at the 95th percentile.
- **Fail open by default.** If the queue fills, events are dropped before they get a sequence number, and the next event is a `gap` that says what was lost. The chain still verifies and the loss is visible.
- **Fail closed where you choose.** Named tools refuse to run while capture is down.
- **Redaction before anything leaves the process.** Redacted values are replaced by a hash of the original, so signatures still verify and a later disclosure can be checked. See [Redaction](../guides/redaction.md).
- **No calls home.** The packages contact Kizari only if you log in or configure `HttpSink`. They collect no usage data. Anchoring contacts public timestamp authorities (DigiCert and Sectigo), and only when you anchor.
