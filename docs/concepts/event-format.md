# Event format (schema 0.1)

Each run is an ordered list of events. The JSON Schema is in the Python package at [`src/kizari/schema/event-0.1.json`](https://github.com/Kizari-AI/kizari/blob/main/python/src/kizari/schema/event-0.1.json).

## Envelope fields

| Field | Meaning |
| --- | --- |
| `v` | Schema version, `"0.1"` |
| `event_id` | ULID, unique in the run |
| `run_id` | The run this event belongs to |
| `parent_id` | An earlier event this one answers (a `tool.result` points to its `tool.call`), or null |
| `seq` | Position in the run: 0, 1, 2 and so on, with no gaps |
| `ts` | RFC 3339 UTC time |
| `type` | One of the 14 event types below, or `x.<anything>` for extensions |
| `actor` | Who produced it, such as `agent:refund-bot@0.1.0`, `tool:issue_refund`, `human:support-manager`, `import:langsmith` |
| `payload_hash` | `sha256:<hex>` of the stored payload bytes |
| `payload_ref` | `blob://sha256:<hex>`, the content-addressed payload |
| `prev_hash` | Hash of the previous event. For `seq` 0, a genesis hash bound to the `run_id` |
| `key_id` | Which key signed it, or null for unsigned (imported) events |
| `sig` | `ed25519:<base64url>` over the canonical event without `sig`, or null |

## Event types

| Type | Recorded when | Typical payload fields |
| --- | --- | --- |
| `run.start` | A run opens | `agent_id`, `agent_version`, `trigger`, `subject`, `source` |
| `run.end` | A run closes | `outcome` (`completed` or `error`), `error` |
| `config.snapshot` | You call `snapshot_config` | Whatever you pass: prompt, model, tools, permissions |
| `model.request` | A model is called | `provider`, `model`, messages and parameters |
| `model.response` | A model answers | `provider`, `model`, the response or the error |
| `tool.call` | A tool is invoked | `tool`, `args` |
| `tool.result` | A tool returns | `tool`, `call_id`, `result`, `error`, `latency_ms` |
| `retrieval.result` | Documents are retrieved | `query`, `documents` |
| `memory.read`, `memory.write` | Agent memory is read or written | `store`, `key`, `value` |
| `approval.request` | An action is put to an approver | `action`, `details`, `approver`, `request_id` |
| `approval.decision` | The approver answers | `decision` (`approved` or `rejected`), `approver`, `reason`, `request_id` |
| `authority.grant` | The agent holds a grant of authority (its own copy) | `grant` (a `kizari-grant/1` version), `grant_hash`, `source` |
| `authority.use` | A tool call cites a grant; written as the call's child | `grant_id`, `grant_hash`, `object`, `amount` or `amount_minor`, `currency`, `payee` |
| `authority.revoke` | The agent learns a grant was revoked | `grant_id`, `reason`, `source` |
| `nondeterminism` | The agent reads a clock, a random number or a new id | The value read |
| `gap` | Events were lost or a source did not capture something | What is missing |

Types that start with `x.` are extensions. Verifiers accept them and check them like any other event.

The three `authority.*` types were added in 0.3.0. A `kizari verify` from 0.2.0 or earlier reports them as unknown types, so verify runs that use them with 0.3.0 or later.

## Canonical bytes and hashes

- Canonical bytes are UTF-8 JSON with sorted keys and no spaces.
- An event's hash is SHA-256 over the canonical envelope without `sig`. The signature covers the same bytes.
- Payloads are hashed as the exact bytes stored.
- `v` and `key_id` exist so that the format can evolve and a verifier can pick the right trusted key.

The Python and TypeScript recorders produce identical canonical JSON, envelopes, chains and signatures. The Python test suite runs the TypeScript recorder and checks this byte for byte. One difference cannot affect verification: payload floats are written the JavaScript way by the TypeScript recorder (`3` for 3.0). Payloads are hashed as stored, so the chain is unaffected.

## Redaction markers

A redacted value is replaced before hashing and signing:

```json
{"$redacted": "sha256:9f2c...", "rule": "field:password"}
```

A match inside a string becomes `[redacted:email:sha256:...]`. The hash is over the original value. See [Redaction](../guides/redaction.md).

## Numbers kept exactly

Tool arguments that arrive as JSON text are parsed without changing a number. A decimal the recorder would write differently (`0.10000000000000001`, `1e400`) is kept as `{"$number": "<original text>"}`.
