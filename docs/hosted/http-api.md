# HTTP API

The recorders and the CLI talk to hosted Kizari through a small HTTP API. Most integrations never call it directly: use `HttpSink` or `kizari push`. This page is for people writing a recorder in another language or debugging a rejected batch.

Base address: `https://api.kizari.us`

Authentication: `Authorization: Bearer <API key>` on every request. See [Sending runs](sending-runs.md) for the two kinds of key.

## Endpoints

| Method and path | Key | What |
| --- | --- | --- |
| `GET /healthz` | none | `{"ok": true}` |
| `GET /v1/whoami` | any | Which organisation and key the request is using |
| `POST /v1/events` | any ingest key | Send a batch of events and payloads |
| `POST /v1/agents` | any ingest key | Declare an agent: its id, version, framework and tool names |
| `POST /v1/policies/sync` | policy key | Write policy versions from a repository's files |
| `GET /v1/runs/{run_id}` | ingest key, not send only | Summary of a run |
| `GET /v1/runs/{run_id}/events` | ingest key, not send only | The run's event envelopes, in order. No payloads |

### GET /v1/whoami

```json
{"tenant_id": "...", "tenant_name": "Example Inc", "role": "ingest", "label": "ci-runner", "send_only": true}
```

`send_only` is present only for send only keys.

### POST /v1/policies/sync

Used by `kizari policy push`. The body names the source and carries every policy file:

```json
{"source": {"repo": "acme/policies", "commit": "4f2c...", "ref": "refs/heads/main"},
 "policies": [{"path": "policies/refunds.json", "content": "{\"checks\":[],\"format\":\"kizari-policy/1\",...}"}],
 "retire_missing": false}
```

At most 100 files; a path is at most 300 characters, and the repository name and each path together at most 405, so every version's note can name its source in full. With `retire_missing`, removed files are retired first, so renaming a file at your plan's limit works in one push. The answer lists each file with its policy id and `created`, `updated`, `unchanged` or `retired`, and the counts. The push is all or nothing: a file that is not a valid policy (422 `bad_content`, the message starts with its path) or a plan over its cap (409 `plan_limit`) writes nothing. Only a policy key may call it; any other key gets 403.

### POST /v1/events

```json
{
  "events": [ { "v": "0.1", "event_id": "...", "run_id": "...", "seq": 0, "...": "..." } ],
  "blobs":  { "sha256:<hex>": "<base64 of the payload bytes>" }
}
```

- `events` are envelopes exactly as the recorder produced them, in order. See [Event format](../concepts/event-format.md).
- `blobs` maps each `payload_hash` to the payload bytes in standard base64. A payload already stored for your organisation may be left out, except with a send only key, which must include every payload in the batch.
- At most 5,000 events per batch. A batch may hold events of several runs.
- Each run must arrive in order from its first event. Later batches continue where the stored run ends.

Response:

```json
{"accepted": 5, "duplicates": 0}
```

Sending events that are already stored, byte for byte, is safe and counted under `duplicates`.

### POST /v1/agents

```json
{"inventory": { "format": "kizari-agent-inventory/1", "agents": [ "..." ], "declared_at": "...", "key_id": "...", "sig": "..." }}
```

`inventory` is a document as `recorder.declare` or `kizari agents declare` builds it. See [Agent inventory](../guides/agents.md) for the format. A signed document must verify against a signing key registered to your organisation. An organisation that requires signed events also refuses unsigned inventories.

Response:

```json
{"received": 1, "changed": 1, "not_changed": 0, "hash": "sha256:...", "signed": true}
```

A send only key gets `{"received": 1}` only. Sending the same document again changes nothing. At most 500 changed documents are kept per organisation in 24 hours.

### GET /v1/runs/{run_id}

```json
{"run_id": "...", "tenant_id": "...", "agent_id": "support-agent", "agent_version": "0.1.0", "source": null,
 "started_at": "2026-12-15T10:00:00+00:00", "ended_at": "2026-12-15T10:00:02+00:00", "outcome": "completed",
 "head_hash": "sha256:...", "event_count": 5, "signed": true, "key_id": "...", "legal_hold": false}
```

Compare `head_hash` and `event_count` with what your recorder holds to confirm the stored run is the one you sent.

## Errors

Errors are JSON:

```json
{"error": "unknown_key", "message": "key k_... is not registered", "index": 0}
```

`index` is the position in `events` of the first event that failed, when there is one. A batch that fails is rejected whole.

| Status | `error` | Meaning |
| --- | --- | --- |
| 400 | `bad_request` | `events` must be a list and `blobs` an object |
| 401 | | Missing, wrong or revoked API key |
| 403 | `forbidden` | The key cannot do this, or the run belongs to another organisation |
| 403 | `send_only` | A send only key tried to read |
| 404 | `not_found` | No such run for this organisation |
| 409 | `chain_broken` | `seq` or `prev_hash` does not continue the stored run |
| 409 | `event_id_conflict` | An event with this id exists with different content |
| 409 | `conflict` | Two writers sent the same run at once. Retry |
| 409 | `not_accepted` | Send only keys get this one answer for every rejection that depends on what is already stored, so the key cannot be used to learn about stored runs. Send the run again from its first event with the same content, or record a new run |
| 413 | `batch_too_large` | More than 5,000 events |
| 422 | `bad_inventory` | `POST /v1/agents`: the document is not a valid inventory |
| 422 | `unknown_key` | `POST /v1/agents`: the inventory is signed with a key that is not registered or was revoked |
| 422 | `bad_signature` | `POST /v1/agents`: the inventory's signature does not verify |
| 422 | `unsigned_inventory` | `POST /v1/agents`: this organisation requires signed declarations |
| 429 | `declaration_limit` | `POST /v1/agents`: 500 changed inventories in 24 hours. Declare again later |
| 422 | envelope codes | An envelope is malformed. The message names the field |
| 422 | `bad_blob`, `payload_mismatch` | A payload is not base64, or its bytes do not hash to its key |
| 422 | `payload_missing` | An event's payload is neither in the batch nor stored |
| 422 | `unknown_key` | The event is signed with a key that is not registered to the organisation |
| 422 | `bad_signature` | The signature does not verify |
| 422 | `mixed_signing` | A run mixes signed and unsigned events |
| 422 | `unsigned_events` | The organisation requires signed events |

## Stability

The API is versioned in the path (`/v1`). It is alpha, like the packages: fields may be added, and anything removed or changed will be listed in the package changelogs first. Other paths on the same host serve the Workbench and are not a public interface.
