# HTTP API

The recorders and the CLI talk to hosted Kizari through a small HTTP API. Most integrations never call it directly: use `HttpSink` or `kizari push`. This page is for people writing a recorder in another language or debugging a rejected batch.

Base address: `https://api.kizari.us`

Authentication: `Authorization: Bearer <API key>` on every request. See [Sending runs](sending-runs.md) for the [kinds of key](sending-runs.md#kinds-of-key).

## Endpoints

| Method and path | Key | What |
| --- | --- | --- |
| `GET /healthz` | none | `{"ok": true}` |
| `GET /v1/whoami` | any | Which organisation and key the request is using |
| `POST /v1/events` | any ingest key | Send a batch of events and payloads |
| `POST /v1/agents` | any ingest key | Declare an agent: its id, version, framework and tool names |
| `POST /v1/policies/sync` | policy key | Write policy versions from a repository's files |
| `POST /v1/groups/sync` | policy key | Write agent group versions from a repository's files |
| `POST /v1/customers` | ingest key, not send only | Add or change end customers from your own list |
| `DELETE /v1/customers/{key}` | ingest key, not send only | Erase what you sent about one end customer. Deletes no run |
| `POST /v1/authority/grants` | grant key | Issue a grant of authority |
| `POST /v1/authority/grants/amend` | grant key | Write a new version of a grant with changed terms |
| `POST /v1/authority/grants/revoke` | grant key | Revoke a grant |
| `GET /v1/runs/{run_id}` | ingest key, not send only, or investigator key | Summary of a run |
| `GET /v1/runs/{run_id}/events` | ingest key, not send only, or investigator key | The run's event envelopes, in order. No payloads |

### GET /v1/whoami

```json
{"tenant_id": "...", "tenant_name": "Example Inc", "role": "ingest", "label": "ci-runner", "send_only": true}
```

`role` is the key's role: `ingest`, `investigator`, `policy` or `grant`. `send_only` is present only for keys that can read nothing: keys made by `kizari login`, policy keys and grant keys.

### POST /v1/policies/sync

Used by `kizari policy push`. The body names the source and carries every policy file:

```json
{"source": {"repo": "acme/policies", "commit": "4f2c...", "ref": "refs/heads/main"},
 "policies": [{"path": "policies/refunds.json", "content": "{\"checks\":[],\"format\":\"kizari-policy/1\",...}"}],
 "retire_missing": false}
```

At most 100 files; a path is at most 300 characters, and the repository name and each path together at most 405, so every version's note can name its source in full. With `retire_missing`, removed files are retired first, so renaming a file at your plan's limit works in one push. The answer lists each file with its policy id and `created`, `updated`, `unchanged` or `retired`, and the counts. The push is all or nothing: a file that is not a valid policy (422 `bad_content`, the message starts with its path) or a plan over its cap (409 `plan_limit`) writes nothing. Only a policy key may call it; any other key gets 403.

### POST /v1/groups/sync

Used by `kizari groups push`. Same shape as the policy push, with `groups` in place of `policies`; each file is a `kizari-group/1` group and its file name without `.json` is the group's short name. A group is sent from one file only: a short name another file already sends is refused (409 `group_from_elsewhere`), and so are two files for one short name (422 `bad_slug`). A group made in the Workbench gets the file's version when a file of the same short name is first sent. A file is compared with the group's current version, so a group changed or retired in the Workbench gets the file's rules again on the next push, also when the file did not change. The answer lists each file with its `slug` and status, and the counts. All or nothing, policy key only.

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

### POST /v1/customers

Used by `kizari customers sync`. At most 1,000 rows:

```json
{"customers": [{"id": "acct_acme", "name": "Acme Corp", "segment": "enterprise"},
               {"id": "u_991", "account": "acct_acme", "kind": "person"}],
 "dry_run": false}
```

A row has `id` and any of `account`, `kind` (`organisation` or `person`), `hashed`, `name`, `external_ref`, `segment` and `attributes` (an object of at most 20 entries). A field left out stays as it is and `null` clears it. With `dry_run` the answer is the same and nothing is written.

```json
{"dry_run": false, "created": 2, "updated": 0, "unchanged": 0,
 "refused": [], "refused_total": 0, "kept": [], "kept_total": 0, "not_linked": [], "not_linked_total": 0,
 "cap": 5000, "listed": 42}
```

`refused` names rows that were not listed, for example with the reason `plan_limit`. `kept` names rows whose `kind` or `account` differs from what was recorded; the recorded value stays. `not_linked` names people listed without the account they named, with the reason. Each of these lists holds at most 100 entries, and the `_total` beside it is the full count. `cap` is your plan's limit, or `null` when it has none. If any row is malformed, nothing in the request is written (422 `bad_customers`). See [End customers](../guides/end-customers.md#adding-your-own-list).

### DELETE /v1/customers/{key}

Clears the name, reference, segment, attributes and account link of one end customer and marks the entry erased. The key stays, and a later sync cannot fill the entry again. Encode the key for a URL. Add `?dry_run=true` to see the answer without erasing.

`fields` in the answer names what was cleared. `runs` counts their stored runs, how many an owner or admin could delete in the Workbench now, and which are kept and why. An ingest key cannot delete runs (403 `runs_need_admin`). See [Erasing an end customer](../guides/end-customers.md#erasing-an-end-customer) for what stays.

### POST /v1/authority/grants

Used by `kizari grant issue`. `agent`, `tools` and either `expires_at` or `no_expiry` are required:

```json
{"grant_id": "g_refunds_q1", "agent": "refund-bot", "tools": ["issue_refund"],
 "limits": {"currency": "USD", "per_use_minor": 50000, "total_minor": 500000},
 "expires_at": "2027-03-31T23:59:59Z",
 "issuer": {"principal": "jane@example.com", "kind": "human"}}
```

`/v1/authority/grants/amend` takes `grant_id`, `changes` (only the terms that change), `note`, `issuer` and optionally `if_head`, the hash of the version you read, so that a change made in between is not undone. `/v1/authority/grants/revoke` takes `grant_id`, `note` and `issuer`. All three answer with the version written:

```json
{"grant_id": "g_refunds_q1", "version": 1, "hash": "sha256:...", "state": "active", "recorded_at": "..."}
```

`issuer` is what your system states about who approved. It is recorded as stated, not verified. The other fields are described under [Grants from your own approval system](../guides/authority.md#grants-from-your-own-approval-system).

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
| 429 | `plan_limit` | `POST /v1/events`: the Free plan's runs for this month are used up, so no new run was accepted. Runs already started can still send their events. The count resets on the first of the month, UTC |
| 429 | `declaration_limit` | `POST /v1/agents`: 500 changed inventories in 24 hours. Declare again later |
| 422 | `bad_customers` | `POST /v1/customers`: a row is malformed, or there are none or more than 1,000. Nothing was written |
| 403 | `runs_need_admin` | `DELETE /v1/customers/{key}`: an ingest key asked to delete runs. Nothing was erased |
| 404 | `not_found` | `DELETE /v1/customers/{key}`: no end customer with this key in your organisation |
| 422 | `bad_option` | `DELETE /v1/customers/{key}`: an option is misspelled, repeated or not `true` or `false`. Nothing was erased |
| 400 | `bad_json` | Grants: the body is not a JSON object, or it repeats a field |
| 404 | `not_found` | Grants: your organisation has no grant with this id |
| 409 | `exists` | Grants: a grant with this id was already issued. Amend it instead |
| 409 | `stale` | Grants: the grant changed since the version named in `if_head` |
| 409 | `plan_limit` | Grants and policies: the plan's limit of active grants or policies in force is reached |
| 422 | `bad_grant` and other `bad_` codes | Grants: the terms cannot be saved. The message says why |
| 422 | envelope codes | An envelope is malformed. The message names the field |
| 422 | `bad_blob`, `payload_mismatch` | A payload is not base64, or its bytes do not hash to its key |
| 422 | `payload_missing` | An event's payload is neither in the batch nor stored |
| 422 | `unknown_key` | The event is signed with a key that is not registered to the organisation |
| 422 | `bad_signature` | The signature does not verify |
| 422 | `mixed_signing` | A run mixes signed and unsigned events |
| 422 | `unsigned_events` | The organisation requires signed events |

## Stability

The API is versioned in the path (`/v1`). It is alpha, like the packages: fields may be added, and anything removed or changed will be listed in the package changelogs first. Other paths on the same host serve the Workbench and are not a public interface.
