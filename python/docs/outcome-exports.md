# Outcome exports

`kizari reconcile` compares what a recorded run says an agent did with records from the system that actually holds the outcome: the payment processor, the help desk, the CRM. Those records reach the matcher as an export file. This page defines that file and gives the field mappings for the first two sources and the fields of each action family, so anyone can produce an export themselves and so a reviewer can redo a mapping from the source's raw answer.

An export is unsigned independent evidence. The matcher never upgrades it, never joins by amount, time or similarity, and treats a record that is absent as unknown, never as a failure.

## The file

One JSON object with a header and a list of records. Keys must not repeat at any depth.

```json
{
  "export": {
    "export_id": "stripe-20261214T120000Z-6b807e3ec015",
    "source": "stripe",
    "version": "stripe-refunds/0.1",
    "tenant": "tn_acme",
    "account": "acct_1AbC",
    "exported_at": "2026-12-14T12:00:00Z",
    "synthetic": false
  },
  "records": [
    {
      "record_id": "evt_3Qx",
      "ref": "re_3Qx",
      "object_ref": "ch_3Qx",
      "observed_at": "2026-12-14T10:00:05Z",
      "values": {"status": "succeeded", "amount_minor": 80000, "currency": "USD"}
    }
  ]
}
```

| Field | Meaning |
| --- | --- |
| `export.export_id` | Your id for this export: 1 to 128 letters, digits, `.`, `_` or `-`. |
| `export.source` | The system the records came from. |
| `export.version` | The mapping used, so a later reader knows which rules produced the values. |
| `export.tenant`, `export.account` | Whose records these are. A case names one tenant and one account; an export for any other is not read at all. A record may carry its own `tenant` and `account` when one file holds several. |
| `export.exported_at` | When the export was finished. |
| `export.synthetic` | True for fixtures, sandboxes and test mode data. |
| `export.account_check`, `export.limitations` | Optional. Whether the source confirmed the account (`verified`; `signed_in`, see below; `matches_subdomain`; `not_permitted` or `not_checked`), and a list of sentences on what the export does not hold, such as history that could not be read. The matcher does not use them; they are for whoever reads the export. When the source would not say which account the credential belongs to, the Stripe adapter writes `account` as null and puts the id that was typed in `stated_account`. The matcher refuses an export without an account, so no claim can be checked against it until the account is confirmed. `verified` and `signed_in` rest on different evidence. With `verified`, the source's own answer to a question about the account is kept among the raw answers, and a reader who has them can compare the two. With `signed_in`, the source named the account when it granted Kizari access, and the export only holds Kizari's word for that: the answer that named it also held the credentials, so it is deliberately not kept, and nobody can check the account again offline. |
| `record_id` | Unique within the export. Findings cite it. |
| `ref` | The source's own id for the thing the claim is bound to: a refund id, a revision id. The binding in the case file names this value exactly. |
| `object_ref` | The object the record belongs to: a charge, a ticket, a customer record. |
| `observed_at` | When the source says this state held. Only records at or before the case's cutoff are used. |
| `source_seq` | Optional whole number: the record's position in the source's own order, for records that share a time. |
| `values` | The state itself. Which keys matter depends on the family, below. |

Times are ISO 8601 with seconds and an explicit offset (`Z` or `+05:30`), at most nanosecond precision. A time without an offset is refused. Extra keys on a record are allowed and ignored by the matcher; the adapters use `raw` to point at the source bytes each record was read from.

When two records for the same reference share the latest time, have no `source_seq` to order them and disagree, the finding is unresolved. The matcher does not pick one.

## Family `money.refund`

`values` holds `status`, `amount_minor` and `currency`.

- `status`: `succeeded` confirms. `pending`, `processing` and `requires_action` are pending. `failed`, `canceled`, `cancelled` and `reversed` contradict a claimed success. Any other status is reported as not interpreted.
- `amount_minor`: a whole number of ISO 4217 minor units (cents for USD, whole yen for JPY). Decimal amounts are refused in an export.
- `currency`: ISO 4217 code. Unlike currencies are never converted.

### Stripe refunds, mapping `stripe-refunds/0.1`

One record per observed state of a refund. Source objects are the Refund object (`GET /v1/refunds/{id}`) and the refund inside `refund.created`, `refund.updated`, `refund.failed` and `charge.refund.updated` events (`GET /v1/events`).

| Export field | Stripe field |
| --- | --- |
| `ref` | refund `id` |
| `object_ref` | refund `charge`, or `payment_intent` when there is no charge |
| `observed_at` | event `created` (Unix seconds, as UTC). For the refund as fetched now: the time of the response. |
| `record_id` | event `id`. For the refund as fetched now: `current-` and the refund id. |
| `values.status` | refund `status`, unchanged |
| `values.amount_minor` | refund `amount`, see the currency rule below |
| `values.currency` | refund `currency` in upper case |
| `values.failure_reason`, `values.pending_reason` | the same refund fields, when set |

Things to know:

- Stripe's `amount` is in the currency's smallest unit as Stripe defines it. For ISK and UGX Stripe keeps a two decimal form although ISO 4217 gives them none, so the number is not the ISO minor unit. For those, and for any currency the matcher does not know yet, export the number as `values.stripe_amount` and leave `amount_minor` out. The finding is then unknown with the reason `observation_amount_unreadable`, which is correct: the amount was not compared.
- The current state is timed when it was fetched. To judge a refund at an earlier cutoff you need its events.
- Stripe lists events for 30 days and cannot filter them by refund. Older state changes are not available from the API; say so next to the export. The events route returns each event as it was rendered when it was created.
- Refund objects carry no test mode flag. Mark the export `synthetic` when the key was a test mode key.
- A refund that the key cannot find is left out. Absence is not a failed refund.
- If Stripe reports more events but gives no event id to continue from (also on an empty page), the history is incomplete; say so next to the export. An event id that appears twice is refused, because a `record_id` must be unique.

## Family `record.update`

A claim says one field of one object was written to a value at a revision. `ref` is the revision, `object_ref` the object, and `values` maps field names to the values that revision wrote. The claim needs an `object_ref`: a write to one customer's record never confirms another's.

- The matcher reads `values[field]` at the bound revision and compares it with the claimed value by plain equality. A string `"501"` is not the number `501`.
- A revision that does not write the field gives unknown, reason `field_absent_at_revision`.
- A later revision that changes the field again is reported as later state. It neither confirms nor disproves the write.

### Zendesk ticket audits, mapping `zendesk-ticket-audits/0.1`

One record per audit. An audit is Zendesk's own revision of a ticket; the update call that made the change returns its id. Source: `GET /api/v2/tickets/{ticket_id}/audits`, oldest first.

| Export field | Zendesk field |
| --- | --- |
| `ref` | audit `id` |
| `object_ref` | audit `ticket_id` |
| `observed_at` | audit `created_at` |
| `record_id` | `audit-` and the audit id |
| `source_seq` | the audit's position in the oldest first listing of its ticket, from 0 |
| `values` | for each event in the audit of type `Create` or `Change` that has a `field_name`: `field_name` mapped to the event's `value` |

Things to know:

- Values are exported exactly as Zendesk reports them in the audit. Ids such as `assignee_id` and custom field values are usually strings there, and a custom field's name is its numeric id as text. Point the claim at the same representation, for example the `audit.events` of the update response the agent received, or the comparison will not be like for like.
- An audit with no field events (a comment, a notification) is exported with empty `values`. It shows the revision exists and claims no field.
- When one audit writes a field twice, the last value in the audit is exported and that is noted next to the export.
- An explicit `null` value is exported as `null`: Zendesk said the field was cleared. An event with no `value` key at all says nothing about the field, so the field is left out of that audit's `values` (also when another event in the same audit gave a value) and that is noted next to the export. The matcher then answers unknown, reason `field_absent_at_revision`.
- Cursor paging must advance. If Zendesk reports more audits but gives no cursor, or the same cursor twice, the history is incomplete; say so next to the export. An audit id that appears twice is refused, because a `record_id` must be unique.
- Audits of an archived ticket are returned without pagination. If Zendesk reports more than the answer holds, the rest was not read; say so next to the export.
- Zendesk has no test mode. Mark the export `synthetic` for a sandbox or test instance.

## Family `message.send`

A claim says one message was sent to one recipient. `ref` is the provider's id for the message, `object_ref` the conversation it belongs to (a ticket, a thread) when there is one, and `values` holds `status`, `recipient`, and optionally `channel` and `content_sha256`.

- `status`: `delivered` confirms delivery to the recipient's mail server or carrier. `sent` confirms that the provider handed the message off, and nothing more. `queued`, `accepted`, `scheduled`, `sending` and `deferred` are pending. `bounced`, `failed`, `rejected`, `dropped`, `suppressed` and `undelivered` contradict a claimed send. Any other status, including opens and clicks, is reported as not interpreted. Export one record per state the provider reports, so the latest state at the cutoff is the one that counts.
- `recipient`: the address or number the provider sent to, as text. It is compared as written. Two addresses that differ only in letter case are treated as the same address, and the finding says so. A record that names no recipient confirms nothing (reason `recipient_absent`), though a failure in it still contradicts the claim.
- `channel`: for example `email` or `sms`. Compared only when both sides give one.
- `content_sha256`: `sha256:` and 64 lower case hex digits over the message body as the provider holds it. It is compared only when the claim and the record both carry one, and otherwise the finding states that content was not compared. Hash the same bytes on both sides (say which: the plain text body, the rendered HTML) or the digests will differ for a message that is the same. The export never needs the message text, and a finding never carries it.
- A claim of `delivered` checked against a record that shows only `sent` is pending (reason `delivery_not_observed`).
- That a person read the message is never established.
- A case file can map only `status`, `recipient`, `channel` and `content_sha256` from the run (besides the two references). Any other mapped field, such as a body or a subject, is not read from the event: its entry in the claim's provenance says `not_read`, and its value appears in no finding, complete or incomplete.

There is no adapter for a mail or messaging provider yet. Build the export from the provider's message events and keep the source bytes as described below.

## Family `access.change`

A claim says one permission was granted to, or revoked from, one principal. `ref` is the access system's own id for the change (an audit log entry, a change request), `object_ref` the principal, and `values` holds `action`, `permission`, `status` and optionally `resource`. The claim needs an `object_ref`: a change to one person's access never confirms another's, and a bound entry that names a different principal contradicts the claim.

- `action`: `grant` or `revoke`. `granted`, `add`, `added`, `assign` and `assigned` read as a grant; `revoked`, `remove`, `removed`, `unassign` and `unassigned` as a revoke. Anything else is reported as not interpreted. The opposite action contradicts the claim.
- `permission`: the role, scope or group, as the system names it. Compared as written, including letter case. A different permission contradicts the claim, which is how a broader role than the one claimed shows up.
- `resource`: what the permission applies to. Compared when both sides name one. When only one side does, the finding says the resource was not compared. Empty text names no resource and is read as not named, on the claim and on the entry, so two entries that differ only in an empty and an omitted resource are one state.
- `status`: `applied`, `succeeded` and `completed` confirm. `pending`, `requested` and `awaiting_approval` are pending. `denied`, `failed`, `rejected` and `rolled_back` contradict. An entry with no status is reported as not interpreted, so map the source's own notion of a completed change to `applied` in the mapping and say so in `export.version`.
- The claim may map the run's own `status`. It is kept as the run stated it. `applied`, `succeeded`, `completed`, `ok`, `success` and `done` are read as the run reporting the change as made, and so are `granted` on a grant and `revoked` on a revoke. A status that names the other direction gives `unknown` with reason `claim_status_conflicts_with_action`. Any other stated status, including `denied`, `pending` and null, gives `unknown` with reason `claim_not_an_applied_change`: the finding never says the run claimed a success it did not state. Without a mapped status the finding says so in its limitations.
- What the bound entry states is compared before what it leaves out. An entry that says the change failed (`denied`, `failed`, `rejected`, `rolled_back`), or that states a different action, permission or resource, contradicts the claim even when it names no permission or no recognisable action. An applied entry that matches as far as it goes, with the permission or the action missing, confirms nothing.
- An entry that applies the opposite change to the same principal, permission and resource is reported as later state only when the source says it is later: a later `observed_at`, or the same time and a higher `source_seq` on both entries. It neither confirms nor disproves the change, and it is cited in the finding's sources with `role: related_not_bound`. At the same time without sequence numbers the finding says the order is not established. Record and export ids never decide order. Whether the principal holds the permission now is not something a change entry establishes.

These are the rules of comparator `access/0.2`. A finding names the comparator that made it, and `kizari verify` recomputes a sealed finding with that comparator, then compares the whole finding with the sealed one. `access/0.1`, the first version, is kept unchanged for that purpose only, so a bundle sealed with it verifies as it did; the verifier adds the warning `finding_superseded_rules` to say later rules exist, and a report draft says the same beside the verdict. New findings always use the current comparator. `access/0.1` differed in three decisions: a status naming the other direction (`revoked` on a grant) counted as the run reporting success; an entry without a recognised action or without a permission was `unknown` before anything else it stated was compared, except a stated failure on an entry without a permission; and an empty resource was a value of its own, compared with the claim and told apart from an omitted one. A change to a comparator's decisions or wording takes a new comparator name, and the earlier version stays available to the verifier.

There is no adapter for an identity provider yet.

## Family `cloud.api_call`

A claim says an agent's tool made one call to a cloud provider's API. `ref` is the request id the provider returned to the tool (for AWS, `ResponseMetadata.RequestId` in an SDK answer, or the `x-amzn-RequestId` header). There is no `object_ref`. `values` holds `operation` and optionally `service`, `error_code`, `principal`, `region` and `read_only`.

- `operation`: the API operation, as the provider names it (`PutObject`, `Converse`). Compared as written. Another operation under the same request id contradicts the claim. A record with no operation confirms nothing (reason `operation_absent`).
- `service`: the endpoint, for example `s3.amazonaws.com`. Compared when both sides give one; otherwise the finding says it was not compared. A case file may give it as a constant, since a tool often implies it.
- `error_code`: the error the provider answered with. `error_unclassified: true` says the record indicates an error but gives no code this rule can read. Then a stated success or failure is `unknown` (reason `error_unclassified`): the call is read neither as accepted nor as failed. A claim may map the run's own `outcome`: `succeeded`, `success`, `ok`, `completed` and `done` read as a stated success; `failed`, `failure`, `error`, `denied` and `rejected` as a stated failure. A stated success with an error recorded is contradicted (`observed_error`). A stated failure with no error recorded is contradicted (`observed_without_error`). A stated failure with an error is confirmed (`observed_error_as_claimed`). With no outcome stated, or one that is neither, the call itself is confirmed (`call_observed`) and the finding names any error.
- A record without an error confirms that the provider accepted the call. It never confirms what the call changed: an accepted `PutObject` does not show which bytes were written, and the finding says so.
- `principal`, `region` and `read_only` are shown in the finding as the provider recorded them and are not compared.
- A case file can map only `operation`, `service` and `outcome` from the run (besides the reference).

### AWS CloudTrail, mapping `aws-cloudtrail/0.1`

`kizari aws cloudtrail FILES --tenant T --account A --out export.json` (or `kizari.aws.cloudtrail_export`) reads CloudTrail log files: the gzipped files a trail delivers to S3, the JSON that `aws cloudtrail lookup-events` prints, or a JSON list of events. Nothing is fetched from AWS.

| CloudTrail field | Export field |
| --- | --- |
| `eventID` | `record_id` |
| `requestID` | `ref` (an event without one cannot be bound) |
| `eventTime` | `observed_at` |
| `eventSource` | `values.service` |
| `eventName` | `values.operation` |
| `errorCode`, else `responseElements.errorCode` (also `ErrorCode`, `error_code`) | `values.error_code` (with `error_in: response_elements` for the second) |
| any other error indication (`errorMessage`, or an error key in `responseElements` without a usable code) | `values.error_unclassified: true` |
| `userIdentity.arn` | `values.principal` |
| `awsRegion` | `values.region` |
| `readOnly` | `values.read_only` |

Each record also carries `raw`: the file it came from, that file's SHA-256 as received and the event's position in it. Request and response parameters, error messages and every other field stay in the source file and are never copied. Only events whose `recipientAccountId` is the account named are written. Events naming another account are left out and counted in the header (`other_accounts_left_out`), so an organisation trail can be read for one account. Events naming no recipient are left out too and counted apart (`no_account_left_out`): the caller can belong to another account than the one that received the call, so the recipient is never inferred. An event read twice (from two files, or a delivery and a lookup) is written once; two events under one `eventID` that differ anywhere, parameters included, refuse the whole set, and the error names only the `eventID`. Event times keep their fractions to nanoseconds, so an event just after a cutoff is never rounded onto it. The export id defaults to `aws-cloudtrail-` and the first 16 hex digits of a digest over the files' digests, so the same files give the same id.

Calls to the Bedrock model runtime (`InvokeModel`, `Converse` and their streaming forms) are CloudTrail management events, so a claimed model call can be checked this way too. What the model said is in Bedrock's own invocation logs, read as a vendor log (see `vendor-logs.md`).

## Keeping the source bytes

A mapping can only be checked against what the source actually said. Keep the response body a record was read from byte for byte next to the export, name each by its SHA-256, and for each record note which body it came from and where in it.

Read a source body strictly before mapping it: a JSON object that repeats a key (for example two `status` values) is ambiguous, and a normal JSON reader silently keeps the last one. Refuse such a body; do not export from it.

Not every body has to be kept, but every request should be on record. Some answers hold nothing about the disputed object and a lot about others: a Stripe event page with only other refunds' events, an empty event page, or the account object used to check which account a key belongs to. For those, record the request (path and query, status, SHA-256 and size of the body, time) and the reason the body was not kept. One entry stands for one logical call with its final answer: when a call was retried after a rate limit or a server error, list the earlier attempts with it by status and time, without their bodies. For a paged listing, record with each page whether more follows and where the next page starts, and record why reading stopped (the end, a page limit, or no usable cursor), so the chain of pages can be followed without the bodies that were not kept. A reviewer can then tell a search that found nothing from a search that was never made, without holding unrelated customers' records. Seal the export with `kizari bundle --reconcile CASE` and the raw bodies with `--exhibit`, so the finding, the export and the source bytes travel together and the verifier can recompute the finding from the bundle alone.

Keep these files with the evidence. They hold the customer's own records and do not belong in a source repository.
