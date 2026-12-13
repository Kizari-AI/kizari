# Outcome exports

`kizari reconcile` compares what a recorded run says an agent did with records from the system that actually holds the outcome: the payment processor, the help desk, the CRM. Those records reach the matcher as an export file. This page defines that file and gives the field mappings for the first two sources, so anyone can produce an export themselves and so a reviewer can redo a mapping from the source's raw answer.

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

## Keeping the source bytes

A mapping can only be checked against what the source actually said. Keep the response body a record was read from byte for byte next to the export, name each by its SHA-256, and for each record note which body it came from and where in it.

Read a source body strictly before mapping it: a JSON object that repeats a key (for example two `status` values) is ambiguous, and a normal JSON reader silently keeps the last one. Refuse such a body; do not export from it.

Not every body has to be kept, but every request should be on record. Some answers hold nothing about the disputed object and a lot about others: a Stripe event page with only other refunds' events, an empty event page, or the account object used to check which account a key belongs to. For those, record the request (path and query, status, SHA-256 and size of the body, time) and the reason the body was not kept. One entry stands for one logical call with its final answer: when a call was retried after a rate limit or a server error, list the earlier attempts with it by status and time, without their bodies. For a paged listing, record with each page whether more follows and where the next page starts, and record why reading stopped (the end, a page limit, or no usable cursor), so the chain of pages can be followed without the bodies that were not kept. A reviewer can then tell a search that found nothing from a search that was never made, without holding unrelated customers' records. Seal the export with `kizari bundle --reconcile CASE` and the raw bodies with `--exhibit`, so the finding, the export and the source bytes travel together and the verifier can recompute the finding from the bundle alone.

Keep these files with the evidence. They hold the customer's own records and do not belong in a source repository.
