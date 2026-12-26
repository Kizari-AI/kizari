# End customers

If you sell an agent to businesses or to people, you can label each run with the end customer it served. Later you can find every run for one client, and hold one client to stricter policies.

Labelling is optional and works offline. It needs `kizari` 0.3.0 or later, or `@kizari/recorder` 0.3.0 or later.

## Labelling a run

An end customer is your own id for a business account, or for a person. A person who uses your product inside a business also names that business as their `account`.

```python
import kizari

with kizari.run(trigger="chat", customer="acct_acme"):          # a business
    ...
with kizari.run(customer=kizari.Customer(id="u_991", account="acct_acme")):   # a person at that business
    ...
with kizari.customer("u_42"):                                    # a person who buys on their own
    agent.invoke(...)   # runs started here, by kizari.run or a framework integration, are for u_42
```

```ts
import { withCustomer } from "@kizari/recorder";

await recorder.run({ trigger: "chat", customer: { id: "u_991", account: "acct_acme" } }, async () => { /* ... */ });
await withCustomer("u_42", () => recorder.run({}, async () => { /* ... */ }));
```

The label goes into the run's first event, `run.start`, under `customer`:

```json
"customer": {"id": "u_991", "account": "acct_acme", "kind": "person", "hashed": false}
```

- `kind` is `organisation` or `person`. When you leave it out, it is `person` if an account is given, otherwise `organisation`.
- An id or account is at most 128 characters, with no control characters. A label that breaks these rules raises an error before the run starts.
- A run with no label has no `customer` key, exactly as before.

The label is part of the sealed record. Changing it later makes the run fail verification. A label shows that your recorder said the run was for this end customer. It does not show that every run for that customer was labelled.

## Hashing ids

Use ids that do not identify a person directly. Never use an email address or phone number. If your ids could still identify someone, hash them:

```python
recorder = Recorder(agent_id="support-bot", customer_salt=os.environ["MY_CUSTOMER_SALT"], ...)
```

Or set `KIZARI_CUSTOMER_SALT` in the environment. Both recorders pick it up. With a salt, every id and account is replaced, on your machine, by `h1:` and the hex HMAC-SHA256 of the id under the salt. The salt is at least 16 bytes and never leaves your process. Kizari does not hold it. The Python and TypeScript recorders give the same key for the same id and salt.

Hashing is off by default. A plain SHA-256 is not used, because anyone can hash a list of guessed emails or short ids and compare.

To find the key for an id, for example to search for it in the Workbench:

```sh
KIZARI_CUSTOMER_SALT=... kizari customers key u_991
```

## On hosted Kizari

- Ingest copies the label onto the stored run, so runs can be filtered by end customer and by account.
- The first run with a new label adds that end customer, and its account, to your organisation's list of end customers. No setup is needed.
- A plan has a limit on listed end customers: Free 50, Starter 5,000, Growth 100,000, Enterprise by agreement. A run over the limit, or over the limit of 10,000 new end customers an hour, is still stored with its label. Only the list waits.
- A label never delays or refuses a run.

## Adding your own list

The first labelled run adds an end customer. You can also send your own list, before or after any run, to add what your systems know about each end customer: a name, your own reference (a CRM or billing id), a segment such as `enterprise` and up to 20 attributes. None of it is required.

- **CSV file from your machine:** `kizari customers sync customers.csv` (`kizari` 0.4.0 or later). The key saved by `kizari login` can only send runs, so set `KIZARI_API_KEY` to an ingest key made under Settings, API keys, and `KIZARI_INGEST_URL` to `https://api.kizari.us`. Add `--hash` if your recorder hashes ids: the ids are hashed on your machine with the same salt, so the raw ids are never sent. Add `--dry-run` to see what would change first.
- **CSV upload in the Workbench:** End customers, Upload a CSV list. You see a preview before anything is saved. The Workbench cannot hash ids, because your salt never leaves your machines.
- **API:** `POST /v1/customers` with an ingest key, `{"customers": [{"id": "acct_acme", "name": "Acme Corp", "segment": "enterprise"}], "dry_run": false}`. Up to 1,000 rows a request. A key made with send only access cannot use it.
- **One at a time:** owners and admins can change the name, reference and segment on an end customer's page.

```csv
id,account,kind,name,external_ref,segment,attr:plan
acct_acme,,organisation,Acme Corp,cus_123,enterprise,gold
u_991,acct_acme,person,Ana,,,
```

What a sync changes and what it does not:

- A row never changes the key, the kind or the account that runs recorded. If it says otherwise, the recorded value is kept and the answer says so.
- A person is attached only to an account that is a listed business. If the account named is a person, was erased, or could not be listed because the plan is full, the person is still listed, without an account, and the answer says why.
- In a file an empty cell leaves a field as it is. In the API, `null` clears a field and a field left out stays as it is.
- A new id counts toward your plan's limit of listed end customers. Past it, the row is refused by name and nothing else changes.
- If any row is malformed, nothing in that request is changed.
- Each change is kept in a history on the end customer's page: when, from where, by whom and which fields changed. The history keeps the segment, but not names or other values.

## Erasing an end customer

An owner or admin can erase an end customer from its page in the Workbench. You see first what would be deleted.

- The name, reference, segment, attributes and account link you sent are deleted, and the entry is marked erased. A later sync or upload cannot fill it again, and it no longer counts toward your plan's limit.
- You can choose to delete their runs as well. A run is kept while a case holds it, a replay used it, it is under legal hold, a policy check flagged it and the flag's hold was not released, or it is still being recorded. The answer names the kept runs and the reason. Release them and erase again to delete them.
- An account's people are end customers of their own. Erasing the account does not erase them or their runs.

With an ingest key that can read, `DELETE /v1/customers/{key}` does the first part. Encode the key for a URL, and add `?dry_run=true` to see the result first. A misspelled or malformed option is refused and nothing is erased. An ingest key cannot delete runs: it is on the machines that run your agent, and whoever holds it must not be able to delete the record of what the agent did.

What erasing does not remove:

- The key itself. It stays on the erased entry, in the history of changes, on flags already raised, and in any policy or alert destination that names it. You can edit the policy or alert destination, but earlier policy versions are kept.
- The label inside a run that is kept. It is part of the sealed record.
- Requests to approve a grant that you sent to this customer: the name you wrote on it, the key if you gave one, their email domain, the address of the person who answered and their note. The grant itself stays as well. They are the record of who gave the agent its authority and cannot be changed or deleted.
- The encrypted payload files of deleted runs. They are in storage that nobody can delete from before the retention date set when they arrived. Kizari can no longer open them through a deleted run.

So the key matters. If you hash ids with your own salt, what stays is the hashed key, which cannot be read back without your salt. If you send raw ids, the raw id stays. Hash any id that identifies a person.

A policy limited to a segment stops covering the later runs of an end customer you erase, because the entry no longer has a segment. An activity record made later still counts the deleted runs as no longer stored.

## In the Workbench

- **End customers** lists every business and person your runs were labelled with, most recent run first. Search by name, by id or by the hashed key `kizari customers key` prints. Filter by kind or segment. Each row shows the runs that arrived for them, the flags on their stored runs and their open cases.
- An account's people are listed under it. An account's numbers include the runs of its people.
- Each end customer has a page with their recent runs, flags and the cases that hold their runs.
- **Runs** can be filtered by end customer, by the people of an account, or to runs with no end customer recorded. **Cases** and the **Overview** take the same filters: a case is shown when it holds a stored run that matches, and its run count, stage and reports are about the whole case, which can hold other end customers' runs. The filter finds records; it does not limit who can see them. **Monitoring** can show only the flags of one end customer, and each flag names the end customer of its run, also after the run has passed your retention period.
- A [policy](policies.md#policies-for-an-end-customer-or-a-segment) can be limited to end customers or segments. An end customer's page lists the policies in force that are limited to them.
- On the Growth and Enterprise plans a [Slack channel or webhook](../hosted/workbench.md#slack-and-webhook-alerts) can be limited to end customers or segments, for example the flags of your enterprise accounts to the team that looks after them.
- The run page names the end customer and account the run was labelled with.
- Owners and admins can upload a CSV list, edit an end customer's name, reference and segment, and [erase an end customer](#erasing-an-end-customer).
- A run recorded without a label is not counted for anyone. A label is what your recorder said about a run, not proof that every run for that end customer was labelled.

## Handing an end customer their record

On an end customer's page, **Activity for a period** gives you three files for the days you choose (by the UTC day each run started, at most 366 days). For a business they cover its people too.

| File | What is in it | Who can take it |
| --- | --- | --- |
| Record (JSON) | Each run with its agent, times, outcome, number of events by type and head hash. No payload. | any member |
| Report (PDF) | The same record as a document: totals, agents and runs. | any member |
| Evidence bundle (ZIP) | The record, the report, and the recorded events and payloads of the runs. | owners, admins and investigators |

A record holds up to 5,000 runs, a bundle up to 200 runs and 100 MB of payloads. Past that Kizari refuses and asks for fewer days. It never shortens the list.

Review an evidence bundle before you send it outside your company. The label chooses which runs are in it, but nothing inside those runs is redacted. Their payloads can hold internal prompts or data about other customers. The record and the report hold no payloads, so they are the safer files to share.

The recipient checks the files with the open package and no account:

```sh
kizari customers verify activity.json --bundle evidence.zip \
  --exporter-key ed25519:RECORD_KEEPERS_KEY --key ed25519:YOUR_AGENTS_KEY
```

| Checked by the command | Stated by Kizari's store |
| --- | --- |
| The record matches its hash and, with `--exporter-key`, its signature | The name you gave the end customer |
| Each run in the bundle verifies, ends at the listed head hash, and carries this end customer's label | How many policy flags each run has |
| Agent, times, outcome and event counts match the recorded events | How many cases hold one of the runs |
| No run of this end customer in the bundle is missing from the record | How many labelled runs of the period were deleted, counted since the time the record gives |

The files cannot show that the list is complete. A run recorded without the label, or never recorded, is in none of them.
