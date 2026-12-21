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
