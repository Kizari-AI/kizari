# What verification proves

## What it detects

For a signed run checked against a key you trust, `kizari verify` and `verify_run` detect:

- any edited, deleted, inserted or reordered event;
- a truncated run;
- a payload that no longer matches its hash;
- events spliced in from another run;
- a signature that does not match the trusted key.

The package's tamper tests check every single-event case exhaustively, plus thousands of random combinations.

```bash
kizari verify runs/<run_id> --key "$(cat agent.pub)"
kizari verify case.zip --key ed25519:<agent key> --exporter-key ed25519:<exporter key>
```

## What it does not prove

State these limits to anyone who relies on a result.

- **Not completeness.** A valid chain shows the record was not changed after it was signed. It does not show that everything the agent did was recorded. `gap` events and the completeness score show known holes, not unknown ones.
- **Not truth.** A tool result in the record is what the tool returned to the agent. Whether the refund really reached the customer is a question for the system of record. See [Reconciliation](../guides/reconcile.md).
- **The key holder can rewrite.** Someone holding the signing key can rebuild a whole run from scratch, or re-sign its final event. Checking a stored head hash catches the second case. An [anchor](../guides/anchors.md) closes both for every event up to the anchored one.
- **Imports prove little about the past.** Imported runs are unsigned third-party evidence. Their chain is built at import time, so it proves the record was not changed after import, and nothing before.
- **A trusted key is your decision.** If you leave out `--key`, signatures are checked against the keys found inside the bundle, and the result says so. Compare the key ids it prints with the ones the key owner published.

## Reading the result

`kizari verify` exits 0 when there are no errors and non-zero otherwise. `--json` prints a machine-readable result. Useful flags:

| Flag | Meaning |
| --- | --- |
| `--key ed25519:...` | A public key you trust. Repeatable |
| `--require-signed` | Fail if any event is unsigned |
| `--allow-unsigned` | Treat unsigned events as a warning (imported runs) |
| `--allow-open` | Allow a run without `run.end` (a run still in progress) |
| `--head <hash>` | The head hash you expect, recorded elsewhere |
| `--anchor <file>` | An anchor kept outside the run or bundle |
| `--exporter-key`, `--require-exporter-signature` | Check who exported a bundle |
| `--prior <bundle>` | An earlier bundle, to check exhibit history |

In code:

```python
from kizari import verify_run

result = verify_run(events, keys=[public_key], payloads=blobs)
if not result.ok:
    for issue in result.errors:
        print(issue.code, issue.message)
```

`verify_run` also takes `require_signatures`, `require_complete`, `expected_head` and `expected_count`.
