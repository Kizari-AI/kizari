# Reconciliation

A run shows what an agent said and did. It does not show what happened in the system the agent acted on. `kizari.outcomes` compares the two, offline and deterministically:

* **Claim.** One event in a run, plus the fields that hold the claim (for example the refund id, order, amount and status in a tool result). The claim's evidence class comes from verifying the run: `signed`, `unsigned_third_party` for imported runs, or `unverified`, in which case the claim is not used. The action reference, the object and every material assertion are read from the cited event; a case file may only add context a comparator allows (a currency the API implies), and the finding records where each asserted value came from. A field the event does not contain makes the claim incomplete (`unknown`); it is never read as an explicit null.
* **Observation.** Records in a separately authored export from a system of record (a payment processor, a CRM), read at a stated cutoff. Exports are `unsigned_independent` evidence and are never upgraded.
* **Binding.** An explicit link from the claim's own reference to exactly one reference in the observed system, scoped to a tenant and an account. Nothing is joined by amount, time or similarity. By default the observed reference must be the claim's own id (`"mapping": "same_system"`). Linking two different ids, such as a refund id to a processor id, must be declared with `"mapping": "cross_system"` and a `basis` stating the evidence for the link; a matching record alone does not establish it. A missing, mismatched, malformed or multi-valued binding stays visible as `unknown` or `unresolved`. Records for another tenant or account are dropped before they are read, so they cannot fail a run or appear in its errors. Times keep their precision to the nanosecond.

The result is a finding (`kizari.finding/0.1`, rule `reconcile/0.1`). It carries a status (`confirmed`, `contradicted`, `pending`, `unknown`, `unresolved`), a reason code, the cited records, contradictions with both sources, the exports used (with SHA-256) and limitations. `unknown` never means the action failed. A finding is the same for the same inputs, whatever order the records and exports arrive in.

The matcher core does not branch on the kind of action. Family comparators handle the comparison:

* `money.refund` compares status, amount in integer minor units and an explicit currency. Unlike currencies are never compared by amount.
* `record.update` compares the written value at the linked revision. The record must be named on both the claim and the bound observation. A later revision is reported as later state and never disproves a historical write, and in the same id space only the signed revision itself can confirm or contradict the write, whatever history the export holds.
* `message.send` compares the status, the recipient and, when both sides carry one, the channel and a digest of the content. A provider's `sent` confirms a handoff only, a bounce contradicts, and message text is never read or put in a finding.
* `access.change` compares a grant or revoke of one permission for one principal. The principal must be named on both sides. A different permission, resource or action contradicts the claim; a later reversal is reported as later state.

Adapters that fetch exports from real systems are not part of this package.

Recompute the shipped synthetic examples (10 refund cases and 7 record cases) and compare them with the expected findings (from the `python/` directory of the [repository](https://github.com/Kizari-AI/kizari)):

```
kizari reconcile examples/reconcile/cases/*.json --check examples/reconcile/expected
```

The export file format, and the field mappings for Stripe refunds and Zendesk ticket audits, are in [outcome-exports.md](https://github.com/Kizari-AI/kizari/blob/main/python/docs/outcome-exports.md).

`--out DIR` writes one finding per case; it may not be the `--check` directory. With a single case and no flags, the finding is printed. Case files are described in `kizari/outcomes/case.py`, and `examples/reconcile/make_examples.py` regenerates the examples byte for byte.
