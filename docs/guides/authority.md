# Authority checks

An authority check answers one question for every action in a run: did the record show a grant that allowed exactly this?

`kizari.authority` (rule `authority/0.1`) checks every recorded action against the grant it cites, offline and deterministically. A spec says which events are actions, grant requests and grant decisions, and where their fields are; [`examples/authority/refund-spec.json`](https://github.com/Kizari-AI/kizari/blob/main/python/examples/authority/refund-spec.json) is a worked example for refunds. A grant is never inferred from similarity: an action uses the grant it cites, or none. Only context the system implies but does not record (a currency) may be a spec constant; decisions, grant ids, objects and amounts are always read from the recorded events, and a spec that tries otherwise is refused before any verdict.

For each action the result is `authorized`, `not_authorized` (with every failed check: scope, expiry, currency, amount, cumulative amount, payee, use count, a decision recorded before the action), `no_grant_required` (under the spec's threshold), `duplicate_notification` (the same non-blank transaction reference seen again with identical facts, counted once; a reference repeated with different facts is `unknown` and names both records) or `unknown` (a field needed to decide is absent or unreadable). A grant is used once unless its request states `max_uses`, every use counts (including one whose amount cannot be read, which leaves the balance uncertain), amounts must be positive, only amounts in the grant's currency count against it, so one 10 USD approval cannot cover two 1,800 USD refunds. Money is compared in integer minor units with an explicit currency.

From the `python/` directory of the [repository](https://github.com/Kizari-AI/kizari):

```
kizari authority examples/authority/refund-spec.json examples/authority/runs/*/ \
    --key "$(cat examples/authority/runs/fixture-key.txt)"
```

The run must verify first. The command exits 1 if any action is `not_authorized` or `unknown`. `--json` prints the full report, including each grant and its uses.

## Recording so that authority can be checked

- Record every approval with `record_approval` (or the framework integration's approval helpers) and give it a `request_id`.
- Pass that id to the tool that acts, as an argument, so the recorded `tool.call` cites the grant it used.
- Put the amount, currency, payee and scope in the approval's `details`, so the check has something to compare.
