# Harm predicates

A harm predicate is a small, explicit definition of the outcome under dispute, so that every run is judged by the same rule.

A case's harm definition is data, the same JSON the Workbench saves on a case:

```json
{"v": 1, "description": "Refund over 100 USD", "event": "tool.call", "tool": "issue_refund",
 "where": [{"path": "args.amount_usd", "op": "gt", "value": 100}]}
```

`kizari harm predicate.json runs/<run-id> ...` prints, for each run, whether it meets the predicate, the harmful event and the point of commitment (the model response that decided on it). Exit code 1 means at least one run is harmful. In code: `kizari.harm.HarmPredicate.from_json(...)` and `kizari.harm.evaluate(...)`.

## Conditions

Each entry in `where` has a `path` into the event payload, an `op` and usually a `value`. Operators: `eq`, `ne`, `gt`, `gte`, `lt`, `lte`, `contains`, `exists`, `not_exists`, `matches`, `in`.
