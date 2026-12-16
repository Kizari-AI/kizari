# Policies

A policy is your organisation's own statement of a rule an agent must follow, for example "refunds above 100 USD need a manager's approval". Kizari keeps every version of it, so that later anyone can see which version applied on a given day.

A policy is never edited. Each change is a new version, and each version names the hash of the one before it. Retiring a policy is also a version. Nothing is deleted.

## What a version holds

The text of a version is JSON in the format `kizari-policy/1`:

```json
{"format": "kizari-policy/1",
 "title": "Refund limit",
 "text": "Refunds above 100 USD need a manager's approval.",
 "scope": {"agents": ["support-bot"], "tools": ["issue_refund"]},
 "checks": [{"id": "refund-over-100-usd", "kind": "harm",
             "predicate": {"v": 1, "event": "tool.call", "tool": "issue_refund",
                           "where": [{"path": "args.amount_usd", "op": "gt", "value": 100}]}}]}
```

`text` is the rule in plain words. `checks` is optional: each one is a [harm predicate](harm.md) that describes what a breach looks like in a recorded run. A policy with no checks is a written record only.

Around that text, a version records its number, the hash of the version before it, whether it is `active` or `retired`, the time it takes effect, the time it was written and who wrote it. The version hash covers all of these, so none can be changed afterwards without the hash changing.

## Checking a history

A policy's history can be downloaded as one file (`kizari-policy-history/1`). Check it offline:

```bash
kizari policy verify refund-limit-history.json
kizari policy verify refund-limit-history.json --at 2026-12-15T00:00:00Z
kizari policy verify refund-limit-history.json --head sha256:9f2c...
```

The command recomputes every hash and checks the order: version numbers, the link to the version before, that no version takes effect before it was written, and that each takes effect after the one before it. `--at` names the version in force at that time. Exit code 1 means something does not match.

In code: `kizari.policy.check_history(doc, head=...)` and `kizari.policy.in_force(doc, at)`. Both take `roots` to check the anchors against chosen timestamp roots, and `--at` on the command line uses the roots given with `--tsa-roots`.

## Timestamps from outside

The times in a history are written by the record keeper. To add a time that does not depend on the record keeper, the hosted store sends the hash of the latest version of each policy to public timestamp authorities once an hour, in a Merkle tree of their own in the same anchor format it uses for runs (see [Anchors](anchors.md)). Runs and policy versions never share a tree. An exported history carries the resulting anchor files under `anchors`.

`kizari policy verify` checks them with the history:

```text
version 1: existed by 2026-12-01T10:00:00Z (signed by DigiCert, Sectigo; anchor anc_...)
version 2: existed by 2026-12-20T10:00:00Z (signed by DigiCert, Sectigo; anchor anc_..., through version 3 which names it)
version 3: existed by 2026-12-20T10:00:00Z (signed by DigiCert, Sectigo; anchor anc_...)
```

- "Existed by" is an upper bound. The version was written no later than that time. It can have been written up to an hour earlier, or longer if the hourly run was late.
- A version replaced within the hour has no leaf of its own. It is covered through the later version, which names it by hash.
- A version with no anchor yet is reported as having no timestamp from outside. That is not an error.
- "Signed by" counts certificates, not names. Each signer is the certificate that signed a verified token, listed once by its SHA-256 fingerprint (`signers` in `--json`). The names an anchor file gives its tokens are written by whoever made the file, so they appear only as `labels`: the same token repeated under two names is one signer.
- An anchor that does not verify, that holds a different hash than the history, or that predates the written time of its version by more than five minutes is a problem, and the command exits 1.

The leaf for a version has kind `policy-version`, subject `kizari-policy-version/1:<organisation id>:<policy id>`, the version number and the version hash, in the anchor format `kizari-anchor/0.1`. Its leaf hash is the SHA-256 of a zero byte followed by the canonical JSON of `{"head", "kind", "seq", "subject"}`. A run leaf has no kind, so a run cannot stand in for a policy version whatever the run is called, and a proof that carries both a kind and a run id is refused.

## Citing a policy in a case

An evidence bundle can state which version of a policy was in force when a recorded event happened. The policy's exported history goes into the bundle as an exhibit, byte for byte, and a finding of kind `policy` names the run, the event and that exhibit.

```sh
cat > policy-at-refund.json <<'JSON'
{"history": "refund-limit.history.json", "run_id": "RUN_ID", "event_seq": 2}
JSON
kizari bundle runs/RUN_ID --out case.zip --key "$(cat agent.pub)" --policy policy-at-refund.json
kizari verify case.zip
```

The citation file takes `history`, `run_id`, `event_seq` (a whole number) and an optional `finding_id`. A file with any other field, a field given twice or a value of the wrong kind is refused and no bundle is written.

The finding's result holds the event (number, type and recorded time), the policy (organisation, id, number of versions, head hash) and the version that had taken effect by the event's time, with its hash. Its status is one of:

| Status | Meaning |
|---|---|
| `in_force` | A version had taken effect by the event's time and the policy was not retired. |
| `retired` | The latest version in effect at that time is a retirement. |
| `not_yet_in_force` | No version had taken effect yet. |

What the verifier does with it: it recomputes the history's hash chain from the exhibit and the citation from the bundled run, and fails the bundle if the sealed result differs. A history that does not check out, or that cannot be read one way (repeated JSON keys), is refused when the bundle is built.

What a citation does not state:

- It uses the time the recorder wrote on the event. That is the agent side's clock, not an outside timestamp.
- It does not check the anchors the history carries. Which timestamp roots to trust is the reader's choice, and a sealed result must not depend on it. Take the exhibit out of the bundle and run `kizari policy verify` on it to check them.
- It does not state that the agent was given the policy or followed it.
- The exhibit is the whole history, including versions written after the event.

The rules of a citation are named `policy-citation/0.1` in the finding. Readers older than this release do not know the finding kind and fail such a bundle with `finding_not_recomputable`.

## Checks on recorded runs

A version can carry machine checks: the recorded event that would break the rule, written as a [harm predicate](harm.md). `kizari policy check` applies the checks of an exported history to recorded runs.

```sh
kizari policy check refund-limit.history.json runs/RUN_ID
```

Each event is held against the version that had taken effect by the time the recorder wrote on that event, the same rule a citation uses. A retired policy, a time before the first version, and a policy whose scope names other agents or tools give nothing. The command prints each match with the event, the version and its hash, and exits 1 if any check matched. It exits 3 when nothing matched but some check could not be made, which is not the same as no match. A check is not made when the payload is not there, when the payload file does not match the hash the event names (the file is not used), or when the policy is for named agents and the run's first event, which names the agent, cannot be read. An event whose recorded time cannot be read is listed and held against no version. The rules are named `policy-check/0.1`.

A match is a flag. It says that a check matched what the agent recorded, by the recorder's clock. It is not a finding, and it does not say that the agent was given the policy or that harm was done.

The hosted service runs the same function on every run as it arrives and lists the flags under Monitoring in the Workbench. It only keeps the record. Nothing an agent does is blocked, delayed or refused because of a check.

## What the record shows, and what it does not

- It shows that these versions were written in this order, with this text, and that none was altered later.
- It does not show that an agent was given the policy. The instructions recorded in each run show what the agent was told.
- It does not show that the policy was followed. That is what checks against recorded runs and independent records are for.
- A history that was rewritten from the first version, or cut short, still agrees with itself. To rule that out, compare it with a head hash kept somewhere else, such as a report or an earlier download, using `--head`. A timestamp from outside narrows this further: a rewritten version would need a new anchor, with a later time.

## The hash, exactly

So that any language can recompute it, the version hash is the SHA-256 of eleven lines joined by a line feed (UTF-8, no line feed at the end):

```text
kizari-policy-version/1
<organisation id>
<policy id>
<version number>
<hash of the version before, empty for version 1>
<content hash: sha256 of the version text exactly as stored>
<active or retired>
<takes effect, as 2026-12-15T09:00:00.000000Z>
<written, in the same form>
<author>
<sha256 of the note>
```

Hashes are written as `sha256:` followed by 64 hex digits.
