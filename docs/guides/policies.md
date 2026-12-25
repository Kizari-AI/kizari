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

A check of kind `requires_grant` says instead that a tool call it matches needs a [grant of authority](authority.md) (see [Calls that need a grant](#calls-that-need-a-grant)). A version with such a check has the format `kizari-policy/2`; every other version is still written as `kizari-policy/1`, byte for byte as before. Releases before 0.3.0 refuse a `/2` version, so upgrade before you check a history that holds one.

`scope` limits the policy. `agents` and `tools` name agent ids and tools; an empty list means every one. Two more keys are optional and written only when given: `groups` names [agent groups](agents.md#groups) by short name, and `environments` names the environments a recorder states (`production`, `staging`). See [Policies for a group](#policies-for-a-group). Releases before 0.4.0 refuse a version that has either key, rather than read it as covering every agent, so upgrade before you check such a history.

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

## Policies for a group

A policy can cover the agents that do one job instead of a list of ids:

```json
"scope": {"agents": [], "tools": [], "groups": ["refunds"], "environments": ["production"]}
```

With both `agents` and `groups` empty, the policy covers every agent. Otherwise it covers the agents it names and the members of the groups it names. Membership is decided for each event by the group version in force when the recorder wrote the event, with the agent id, environment and labels that the run's `run.start` stated, so moving an agent into a group today does not change what was true of last week's runs. `environments` narrows either case to runs that stated one of them; a run that stated no environment is outside.

A flag of such a policy lists the groups, each with its version, that put the agent in scope (`groups`), or none when the policy names the agent itself. When the answer depends on a group whose history is not at hand, the check is not made (reason `group`), never passed.

`kizari policy check` takes the group histories exported from the Workbench with `--group`, one file per group:

```sh
kizari policy check refunds.history.json runs/RUN_ID --group refunds.group.json
```

A group history whose versions do not match their content hashes is not used. Group versions are not chained like policy versions, so the hashes show each version is the text it names, not that none was left out.

## Policies for an end customer or a segment

If your recorder labels runs with the [end customer](end-customers.md) they served, a policy can be limited to some of them:

```json
"scope": {"agents": [], "tools": [], "customers": ["acct_acme"], "segments": ["enterprise"]}
```

- `customers` holds the ids as your recorder writes them, the `h1:` keys when ids are hashed. An account stands for its people too: a run labelled with a person of `acct_acme` is covered.
- `segments` covers a run when its end customer, or that end customer's account, was in one of these segments when the event was recorded. A later change of segment does not change earlier results.
- A run is covered if either list matches. Agents, groups and environments still apply as well.
- A run with no end customer recorded is outside such a policy, so its checks are not applied to that run. If a rule must hold whoever the run was for, write it as a policy without `customers` and `segments`; its agents, groups and environments still limit it.

`kizari policy check` reads the end customer from the run itself. For `segments` it also needs the segment history of the end customer and of its account. Download it from the end customer's page in the Workbench and pass each file:

```sh
kizari policy check history.json runs/RUN_ID --customer u_991-segments.json --customer acct_acme-segments.json
```

Without a file it needs, the check is reported as not made, never as passed. The file is the store's own list of changes. It is not a hash chain, so it cannot show that no change was left out. A flag names the end customer or segment that put the run in scope.

These two keys keep the policy format in use (`kizari-policy/1` or `/2`). Releases before the one that added them refuse such a version instead of reading it as one that is not limited by end customer.

## Calls that need a grant

A policy can say that a tool call needs a grant of authority, for example "every refund over 100 USD is made under a grant":

```json
{"id": "refund-needs-grant", "kind": "requires_grant",
 "predicate": {"v": 1, "event": "tool.call", "tool": "issue_refund",
               "where": [{"path": "args.amount_usd", "op": "gt", "value": 100}]}}
```

The predicate matches tool calls only. A matching call must cite a grant: an `authority.use` event recorded after it as its child (`with kizari.use_grant(...)` around the call, or `record_use(call_id, grant_id)` afterwards). A call that cites none is flagged. Whether the grant it cites covers the call is the authority rule's question (`authority/0.2`), so a call that cites a grant gets no flag from this check, and an authority flag if the grant does not cover it. The rules are named `policy-grant/0.1`.

A citation can be recorded after its call, so a run's calls are only held against these checks once the run has ended (a `run.end` event). `kizari policy check` lists the calls of a run without `run.end` as waiting and exits 3. On hosted Kizari a run that has not ended is also checked once it has had no new event for an hour; if it carries on after that, its new calls are checked again when it ends or goes quiet. A citation recorded more than an hour after its call in a run that never ends is not waited for. Until a run is checked, its calls are counted as not decided on the Monitoring page, which is neither a flag nor a pass.

Such a flag is a policy flag: it names the policy version and the check that asked for the grant, and it is listed, kept and sent to your alerts like any other.

Trying a draft on stored runs in the Workbench holds the runs against its harm checks only. The result says how many checks that need a grant were not tried, and its comparison with the saved policy leaves out the saved policy's grant flags.

## Keeping policies in a repository

On hosted Kizari you can keep your policies as files in a Git repository and let your CI write them on every merge. Kizari gets no access to the repository: your CI sends the files.

1. Write each policy as a `kizari-policy/1` (or `/2`) JSON file (the same fields as above: `format`, `title`, `text`, `scope`, `checks`), for example `policies/refunds.json`.
2. In the Workbench, under Settings, API keys, an owner or admin creates a key with the role **Policy**. A policy key writes policy versions and nothing else: it cannot send runs or read anything. Store it as a secret in the repository, for example `KIZARI_POLICY_KEY`.
3. Add a workflow that runs `kizari policy push` when the main branch changes:

```yaml
name: Policies
on:
  push:
    branches: [main]
    paths: ["policies/**"]
jobs:
  push:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - run: pip install kizari
      - run: kizari policy push policies/ --retire-missing
        env:
          KIZARI_API_KEY: ${{ secrets.KIZARI_POLICY_KEY }}
          KIZARI_INGEST_URL: https://api.kizari.us
```

What happens on each push:

- Each file is one policy, named by its repository and path. A new path starts a new policy. A changed file becomes a new version of the same policy. A file whose text has not changed writes nothing (formatting does not count: files are sent in canonical form).
- Each version's note says where it came from, for example "From acme/policies at commit 4f2c..., file policies/refunds.json". The note is part of the version hash, so it is kept with the version for good. The policy's page in the Workbench shows the repository, path and last commit.
- With `--retire-missing`, a policy whose file was removed from the repository is retired, before any new file is added, so renaming a file works even at your plan's limit. Without it, removed files are left as they are. If a folder cannot be read, the command stops and sends nothing, so a policy is never retired because its file was skipped.
- The push is all or nothing. If one file is not a valid policy, or the new policies would go over your plan's limit, nothing is written and the command fails, so the CI run shows it.
- The repository is where these policies are kept. If someone retires such a policy in the Workbench while its file is still in the repository, the next push makes it active again. Change the file instead.

The commit and repository are what your CI states. Kizari records them as sent and does not check them against the repository. `kizari policy push --dry-run` checks the files and shows what would be sent without sending anything. Outside GitHub Actions, pass `--repo` and `--commit` (the commit defaults to `git rev-parse HEAD`).

## The monthly record

Hosted Kizari writes one for your organisation in the hour after each calendar month (UTC) ends; download it from Policies > Monthly records in the Workbench. For each month, a record in the format `kizari-policy-month/1` lists every policy that had a version written by the end of the month:

- `head`: the latest version written by the end of the month, by number and hash.
- `in_force`: which version applied over which part of the month. A retirement is listed with the state `retired`.
- `written`: the versions written during the month.
- `acknowledgements`: who recorded that they read which version during the month, members of your organisation and customers who used a link. A customer is named by a hash of their email address (`email_hash`), not the address, so you can share the record outside your organisation. Someone who knows the address can confirm it: the hash is SHA-256 over the canonical JSON of `kind` (`kizari-ack-email/1`), `tenant_id` and the address trimmed and in lower case. A common address can be guessed by trying it, so treat the hash as hiding the address, not as encryption.
- `flags`: how many policy flags were raised during the month, and on how many runs.

The record has a hash (`record_hash`) over everything except the hash itself, the anchors and the signatures. That hash is timestamped by public timestamp authorities, the same way as policy versions, so a record cannot be changed afterwards without it showing. A record is only made once its month has ended, and a timestamp from before the end of the month is reported as a problem.

Check a record offline:

```bash
kizari policy month record-2026-12.json --history refunds.json --history discounts.json
```

For each history you give, the command works out `head`, `in_force` and `written` again and compares them with the record. It also checks that every acknowledgement names a real version by its hash. Versions cannot be backdated, so a version written after the month cannot change what that month's record says. A policy whose history you did not give is listed as not worked out again.

### Kizari's signature on a record

Once a record is timestamped, hosted Kizari signs its hash with an Ed25519 key that stays inside AWS KMS. The downloaded file carries the signature under `signatures`: the key's id (`key_id`), the time Kizari states it signed (`signed_at`) and the signature (`sig`). Records made before signing started are signed later, so `signed_at` can be well after `made_at`.

Check it with Kizari's record signing key. The option `--signer-key` needs `kizari` 0.6.0 or later. Kizari has not published this key yet:

```bash
kizari policy month record-2026-12.json --signer-key ed25519:...
```

With `--signer-key`, a record that is unsigned, signed by another key, or whose signature does not verify is a problem and the command exits 1. Without it, a signature is reported as not checked. Take the key from Kizari, not from whoever gave you the record.

The signature shows that the record came from Kizari. It does not show that the record is complete or that what it states is true, and `signed_at` is Kizari's word; the outside time is the timestamp's.

The signed bytes are the canonical JSON of `kind` (`kizari-policy-month-signature/1`), `record_hash` and `signed_at`.

### What the record keeper states

The acknowledgements and flag counts are what Kizari stored. The record lists them under `stated`: a history can confirm that an acknowledgement names a version that exists, not that the person read it, and the flag counts cannot be recomputed without the runs.

## Comparing a policy with an agent's prompt (assisted)

A policy can say one thing and the agent's system prompt another. An assisted review (format `kizari-policy-prompt/1`) puts one policy version next to one recorded system prompt. A language model splits the policy into requirements and says for each whether the prompt states it (`stated`, `partly`, `conflicts`) or not (`not_found`), quoting both texts.

This is a reading aid. A review is not a finding, a flag or a verdict, and it is always marked `assisted`.

What the code does with the model's answer:

- Each quoted passage is looked up in the policy and in the prompt. A point with a passage that is not there is listed as `unconfirmed`, with the reason and what the model claimed.
- Policy lines that no point quotes are listed under `unaddressed`, so you can see what the answer skipped.
- The answer is kept word for word under `answer`, so that it can be read again later. An answer that is not in the form asked for is refused, not read in part.

`kizari.policy_prompt.build_request` gives the text to send to a model and `build_review` makes the review from its answer. The package never calls a model itself. Hosted Kizari runs the comparison on your organisation's own model key and gives you the review to download; see [the Workbench](../hosted/workbench.md#policies-and-prompts).

Check a review offline:

```bash
kizari policy prompt review.json --history refunds.json --prompt system-prompt.txt
```

With the history and the prompt, the command reads the model's answer again and compares the result. Use `--payload` instead of `--prompt` to read the prompt from the recorded payload.

What a check does not show:

- That the model judged a point well, or that a requirement listed as `not_found` is truly missing. Read the passages yourself.
- That the named model wrote the answer. The review records what was stated when it was made.
- That the agent followed the prompt or the policy.
- That the prompt did not steer the model. The prompt is untrusted text and is passed to the model as material to compare, which lowers that risk but does not remove it.

**A review is as sensitive as the prompt.** It has no field for the prompt, only its hash, but `answer` holds everything the model wrote, and the model read the whole prompt. It can repeat any part of it, also in places the listed points do not show, such as a long note or a key nobody asked for. Store and share a review as you would the prompt itself.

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
