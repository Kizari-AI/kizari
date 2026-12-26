# Command line

The `kizari` command ships with the Python package: `pip install kizari`. Every command has `--help`.

## Summary

| Command | What it does | Network |
| --- | --- | --- |
| `kizari keygen OUT` | Write a new Ed25519 seed to `OUT` (mode 0600) and print the public key | none |
| `kizari keyd --key-file F --socket S` | Run the signing sidecar on a Unix socket | none |
| `kizari verify TARGET` | Verify an evidence bundle, a run directory or an `events.jsonl` file | none |
| `kizari bundle RUNS... --out FILE` | Pack run directories into one evidence bundle | timestamp authorities, unless `--no-anchor` |
| `kizari anchor RUNS...` | Timestamp runs with public RFC 3161 authorities | timestamp authorities |
| `kizari verify-report REPORT` | Verify a signed report, its PDF and its evidence bundle | none |
| `kizari review FOLDER` | Check a signed report with its evidence and sign a second review of it into `review.json` | none |
| `kizari import SOURCE FILE` | Turn an OpenTelemetry, LangSmith or Langfuse export into runs | none |
| `kizari authority SPEC RUNS...` | Check each recorded action against the grant that allowed it | none |
| `kizari grant verify HISTORIES...` | Check grant histories: the chain of versions and issuer signatures | none |
| `kizari grant check RUNS... --grants HISTORY` | Check each tool call against the grant it cites (`authority/0.2`) | none |
| `kizari grant issue FILE`, `amend GRANT_ID FILE`, `revoke GRANT_ID` | Record a grant in hosted Kizari with a grant key | hosted Kizari |
| `kizari reconcile CASES...` | Compare recorded claims with independent exports | none |
| `kizari harm PREDICATE RUNS...` | Apply a harm predicate to runs | none |
| `kizari policy verify HISTORY` | Check an exported policy history: every version hash and the order | none |
| `kizari policy check HISTORY RUNS...` | Apply a policy's machine checks to recorded runs | none |
| `kizari policy month RECORD` | Check a monthly policy record: its hash, its timestamp, and what the policy histories show | none |
| `kizari policy prompt REVIEW` | Check an assisted review of a policy against an agent's prompt: its hash and the passages it quotes. Calls no model | none |
| `kizari policy push PATHS...` | Send policy files from a repository to hosted Kizari with a policy key | hosted Kizari |
| `kizari groups push PATHS...` | Send agent group files from a repository to hosted Kizari with a policy key | hosted Kizari |
| `kizari aws cloudtrail FILES... --out F` | Turn CloudTrail log files into an outcome export (family `cloud.api_call`) for one AWS account | none |
| `kizari aws bedrock FILES... --out F` | Keep Bedrock model invocation log files as a vendor log | none |
| `kizari vendor-log FILE` | Read a vendor log (a model vendor's compliance API answers kept with a case): conversations, tool calls and gaps | none |
| `kizari agents declare` | Build a signed inventory of an agent and its tools. Sent only with `--send` | hosted Kizari, only with `--send` |
| `kizari agents verify INVENTORY` | Check an inventory file against the keys you trust | none |
| `kizari customers key ID...` | Print the key an end customer id is recorded under with `KIZARI_CUSTOMER_SALT` | none |
| `kizari customers verify RECORD` | Check the activity record of an end customer, and its runs against an evidence bundle | none |
| `kizari customers sync FILE` | Send your list of end customers (names, references, segments) from a CSV file | hosted Kizari, with an ingest key |
| `kizari sync langfuse` | Send finished traces of a Langfuse Cloud or self-hosted v4 project as runs | your Langfuse, and hosted Kizari |
| `kizari login` | Sign in or sign up in the browser, and save a send only API key | hosted Kizari |
| `kizari whoami` | Show which organisation and key are in use | hosted Kizari |
| `kizari push RUNS...` | Upload recorded run directories | hosted Kizari |
| `kizari logout` | Forget the saved API key | none |

`kizari replay` and `kizari sign` belong to the hosted service. In the open package they only print a message saying so.

## verify

```bash
kizari verify runs/<run_id> --key "$(cat agent.pub)"
kizari verify case.zip --key ed25519:... --exporter-key ed25519:...
kizari verify runs/imported/<run_id> --allow-unsigned
```

| Flag | Meaning |
| --- | --- |
| `--key KEY` | Trusted public key, `ed25519:<base64url>`. Repeatable |
| `--exporter-key KEY` | Trusted bundle exporter key (bundles only) |
| `--require-signed` | Fail if any event is unsigned |
| `--require-exporter-signature` | Fail if the bundle manifest is not signed by a trusted exporter |
| `--allow-unsigned` | Treat unsigned events as a warning |
| `--allow-open` | Allow a run without `run.end` |
| `--blobs DIR` | Payload directory, if not next to the events file |
| `--head HASH` | Expected head hash |
| `--anchor FILE` | Anchor file kept outside the run or bundle. Repeatable |
| `--tsa-roots FILE` | PEM file of timestamp roots to trust instead of the pinned ones |
| `--prior BUNDLE` | Earlier bundle, to check the history of exhibits. Repeatable |
| `--json` | Machine-readable result |

Exit code 0 means no errors. See [What verification proves](../concepts/verification.md).

## bundle

```bash
kizari bundle runs/<run_a> runs/<run_b> --out case.zip --key ed25519:... --case-id cs_1 --title "Refund incident"
```

Flags: `--out` (required), `--key`, `--case-id`, `--title`, `--withhold HASH=REASON`, `--sign-key FILE`, `--exporter NAME`, `--no-anchor`, `--tsa`, `--tsa-url NAME=URL`, `--tsa-roots FILE`, `--anchor FILE`, `--reconcile CASE`, `--authority SPEC`, `--policy CITATION`, `--grants HISTORY`, `--exhibit ID=PATH`, `--prior BUNDLE`. See [Evidence bundles](../guides/bundles.md).

## anchor

```bash
kizari anchor runs/<run_a> runs/<run_b>      # writes runs/<run>/anchors/<anchor_id>.json
kizari anchor --bundle case.zip              # writes case.<anchor_id>.anchor.json next to the bundle
```

Flags: `--bundle FILE`, `--out FILE`, `--tsa digicert|sectigo`, `--tsa-url NAME=URL`, `--tsa-roots FILE`. See [Anchors](../guides/anchors.md).

## verify-report

```bash
kizari verify-report report.json --pdf report.pdf --bundle case.zip --key ed25519:<investigator key>
```

Flags: `--pdf FILE`, `--bundle FILE`, `--key KEY`, `--bundle-key KEY`, `--review FILE`, `--reviewer-key KEY`, `--anchor FILE`, `--tsa-roots FILE`, `--json`. `--review` is needed for reports issued for an insurer or a dispute. See [Investigation reports](../guides/reports.md).

## review

```bash
kizari review . --key ~/.kizari/reviewer.key --reviewer "Full Name" --investigator-key ed25519:<investigator key> --conflicts none --decision approve --confirm <check>
```

The folder holds `report.json`, `report.pdf` and `case.zip`. Flags: `--key FILE`, `--reviewer NAME`, `--investigator-key KEY`, `--bundle FILE`, `--bundle-key KEY`, `--decision approve|return`, `--confirm CHECK`, `--conflicts TEXT`, `--notes-file FILE`, `--reviewed-at TIME`, `--out FOLDER`. An approval needs every check confirmed; `kizari review --help` lists them. Needs `kizari` 0.7.0 or later. See [Investigation reports](../guides/reports.md).

## import

```bash
kizari import otel export.json --out runs/imported      # also: langsmith, langfuse
```

`--out` defaults to `runs/imported`. `kizari import SOURCE --help` shows a source's own options. See [Importing traces](../guides/importers.md).

## authority, reconcile, harm, policy

```bash
kizari authority refund-spec.json runs/*/ --key "$(cat agent.pub)" [--json]
kizari grant verify grants/*.json [--issuer-key KEY] [--tsa-roots PEM] [--json]
kizari grant check runs/*/ --grants grants/g1.json [--require TOOL] [--key KEY] [--issuer-key KEY] [--json]
kizari grant issue terms.json [--by WHO] [--by-kind human|system] [--json]
kizari grant amend GRANT_ID changes.json [--note TEXT] [--by WHO] [--by-kind human|system] [--json]
kizari grant revoke GRANT_ID [--note TEXT] [--by WHO] [--by-kind human|system] [--json]
kizari reconcile cases/*.json [--out findings/] [--check expected/]
kizari harm predicate.json runs/<run_id> [--json]
kizari policy verify history.json [--head HASH] [--at TIME] [--tsa-roots PEM] [--json]
kizari policy check history.json runs/<run_id> [--head HASH] [--group GROUP.json ...] [--customer SEGMENTS.json ...] [--json]
kizari policy month record.json [--history FILE ...] [--signer-key KEY ...] [--tsa-roots PEM] [--json]
kizari policy prompt review.json [--history FILE] [--prompt FILE | --payload FILE] [--json]
kizari policy push policies/ [--repo OWNER/NAME] [--commit SHA] [--ref REF] [--root DIR] [--retire-missing] [--dry-run] [--json]
kizari groups push groups/ [--repo OWNER/NAME] [--commit SHA] [--ref REF] [--root DIR] [--retire-missing] [--dry-run] [--json]
```

- `authority` exits 1 if any action is `not_authorized` or `unknown`. The run must verify first.
- `grant verify` exits 1 if a history's chain is broken, a signature does not verify, a version's issuer identity rests on a key that was not given with `--issuer-key`, or an attached timestamp anchor does not verify or does not fit. It prints the time by which each version is shown to have existed. `grant check` exits 1 if any call is `not_authorized` or `unknown`; every run must verify first. See [Authority checks](../guides/authority.md#standing-grants).
- `reconcile --check DIR` compares each finding byte for byte with `DIR/<case>.json` and exits 1 on any difference.
- `harm` exits 1 if at least one run is harmful.
- `policy verify` exits 1 if any version does not match its hash, the order is wrong, or an attached timestamp anchor does not fit. It prints the time by which each version is shown to have existed. See [Policies](../guides/policies.md).
- `policy push` reads every `*.json` file under the paths given, checks each one as a `kizari-policy/1` or `/2` policy and sends them all in one request with the key in `KIZARI_API_KEY` (a policy key). A changed file becomes a new version of its policy; an unchanged one writes nothing. It exits 2 when a file is not a valid policy or the source is not named (nothing is sent) and 1 when the server refuses the push (nothing is written). See [Policies](../guides/policies.md#keeping-policies-in-a-repository).
- `groups push` does the same for agent groups: every `*.json` file must be a `kizari-group/1` group, and its file name without `.json` is the group's short name (`groups/refunds.json` is the group `refunds`). Two files for one short name stop the push. So does finding no files, even with `--retire-missing`: retire the last group in the Workbench. A group changed in the Workbench gets the file's rules again on the next push. Exit codes as for `policy push`. See [Agent inventory](../guides/agents.md#groups-in-a-repository).
- `policy month` exits 1 if the record does not match its hash, an attached timestamp anchor does not verify or does not fit, a history given shows other versions in force or written than the record lists, or, with `--signer-key`, the record carries no valid signature by a key given. It exits 2 when a file cannot be read. See [Policies](../guides/policies.md#the-monthly-record).
- `policy prompt` exits 1 if the review does not match its hash, or if the history or prompt given is not the one reviewed or gives another result when the model's answer is read again. It exits 2 when a file cannot be read. It never checks the model's judgement. See [Policies](../guides/policies.md#comparing-a-policy-with-an-agents-prompt-assisted).
- `policy check` exits 1 if a check of the version in force at an event matches that event, 3 if nothing matched but some check could not be made (payload missing or not matching its hash, agent not known, event time not readable), and 2 if the history does not check out. A match is a flag, not a finding.

See [Authority checks](../guides/authority.md), [Reconciliation](../guides/reconcile.md) and [Harm predicates](../guides/harm.md).

## vendor-log

```bash
kizari vendor-log vendor-log.json [--json [--full]]
```

Reads a `kizari-vendor-log/0.1` file, as kept with a case when conversations are imported from Claude Enterprise's Compliance API, or as written by `kizari aws bedrock`. It prints who and which time window the log covers, the conversations, messages and tool calls the vendor's answers hold, and every gap the answers show: tool inputs or results the vendor shortened, notes the app added that the vendor does not export, deleted chats, failed requests and lists that stopped before their end. It never says the log is complete. Thinking, system prompts, tool definitions and images are never in a vendor's answers.

A vendor log is the vendor's own account of a conversation, not a recording, and nothing in it is signed by the agent's operator. It exits 2 if the file itself is not well formed (repeated keys, a missing header field, requests out of order).

## aws

```
kizari aws cloudtrail FILES... --tenant T --account 111122223333 --out export.json [--export-id ID] [--exported-at TIME] [--synthetic]
kizari aws bedrock FILES... --tenant T --account 111122223333 --from TIME --to TIME --out log.json [--log-id ID] [--synthetic]
```

Both read files you downloaded (`aws s3 cp --recursive`, `aws cloudtrail lookup-events`), gzipped or not; a folder is searched in name order. Neither calls AWS. `cloudtrail` writes an outcome export of family `cloud.api_call`: one record per event, bound by the request id, with the service, operation, error code, caller, region and whether the call was read only. Request parameters are not copied. `bedrock` writes a vendor log of source `aws-bedrock`; read it with `kizari vendor-log`. Events and records for another account are left out and counted, and never written; so are CloudTrail events that name no recipient account and Bedrock records outside the window. A file that cannot be read one way, or a Bedrock set with no call in scope, stops the command (exit 2) and nothing is written. Mappings: `outcome-exports.md` and `vendor-logs.md` in the package.

## agents

```bash
kizari agents declare --agent ID [--agent-version V] [--framework NAME] [--tool NAME]... [--sign-key FILE] [--out FILE] [--send]
kizari agents verify inventory.json [--key PUB]... [--json]
```

- `agents declare` prints the inventory, or writes it with `--out`. It contacts nothing unless `--send` is given; then it sends the inventory to the organisation you are logged in to.
- `--agent-version`, `--framework` and `--tool` describe one agent. Declare several agents one at a time.
- `agents verify` exits 0 only if the inventory is signed by a key given with `--key`, 1 if it is unsigned, signed by another key or does not match its signature, and 2 if the file is not a well formed inventory.

An inventory is what the declarer said, not proof that the list is complete. See [Agent inventory](../guides/agents.md).

## customers

```bash
kizari customers key ID...
```

- Prints the key each end customer id is recorded under with the salt in `KIZARI_CUSTOMER_SALT`, one per line. It contacts nothing.
- Exits 2 if `KIZARI_CUSTOMER_SALT` is not set (ids are then recorded as they are) or an id is not a valid label.

```bash
kizari customers sync customers.csv [--hash] [--dry-run] [--json]
```

- Reads a CSV file with an `id` column and any of `account`, `kind`, `name`, `external_ref`, `segment` and `attr:<name>`, and sends it to your organisation in batches of 1,000 rows. The key saved by `kizari login` can only send runs, so set `KIZARI_API_KEY` to an ingest key made in the Workbench under Settings, API keys, and `KIZARI_INGEST_URL` to `https://api.kizari.us`.
- `--hash` replaces each id and account with its key under `KIZARI_CUSTOMER_SALT`, as the recorder does, so names attach to hashed end customers and raw ids are not sent.
- `--dry-run` shows what would be added and changed, and changes nothing.
- An empty cell leaves a field as it is. A row never changes the kind or account that runs recorded; the output says when one was kept.
- Exits 2 if the file cannot be read, 1 if the server refused a batch or a row (for example over the plan's limit), 0 otherwise.

```bash
kizari sync langfuse [--host URL] [--project ID] [--since 7d] [--dry-run] [--retry-failed] [--state DIR] [--allow-http] [--json]
```

- Sends finished traces of one Langfuse project to your organisation as unsigned imported runs, inputs and outputs included. See [Sync from Langfuse](../guides/importers.md#sync-from-langfuse).
- Reads `LANGFUSE_SECRET_KEY`, and `LANGFUSE_PUBLIC_KEY` or `LANGFUSE_PROJECT_ID`. The address is `--host`, `LANGFUSE_BASE_URL` or `LANGFUSE_HOST`. It must use https unless it is this machine or you add `--allow-http`.
- `--dry-run` reads Langfuse and counts what would be sent. It sends nothing.
- `--retry-failed` also tries the traces again that were set aside as failed.
- Exits 2 if a setting is missing, 1 if the sync stopped or a trace was refused or not confirmed, 0 otherwise, also when another sync of the project is still running.

```sh
kizari customers verify activity.json [--bundle evidence.zip ...] [--exporter-key KEY ...] [--key KEY ...] [--json]
```

- `--bundle` compares the record's runs with the evidence. A run the bundles do not hold is reported as not compared.
- `--exporter-key` is the published key of the record keeper. With it the record must carry a valid signature by that key. Without it a signature is reported as not checked.
- `--key` is a key you trust the runs to be signed with. Without it the keys inside the bundle are used, and the command says so.
- Exit code 0 means everything that was compared matches, 1 that something does not, 2 that the file could not be read.

See [End customers](../guides/end-customers.md).

## login, whoami, push, logout

```bash
kizari login --signing-key agent.pub
kizari whoami [--json]
kizari push runs/<run_id> [more runs]
kizari logout
```

| `login` flag | Meaning |
| --- | --- |
| `--signing-key FILE` | Also register this agent public key file, as printed by `kizari keygen` |
| `--label NAME` | Name for this machine's key in the Workbench. Default: the host name |
| `--no-browser` | Print the link without opening a browser |
| `--timeout SECONDS` | How long to wait for approval. Default 600 |
| `--paste` | Paste a key made in the Workbench at a hidden prompt. Needs `--url` |
| `--key-stdin` | Read a key made in the Workbench from stdin. Needs `--url` |
| `--url URL` | Ingest address. Default `https://api.kizari.us`, or `KIZARI_INGEST_URL` |
| `--app-url URL` | Workbench address. Default `https://app.kizari.us`, or `KIZARI_APP_URL` |

For another deployment give both `--url` and `--app-url`. With only one of them the command stops before it reads, opens or sends anything. See [Sending runs](../hosted/sending-runs.md).
