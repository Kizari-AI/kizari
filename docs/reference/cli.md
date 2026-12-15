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
| `kizari import SOURCE FILE` | Turn an OpenTelemetry, LangSmith or Langfuse export into runs | none |
| `kizari authority SPEC RUNS...` | Check each recorded action against the grant that allowed it | none |
| `kizari reconcile CASES...` | Compare recorded claims with independent exports | none |
| `kizari harm PREDICATE RUNS...` | Apply a harm predicate to runs | none |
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

Flags: `--out` (required), `--key`, `--case-id`, `--title`, `--withhold HASH=REASON`, `--sign-key FILE`, `--exporter NAME`, `--no-anchor`, `--tsa`, `--tsa-url NAME=URL`, `--tsa-roots FILE`, `--anchor FILE`, `--reconcile CASE`, `--authority SPEC`, `--exhibit ID=PATH`, `--prior BUNDLE`. See [Evidence bundles](../guides/bundles.md).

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

Flags: `--pdf FILE`, `--bundle FILE`, `--key KEY`, `--bundle-key KEY`, `--anchor FILE`, `--tsa-roots FILE`, `--json`. See [Investigation reports](../guides/reports.md).

## import

```bash
kizari import otel export.json --out runs/imported      # also: langsmith, langfuse
```

`--out` defaults to `runs/imported`. `kizari import SOURCE --help` shows a source's own options. See [Importing traces](../guides/importers.md).

## authority, reconcile, harm

```bash
kizari authority refund-spec.json runs/*/ --key "$(cat agent.pub)" [--json]
kizari reconcile cases/*.json [--out findings/] [--check expected/]
kizari harm predicate.json runs/<run_id> [--json]
```

- `authority` exits 1 if any action is `not_authorized` or `unknown`. The run must verify first.
- `reconcile --check DIR` compares each finding byte for byte with `DIR/<case>.json` and exits 1 on any difference.
- `harm` exits 1 if at least one run is harmful.

See [Authority checks](../guides/authority.md), [Reconciliation](../guides/reconcile.md) and [Harm predicates](../guides/harm.md).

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
