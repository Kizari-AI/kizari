# Configuration

## Environment variables

| Variable | Used by | Meaning |
| --- | --- | --- |
| `KIZARI_API_KEY` | `HttpSink` (Python and TypeScript), CLI | API key for hosted Kizari. Takes precedence over a saved login. Which key a command needs is listed under [Kinds of key](../hosted/sending-runs.md#kinds-of-key) |
| `KIZARI_INGEST_URL` | `HttpSink`, CLI | Ingest address. For hosted Kizari: `https://api.kizari.us` |
| `KIZARI_APP_URL` | `kizari login` | Workbench address. Default `https://app.kizari.us` |
| `KIZARI_CUSTOMER_SALT` | `Recorder` (Python and TypeScript), `kizari customers key`, `kizari customers sync --hash` | Salt for hashing end customer ids (at least 16 bytes). Unset: ids are recorded as given. See [End customers](../guides/end-customers.md) |
| `LANGFUSE_SECRET_KEY`, `LANGFUSE_PUBLIC_KEY`, `LANGFUSE_PROJECT_ID`, `LANGFUSE_BASE_URL`, `LANGFUSE_HOST` | `kizari sync langfuse` | The Langfuse project to read. Its key is sent to Langfuse only |
| `KIZARI_NO_HINTS` | CLI | Set to `1` to turn off the one-line hint about `kizari login` |

The names `KIZARI_KEY_FILE` and similar used in examples in this documentation are your own application's settings, not variables the package reads. The signing key is always passed explicitly as a `signer`.

## Files

| Path | What |
| --- | --- |
| `~/.config/kizari/credentials.json` | The login saved by `kizari login` (mode 0600). Removed by `kizari logout` |
| `<sink dir>/<run_id>/events.jsonl` | A run's envelopes, one per line |
| `<sink dir>/<run_id>/blobs/<sha256>` | Payloads |
| `<sink dir>/<run_id>/anchors/<anchor_id>.json` | Anchors written by `kizari anchor` |
| `<sink dir>/agents/<hash>.json` | Inventories written by `recorder.declare` with a `FileSink` |
| `agent.key`, `agent.pub` | Signing seed (secret) and public key, wherever you keep them |

## What to keep out of version control

```gitignore
*.key
runs/
.env
```

## Network use

| Action | Contacts |
| --- | --- |
| Recording to files, verifying, bundling with `--no-anchor`, importing, authority, reconcile, harm, `grant verify`, `grant check`, `policy verify`, `check`, `month` and `prompt`, `aws`, `vendor-log`, `agents declare` without `--send`, `customers key` | Nothing |
| `kizari anchor`, `kizari bundle` without `--no-anchor` | Public timestamp authorities: DigiCert and Sectigo by default |
| `kizari login`, `whoami`, `push`, `HttpSink`, `agents declare --send`, `customers sync`, `policy push`, `groups push`, `grant issue`, `amend` and `revoke` | Hosted Kizari, or the deployment you configured |

The packages collect no usage data.

## Versions and compatibility

These pages describe the package versions below. [PyPI](https://pypi.org/project/kizari/) and [npm](https://www.npmjs.com/package/@kizari/recorder) show the newest version you can install.

| Thing | Version |
| --- | --- |
| `kizari` (PyPI) | 0.8.0, Python 3.10 to 3.13 |
| `@kizari/recorder` (npm) | 0.8.0, Node 20 or later |
| Event schema | 0.1 |
| Evidence bundle | 0.1, and 0.2 when findings or exhibits are sealed |
| Anchor | `kizari-anchor/0.1` |
| Finding | `kizari.finding/0.1`, rules `reconcile/0.1`, `authority/0.1`, `authority/0.2` (standing grants) and `policy-citation/0.1` |
| Policy | `kizari-policy/1`, and `/2` when a check needs a grant; exported as `kizari-policy-history/1`; rules `policy-check/0.1` and `policy-grant/0.1` |
| Monthly policy record | `kizari-policy-month/1` |
| Assisted policy and prompt review | `kizari-policy-prompt/1` |
| Grant of authority | `kizari-grant/1`; exported as `kizari-grant-history/1` |
| Investigation report | `kizari-report` 0.1, and 0.2 when it names its audience; second review `kizari-report-review/0.1` |
| Agent inventory | `kizari-agent-inventory/1` |
| Agent group | `kizari-group/1` |
| Activity record of an end customer | `kizari-customer-activity/1` |
| Vendor log | `kizari-vendor-log/0.1` |

What needs which release of `kizari`:

| Release | Adds |
| --- | --- |
| 0.1.1 | `kizari login` in the browser |
| 0.2.0 | Agent declaration, `kizari policy verify` and `check`, policy citations in bundles |
| 0.3.0 | End customer labels, `environment`, `instance` and `groups` on runs, grants of authority, checks that need a grant (`kizari-policy/2`), `kizari policy push`, `kizari aws`, `kizari vendor-log` |
| 0.4.0 | Policies for groups and environments, `kizari customers sync`, `kizari policy month`, `kizari policy prompt`, `kizari bundle --grants` |
| 0.5.0 | Policies for end customers and segments, `kizari policy check --customer`, `kizari customers verify`, `kizari groups push` |
| 0.6.0 | Reports that name their audience (report format 0.2), `kizari verify-report --review`, `kizari policy month --signer-key` |
| 0.7.0 | `kizari review`, `kizari sync langfuse` |
| 0.8.0 | `@kizari/recorder/vercel` (TypeScript) |

In TypeScript, end customer labels and `environment`, `instance` and `groups` need `@kizari/recorder` 0.3.0 or later.

A newer verifier keeps verifying older formats.
