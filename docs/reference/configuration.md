# Configuration

## Environment variables

| Variable | Used by | Meaning |
| --- | --- | --- |
| `KIZARI_API_KEY` | `HttpSink` (Python and TypeScript), CLI | API key for hosted Kizari. Takes precedence over a saved login |
| `KIZARI_INGEST_URL` | `HttpSink`, CLI | Ingest address. For hosted Kizari: `https://api.kizari.us` |
| `KIZARI_APP_URL` | `kizari login` | Workbench address. Default `https://app.kizari.us` |
| `KIZARI_CUSTOMER_SALT` | `Recorder` (Python and TypeScript), `kizari customers key` | Salt for hashing end customer ids (at least 16 bytes). Unset: ids are recorded as given. See [End customers](../guides/end-customers.md) |
| `KIZARI_NO_HINTS` | CLI | Set to `1` to turn off the one-line hint about `kizari login` |

The names `KIZARI_KEY_FILE` and similar used in examples in this documentation are your own application's settings, not variables the package reads. The signing key is always passed explicitly as a `signer`.

## Files

| Path | What |
| --- | --- |
| `~/.config/kizari/credentials.json` | The login saved by `kizari login` (mode 0600). Removed by `kizari logout` |
| `<sink dir>/<run_id>/events.jsonl` | A run's envelopes, one per line |
| `<sink dir>/<run_id>/blobs/<sha256>` | Payloads |
| `<sink dir>/<run_id>/anchors/<anchor_id>.json` | Anchors written by `kizari anchor` |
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
| Recording to files, verifying, bundling with `--no-anchor`, importing, authority, reconcile, harm | Nothing |
| `kizari anchor`, `kizari bundle` without `--no-anchor` | Public timestamp authorities: DigiCert and Sectigo by default |
| `kizari login`, `whoami`, `push`, `HttpSink` | Hosted Kizari, or the deployment you configured |

The packages collect no usage data.

## Versions and compatibility

| Thing | Version |
| --- | --- |
| `kizari` (PyPI) | 0.4.0, Python 3.10 to 3.13 |
| `@kizari/recorder` (npm) | 0.4.0, Node 20 or later |
| Event schema | 0.1 |
| Evidence bundle | 0.1, and 0.2 when findings or exhibits are sealed |
| Anchor | `kizari-anchor/0.1` |
| Finding | `kizari.finding/0.1`, rules `reconcile/0.1` and `authority/0.1` |

A newer verifier keeps verifying older formats.
