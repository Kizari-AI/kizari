# Kizari

Tamper-evident flight records for AI agents, and the open checks a reviewer
needs to reconstruct a disputed agent action: what was attempted, what was
authorised, what actually happened and what evidence is missing.

| Path | Package | What |
| --- | --- | --- |
| `python/` | [`kizari`](https://pypi.org/project/kizari/) on PyPI | Recorder, event schema, hash chain, Ed25519 signing, offline verifier, evidence bundles, anchors, report verification, trace importers, policy and authority checks, grants of authority and reconciliation findings |
| `js/` | [`@kizari/recorder`](https://www.npmjs.com/package/@kizari/recorder) on npm | Recorder for TypeScript, byte compatible with the Python recorder |

Everything here runs on your own machine without a Kizari account, and the
packages collect no usage data. Sending runs to the hosted Kizari evidence
store is optional and has a free plan: run `kizari login`, or sign up at
https://app.kizari.us, and a recorded run becomes a timeline your team can
review. Replay, report drafting and the Kizari Workbench are hosted services
and are not in this repository.

## Quick start

```
pip install kizari
kizari keygen agent.key > agent.pub
```

Then follow "Record a run in five minutes" in [python/README.md](python/README.md).
For TypeScript agents, see [js/README.md](js/README.md).

## Documentation

The full documentation is at https://docs.kizari.us and its source is in
[docs/](docs/): quick starts, an integration guide written as a checklist,
the recorder and framework pages for Python and TypeScript, guides for keys,
redaction, bundles, anchors, authority checks, reconciliation, policies, agent
groups and end customers, and the hosted service (sending runs, the Workbench, the HTTP API). For an AI coding
assistant, https://docs.kizari.us/llms-full.txt is the whole of it in one
plain text file.

## Formats

The formats are versioned and documented next to the code that reads them:
event schema 0.1 (`python/src/kizari/schema/event-0.1.json`), evidence
bundles 0.1 and 0.2, anchors `kizari-anchor/0.1`, findings
`kizari.finding/0.1`, policies `kizari-policy/1` and `/2`, grants
`kizari-grant/1`. The full list is at
https://docs.kizari.us/reference/configuration/. A newer verifier keeps
verifying older formats. Changes are listed in each
package's `CHANGELOG.md`.

## What a verification does and does not prove

A valid signature and an intact hash chain show that a record was not
changed after it was signed. They do not show that the record is complete
or that what it says is true. Imported traces are unsigned third-party
evidence. See "What verification proves" in the Python README.

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md). Report security issues privately as
described in [SECURITY.md](SECURITY.md), not in public issues.

## Licence

Apache 2.0, see [LICENSE](LICENSE) and [NOTICE](NOTICE). Copyright 2026
National Meridian LLC. The Kizari name and logo are trademarks of National Meridian
LLC and are not licensed under Apache 2.0.
