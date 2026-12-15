# The Workbench

The Workbench at [app.kizari.us](https://app.kizari.us) is where a team reviews what its agents did.

## Overview

The first page of an organisation shows the last 30 days: runs received, top agents, how much of the evidence is verified, the harm rate found by replays, recent runs, open cases and the latest reports. A new organisation shows the steps to get its first run in.

## Runs

The run list can be filtered by run id, agent, outcome, signed or unsigned, source (recorded or imported) and date range. Each run has an integrity status:

| Status | Meaning |
| --- | --- |
| Verified | The chain is intact and every event is signed by a key registered to this organisation |
| Self-signed | The chain is intact, and the signatures check against the key the run announces itself, which is not registered. Treat it as unproven origin |
| Unsigned | The chain is intact and there are no signatures. Typical of imported runs |
| Failed | The chain, a signature or a payload does not check out |

Opening a run shows its head hash and signing key, an **Integrity** panel (the evidence store checks the record with the open verifier each time you open it) and the **Timeline**: every event in order, with shortcuts to the harmful event and the point of commitment when the run is in a case. Selecting an event shows its envelope and, if your role allows, its payload. Redacted values appear as markers.

## Cases

A case groups the runs that belong to one incident or dispute.

- Add runs to a case from a run's page or the run list.
- Give the case a **harm predicate**: a small rule that defines the harmful outcome, for example a refund over 100 USD. The Workbench evaluates it against the case's runs and marks the harmful event and the point of commitment, the model response that decided on the harm. The same predicate works offline with [`kizari harm`](../guides/harm.md).
- **Compare two runs** to find the first event where they differ and why.

## Replays

Agent-free replay sends the recorded model request again many times, on your organisation's own model key, and counts how often the model makes the same harmful decision. It needs no agent code, so it also works for agents hosted by a vendor.

- Add an Anthropic or OpenAI key under Settings, Model providers. The key is encrypted with your organisation's data key and only its last four characters are shown.
- Each replay shows a cost estimate first. An owner approves the cost before it runs, and the cost is billed to you by the model provider.

A replay result is an estimate of how the model behaves on that input. It is labelled as such and kept separate from the recorded evidence.

## Reports

A Kizari investigator works from a draft package that holds the case's evidence bundle, the finished replays and a ten-section draft. The signed report is published to the case as `report.pdf` and `report.json`. Anyone can check it with the open package, see [Investigation reports](../guides/reports.md).

## Settings

| Page | What |
| --- | --- |
| API keys | Create and revoke ingest keys. See [Sending runs](sending-runs.md) |
| Signing keys | Register and revoke the public keys of your agents |
| Members | Invite people and set roles |
| Model providers | Keys used for replays |
| Plan | This month's usage against your plan |
| Audit log | Who did what in the organisation, including any payload access |
