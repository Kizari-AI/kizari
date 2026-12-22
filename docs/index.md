# Kizari documentation

Kizari keeps a tamper-evident flight record of what an AI agent did, and gives a reviewer the checks needed to reconstruct a disputed action: what was attempted, what was authorised, what actually happened and what evidence is missing.

There are two parts, and you can use the first without the second.

| | Open source | Hosted Kizari |
| --- | --- | --- |
| What it is | The recorder, event format, hash chain, signing, offline verifier, evidence bundles, anchors, trace importers, authority checks, policy checks, grants of authority and reconciliation findings | An evidence store and the Workbench, where your team reviews runs, keeps policies and grants with their history, gets flags and alerts on arriving runs, groups runs into cases and gets signed reports |
| Where it runs | On your own machines. No account, no usage data, no calls to Kizari | `https://app.kizari.us` (Workbench) and `https://api.kizari.us` (ingest) |
| How you get it | `pip install kizari` or `npm install @kizari/recorder` | `kizari login`, or sign up at [app.kizari.us](https://app.kizari.us). There is a free plan |
| Licence | Apache 2.0 | Commercial service |

## Pick a starting point

- **I want to see it work.** Follow the [Python quick start](quickstart.md) or the [TypeScript quick start](quickstart-typescript.md). Five minutes, fully offline.
- **I am adding Kizari to a real agent.** Read the [integration guide](integrate.md). It is written as a checklist that a developer or an AI coding assistant can follow step by step.
- **My agent uses a framework.** See the framework pages for [Python](python/frameworks.md) (MCP, OpenAI Agents SDK, Claude Agent SDK, LangGraph, OpenTelemetry) and [TypeScript](typescript/frameworks.md) (the same, plus the Vercel AI SDK).
- **I already have traces elsewhere.** [Import them](guides/importers.md) from OpenTelemetry, LangSmith or Langfuse.
- **I want to state which policies an agent must follow, and see when a run breaks one.** See [Policies](guides/policies.md), [Agent inventory](guides/agents.md) and the Monitoring section of [The Workbench](hosted/workbench.md#monitoring).
- **I want a record of what an agent was allowed to do.** See [Authority checks](guides/authority.md), which covers standing grants of authority.
- **I run one agent for many customers.** Label each run with the customer it served, see [End customers](guides/end-customers.md).
- **I run the same agent under many names or in many places.** See [Agent groups](guides/agents.md#groups).
- **I want my team to review runs in a browser.** See [Hosted Kizari](hosted/overview.md) and [Sending runs](hosted/sending-runs.md).
- **I received a bundle or a report and need to check it.** See [Evidence bundles](guides/bundles.md) and [Investigation reports](guides/reports.md).

## Packages

| Package | Install | Source |
| --- | --- | --- |
| `kizari` (Python 3.10 or later): recorder, verifier, command line | `pip install kizari` | [python/](https://github.com/Kizari-AI/kizari/tree/main/python) |
| `@kizari/recorder` (Node 20 or later): recorder for TypeScript, byte compatible with the Python recorder | `npm install @kizari/recorder` | [js/](https://github.com/Kizari-AI/kizari/tree/main/js) |

Both are alpha. The formats are versioned, for example event schema 0.1, bundle formats 0.1 and 0.2 and findings `kizari.finding/0.1`; [Configuration](reference/configuration.md#versions-and-compatibility) lists the package version these pages describe and every format. A newer verifier keeps verifying older formats. Each package has a changelog ([Python](https://github.com/Kizari-AI/kizari/blob/main/python/CHANGELOG.md), [TypeScript](https://github.com/Kizari-AI/kizari/blob/main/js/CHANGELOG.md)).

The command line tool `kizari` ships with the Python package. TypeScript users install it too, to verify and bundle the runs their agents record.

## What a verification does and does not prove

A valid signature and an intact hash chain show that a record was not changed after it was signed. They do not show that the record is complete or that what it says is true. Read [What verification proves](concepts/verification.md) before you rely on a result.

## Help

- Questions and bugs: [GitHub issues](https://github.com/Kizari-AI/kizari/issues).
- Security reports: privately, as described in [SECURITY.md](https://github.com/Kizari-AI/kizari/blob/main/SECURITY.md).
- Using an AI coding assistant to do the integration: see [For AI coding assistants](reference/ai-assistants.md), which links the whole of this documentation as one plain text file.
