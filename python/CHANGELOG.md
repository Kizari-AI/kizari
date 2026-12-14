# Changelog: kizari (Python)

## 0.1.1 (2026-12-14)

- `kizari login` now signs in or signs up in the browser. The API key is made on your machine and only its SHA-256 and display prefix go to the Workbench, where an owner or admin approves it. The ingest address defaults to hosted Kizari (`https://api.kizari.us`). The key is send only: it can send runs and read nothing. `--signing-key agent.pub` registers the agent's public key in the same step.
- Changed: `kizari login --url <address>` no longer asks for a key at a hidden prompt. Use `kizari login --paste --url <address>` for that; `--key-stdin` is unchanged and still needs `--url`. A custom `--url` or `--app-url` must come with the other, so a key is never sent to a deployment it was not made for.
- After a successful `kizari bundle`, or `kizari verify` of a run directory, one line on stderr mentions `kizari login`. Interactive terminals without a saved login only, no network call, off with `KIZARI_NO_HINTS=1`.
- Hosted Kizari is no longer described as invitation only: there is a free plan at https://app.kizari.us.

## 0.1.0 (2026-12-13)

First public release.

- Recorder for Python agents with OpenAI and Anthropic client wrappers, tool, retrieval, approval and memory capture, redaction with disclosure hashes, fail-open queueing and the `kizari keyd` signing sidecar.
- Event schema 0.1, hash chain, Ed25519 signatures and `kizari verify`.
- Evidence bundles: format 0.1, and format 0.2 with sealed exhibits and findings that the verifier recomputes. Bundles written by 0.1.0.dev0 still verify.
- Anchors (`kizari-anchor/0.1`): RFC 3161 timestamps from public authorities over a Merkle tree of run heads, checked offline against pinned roots.
- Report verification (`kizari verify-report`).
- Open checks: harm predicates, authority checks (`authority/0.1`) and reconciliation of claims with independent records (`reconcile/0.1`, finding format `kizari.finding/0.1`).
- Framework integrations: `kizari.integrations.mcp_client` (MCP client sessions), `kizari.integrations.openai_agents` (trace processor and approval helpers), `kizari.integrations.claude_agent_sdk` (hooks and a permission wrapper), `kizari.integrations.langgraph` (callback handler, `ask_approval()` and `respond()` for interrupts) and `kizari.integrations.otel` (a span processor that records OpenTelemetry GenAI spans as they end), each behind an optional extra.
- Trace importers for OpenTelemetry GenAI spans, LangSmith and Langfuse, plus the `kizari.importers` entry point group for other sources.
- Early access: `kizari login`, `whoami`, `push` and `HttpSink` for the hosted evidence store.

Compatibility: the bundle manifest records the writer's version (`verifier_version`), so the same runs packed by different releases have different bundle hashes. Every other byte of a format 0.1 bundle is unchanged from 0.1.0.dev0.
