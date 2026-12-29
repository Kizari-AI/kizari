# Changelog: @kizari/recorder (TypeScript)

## 0.8.0 (2026-12-29)

- `@kizari/recorder/vercel`: `vercelRecorder({ agentId, token })` for agents deployed on Vercel. Each running copy makes its own signing key in memory and registers the public half with Kizari, using the token in which Vercel names the project and deployment. It needs a project connected through Kizari's Vercel integration.

## 0.7.0 (2026-12-26)

- No changes to the recorder. The version moves with the Python package, which adds `kizari sync langfuse` and `kizari review` in 0.7.0.

## 0.6.0 (2026-12-25)

- No changes to the recorder. The version moves with the Python package, which adds second reviews of reports and signature checks on monthly policy records in 0.6.0.

## 0.5.0 (2026-12-22)

- No changes to the recorder. The version moves with the Python package, which adds policies for end customers, activity records of an end customer and `kizari groups push` in 0.5.0.

## 0.4.0 (2026-12-22)

- No changes to the recorder. The version moves with the Python package, which adds end customer lists, monthly policy records, grant findings in bundles, policies for agent groups and an assisted policy and prompt comparison in 0.4.0. The package now names National Meridian LLC as its author.

## 0.3.0 (2026-12-21)

- End customers: `recorder.run({ customer })`, `startRun({ customer })` and `withCustomer()` label a run with the end customer it served (an id, or `{ id, account, kind }`). The label is written into `run.start` under `customer`, as the Python package writes it. With `customerSalt` or `KIZARI_CUSTOMER_SALT`, ids are replaced by `h1:` and their HMAC-SHA256 under the salt, the same keys the Python package gives. Runs without a label are unchanged.

## 0.2.0 (2026-12-16)

- No changes to the recorder. The version moves with the Python package, which adds agent inventories and policy checks in 0.2.0.

## 0.1.1 (2026-12-14)

- README: hosted Kizari is no longer described as invitation only. There is a free plan at https://app.kizari.us, and the ingest address for `HttpSink` is `https://api.kizari.us`.

## 0.1.0 (2026-12-13)

First public release.

- `Recorder` and `Run` for TypeScript agents: model calls, tools, retrievals, approvals and config snapshots as Kizari events (schema 0.1).
- `LocalSigner` and `SocketSigner` (for the `kizari keyd` sidecar), `Redactor` with the same markers as the Python recorder.
- `FileSink` and `MemorySink`; `HttpSink` for the hosted evidence store is early access.
- Framework integrations, each without a runtime dependency on the framework: `@kizari/recorder/mcp` (MCP clients), `@kizari/recorder/openai-agents` (trace processor and approval helpers), `@kizari/recorder/claude-agent-sdk` (hooks and a permission wrapper), `@kizari/recorder/ai-sdk` (Vercel AI SDK v7 callbacks, approval wrapper and `respond()`) `@kizari/recorder/langgraph` (LangGraph callback handler, `askApproval()` and `respond()` for interrupts) and `@kizari/recorder/otel` (a span processor that records OpenTelemetry GenAI spans as they end).
- `verifyRun` for runs in memory. Runs written here are byte compatible with the Python package and verify with `kizari verify`.
- Published as `@kizari/recorder`. Earlier internal builds were named `kizari-npm`; that name holds only a placeholder.
