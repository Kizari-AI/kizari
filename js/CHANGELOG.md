# Changelog: @kizari/recorder (TypeScript)

## 0.1.0 (2026-12-13)

First public release.

- `Recorder` and `Run` for TypeScript agents: model calls, tools, retrievals, approvals and config snapshots as Kizari events (schema 0.1).
- `LocalSigner` and `SocketSigner` (for the `kizari keyd` sidecar), `Redactor` with the same markers as the Python recorder.
- `FileSink` and `MemorySink`; `HttpSink` for the hosted evidence store is early access.
- `verifyRun` for runs in memory. Runs written here are byte compatible with the Python package and verify with `kizari verify`.
- Published as `@kizari/recorder`. Earlier internal builds were named `kizari-npm`; that name holds only a placeholder.
