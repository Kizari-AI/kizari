# Importing traces

If your agent is already traced by another system, you can turn those traces into Kizari runs without changing the agent.

```bash
kizari import otel export.json --out runs/imported
kizari import langsmith runs.jsonl --out runs/imported
kizari import langfuse traces.json --out runs/imported
kizari verify runs/imported/<run_id> --allow-unsigned
```

Imported runs are always unsigned third-party evidence. Their chain is built at import time, so it proves the record was not changed after import, and nothing before. For evidence that holds from the moment of the action, record with the [recorder](../python/recorder.md) or a [live integration](../python/frameworks.md).

## Sources

| Source | Input | Maps |
| --- | --- | --- |
| OpenTelemetry | OTLP/JSON with GenAI semantic convention spans (hex or base64 ids, content as strings or structured values) | `chat` and similar to model.request and model.response, `execute_tool` to tool.call and tool.result, `retrieval`, memory operations, `invoke_agent` |
| LangSmith | JSON or JSONL of runs from `list_runs` or a bulk export | `llm`, `tool` and `retriever` runs; the root run sets the run bounds |
| Langfuse | Observation rows from the public API (`GET /api/public/v2/observations`, one row each or a whole page), traces with nested observations from the older trace API, or blob storage export rows | `GENERATION`, `TOOL`, `RETRIEVER`, `EVENT`, `GUARDRAIL`, root `AGENT` |

Every imported run gets a completeness score: the share of eight core event types present (`config.snapshot`, `model.request`, `model.response`, `tool.call`, `tool.result`, `retrieval.result`, `approval.decision`, `nondeterminism`). The missing types, and any content the source did not capture, are listed in a `gap` event.

The OpenTelemetry importer is tested against output of the real OpenTelemetry SDK and OTLP encoder. The LangSmith and Langfuse importers follow their published export formats. If a real export does not import cleanly, please open an issue with a redacted sample.

Other packages can add import sources: an entry point in the `kizari.importers` group that names a `kizari.importers.ImportSource`. Built-in source names cannot be replaced. Plugins are loaded only by `kizari import`, and only the selected source registers its options, so a plugin cannot change another source or command. `kizari import SOURCE --help` shows a plugin source's options.
