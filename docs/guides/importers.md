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

## Sync from Langfuse

`kizari sync langfuse` runs on your side and sends the finished traces of one project to your Kizari organisation. It reads Langfuse Cloud and self-hosted Langfuse version 4 or later. Version 3 does not offer the read it uses. The command needs `kizari` 0.7.0 or later. For Langfuse Cloud you can also let Kizari do the reading: see [Langfuse in the Workbench](../hosted/workbench.md#langfuse).

```bash
kizari login
export LANGFUSE_BASE_URL=https://langfuse.example.com
export LANGFUSE_PUBLIC_KEY=pk-lf-...
export LANGFUSE_SECRET_KEY=sk-lf-...
kizari sync langfuse --dry-run
kizari sync langfuse
```

- The Langfuse key goes to your Langfuse only. Kizari receives the runs, with the inputs and outputs Langfuse recorded.
- A trace is sent once nothing in it has started or ended for 30 minutes. Run the command on a schedule, for example every 15 minutes with cron, to send what is new.
- The first sync looks back one day. `--since 7d` or `--since 2026-12-01` looks further back.
- One sync of a project runs at a time on a machine. One started meanwhile says so, does nothing and exits 0. This holds for one progress folder, so run the schedule on one machine, and always with the same `--state` if you use it.
- One trace is always the same run, so a repeated or interrupted sync adds nothing twice.
- Use the same address for your Langfuse every time. Runs are named after it, so a second name for the same server gives second runs.
- Progress is kept in `langfuse-sync` next to your saved login, or in the folder given with `--state`: trace ids and times. Each Kizari address, organisation and Langfuse project has its own.
- A run is written to a private file in that folder before it is sent, with its inputs and outputs, and deleted once the server has all of it. If the upload breaks off, the next sync sends that same file again, so a run stored in part is completed as it was first read.
- If the server does not accept a run and cannot say why, the same run is sent again with the next syncs, five times in all. After that the trace is set aside as failed and its file stays for 30 days. `--retry-failed` tries failed traces again. A trace set aside this way may be stored in part, or in another version.
- If that file is lost while a run may be stored in part, the trace is read again. The run is completed only if it comes out exactly the same. Otherwise the trace is set aside as failed, with the run's id and the file to put back from a backup. The stored part stays as it is.
- When your plan's monthly limit is reached the sync stops, and the remaining traces go with a later one.

What the sync cannot promise:

- A run holds what Langfuse returned for the trace when it was read. Langfuse leaves out what its plan or retention no longer shows, without saying so. When observations that others belong to are missing, the command says so.
- New activity in a trace that was already sent is noticed only when an observation starts after the last sync, or up to 15 minutes before it. The command then says so, and the stored run does not change. A later edit of an older observation is not noticed, except when a broken off upload is completed: the trace is then read once more and compared.
- If the progress folder is lost, runs already sent are not added twice. A trace that was still waiting is found again only if the sync looks back far enough: start again with `--since` and a date before it began.
