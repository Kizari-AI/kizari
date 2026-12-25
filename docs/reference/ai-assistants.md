# For AI coding assistants

If you use an AI coding assistant (ChatGPT, Codex, Claude Code, Cursor or similar) to add Kizari to your agent, give it this documentation rather than letting it guess. Kizari is new, and a model that has not read these pages will invent function names.

## Machine-readable copies

| File | What |
| --- | --- |
| [`/llms.txt`](https://docs.kizari.us/llms.txt) | An index of every page with a one-line description, in the [llms.txt](https://llmstxt.org) format |
| [`/llms-full.txt`](https://docs.kizari.us/llms-full.txt) | Every page of this documentation in one plain text file |

Every page is also plain Markdown in the repository under [`docs/`](https://github.com/Kizari-AI/kizari/tree/main/docs).

## A prompt that works

Paste this into your assistant, in the repository of the agent you want to instrument:

```text
Add Kizari recording to this agent.

Read https://docs.kizari.us/llms-full.txt first and use only the APIs documented
there. Follow the page "Integration guide" step by step.

Rules:
- Use the package `kizari` (Python) or `@kizari/recorder` (TypeScript), version 0.4.0 or later.
- Initialise the recorder once at process start.
- Open one run per unit of work (one request, ticket or job) and store the run id
  with our own record of that work.
- Keep the agent id the same for every run of the same agent. Put the session, pod
  or deployment in `instance` and production or staging in `environment`.
- If the agent serves our customers, label each run with `customer` using an id that
  does not identify a person. Never use an email address or phone number.
- Record each model call exactly once. If a framework integration exists for our
  framework, use it instead of wrapping the client.
- Record every tool that acts on another system, and every approval with an honest
  approver (human:<id> only when a person answered, otherwise policy:<name>).
- Never commit a private key. Read the key path from configuration.
- Add a test that runs the agent against stubs, flushes the recorder and asserts
  that the run verifies and contains the expected event types.
- Do not send anything to hosted Kizari unless I ask. Use FileSink.

When you finish, list every file you changed, the events one run now produces,
and anything in the agent that you could not record and why.
```

## Facts assistants most often get wrong

- The Python entry points are `kizari.init(...)`, `kizari.run(...)` as a context manager, `kizari.wrap(client)` and `@kizari.record_tool`. There is no `kizari.Client` and no `kizari.trace`.
- The TypeScript recorder is a `Recorder` instance with `recorder.run(start, fn)`. There are no model client wrappers in TypeScript yet.
- `kizari verify` takes a run directory or a bundle as a positional argument and the key as `--key "$(cat agent.pub)"`. There is no `--run` flag.
- `kizari keygen` takes the output file as an argument and prints the public key: `kizari keygen agent.key > agent.pub`.
- The command line tool is in the Python package only.
- `kizari replay`, `kizari sign` and `kizari review` are not in the open package.
- Declaring the agent is `recorder.declare(tools=..., framework=...)` on the recorder that `kizari.init` returns, or `kizari agents declare` from a terminal. It needs `kizari` 0.2.0 or later and is Python only. It is optional and lists names only; it is not a scan of the machine.
- `customer`, `environment`, `instance` and `groups` are options of the recorder and of a run, from 0.3.0. They are not part of `snapshot_config`. An `agent_id` must not hold a session id, a pod name or a customer id.
- `kizari.use_grant(...)` and `record_grant` are Python only. They record which grant of authority a tool call cites. They do not check or block the call.
- The key saved by `kizari login` can only send. Policies, grants and lists of end customers need their own key from the Workbench, see [Sending runs](../hosted/sending-runs.md#kinds-of-key).
- The npm package is `@kizari/recorder`. An older placeholder named `kizari-npm` is not the recorder.
- Hosted ingest is `https://api.kizari.us`. The Workbench is `https://app.kizari.us`.
