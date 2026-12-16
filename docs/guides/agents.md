# Agent inventory

A recorder can declare the agent it is attached to: the agent id, its version, the framework it is built on and the names of the tools it was configured with. On hosted Kizari the declared agents are listed in the Workbench, and a policy can be written for an agent and its tools by picking them instead of typing their names.

Declaring is optional. Recording, verifying and every check work without it.

## What a declaration is

- It names only the agents the declaring process names. Kizari does not scan a machine, a network or a cloud account for agents.
- It is what the declarer said. It does not show that every agent is listed, or that an agent has exactly these tools. The recorded runs show what an agent actually called.
- It holds no run data: no prompts, no arguments, no results. Only the agent id, the version, the framework name and tool names.
- It leaves the process only through a sink you configured or a command you ran with `--send`. The open package sends nothing by itself.
- `declared_at` is the declarer's clock.

## From the recorder

Declaring needs `kizari` 0.2.0 or later. The TypeScript recorder does not declare yet; a TypeScript agent can be declared from a terminal with `kizari agents declare`, below.


```python
from kizari.recorder import HttpSink, Recorder

recorder = Recorder(agent_id="support-bot", agent_version="3", sink=HttpSink(url, api_key), signer=signer)
recorder.declare(tools=my_tools, framework="langgraph")
```

`tools` takes tool names, or the tool objects a framework hands you: text, a mapping with `name` (also under `function`), or an object with `name` or `__name__`. One tool given by itself counts as one tool. Only the name is read and nothing is called. A descriptor that states no name gives nothing: its type, description and other text are never read, so they cannot end up in an inventory. `declare` never raises. The inventory is signed where you call it and delivered on a thread of its own, apart from the one that ships events, so a slow or failing delivery does not delay or drop an event. If the sink cannot take it, `recorder.stats.declare_failures` goes up and recording carries on.

With a `FileSink` the inventory is written to `agents/<hash>.json` under the sink's directory and nothing is sent.

Call `declare` once when the agent starts. A store keeps a declaration only when it says something new, so declaring at every start does not pile up.

## From a terminal

```bash
kizari agents declare --agent support-bot --agent-version 3 --framework langgraph \
    --tool lookup_order --tool issue_refund --sign-key agent.key --out inventory.json
kizari agents verify inventory.json --key "$(cat agent.pub)"
kizari agents declare --agent support-bot --agent-version 3 --tool lookup_order --sign-key agent.key --send
```

Without `--send` the command only prints or writes the inventory. With `--send` it goes to the organisation you are logged in to (`kizari login`). `agents verify` exits 0 only when the inventory is signed by a key you gave with `--key`.

## Signing

An inventory is signed with the key the agent's runs are signed with. A hosted organisation accepts a signed inventory only when that key is registered there and not revoked, the same rule as for events. An organisation that requires signed events also requires signed inventories. Where unsigned ones are accepted they are shown as unsigned, and an unsigned inventory never changes what a signed one declared.

## The document

```json
{
  "format": "kizari-agent-inventory/1",
  "declared_at": "2026-12-16T10:00:00.000Z",
  "agents": [
    {"agent_id": "support-bot", "agent_version": "3", "framework": "langgraph",
     "tools": ["issue_refund", "lookup_order"]}
  ],
  "key_id": "sha256:...",
  "sig": "..."
}
```

Agents are sorted by id, then version. Tools are sorted and not repeated. Names are kept exactly as given: nothing is trimmed or changed in case. The hash of an inventory is the SHA-256 of its canonical JSON without `sig`, and the signature is over the same bytes. A document with an unknown field, a repeated agent or tools out of order is refused instead of repaired.
