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

## One agent, many runs: keep the id stable

Each distinct `agent_id` is listed as its own agent, and a policy names agents by id. So keep the id the same for every run of the same agent, and put what changes in the fields made for it:

| What changes | Where it goes | Example |
| --- | --- | --- |
| The session, pod or deployment | `instance` | `pod-7`, `0c8a88312389` |
| Where it runs | `environment` | `production`, `staging`, `synthetic` |
| The job it does | `groups` | `refunds`, `support` |
| Your own customer it worked for | `customer` (see [End customers](end-customers.md)) | `acme` |

```python
recorder = Recorder(agent_id="refund-bot", agent_version="3", sink=sink,
                    environment="production", instance=os.environ.get("POD_NAME"),
                    groups=["refunds"])

with recorder.run(trigger="ticket", instance=session_id):  # one run may name its own instance
    ...
```

In TypeScript the options are `environment`, `instance` and `groups` on `new Recorder({...})` and on `startRun({...})`.

All three need `kizari` or `@kizari/recorder` 0.3.0 or later. They are optional and go on the run.start event only when given, so a run without them is byte for byte what it was before. They are what the recorder said, signed with the run, not proof of where or for what the agent ran. A group label adds the agent to that group; it never takes it out of one.

The recorder logs one warning when an `agent_id` ends in what looks like a session or customer part (a UUID, 8 or more hex characters with a digit, or 6 or more digits). It never changes the id. The Workbench lists the environments an agent ran in and how many instances ran under its name.

## Groups

A group collects the agents that do the same job, so you can read them together and point a policy at the job instead of at each id. Owners and admins create groups on the Agents page under Groups. The short name `new` is kept for the Workbench, and creating a group never changes one that already has its short name, even a retired one. Each save keeps a new version; the history lists who changed what and when, and a retired group keeps its history.

An agent belongs to a group when any of these is true, and never when it is listed under "Never these agents":

- its id is listed under Agents;
- its id matches one of the id patterns, where `*` stands for any characters (`acme-*-refund-*`);
- its recorder sent one of the group's labels in `groups=`. The group's short name always counts as a label, so `groups=["refunds"]` joins the group with the short name `refunds`.

"Only in these environments" narrows every rule above to runs whose recorder said one of those environments. An agent can be in several groups.

The Groups page shows, for each group, the agents in it with the reason each one joined, runs in the last 7 days and flags in the last 30. It also lists agents in no group, labels that recorders send but no group uses yet, and suggested groups built from ids that share a name once session parts and environment words are taken out. A suggestion is only a starting point: it opens the new group form filled in, and nothing changes until you save.

Membership is worked out from the current version of each group every time the page is read, and applied to every stored run, so a run from before a change counts if it fits the rules now. It does not change any run, and the recorder labels a run carries stay what the recorder sent.

A policy can cover a group instead of a list of agents: see [Policies for a group](policies.md#policies-for-a-group).

### Flags and alerts by group

Each new flag keeps the groups its agent was in when the flagged event was recorded, each held against the group version in force at that time, whatever the policy's scope. A later change to a group does not change the groups a flag kept. A flag recorded before an organisation had groups, or before this was switched on, says nothing about groups: that is unknown, not "in no group".

Monitoring can list only the flags of one group (the Group box above the flags, or "See the flags of this group" on the group's page). It lists the flags whose agent was in the group, and the flags of a policy that applied through it. The counts at the top still cover every flag.

On the Growth and Enterprise plans a Slack channel or webhook can be limited to groups when it is added, for example the Refunds flags to `#refunds-oncall`. Such a destination gets the new flags of those groups only, with the group names, and the notices of those groups' silence rules, and nothing when nothing new is theirs. Other record health notices are about a run or a single agent, so they go only to destinations without a limit. A destination that is also limited to end customers gets no silence notices. Email summaries are unchanged. See [Slack and webhook alerts](../hosted/workbench.md#slack-and-webhook-alerts).

The group document is open, so it can be checked without the Workbench:

```json
{"format": "kizari-group/1", "name": "Refunds",
 "match": {"agents": ["refund-bot"], "patterns": ["acme-*-refund-*"], "labels": ["refunds"], "environments": ["production"]},
 "exclude": {"agents": ["refund-bot-legacy"]}}
```

`kizari.groups` parses it (`parse_group`), hashes it (`group_hash`) and answers whether an agent is a member (`matches`).

### A silence rule for a group

An owner or admin can turn on a silence rule on the group's page, for example 24 hours for Refunds. When no record arrives from any agent of the group for that long, Kizari keeps a notice under Monitoring, Record health, and counts it in alerts. One agent still recording is enough for no notice. When runs of an end customer were erased within those hours, Kizari cannot tell when the last record arrived, so it keeps no notice until the hours have passed since the erasure. It is a statement about arrival: agents that are idle and recorders that are switched off look the same. The rule is a setting in Kizari, not part of the group document, so `kizari groups push` does not change it. See [Record health](../hosted/workbench.md#record-health).

### Groups in a repository

Groups can live in the same repository as your policies, one file per group, and be sent from CI with the same policy key:

```
groups/refunds.json    -> the group refunds
groups/billing.json    -> the group billing
```

```yaml
      - run: kizari groups push groups/ --retire-missing
        env:
          KIZARI_API_KEY: ${{ secrets.KIZARI_POLICY_KEY }}
```

The file name without `.json` is the group's short name. A file that differs from the group's current version becomes a new version, with the repository, commit and file in its note; one that is the same writes nothing. With `--retire-missing`, a group whose file was removed is retired, and a file that moved keeps its group. The group's page names the file it comes from. The repository is where these groups are kept: after a change or a retirement in the Workbench, the next push writes the file's rules again as a new version, even if the file did not change. To change such a group for good, change its file. `--dry-run` checks the files and sends nothing.

A push that finds no group files stops before sending anything, so a wrong path can never retire every group. That also means that removing the last file does not retire its group: remove the push step from CI and retire that group on its page in the Workbench.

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
