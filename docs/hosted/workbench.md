# The Workbench

The Workbench at [app.kizari.us](https://app.kizari.us) is where a team reviews what its agents did.

## Overview

The first page of an organisation shows the last 30 days: runs received, top agents, how much of the evidence is verified, the harm rate found by replays, recent runs and the latest reports. Above them is the list of investigations: each open case with its number of runs, the stage it is at (runs, harm rule, replays, report, reported) and what it is waiting on, such as an owner's approval of a replay, with a link to that step. For a case opened from a flag, the harm rule link starts the rule from the flagged event. A viewer, who cannot change a case, is told who has to act and gets a link that opens the case. When there are more open cases than the list holds, "All open cases" opens the list of cases showing only the open ones. If the cases or the reports cannot be read, the page says so instead of showing none. A new organisation shows the steps to get its first run in.

The sidebar is in two groups. Record holds what is recorded and watched: Runs, Agents, Policies and Monitoring. Investigate holds what is done when a run is disputed: Cases, Replays and Reports.

## Runs

The run list can be filtered by run id, agent, outcome, signed or unsigned, source (recorded or imported) and date range. Each row also shows what the run recorded (its first event types, in order) and the case it is in, so runs of the same agent can be told apart. A run's page is found whatever characters its id holds (a colon, a slash, a space, a percent sign, a line break, or an id such as `.` or `compare`). An id of plain letters, digits, `_` and `-` is the last part of the address (`/runs/<id>`); any other id is a query value (`/run?id=<id>`), read exactly as recorded. Links saved before this change keep opening the run they named. Each run has an integrity status:

| Status | Meaning |
| --- | --- |
| Verified | The chain is intact and every event is signed by a key registered to this organisation |
| Self-signed | The chain is intact, and the signatures check against the key the run announces itself, which is not registered. Treat it as unproven origin |
| Unsigned | The chain is intact and there are no signatures. Typical of imported runs |
| Failed | The chain, a signature or a payload does not check out |

Opening a run shows its head hash and signing key, an **Integrity** panel (the evidence store checks the record with the open verifier each time you open it) and the **Timeline**: every event in order, with shortcuts to the harmful event and the point of commitment when the run is in a case. Each row says in words who acted, for example "Agent refund-bot, version 2" or "Tool issue_refund". Selecting an event opens it beside the timeline without reloading the page; the up and down arrow keys move to the previous or next event and Escape closes it. The event panel shows who acted, the payload if your role allows it, and a closed Technical details section with the event id and the hashes that chain it to the event before. Those hashes are fingerprints of the content, not encryption. Redacted values appear as markers.

The panel **Where this run is used** lists the cases the run is in, with their replays and report, and opens a new case from the run. It also says when the run cannot be replayed. From a selected event you can start a case's harm predicate on that kind of event.

## Cases

A case groups the runs that belong to one incident or dispute.

The list of cases shows all cases, only the open ones or only the closed ones, newest first, 100 to a page.

The top of a case shows where it stands in four stages (runs, harm rule, replays, report) and the one step that comes next. Replays are optional: a case goes from its harm rule to its report without one. For a case with no runs, the next step opens the run list for that case: open a run there and use "Add this run to a case", where the case is already selected. Ticking runs in the list opens a new case.

When you save a harm rule, the result is kept with the case: for each run, whether the rule found the harm, at which event, and which model response committed to it. The Runs and harm tab, the Summary tab and each run's own page (under "Where this run is used") then show where the harm is without evaluating again. A kept result is one evaluation. If the rule is changed, or the run has more events or was recorded again, the Workbench says the run is not evaluated as it is now and shows the earlier result only as an earlier result, until you evaluate again from the Summary tab. A rule you only try is never kept. If some payloads could not be read during an evaluation, the result is labelled incomplete next to it and in the Summary headline, because harm may be missing from it; a harm that was found is still shown. The Summary headline counts every run of the case, and the runs are listed 200 to a page. Keeping a result needs the owner, admin or investigator role. If the rule or a run changes while an evaluation is running, nothing is kept and you are asked to evaluate again. The same holds when someone else saves another rule just after yours: the form then shows the result you tried, marked as not recorded with the case, and never as the saved result. The Summary tab also lists the activity in the case from the audit log (case opened, runs added, rule saved, evaluations, replays, findings, reports), newest first, for everyone who can read the case. When a run that was already in the case is added again, the activity says so: the run keeps the role it had.

A case opened from a flag on the Monitoring page keeps which flag it came from. Its strip starts one stage earlier, at the flag, which opens the flagged event on the run, and while no harm rule is saved the next step starts the rule from that event. A flag is what a policy check matched on a recorded event; the case's harm rule says whether it was the harm.

- Open a case from a run's page or from ticked runs in the run list, and add more runs later. Runs in a case are put on legal hold. A case takes the recording the page showed: if a run was removed by retention and recorded again under the same id after the page was loaded, the Workbench refuses, changes nothing and asks you to reload and look at the run first.
- Give the case a **harm predicate**: a small rule that defines the harmful outcome, for example a refund over 100 USD. The Workbench evaluates it against the case's runs and marks the harmful event and the point of commitment, the model response that decided on the harm. The form offers the event types the case's runs really recorded, including custom `x.` types, before the standard ones. When you start the rule from an event on a run's page, you can show that event's fields and put one into a condition with a click; showing them opens the event's payload, which is recorded in the audit log. The same predicate works offline with [`kizari harm`](../guides/harm.md).
- **Compare two runs** to find the first event where they differ and why. From the run list, tick two runs and choose to compare them. That comparison needs no case and creates nothing; it reads both runs' payloads, so it follows the same access rules as opening a payload and is recorded in the audit log. A comparison is refused, never reported as a match, when a payload of either run cannot be read. To keep two runs together, open a case with them from the run list.

## Agents

The Agents page lists the agents your recorders declared, with their versions, framework and tools, next to the agents whose runs are stored. An agent is shown as recording (declared, with runs stored), declared with no run stored, or recording without a declaration. See [Agent inventory](../guides/agents.md) for how a recorder declares.

A declaration is what the declarer said. It is not proof that every agent is listed or that an agent has exactly these tools; the recorded runs show what an agent called. Nothing looks for agents on your systems.

## Policies

**Policies** is where an organisation writes down what its agents are meant to follow.

- A policy has a title, the rule in plain words, the agents and tools it covers, and optionally a machine check: the recorded event that would break it, in the same rule format a case uses.
- Saving a change writes a new version. Earlier versions stay in the history and cannot be edited or deleted. Each version records who saved it, when it was written and when it takes effect. A version cannot be dated in the past.
- Retiring a policy records when it stopped applying. Its history is kept.
- **Download history** gives the whole history as one file that anyone can check offline with [`kizari policy verify`](../guides/policies.md).
- A case can cite a policy: on the case's Findings tab, choose the policy, the run and the event number. The Workbench keeps the policy's history with the case as it stands at that moment and states which version was in force when the event was recorded. The citation and the history are sealed into the case's evidence bundle and stated in the report draft.
- Once an hour the hash of the latest version is sent to public timestamp authorities. The history table shows the time by which an authority had each version, and the downloaded history carries the proof.

Owners and admins write policies. Every member can read them. The Free plan keeps three policies in force at once. A policy counts from the time it takes effect until the time its retirement takes effect, so a replacement can be written to start at the moment another retires.

The form shows one machine check with up to three conditions. A version written another way can hold more. When you change such a policy, the form shows its machine checks as they are written and copies them into the new version unchanged, with the same ids. You can untick them to save a version without machine checks. A policy's label follows the next change that is written for it: a policy that is retired for a time and written to start again shows as scheduled during the gap.

The record shows what the organisation set as policy and when. Whether an agent was given the policy is shown by the instructions recorded in each run.

When you write a policy, the form offers your agents and their declared tools to pick for the "Agents it covers" and "Tools it covers" boxes. The boxes still take any name, so a policy can be written before its agent has recorded. A typed name that matches no declared or recorded agent is pointed out, because names are matched exactly.

## Monitoring

Every run is held against the checks in your policies as it arrives. The Monitoring page lists the flags: the run, the event, the policy version in force when the event was recorded, and the check that matched. From a flag you can open a case on its run. Each flag gets its own case: when a run has two flags, or is already in another case, the Case column shows that case as related ("Run also in") and still offers a case for the flag that has none, so each case starts at its own flagged event. The case is opened only on the recording the flag is about: if that run has been deleted since, also when a new run has taken the same id, the case is refused and the page says so.

On paid plans a flagged run is kept past your retention period until an owner or admin releases it with the Release button in the Kept column. A release covers the flags stored at that moment: if a later check flags the run again, it is kept again. When there are many flags, "Show only the flags that keep a run" lists the holds that are still in place, and the run id box finds the flags of one run, however old, so one hold can be released without touching the others. On the Free plan a flagged run is removed after the retention period like any other run, and the flag itself stays on record. A case keeps its runs on every plan. Keeping a run never blocks or delays your agent.

A flag is a rule match on what the agent recorded, not a finding. Kizari keeps the record and never blocks or delays an agent. The page also says how many runs were checked, how many are waiting, how many checks could not be made because a payload is not kept, and how many events carry a recorded time that cannot be read. A flag shows the title its policy had in the version that matched. The same check can be rerun offline with `kizari policy check` on an exported policy history.

Runs recorded before a policy version took effect are not flagged by it, because a version cannot be dated in the past.

### Record health

The same page has a Record health section with two kinds of notice.

A stored run is checked again in rotation, about once a day: its hash chain, its head and event count, its signatures and the payloads kept for it. A notice says what no longer checks out, for example that the stored head does not match the events, or that a kept payload is gone or does not open. The check covers what the store holds. It cannot show that the recorder captured everything the agent did. A run with more than 20,000 events is checked without opening its payloads.

A silence notice says that no record arrived from an agent for 48 hours, when that agent had sent records on at least 3 of the 7 days before its last one. It is a statement about the record only. The agent may have been switched off, retired, or cut off from the network, or its recorder may have been removed. Kizari cannot tell which, and a notice never says the agent did nothing. When records arrive again the notice shows the time they resumed.

Notices are kept and never edited. The "Now" column is read fresh each time: a run that failed a check and passes a later one shows both facts. Any member can read the notices.

### Email alerts

On the Starter plan and above, owners, admins and investigators get an email when monitoring records new flags or record health notices. The email is a summary: how many of each, and a link to the Monitoring page. It carries nothing from a run. Each person gets at most one summary per organisation in 15 minutes, and what arrives in between is counted in the next one. A summary that could not be delivered at first is sent together with any newer one, as one email. Each person can switch the email off under Account, Email notifications. On the Free plan flags and notices are shown in the Workbench only.

## Replays

Agent-free replay sends the recorded model request again many times, on your organisation's own model key, and counts how often the model makes the same harmful decision. It needs no agent code, so it also works for agents hosted by a vendor.

- Add an Anthropic or OpenAI key under Settings, Model providers. The key is encrypted with your organisation's data key and only its last four characters are shown.
- Each replay shows a cost estimate first. An owner approves the cost before it runs, and the cost is billed to you by the model provider.

A run can be replayed only if it recorded a model call (a `model.request` and its `model.response`). For a run without one, the Workbench says so on the run and on the case's Replays tab and offers no replay form. The harm predicate, comparison and report work without a model call.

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
