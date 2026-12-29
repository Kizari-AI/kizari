# The Workbench

The Workbench at [app.kizari.us](https://app.kizari.us) is where a team reviews what its agents did.

## Overview

The first page of an organisation shows the last 30 days: runs received, top agents, how much of the evidence is verified, the harm rate found by replays, recent runs and the latest reports. Above them is the list of investigations: each open case with its number of runs, the stage it is at (runs, harm rule, replays, report, reported) and what it is waiting on, such as an owner's approval of a replay, with a link to that step. For a case opened from a flag, the harm rule link starts the rule from the flagged event. A viewer, who cannot change a case, is told who has to act and gets a link that opens the case. When there are more open cases than the list holds, "All open cases" opens the list of cases showing only the open ones. If the cases or the reports cannot be read, the page says so instead of showing none. A new organisation shows the steps to get its first run in.

The sidebar is in two groups. Record holds what is recorded and watched: Runs, Agents, End customers, Policies, Authority and Monitoring. Investigate holds what is done when a run is disputed: Cases, Replays and Reports.

## Runs

The run list can be filtered by run id, agent, outcome, signed or unsigned, source (recorded or imported) and date range. Each row also shows what the run recorded (its first event types, in order) and the case it is in, so runs of the same agent can be told apart. A run's page is found whatever characters its id holds (a colon, a slash, a space, a percent sign, a line break, or an id such as `.` or `compare`). An id of plain letters, digits, `_` and `-` is the last part of the address (`/runs/<id>`); any other id is a query value (`/run?id=<id>`), read exactly as recorded. Links saved before this change keep opening the run they named. Each run has an integrity status:

| Status | Meaning |
| --- | --- |
| Verified | The chain is intact and every event is signed by a key registered to this organisation |
| Self-signed | The chain is intact, and the signatures check against the key the run announces itself, which is not registered. Treat it as unproven origin |
| Unsigned | The chain is intact and there are no signatures. Typical of imported runs |
| Failed | The chain, a signature or a payload does not check out |

Opening a run shows its head hash and signing key, an **Integrity** panel (the evidence store checks the record with the open verifier each time you open it) and the **Timeline**: every event in order, with shortcuts to the harmful event and the point of commitment when the run is in a case. Each row says in words who acted, for example "Agent refund-bot, version 2" or "Tool issue_refund". Selecting an event opens it beside the timeline without reloading the page; the up and down arrow keys move to the previous or next event and Escape closes it. The event panel shows who acted, the payload if your role allows it, and a closed Technical details section with the event id and the hashes that chain it to the event before. Those hashes are fingerprints of the content, not encryption. Redacted values appear as markers. An event that monitoring flagged carries a tag: "policy flag" when it matched a policy check, "outside grant" when the call went outside the grant of authority it cites, and "no grant cited" when a policy says the call needs a grant and it cites none. Hovering the tag says which policy, check or grant, and the line above the timeline links to the run's flags on the Monitoring page. A tag is a rule match on what the agent recorded, not a finding. If the flags cannot be read, the page says so instead of showing no tags.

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

The Agents page lists the agents your recorders declared, with their versions, framework and tools, next to the agents whose runs are stored. An agent is shown as recording (declared, with runs stored), declared with no run stored, or recording without a declaration. See [Agent inventory](../guides/agents.md) for how a recorder declares. The **Grants in force** column lists the grants of authority under Authority that name the agent and are in force now, linked to each grant; grants that have not started yet are counted apart. It reads the grant registry, not the runs, so it shows what the agent is allowed, not what it used.

**Groups** (on the Agents page) collects agents that do the same job, by id, by id pattern or by a label their recorder sends. A policy, a Slack channel or a webhook can then name the group. Owners and admins create groups; each save keeps a new version. See [Groups](../guides/agents.md#groups).

A declaration is what the declarer said. It is not proof that every agent is listed or that an agent has exactly these tools; the recorded runs show what an agent called. Nothing looks for agents on your systems.

## End customers

If your recorder labels runs with the customer they served, the End customers page lists those businesses and people, most recent run first, with their runs, flags and open cases. The first labelled run adds an end customer. Owners and admins can also upload a CSV list with names, references and segments, and see a preview before anything is saved. Runs and Monitoring can be filtered by end customer. See [End customers](../guides/end-customers.md).

## Policies

**Policies** is where an organisation writes down what its agents are meant to follow.

- A policy has a title, the rule in plain words, the agents and tools it covers, and optionally a machine check: the recorded event that would break it, in the same rule format a case uses.
- Saving a change writes a new version. Earlier versions stay in the history and cannot be edited or deleted. Each version records who saved it, when it was written and when it takes effect. A version cannot be dated in the past.
- Retiring a policy records when it stopped applying. Its history is kept.
- **Download history** gives the whole history as one file that anyone can check offline with [`kizari policy verify`](../guides/policies.md).
- A case can cite a policy: on the case's Findings tab, choose the policy, the run and the event number. The Workbench keeps the policy's history with the case as it stands at that moment and states which version was in force when the event was recorded. The citation and the history are sealed into the case's evidence bundle and stated in the report draft.
- A case can check a run against the organisation's grants of authority: on the Findings tab, choose the run under "Check against your grants". The histories of the grants it cites are kept with the case and sealed into the bundle with the finding, and the report draft lists each call's verdict. See [Agent authority](../guides/authority.md#grant-checks-on-hosted-cases).
- Once an hour the hash of the latest version is sent to public timestamp authorities. The history table shows the time by which an authority had each version, and the downloaded history carries the proof.

Owners and admins write policies. Every member can read them. The Free plan keeps three policies in force at once. A policy counts from the time it takes effect until the time its retirement takes effect, so a replacement can be written to start at the moment another retires.

The form shows one machine check with up to three conditions. A version written another way can hold more. When you change such a policy, the form shows its machine checks as they are written and copies them into the new version unchanged, with the same ids. You can untick them to save a version without machine checks. A policy's label follows the next change that is written for it: a policy that is retired for a time and written to start again shows as scheduled during the gap.

The record shows what the organisation set as policy and when. Whether an agent was given the policy is shown by the instructions recorded in each run.

**Coverage** (a button on the Policies page) lists each agent the organisation knows, declared by a recorder or seen in stored runs, with the policies in force that name it (a policy that names no agent covers every agent), how many machine checks they have, and the gap: no policy, policies without a machine check, or declared tools that no check looks at. It also lists agent and tool names in policies that nothing has declared or recorded. It compares the registry with the agent list; it does not show that an agent was given a policy or follows it.

Any member can record that they have read the version in force: the button "I have read version N" on the policy's page, with an optional note. The acknowledgement names the version by its hash, keeps the member, their role and the time, and is never changed or removed; a later version needs its own. The history table shows who has read each version. Acknowledgements are kept next to the policy's history, not inside the history file that `kizari policy verify` checks.

Owners and admins can also ask a customer to acknowledge a version, without a Kizari account. Under "Acknowledged by your customers" on the policy's page, say who the link is for and how long it works (7, 30 or 90 days), and send the link it shows once. Whoever opens it sees that version's text and can record that they have read it, with a name, an email address and optionally an organisation and a note. These are kept as typed; Kizari does not check who the person is. Each email address acknowledges once per link, a link takes at most 200 acknowledgements, and a link can be revoked. The record names the version by its hash and keeps the time from the database clock. It is never changed or removed.

Once a month has ended, Kizari writes a monthly record of your policies (Policies > Monthly records): each policy's latest version, which version applied over which part of the month, the versions written, who acknowledged which version and how many flags were raised. It is written in the hour after the month ends and its hash is timestamped by public timestamp authorities, then signed by Kizari. Download it and check it with `kizari policy month`, together with the policy histories; see [Policies](../guides/policies.md#the-monthly-record). Customers who acknowledged by link are named in it by a hash of their email address, so you can share the record with an auditor.

**Set up changes** (a button on the Policies page) looks at the set up each run sealed in a `config.snapshot` event (by convention the model, the system prompt and the tools offered) over the last 7, 30 or 90 days. For each agent whose set up changed from one run to the next it lists the change, the policies that named the agent at that moment, and a status: no policy named the agent, no version of those policies has been written since, or a version was written after the change. Owners, admins and investigators also see which parts changed (model, system prompt, tools, with tools added and removed); this reads the payloads and is noted in the audit log as `policy.drift`. The system prompt is compared by its sha256 and never shown. Times are the recorder's clock. A newer policy version is a fact about the registry, not proof that anyone checked the policy against the new set up.

<a id="policies-and-prompts"></a>**Compare with a prompt** (a button on a policy's page) has a language model read the version in force next to a system prompt an agent recorded, and say which requirements the prompt states, states partly, conflicts with or does not mention. Pick the agent, the recorded event that holds the prompt (its set up or a model call from its newest run, newest first) and the model, and the page shows the most the one call can cost before anything is sent. The call runs on your organisation's own model key (Settings, Model providers), never on a key of Kizari's, and sends the policy version and the whole prompt to that provider. Owners and admins start a comparison; owners, admins and investigators read it.

The result is marked **assisted**: it is a reading aid, not a finding, and it raises no flag. Kizari looks up every passage the model quotes, and a point whose passage is not in the policy or the prompt is shown as unconfirmed. Policy lines the model did not quote are listed. The model can be wrong or miss something, so read the passages yourself. A call is made once: if it fails, the page says why and nothing is sent again. The download holds the model's whole answer, which can repeat any part of the prompt, so treat it as you would the prompt. Kizari does the same: the comparison is encrypted with your organisation's key, only people who can read payloads can open it, each reading is noted in the audit log, and it is deleted together with the run whose prompt it quotes. Download it to check it offline with `kizari policy prompt`; see [Policies](../guides/policies.md).

**Start from a template** above the new policy form fills it with a common rule (refund, discount and payment limits, bulk email, production deploys, data export size, account closure), each with one machine check on a tool call. The tool names and fields are examples: change them to the names your agent records before saving. The tool is named only in the check, and "Tools it covers" starts empty; a check for a tool that the policy's tool list leaves out could never match, so the form refuses it. A template saves nothing by itself.

**Try on stored runs** sits next to the save button while the form has a machine check. It holds the draft's checks against the runs you already keep, from the last day, 7, 30 or 90 days, as if the draft had been in force for the whole window, and lists what they would have matched. Nothing is saved: no version, no flag. When the draft is a change to a saved policy, the answer also compares it with the flags the saved policy has on the same events: which both flag, which only the draft would flag and which only the saved policy flagged. The same open rules that check arriving runs are used, and times are the recorder's. Runs are taken newest first, and one try checks at most 500 runs within about 20 seconds; past that the answer says how many runs were left out. A check that could not be made because a payload is not kept is counted, not taken as no match. A run is checked whole or left out: its payloads are counted and sized before any is opened. The result counts events; when one event matches two checks, it also says how many check matches there were. Editing the draft, or the window, hides the result until it is tried again. Owners and admins try a draft from the policy form; investigators get the same form with only the try button, since a try reads payloads; viewers do not get it. Each try is noted in the audit log.

When you write a policy, the form offers your agents and their declared tools to pick for the "Agents it covers" and "Tools it covers" boxes. The boxes still take any name, so a policy can be written before its agent has recorded. A typed name that matches no declared or recorded agent is pointed out, because names are matched exactly.

## Authority

The Authority page lists your organisation's grants of authority: which agent may use which tools, on what, up to which limits and until when. Owners and admins issue, amend and revoke grants; every member can read them. Each change is a new version, timestamped with the hourly anchor, and **Download history** gives a file that `kizari grant verify` checks offline. Your own approval system can write grants too, with a grant key. Kizari records grants and checks recorded calls against them. It does not block a call. See [Grants kept in hosted Kizari](../guides/authority.md#grants-kept-in-hosted-kizari).

## Monitoring

Every run is held against the checks in your policies as it arrives. The Monitoring page lists the flags: the run, the event, the policy version in force when the event was recorded, and the check that matched. From a flag you can open a case on its run. Each flag gets its own case: when a run has two flags, or is already in another case, the Case column shows that case as related ("Run also in") and still offers a case for the flag that has none, so each case starts at its own flagged event. The case is opened only on the recording the flag is about: if that run has been deleted since, also when a new run has taken the same id, the case is refused and the page says so.

On paid plans a flagged run is kept past your retention period until an owner or admin releases it with the Release button in the Kept column. A release covers the flags stored at that moment: if a later check flags the run again, it is kept again. When there are many flags, "Show only the flags that keep a run" lists the holds that are still in place, and the run id box finds the flags of one run, however old, so one hold can be released without touching the others. On the Free plan a flagged run is removed after the retention period like any other run, and the flag itself stays on record. A case keeps its runs on every plan. Keeping a run never blocks or delays your agent.

A flag is a rule match on what the agent recorded, not a finding. Kizari keeps the record and never blocks or delays an agent. The page also says how many runs were checked, how many are waiting, how many checks could not be made because a payload is not kept, and how many events carry a recorded time that cannot be read. A flag shows the title its policy had in the version that matched. The same check can be rerun offline with `kizari policy check` on an exported policy history.

Runs recorded before a policy version took effect are not flagged by it, because a version cannot be dated in the past.

### Record health

The same page has a Record health section with three kinds of notice.

A stored run is checked again in rotation, about once a day: its hash chain, its head and event count, its signatures and the payloads kept for it. A notice says what no longer checks out, for example that the stored head does not match the events, or that a kept payload is gone or does not open. The check covers what the store holds. It cannot show that the recorder captured everything the agent did. A run with more than 20,000 events is checked without opening its payloads.

A silence notice says that no record arrived from an agent for 48 hours, when that agent had sent records on at least 3 of the 7 days before its last one. It is a statement about the record only. The agent may have been switched off, retired, or cut off from the network, or its recorder may have been removed. Kizari cannot tell which, and a notice never says the agent did nothing. When runs of an end customer were erased within those 48 hours, Kizari cannot tell when the last record arrived, so it keeps no notice until 48 hours have passed since the erasure. Any erasure in the organisation starts that wait again, also one that has nothing to do with the agent, because Kizari does not keep which agent an erased run belonged to. Meanwhile Record health counts the agent as one for which it is unknown whether records stopped. No notice does not mean that every agent is still recording. The 3 days are counted from the runs still stored, so an erasure can also mean that a silence is not noticed. When records arrive again the notice shows the time they resumed.

A group silence notice says that no record arrived from any agent of an [agent group](../guides/agents.md#groups) for the time that group's silence rule sets. Owners and admins turn the rule on, on the group's page, with 1 to 168 hours; without one there is no such notice. Members are worked out with the group's version at the time, which the notice names: an agent added later does not end a silence noted before. The count of groups that are silent now uses the current rule and the current version. A group from which no run is stored gets no notice, because there is no last record to count from. Choose a silence time shorter than your organisation's retention period. An agent's own 48 hour notice is separate and still appears.

Notices are kept and never edited. The "Now" column is read fresh each time: a run that failed a check and passes a later one shows both facts. Any member can read the notices.

### Email alerts

On the Starter plan and above, owners, admins and investigators get an email when monitoring records new flags or record health notices. The email is a summary: how many of each, and a link to the Monitoring page. It carries nothing from a run. Each person gets at most one summary per organisation in 15 minutes, and what arrives in between is counted in the next one. A summary that could not be delivered at first is sent together with any newer one, as one email. Each person can switch the email off under Account, Email notifications. On the Free plan flags and notices are shown in the Workbench only.

### Slack and webhooks

On the Growth and Enterprise plans the same alerts can also go to Slack channels and to your own HTTPS endpoints. An owner or admin adds them under Settings, Integrations. See [Slack and webhook alerts](#slack-and-webhook-alerts) below.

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
| API keys | Create and revoke ingest keys (see [Sending runs](sending-runs.md)), policy keys, which let your CI push policy files (see [Policies](../guides/policies.md#keeping-policies-in-a-repository)), and grant keys, which let your approval system record grants (see [Authority checks](../guides/authority.md#grants-from-your-own-approval-system)) |
| Signing keys | Register and revoke the public keys of your agents |
| Members | Invite people and set roles |
| Model providers | Keys used for replays |
| Integrations | Connect a Langfuse Cloud project so its traces are kept as runs, connect a Claude Enterprise organisation for vendor logs, connect an AWS account to read CloudTrail and Bedrock logs into cases, connect the Vercel projects that run your agents (see [Agents on Vercel](vercel.md)), and add Slack and webhook destinations for alerts (owners and admins connect; every member sees the status) |
| Plan | This month's usage against your plan |
| Audit log | Who did what in the organisation, including any payload access |

### Langfuse

An owner or admin picks the project's region (EU, US, Japan or HIPAA), pastes the project id and a secret key made for Kizari in the project's settings in Langfuse, and selects Connect. Kizari asks Langfuse once whether the key reads that project, then encrypts the key with the organisation's data key; only its last four characters are shown. Every 15 minutes Kizari reads new traces and keeps each one that has been quiet for 30 minutes as a run, marked as third party evidence: Langfuse is the source, not a signed recorder. The first pass looks back one day. The page shows how far the project has been read, the last error if Langfuse refused the key or could not be reached, the runs kept, and traces still waiting, not kept, or changed after they were kept (the kept run is not updated). Disconnect stops the reading; runs already kept stay. The page says whether a disconnect went through; when it did not, the project stays listed with the reason. A pass that started after the last good one and has not reported back is shown as not known yet, never as a good pass. Kizari does not read self-hosted Langfuse from its side: run [`kizari sync langfuse`](../guides/importers.md#sync-from-langfuse) on yours.

### Slack and webhook alerts

On the Growth and Enterprise plans an owner or admin adds up to 10 destinations under Settings, Integrations:

- **Slack**: create an incoming webhook for the channel in your Slack workspace and paste its address (`https://hooks.slack.com/services/...`).
- **Webhook**: an `https://` address on port 443 or 8443 that is reachable from the internet. Kizari does not send to private or internal addresses and does not follow redirects.

A destination can be limited to agent groups when it is added (tick them under "Only for agent groups"). It then gets only the new flags whose agent was in one of those groups when the event was recorded, or whose policy applied through one, and the notices of those groups' own silence rules. It gets no other record health notices, and no message when nothing new is about its groups. The webhook body then carries `"groups": ["refunds"]` in `data`, and the Slack text names the groups. A destination without groups gets everything, as before.

It can also be limited to [end customers](../guides/end-customers.md), by key, or to segments. It then gets only the new flags of runs labelled with one of those end customers, with a person of one of those accounts, or with an end customer who was in one of those segments when the event was recorded. It gets no record health notices, also not those of a group's silence rule, because they are not about an end customer. With groups as well, a flag must match both. A flag of a run with no end customer recorded never matches. The webhook body then carries `"segments": ["enterprise"]` or `"customers": 1`, the number of the named end customers that have a new flag. Messages never hold an end customer's key.

Addresses are encrypted with your organisation's data key; only the host is shown. Each destination gets the monitoring digest (new flags and record health notices, at most one per 15 minutes), with counts and a link to Monitoring, never run content. **Send test** queues a test message. The page shows the last 10 messages per destination and what the endpoint answered. A message is delivered when the endpoint answers with a 2xx status; otherwise it is tried again after 1, 5, 30, 120 and 360 minutes, then given up.

A webhook request is a JSON `POST`:

```json
{"id": "ahe_...", "type": "monitoring_alert", "created_at": "2026-12-18T12:00:00Z", "organisation": "tn_...",
 "summary": "Monitoring recorded 2 new flags (a recorded event matched a policy check).",
 "data": {"flags": 2, "outside_grant": 0, "no_grant": 0, "unclassified": 0, "integrity": 0, "silence": 0, "group_silence": 0, "until": "..."}, "link": "https://app.kizari.us/orgs/tn_.../monitoring"}
```

`flags` is the number of new flags of every kind. `outside_grant` counts those where a recorded call went outside the grant of authority it cites, and `no_grant` those where a policy says a call needs a grant and the call cites none; the rest are policy check matches. An alert queued before flags were counted by kind has `outside_grant` and `no_grant` set to `null` and its flags under `unclassified`, because they may be of any kind. `integrity`, `silence` and `group_silence` count the record health notices of each kind. The email and the Slack message give the same counts. A flag is a rule match on what the agent recorded, not a finding.

`type` is `test` for a test message. Every request carries `Kizari-Event-Id` (the same on every retry of one message, so you can drop repeats), `Kizari-Timestamp` (Unix seconds) and `Kizari-Signature: v1=<hex>`. To check it, compute the HMAC-SHA256 of the timestamp, a full stop and the raw body with the signing secret shown when the webhook was added, compare in constant time, and refuse old timestamps:

```python
import hashlib, hmac, time

def from_kizari(secret: str, headers, body: bytes, tolerance: int = 300) -> bool:
    ts = headers["Kizari-Timestamp"]
    want = "v1=" + hmac.new(secret.encode(), ts.encode() + b"." + body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(want, headers["Kizari-Signature"]) and abs(time.time() - int(ts)) <= tolerance
```

The secret is shown once. To change it, remove the webhook and add it again.

### Claude Enterprise

On the Growth and Enterprise plans an owner or admin connects a Claude Enterprise organisation with a Compliance Access Key. A primary owner of the Claude organisation creates the key in Claude's organisation settings with `read:compliance_user_data` and no delete scope; an Admin API key does not work. Kizari asks Anthropic once whether the key reads chats, then encrypts it with your organisation's data key; only its last four characters are shown. Up to five sources can be connected. Disconnect deletes the key; vendor logs already kept with cases stay.

On a case, the Vendor logs tab lets an owner, admin or investigator give a member's email and the days to look at (UTC, at most 31), list that member's chats and Claude Code sessions, pick up to 25 and import them. The search reads Anthropic's organisation-wide lists, keeps only that member's entries for the page and stores none of it. The import keeps every answer for the picked conversations byte for byte as one vendor log, labelled a vendor record, sealed on import: Anthropic's account of what its app showed, not a recording by your agent. A Claude Code session that reaches outside the days picked can only be kept whole, and the page asks before it does. Opening a vendor log shows its conversations, messages and tool calls, and every gap the vendor's answers show, such as text the vendor shortened or reasoning it removed. Vendor logs are not part of the evidence bundle yet. The same file can be read outside Kizari with `kizari vendor-log`.

### AWS CloudTrail and Bedrock

On the Growth and Enterprise plans an owner or admin connects an AWS account in two steps under Settings, Integrations. Starting a connection with a name shows an external ID that Kizari made and the trust policy for a role the customer creates: only Kizari's ingest role may assume it, and only with that external ID. The role needs `s3:ListBucket` on the log folders, `s3:GetObject` on the objects below them and, for a bucket encrypted with the customer's own KMS key, `kms:Decrypt`. The second step takes the role's ARN, the regions and the bucket (and prefix) CloudTrail and Bedrock write their logs to. Kizari checks that the role refuses a request without the external ID, accepts one with it, belongs to the account its ARN names and can list every log folder, and saves nothing otherwise. Once connected, the exact read policy is shown. No AWS key is given to Kizari or stored. Cancel or Disconnect stops every read; logs already kept with cases stay.

On a case, an owner, admin or investigator reads up to 3 whole days (UTC) through the role. On the Findings tab, Read CloudTrail keeps the account's events in the window as one outcome export (family `cloud.api_call`); files delivered up to an hour after the window are read too. On the Vendor logs tab, Read Bedrock logs keeps the account's model calls in the window as one vendor log, shown as model calls with their operation, region, caller and tokens. Records for other accounts or outside the window are counted and left out. Without giving Kizari AWS access, a vendor log made with `kizari aws bedrock` can be uploaded on the same tab; a file that still holds another account's records or records outside its window is refused.
