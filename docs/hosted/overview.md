# Hosted Kizari: overview and plans

Recording to files and verifying never need an account. Hosted Kizari is for when a team wants to review runs together and keep them somewhere the agent's operator cannot quietly change.

## What hosted Kizari adds

| | Open source only | With hosted Kizari |
| --- | --- | --- |
| Record, verify, bundle | Yes, on your machine | Yes |
| Where runs live | Your disks | An evidence store that checks every batch on arrival: chain, payload hashes and signatures against the keys you registered |
| Anchoring | When you run `kizari anchor` or `kizari bundle` | Every run with new events, once an hour |
| Review | Command line and JSON | The Workbench: timelines, filters, integrity status, cases, run comparison |
| Policies | Policy files you keep yourself, checked with `kizari policy verify` | A policy registry with version history, timestamped with the hourly anchor, acknowledgements by your members and customers, and a monthly record |
| Monitoring | Not included | Every arriving run is held against your policy checks. Flags, record health notices (a run that no longer verifies, an agent that stopped sending records) and an Agents page |
| Alerts | Not included | In the Workbench on every plan. Email summaries from the Starter plan up. Slack channels and signed webhooks on Growth and Enterprise, for everything or for chosen agent groups |
| Agent groups | Group files you keep yourself, used by `kizari policy check` | Groups of agents that do the same job, kept as versions, so one policy covers all of them |
| End customers | A label on each run | A list of the businesses and people your agent served, with their runs, flags and cases. Send your own list by CSV or API |
| Grants of authority | Grant files you keep yourself, checked with `kizari grant check` | A registry of what each agent may do, with version history and hourly timestamps. Arriving calls that cite a grant are checked against it |
| Other sources | Import trace exports by hand | Langfuse Cloud traces kept as runs. On Growth and Enterprise, Claude Enterprise conversations and AWS CloudTrail and Bedrock logs read into a case |
| Replay | Not included | Agent-free replay of a recorded decision, on your own model key |
| Reports | Verify only | Signed investigation reports from Kizari |

## Addresses

| Address | What |
| --- | --- |
| `https://app.kizari.us` | The Workbench. Sign up, sign in, review runs |
| `https://api.kizari.us` | Ingest. Where the recorder and `kizari push` send runs |

## Create an account

Either run `kizari login` in a terminal, which opens the sign-up page and connects the machine in one step, or go to [app.kizari.us](https://app.kizari.us), sign up with your email and create an organisation.

An organisation holds your runs, cases, keys and members. One person can belong to several.

## Plans

The Free plan includes 5,000 runs a month with 30 days of retention. A run that a policy check flagged is not kept longer on the Free plan; paid plans keep flagged runs until they are released. On the Free plan flags and record health notices show in the Workbench only; email alerts start with the Starter plan.

| | Free | Starter | Growth | Enterprise |
| --- | --- | --- | --- | --- |
| Policies in force at once | 3 | No limit | No limit | No limit |
| Grants active at once | 10 | No limit | No limit | No limit |
| Listed end customers | 50 | 5,000 | 100,000 | By agreement |
| Email alerts | No | Yes | Yes | Yes |
| Slack and webhook alerts | No | No | Yes | Yes |
| Claude Enterprise and AWS logs in cases | No | No | Yes | Yes |

Paid plans raise the monthly runs and the retention period and add anchoring options, legal hold and investigations. The current comparison is at [kizari.us/pricing](https://kizari.us/pricing/). Usage for the month is shown in the Workbench under Settings, Plan.

## Members and roles

| Role | Can do |
| --- | --- |
| Owner | Everything, including approving replay costs and managing members |
| Admin | Manage keys and members, approve CLI logins, write policies, grants, agent groups and the list of end customers, erase an end customer, connect integrations, and everything an investigator can |
| Investigator | Open payloads, work on cases, run comparisons and evaluate harm predicates |
| Viewer | See runs, their integrity, flags, policies and grants without opening payloads |

Invite people under Settings, Members. Two-factor sign-in is available under Your account.

## How your data is handled

- Payloads are encrypted with a data key that belongs to your organisation.
- Redaction happens in your process before anything is sent. Hosted Kizari never sees a redacted value. See [Redaction](../guides/redaction.md).
- Kizari staff cannot read a payload without a logged, time-limited grant. Access shows in your organisation's audit log (Settings, Audit log).
- Evidence leaves hosted Kizari as [evidence bundles](../guides/bundles.md), which anyone can verify offline with the open package. You do not have to trust the hosted service to trust the evidence.
