# Authority checks

An authority check answers one question for every action in a run: did the record show a grant that allowed exactly this?

`kizari.authority` (rule `authority/0.1`) checks every recorded action against the grant it cites, offline and deterministically. A spec says which events are actions, grant requests and grant decisions, and where their fields are; [`examples/authority/refund-spec.json`](https://github.com/Kizari-AI/kizari/blob/main/python/examples/authority/refund-spec.json) is a worked example for refunds. A grant is never inferred from similarity: an action uses the grant it cites, or none. Only context the system implies but does not record (a currency) may be a spec constant; decisions, grant ids, objects and amounts are always read from the recorded events, and a spec that tries otherwise is refused before any verdict.

For each action the result is `authorized`, `not_authorized` (with every failed check: scope, expiry, currency, amount, cumulative amount, payee, use count, a decision recorded before the action), `no_grant_required` (under the spec's threshold), `duplicate_notification` (the same non-blank transaction reference seen again with identical facts, counted once; a reference repeated with different facts is `unknown` and names both records) or `unknown` (a field needed to decide is absent or unreadable). A grant is used once unless its request states `max_uses`, every use counts (including one whose amount cannot be read, which leaves the balance uncertain), amounts must be positive, only amounts in the grant's currency count against it, so one 10 USD approval cannot cover two 1,800 USD refunds. Money is compared in integer minor units with an explicit currency.

From the `python/` directory of the [repository](https://github.com/Kizari-AI/kizari):

```
kizari authority examples/authority/refund-spec.json examples/authority/runs/*/ \
    --key "$(cat examples/authority/runs/fixture-key.txt)"
```

The run must verify first. The command exits 1 if any action is `not_authorized` or `unknown`. `--json` prints the full report, including each grant and its uses.

## Recording so that authority can be checked

- Record every approval with `record_approval` (or the framework integration's approval helpers) and give it a `request_id`.
- Pass that id to the tool that acts, as an argument, so the recorded `tool.call` cites the grant it used.
- Put the amount, currency, payee and scope in the approval's `details`, so the check has something to compare.

## Standing grants

The check above reads grants that were requested and decided inside the same run. Real authority usually lasts longer: a manager allows a refund agent to issue refunds for a quarter, or a customer allows a procurement agent to spend up to a budget. Rule `authority/0.2` checks tool calls against grants like these.

Kizari records and checks grants. It does not issue credentials that other systems enforce, and it never blocks an action. A grant on record is evidence of the authority that was given, not proof that no other authority existed.

### The grant record

A grant is a `kizari-grant/1` document, kept as a history of versions. The first version issues it. Each later version amends or revokes it and names the hash of the version before, so an edited or missing version shows. A revoked grant stays revoked.

```python
from kizari.grant import build_grant, history_doc, revoke, sign_version

g1 = build_grant(
    grant_id="g_refunds_q1",
    issuer={"org": "acme", "principal": "maria@acme.example", "kind": "human", "identity": "stated"},
    agent="refund-bot",
    tools=["issue_refund"],
    limits={"currency": "USD", "per_use_minor": 50000, "total_minor": 500000, "max_uses": 100},
    valid_from="2027-01-02T09:00:00Z",
    expires_at="2027-03-31T23:59:59Z",   # None records a grant with no end, and says so
)
g2 = revoke(g1, written_at="2027-02-15T12:00:00Z", note="vendor contract paused")
history = history_doc([g1, g2])          # kizari-grant-history/1
```

A grant names who issued it and how that identity is known: `stated` (the issuer's own word), `workbench`, `imported` (a credential issued elsewhere, cited under `evidence`) or `key`. With `key`, the issuer signs each version (`sign_version`) and the check needs the issuer's public key to accept it. A signature shows who wrote the version, not that the grant was wise or complete.

An agent can pass part of its authority to another agent with `delegated_from`. The delegated grant must stay inside its parent: the same or fewer tools and objects, no later end, no higher limits. Every use counts against the parent's limits too, and revoking the parent ends the child.

### Recording uses

```python
kizari.record_grant(g1, source="workbench")        # optional: the agent's own copy of the grant

with kizari.use_grant("g_refunds_q1", object="B2210", amount="120.00", currency="USD"):
    issue_refund("B2210", 120)                     # the tool.call gets an authority.use child
```

`use_grant` writes an `authority.use` event as the child of each `tool.call` recorded inside the block, with the facts the agent states about the action. `record_use` does the same for a call recorded elsewhere, and `record_revoke` records that the agent learned a grant was revoked (for example a token that was refused).

### Checking

```
kizari grant verify grants/g_refunds_q1.json --issuer-key "$(cat acme-issuer.pub)"
kizari grant check runs/*/ --grants grants/g_refunds_q1.json --require issue_refund \
    --key "$(cat agent.pub)" --issuer-key "$(cat acme-issuer.pub)"
```

Each call that cites a grant is `authorized`, `not_authorized` with every failed check, or `unknown` when a fact needed to decide is missing. The checks are: the grant is known, issued and not revoked at the time of the call, the call is inside the valid period and before expiry, the run's agent is the grantee, the tool and object are in scope, the amount, currency, total, count and payee fit the limits, and every grant up the delegation chain was in force and covers the delegated one. A call to a tool named with `--require` that cites no grant is `not_authorized`. Other calls that cite nothing are not reported.

Things to know:

- A grant's history from the issuer (`--grants`) is the record the check uses. A grant the agent recorded in a run is used only when no history is given, is labelled as the agent's own record, and counts only from the moment it was recorded.
- Calls are checked in the order of their recorded times across all the runs given, so totals and use counts include every use in those runs and none from runs left out. A run given twice is refused. Calls at exactly the same time in different runs cannot be ordered: each is checked as if it came first and as if it came last, and when that changes the verdict the call is `unknown` (`order_unknown`). Calls in one run keep their sequence.
- Spending is kept for every use, whether or not the grant has a money limit yet, so a total added later by an amendment counts what was spent before it. An earlier use with no amount, or one in another currency made before the grant had a money limit, leaves that total `unknown`.
- The version in force is the one written last before the call. A version's `written_at` is the issuer's clock unless the history is anchored.
- A broken history (an edited version, a gap, a fork) makes the calls that rely on it `unknown`, never `authorized`.
- A grant counts in a run from the event that recorded it: earlier in the same run by sequence, or strictly earlier in time in another run. A copy recorded in another run at the very same time as the call does not count, because the two cannot be ordered.
- A revocation the run recorded (`authority.revoke`) before the call ends the grant for that call, and so does one recorded for any grant up the delegation chain.
- The currency of a grant's limits cannot change between versions; to change it, revoke the grant and issue a new one. Spending is kept per currency and never added across currencies.
- When a use states both `amount` and `amount_minor`, they must agree. Two different amounts are conflicting evidence: the call is `unknown`, whatever the grant's limits, and later checks of a total are `unknown` too. A missing amount makes later checks `unknown` only where a total limit applies.

### Sealing grant checks in a bundle

```
kizari bundle runs/refund-b2210 --key "$(cat agent.pub)" \
    --grants grants/g_refunds_q1.json --out case.zip
kizari verify case.zip --key "$(cat agent.pub)"
```

Each `--grants` file is sealed byte for byte as an exhibit, and every bundled run with a call that cites a grant gets a finding of kind `grant`. The verifier checks each history again and recomputes the calls with rule `authority/0.2`, so a reviewer can repeat the check from the bundle alone. The finding keeps the terms of every version it used (issuer, grantee, tools, objects, limits, valid period, state and hash), and the report lists them under "Authority on record" with a verdict for each call.

Things to know:

- A finding checks one run. Totals and use counts include only that run, unless the finding's input lists earlier uses (`prior_uses`); the result says which, and earlier uses are labelled as stated by whoever counted them, since the bundle does not hold the runs they came from.
- A history that does not check out is refused rather than sealed, and so are two histories for the same grant.
- Anchors inside a history are not checked by the finding (`anchors: not_checked`). Check them with `kizari grant verify`.
- No issuer key is used, because a key carried in the bundle would vouch for itself. The issuer is the one the history names; the finding records `issuer_verified: false` for every version, and whether a signature is present (`issuer_signature`). A version whose issuer is known by a key (`identity: key`) leaves the calls relying on it `unknown`, as `kizari grant check` does without `--issuer-key`. Check the signatures with `kizari grant verify --issuer-key` on the exhibit file. A sound hash chain shows each version links to the one before; it does not show who issued them.
- A finding does not show that no other authority existed outside the record.

### Grants kept in hosted Kizari

On hosted Kizari, owners and admins can keep their organisation's grants in the store, so the record of authority does not depend on the agent's own copy. Each version is built with the same `kizari.grant` functions and checked the same way:

- A version is written by the signed-in member who made it. Its issuer is that member's user id with identity `workbench`, and its `written_at` is the store's clock. A version cannot be backdated: the store refuses one that says it was written more than five minutes before it arrived.
- Versions are append-only. An amendment replaces the terms it names (a new `limits` object replaces the old one as a whole) and keeps the rest; a revocation is final. Grants passed on by an agent (`delegated_from`) are amended and revoked where they were issued.
- The hourly timestamp anchor also covers the latest version of every grant, in an anchor of its own. An exported history (`kizari-grant-history/1`) then names the organisation under `tenant_id` and carries the anchor files under `anchors`.
- Every active grant stays revocable: an active version is at most 60,000 bytes and a grant has at most 1,000 versions, the last of which is kept for its revocation.
- The Free plan keeps up to 10 grants active (not revoked and not expired) at once. Paid plans have no limit.

In the Workbench, the Authority page lists the organisation's grants and how many are active against the plan. Owners and admins issue a grant there (agent, tools, objects, money and use limits, payees, conditions, start, end or no end date, and the approval record it rests on). A grant's page shows its current terms, every version with who wrote it and when, and the time an anchor shows it existed once the hourly run has covered it. A change of terms is saved as a new version, made to the version shown on the page: if someone saved another version in the meantime, the save is refused and the page asks for a reload, so their change is not undone (over HTTP, send the hash you read as `if_head` on `/v1/app/grants/amend`). Fields left as they were keep their stored values exactly. The currency of a limit cannot change between versions. Revoking takes effect at once. The page's Download history button gives the file `kizari grant verify` checks.

#### Grants from your own approval system

Where people approve what an agent may do in another system (a ticket queue, an access request tool, an internal admin page), that system can record each approval as it happens. An owner or admin creates an API key of role Grant under Settings, API keys. The key writes grant versions and does nothing else: it cannot send runs or read anything.

```
export KIZARI_API_KEY=kz_gra_...   KIZARI_INGEST_URL=https://api.kizari.us
kizari grant issue terms.json --by jane@example.com
kizari grant amend g_refunds_q1 changes.json --note "Raised in OPS-130" --by jane@example.com
kizari grant revoke g_refunds_q1 --note "Agent retired" --by ops-bot --by-kind system
```

`terms.json` holds the same fields as the Workbench form: `agent`, `tools`, and optionally `grant_id`, `agent_org`, `objects`, `limits` (`currency`, `per_use_minor`, `total_minor`, `max_uses`, `payees`), `conditions`, `valid_from`, `expires_at` or `no_expiry`, `evidence` and `note`. `changes.json` holds only the fields that change. Over HTTP the same bodies go to `POST /v1/authority/grants`, `/v1/authority/grants/amend` and `/v1/authority/grants/revoke`, with `issuer: {"principal", "kind"}` for who approved. A body that repeats a field at any depth, such as two `limits`, is refused with 400 `bad_json` and nothing is written; the CLI refuses such a file before sending it.

Who approved is your system's statement: the version's issuer has identity `stated`, with the principal you sent (or `api_key:<label> (<prefix>)` when you send none). Kizari records which key delivered each version, by its label and its prefix as the API keys page lists it, and the Workbench shows both. The same checks, plan limit and timestamps apply as for grants issued in the Workbench, and a grant can be changed from either place.

#### Grants a customer approves

When your agent acts on a customer's authority, the customer can give that authority itself. On the Growth and Enterprise plans an owner or admin opens Authority, "Ask a customer to approve a grant", writes the terms and names the customer and its email domain. Kizari makes a link, shown once, that you send to the customer yourself. It works for 7 to 90 days.

The person who opens the link signs in to Kizari with an email link. Only an address at exactly that domain sees the terms (a subdomain is another domain); anyone else is told only that the request is for another company address. They approve or decline once. Approving writes version 1 of the grant:

- `issuer.org` is the email domain, `issuer.principal` the address the approver proved, and `issuer.identity` is `workbench`, because they signed in at Kizari. `grantee.org` is your organisation's name.
- `evidence` names the request (`kizari-grant-request`) with the hash of the exact document the approver was shown.
- The grant starts when it is approved unless the terms name a later start. As with every grant, it does not cover calls made before it was written.

You cannot change terms a customer approved: ask for a new grant and revoke the old one. You can revoke the grant, and so can anyone at the customer's domain who has the link, also after the time to answer has passed. The history shows who did.

What this record shows, and what it does not:

- It shows that someone who received mail at an address of that domain approved these terms at that time. It does not show that this person may approve for their company, or that the domain belongs to the customer you named: you wrote both the name and the domain. A reader who needs that should ask the customer.
- A member of your organisation cannot answer its own request, and your own email domain and public mail providers (such as gmail.com) are refused as a customer's domain.
- The approver's email address stays in the grant's history and in every export of it. The page says so before they approve.

Download a grant's history and check it offline, anchors included. Ingest answers with the history and a listing for the Workbench page; the file to keep and check is the `history` field alone:

```
curl -s "$KIZARI_URL/v1/app/grant/history?grant=g_refunds_q1" -H "Authorization: Bearer $TOKEN" \
    -H "X-Kizari-Tenant: $ORG" | jq .history > g_refunds_q1.json
kizari grant verify g_refunds_q1.json
kizari grant check runs/*/ --grants g_refunds_q1.json --require issue_refund
```

`grant verify` prints the time by which an anchor shows each version to have existed, and exits 1 if an anchor does not verify or does not match the history. A time is carried to an earlier version only through intact links: an edited version gets none. With `--json`, each history's `ok` is the whole result and `chain_ok` the chain alone. An anchor shows when a version existed. It does not show that the issuer had the authority it passed on.

### Grant checks on hosted cases

On a case's Findings tab, owners, admins and investigators can check a run of the case against the organisation's grants ("Check against your grants", or `POST /v1/app/cases/{id}/findings` with kind `grant` and input `{"run_id": ...}`). Ingest reads the history of every grant the run cites, and of the grants they were delegated from, from the store, never from the request, and keeps each with the case as an exhibit of kind `grant-history`, with its anchor files. The uses of those grants counted in other runs (the same uses the flags count) go into the finding's input, so limits include them and the result says they were stated by the store. The finding and the histories are sealed into the case's evidence bundle exactly as `kizari bundle --grants` seals them, and the report draft lists the grants and each call's verdict under "Authority on record".

Things to know:

- A run whose calls cite no grant, or whose grants are none of them in the store, is refused: there is nothing to check. A grant the agent recorded in the run and the store does not hold is checked against the run's copy, labelled as the agent's own record.
- The histories are kept as they stand when the check is made. A later amendment or revocation is a new history: check again to use it. The finding is shown as stale once its run grows.
- Only uses recorded no later than the run's last event are added, since later ones cannot bear on its calls. At most 10000 of those fit in one finding; past that the check is refused.
- The histories are kept as exhibits named by their bytes (`grant-history.<hash>`); the grant id is in the history and its description.

### Flags on arriving runs

On hosted Kizari, the calls of each arriving run that cite a grant are checked after the run arrives, once it has ended (see below), with the same rule as `kizari grant check` (`authority/0.2`): the grant's versions from the organisation's store, the run's own events, and the uses already counted in runs decided before. A call the rule finds `not_authorized` becomes a flag on the Monitoring page, beside the flags from policy checks. It names the run, the call, the grant and the version that was in force, and lists the rule's reasons (for example `outside_scope`, `over_limit_total`, `grant_after_revocation`, `wrong_agent`). Flagged runs are kept and reach your alerts like any other flag, and a case can be opened from one.

Nothing is blocked or delayed: the run is stored and answered first, and the check runs afterwards. A flag is a rule match on what was recorded, by the recorder's clock. It is not a finding.

A citation can be recorded after its call (`record_use`), and a second citation of the same call changes its verdict, so a run's calls are decided once: when the run has ended (a `run.end` event) or has had no new event for an hour. Until then nothing is flagged or counted, and the Monitoring page counts the run as not ended yet. Where a run is split into batches does not change its verdicts.

The reasons quote what the call recorded, such as a payee or an amount. Owners, admins and investigators see them in full; viewers see the reason codes only.

Things to know:

- A call whose verdict is `unknown` (a fact the rule needs was not recorded, such as an amount under a money limit) is counted on the Monitoring page and not flagged. That is not a pass.
- A call citing a grant that is neither in the store nor recorded in the run is counted as not on record and not flagged: the grant may be kept somewhere Kizari does not see. A call that needs a grant and cites none is flagged only where a policy says it needs one (see [Calls that need a grant](policies.md#calls-that-need-a-grant)).
- Use counts and totals include the uses of every run decided before, from the moment each call was recorded, including uses of a grant the run itself recorded that was delegated from a grant in the store. Uses count in the order runs are decided: when a run with an earlier call is decided after a later one, the later call keeps its verdict and does not get the flag the earlier use would have caused. Rerun `kizari grant check` on all the runs to see the verdicts in recorded time order.
- A run that carries on after it was decided (it had gone quiet for an hour) is decided again when it next ends or goes quiet. The flags and uses of the earlier pass are kept, so a citation recorded more than an hour after its call, in a run that has not ended, is not waited for.
- Each use counted is kept with the call's recorded time, amount and currency (never a payload), and outlives the removal of its run: the use still happened.

`check_grants(..., prior_uses=...)` in the open package takes those kept uses, and `GrantReport.prior_uses(run_id)` gives the uses a check counted, so anyone can check runs one at a time the way the store does.
