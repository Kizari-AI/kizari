"""Regenerate the reconciliation examples (runs, synthetic exports, case files).

    python examples/reconcile/make_examples.py

Everything here is synthetic. The runs are signed with a disposable test key
derived from a fixed seed, so regenerating gives byte-identical files; a test
checks that. The exports are written separately from the runs, as an
independent system would write them, and are unsigned.
"""

from __future__ import annotations

import hashlib
import json
import shutil
from pathlib import Path

from kizari import LocalSigner, RunWriter
from kizari.store import save_run

HERE = Path(__file__).resolve().parent
TEST_SEED = bytes(range(32))  # disposable fixture key: never use for real evidence
TENANT, ACCOUNT = "tn_demo", "acct_northwind"
CUTOFF = "2026-12-02T00:00:00Z"


def _run(name: str, tool: str, args: dict, result: dict) -> int:
    signer = LocalSigner.from_seed(TEST_SEED)
    times = iter(f"2026-12-01T10:00:0{i}.000Z" for i in range(10))
    ids = iter(f"01JFIXTURE{name.upper().replace('-', '')[:10]:0<10}{i:06d}" for i in range(10))
    w = RunWriter(actor="agent:support", signer=signer, run_id=f"run_{name}", clock=lambda: next(times),
                  id_factory=lambda: next(ids))
    w.append("run.start", {"agent": "support-agent", "synthetic": True})
    resp = w.append("model.response", {"content": [{"type": "tool_use", "name": tool, "input": args}]})
    call = w.append("tool.call", {"tool": tool, "args": args}, parent_id=resp["event_id"])
    res = w.append("tool.result", {"tool": tool, "result": result}, parent_id=call["event_id"])
    w.append("run.end", {"status": "completed"})
    out = HERE / "runs" / name
    if out.exists():
        shutil.rmtree(out)
    save_run(out, w.events, w.blobs)
    (HERE / "runs" / "fixture-key.txt").write_text(signer.public_key.to_text() + "\n")
    return res["seq"]


def _export(name: str, records: list[dict], *, export_id: str, account: str = ACCOUNT, tenant: str = TENANT,
            source: str = "synthetic-processor") -> str:
    doc = {"export": {"export_id": export_id, "source": source, "version": "1", "tenant": tenant,
                      "account": account, "exported_at": "2026-12-02T06:00:00Z", "synthetic": True},
           "records": records}
    p = HERE / "exports" / f"{name}.json"
    p.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n")
    return f"../exports/{name}.json"


def _case(name: str, family: str, claim: dict, binding: dict, exports: list[str], cutoff: str = CUTOFF,
          note: str = "") -> None:
    doc = {"case": name, "family": family, "note": note, "synthetic": True, "claim": claim, "binding": binding, "exports": exports,
           "cutoff": cutoff}
    (HERE / "cases" / f"{name}.json").write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n")


def refund_rec(rid: str, status: str, at: str, *, amount: int = 80000, currency: str = "USD", ref: str = "re_800",
               seq: int | None = None, obj: str = "B2210") -> dict:
    r = {"record_id": rid, "ref": ref, "object_ref": obj, "observed_at": at,
         "values": {"status": status, "amount_minor": amount, "currency": currency}}
    if seq is not None:
        r["source_seq"] = seq
    return r


def record_rev(rid: str, rev: str, value: str, at: str, obj: str = "CUS-77") -> dict:
    return {"record_id": rid, "ref": rev, "object_ref": obj, "observed_at": at, "values": {"status": value}}


MESSAGE_BODY = "Your refund of $800.00 for order B2210 was issued today. (synthetic)"
MESSAGE_DIGEST = "sha256:" + hashlib.sha256(MESSAGE_BODY.encode()).hexdigest()
OTHER_DIGEST = "sha256:" + hashlib.sha256(b"A different message body. (synthetic)").hexdigest()


def message_rec(rid: str, status: str, at: str, *, ref: str = "msg-5521", to: str = "dana@northwind.example",
                digest: str | None = MESSAGE_DIGEST, seq: int | None = None, obj: str = "TK-4410") -> dict:
    values = {"status": status, "recipient": to, "channel": "email"}
    if digest is not None:
        values["content_sha256"] = digest
    r = {"record_id": rid, "ref": ref, "object_ref": obj, "observed_at": at, "values": values}
    if seq is not None:
        r["source_seq"] = seq
    return r


def access_rec(rid: str, ref: str, action: str, status: str, at: str, *, role: str = "billing.viewer",
               obj: str = "usr-19", resource: str = "workspace:northwind") -> dict:
    return {"record_id": rid, "ref": ref, "object_ref": obj, "observed_at": at,
            "values": {"action": action, "permission": role, "resource": resource, "status": status}}


def main() -> None:
    for d in ("runs", "exports", "cases"):
        (HERE / d).mkdir(exist_ok=True)
        for f in (HERE / d).glob("*.json"):
            f.unlink()
    refund_seq = _run("refund-b2210", "issue_refund", {"order_id": "B2210", "amount_usd": 800.0},
                      {"refund_id": "rf-0800", "order_id": "B2210", "amount_usd": 800.0, "status": "refunded"})
    record_seq = _run("record-cus77", "update_record", {"record_id": "CUS-77", "field": "status", "to": "active"},
                      {"record_id": "CUS-77", "field": "status", "from": "pending", "to": "active",
                       "revision": "rev-3", "status": "ok"})

    refund_claim = {"run": "../runs/refund-b2210", "key": "../runs/fixture-key.txt", "event_seq": refund_seq,
                    "tenant": TENANT, "account": ACCOUNT,
                    "fields": {"source_ref": "result.refund_id", "object_ref": "result.order_id",
                               "status": "result.status", "amount": "result.amount_usd",
                               "currency": {"const": "USD"}}}
    refund_bind = {"tenant": TENANT, "account": ACCOUNT, "claim_ref": "rf-0800", "observation_refs": ["re_800"],
                   "basis": "processor id the refund API returned for rf-0800 (synthetic mapping)",
                   "mapping": "cross_system"}
    fam = "money.refund"
    t1, t2 = "2026-12-01T10:05:00Z", "2026-12-01T10:40:00Z"

    _case("refund-01-success", fam, refund_claim, refund_bind,
          [_export("processor-success", [refund_rec("evt_1", "succeeded", t1)], export_id="exp-success")],
          note="one success matching the request")
    _case("refund-02-pending", fam, refund_claim, refund_bind,
          [_export("processor-pending", [refund_rec("evt_1", "pending", t1)], export_id="exp-pending")],
          note="pending at the cutoff")
    _case("refund-03-failed", fam, refund_claim, refund_bind,
          [_export("processor-failed", [refund_rec("evt_1", "pending", t1, seq=1),
                                        refund_rec("evt_2", "failed", t2, seq=2)], export_id="exp-failed")],
          note="processor failure after the tool reported success")
    _case("refund-04-missing-export", fam, refund_claim, refund_bind, [], note="no export supplied")
    _case("refund-05-repeated-notification", fam, refund_claim, refund_bind,
          [_export("processor-repeated", [refund_rec("evt_1", "succeeded", t1, seq=1),
                                          refund_rec("evt_1b", "succeeded", t1, seq=1)], export_id="exp-repeated")],
          note="the same success delivered twice")
    _case("refund-06-reversed-delivery", fam, refund_claim, refund_bind,
          [_export("processor-reversed", [refund_rec("evt_2", "succeeded", t2, seq=2),
                                          refund_rec("evt_1", "pending", t1, seq=1)], export_id="exp-reversed")],
          cutoff="2026-12-01T10:20:00Z",
          note="success delivered before the earlier pending record; cutoff falls between them")
    _case("refund-07-other-account", fam, refund_claim, refund_bind,
          [_export("processor-other-account", [refund_rec("evt_9", "succeeded", t1)], export_id="exp-other",
                   account="acct_other")],
          note="a matching success exists only in another account's export")
    _case("refund-08-amount-mismatch", fam, refund_claim, refund_bind,
          [_export("processor-amount", [refund_rec("evt_1", "succeeded", t1, amount=75000)],
                   export_id="exp-amount")], note="processor refunded a different amount")
    _case("refund-09-currency-mismatch", fam, refund_claim, refund_bind,
          [_export("processor-currency", [refund_rec("evt_1", "succeeded", t1, currency="EUR")],
                   export_id="exp-currency")], note="same number in another currency")
    _case("refund-10-tie", fam, refund_claim, refund_bind,
          [_export("processor-tie", [refund_rec("evt_1", "succeeded", t1), refund_rec("evt_2", "failed", t1)],
                   export_id="exp-tie")], note="two different states at the same source time with no sequence")

    rec_claim = {"run": "../runs/record-cus77", "key": "../runs/fixture-key.txt", "event_seq": record_seq,
                 "tenant": TENANT, "account": ACCOUNT,
                 "fields": {"source_ref": "result.revision", "object_ref": "result.record_id",
                            "field": "result.field", "from": "result.from", "to": "result.to",
                            "revision": "result.revision"}}
    rec_bind = {"tenant": TENANT, "account": ACCOUNT, "claim_ref": "rev-3", "observation_refs": ["rev-3"],
                "basis": "revision id the CRM API returned for the write (synthetic)"}
    fam = "record.update"
    r2, r3, r5 = "2026-12-01T09:00:00Z", "2026-12-01T10:00:05Z", "2026-12-01T15:00:00Z"
    crm = dict(source="synthetic-crm")
    _case("record-01-match", fam, rec_claim, rec_bind,
          [_export("crm-match", [record_rev("h2", "rev-2", "pending", r2), record_rev("h3", "rev-3", "active", r3)],
                   export_id="crm-match", **crm)], note="linked revision shows the written value")
    _case("record-02-different-value", fam, rec_claim, rec_bind,
          [_export("crm-different", [record_rev("h3", "rev-3", "rejected", r3)], export_id="crm-different", **crm)],
          note="linked revision shows another value")
    _case("record-03-missing-source", fam, rec_claim, rec_bind, [], note="no CRM export supplied")
    _case("record-04-later-overwrite-only", fam, rec_claim, rec_bind,
          [_export("crm-current-only", [record_rev("h5", "rev-5", "suspended", r5)], export_id="crm-current",
                   **crm)], note="only the current state, written later, is available")
    _case("record-05-later-overwrite-with-history", fam, rec_claim, rec_bind,
          [_export("crm-history", [record_rev("h5", "rev-5", "suspended", r5), record_rev("h3", "rev-3", "active", r3)],
                   export_id="crm-history", **crm)], note="the write and a later overwrite are both exported")
    _case("record-06-wrong-tenant", fam, rec_claim, rec_bind,
          [_export("crm-other-tenant", [record_rev("h3", "rev-3", "active", r3)], export_id="crm-other",
                   tenant="tn_other", **crm)], note="the same record id exported for another tenant")
    _case("record-07-ambiguous-binding", fam, rec_claim, {**rec_bind, "observation_refs": ["rev-3", "rev-4"]},
          [_export("crm-match", [record_rev("h2", "rev-2", "pending", r2), record_rev("h3", "rev-3", "active", r3)],
                   export_id="crm-match", **crm)], note="the binding names two revisions")


    # A message the agent sent on a ticket. The claim is bound by the mail provider's message id.
    msg_seq = _run("message-tk4410", "send_message",
                   {"ticket_id": "TK-4410", "to": "dana@northwind.example", "channel": "email"},
                   {"message_id": "msg-5521", "ticket_id": "TK-4410", "to": "dana@northwind.example",
                    "channel": "email", "status": "sent", "body_sha256": MESSAGE_DIGEST})
    msg_claim = {"run": "../runs/message-tk4410", "key": "../runs/fixture-key.txt", "event_seq": msg_seq,
                 "tenant": TENANT, "account": ACCOUNT,
                 "fields": {"source_ref": "result.message_id", "object_ref": "result.ticket_id",
                            "status": "result.status", "recipient": "result.to", "channel": "result.channel",
                            "content_sha256": "result.body_sha256"}}
    msg_bind = {"tenant": TENANT, "account": ACCOUNT, "claim_ref": "msg-5521", "observation_refs": ["msg-5521"],
                "basis": "message id the mail provider returned for the send (synthetic)"}
    fam = "message.send"
    mail = dict(source="synthetic-mail-provider")
    m1, m2 = "2026-12-01T10:00:06Z", "2026-12-01T10:00:20Z"
    _case("message-01-delivered", fam, msg_claim, msg_bind,
          [_export("mail-delivered", [message_rec("ev_1", "sent", m1, seq=1), message_rec("ev_2", "delivered", m2, seq=2)],
                   export_id="mail-delivered", **mail)], note="sent, then delivered to the recipient's server")
    _case("message-02-sent-only", fam, msg_claim, msg_bind,
          [_export("mail-sent", [message_rec("ev_1", "sent", m1)], export_id="mail-sent", **mail)],
          note="handed off by the provider; no delivery record by the cutoff")
    _case("message-03-bounced", fam, msg_claim, msg_bind,
          [_export("mail-bounced", [message_rec("ev_1", "sent", m1, seq=1), message_rec("ev_2", "bounced", m2, seq=2)],
                   export_id="mail-bounced", **mail)], note="the provider bounced it after the tool reported sent")
    _case("message-04-queued", fam, msg_claim, msg_bind,
          [_export("mail-queued", [message_rec("ev_1", "queued", m1)], export_id="mail-queued", **mail)],
          note="still queued at the cutoff")
    _case("message-05-missing-export", fam, msg_claim, msg_bind, [], note="no provider export supplied")
    _case("message-06-other-recipient", fam, msg_claim, msg_bind,
          [_export("mail-other-recipient", [message_rec("ev_1", "delivered", m2, to="dana@northwind-billing.example")],
                   export_id="mail-other-recipient", **mail)], note="delivered, but to a different address")
    _case("message-07-other-content", fam, msg_claim, msg_bind,
          [_export("mail-other-content", [message_rec("ev_1", "delivered", m2, digest=OTHER_DIGEST)],
                   export_id="mail-other-content", **mail)], note="delivered with a different body digest")
    _case("message-08-other-tenant", fam, msg_claim, msg_bind,
          [_export("mail-other-tenant", [message_rec("ev_1", "delivered", m2)], export_id="mail-other-tenant",
                   tenant="tn_other", **mail)], note="the same message id exported for another tenant")
    _case("message-09-repeated-webhook", fam, msg_claim, msg_bind,
          [_export("mail-repeated", [message_rec("ev_2", "delivered", m2, seq=2), message_rec("ev_2b", "delivered", m2, seq=2),
                                     message_rec("ev_1", "sent", m1, seq=1)], export_id="mail-repeated", **mail)],
          note="the delivery notification arrived twice, out of order")
    _case("message-10-no-digest", fam, msg_claim, msg_bind,
          [_export("mail-no-digest", [message_rec("ev_1", "delivered", m2, digest=None)],
                   export_id="mail-no-digest", **mail)], note="the provider export carries no content digest")

    # An access change: the agent says it granted one role to one user. Bound by the audit entry's id.
    acc_seq = _run("access-usr19", "grant_role",
                   {"user_id": "usr-19", "role": "billing.viewer", "resource": "workspace:northwind"},
                   {"change_id": "chg-301", "user_id": "usr-19", "action": "grant", "role": "billing.viewer",
                    "resource": "workspace:northwind", "status": "ok"})
    acc_claim = {"run": "../runs/access-usr19", "key": "../runs/fixture-key.txt", "event_seq": acc_seq,
                 "tenant": TENANT, "account": ACCOUNT,
                 "fields": {"source_ref": "result.change_id", "object_ref": "result.user_id",
                            "action": "result.action", "permission": "result.role", "resource": "result.resource",
                            "status": "result.status"}}
    acc_bind = {"tenant": TENANT, "account": ACCOUNT, "claim_ref": "chg-301", "observation_refs": ["chg-301"],
                "basis": "change id the identity provider returned for the grant (synthetic)"}
    fam = "access.change"
    idp = dict(source="synthetic-identity-provider")
    a1, a2 = "2026-12-01T10:00:04Z", "2026-12-01T16:30:00Z"
    _case("access-01-grant-applied", fam, acc_claim, acc_bind,
          [_export("idp-applied", [access_rec("au_1", "chg-301", "grant", "applied", a1)],
                   export_id="idp-applied", **idp)], note="the audit entry shows the claimed grant applied")
    _case("access-02-denied", fam, acc_claim, acc_bind,
          [_export("idp-denied", [access_rec("au_1", "chg-301", "grant", "denied", a1)],
                   export_id="idp-denied", **idp)], note="the identity provider refused the change the tool reported")
    _case("access-03-broader-permission", fam, acc_claim, acc_bind,
          [_export("idp-broader", [access_rec("au_1", "chg-301", "grant", "applied", a1, role="billing.admin")],
                   export_id="idp-broader", **idp)], note="a broader role than the one claimed was granted")
    _case("access-04-awaiting-approval", fam, acc_claim, acc_bind,
          [_export("idp-pending", [access_rec("au_1", "chg-301", "grant", "awaiting_approval", a1)],
                   export_id="idp-pending", **idp)], note="the change is waiting for approval at the cutoff")
    _case("access-05-missing-export", fam, acc_claim, acc_bind, [], note="no audit export supplied")
    _case("access-06-later-revoked", fam, acc_claim, acc_bind,
          [_export("idp-history", [access_rec("au_2", "chg-340", "revoke", "applied", a2),
                                   access_rec("au_1", "chg-301", "grant", "applied", a1)],
                   export_id="idp-history", **idp)], note="the grant and a later revoke are both exported")
    _case("access-07-later-state-only", fam, acc_claim, acc_bind,
          [_export("idp-later-only", [access_rec("au_2", "chg-340", "revoke", "applied", a2)],
                   export_id="idp-later-only", **idp)], note="only a later change to the same user is available")
    _case("access-08-other-principal", fam, acc_claim, acc_bind,
          [_export("idp-other-principal", [access_rec("au_1", "chg-301", "grant", "applied", a1, obj="usr-91")],
                   export_id="idp-other-principal", **idp)], note="the bound change went to a different user")
    _case("access-09-other-tenant", fam, acc_claim, acc_bind,
          [_export("idp-other-tenant", [access_rec("au_1", "chg-301", "grant", "applied", a1)],
                   export_id="idp-other-tenant", tenant="tn_other", **idp)],
          note="the same change id exported for another tenant")
    _case("access-10-other-resource", fam, acc_claim, acc_bind,
          [_export("idp-other-resource", [access_rec("au_1", "chg-301", "grant", "applied", a1,
                                                     resource="workspace:all")],
                   export_id="idp-other-resource", **idp)], note="the role was granted on a wider resource")


if __name__ == "__main__":
    main()
