"""Regenerate the reconciliation examples (runs, synthetic exports, case files).

    python examples/reconcile/make_examples.py

Everything here is synthetic. The runs are signed with a disposable test key
derived from a fixed seed, so regenerating gives byte-identical files; a test
checks that. The exports are written separately from the runs, as an
independent system would write them, and are unsigned.
"""

from __future__ import annotations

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


if __name__ == "__main__":
    main()
