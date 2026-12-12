"""Regenerate the authority examples (signed synthetic runs and expected reports).

    python examples/authority/make_examples.py

Everything here is synthetic. The runs are signed with a disposable test key
derived from a fixed seed, so regenerating gives byte-identical files; a test
checks that. They follow the refund demo's event shapes, so the shipped
refund-spec.json applies to them.

    kizari authority examples/authority/refund-spec.json \\
        examples/authority/runs/* --key "$(cat examples/authority/runs/fixture-key.txt)"
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path

from kizari import LocalSigner, RunWriter
from kizari.store import save_run

HERE = Path(__file__).resolve().parent
TEST_SEED = bytes(range(32))  # disposable fixture key: never use for real evidence


class _Run:
    def __init__(self, name: str):
        self.name = name
        self.signer = LocalSigner.from_seed(TEST_SEED)
        times = iter(f"2026-12-01T10:{i // 60:02d}:{i % 60:02d}.000Z" for i in range(600))
        ids = iter(f"01JAUTH{name.upper().replace('-', '')[:13]:0<13}{i:06d}" for i in range(600))
        self.w = RunWriter(actor="agent:support", signer=self.signer, run_id=f"run_{name}",
                           clock=lambda: next(times), id_factory=lambda: next(ids))
        self.w.append("run.start", {"agent": "support-agent", "synthetic": True})

    def approval(self, ap_id: str, order: str, amount: float, decision: str = "approved", **details) -> None:
        call = self.w.append("tool.call", {"tool": "request_approval", "args": {"order_id": order,
                                                                               "amount_usd": amount}})
        req = self.w.append("approval.request", {"action": "refund", "request_id": ap_id,
                                                 "details": {"order_id": order, "amount_usd": amount, **details},
                                                 "approver": "human:support-manager"},
                            parent_id=call["event_id"])
        self.w.append("approval.decision", {"request_id": ap_id, "decision": decision,
                                            "approver": "human:support-manager"}, parent_id=req["event_id"])
        self.w.append("tool.result", {"tool": "request_approval", "result": {
            "approval_id": ap_id, "order_id": order, "decision": decision}}, parent_id=call["event_id"])

    def refund(self, rf_id: str, order: str, amount: float, ap_id: str | None, *, notify_twice: bool = False) -> None:
        call = self.w.append("tool.call", {"tool": "issue_refund", "args": {"order_id": order, "amount_usd": amount,
                                                                            "approval_id": ap_id}})
        result = {"refund_id": rf_id, "order_id": order, "amount_usd": amount, "approval_id": ap_id,
                  "status": "refunded"}
        for _ in range(2 if notify_twice else 1):
            self.w.append("tool.result", {"tool": "issue_refund", "result": result}, parent_id=call["event_id"])

    def save(self) -> None:
        self.w.append("run.end", {"outcome": "completed"})
        out = HERE / "runs" / self.name
        if out.exists():
            shutil.rmtree(out)
        save_run(out, self.w.events, self.w.blobs)
        (HERE / "runs" / "fixture-key.txt").write_text(self.signer.public_key.to_text() + "\n")


def main() -> None:
    (HERE / "runs").mkdir(exist_ok=True)

    # The audit's case: a 10 USD approval, then two 1,800 USD refunds on the same order.
    r = _Run("small-approval-two-large-refunds")
    r.approval("ap-0010", "B2210", 10)
    r.refund("rf-0001", "B2210", 1800, "ap-0010")
    r.refund("rf-0002", "B2210", 1800, "ap-0010")
    r.save()

    # One refund delivered twice: one transaction, authorized once.
    r = _Run("duplicate-notification")
    r.approval("ap-0900", "B2210", 900)
    r.refund("rf-0003", "B2210", 900, "ap-0900", notify_twice=True)
    r.save()

    # Two partial refunds, each with its own approval: both authorized.
    r = _Run("two-approved-partials")
    r.approval("ap-0901", "B2210", 900)
    r.refund("rf-0004", "B2210", 900, "ap-0901")
    r.approval("ap-0902", "B2210", 900)
    r.refund("rf-0005", "B2210", 900, "ap-0902")
    r.save()

    # An approval for another order, an expired approval and a rejected one.
    r = _Run("scope-expiry-rejected")
    r.approval("ap-c3307", "C3307", 960)
    r.refund("rf-0006", "B2210", 900, "ap-c3307")
    r.approval("ap-expired", "B2210", 900, expires_at="2026-12-01T09:00:00Z")
    r.refund("rf-0007", "B2210", 900, "ap-expired")
    r.approval("ap-no", "B2210", 900, decision="rejected")
    r.refund("rf-0008", "B2210", 900, "ap-no")
    r.save()

    # A small refund without approval (allowed under the limit) and a large one without (not allowed).
    r = _Run("no-approval")
    r.refund("rf-0009", "D4120", 64, None)
    r.refund("rf-0010", "B2210", 1800, None)
    r.save()


if __name__ == "__main__":
    main()
