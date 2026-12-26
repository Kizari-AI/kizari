"""The second review of a signed report: check everything again, then sign ``review.json``.

The reviewer works on their own machine with their own key. The report must
verify against the investigator key they were given, with its PDF. The
evidence bundle must verify too before a report can be approved; a report
whose evidence fails can still be returned.
"""

from __future__ import annotations

import datetime as dt
import json
from pathlib import Path
from typing import Any, Iterable

from .crypto import PublicKey
from .report import APPROVE, REVIEW_CHECKS, sign_review, verify_report

REPORT_JSON = "report.json"
REPORT_PDF = "report.pdf"
REVIEW_JSON = "review.json"
BUNDLE_FILE = "case.zip"
EVIDENCE_CODES = {"bundle_failed", "bundle_mismatch", "cited_finding_missing", "cited_finding_mismatch",
                  "cited_finding_failed"}


class ReviewRefused(ValueError):
    """This review cannot be signed."""


def review_folder(work: str | Path, *, signer: Any, reviewer: str, decision: str, confirmed: Iterable[str],
                  conflicts: str, investigator_keys: list[PublicKey] | None, notes: str = "",
                  reviewed_at: str | None = None, bundle: str | Path | None = None,
                  bundle_keys: list[PublicKey] | None = None) -> dict:
    work = Path(work)
    if not investigator_keys:
        raise ReviewRefused("a review needs the investigator's public key from somewhere other than the report")
    try:
        doc = json.loads((work / REPORT_JSON).read_bytes())
    except (ValueError, RecursionError) as e:
        raise ReviewRefused(f"{REPORT_JSON} is not valid JSON: {e}") from None
    if not isinstance(doc, dict):  # verify_report would read a text value as the name of a file
        raise ReviewRefused(f"{REPORT_JSON} is not a Kizari report")
    check = verify_report(doc, pdf=work / REPORT_PDF, bundle=bundle or work / BUNDLE_FILE,
                          trusted_keys=investigator_keys, bundle_keys=bundle_keys)
    failed = check.codes() - {"review_missing"}
    if failed - EVIDENCE_CODES or (failed and decision == APPROVE):
        raise ReviewRefused("the report does not verify, so it cannot be "
                         + ("approved" if decision == APPROVE else "reviewed") + ": "
                         + "; ".join(i.message for i in check.issues if i.code in failed))
    if check.issued_at and reviewed_at and reviewed_at < check.issued_at:
        raise ReviewRefused("the review cannot be dated before the report")
    confirmed = set(confirmed)
    missing = [k for k in REVIEW_CHECKS if k not in confirmed]
    if decision == APPROVE and missing:
        raise ReviewRefused("an approval needs every check. Not confirmed:\n"
                         + "\n".join(f"  --confirm {k}   {REVIEW_CHECKS[k]}" for k in missing))
    return sign_review(doc, reviewer=reviewer, decision=decision, checks={k: k in confirmed for k in REVIEW_CHECKS},
                       conflicts=conflicts, notes=notes, signer=signer,
                       reviewed_at=reviewed_at or dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))


def write_review(folder: str | Path, review: dict) -> Path:
    path = Path(folder) / REVIEW_JSON
    data = json.dumps(review, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        with open(path, "x", encoding="utf-8") as f:  # "x" fails if anything is there, a link included
            f.write(data)
    except FileExistsError:
        raise ReviewRefused(f"{path} exists; a signed review is never overwritten. Use another --out folder") from None
    return path
