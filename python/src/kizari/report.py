"""Signed investigation reports: format and offline verification.

A report ships as two files:

* ``report.json``: ``{"format", "format_version", "report", "attestation"}``.
  ``report`` holds the full content (all ten sections and the structured
  data behind them). ``attestation`` is signed by the investigator.
* ``report.pdf``: the same report for people to read. It prints the
  report hash and the bundle hash.

The attestation binds three hashes together under one Ed25519 signature:
``report_hash`` (sha256 of the canonical ``report`` object), ``pdf_sha256``
(the exact PDF bytes) and ``bundle_hash`` (the evidence bundle the report
is about, as defined in :mod:`kizari.bundle`). So anyone holding the three
files can check that the PDF is the signed report, that the report was
issued by the key holder, and that it is about exactly that evidence.

The report object holds only strings, integers, booleans, nulls, lists and
objects (fractions are stored as decimal text), so its canonical JSON, and
so its hash, can be rebuilt byte for byte in a browser.

A signed report is never edited. A correction is a new version whose
attestation names the version it supersedes.

A report about a format 0.2 bundle can cite sealed findings in
``report["sealed_findings"]``: a list of ``{"finding_id", "sha256", ...}``
where ``sha256`` is the hash of the finding file in the bundle. Other keys,
such as the investigator's review of the finding, are signed with the rest
of the report. With the bundle supplied, the verifier checks that every
cited finding is in it, unchanged, and recomputes to the same result.

A report can say who it is issued for in ``report["audience"]``, one of
:data:`AUDIENCES`; the attestation repeats it. A report issued for an
insurer or for a dispute needs a second review: ``review.json``, signed by
another person with another key, over the exact attestation (see
:func:`sign_review`). Without an approving review such a report does not
verify, and neither does it when the reviewer's key is known only from the
review itself. A review shows that the key holder signed those answers. It cannot
prove that the answers are right.

A report that names an audience is format 0.2, with its own signing context.
Releases before the second review read format 0.1 only, so they refuse it
instead of calling an unreviewed report verified. A format 0.1 report names no
audience, predates the rule and is checked as before.
"""

from __future__ import annotations

import json
import re
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Mapping

from .canonical import canonical_bytes, sha256_hex
from .crypto import PublicKey, Signer
from .verify import ERROR, WARNING, Issue

FORMAT = "kizari-report"
FORMAT_VERSION = "0.1"  # names no audience
AUDIENCE_FORMAT_VERSION = "0.2"  # names one; releases that do not know the second review refuse it
ATTESTATION_FORMATS = {v: f"kizari-report-attestation/{v}" for v in (FORMAT_VERSION, AUDIENCE_FORMAT_VERSION)}
SIGNING_CONTEXTS = {ATTESTATION_FORMATS[v]: f"kizari-report/{v}\n".encode() for v in ATTESTATION_FORMATS}

ATTESTATION_FIELDS = ("format", "report_id", "version", "supersedes", "report_hash", "pdf_sha256", "bundle_hash",
                      "issued_at", "issuer", "investigator", "key_id", "public_key")

AUDIENCES = ("internal", "customer", "insurer", "dispute")
REVIEW_AUDIENCES = ("insurer", "dispute")  # these need a second review

REVIEW_FORMAT = "kizari-report-review/0.1"
REVIEW_CONTEXT = b"kizari-report-review/0.1\n"
APPROVE, RETURN = "approve", "return"
# What the reviewer answers. An approval needs every one of them to be true.
REVIEW_CHECKS = {
    "evidence_verifies": "The evidence bundle verifies and is the one the report names.",
    "findings_follow": "Each finding follows from the evidence it cites.",
    "alternatives_considered": "Other plausible causes were considered.",
    "limits_stated": "The report states what is missing or uncertain.",
    "no_legal_conclusions": "The report draws no conclusion about legal liability.",
    "conflicts_disclosed": "The conflicts line of this review is complete.",
}
REVIEW_TEXT_FIELDS = ("format", "report_id", "report_hash", "pdf_sha256", "bundle_hash", "attestation_sha256",
                      "decision", "notes", "conflicts", "reviewed_at", "reviewer", "key_id", "public_key", "sig")


def find_floats(obj: Any, path: str = "$") -> list[str]:
    """Paths of float values. Reports hold none, so any language can rebuild the hash."""
    if isinstance(obj, float):
        return [path]
    if isinstance(obj, Mapping):
        return [p for k, v in obj.items() for p in find_floats(v, f"{path}.{k}")]
    if isinstance(obj, (list, tuple)):
        return [p for i, v in enumerate(obj) for p in find_floats(v, f"{path}[{i}]")]
    return []


def decimals_as_text(obj: Any) -> Any:
    """Copy of ``obj`` with every float turned into its shortest decimal text."""
    if isinstance(obj, float):
        return repr(obj)
    if isinstance(obj, Mapping):
        return {k: decimals_as_text(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [decimals_as_text(v) for v in obj]
    return obj


def report_hash(report: Mapping[str, Any]) -> str:
    return sha256_hex(canonical_bytes(dict(report)))


def attestation_bytes(att: Mapping[str, Any]) -> bytes:
    """What the signature covers. The context follows the format, so one format's signature never fits the other."""
    return SIGNING_CONTEXTS[att["format"]] + canonical_bytes({k: v for k, v in att.items() if k != "sig"})


def sign_report(report: Mapping[str, Any], *, pdf_bytes: bytes, bundle_hash: str, report_id: str, version: int,
                issued_at: str, issuer: str, investigator: str, signer: Signer,
                public_key: PublicKey | None = None, supersedes: str | None = None) -> dict:
    """Return the full report.json document."""
    pk = public_key or getattr(signer, "public_key", None)
    if pk is None or pk.key_id != signer.key_id:
        raise ValueError("public_key must belong to the signer")
    floats = find_floats(report)
    if floats:
        raise ValueError("reports store fractions as decimal text (see decimals_as_text); floats at "
                         + ", ".join(floats[:5]))
    if report.get("bundle_hash") not in (None, bundle_hash):
        raise ValueError("the report names a different bundle")
    problem = sealed_findings_problem(report) or audience_problem(report)
    if problem:
        raise ValueError(problem)
    format_version = AUDIENCE_FORMAT_VERSION if "audience" in report else FORMAT_VERSION
    att = {
        "format": ATTESTATION_FORMATS[format_version],
        "report_id": report_id,
        "version": version,
        "supersedes": supersedes,
        "report_hash": report_hash(report),
        "pdf_sha256": sha256_hex(pdf_bytes),
        "bundle_hash": bundle_hash,
        "issued_at": issued_at,
        "issuer": issuer,
        "investigator": investigator,
        "key_id": signer.key_id,
        "public_key": pk.to_text(),
    }
    if "audience" in report:
        att["audience"] = report["audience"]  # so a hash or a PDF alone shows whether a review is needed
    att["sig"] = signer.sign(attestation_bytes(att))
    return {"format": FORMAT, "format_version": format_version, "report": dict(report), "attestation": att}


_FINDING_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")  # same rule as kizari.sealed.ID_RE
_SHA256 = re.compile(r"^sha256:[0-9a-f]{64}\Z")


def sealed_findings_problem(report: Mapping[str, Any]) -> str | None:
    """Why ``report["sealed_findings"]`` is malformed, or None."""
    if "sealed_findings" not in report:
        return None
    cited = report["sealed_findings"]
    if not isinstance(cited, list):
        return "sealed_findings must be a list"
    seen = set()
    for c in cited:
        if not isinstance(c, Mapping) or not isinstance(c.get("finding_id"), str) \
                or not _FINDING_ID.match(c["finding_id"]) or not isinstance(c.get("sha256"), str) \
                or not _SHA256.match(c["sha256"]):
            return ("each sealed finding needs a valid finding_id and the sha256 of its file in the bundle"
                    " (sha256: and 64 lowercase hex digits)")
        if c["finding_id"] in seen:
            return f"sealed finding {c['finding_id']} is cited twice"
        seen.add(c["finding_id"])
    return None


def audience_problem(obj: Mapping[str, Any]) -> str | None:
    """Why ``obj["audience"]`` (a report or an attestation) is not usable, or None."""
    if "audience" in obj and (not isinstance(obj["audience"], str) or obj["audience"] not in AUDIENCES):
        return "audience must be one of " + ", ".join(AUDIENCES)
    return None


def needs_review(obj: Mapping[str, Any]) -> bool:
    """True when a report or an attestation is issued for an audience that needs a second review."""
    return obj.get("audience") in REVIEW_AUDIENCES


def attestation_sha256(att: Mapping[str, Any]) -> str:
    """Hash of the whole attestation, signature included. A review names it, so it fits one signed report only."""
    return sha256_hex(canonical_bytes(dict(att)))


def review_bytes(review: Mapping[str, Any]) -> bytes:
    return REVIEW_CONTEXT + canonical_bytes({k: v for k, v in review.items() if k != "sig"})


_SPACES = re.compile(r"[\s\x1c-\x1f\x85\ufeff]+")


def name_key(name: Any) -> str:
    """A name without its case, spacing and compatibility forms, for comparing people.

    The steps are ones a browser can repeat exactly (the verification page's ``nameKey`` does): NFKC, runs of
    white space as one space, lower case, upper case, NFKC. Lower then upper case makes ``ß``, ``ẞ`` and ``SS`` one.
    """
    text = _SPACES.sub(" ", unicodedata.normalize("NFKC", str(name))).strip(" ")
    return unicodedata.normalize("NFKC", text.lower().upper())


def same_person(a: Any, b: Any) -> bool:
    """Same name, ignoring case and spacing. Names are what people typed: a different spelling is not caught."""
    return name_key(a) == name_key(b)


def review_problem(review: Any) -> str | None:
    """Why ``review`` is not a well formed review, or None. Does not check the signature."""
    if not isinstance(review, Mapping) or review.get("format") != REVIEW_FORMAT:
        return "not a Kizari report review"
    bad = [k for k in REVIEW_TEXT_FIELDS if not isinstance(review.get(k), str)]
    if bad:
        return "the review needs text in " + ", ".join(bad)
    if type(review.get("version")) is not int:
        return "the review needs the report version"
    checks = review.get("checks")
    if not isinstance(checks, Mapping) or set(checks) != set(REVIEW_CHECKS) \
            or any(type(v) is not bool for v in checks.values()):
        return "the review must answer exactly these checks: " + ", ".join(REVIEW_CHECKS)
    if not review["reviewer"].strip():
        return "the review needs the reviewer's name"
    if not review["conflicts"].strip():
        return "the review needs a conflicts line; write none if there are none"
    if review["decision"] not in (APPROVE, RETURN):
        return "the decision must be approve or return"
    if review["decision"] == APPROVE and not all(checks.values()):
        return "an approval needs every check answered yes; not answered yes: " \
            + ", ".join(k for k in REVIEW_CHECKS if not checks[k])
    if review["decision"] == RETURN and not review["notes"].strip():
        return "returning a report needs the reasons in notes"
    return None


def sign_review(doc: Mapping[str, Any], *, reviewer: str, decision: str, checks: Mapping[str, bool], conflicts: str,
                reviewed_at: str, signer: Signer, notes: str = "", public_key: PublicKey | None = None) -> dict:
    """Return a signed review of ``doc`` (a report.json document). Verify the report before calling this."""
    pk = public_key or getattr(signer, "public_key", None)
    if pk is None or pk.key_id != signer.key_id:
        raise ValueError("public_key must belong to the signer")
    att = doc["attestation"]
    if signer.key_id == att["key_id"]:
        raise ValueError("the reviewer must use another key than the investigator who signed the report")
    if same_person(reviewer, att["investigator"]):
        raise ValueError("the reviewer must be another person than the investigator who signed the report")
    review = {
        "format": REVIEW_FORMAT,
        **{k: att[k] for k in ("report_id", "version", "report_hash", "pdf_sha256", "bundle_hash")},
        "attestation_sha256": attestation_sha256(att),
        "decision": decision,
        "checks": dict(checks),
        "notes": notes,
        "conflicts": conflicts,
        "reviewed_at": reviewed_at,
        "reviewer": reviewer,
        "key_id": signer.key_id,
        "public_key": pk.to_text(),
        "sig": "",
    }
    problem = review_problem(review)
    if problem:
        raise ValueError(problem)
    review["sig"] = signer.sign(review_bytes(review))
    return review


def check_review(review: Any, att: Mapping[str, Any], *, reviewer_keys: Iterable[PublicKey] | None = None) -> list[Issue]:
    """Every problem with ``review`` as the second review of the report ``att`` attests. Never raises on bad input.

    Without ``reviewer_keys`` the signature is checked against the key inside the review. That shows the review
    is consistent, not who made it, so it is an error for a report that needs a second review.
    """
    problem = review_problem(review)
    if problem:
        return [Issue(ERROR, "bad_review", None, problem)]
    issues: list[Issue] = []

    def err(code: str, msg: str) -> None:
        issues.append(Issue(ERROR, code, None, msg))

    try:
        message, att_sha = review_bytes(review), attestation_sha256(att)
    except (TypeError, ValueError):
        return [Issue(ERROR, "bad_review", None, "the review is not canonical JSON")]
    if review["attestation_sha256"] != att_sha or any(
            review[k] != att.get(k) for k in ("report_id", "version", "report_hash", "pdf_sha256", "bundle_hash")):
        err("review_mismatch", f"the review is about {review['report_id']} v{review['version']}"
                               f" ({review['report_hash']}), not about this signed report")
    pk = None
    if reviewer_keys is not None:
        pk = {k.key_id: k for k in reviewer_keys}.get(review["key_id"])
        if pk is None:
            err("unknown_reviewer_key", f"reviewed with {review['key_id']}, which is not a trusted reviewer key")
        elif review["public_key"] != pk.to_text():
            err("bad_review", "the public key in the review is not the trusted reviewer key it names")
    else:
        try:
            pk = PublicKey.from_text(review["public_key"])
        except (TypeError, ValueError):
            pk = None
        if pk is None or pk.key_id != review["key_id"]:
            err("bad_review", "the public key in the review does not match its key_id")
            pk = None
        elif needs_review(att):
            err("reviewer_key_not_given", f"the review was made with {review['key_id']}, known only from the review"
                                          " itself; give the reviewer key the issuer publishes")
        else:
            issues.append(Issue(WARNING, "reviewer_key_from_review", None,
                                f"review checked against the key inside it ({review['key_id']}); compare it with the"
                                " reviewer keys the issuer publishes"))
    if pk is not None and not pk.verify(message, review["sig"]):
        err("bad_review_signature", "the review signature does not verify")
    if review["key_id"] == att.get("key_id") or same_person(review["reviewer"], att.get("investigator")):
        err("review_not_independent", "the review was signed by the investigator who signed the report")
    if review["decision"] == RETURN:
        err("review_returned", "the second reviewer returned this report: " + review["notes"])
    if _UTC.match(review["reviewed_at"]) and _UTC.match(str(att.get("issued_at"))) \
            and review["reviewed_at"] < att["issued_at"]:
        issues.append(Issue(WARNING, "review_before_signature", None,
                            f"the review is dated {review['reviewed_at']}, before the report ({att['issued_at']});"
                            " both times come from the signers' own clocks"))
    return issues


_UTC = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z\Z")


@dataclass
class ReportCheck:
    report_id: str | None = None
    version: int | None = None
    report_hash: str | None = None
    bundle_hash: str | None = None
    investigator: str | None = None
    issued_at: str | None = None
    key_source: str = "none"
    pdf_checked: bool = False
    bundle_checked: bool = False
    cited_findings: int = 0
    findings_checked: bool = False
    anchored_at: str | None = None  # every run in the bundle existed by this time
    audience: str | None = None  # None: the report predates audiences
    review_required: bool = False
    review_checked: bool = False
    review_decision: str | None = None
    reviewer: str | None = None
    reviewed_at: str | None = None
    review_conflicts: str | None = None
    issues: list[Issue] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not any(i.severity == ERROR for i in self.issues)

    def codes(self) -> set[str]:
        return {i.code for i in self.issues if i.severity == ERROR}

    def as_dict(self) -> dict:
        return {"ok": self.ok, "report_id": self.report_id, "version": self.version,
                "report_hash": self.report_hash, "bundle_hash": self.bundle_hash,
                "investigator": self.investigator, "issued_at": self.issued_at, "key_source": self.key_source,
                "pdf_checked": self.pdf_checked, "bundle_checked": self.bundle_checked,
                "cited_findings": self.cited_findings, "findings_checked": self.findings_checked,
                "anchored_at": self.anchored_at,
                "audience": self.audience, "review_required": self.review_required,
                "review_checked": self.review_checked, "review_decision": self.review_decision,
                "reviewer": self.reviewer, "reviewed_at": self.reviewed_at,
                "review_conflicts": self.review_conflicts,
                "issues": [i.__dict__ for i in self.issues]}


def verify_report(doc: Mapping[str, Any] | str | Path, *, pdf: bytes | str | Path | None = None,
                  bundle: str | Path | None = None, trusted_keys: Iterable[PublicKey] | None = None,
                  bundle_keys: Iterable[PublicKey] | None = None, anchors: Iterable[Mapping[str, Any]] = (),
                  tsa_roots: Any = None, review: Mapping[str, Any] | str | Path | None = None,
                  reviewer_keys: Iterable[PublicKey] | None = None) -> ReportCheck:
    """Check a report.json, and optionally its PDF, evidence bundle and second review. Never raises on bad input.

    A report issued for an insurer or a dispute fails with ``review_missing`` when no review is given, and with
    ``reviewer_key_not_given`` when a review is given without ``reviewer_keys``.
    """
    res = ReportCheck()

    def err(code: str, msg: str) -> ReportCheck:
        res.issues.append(Issue(ERROR, code, None, msg))
        return res

    if isinstance(doc, (str, Path)):
        try:
            doc = json.loads(Path(doc).read_bytes())
        except (OSError, ValueError, RecursionError) as e:
            return err("bad_report_file", f"cannot read report: {e}")
    if not isinstance(doc, Mapping) or doc.get("format") != FORMAT:
        return err("bad_format", "not a Kizari report")
    version = doc.get("format_version")
    if not isinstance(version, str) or version not in ATTESTATION_FORMATS:
        return err("unsupported_version", f"report format {doc.get('format_version')!r}")
    report, att = doc.get("report"), doc.get("attestation")
    if not isinstance(report, Mapping) or not isinstance(att, Mapping):
        return err("bad_format", "report and attestation must be objects")
    if att.get("format") != ATTESTATION_FORMATS[version]:
        return err("bad_attestation", f"the attestation is not in the format of report format {version}")
    missing = [k for k in ATTESTATION_FIELDS + ("sig",) if k not in att]
    if missing:
        return err("bad_attestation", "attestation lacks " + ", ".join(missing))
    not_text = [k for k in ATTESTATION_FIELDS + ("sig",) if k not in ("version", "supersedes") and not isinstance(att[k], str)]
    if not_text:
        return err("bad_attestation", "the attestation needs text in " + ", ".join(not_text))
    res.report_id, res.version = att.get("report_id"), att.get("version")
    res.bundle_hash, res.investigator, res.issued_at = att.get("bundle_hash"), att.get("investigator"), att.get("issued_at")

    try:
        res.report_hash = report_hash(report)
    except (TypeError, ValueError):
        return err("bad_format", "report content is not canonical JSON")
    if res.report_hash != att["report_hash"]:
        res.issues.append(Issue(ERROR, "report_hash_mismatch", None, "report content does not match the attestation"))
    if report.get("bundle_hash") is not None and report.get("bundle_hash") != att["bundle_hash"]:
        res.issues.append(Issue(ERROR, "bundle_hash_mismatch", None, "report and attestation name different bundles"))
    cited_problem = sealed_findings_problem(report)
    if cited_problem:
        res.issues.append(Issue(ERROR, "bad_sealed_findings", None, cited_problem))
    cited = [] if cited_problem else list(report.get("sealed_findings") or [])
    res.cited_findings = len(cited)

    # signature
    if trusted_keys is not None:
        keys = {k.key_id: k for k in trusted_keys}
        res.key_source = "supplied"
        pk = keys.get(att["key_id"])
        if pk is None:
            res.issues.append(Issue(ERROR, "unknown_key", None, f"signed by {att['key_id']}, which is not a trusted key"))
    else:
        res.key_source = "report"
        try:
            pk = PublicKey.from_text(att["public_key"])
        except (TypeError, ValueError):
            pk = None
        if pk is None or pk.key_id != att["key_id"]:
            res.issues.append(Issue(ERROR, "bad_attestation", None, "embedded public key does not match key_id"))
            pk = None
        else:
            res.issues.append(Issue(WARNING, "key_from_report", None,
                                    f"signature checked against the key inside the report ({att['key_id']}); compare"
                                    " it with the investigator keys published on kizari.us"))
    if pk is not None and not pk.verify(attestation_bytes(att), att["sig"]):
        res.issues.append(Issue(ERROR, "bad_signature", None, "attestation signature does not verify"))

    # who it is for, and the second review
    problem = audience_problem(report) or audience_problem(att)
    if not problem and any(("audience" in o) != (version == AUDIENCE_FORMAT_VERSION) for o in (report, att)):
        problem = f"report format {version} " + ("needs an audience in the report and in the attestation"
                                                 if version == AUDIENCE_FORMAT_VERSION else "names no audience")
    if problem:
        res.issues.append(Issue(ERROR, "bad_audience", None, problem))
    else:
        res.audience = att.get("audience")
        if report.get("audience") != att.get("audience"):
            res.issues.append(Issue(ERROR, "audience_mismatch", None,
                                    "report and attestation name different audiences"))
    res.review_required = needs_review(report) or needs_review(att)
    if review is not None:
        # From here a review was supplied. Whatever the file holds, null included, has to pass as one.
        try:
            content = json.loads(Path(review).read_bytes()) if isinstance(review, (str, Path)) else review
        except (OSError, ValueError) as e:
            res.issues.append(Issue(ERROR, "bad_review", None, f"cannot read the review: {e}"))
        else:
            res.review_checked = True
            res.issues += check_review(content, att, reviewer_keys=reviewer_keys)
            if review_problem(content) is None:
                res.review_decision, res.reviewer = content["decision"], content["reviewer"]
                res.reviewed_at, res.review_conflicts = content["reviewed_at"], content["conflicts"]
    elif res.review_required:
        res.issues.append(Issue(ERROR, "review_missing", None,
                                "this report is issued for an insurer or a dispute and needs a second review; pass its review.json"))

    # pdf
    if pdf is not None:
        try:
            data = pdf if isinstance(pdf, bytes) else Path(pdf).read_bytes()
        except OSError as e:
            res.issues.append(Issue(ERROR, "pdf_unreadable", None, str(e)))
        else:
            res.pdf_checked = True
            if sha256_hex(data) != att["pdf_sha256"]:
                res.issues.append(Issue(ERROR, "pdf_mismatch", None, "the PDF is not the one that was signed"))

    # bundle
    if bundle is not None:
        from .bundle import verify_bundle

        b = verify_bundle(bundle, trusted_keys=list(bundle_keys) if bundle_keys is not None else None,
                          extra_anchors=list(anchors), tsa_roots=tsa_roots)
        res.bundle_checked = True
        if b.anchored:
            res.anchored_at = max(r.anchored_at or "" for r in b.runs) or None
            if res.anchored_at and res.issued_at and res.anchored_at > res.issued_at:
                res.issues.append(Issue(WARNING, "anchor_after_signature", None,
                                        f"the evidence was anchored at {res.anchored_at}, after the report was signed"
                                        f" at {res.issued_at}; the anchor proves the evidence existed by"
                                        f" {res.anchored_at} only, and the signing time rests on the investigator's"
                                        " clock. Anchor evidence at export, before the investigation."))
        if b.bundle_hash != att["bundle_hash"]:
            res.issues.append(Issue(ERROR, "bundle_mismatch", None,
                                    f"report is about bundle {att['bundle_hash']}, this bundle is {b.bundle_hash}"))
        if not b.ok:
            res.issues.append(Issue(ERROR, "bundle_failed", None,
                                    "the evidence bundle does not verify: " + ", ".join(sorted(b.codes()))))
        sealed = {f.finding_id: f for f in b.findings}
        for c in cited:
            f = sealed.get(c["finding_id"])
            if f is None:
                res.issues.append(Issue(ERROR, "cited_finding_missing", None,
                                        f"the report cites finding {c['finding_id']}, which is not sealed in the bundle"))
            elif f.sha256 != c["sha256"]:
                res.issues.append(Issue(ERROR, "cited_finding_mismatch", None,
                                        f"finding {c['finding_id']} in the bundle is not the one the report cites"))
            elif not f.ok:
                res.issues.append(Issue(ERROR, "cited_finding_failed", None,
                                        f"finding {c['finding_id']} does not recompute: {f.problem}"))
        res.findings_checked = True
    elif cited:
        res.issues.append(Issue(WARNING, "cited_findings_unchecked", None,
                                f"the report cites {len(cited)} sealed findings; pass the bundle to check them"))
    return res
