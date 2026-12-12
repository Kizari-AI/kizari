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
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Mapping

from .canonical import canonical_bytes, sha256_hex
from .crypto import PublicKey, Signer
from .verify import ERROR, WARNING, Issue

FORMAT = "kizari-report"
FORMAT_VERSION = "0.1"
ATTESTATION_FORMAT = "kizari-report-attestation/0.1"
SIGNING_CONTEXT = b"kizari-report/0.1\n"

ATTESTATION_FIELDS = ("format", "report_id", "version", "supersedes", "report_hash", "pdf_sha256", "bundle_hash",
                      "issued_at", "issuer", "investigator", "key_id", "public_key")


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
    return SIGNING_CONTEXT + canonical_bytes({k: v for k, v in att.items() if k != "sig"})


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
    problem = sealed_findings_problem(report)
    if problem:
        raise ValueError(problem)
    att = {
        "format": ATTESTATION_FORMAT,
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
    att["sig"] = signer.sign(attestation_bytes(att))
    return {"format": FORMAT, "format_version": FORMAT_VERSION, "report": dict(report), "attestation": att}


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
                "issues": [i.__dict__ for i in self.issues]}


def verify_report(doc: Mapping[str, Any] | str | Path, *, pdf: bytes | str | Path | None = None,
                  bundle: str | Path | None = None, trusted_keys: Iterable[PublicKey] | None = None,
                  bundle_keys: Iterable[PublicKey] | None = None, anchors: Iterable[Mapping[str, Any]] = (),
                  tsa_roots: Any = None) -> ReportCheck:
    """Check a report.json, and optionally its PDF and evidence bundle. Never raises on bad input."""
    res = ReportCheck()

    def err(code: str, msg: str) -> ReportCheck:
        res.issues.append(Issue(ERROR, code, None, msg))
        return res

    if isinstance(doc, (str, Path)):
        try:
            doc = json.loads(Path(doc).read_bytes())
        except (OSError, ValueError) as e:
            return err("bad_report_file", f"cannot read report: {e}")
    if not isinstance(doc, Mapping) or doc.get("format") != FORMAT:
        return err("bad_format", "not a Kizari report")
    if doc.get("format_version") != FORMAT_VERSION:
        return err("unsupported_version", f"report format {doc.get('format_version')!r}")
    report, att = doc.get("report"), doc.get("attestation")
    if not isinstance(report, Mapping) or not isinstance(att, Mapping):
        return err("bad_format", "report and attestation must be objects")
    if att.get("format") != ATTESTATION_FORMAT:
        return err("bad_attestation", "unknown attestation format")
    missing = [k for k in ATTESTATION_FIELDS + ("sig",) if k not in att]
    if missing:
        return err("bad_attestation", "attestation lacks " + ", ".join(missing))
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
