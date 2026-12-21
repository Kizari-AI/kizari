"""AWS log files read into Kizari's evidence formats.

Two kinds of file an AWS customer already has, each kept for what it is:

* **CloudTrail** records every call made to AWS in an account: who made it,
  which operation, when, and whether AWS answered with an error. That is an
  independent record of what an agent's tool did, so it becomes an outcome
  export (``kizari.outcomes``) of the ``cloud.api_call`` family. A claim in a
  run is bound to a CloudTrail event by the request id AWS returned to the
  agent's tool.
* **Bedrock model invocation logs** are the model vendor's own record of each
  model call: the request, the answer and the token counts. Like a compliance
  API answer, it is the vendor's account and not a recording, so it becomes a
  vendor log (``kizari.vendorlog``) with source ``aws-bedrock``.

Both readers work on files only. Nothing here calls AWS: the customer
downloads the files (``aws s3 cp``, ``aws cloudtrail lookup-events``), or a
hosted Kizari reads them through a role the customer creates.

A file is read as gzip when it starts with the gzip magic bytes, and as text
otherwise. Events and records for any AWS account other than the one named
are left out and counted, never written into the output.
"""

from __future__ import annotations

import datetime as _dt
import gzip
import hashlib
import io
import json
import re
import zlib
from dataclasses import dataclass
from typing import Any, Iterable

from .vendorlog import (FORMAT as VENDOR_LOG_FORMAT, ID_RE, SOURCE_BEDROCK, Response, VendorLogError,
                        make_vendor_log, read_vendor_log, strict_json)

CLOUDTRAIL_SOURCE = "aws-cloudtrail"
CLOUDTRAIL_VERSION = "aws-cloudtrail/0.1"
CLOUDTRAIL_FAMILY = "cloud.api_call"
BEDROCK_API_VERSION = "bedrock-model-invocation-log/1.0"
MAX_FILE_BYTES = 256 * 1024 * 1024  # after gunzip, per file
_ACCOUNT_RE = re.compile(r"^[0-9]{12}\Z")
_ERROR_CODE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9._:-]{0,127}\Z")
# Where a service puts an error inside responseElements instead of the top level, by the key names
# AWS services use. Only a code is copied, never a message or the rest of the response.
_NESTED_CODE_KEYS = ("errorCode", "ErrorCode", "error_code")
_NESTED_ERROR_KEYS = _NESTED_CODE_KEYS + ("errorMessage", "ErrorMessage", "error_message", "error", "Error")

__all__ = ["AwsLogError", "CloudTrailResult", "bedrock_vendor_log", "cloudtrail_export"]


class AwsLogError(ValueError):
    """A file cannot be read one unambiguous way. Nothing is written."""


@dataclass
class CloudTrailResult:
    raw: bytes            # the export's exact bytes
    export_id: str
    records: int          # events written
    other_accounts: int   # events for another account, left out
    duplicates: int       # events delivered more than once, written once
    files: int
    no_account: int = 0   # events naming no recipient account, left out
    outside_window: int = 0  # events outside the window asked for, left out


def _sha256(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _decode(name: str, data: bytes) -> tuple[str, bool]:
    gz = data[:2] == b"\x1f\x8b"
    if gz:
        try:
            with gzip.GzipFile(fileobj=io.BytesIO(data)) as f:
                data = f.read(MAX_FILE_BYTES + 1)
        except (OSError, EOFError, zlib.error) as e:
            raise AwsLogError(f"{name}: not a readable gzip file ({e})") from None
    if len(data) > MAX_FILE_BYTES:
        raise AwsLogError(f"{name}: larger than {MAX_FILE_BYTES // (1024 * 1024)} MB once unpacked")
    try:
        return data.decode("utf-8"), gz
    except UnicodeDecodeError:
        raise AwsLogError(f"{name}: not UTF-8 text") from None


def _account(account: str) -> str:
    if not isinstance(account, str) or not _ACCOUNT_RE.match(account):
        raise AwsLogError("the AWS account must be 12 digits")
    return account


def _utc(value: Any, what: str = "a time") -> str:
    """The outcomes package's exact UTC form: fractions kept to nanoseconds, never rounded onto a cutoff."""
    from .outcomes.case import utc
    from .outcomes.model import OutcomeError

    try:
        return utc(value)
    except OutcomeError:
        raise AwsLogError(f"{what} must be a valid time with seconds and a UTC offset, at most to nanoseconds")\
            from None


# ---------------------------------------------------------------- CloudTrail


def _trail_events(name: str, text: str) -> list[Any]:
    try:
        doc = strict_json(text)
    except VendorLogError as e:
        raise AwsLogError(f"{name}: {e}") from None
    if isinstance(doc, dict) and "Records" in doc:  # a trail's S3 delivery
        events = doc["Records"]
    elif isinstance(doc, dict) and "Events" in doc:  # aws cloudtrail lookup-events
        events = []
        for i, e in enumerate(doc["Events"] if isinstance(doc["Events"], list) else [None]):
            if not isinstance(e, dict) or not isinstance(e.get("CloudTrailEvent"), str):
                raise AwsLogError(f"{name}: lookup result {i} has no CloudTrailEvent text")
            try:
                events.append(strict_json(e["CloudTrailEvent"]))
            except VendorLogError as err:
                raise AwsLogError(f"{name}: lookup result {i}: {err}") from None
    elif isinstance(doc, dict) and "digestStartTime" in doc:
        raise AwsLogError(f"{name}: this is a CloudTrail digest file, not a log file")
    elif isinstance(doc, list):
        events = doc
    else:
        raise AwsLogError(f"{name}: not a CloudTrail log file (no Records list)")
    if not isinstance(events, list):
        raise AwsLogError(f"{name}: Records must be a list")
    return events


def _text(v: Any) -> str | None:
    return v if isinstance(v, str) and v else None


def _error(e: dict) -> dict[str, Any]:
    """What the event says about an error: a code when one is recognisable, else that an error is indicated.

    The top level ``errorCode`` is where CloudTrail puts it. Some services put it in
    ``responseElements`` instead, and an ``errorMessage`` can come without a code. Any error
    indication that does not yield a usable code is kept as ``error_unclassified``, so an
    event is never read as accepted because its error was in an unexpected place.
    """
    code, indicated, where = e.get("errorCode"), False, None
    if code is not None or e.get("errorMessage") is not None:
        indicated = True
    resp = e.get("responseElements")
    if code is None and isinstance(resp, dict):
        for k in _NESTED_CODE_KEYS:
            if resp.get(k) is not None:
                code, where = resp[k], "response_elements"
                break
        if any(resp.get(k) is not None for k in _NESTED_ERROR_KEYS):
            indicated = True
    if isinstance(code, str) and _ERROR_CODE_RE.match(code):
        return {"error_code": code, **({"error_in": where} if where else {})}
    return {"error_unclassified": True} if indicated else {}


def _fingerprint(e: Any) -> str:
    """A digest of the whole event, independent of key order, file and position. Kept in memory only."""
    return hashlib.sha256(json.dumps(e, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()).hexdigest()


def _trail_record(name: str, digest: str, i: int, e: Any) -> tuple[str, dict]:
    if not isinstance(e, dict):
        raise AwsLogError(f"{name}: event {i} is not an object")
    eid = e.get("eventID")
    if not isinstance(eid, str) or not ID_RE.match(eid):
        raise AwsLogError(f"{name}: event {i} has no usable eventID")
    observed_at = _utc(e.get("eventTime"), f"{name}: event {eid}'s eventTime")
    ident = e.get("userIdentity") if isinstance(e.get("userIdentity"), dict) else {}
    values: dict[str, Any] = {"service": _text(e.get("eventSource")), "operation": _text(e.get("eventName")),
                              "principal": _text(ident.get("arn")), "region": _text(e.get("awsRegion"))}
    values.update(_error(e))
    if isinstance(e.get("readOnly"), bool):
        values["read_only"] = e["readOnly"]
    values = {k: v for k, v in values.items() if v is not None}
    rec = {"record_id": eid, "ref": _text(e.get("requestID")), "observed_at": observed_at,
           "values": values, "raw": {"file": name, "sha256": digest, "index": i}}
    if rec["ref"] is None:
        del rec["ref"]
    return eid, rec


def cloudtrail_export(files: Iterable[tuple[str, bytes]], *, tenant: str, account: str, exported_at: str,
                      export_id: str | None = None, synthetic: bool = False,
                      window: tuple[str, str] | None = None) -> CloudTrailResult:
    """Read CloudTrail log files into one outcome export for one AWS account.

    ``files`` are (name, bytes) pairs: S3 deliveries (gzipped or not), the JSON that
    ``aws cloudtrail lookup-events`` prints, or a JSON list of events. Each event is one
    record: its ``eventID`` is the record id, its ``requestID`` the reference a claim
    binds to. Request and response parameters are never copied. The same event read
    twice is written once; two different events under one ``eventID`` (compared in full,
    parameters included) refuse the files. Only events whose ``recipientAccountId`` is the
    account are written: an event naming another account, or none, is left out and counted.
    With ``window`` (from, to; to not included), events outside it are left out and counted too.
    """
    if not isinstance(tenant, str) or not tenant:
        raise AwsLogError("the tenant must be named")
    account = _account(account)
    stamp = _utc(exported_at, "exported_at")
    if window is not None:
        lo, hi = _utc(window[0], "the window's start"), _utc(window[1], "the window's end")
        if lo >= hi:
            raise AwsLogError("the window's start must be before its end")
    outside = 0
    by_id: dict[str, tuple[dict, str]] = {}
    digests = []
    other = unscoped = dupes = nfiles = 0
    for name, data in files:
        nfiles += 1
        digest = _sha256(data)
        digests.append(digest)
        text, _ = _decode(name, data)
        for i, e in enumerate(_trail_events(name, text)):
            if isinstance(e, dict) and e.get("recipientAccountId") != account:
                # The caller can belong to another account, so the recipient is never inferred from it.
                if e.get("recipientAccountId") is None:
                    unscoped += 1
                else:
                    other += 1
                continue
            eid, rec = _trail_record(name, digest, i, e)
            if window is not None and not lo <= rec["observed_at"] < hi:
                outside += 1
                continue
            fp = _fingerprint(e)
            if eid in by_id:
                if by_id[eid][1] != fp:
                    raise AwsLogError(f"{name}: event {eid} appears twice with different content")
                dupes += 1
                continue
            by_id[eid] = (rec, fp)
    if not nfiles:
        raise AwsLogError("no files given")
    xid = export_id or "aws-cloudtrail-" + hashlib.sha256("\n".join(sorted(digests)).encode()).hexdigest()[:16]
    if not ID_RE.match(xid):
        raise AwsLogError("the export id must be 1 to 128 letters, digits, '.', '_' or '-'")
    records = sorted((r for r, _ in by_id.values()), key=lambda r: (_utc(r["observed_at"]), r["record_id"]))
    header = {"export_id": xid, "source": CLOUDTRAIL_SOURCE, "version": CLOUDTRAIL_VERSION, "tenant": tenant,
              "account": account, "exported_at": stamp, "synthetic": bool(synthetic),
              "family": CLOUDTRAIL_FAMILY, "files": len(digests), "other_accounts_left_out": other,
              "no_account_left_out": unscoped}
    if window is not None:
        header.update(window={"from": lo, "to": hi}, outside_window_left_out=outside)
    raw = json.dumps({"export": header, "records": records}, ensure_ascii=False, sort_keys=True,
                     separators=(",", ":")).encode()
    from .outcomes.case import export_from_bytes

    export_from_bytes(raw, xid, CLOUDTRAIL_FAMILY, tenant, account)  # never write an export the reader refuses
    return CloudTrailResult(raw, xid, len(records), other, dupes, nfiles, unscoped, outside)


# ---------------------------------------------------------------- Bedrock invocation logs


def _bedrock_record(name: str, where: str, rec: Any) -> dict:
    if not isinstance(rec, dict) or rec.get("schemaType") != "ModelInvocationLog":
        raise AwsLogError(f"{name}: {where} is not a Bedrock model invocation record; nothing was written")
    if not isinstance(rec.get("accountId"), str) or not rec["accountId"]:
        raise AwsLogError(f"{name}: {where} names no accountId; nothing was written")
    _utc(rec.get("timestamp"), f"{name}: {where}'s timestamp")
    return rec


def _bedrock_units(name: str, text: str) -> list[tuple[str | None, dict]]:
    """Each record with its own line when the file is one record per line (line None otherwise)."""
    body = text.strip()
    if not body:
        return []
    try:
        doc = strict_json(body)
    except VendorLogError:
        doc = None
    if isinstance(doc, list):
        return [(None, _bedrock_record(name, f"record {i}", r)) for i, r in enumerate(doc)]
    if isinstance(doc, dict):
        return [(text if "\n" not in body else None, _bedrock_record(name, "record 0", doc))]
    out = []
    for n, line in enumerate(text.split("\n"), 1):
        if not line.strip():
            continue
        try:
            rec = strict_json(line)
        except VendorLogError as e:
            raise AwsLogError(f"{name}: line {n}: {e}; nothing was written") from None
        out.append((line, _bedrock_record(name, f"line {n}", rec)))
    return out


def bedrock_vendor_log(files: Iterable[tuple[str, bytes]], *, tenant: str, account: str, window_from: str,
                       window_to: str, imported_at: str, imported_by: str | None = None,
                       log_id: str | None = None, synthetic: bool = False, delivery: str = "upload",
                       extra_header: dict | None = None) -> bytes:
    """Keep Bedrock invocation log files as one vendor log.

    With ``delivery="upload"`` (the default) ``files`` are (name, bytes) the customer gave, kept as
    ``FILE`` entries. With ``delivery="s3"`` they are (path, bytes, received_at) that a hosted reader
    got from the bucket, path ``/<bucket>/<key>``, kept as ``GET`` entries with their own times.
    ``extra_header`` adds keys to the header (a hosted reader names its connection there).

    Each file is one ``FILE`` entry. Only records for ``account`` inside the window are kept,
    so a shared log holds nothing about other accounts or other times:

    * A file whose records are all in scope is kept as its text, exactly.
    * A file with records out of scope is kept as its in-scope lines only, in their order and
      exactly as written, with ``scoped`` counting what was left out. That needs one record per
      line; a file in another form that mixes scopes is refused.
    * Every file keeps the sha256 of its bytes as received, so the kept text can be traced to
      the object in the bucket.

    A file holding anything that is not a model invocation record is refused, and so is a set
    of files with no call in scope. Nothing is written then.
    """
    if not isinstance(tenant, str) or not tenant:
        raise AwsLogError("the tenant must be named")
    account = _account(account)
    start, end = _utc(window_from, "the window's start"), _utc(window_to, "the window's end")
    stamp = _utc(imported_at, "imported_at")
    if start >= end:
        raise AwsLogError("the window's start must be before its end")
    responses = []
    kept_total = 0
    if delivery not in ("upload", "s3"):
        raise AwsLogError("delivery must be upload or s3")
    method = "FILE" if delivery == "upload" else "GET"
    for seq, item in enumerate(files):
        name, data = item[0], item[1]
        at = _utc(item[2], f"{name}: the time it was read") if delivery == "s3" else stamp
        text, gz = _decode(name, data)
        units = _bedrock_units(name, text)
        keep, other, outside = [], 0, 0
        for raw_text, rec in units:
            if rec["accountId"] != account:
                other += 1
            elif not start <= _utc(rec["timestamp"]) < end:
                outside += 1
            else:
                keep.append(raw_text)
        kept_total += len(keep)
        if other or outside:
            if any(t is None for t, _ in units):
                raise AwsLogError(f"{name}: holds records for another account or outside the window, and is not one"
                                  " record per line, so it cannot be kept without them; nothing was written")
            scoped = {"records": len(units), "other_account": other, "outside_window": outside}
            responses.append(Response(seq, method, name, [], 200, at, "\n".join(keep), "gzip" if gz else None,
                                      _sha256(data), scoped))
        else:
            responses.append(Response(seq, method, name, [], 200, at, text, "gzip" if gz else None,
                                      _sha256(data)))
    if not responses:
        raise AwsLogError("no files given")
    if not kept_total:
        raise AwsLogError(f"the files hold no model call for account {account} in the window; nothing was written")
    lid = log_id or "vl-bedrock-" + hashlib.sha256(
        "\n".join(sorted(_sha256(r.body.encode()) for r in responses)).encode()).hexdigest()[:16]
    header = {"format": VENDOR_LOG_FORMAT, "log_id": lid, "source": SOURCE_BEDROCK,
              "api_version": BEDROCK_API_VERSION, "tenant": tenant, "subject": {"account": account},
              "window": {"from": start, "to": end}, "imported_at": stamp, "delivery": delivery,
              "synthetic": bool(synthetic)}
    if imported_by:
        header["imported_by"] = imported_by
    for k, v in (extra_header or {}).items():
        if k in header:
            raise AwsLogError(f"extra_header cannot replace {k}")
        header[k] = v
    try:
        raw = make_vendor_log(header, responses)
    except VendorLogError as e:
        raise AwsLogError(str(e)) from None
    if not read_vendor_log(raw).conversations:
        raise AwsLogError(f"the files hold no readable model call for account {account} in the window (a call needs"
                          " a usable requestId); nothing was written")
    return raw
