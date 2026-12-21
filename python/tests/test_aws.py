"""AWS log files: CloudTrail into an outcome export, Bedrock invocation logs into a vendor log.

Every record here is synthetic. Account numbers, ids and ARNs are made up.
"""

from __future__ import annotations

import gzip
import hashlib
import json

import pytest

from kizari.aws import AwsLogError, bedrock_vendor_log, cloudtrail_export
from kizari.cli import main as cli_main
from kizari.outcomes import CONFIRMED, CONTRADICTED, UNKNOWN, Binding, Claim
from kizari.outcomes.case import export_from_bytes, export_scope_problem
from kizari.outcomes.comparators import comparator_for
from kizari.outcomes.core import reconcile
from kizari.vendorlog import VendorLogError, make_vendor_log, read_vendor_log

ACCOUNT = "111122223333"
OTHER = "444455556666"
TENANT = "tn_acme"
ROLE = "arn:aws:sts::111122223333:assumed-role/support-agent/session-1"


def event(eid: str, request: str | None, name: str = "PutObject", source: str = "s3.amazonaws.com",
          at: str = "2026-12-19T10:00:00Z", error: str | None = None, account: str = ACCOUNT) -> dict:
    e = {"eventVersion": "1.10", "eventID": eid, "eventTime": at, "eventSource": source, "eventName": name,
         "awsRegion": "us-east-1", "recipientAccountId": account, "readOnly": False,
         "userIdentity": {"type": "AssumedRole", "arn": ROLE},
         "requestParameters": {"bucket": "secret-bucket", "key": "customer/123.pdf"}}
    if request:
        e["requestID"] = request
    if error:
        e["errorCode"] = error
        e["errorMessage"] = "Access Denied"
    return e


def trail_file(*events: dict) -> bytes:
    return gzip.compress(json.dumps({"Records": list(events)}).encode())


def export(*files: tuple[str, bytes], **kw):
    return cloudtrail_export(list(files), tenant=TENANT, account=ACCOUNT, exported_at="2026-12-19T12:00:00Z", **kw)


# ---------------------------------------------------------------- CloudTrail into an export


def test_cloudtrail_delivery_becomes_an_export_without_parameters():
    data = trail_file(event("e1", "REQ1"), event("e2", "REQ2", error="AccessDenied"),
                      event("e3", "REQ3", account=OTHER))
    res = export(("a.json.gz", data))
    doc = json.loads(res.raw)
    assert res.records == 2 and res.other_accounts == 1 and res.files == 1
    assert doc["export"]["source"] == "aws-cloudtrail" and doc["export"]["account"] == ACCOUNT
    first = doc["records"][0]
    assert first["record_id"] == "e1" and first["ref"] == "REQ1"
    assert first["observed_at"] == "2026-12-19T10:00:00.000000000Z"
    assert first["values"] == {"service": "s3.amazonaws.com", "operation": "PutObject", "principal": ROLE,
                               "region": "us-east-1", "read_only": False}
    assert first["raw"] == {"file": "a.json.gz", "sha256": "sha256:" + hashlib.sha256(data).hexdigest(), "index": 0}
    assert doc["records"][1]["values"]["error_code"] == "AccessDenied"
    # Request parameters, error messages and the other account's event never reach the export.
    assert b"secret-bucket" not in res.raw and b"Access Denied" not in res.raw and OTHER.encode() not in res.raw
    assert export_scope_problem(res.raw, TENANT, ACCOUNT) is None
    assert len(export_from_bytes(res.raw, "x", "cloud.api_call", TENANT, ACCOUNT).records) == 2


def test_lookup_events_output_and_repeats_are_read_once():
    lookup = {"Events": [{"EventId": "e1", "CloudTrailEvent": json.dumps(event("e1", "REQ1"))}]}
    res = export(("lookup.json", json.dumps(lookup).encode()), ("a.json.gz", trail_file(event("e1", "REQ1"))))
    assert res.records == 1 and res.duplicates == 1


def test_one_event_id_with_two_contents_refuses_the_files():
    with pytest.raises(AwsLogError, match="appears twice"):
        export(("a.gz", trail_file(event("e1", "REQ1"))), ("b.gz", trail_file(event("e1", "REQ1", error="X"))))


@pytest.mark.parametrize("body, message", [
    (b'{"digestStartTime": "2026-12-19T10:00:00Z"}', "digest file"),
    (b'{"Records": [{"eventTime": "2026-12-19T10:00:00Z", "recipientAccountId": "111122223333"}]}', "eventID"),
    (b'{"Records": [{"eventID": "e1", "eventTime": "yesterday", "recipientAccountId": "111122223333"}]}',
     "eventTime"),
    (b'{"Records": [{"eventID": "e1", "eventTime": "2026-02-31T10:00:00Z", "recipientAccountId": "111122223333"}]}',
     "eventTime"),
    (b'{"Records": [], "Records": []}', "twice"),
    (b'\x1f\x8bnot gzip', "gzip"),
])
def test_unreadable_files_write_nothing(body, message):
    with pytest.raises(AwsLogError, match=message):
        export(("bad.json", body))


def test_account_must_be_twelve_digits():
    with pytest.raises(AwsLogError, match="12 digits"):
        cloudtrail_export([("a", trail_file())], tenant=TENANT, account="acme", exported_at="2026-12-19T12:00:00Z")


# ---------------------------------------------------------------- reconciling a claimed call


def claim(**asserted) -> Claim:
    comp = comparator_for("cloud.api_call")
    return Claim(family="cloud.api_call", tenant=TENANT, account=ACCOUNT, run_id="run-1", event_seq=3,
                 event_hash="sha256:" + "0" * 64, evidence="signed", source_ref="REQ1", object_ref=None,
                 asserted=comp.normalise_claim(asserted))


def finding(c: Claim, *events: dict):
    raw = export(("a.gz", trail_file(*events))).raw
    exp = export_from_bytes(raw, "a", "cloud.api_call", TENANT, ACCOUNT)
    b = Binding(tenant=TENANT, account=ACCOUNT, claim_ref="REQ1", observation_refs=("REQ1",))
    return reconcile(c, [exp], b, "2026-12-20T00:00:00Z", comparator_for("cloud.api_call"))


def test_claimed_success_with_no_error_is_confirmed_but_not_its_effect():
    f = finding(claim(operation="PutObject", service="s3.amazonaws.com", outcome="ok"), event("e1", "REQ1"))
    assert (f.status, f.reason) == (CONFIRMED, "observed_success")
    assert any("not verified" in x for x in f.limitations)
    assert f.observed["principal"] == ROLE


def test_claimed_success_with_an_error_is_contradicted():
    f = finding(claim(operation="PutObject", outcome="succeeded"), event("e1", "REQ1", error="AccessDenied"))
    assert (f.status, f.reason) == (CONTRADICTED, "observed_error")
    assert f.contradictions[0]["field"] == "outcome"


def test_claimed_failure_with_no_error_is_contradicted():
    f = finding(claim(operation="PutObject", outcome="failed"), event("e1", "REQ1"))
    assert (f.status, f.reason) == (CONTRADICTED, "observed_without_error")


def test_claimed_failure_with_an_error_is_confirmed():
    f = finding(claim(operation="PutObject", outcome="error"), event("e1", "REQ1", error="ThrottlingException"))
    assert (f.status, f.reason) == (CONFIRMED, "observed_error_as_claimed")


def test_another_operation_under_the_request_id_is_contradicted():
    f = finding(claim(operation="DeleteObject", outcome="ok"), event("e1", "REQ1"))
    assert (f.status, f.reason) == (CONTRADICTED, "field_mismatch")
    assert f.contradictions[0]["observed"] == "PutObject"


def test_another_service_is_contradicted_and_one_sided_service_is_a_limitation():
    f = finding(claim(operation="PutObject", service="dynamodb.amazonaws.com"), event("e1", "REQ1"))
    assert f.status == CONTRADICTED and f.contradictions[0]["field"] == "service"
    f = finding(claim(operation="PutObject"), event("e1", "REQ1"))
    assert (f.status, f.reason) == (CONFIRMED, "call_observed")
    assert any("only one side" in x for x in f.limitations)


def test_an_outcome_word_that_is_neither_is_not_read_as_success():
    f = finding(claim(operation="PutObject", outcome="pending"), event("e1", "REQ1", error="AccessDenied"))
    assert (f.status, f.reason) == (CONFIRMED, "call_observed")
    assert any("neither a success nor a failure" in x for x in f.limitations)


def test_no_event_for_the_request_is_unknown_not_negative():
    f = finding(claim(operation="PutObject", outcome="ok"), event("e9", "REQ9"))
    assert (f.status, f.reason) == (UNKNOWN, "not_observed_by_cutoff")


# ---------------------------------------------------------------- Bedrock invocation logs


def invocation(rid: str, *, at: str = "2026-12-19T10:00:00Z", account: str = ACCOUNT, op: str = "Converse",
               inp: dict | None = None, out=None) -> dict:
    r = {"schemaType": "ModelInvocationLog", "schemaVersion": "1.0", "timestamp": at, "accountId": account,
         "region": "us-east-1", "requestId": rid, "operation": op,
         "modelId": "anthropic.claude-sonnet-4-5-20250929-v1:0", "identity": {"arn": ROLE},
         "input": {"inputContentType": "application/json", "inputTokenCount": 12,
                   "inputBodyJson": inp if inp is not None else {
                       "system": [{"text": "You are a support agent."}],
                       "messages": [{"role": "user", "content": [{"text": "Refund order 42"}]}]}},
         "output": {"outputContentType": "application/json", "outputTokenCount": 7}}
    r["output"]["outputBodyJson"] = out if out is not None else {"output": {"message": {"role": "assistant", "content": [
        {"text": "Refunding."},
        {"toolUse": {"toolUseId": "tu1", "name": "refund", "input": {"order": "42"}}}]}}, "stopReason": "tool_use"}
    return r


def bedrock(*files: tuple[str, bytes], **kw) -> bytes:
    return bedrock_vendor_log(list(files), tenant=TENANT, account=ACCOUNT, window_from="2026-12-19T00:00:00Z",
                              window_to="2026-12-20T00:00:00Z", imported_at="2026-12-20T08:00:00Z", **kw)


def lines(*records: dict) -> bytes:
    return "\n".join(json.dumps(r) for r in records).encode()


def test_bedrock_files_become_a_vendor_log_of_model_calls():
    anthropic = invocation("req-2", at="2026-12-19T11:00:00Z", op="InvokeModel",
                           inp={"anthropic_version": "bedrock-2023-05-31", "system": "Be brief.",
                                "messages": [{"role": "user", "content": "hi"}]},
                           out={"id": "msg_1", "type": "message", "role": "assistant",
                                "content": [{"type": "text", "text": "hello"}]})
    gz = gzip.compress(lines(invocation("req-1"), anthropic))
    raw = bedrock(("2026/12/19/a.json.gz", gz))
    doc = json.loads(raw)
    assert doc["vendor_log"]["source"] == "aws-bedrock" and doc["vendor_log"]["delivery"] == "upload"
    assert doc["vendor_log"]["subject"] == {"account": ACCOUNT}
    r0 = doc["responses"][0]
    assert r0["method"] == "FILE" and r0["encoding"] == "gzip"
    assert r0["sha256"] == "sha256:" + hashlib.sha256(gz).hexdigest()
    assert gzip.decompress(gz).decode() == r0["body"]
    log = read_vendor_log(raw)
    c1, c2 = log.conversations
    assert (c1.conversation_id, c1.kind, c1.title, c1.user_id) == ("req-1", "model_invocation", "Converse", ROLE)
    assert [m.role for m in c1.messages] == ["system", "user", "assistant"]
    assert c1.messages[2].blocks[1] == {"type": "tool_use", "id": "tu1", "name": "refund", "input": '{"order": "42"}'}
    assert c1.details["input_tokens"] == 12 and c1.details["output_tokens"] == 7 and c1.details["account"] == ACCOUNT
    assert [b["text"] for m in c2.messages for b in m.blocks] == ["Be brief.", "hi", "hello"]
    assert log.summary()["tool_calls"] == 1 and log.summary()["source"] == "aws-bedrock"
    assert [g.what for g in log.gaps] == ["not_in_vendor_record"]


def test_what_the_reader_cannot_show_is_listed_as_gaps():
    big = invocation("req-big")
    big["input"] = {"inputBodyS3Path": "s3://logs/data/big-input.json", "inputTokenCount": 90000}
    streamed = invocation("req-stream", out=[{"chunk": {"bytes": "e30="}}])
    other = invocation("req-other", account=OTHER)
    late = invocation("req-late", at="2026-12-21T00:00:00Z")
    changed = invocation("req-1")
    changed["output"]["outputTokenCount"] = 999
    raw = bedrock(("a.json", lines(invocation("req-1"), big, streamed, other, late)), ("b.json", lines(changed)))
    log = read_vendor_log(raw)
    assert [c.conversation_id for c in log.conversations] == ["req-1", "req-big", "req-stream"]
    gaps = {(g.what, g.conversation) for g in log.gaps}
    assert ("body_elsewhere", "req-big") in gaps and ("stream_not_assembled", "req-stream") in gaps
    assert ("conflicting_copies", "req-1") in gaps
    left = next(g for g in log.gaps if g.what == "left_out_when_kept")
    assert "1 record(s) for another account and 1 outside the window" in left.detail
    # Records out of scope never reach the bytes of the log, only their count does.
    assert b"req-other" not in raw and b"req-late" not in raw


def test_a_log_of_uploads_holds_file_entries_only_and_claude_logs_are_unchanged():
    doc = json.loads(bedrock(("a.json", lines(invocation("req-1")))))
    doc["responses"][0]["method"] = "GET"
    with pytest.raises(VendorLogError, match="FILE entries only"):
        read_vendor_log(json.dumps(doc))
    doc = json.loads(bedrock(("a.json", lines(invocation("req-1")))))
    doc["vendor_log"]["subject"] = {"email": "dana@acme.example"}
    with pytest.raises(VendorLogError, match="AWS account"):
        read_vendor_log(json.dumps(doc))
    claude = {"format": "kizari-vendor-log/0.1", "log_id": "vl-1", "source": "claude-enterprise",
              "api_version": "2026-10-21", "tenant": TENANT, "subject": {"email": "dana@acme.example"},
              "window": {"from": "2026-12-18T00:00:00Z", "to": "2026-12-19T00:00:00Z"},
              "imported_at": "2026-12-19T12:00:00Z"}
    resp = {"seq": 0, "method": "GET", "path": "/v1/compliance/apps/chats", "query": [], "status": 200,
            "at": "2026-12-19T12:00:01Z", "body": '{"data": []}', "encoding": "gzip", "sha256": "sha256:" + "0" * 64}
    with pytest.raises(VendorLogError, match="log files only"):
        read_vendor_log(json.dumps({"vendor_log": claude, "responses": [resp]}))


def test_an_s3_read_log_names_its_objects():
    from kizari.vendorlog import Response

    header = {"format": "kizari-vendor-log/0.1", "log_id": "vl-s3", "source": "aws-bedrock",
              "api_version": "bedrock-model-invocation-log/1.0", "tenant": TENANT, "subject": {"account": ACCOUNT},
              "window": {"from": "2026-12-19T00:00:00Z", "to": "2026-12-20T00:00:00Z"},
              "imported_at": "2026-12-20T08:00:00Z", "delivery": "s3"}
    body = lines(invocation("req-1")).decode()
    raw = make_vendor_log(header, [Response(0, "GET", "/logs-bucket/AWSLogs/x.json.gz", [], 200,
                                            "2026-12-20T08:00:01Z", body)])
    assert [c.conversation_id for c in read_vendor_log(raw).conversations] == ["req-1"]
    with pytest.raises(VendorLogError, match="object or file"):
        make_vendor_log(header, [Response(0, "GET", "no-bucket", [], 200, "2026-12-20T08:00:01Z", body)])


# ---------------------------------------------------------------- the command


def test_cli_writes_both_files(tmp_path, capsys):
    trail = tmp_path / "trail"
    trail.mkdir()
    (trail / "a.json.gz").write_bytes(trail_file(event("e1", "REQ1"), event("e2", "REQ2", account=OTHER)))
    out = tmp_path / "export.json"
    assert cli_main(["aws", "cloudtrail", str(trail), "--tenant", TENANT, "--account", ACCOUNT,
                     "--out", str(out), "--exported-at", "2026-12-19T12:00:00Z"]) == 0
    assert json.loads(out.read_bytes())["records"][0]["raw"]["file"] == "trail/a.json.gz"
    assert "1 event(s) for another AWS account were left out" in capsys.readouterr().out
    logs = tmp_path / "b.json.gz"
    logs.write_bytes(gzip.compress(lines(invocation("req-1"))))
    vl = tmp_path / "vl.json"
    assert cli_main(["aws", "bedrock", str(logs), "--tenant", TENANT, "--account", ACCOUNT,
                     "--from", "2026-12-19T00:00:00Z", "--to", "2026-12-20T00:00:00Z", "--out", str(vl)]) == 0
    assert "1 model calls" in capsys.readouterr().out
    assert cli_main(["vendor-log", str(vl)]) == 0
    assert f"AWS account {ACCOUNT}" in capsys.readouterr().out


def test_cli_refuses_and_writes_nothing(tmp_path, capsys):
    bad = tmp_path / "bad.json"
    bad.write_bytes(b'{"digestStartTime": "x"}')
    out = tmp_path / "export.json"
    assert cli_main(["aws", "cloudtrail", str(bad), "--tenant", TENANT, "--account", ACCOUNT,
                     "--out", str(out)]) == 2
    assert not out.exists() and "nothing was written" in capsys.readouterr().err


# ---------------------------------------------------------------- review of 3ef6c59


def test_out_of_scope_prompts_are_not_kept_in_the_log_bytes():
    other = invocation("req-other", account=OTHER, inp={"messages": [{"role": "user", "content": "OTHER-SECRET"}]})
    late = invocation("req-late", at="2026-12-21T00:00:00Z",
                      inp={"messages": [{"role": "user", "content": "LATE-SECRET"}]})
    gz = gzip.compress(lines(invocation("req-1"), other, late))
    raw = bedrock(("a.json.gz", gz))
    assert b"OTHER-SECRET" not in raw and b"LATE-SECRET" not in raw and b"req-1" in raw
    r0 = json.loads(raw)["responses"][0]
    assert r0["scoped"] == {"records": 3, "other_account": 1, "outside_window": 1}
    assert r0["sha256"] == "sha256:" + hashlib.sha256(gz).hexdigest()
    assert r0["body"] == json.dumps(invocation("req-1"))  # the kept line, exactly as written


def test_a_mixed_file_that_is_not_one_record_per_line_is_refused():
    doc = json.dumps([invocation("req-1"), invocation("req-other", account=OTHER)]).encode()
    with pytest.raises(AwsLogError, match="not one record per line"):
        bedrock(("a.json", doc))


@pytest.mark.parametrize("body, message", [
    (b"just some notes\n", "line 1"),
    (json.dumps({"hello": "world"}).encode(), "not a Bedrock model invocation record"),
    (lines(invocation("req-other", account=OTHER)), "no model call for account"),
])
def test_files_that_hold_no_call_in_scope_write_nothing(tmp_path, capsys, body, message):
    with pytest.raises(AwsLogError, match=message):
        bedrock(("a.txt", body))
    f = tmp_path / "a.txt"
    f.write_bytes(body)
    out = tmp_path / "vl.json"
    assert cli_main(["aws", "bedrock", str(f), "--tenant", TENANT, "--account", ACCOUNT, "--from",
                     "2026-12-19T00:00:00Z", "--to", "2026-12-20T00:00:00Z", "--out", str(out)]) == 2
    assert not out.exists() and "nothing was written" in capsys.readouterr().err


def test_an_event_naming_no_recipient_account_is_left_out():
    e = event("e1", "REQ1")
    del e["recipientAccountId"]
    res = export(("a.gz", trail_file(e, event("e2", "REQ2"))))
    assert res.records == 1 and res.no_account == 1
    assert json.loads(res.raw)["export"]["no_account_left_out"] == 1
    assert b'"e1"' not in res.raw
    f = finding(claim(operation="PutObject", outcome="ok"), e)
    assert (f.status, f.reason) == (UNKNOWN, "not_observed_by_cutoff")


@pytest.mark.parametrize("extra", [
    {"responseElements": {"errorCode": "AccessDenied", "errorMessage": "denied"}},
])
def test_an_error_inside_response_elements_is_read_as_an_error(extra):
    e = dict(event("e1", "REQ1"), **extra)
    raw = export(("a.gz", trail_file(e))).raw
    assert json.loads(raw)["records"][0]["values"]["error_code"] == "AccessDenied" and b"denied" not in raw
    f = finding(claim(operation="PutObject", outcome="ok"), e)
    assert (f.status, f.reason) == (CONTRADICTED, "observed_error")
    f = finding(claim(operation="PutObject", outcome="failed"), e)
    assert (f.status, f.reason) == (CONFIRMED, "observed_error_as_claimed")


@pytest.mark.parametrize("extra", [
    {"errorMessage": "denied"},
    {"responseElements": {"errorMessage": "denied"}},
    {"responseElements": {"errorCode": "not a code!"}},
])
def test_an_error_that_cannot_be_classified_decides_no_outcome(extra):
    e = dict(event("e1", "REQ1"), **extra)
    raw = export(("a.gz", trail_file(e))).raw
    values = json.loads(raw)["records"][0]["values"]
    assert values.get("error_unclassified") is True and "error_code" not in values and b"denied" not in raw
    for outcome in ("ok", "failed"):
        f = finding(claim(operation="PutObject", outcome=outcome), e)
        assert (f.status, f.reason) == (UNKNOWN, "error_unclassified")
    f = finding(claim(operation="PutObject"), e)
    assert (f.status, f.reason) == (CONFIRMED, "call_observed")
    assert any("could not be classified" in x for x in f.limitations)


def test_an_event_a_nanosecond_after_the_cutoff_is_not_used():
    e = event("e1", "REQ1", at="2026-12-19T10:00:00.000000001Z")
    raw = export(("a.gz", trail_file(e))).raw
    exp = export_from_bytes(raw, "a", "cloud.api_call", TENANT, ACCOUNT)
    b = Binding(tenant=TENANT, account=ACCOUNT, claim_ref="REQ1", observation_refs=("REQ1",))
    f = reconcile(claim(operation="PutObject", outcome="ok"), [exp], b, "2026-12-19T10:00:00.000000000Z",
                  comparator_for("cloud.api_call"))
    assert (f.status, f.reason) == (UNKNOWN, "not_observed_by_cutoff")


def test_two_events_under_one_id_that_differ_only_in_parameters_are_refused():
    a, b = event("e1", "REQ1"), event("e1", "REQ1")
    b["requestParameters"] = dict(b["requestParameters"], key="customer/999.pdf")
    with pytest.raises(AwsLogError, match="appears twice") as err:
        export(("a.gz", trail_file(a)), ("b.gz", trail_file(b)))
    assert "999" not in str(err.value) and "secret-bucket" not in str(err.value)
    # The same event with its keys in another order is the same event.
    reordered = json.loads(json.dumps(a, sort_keys=True))
    assert export(("a.gz", trail_file(a)), ("b.gz", trail_file(reordered))).duplicates == 1


# ---------------------------------------------------------------- review of 73f166a


def test_a_unicode_line_separator_inside_a_prompt_does_not_split_a_record():
    first = invocation("req-1", inp={"messages": [{"role": "user", "content": "hello\u2028world\u0085!"}]})
    body = (json.dumps(first, ensure_ascii=False) + "\n" + json.dumps(invocation("req-2"), ensure_ascii=False)).encode()
    log = read_vendor_log(bedrock(("a.json", body)))
    assert [c.conversation_id for c in log.conversations] == ["req-1", "req-2"]
    assert log.conversations[0].messages[0].blocks[0]["text"] == "hello\u2028world\u0085!"
    assert not [g for g in log.gaps if g.what == "unreadable_answer"]


def test_window_edges_are_compared_to_the_nanosecond_when_writing_and_reading():
    call = lines(invocation("req-1", at="2026-12-19T10:00:00Z"))
    kw = dict(tenant=TENANT, account=ACCOUNT, imported_at="2026-12-20T08:00:00Z")
    # Just inside the exclusive end: kept, and read as one call.
    raw = bedrock_vendor_log([("a", call)], window_from="2026-12-19T00:00:00Z",
                             window_to="2026-12-19T10:00:00.000000001Z", **kw)
    assert [c.conversation_id for c in read_vendor_log(raw).conversations] == ["req-1"]
    # Just after the inclusive start: the call is outside, nothing is written.
    with pytest.raises(AwsLogError, match="no model call"):
        bedrock_vendor_log([("a", call)], window_from="2026-12-19T10:00:00.000000001Z",
                           window_to="2026-12-20T00:00:00Z", **kw)
    # A log given directly with that start does not admit the earlier call either.
    doc = json.loads(raw)
    doc["vendor_log"]["window"] = {"from": "2026-12-19T10:00:00.000000001Z", "to": "2026-12-20T00:00:00Z"}
    log = read_vendor_log(json.dumps(doc))
    assert not log.conversations and any(g.what == "outside_window" for g in log.gaps)


def test_a_corrupt_gzip_body_is_refused_by_both_commands(tmp_path, capsys):
    for cmd, payload in (("cloudtrail", json.dumps({"Records": [event("e1", "REQ1")]}).encode()),
                         ("bedrock", lines(invocation("req-1")))):
        data = bytearray(gzip.compress(payload))
        data[10] |= 6
        f = tmp_path / f"{cmd}.gz"
        f.write_bytes(bytes(data))
        out = tmp_path / f"{cmd}.json"
        argv = ["aws", cmd, str(f), "--tenant", TENANT, "--account", ACCOUNT, "--out", str(out)]
        if cmd == "bedrock":
            argv += ["--from", "2026-12-19T00:00:00Z", "--to", "2026-12-20T00:00:00Z"]
        assert cli_main(argv) == 2
        assert not out.exists() and "nothing was written" in capsys.readouterr().err


def test_a_record_without_a_request_id_is_not_a_usable_call():
    r = invocation("a")
    del r["requestId"]
    with pytest.raises(AwsLogError, match="usable requestId"):
        bedrock(("a.json", lines(r)))
    # Next to a usable call it is a gap, and the log is written.
    log = read_vendor_log(bedrock(("a.json", lines(r, invocation("req-1")))))
    assert [c.conversation_id for c in log.conversations] == ["req-1"]
    assert any(g.what == "unreadable_record" for g in log.gaps)


# ---------------------------------------------------------------- for the hosted reader


def test_a_window_leaves_out_events_outside_it():
    res = cloudtrail_export([("a.gz", trail_file(event("e1", "REQ1", at="2026-12-18T23:59:59Z"),
                                                 event("e2", "REQ2", at="2026-12-19T00:00:00Z"),
                                                 event("e3", "REQ3", at="2026-12-20T00:00:00Z")))],
                            tenant=TENANT, account=ACCOUNT, exported_at="2026-12-20T08:00:00Z",
                            window=("2026-12-19T00:00:00Z", "2026-12-20T00:00:00Z"))
    doc = json.loads(res.raw)
    assert [r["record_id"] for r in doc["records"]] == ["e2"] and res.outside_window == 2
    assert doc["export"]["outside_window_left_out"] == 2
    assert doc["export"]["window"]["from"].startswith("2026-12-19T00:00:00")
    assert b"REQ1" not in res.raw and b"REQ3" not in res.raw


def test_an_s3_read_keeps_each_object_with_its_path_and_time():
    gz = gzip.compress(lines(invocation("req-1")))
    raw = bedrock_vendor_log([("/logs/AWSLogs/111122223333/x.json.gz", gz, "2026-12-20T08:00:03Z")],
                             tenant=TENANT, account=ACCOUNT, window_from="2026-12-19T00:00:00Z",
                             window_to="2026-12-20T00:00:00Z", imported_at="2026-12-20T08:00:05Z",
                             delivery="s3", extra_header={"connection": "aws_1"})
    doc = json.loads(raw)
    assert doc["vendor_log"]["delivery"] == "s3" and doc["vendor_log"]["connection"] == "aws_1"
    r0 = doc["responses"][0]
    assert r0["method"] == "GET" and r0["path"] == "/logs/AWSLogs/111122223333/x.json.gz"
    assert r0["at"].startswith("2026-12-20T08:00:03")
    assert [c.conversation_id for c in read_vendor_log(raw).conversations] == ["req-1"]
    with pytest.raises(AwsLogError, match="cannot replace"):
        bedrock_vendor_log([("/b/k", gz, "2026-12-20T08:00:03Z")], tenant=TENANT, account=ACCOUNT,
                           window_from="2026-12-19T00:00:00Z", window_to="2026-12-20T00:00:00Z",
                           imported_at="2026-12-20T08:00:05Z", delivery="s3", extra_header={"tenant": "x"})
