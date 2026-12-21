"""Vendor logs: a model vendor's answers, kept byte for byte and read the same way by anyone."""

from __future__ import annotations

import json

import pytest

from kizari import vendorlog as V

HEADER = {"format": V.FORMAT, "log_id": "vl-test-1", "source": V.SOURCE_CLAUDE, "api_version": "2026-10-21",
          "tenant": "tn_test", "subject": {"email": "dana@acme.example"},
          "window": {"from": "2026-12-18T00:00:00Z", "to": "2026-12-19T00:00:00Z"},
          "imported_at": "2026-12-19T12:00:00Z", "imported_by": "user:test", "synthetic": True}
AT = "2026-12-19T12:00:01Z"


def chat_list(*ids, has_more=False):
    return {"data": [{"id": i, "name": f"chat {i}", "created_at": "2026-12-18T09:00:00Z",
                      "updated_at": "2026-12-18T10:00:00Z", "user": {"id": "user_1",
                                                                      "email_address": "dana@acme.example"}}
                     for i in ids], "has_more": has_more, "first_id": None, "last_id": None}


def chat_messages(cid, messages, has_more=False, deleted_at=None):
    return {"id": cid, "name": "" if deleted_at else "Refund for order 4411", "model": "claude-opus-5",
            "href": f"https://claude.ai/chat/{cid}", "created_at": "2026-12-18T09:00:00Z",
            "updated_at": "2026-12-18T10:00:00Z", "deleted_at": deleted_at,
            "user": {"id": "user_1", "email_address": "dana@acme.example"},
            "chat_messages": messages, "has_more": has_more}


def msg(mid, role, at, content, **extra):
    return {"id": mid, "role": role, "created_at": at, "content": content, "files": None,
            "generated_files": None, "artifacts": None, **extra}


TOOL_CALL = [
    {"type": "text", "text": "Refunding the order now."},
    {"type": "tool_use", "id": "toolu_1", "name": "stripe_refund", "input": '{"charge":"ch_1","amount":8000}',
     "mcp_server_url": "https://mcp.stripe.example/", "integration_name": "Stripe", "truncated": False},
]
TOOL_RESULT = [{"type": "tool_result", "tool_use_id": "toolu_1", "name": "stripe_refund", "is_error": False,
                "content": [{"type": "text", "text": '{"id":"re_1","status":"succeeded"}'}], "truncated": False}]


def resp(seq, path, body, status=200, query=()):
    return V.Response(seq, "GET", path, list(query), status, AT,
                      body if isinstance(body, str) else json.dumps(body))


def a_log(responses, header=HEADER):
    return V.make_vendor_log(header, responses)


def standard():
    return [
        resp(0, V.CHAT_LIST, chat_list("claude_chat_1")),
        resp(1, V.LOCAL_LIST, {"data": [], "next_page": None}),
        resp(2, "/v1/compliance/apps/chats/claude_chat_1/messages", chat_messages("claude_chat_1", [
            msg("m1", "user", "2026-12-18T09:00:00Z", [{"type": "text", "text": "Refund order 4411"}]),
            msg("m2", "assistant", "2026-12-18T09:00:05Z", TOOL_CALL + TOOL_RESULT),
        ])),
    ]


def test_tool_calls_and_results_are_read_from_the_vendor_answers():
    log = V.read_vendor_log(a_log(standard()))
    assert [c.conversation_id for c in log.conversations] == ["claude_chat_1"]
    c = log.conversations[0]
    assert c.title == "Refund for order 4411" and c.user_email == "dana@acme.example" and c.model == "claude-opus-5"
    use = c.messages[1].blocks[1]
    assert use == {"type": "tool_use", "id": "toolu_1", "name": "stripe_refund",
                   "input": '{"charge":"ch_1","amount":8000}', "integration_name": "Stripe",
                   "mcp_server_url": "https://mcp.stripe.example/"}
    assert c.messages[1].blocks[2]["text"] == '{"id":"re_1","status":"succeeded"}'
    assert c.messages[1].response == 2
    s = log.summary()
    assert s["tool_calls"] == 1 and s["messages"] == 2 and s["requests"] == 3 and s["evidence"] == "vendor_record"


def test_the_log_always_says_what_the_vendor_never_returns():
    log = V.read_vendor_log(a_log(standard()))
    assert [g.what for g in log.gaps] == ["not_in_vendor_record"]


def test_shortened_withheld_and_deleted_content_is_listed_as_gaps():
    rs = standard()
    rs[2] = resp(2, "/v1/compliance/apps/chats/claude_chat_1/messages", chat_messages("claude_chat_1", [
        msg("m1", "user", "2026-12-18T09:00:00Z", [{"type": "text", "text": "", "added_as_context": True},
                                                   {"type": "text", "text": "go"}]),
        msg("m2", "assistant", "2026-12-18T09:00:05Z", [dict(TOOL_CALL[1], truncated=True)]),
        msg("m3", "assistant", "2026-12-18T09:00:06Z", [], deleted_at="2026-12-18T11:00:00Z",
            files=[{"id": "f1", "filename": "invoice.pdf", "md5": "ab"}]),
    ], has_more=True))
    gaps = {(g.what, g.message) for g in V.read_vendor_log(a_log(rs)).gaps}
    assert ("app_note_withheld", "m1") in gaps
    assert ("truncated", "m2") in gaps
    assert ("deleted", "m3") in gaps and ("file_not_imported", "m3") in gaps
    assert ("pages_missing", None) in gaps


def test_a_failed_request_and_a_listing_that_stopped_early_are_gaps_not_absences():
    rs = [resp(0, V.CHAT_LIST, chat_list("claude_chat_1", has_more=True)),
          resp(1, V.LOCAL_LIST, {"error": {"type": "rate_limit_error"}}, status=429),
          resp(2, "/v1/compliance/apps/chats/claude_chat_1/messages", "{}", status=404)]
    whats = [g.what for g in V.read_vendor_log(a_log(rs)).gaps]
    assert "listing_incomplete" in whats and whats.count("request_failed") == 2


def test_messages_outside_the_window_are_left_out():
    rs = standard()
    rs[2] = resp(2, "/v1/compliance/apps/chats/claude_chat_1/messages", chat_messages("claude_chat_1", [
        msg("m0", "user", "2026-12-17T23:59:59Z", [{"type": "text", "text": "yesterday"}]),
        msg("m1", "user", "2026-12-18T00:00:00Z", [{"type": "text", "text": "in"}]),
        msg("m9", "user", "2026-12-19T00:00:00Z", [{"type": "text", "text": "tomorrow"}]),
    ]))
    assert [m.message_id for m in V.read_vendor_log(a_log(rs)).conversations[0].messages] == ["m1"]


def test_local_sessions_carry_their_product_and_mcp_tool_names():
    sid = "clls_01"
    rs = standard()[:2] + [resp(2, f"/v1/compliance/apps/sessions/local/{sid}/messages", {
        "session": {"id": sid, "product_surface": "claude_code", "created_at": "2026-12-18T08:00:00Z",
                    "updated_at": "2026-12-18T08:10:00Z", "user": {"id": "user_1", "email_address": None},
                    "truncated": False},
        "data": [{"id": "clsm_1", "role": "assistant", "created_at": "2026-12-18T08:00:01Z", "model": "claude-opus-5",
                  "provenance": None, "content": [{"type": "tool_use", "id": "toolu_9", "name": "mcp__github__merge",
                                                   "input": "{}", "truncated": False}]},
                 {"id": "clsm_2", "role": "assistant", "created_at": "2026-12-18T08:00:02Z", "model": None,
                  "provenance": {"type": "content_unavailable", "reason": "retention_elapsed"}, "content": []}],
        "next_page": None})]
    log = V.read_vendor_log(a_log(rs))
    c = log.conversations[0]
    assert c.kind == "local_session" and c.product_surface == "claude_code"
    assert c.messages[0].blocks[0]["name"] == "mcp__github__merge"
    assert ("content_unavailable", "clsm_2") in {(g.what, g.message) for g in log.gaps}


@pytest.mark.parametrize("mutate, words", [
    (lambda d: d["vendor_log"].update(format="other"), "format"),
    (lambda d: d["vendor_log"].update(source="chatgpt"), "source"),
    (lambda d: d["vendor_log"]["window"].update({"to": "2026-12-17T00:00:00Z"}), "before"),
    (lambda d: d["vendor_log"]["window"].update({"from": "2026-12-18T00:00:00"}), "offset"),
    (lambda d: d["vendor_log"].update(subject={}), "email"),
    (lambda d: d["responses"][1].update(seq=5), "order"),
    (lambda d: d["responses"][0].update(method="DELETE"), "GET"),
    (lambda d: d["responses"][0].update(body={"data": []}), "text"),
    (lambda d: d.update(conversations=[]), "only"),
])
def test_a_malformed_file_is_refused(mutate, words):
    doc = json.loads(a_log(standard()))
    mutate(doc)
    with pytest.raises(V.VendorLogError, match=words):
        V.read_vendor_log(json.dumps(doc))


def test_a_repeated_key_is_refused_so_two_readers_cannot_disagree():
    raw = a_log(standard()).decode()
    raw = raw.replace('"synthetic":true', '"synthetic":true,"synthetic":false')
    with pytest.raises(V.VendorLogError, match="twice"):
        V.read_vendor_log(raw)


def test_a_repeated_key_inside_a_vendor_answer_is_a_gap_and_the_file_still_reads():
    rs = standard()
    rs[0] = resp(0, V.CHAT_LIST, '{"data": [], "data": [], "has_more": false}')
    whats = [g.what for g in V.read_vendor_log(a_log(rs)).gaps]
    assert "unreadable_answer" in whats


def test_the_cli_prints_the_summary_and_the_gaps(tmp_path, capsys):
    from kizari.cli import main

    f = tmp_path / "log.json"
    f.write_bytes(a_log(standard()))
    assert main(["vendor-log", str(f), "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["summary"]["tool_calls"] == 1 and out["gaps"][0]["what"] == "not_in_vendor_record"
    bad = tmp_path / "bad.json"
    bad.write_text("{}")
    assert main(["vendor-log", str(bad)]) == 2


def test_a_log_that_kept_no_lists_says_so_and_whether_they_were_complete():
    rs = [resp(0, "/v1/compliance/apps/chats/claude_chat_1/messages", standard()[2].body)]
    whats = [g.what for g in V.read_vendor_log(a_log(rs, dict(HEADER, discovery={
        "kept": False, "requests": 2, "matched_by": "email", "incomplete": False}))).gaps]
    assert whats == ["not_in_vendor_record"]
    whats = [g.what for g in V.read_vendor_log(a_log(rs, dict(HEADER, discovery={
        "kept": False, "requests": 2, "matched_by": "email", "incomplete": True}))).gaps]
    assert "listing_incomplete" in whats
    with pytest.raises(V.VendorLogError, match="discovery"):
        V.read_vendor_log(a_log(rs, dict(HEADER, discovery={"requests": 2})))


def test_an_answer_about_another_chat_is_a_gap_and_its_messages_are_not_read():
    rs = standard()
    rs[2] = resp(2, "/v1/compliance/apps/chats/claude_chat_1/messages", chat_messages("claude_chat_2", [
        msg("m1", "user", "2026-12-18T09:00:00Z", [{"type": "text", "text": "Alex's"}])]))
    log = V.read_vendor_log(a_log(rs))
    assert log.conversations[0].messages == []
    assert "mismatched_answer" in [g.what for g in log.gaps]
