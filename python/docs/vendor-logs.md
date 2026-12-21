# Vendor logs

ChatGPT Enterprise and Claude Enterprise run agents on the vendor's own servers, where no Kizari recorder can sit. Both vendors let an organisation's admins read conversations back through a compliance API. A vendor log keeps what such a read returned, so a case can hold the vendor's account of a conversation next to the recordings, approvals and outcome exports it already has.

A vendor log is the vendor's record. It is not a recording:

- Kizari did not see the conversation happen. It holds what the vendor's API answered, and when.
- The vendor decides what its API returns. Thinking, system prompts, tool definitions and images are never returned. Long tool inputs and results can be shortened, apps can add notes the vendor does not export, and deleted content comes back empty. Every such gap the answers show is listed. A gap the answers do not show cannot be listed, so a log is never called complete.
- Nothing in it is signed by the agent's operator. When hosted Kizari stores a vendor log, it seals the bytes it received with the organisation's data key. That fixes what was received and when, nothing more.
- It shows what the vendor saw, not what a connected system did. Whether a refund really went through still needs an outcome export (see `outcome-exports.md`).

Sources read today: `claude-enterprise`, Anthropic's Compliance API (chats on claude.ai and local sessions such as Cowork and Claude Code), and `aws-bedrock`, Amazon Bedrock's model invocation logs (see below). ChatGPT Enterprise is planned.

## The file

One JSON object. Keys must not repeat at any depth.

```json
{
  "vendor_log": {
    "format": "kizari-vendor-log/0.1",
    "log_id": "vl-claude-20261219T120000Z-1a2b3c4d",
    "source": "claude-enterprise",
    "api_version": "2026-10-21",
    "tenant": "tn_acme",
    "subject": {"email": "dana@acme.example"},
    "window": {"from": "2026-12-18T00:00:00Z", "to": "2026-12-19T00:00:00Z"},
    "imported_at": "2026-12-19T12:00:00Z",
    "imported_by": "user:...",
    "synthetic": false
  },
  "responses": [
    {"seq": 0, "method": "GET", "path": "/v1/compliance/apps/chats",
     "query": [["order_by", "updated_at"], ["updated_at.gte", "2026-12-18T00:00:00Z"], ["limit", "1000"]],
     "status": 200, "at": "2026-12-19T12:00:01Z", "body": "{\"data\": [...], \"has_more\": false}"}
  ]
}
```

| Field | Meaning |
| --- | --- |
| `vendor_log.log_id` | The log's id: 1 to 128 letters, digits, `.`, `_` or `-`. A case cites it as an exhibit id. |
| `vendor_log.source` | Which vendor API was read. |
| `vendor_log.api_version` | The API version sent with every request. |
| `vendor_log.subject.email` | The member whose conversations were read. |
| `vendor_log.window` | Messages created at or after `from` and before `to` are read. Times carry an offset. |
| `vendor_log.imported_at`, `imported_by` | When the read finished and who asked for it. |
| `vendor_log.synthetic` | True for fixtures and test data. |
| `responses` | Every request made for the log, in the order made (`seq` counts from 0), with the HTTP status and the answer's text exactly as received. Only GET requests. Requests never carry the key. |

| `vendor_log.scope` | The conversations that were asked for, and `whole_sessions`: the ids of the local sessions the importer agreed to keep whole although they reach outside the window (the vendor returns a session only whole). Every other session was checked against the window. |
| `vendor_log.discovery` | How the conversations were found. Hosted Kizari reads the vendor's lists to find a member's conversations by email, but those lists hold other members' chats, so they are never kept: `kept` is false, `requests` counts them, and `incomplete` says whether a list stopped before its end (`listing_incomplete` when true or not stated). |

Other header fields are kept and ignored by the reader.

Conversations are not stored a second time. `kizari.vendorlog.read_vendor_log` and `kizari vendor-log FILE` read them from the answers, so there is one copy of what the vendor said and anyone can redo the reading.

## How the answers are read (Claude Enterprise)

| Request path | Read as |
| --- | --- |
| `/v1/compliance/apps/chats` | The member's chats, when the list was kept (files made by hand). Hosted Kizari never keeps it. A last page that still says `has_more` is the gap `listing_incomplete`. |
| `/v1/compliance/apps/chats/{id}/messages` | One chat's messages, in the window. Pages are joined in request order; a message id seen twice is read once. |
| `/v1/compliance/apps/sessions/local` | When kept (never by hosted Kizari): the member's local sessions (Cowork, Claude Code, Claude in Chrome and the other apps). A last page with a `next_page` is `listing_incomplete`. |
| `/v1/compliance/apps/sessions/local/{id}/messages` | One session's messages, in the window, with its product surface. |

Each message keeps its role, time and blocks:

- `text`: the text. `added_as_context` is kept. An empty added note is the gap `app_note_withheld`; `thinking_redacted` is the gap `thinking_removed`.
- `tool_use`: the tool's name, the vendor's tool call id, the input exactly as the vendor gave it (JSON text), and `integration_name` and `mcp_server_url` when given. MCP tools in local sessions are named `mcp__<server>__<tool>`.
- `tool_result`: the tool call id it answers, the tool name, `is_error`, and its text items joined by line breaks.
- Any block with `truncated` set is the gap `truncated`.
- Files, generated files and artifacts are listed with their id, name and the vendor's MD5 where given. Their content is not imported (gap `file_not_imported`).

Other gaps: `deleted` (a chat or message deleted at the vendor), `content_unavailable` (the vendor's reason is kept), `session_truncated`, `pages_missing` (a conversation's last page said more exists), `request_failed` (any answer other than 200), `unreadable_answer` (not JSON, or a repeated key), `mismatched_answer` (an answer about another conversation than the one its path names; its messages are not read), `unknown_block`, and `not_listed` when a file has neither a kept list nor a `discovery` entry. Every log also carries `not_in_vendor_record`, naming what the vendor never returns.

## Amazon Bedrock invocation logs (`aws-bedrock`)

When model invocation logging is on, Bedrock writes a record of every call to its model runtime to the customer's S3 bucket: who called, which model, the request, the answer and the token counts. A log of source `aws-bedrock` keeps those files:

- The subject is the AWS account, `{"account": "111122223333"}`, not a member's email.
- `delivery` says how the files were read: `upload` when the customer gave them (`kizari aws bedrock FILES --tenant T --account A --from F --to T --out log.json`), `s3` when hosted Kizari read them from the bucket.
- Each entry of `responses` is one file: `FILE <name>` for an upload, `GET /<bucket>/<key>` for a read from S3. `body` is the file's text and `sha256` the digest of the bytes as received; a gzipped file also has `encoding: "gzip"`.
- Only records for the account inside the window are kept. A file with records out of scope is kept as its in-scope lines only, exactly as written and in order, with `scoped` counting the file's records and those left out (`other_account`, `outside_window`); the reader lists that as the gap `left_out_when_kept`, with the digest of the bytes received. This needs one record per line: a file in another form that mixes scopes is refused. A file holding anything other than model invocation records is refused, and so is a set of files with no call in scope. Nothing is written when a file is refused.

Each record (`schemaType` `ModelInvocationLog`) is read as one conversation of kind `model_invocation`, named by its `requestId`, with the model id, the caller's ARN, the time and `details` (operation, account, region, principal, input and output token counts). Its messages are the request's system prompt and messages and the model's answer, read from the Converse form and the Anthropic Messages form; Titan and Llama text prompts and answers are read as text. Tool calls and tool results are read like Claude Enterprise blocks, so tool calls are counted the same way.

Gaps: `left_out_when_kept`, `body_elsewhere` (a request or answer over Bedrock's size limit was written to a separate object this log does not hold), `stream_not_assembled` (a streamed answer's chunks are kept, not put together), `body_not_read` (a body in a form the reader does not know; it stays in the file), `no_answer`, `conflicting_copies` (two different records under one request id; the first read is shown), `other_account` and `outside_window` (records left out unread, counted), `unreadable_record`, `unreadable_answer` and `unknown_block` (images, documents, reasoning). `not_in_vendor_record` says that Bedrock logs only calls to the model runtime, only while logging is on, and that agent, knowledge base and flow calls are not in it.

Bedrock's record is what Bedrock received and answered. Whether the action the model asked for happened still needs an outcome export, for an AWS call the CloudTrail export described in `outcome-exports.md`.

## What a vendor log does not do

- No finding cites a vendor log yet, and a case bundle does not include one. That comes later, with the finding naming its source as a vendor record.
- A vendor log and a recorded run of the same action stay side by side as two sources. Where they disagree, both are shown; neither wins.
