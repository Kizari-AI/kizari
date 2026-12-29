# @kizari/recorder

The Kizari recorder for TypeScript. It records an AI agent's runs as signed,
hash-chained Kizari events (schema v0.1), the same format as the Python
package `kizari`. A run written here verifies offline with `kizari verify`
and goes into an evidence bundle with `kizari bundle`.

No runtime dependencies. The built package needs Node 20 or later. Running
the tests from source needs Node 22.18 or later.

```bash
npm install @kizari/recorder
```

## Record a run

The example below uses a made-up support agent. Replace the model call and
the tool with your own.

```ts
import { FileSink, LocalSigner, Recorder } from "@kizari/recorder";

const recorder = new Recorder({
  agentId: "support-agent",
  agentVersion: "2026.12.1",
  signer: LocalSigner.fromKeyFile("./agent.key"), // raw seed from `kizari keygen`, mode 0600
  sink: new FileSink("./kizari-runs"),            // <run_id>/events.jsonl + blobs/
});

await recorder.run({ trigger: "api", subject: "ticket-1001" }, async (run) => {
  run.snapshotConfig({ model: "example-model", tools: ["orders.lookup"] });
  const id = run.record("model.request", { provider: "example", model: "example-model", messages });
  run.record("model.response", { provider: "example", model: "example-model", response }, { parentId: id });
  await run.recordTool("orders.lookup", { order: "A-1001" }, () => lookupOrder("A-1001"));
  run.recordApproval({ action: "orders.refund", decision: "approved", approver: "reviewer-1" });
});
```

`run()` ends the run as `completed` or `error` and writes it before
returning. Then, with the Python package installed (`pip install kizari`):

```bash
kizari verify ./kizari-runs/<run_id> --key "$(cat agent.pub)"
```

## Signing

- `LocalSigner.fromKeyFile(path)` holds the key in the process. It refuses a
  key file that group or others can read.
- `SocketSigner.connect("/run/kizari/sign.sock")` asks the `kizari keyd`
  sidecar to sign, so the agent process never holds the key. Run keyd as a
  different OS user.
- Without a signer, runs are recorded unsigned; `kizari verify` then needs
  `--allow-unsigned`.

Signing and writing happen in `flush()`, off the agent's own call; each
event's hash excludes its signature, so the chain is built first.

## Redaction

```ts
new Recorder({ ..., redactor: new Redactor({ patterns: ["email", "card", "us_ssn", "phone"] }) });
```

Fields named like `password`, `api_key` or `authorization` are replaced by
`{"$redacted": "sha256:...", "rule": "field:password"}`; pattern matches in
strings become `[redacted:email:sha256:...]`. The hash is over the original
value, so a later disclosure can be checked with `checkDisclosure`. Same
markers as the Python recorder. `run.start` is not redacted.

## Sending runs to hosted Kizari (free plan)

Recording to files and verifying never need an account, and this package
never contacts Kizari unless you configure `HttpSink` or `vercelRecorder`
(below). With a free account
at https://app.kizari.us, a recorded run becomes a timeline your team can
open and review in the Kizari Workbench. Sign up, create an organisation,
make an API key under Settings, API keys, and register the agent's public
signing key under Settings, Signing keys. `HttpSink` then sends runs to the
ingest address `https://api.kizari.us` with that key.

### Agents deployed on Vercel

A Vercel function has no place to keep a signing key, so
`@kizari/recorder/vercel` needs none. Connect the project under Settings,
Integrations in the Kizari Workbench; that sets `KIZARI_INGEST_URL` and
`KIZARI_API_KEY` on it. Then, with `npm install @kizari/recorder @vercel/oidc`:

```ts
import { getVercelOidcToken } from "@vercel/oidc";
import { vercelRecorder } from "@kizari/recorder/vercel";

export const recorder = vercelRecorder({
  agentId: "support-agent",
  token: (audience) => getVercelOidcToken({ audience }),
});

export async function POST(req: Request) {
  return recorder.run({ trigger: "chat" }, async (run) => {
    // your agent
    return Response.json({ ok: true });
  });
}
```

Each running copy of the deployment makes an Ed25519 key in memory. Before its
first write it registers the public half with Kizari, using a token in which
Vercel names the project, deployment and environment. The private half is never
stored or sent. The signature shows that the events were signed with that
registered key and not changed since. The registration shows that whoever made
it held the project's API key and a token Vercel issued for the project. It is
not hardware or remote attestation: it does not prove where or by which code an
event was signed, and copied credentials could register another key. The key is
in the agent's own process, so code in that process can use it. `kizari keyd`
beside the agent keeps the key out of that process, though code that can reach
it can still ask it to sign.

On a developer's machine without either variable nothing is recorded, and one
warning says so. The function must run on the Node.js runtime, with Vercel's
OIDC tokens on for the project.

## Recording agent frameworks

Six integrations record what a framework's tools did without changing the
agent's code paths. Each one imports nothing from the framework, so the
package still has no runtime dependencies. Each records inside
`recorder.run()` and never allows, denies or rewrites a call.

**MCP clients** (`@kizari/recorder/mcp`). Wrap the client; every `callTool`
becomes tool.call and tool.result with the server's name and version. A
result the server marks `isError` is kept and named in `error`.

```ts
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { recordMcp } from "@kizari/recorder/mcp";

const client = recordMcp(new Client({ name: "support-agent", version: "1.0.0" }));
await client.connect(transport);
await recorder.run({ trigger: "ticket 4411" }, () =>
  client.callTool({ name: "lookup_order", arguments: { order_id: "A1042" } }));
```

`recordMcp(client, { failClosed: true })` refuses every tool on that client
while capture is down; the recorder's `failClosedTools` also apply.

**OpenAI Agents SDK** (`@kizari/recorder/openai-agents`). A trace processor
turns function, response, generation, handoff and guardrail spans into
events. Record approvals with `approve()` and `reject()`, which call the
`RunState` methods for you.

```ts
import { addTraceProcessor, Runner } from "@openai/agents";
import { approve, KizariTracingProcessor } from "@kizari/recorder/openai-agents";

addTraceProcessor(new KizariTracingProcessor());
const runner = new Runner({ traceIncludeSensitiveData: true });
await recorder.run({ trigger: "ticket 4411" }, async () => {
  let result = await runner.run(agent, "Close account ACC-1");
  if (result.interruptions.length) {
    approve(result.state, result.interruptions[0], { approver: "human:ops@example.com" });
    result = await runner.run(agent, result.state);
  }
});
```

**Claude Agent SDK** (`@kizari/recorder/claude-agent-sdk`). Hooks record tool
calls; a wrapper around your `canUseTool` callback records each permission
decision.

```ts
import { query } from "@anthropic-ai/claude-agent-sdk";
import { KizariHooks } from "@kizari/recorder/claude-agent-sdk";

const kz = new KizariHooks();
await recorder.run({ trigger: "ticket 4411" }, async () => {
  for await (const message of query({
    prompt: "Close account ACC-1",
    options: { hooks: kz.hooks(), canUseTool: kz.permissions(myPolicy, { approver: "policy:refunds" }) },
  })) { /* ... */ }
});
```

**Vercel AI SDK, v7** (`@kizari/recorder/ai-sdk`). Callbacks record model
calls and tool executions; a wrapper around your `toolApproval` configuration
records what the policy decided, and `respond()` records a person's answer
to a tool-approval-request.

```ts
import { generateText } from "ai";
import { KizariAiSdk } from "@kizari/recorder/ai-sdk";

const kz = new KizariAiSdk();
await recorder.run({ trigger: "ticket 4411" }, async () => {
  const result = await generateText({
    model, tools, prompt: "Refund order B2210",
    ...kz.callbacks(),  // or kz.callbacks({ onToolExecutionEnd: yours }) to keep your own
    toolApproval: kz.toolApproval({ refund: "user-approval" }, { approver: "policy:refunds" }),
  });
  for (const part of result.content) {
    if (part.type === "tool-approval-request") {
      const answer = kz.respond(part, { approved: true, approver: "human:ops@example.com" });
      // send `answer` back in a tool message on the next generateText call
    }
  }
});
```

**LangGraph** (`@kizari/recorder/langgraph`). A LangChain callback handler
records model calls and tool runs with their graph position. `askApproval()`
pauses the graph with LangGraph's `interrupt` and records the request;
`respond()` records the person's decision and returns the value to resume
with.

```ts
import { Command, interrupt } from "@langchain/langgraph";
import { KizariLangGraph } from "@kizari/recorder/langgraph";

const kz = new KizariLangGraph();
const approvalGate = (state) => {  // a node in your graph
  // ToolNode runs every call on the message, so ask about every one before routing there.
  const answers = state.messages.at(-1).tool_calls.map((call) =>
    kz.askApproval(interrupt, call.name, { input: call.args }, { requestId: call.id }));
  return new Command({ goto: answers.every((a) => a.approved) ? "tools" : "refused" });
};

await recorder.run({ trigger: "ticket 4411" }, async () => {
  const config = { configurable: { thread_id: "4411" }, callbacks: [kz.handler()] };
  let result = await graph.invoke({ messages: [["user", "Refund order B2210"]] }, config);
  while (result.__interrupt__?.length) {
    const item = result.__interrupt__[0];
    const approved = await askOperator(item.value);  // your own review step; resolves to true or false
    const answer = kz.respond(item, { approved, approver: "human:ops@example.com" });
    result = await graph.invoke(new Command({ resume: { [item.id]: answer } }), config);
  }
});
```

The gate asks one question per tool call and sends the message to the tools
only when every call is approved. A gate that asks about the first call only
would let the others run unreviewed.

**OpenTelemetry GenAI spans** (`@kizari/recorder/otel`). For any library that
already emits spans in the OpenTelemetry GenAI semantic conventions. A span
processor records model, tool, retrieval and memory spans as they end, by the
same mapping as `kizari import otel`. Other spans are left alone.

```ts
import { NodeTracerProvider } from "@opentelemetry/sdk-trace-node";
import { KizariSpanProcessor } from "@kizari/recorder/otel";

// directly on the provider, next to your exporter's processor
const provider = new NodeTracerProvider({ spanProcessors: [new KizariSpanProcessor({ recorder })] });
provider.register();

await recorder.run({ trigger: "ticket 4411" }, () => agent.handle(ticket));
```

Limits to know:

- These events are the agent runtime's own account: what it attempted, what
  its tools returned and what the approval callback decided. They are not
  independent evidence that the action happened; that comes from an export
  of the system of record (`kizari reconcile` in the Python package).
- `approver` must say who decides. A policy callback is `policy:<name>`; use
  `human:<id>` only when a person actually answered.
- The OpenAI Agents SDK leaves a function span's input and output empty when
  `traceIncludeSensitiveData` is off. Such a call is recorded as tool.call
  alone (`span_output: "none"`), because an empty output cannot be told apart
  from a tool that returned an empty string. A call rejected at approval is
  marked `executed: false` and `rejected: true`.
- Tool arguments that arrive as JSON text are parsed without changing a
  number: an integer beyond 2^53 is kept as a BigInt with the same digits, and
  a number the recorder would write differently (`0.10000000000000001`,
  `1e400`) is kept as `{"$number": "<original text>"}`. The structure stays,
  so redaction still applies to every field. Only the SDK's exact rejection marker counts as a
  rejection; a tool's own error never does.
- `recordMcp` with `{ run }` keeps that run's recorder rules after the run
  ends: a fail-closed call on an ended run is refused, because it could not be
  recorded.
- Outside `recorder.run()`, the trace processor records nothing unless you
  pass `{ recorder }`; then each `Runner.run` call gets a run of its own. A
  resumed run continues its trace, so keep a paused run and its resume inside
  one `recorder.run()`.
- Claude Agent SDK hooks run from the SDK's message loop. If `query()` starts
  outside `recorder.run()`, pass `new KizariHooks({ run })`. These hooks are
  tested with the SDK's documented hook inputs and its types, not yet with a
  live Claude Code process.
- Vercel AI SDK tool arguments are what `execute()` received, after the SDK
  parsed and validated the model's text; the callbacks never see the model's
  raw argument text. A call the policy sends to a person is recorded as an
  approval.request with `escalated_by` and no approver; the decision comes from
  `respond()`. The SDK asks the policy again when it resumes with an approval
  given through `respond()`; that re-check is recognised by the approval in
  the messages the SDK passes and is not recorded. Every other escalation is,
  including a retry after a rejection. An approval part built by hand instead
  of through `respond()` is not recognised, so its re-check is recorded as a
  new request. Inputs are compared as the recorder
  stores them (an undefined property counts as absent); an input that cannot
  be encoded exactly matches nothing. `respond()` links its decision to the waiting request with the
  same toolCallId, tool and input. When none or more than one could match, it
  records the request it was given as a separate event; with more than one,
  both carry `association: "ambiguous"` and the candidates are listed.
- Vercel AI SDK `tool.call` events carry `generation_id` (the SDK's callId for
  one generateText or streamText call, which can span several model steps) and
  `model_response_event`, the recorded model.response that asked for the call.
  A call approved and resumed in a later generation still links to the
  response that asked for it. The field is absent when no response was
  recorded, and `model_response_candidates` lists them when several match.
- LangGraph runs a node again from its first line when the graph resumes after
  an interrupt. A tool that already ran in that node runs again, and each
  execution is recorded as its own tool.call and tool.result. A tool that
  pauses at an interrupt gets a tool.result with `interrupted: true` and no
  result or error.
- LangGraph approvals are matched by LangGraph's interrupt id, so the same
  question asked again later is a new request. `respond()` records a decision
  for any interrupt. When the request is not in this run, the decision carries
  a request built from the interrupt itself (`source: langgraph.respond`);
  when a recorded request with that id has a different value, both are flagged
  `association: "mismatch"`. A graph resumed without `respond()` leaves the
  request with no decision.
- LangChain messages carry the provider's raw copy of tool arguments as JSON
  text. The LangGraph handler parses that text before recording, so field
  redaction covers it like the parsed tool_calls. LangChain also turns an
  object a tool returns into JSON text; that text is parsed in the tool.result
  (marked `result_from_json_text: true`) and in message history, so redaction
  covers it too. Only the recorded copy changes. A ToolMessage with status
  "error" and plain text is recorded with that text in `error`; structured
  error content goes whole into `error_content` and `error` is a fixed
  description, so no field is copied past the redactor.
- LangChain passes a tool's input to callbacks as text. Text that opens a JSON
  object or array is parsed and the event is marked `args_from_json_text:
  true`; any other text, such as "true" or "1e400", stays text. A LangGraph tool.call names its `model_response_event` only
  among responses recorded for the same graph thread.
- The LangGraph handler asks LangChain to await it. LangChain otherwise runs
  callbacks later on a queue shared by the whole process, where the current
  run can belong to another invocation. Use `kz.handler()` as returned; do not
  copy its methods into a handler of your own without `awaitHandlers: true`.
- Capture problems are reported as `KizariWarning` process warnings and never
  thrown into the agent, except a fail-closed refusal.
- The OpenTelemetry processor records only what a span says. Message content
  is opt in for most instrumentations: a model span without messages, a tool
  span without arguments and a tool span that ended without a result attribute
  are recorded with `content_captured: false`. A span the sampler dropped is
  never seen, and attribute limits on the tracer provider can shorten values
  first. A span marked as failed is recorded as an error even when it carries
  no message, also on retrieval and memory events, so a failed search or a
  failed memory write never reads as one that worked. The request and the
  response of a model call each say for themselves whether their content was
  captured.
- The OpenTelemetry processor reads the current run when a span ends, so give
  it to the tracer provider itself, never behind a batching exporter. Outside
  any run, and only when a `recorder` is given, a trace that has agent events
  gets a run of its own, from its first such span until its local root span
  ends (`runPerTrace: false` turns this off); with several local roots in one
  trace the run ends with the last, and a span that ends after that is not
  recorded. run.start and run.end are not redacted, so such a run puts no span
  text there: each root span's name and status message go into an
  `x.otel.root` event, which is redacted like any other, and run.end only says
  whether a root failed. `forceFlush()` and `shutdown()` wait for the
  recorders the processor wrote to and reject when a write failed; they never
  shut a recorder down. Events are written at span end, so a tool span that
  contains other spans comes after them; `otel.span_id` and
  `otel.parent_span_id` keep the nesting.
- OpenTelemetry carries messages, tool arguments and results as JSON text. The
  processor parses object and array text wherever it sits, also inside a
  message, in model parameters and in error text, so field redaction applies
  to it. Where the schema wants text (a retrieval query, a memory key, a
  document's content, an error), structured JSON goes whole under
  `<field>_structured` and the text field is left empty or holds a fixed
  description. Use one source per call: when
  another integration above already records the same tools or models, the same
  call would be recorded twice (`models: false` turns the model events off).

## Compatibility with the Python package

The Python package's `tests/test_js_compat.py` runs this package from Node
and checks, byte for byte, that canonical JSON, envelopes, hash chains and
Ed25519 signatures are identical to the Python recorder's, that the runs pass
`kizari verify`, and that `SocketSigner` works with `kizari keyd`.

One difference that cannot affect verification: payload floats are written
the JavaScript way (`3` for 3.0, `1e-7` for 1e-07). Payloads are hashed as the
stored bytes, so this changes nothing about the chain.

Not in this version: wrappers for the OpenAI and Anthropic JavaScript SDKs,
gateway mode, and a background flush timer (call `flush()` or use `run()`).

## Develop

```bash
npm test            # node --test on the sources, Node 22.18+
npm run typecheck   # needs `npm install` for typescript and @types/node
npm run build       # removes dist/, then compiles src/ into it
npm run test:integrations   # after `npm ci` in test-integrations/: the real MCP and OpenAI Agents SDKs
```

## Licence

Apache 2.0, see `LICENSE`. The Kizari name and logo are not covered by the
licence.
