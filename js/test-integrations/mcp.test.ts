import { test } from "node:test";
import assert from "node:assert/strict";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { z } from "zod";
import { RecorderUnavailable } from "../src/index.ts";
import { type McpClientLike, recordMcp } from "../src/integrations/mcp.ts";
import { events, makeRecorder, ofType } from "./helpers.ts";

async function connected() {
  const server = new McpServer({ name: "shop-tools", version: "2.1.0" });
  server.registerTool("refund_order", { inputSchema: { order_id: z.string(), amount: z.string() } }, async ({ order_id, amount }) => {
    if (order_id === "LOCKED") return { content: [{ type: "text", text: "order is locked" }], isError: true };
    return { content: [{ type: "text", text: `refunded ${amount} on ${order_id}` }] };
  });
  const [a, b] = InMemoryTransport.createLinkedPair();
  await server.connect(a);
  const client = new Client({ name: "support-agent", version: "1.0.0" });
  await client.connect(b);
  return client;
}

test("callTool inside a run records tool.call then tool.result with the server identity", async () => {
  const { recorder, sink } = makeRecorder();
  const client = recordMcp(await connected());
  await recorder.run({ trigger: "ticket 4411" }, async () => {
    const r = await client.callTool({ name: "refund_order", arguments: { order_id: "B2210", amount: "800.00" } });
    assert.equal((r.content as any)[0].text, "refunded 800.00 on B2210");
  });
  const evs = events(sink);
  const [call] = ofType(evs, "tool.call");
  const [result] = ofType(evs, "tool.result");
  assert.deepEqual(call.payload, {
    tool: "refund_order", args: { order_id: "B2210", amount: "800.00" }, source: "mcp",
    mcp: { server: "shop-tools", server_version: "2.1.0" },
  });
  assert.equal(result.parent_id, call.event_id);
  assert.equal(result.payload.call_id, call.event_id);
  assert.equal(result.actor, "tool:refund_order");
  assert.equal(result.payload.error, null);
  assert.equal(result.payload.result.content[0].text, "refunded 800.00 on B2210");
  assert.equal(typeof result.payload.latency_ms, "number");
});

test("an isError result is kept in full and named in error", async () => {
  const { recorder, sink } = makeRecorder();
  const client = recordMcp(await connected(), { server: "shop" });
  await recorder.run({}, () => client.callTool({ name: "refund_order", arguments: { order_id: "LOCKED", amount: "1" } }));
  const [result] = ofType(events(sink), "tool.result");
  assert.equal(result.payload.error, "MCP server returned isError");
  assert.equal(result.payload.result.isError, true);
  assert.deepEqual(result.payload.mcp, { server: "shop", server_reported_name: "shop-tools", server_version: "2.1.0" });
});

test("a thrown error is recorded and rethrown", async () => {
  const { recorder, sink } = makeRecorder();
  const client = recordMcp<McpClientLike>({ callTool: async () => { throw new TypeError("socket closed"); } });
  await assert.rejects(recorder.run({}, () => client.callTool({ name: "refund_order", arguments: {} })), /socket closed/);
  const [result] = ofType(events(sink), "tool.result");
  assert.equal(result.payload.error, "TypeError: socket closed");
  assert.equal(result.payload.result, null);
});

test("outside a run nothing is recorded and other methods pass through", async () => {
  const { sink } = makeRecorder();
  const raw = await connected();
  const client = recordMcp(raw);
  const r = await client.callTool({ name: "refund_order", arguments: { order_id: "A1", amount: "5" } });
  assert.equal((r.content as any)[0].text, "refunded 5 on A1");
  assert.equal(sink.runs.size, 0);
  const tools = await client.listTools();
  assert.equal(tools.tools[0].name, "refund_order");
  assert.equal(client.getServerVersion()?.name, "shop-tools");
});

test("a pinned run is used even from another async context", async () => {
  const { recorder, sink } = makeRecorder();
  const run = recorder.startRun({});
  const client = recordMcp(await connected(), { run });
  await client.callTool({ name: "refund_order", arguments: { order_id: "A1", amount: "5" } });
  run.end();
  await recorder.flush();
  assert.equal(ofType(events(sink, run.runId), "tool.call").length, 1);
});

test("failClosed refuses calls while the run's own recorder is unhealthy", async () => {
  const { recorder } = makeRecorder({ sink: { write() { throw new Error("disk full"); } } });
  const r = recorder.startRun({});
  await assert.rejects(recorder.flush());
  assert.equal(recorder.isHealthy, false);
  let called = 0;
  const inner: McpClientLike = { callTool: async () => { called += 1; return { content: [] }; } };
  const client = recordMcp(inner, { run: r, failClosed: true });
  await assert.rejects(client.callTool({ name: "refund_order", arguments: {} }), RecorderUnavailable);
  // The recorder's own failClosedTools apply without failClosed on the client.
  const { recorder: rec2 } = makeRecorder({ sink: { write() { throw new Error("disk full"); } }, failClosedTools: ["refund_order"] });
  const r2 = rec2.startRun({});
  await assert.rejects(rec2.flush());
  await assert.rejects(recordMcp(inner, { run: r2 }).callTool({ name: "refund_order", arguments: {} }), RecorderUnavailable);
  // Another tool on the same unhealthy recorder still runs (fail-open).
  await recordMcp(inner, { run: r2 }).callTool({ name: "lookup", arguments: {} });
  assert.equal(called, 1);
});

test("health comes from the pinned run's recorder, not from the recorder option", async () => {
  const { recorder: healthy } = makeRecorder();
  const { recorder: broken } = makeRecorder({ sink: { write() { throw new Error("down"); } } });
  const pinned = broken.startRun({});
  await assert.rejects(broken.flush());
  const client = recordMcp<McpClientLike>({ callTool: async () => ({ content: [] }) }, { run: pinned, recorder: healthy, failClosed: true });
  await assert.rejects(client.callTool({ name: "x", arguments: {} }), RecorderUnavailable);
});

test("rewrapping returns one proxy: nothing is recorded twice and options only tighten", async () => {
  const { recorder, sink } = makeRecorder();
  const inner: McpClientLike = { callTool: async () => ({ content: [] }) };
  const once = recordMcp(inner, { server: "shop" });
  assert.equal(recordMcp(once), once);
  assert.equal(recordMcp(once, { server: "shop" }), once);
  const strict = recordMcp(once, { failClosed: true });
  assert.notEqual(strict, once);
  assert.equal(recordMcp(strict, { failClosed: false }), strict, "failClosed cannot be turned off by rewrapping");
  assert.throws(() => recordMcp(once, { server: "other" }), /already recorded as server/);
  const run = recorder.startRun({});
  const pinned = recordMcp(once, { run });
  assert.throws(() => recordMcp(pinned, { run: recorder.startRun({}) }), /another run/);
  await recorder.run({}, () => recordMcp(recordMcp(once)).callTool({ name: "x", arguments: {} }));
  const runs = [...sink.runs.values()].filter((evs) => evs.some((e) => e.type === "tool.call"));
  assert.equal(runs.length, 1);
  assert.equal(runs[0].filter((e) => e.type === "tool.call").length, 1);
});

test("an object without callTool is refused", () => {
  assert.throws(() => recordMcp({} as any), TypeError);
});

test("a pinned run that has ended keeps its recorder's fail-closed rules (review of b049a71)", async () => {
  const down = () => makeRecorder({ sink: { write() { throw new Error("down"); } }, failClosedTools: ["refund_order"] });
  let called = 0;
  const inner: McpClientLike = { callTool: async () => { called += 1; return { content: [] }; } };

  const { recorder: r1 } = down();
  const p1 = r1.startRun({});
  await assert.rejects(r1.flush());
  const strict = recordMcp(inner, { run: p1, failClosed: true });
  await assert.rejects(strict.callTool({ name: "lookup", arguments: {} }), RecorderUnavailable);
  p1.end();
  await assert.rejects(strict.callTool({ name: "lookup", arguments: {} }), RecorderUnavailable);
  // failClosedTools, after the end
  await assert.rejects(recordMcp(inner, { run: p1 }).callTool({ name: "refund_order", arguments: {} }), RecorderUnavailable);
  assert.equal(called, 0);

  // Healthy recorder, ended pinned run: strict calls are refused (they could not be recorded) ...
  const { recorder: r2, sink: s2 } = makeRecorder({ failClosedTools: ["refund_order"] });
  const p2 = r2.startRun({});
  p2.end();
  await assert.rejects(recordMcp(inner, { run: p2, failClosed: true }).callTool({ name: "lookup", arguments: {} }), /has ended/);
  await assert.rejects(recordMcp(inner, { run: p2 }).callTool({ name: "refund_order", arguments: {} }), /has ended/);
  // ... and an ordinary tool stays fail-open and runs, unrecorded.
  await recordMcp(inner, { run: p2 }).callTool({ name: "lookup", arguments: {} });
  assert.equal(called, 1);
  await r2.flush();
  assert.equal([...s2.runs.values()].flat().filter((e) => e.type === "tool.call").length, 0);
});
