import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, writeFileSync, chmodSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  canonicalJson, compareCodePoints, currentRun, FileSink, genesisHash, HttpSink, LocalSigner, MemorySink, newUlid,
  PublicKey, Recorder, RecorderUnavailable, Redactor, checkDisclosure, toJsonable, verifyRun, type Sink,
} from "../src/index.ts";

const SEED = Buffer.alloc(32, 7);

test("canonical JSON sorts keys by code point and rejects NaN", () => {
  assert.equal(canonicalJson({ "\u{1F600}": 1, "￿": 2, b: [1, "x"], a: null }), '{"a":null,"b":[1,"x"],"￿":2,"\u{1F600}":1}');
  assert.ok(compareCodePoints("￿", "\u{1F600}") < 0);
  assert.throws(() => canonicalJson({ x: NaN }));
  assert.throws(() => canonicalJson({ x: undefined }));
  assert.equal(canonicalJson("a\u0000\n "), '"a\\u0000\\n "');
});

test("ULIDs are 26 Crockford characters and sort by time", () => {
  const a = newUlid(1_000, Buffer.alloc(10, 255));
  const b = newUlid(1_001, Buffer.alloc(10, 0));
  assert.match(a, /^[0-9A-HJKMNP-TV-Z]{26}$/);
  assert.ok(a < b);
});

test("keys round trip and signatures verify only for the right bytes", () => {
  const s = LocalSigner.fromSeed(SEED);
  const pk = PublicKey.fromText(s.publicKey.toText());
  assert.equal(pk.keyId, s.keyId);
  assert.match(s.keyId, /^sha256:[0-9a-f]{16}$/);
  const sig = s.sign(Buffer.from("hello"));
  assert.ok(pk.verify(Buffer.from("hello"), sig));
  assert.ok(!pk.verify(Buffer.from("hellO"), sig));
  assert.ok(!pk.verify(Buffer.from("hello"), "ed25519:AAAA"));
});

test("a key file readable by others is refused", () => {
  const d = mkdtempSync(join(tmpdir(), "kz-"));
  const p = join(d, "agent.key");
  writeFileSync(p, SEED);
  chmodSync(p, 0o644);
  assert.throws(() => LocalSigner.fromKeyFile(p), /must not be readable/);
  chmodSync(p, 0o600);
  assert.equal(LocalSigner.fromKeyFile(p).keyId, LocalSigner.fromSeed(SEED).keyId);
});

test("toJsonable keeps what JSON can hold and marks the rest", () => {
  const cyc: any = { a: 1 };
  cyc.self = cyc;
  assert.deepEqual(toJsonable({
    d: new Date(0), b: new Uint8Array([1, 2]), n: NaN, i: -Infinity, big: 10n ** 20n, u: undefined,
    s: new Set([1]), m: new Map([[1, "x"]]), e: new TypeError("boom"), cyc,
  }), {
    d: "1970-01-01T00:00:00.000Z", b: { $bytes: "AQI=" }, n: { $float: "nan" }, i: { $float: "-inf" },
    big: 10n ** 20n, s: [1], m: { "1": "x" }, e: { $error: "TypeError", message: "boom" },
    cyc: { a: 1, self: { $truncated: "cycle" } },
  });
});

test("a recorded run verifies, signed, with its payloads", async () => {
  const sink = new MemorySink();
  const signer = LocalSigner.fromSeed(SEED);
  const rec = new Recorder({ agentId: "a", signer, sink });
  let inside: unknown;
  await rec.run({ trigger: "t" }, async (run) => {
    inside = currentRun();
    run.snapshotConfig({ model: "m" });
    await run.recordTool("lookup", { id: 1 }, async () => 42);
    run.recordRetrieval("q", [{ id: "doc-1" }]);
    run.recordMemory("read", "k", "v");
  });
  const [events] = [...sink.runs.values()];
  assert.ok(inside, "currentRun() works inside run()");
  assert.equal(events[0].prev_hash, genesisHash(events[0].run_id));
  assert.deepEqual(events.map((e) => e.type), [
    "run.start", "config.snapshot", "tool.call", "tool.result", "retrieval.result", "memory.read", "run.end",
  ]);
  const res = verifyRun(events, { keys: [signer.publicKey], payloads: sink.blobs });
  assert.ok(res.ok && res.signed, JSON.stringify(res.issues));
  const start = JSON.parse(Buffer.from(sink.blobs.get(events[0].payload_hash)!).toString());
  assert.equal(start.public_key, signer.publicKey.toText());
  const result = events[3];
  assert.equal(result.parent_id, events[2].event_id);
  assert.equal(result.actor, "tool:lookup");
});

test("a throwing run ends in error and is still written", async () => {
  const sink = new MemorySink();
  const rec = new Recorder({ agentId: "a", sink });
  await assert.rejects(rec.run({}, () => { throw new Error("nope"); }), /nope/);
  const [events] = [...sink.runs.values()];
  const end = JSON.parse(Buffer.from(sink.blobs.get(events.at(-1)!.payload_hash)!).toString());
  assert.deepEqual(end, { error: "Error: nope", outcome: "error" });
  const res = verifyRun(events, { requireSignatures: false });
  assert.ok(res.ok);
});

test("tampering is caught", async () => {
  const sink = new MemorySink();
  const signer = LocalSigner.fromSeed(SEED);
  const rec = new Recorder({ agentId: "a", signer, sink });
  await rec.run({}, (run) => { run.record("model.request", { provider: "p", model: "m", messages: [] }); });
  const [events] = [...sink.runs.values()];
  const edited = events.map((e) => ({ ...e }));
  edited[1].actor = "agent:someone-else";
  const codes = verifyRun(edited, { keys: [signer.publicKey] }).issues.map((i) => i.code);
  assert.ok(codes.includes("bad_signature") && codes.includes("chain_broken"), codes.join());
  const dropped = events.filter((_, i) => i !== 1);
  assert.ok(verifyRun(dropped, { keys: [signer.publicKey] }).issues.some((i) => i.code === "seq_mismatch"));
});

test("a failing sink keeps the events, and fail-closed tools refuse while unhealthy", async () => {
  let fail = true;
  const inner = new MemorySink();
  const sink: Sink = { write: (e, b) => { if (fail) throw new Error("down"); inner.write(e, b); } };
  const rec = new Recorder({ agentId: "a", sink, maxRetries: 0, failClosedTools: ["refund"] });
  const run = rec.startRun();
  run.end();
  await assert.rejects(rec.flush(), /could not write 2 events/);
  assert.equal(rec.isHealthy, false);
  const r2 = rec.startRun();
  await assert.rejects(r2.recordTool("refund", {}, () => 1), RecorderUnavailable);
  fail = false;
  r2.end();
  await rec.flush();
  assert.equal(inner.runs.size, 2);
  for (const evs of inner.runs.values()) assert.ok(verifyRun(evs, { requireSignatures: false }).ok);
});

test("payloads that cannot be encoded are noted, not thrown", async () => {
  const sink = new MemorySink();
  const rec = new Recorder({ agentId: "a", sink, redactor: new Redactor({ hooks: [() => ({ bad: NaN })] }) });
  const run = rec.startRun();
  assert.ok(run.record("x.test", { fine: true }));
  run.end();
  await rec.flush();
  assert.equal(rec.stats.encodeFailures, 1);
});

test("redaction keeps a hash that proves the original", () => {
  const r = new Redactor({ patterns: ["email", "us_ssn"] });
  const out = r.apply("tool.call", { Password: "pw", note: "mail a@b.co, ssn 123-45-6789", keep: 1 }) as any;
  assert.ok(checkDisclosure(out.Password, "pw"));
  assert.equal(out.keep, 1);
  const tokens = out.note.match(/\[redacted:[a-z_]+:sha256:[0-9a-f]{64}\]/g);
  assert.equal(tokens.length, 2);
  assert.ok(checkDisclosure(tokens[0], "a@b.co"));
  assert.ok(checkDisclosure(tokens[1], "123-45-6789"));
});

test("FileSink writes the layout kizari verify reads", async () => {
  const d = mkdtempSync(join(tmpdir(), "kz-"));
  const signer = LocalSigner.fromSeed(SEED);
  const rec = new Recorder({ agentId: "a", signer, sink: new FileSink(d), batchSize: 2 });
  const run = rec.startRun();
  for (let i = 0; i < 5; i++) run.record("x.step", { i });
  run.end();
  await rec.flush();
  const lines = readFileSync(join(d, run.runId, "events.jsonl"), "utf8").trim().split("\n").map((l) => JSON.parse(l));
  assert.equal(lines.length, 7);
  const blob = (h: string) => readFileSync(join(d, run.runId, "blobs", h.slice(7)));
  assert.ok(verifyRun(lines, { keys: [signer.publicKey], payloads: blob }).ok);
});

test("HttpSink reads the key and address from the environment", () => {
  const saved = { url: process.env.KIZARI_INGEST_URL, key: process.env.KIZARI_API_KEY };
  try {
    delete process.env.KIZARI_INGEST_URL;
    delete process.env.KIZARI_API_KEY;
    assert.throws(() => new HttpSink(), /KIZARI_INGEST_URL/);
    process.env.KIZARI_INGEST_URL = "https://ingest.example/";
    assert.throws(() => new HttpSink(), /KIZARI_API_KEY/);
    process.env.KIZARI_API_KEY = "kz_ing_test";
    assert.equal(new HttpSink().url, "https://ingest.example/v1/events");
  } finally {
    if (saved.url === undefined) delete process.env.KIZARI_INGEST_URL; else process.env.KIZARI_INGEST_URL = saved.url;
    if (saved.key === undefined) delete process.env.KIZARI_API_KEY; else process.env.KIZARI_API_KEY = saved.key;
  }
});

// ------------------------------------------------------------ identity (environment, instance, groups)
import { suffixHint } from "../src/identity.ts";

test("environment, instance and groups go on run.start only when given", async () => {
  const sink = new MemorySink();
  const plain = new Recorder({ agentId: "refund-bot", sink, clock: () => "2026-12-21T00:00:00.000Z" });
  const p = plain.startRun({ trigger: "t" });
  p.end("completed");
  await plain.flush();
  const plainStart = JSON.parse(new TextDecoder().decode(sink.blobs.get([...sink.runs.values()][0][0].payload_hash)!));
  assert.equal("environment" in plainStart || "instance" in plainStart || "groups" in plainStart, false);

  const sink2 = new MemorySink();
  const r = new Recorder({ agentId: "refund-bot", sink: sink2, environment: "production",
    instance: "pod-7", groups: ["Refunds", "refunds", "eu"] });
  const run = r.startRun({ instance: "session-42" });
  run.end("completed");
  await r.flush();
  const start = JSON.parse(new TextDecoder().decode(sink2.blobs.get([...sink2.runs.values()][0][0].payload_hash)!));
  assert.equal(start.environment, "production");
  assert.equal(start.instance, "session-42");
  assert.deepEqual(start.groups, ["refunds", "eu"]);
});

test("a bad group or environment is refused when the recorder is made", () => {
  assert.throws(() => new Recorder({ agentId: "a", groups: ["has space"] }), /group/);
  assert.throws(() => new Recorder({ agentId: "a", environment: "-x" }), /environment/);
  assert.throws(() => new Recorder({ agentId: "a", environment: "production\n" }), /environment/);
  assert.throws(() => new Recorder({ agentId: "a", instance: "pod-1\n" }), /instance/);
  assert.throws(() => new Recorder({ agentId: "a", groups: ["refunds\n"] }), /group/);
  assert.throws(() => new Recorder({ agentId: "a", groups: Array.from({ length: 11 }, (_, i) => `g${i}`) }), /at most/);
});

test("ids that end in a session or customer part are spotted", () => {
  assert.equal(suffixHint("acme-synthetic-issue-0c8a88312389"), "0c8a88312389");
  assert.equal(suffixHint("bot-123e4567-e89b-12d3-a456-426614174000"), "123e4567-e89b-12d3-a456-426614174000");
  assert.equal(suffixHint("refund-bot"), null);
  assert.equal(suffixHint("support-agent-v2"), null);
  assert.equal(suffixHint("deadbeefcafe"), null);
});
