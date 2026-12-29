import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { createServer, type IncomingMessage, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { afterEach, beforeEach, test } from "node:test";
import { type Envelope, PublicKey, verifyRun } from "../src/index.ts";
import { vercelRecorder } from "../src/integrations/vercel.ts";

type Call = { path: string; auth?: string; body: any };
let server: Server;
let base = "";
let calls: Call[] = [];
let answer: (path: string) => [number, unknown];
const VARS = ["KIZARI_INGEST_URL", "KIZARI_API_KEY", "VERCEL_ENV", "VERCEL_TARGET_ENV", "VERCEL_DEPLOYMENT_ID"];

async function read(req: IncomingMessage): Promise<any> {
  const parts: Buffer[] = [];
  for await (const p of req) parts.push(p as Buffer);
  return JSON.parse(Buffer.concat(parts).toString());
}

beforeEach(async () => {
  for (const v of VARS) delete process.env[v];
  calls = [];
  answer = () => [200, {}];
  server = createServer(async (req, res) => {
    calls.push({ path: req.url!, auth: req.headers.authorization, body: await read(req) });
    const [status, doc] = answer(req.url!);
    res.writeHead(status, { "Content-Type": "application/json" }).end(JSON.stringify(doc));
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});
afterEach(() => new Promise((r) => { server.closeAllConnections(); server.close(r); }));

function onVercel() {
  Object.assign(process.env, { KIZARI_INGEST_URL: base + "/", KIZARI_API_KEY: "kz_ing_x", VERCEL_ENV: "preview", VERCEL_DEPLOYMENT_ID: "dpl_1" });
}
const make = (asked: string[] = []) =>
  vercelRecorder({ agentId: "bot", maxRetries: 0, token: async (aud) => { asked.push(aud); return "a.b.c"; } });

test("the key is registered once, before the first events, and signs them", async () => {
  onVercel();
  const asked: string[] = [];
  const rec = make(asked);
  assert.equal(calls.length + asked.length, 0);
  assert.equal(await rec.run({}, () => "answer"), "answer");
  await rec.run({}, () => 1);
  assert.deepEqual(calls.map((c) => c.path), ["/v1/vercel/signing-keys", "/v1/events", "/v1/events"]);
  assert.deepEqual(asked, [base]);
  assert.ok(calls.every((c) => c.auth === "Bearer kz_ing_x"));
  const { token, public_key, proof } = calls[0].body;
  const key = PublicKey.fromText(public_key);
  assert.equal(token, "a.b.c");
  assert.ok(key.verify(Buffer.from("kizari-vercel-key/1\n" + createHash("sha256").update(token).digest("hex")), proof));
  const events: Envelope[] = calls[1].body.events;
  assert.ok(events.every((e) => e.key_id === key.keyId));
  const blobs = new Map(Object.entries(calls[1].body.blobs as Record<string, string>).map(([h, d]) => [h, Buffer.from(d, "base64")]));
  const start = JSON.parse(blobs.get(events[0].payload_hash)!.toString());
  assert.deepEqual([start.environment, start.instance, start.public_key], ["preview", "dpl_1", public_key]);
  assert.equal(JSON.stringify(calls).includes("PRIVATE"), false);
  assert.equal(verifyRun(events, { payloads: blobs, keys: [key] }).ok, true);
});

test("each recorder has its own key", async () => {
  onVercel();
  await make().run({}, () => 1);
  await make().run({}, () => 1);
  const keys = calls.filter((c) => c.path.endsWith("signing-keys")).map((c) => c.body.public_key);
  assert.equal(new Set(keys).size, 2);
});

test("a refused key sends no events, says why, and the next flush tries again", async () => {
  onVercel();
  const rec = make();
  answer = () => [403, { error: "other_project", message: "Vercel's token is for another project than this API key" }];
  const run = rec.startRun();
  run.end();
  await assert.rejects(rec.flush(), /HTTP 403\): Vercel's token is for another project/);
  assert.deepEqual(calls.map((c) => c.path), ["/v1/vercel/signing-keys"]);
  assert.equal(rec.isHealthy, false);
  answer = () => [200, {}];
  await rec.flush();
  assert.equal(calls.at(-1)!.body.events.length, 2);
});

test("a deployment without the variables is an error at the first write, not at module level", async () => {
  process.env.VERCEL_ENV = "production";
  const rec = make();
  rec.startRun().end();
  await assert.rejects(rec.flush(), /connect this project in Kizari/);
});

test("on a developer's machine nothing is sent and one warning says so", async (t) => {
  const warn = t.mock.method(console, "warn", () => undefined);
  const asked: string[] = [];
  const rec = make(asked);
  assert.equal(await rec.run({}, () => 1), 1);
  await rec.run({}, () => 1);
  assert.equal(warn.mock.callCount(), 1);
  assert.equal(calls.length + asked.length, 0);
});

test("the token is not asked for or sent when the address is not https", async () => {
  onVercel();
  process.env.KIZARI_INGEST_URL = "http://ingest.example";
  const asked: string[] = [];
  const rec = make(asked);
  rec.startRun().end();
  await assert.rejects(rec.flush(), /must be https/);
  assert.deepEqual(asked, []);
});
