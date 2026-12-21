import { test } from "node:test";
import assert from "node:assert/strict";
import {
  CustomerError, customerKey, LocalSigner, MemorySink, Recorder, verifyRun, withCustomer,
} from "../src/index.ts";

const SALT = "kizari-test-salt-0001";
// Shared with the Python package's test (tests/test_customers.py there).
const VECTORS: Record<string, string> = {
  u_991: "h1:a22e7629a214ec07d63d4f366f1ab347bc6e2091b0088842292deb6a6485227f",
  "acct_acmé": "h1:9bf090afa44bbf03f564983d6fa968c6859cf2004895d76ec622179c8cc13e3d",
};
const signer = LocalSigner.fromSeed(Buffer.alloc(32, 7));

function starts(sink: MemorySink): Record<string, unknown>[] {
  const out: Record<string, unknown>[] = [];
  for (const evs of sink.runs.values()) {
    for (const e of evs) {
      if (e.type === "run.start") out.push(JSON.parse(Buffer.from(sink.blobs.get(e.payload_hash)!).toString("utf8")));
    }
  }
  return out;
}

function make(opts: { customerSalt?: string } = {}) {
  const sink = new MemorySink();
  return { sink, rec: new Recorder({ agentId: "support-bot", sink, signer, ...opts }) };
}

test("a run without a customer has no customer key", async () => {
  delete process.env.KIZARI_CUSTOMER_SALT;
  const { sink, rec } = make();
  await rec.run({ trigger: "chat" }, () => undefined);
  assert.equal("customer" in starts(sink)[0], false);
});

test("B2C and B2B labels are recorded as given and sealed in the chain", async () => {
  delete process.env.KIZARI_CUSTOMER_SALT;
  const { sink, rec } = make();
  await rec.run({ customer: "acct_acme" }, () => undefined);
  await rec.run({ customer: { id: "u_991", account: "acct_acme" } }, () => undefined);
  const s = starts(sink);
  assert.deepEqual(s[0].customer, { id: "acct_acme", kind: "organisation", hashed: false });
  assert.deepEqual(s[1].customer, { id: "u_991", account: "acct_acme", kind: "person", hashed: false });
  const events = [...sink.runs.values()][0];
  assert.ok(verifyRun(events, { keys: [signer.publicKey], payloads: sink.blobs }).ok);
  const forged = new Map(sink.blobs);
  forged.set(events[0].payload_hash, Buffer.from(JSON.stringify({ ...s[0], customer: { id: "acct_other" } })));
  assert.equal(verifyRun(events, { keys: [signer.publicKey], payloads: forged }).ok, false);
});

test("with a salt, ids are the same keyed hashes the Python package writes", async () => {
  delete process.env.KIZARI_CUSTOMER_SALT;
  const { sink, rec } = make({ customerSalt: SALT });
  await rec.run({ customer: { id: "u_991", account: "acct_acmé" } }, () => undefined);
  assert.deepEqual(starts(sink)[0].customer, {
    id: VECTORS.u_991, account: VECTORS["acct_acmé"], kind: "person", hashed: true,
  });
  for (const blob of sink.blobs.values()) assert.equal(Buffer.from(blob).includes("u_991"), false);
  assert.equal(customerKey("acct_acmé", SALT), VECTORS["acct_acmé"]);
});

test("the salt can come from the environment, and a short one is refused", async () => {
  process.env.KIZARI_CUSTOMER_SALT = SALT;
  try {
    const { sink, rec } = make();
    await rec.run({ customer: "u_991" }, () => undefined);
    assert.equal((starts(sink)[0].customer as { id: string }).id, VECTORS.u_991);
  } finally {
    delete process.env.KIZARI_CUSTOMER_SALT;
  }
  assert.throws(() => new Recorder({ agentId: "a", customerSalt: "short" }), CustomerError);
});

test("withCustomer labels runs started inside it; an explicit customer wins", async () => {
  delete process.env.KIZARI_CUSTOMER_SALT;
  const { sink, rec } = make();
  await withCustomer({ id: "u_1", account: "acct_a" }, async () => {
    await rec.run({}, () => undefined);
    await withCustomer("u_2", () => rec.run({}, () => undefined));
    await rec.run({ customer: "u_3" }, () => undefined);
  });
  await rec.run({}, () => undefined);
  const ids = starts(sink).map((s) => (s.customer as { id?: string } | undefined)?.id ?? null);
  assert.deepEqual(ids, ["u_1", "u_2", "u_3", null]);
});

test("malformed labels are refused before the run starts", () => {
  const { rec } = make();
  for (const bad of ["", "x".repeat(129), "u\n1", { id: "u_1", email: "a@b.test" }, { id: "u", kind: "robot" },
    { id: "a", account: "a" }]) {
    assert.throws(() => rec.startRun({ customer: bad as never }), CustomerError);
  }
});
