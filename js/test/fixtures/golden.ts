/**
 * Writes a deterministic signed run and some canonical encodings, for the
 * Python side to compare byte for byte (the Python package's tests/test_js_compat.py).
 *
 *   node test/fixtures/golden.ts <out-dir>
 */
import { writeFileSync, mkdirSync } from "node:fs";
import { join } from "node:path";
import { canonicalJson } from "../../src/canonical.ts";
import { LocalSigner } from "../../src/crypto.ts";
import { Recorder } from "../../src/recorder.ts";
import { FileSink } from "../../src/sinks.ts";
import { Redactor } from "../../src/redact.ts";

export const SEED = Buffer.alloc(32, 7);
export const VALUES: unknown[] = [
  { b: 1, a: [true, false, null], "é": "naïve", "\u{1F600}": "astral key", "￿": "bmp max" },
  "quote \" backslash \\ newline \n tab \t nul \u0000 unit sep \u001f del \u007f line sep  ",
  [0, -1, 9007199254740991, 1.5, -0.25, 123456.789],
  { nested: { z: { y: { x: [] } } }, empty: {} },
];

export async function writeGolden(out: string): Promise<void> {
  mkdirSync(out, { recursive: true });
  writeFileSync(join(out, "values.jsonl"), VALUES.map((v) => canonicalJson(v) + "\n").join(""));
  let n = 0;
  const ids = () => `01JTESTEVENT${String(n++).padStart(14, "0")}`;
  let t = 0;
  const clock = () => new Date(Date.UTC(2026, 11, 11, 12, 0, 0, t++)).toISOString();
  const signer = LocalSigner.fromSeed(SEED);
  const rec = new Recorder({
    agentId: "golden-agent", agentVersion: "1", signer, sink: new FileSink(join(out, "runs")),
    clock, idFactory: ids, redactor: new Redactor({ patterns: ["email"] }),
  });
  const run = rec.startRun({ runId: "01JTESTRUN0000000000000000", trigger: "test", subject: "golden" });
  run.snapshotConfig({ system_prompt: "You are a test.", model: "test-model", tools: ["lookup"] });
  const req = run.record("model.request", {
    provider: "test", model: "test-model", messages: [{ role: "user", content: "write to bob@example.com" }],
  });
  run.record("model.response", { provider: "test", model: "test-model", response: { text: "ok" } }, { parentId: req });
  await run.recordTool("lookup", { id: 7, password: "hunter2" }, () => ({ found: true }));
  run.recordApproval({ action: "refund", decision: "approved", approver: "alice", requestId: "apr-1" });
  run.end("completed");
  await rec.flush();
  writeFileSync(join(out, "public_key.txt"), signer.publicKey.toText() + "\n");
}

if (import.meta.main) {
  const out = process.argv[2];
  if (!out) {
    console.error("usage: node test/fixtures/golden.ts <out-dir>");
    process.exit(2);
  }
  await writeGolden(out);
}
