import assert from "node:assert/strict";
import { LocalSigner, MemorySink, Recorder, type Redactor, verifyRun, type Sink } from "../src/index.ts";

export const SIGNER = LocalSigner.fromSeed(Buffer.alloc(32, 9));

export function makeRecorder(opts: { sink?: Sink; failClosedTools?: string[]; maxRetries?: number; redactor?: Redactor } = {}) {
  const sink = (opts.sink ?? new MemorySink()) as MemorySink;
  const recorder = new Recorder({
    agentId: "support-agent", agentVersion: "1", signer: SIGNER, sink, failClosedTools: opts.failClosedTools,
    maxRetries: opts.maxRetries ?? 0, redactor: opts.redactor,
  });
  return { recorder, sink };
}

/** Events of one run with payloads decoded; the run must verify. */
export function events(sink: MemorySink, runId?: string) {
  const id = runId ?? [...sink.runs.keys()][0];
  const evs = sink.runs.get(id) ?? [];
  const res = verifyRun(evs, { keys: [SIGNER.publicKey], payloads: sink.blobs });
  assert.ok(res.ok, JSON.stringify(res.issues));
  return evs.map((e) => ({ ...e, payload: JSON.parse(Buffer.from(sink.blobs.get(e.payload_hash)!).toString("utf8")) }));
}

export function ofType(evs: ReturnType<typeof events>, type: string) {
  return evs.filter((e) => e.type === type);
}

/** Captures KizariWarning messages emitted while fn runs. */
export async function warnings(fn: () => Promise<unknown>): Promise<string[]> {
  const seen: string[] = [];
  const onWarn = (w: Error) => { if (w.name === "KizariWarning") seen.push(w.message); };
  process.on("warning", onWarn);
  try {
    await fn();
    await new Promise((r) => setImmediate(r));
  } finally {
    process.off("warning", onWarn);
  }
  return seen;
}

/** The stored payload bytes of an event, as text (JSON.parse would round big integers). */
export function rawPayload(sink: MemorySink, e: { payload_hash: string }): string {
  return Buffer.from(sink.blobs.get(e.payload_hash)!).toString("utf8");
}
