/**
 * Verify one run: the same rules as kizari/verify.py, so a run that passes
 * here also passes `kizari verify`. Reports every problem, not just the first.
 */
import { sha256Hex } from "./canonical.ts";
import type { PublicKey } from "./crypto.ts";
import {
  blobRef, ENVELOPE_FIELDS, eventHash, genesisHash, isKnownType, SCHEMA_VERSION, signingBytes,
} from "./events.ts";

export interface Issue {
  severity: "error" | "warning";
  code: string;
  index: number | null;
  message: string;
}

export interface VerifyResult {
  ok: boolean;
  runId: string | null;
  eventCount: number;
  headHash: string | null;
  signed: boolean;
  issues: Issue[];
}

export interface VerifyOptions {
  keys?: PublicKey[];
  payloads?: Map<string, Uint8Array> | ((hash: string) => Uint8Array | undefined);
  requireSignatures?: boolean;
  requireComplete?: boolean;
}

const HASH_RE = /^sha256:[0-9a-f]{64}$/;
const TS_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?(Z|[+-]\d{2}:\d{2})$/;

export function verifyRun(events: Array<Record<string, any>>, opts: VerifyOptions = {}): VerifyResult {
  const { requireSignatures = true, requireComplete = true } = opts;
  const keys = new Map((opts.keys ?? []).map((k) => [k.keyId, k]));
  const getPayload = typeof opts.payloads === "function"
    ? opts.payloads
    : opts.payloads ? (h: string) => (opts.payloads as Map<string, Uint8Array>).get(h) : undefined;
  const issues: Issue[] = [];
  const err = (code: string, index: number | null, message: string) => issues.push({ severity: "error", code, index, message });
  const warn = (code: string, index: number | null, message: string) => issues.push({ severity: "warning", code, index, message });
  const runId = typeof events[0]?.run_id === "string" ? events[0].run_id : null;
  if (!events.length) {
    err("empty_run", null, "run has no events");
    return { ok: false, runId, eventCount: 0, headHash: null, signed: false, issues };
  }
  const seen = new Set<string>();
  let anySigned = false;
  let anyUnsigned = false;
  let prevTs: string | null = null;
  events.forEach((ev, i) => {
    const missing = ENVELOPE_FIELDS.filter((f) => !(f in ev));
    const extra = Object.keys(ev).filter((f) => !(ENVELOPE_FIELDS as readonly string[]).includes(f));
    if (missing.length) err("missing_field", i, `missing fields: ${missing.join(", ")}`);
    if (extra.length) err("unknown_field", i, `unknown fields: ${extra.sort().join(", ")}`);
    if (ev.v !== SCHEMA_VERSION) err("bad_version", i, `v is ${JSON.stringify(ev.v)}, expected ${SCHEMA_VERSION}`);
    for (const f of ["event_id", "run_id", "actor", "type"]) {
      if (f in ev && !(typeof ev[f] === "string" && ev[f])) err("bad_field", i, `${f} must be a non-empty string`);
    }
    if (!Number.isInteger(ev.seq) || ev.seq < 0) err("bad_field", i, "seq must be a non-negative integer");
    if (!(typeof ev.ts === "string" && TS_RE.test(ev.ts))) err("bad_timestamp", i, `ts is not RFC 3339: ${ev.ts}`);
    if (typeof ev.type === "string" && !isKnownType(ev.type)) err("unknown_type", i, `unknown event type ${ev.type}`);
    for (const f of ["payload_hash", "prev_hash"]) {
      if (!(typeof ev[f] === "string" && HASH_RE.test(ev[f]))) err("bad_hash", i, `${f} is not sha256:<64 hex>`);
    }
    if (typeof ev.payload_hash === "string" && ev.payload_ref !== blobRef(ev.payload_hash)) {
      err("bad_payload_ref", i, "payload_ref does not match payload_hash");
    }
    if (ev.run_id !== runId) err("run_id_mismatch", i, "event belongs to a different run");
    if (ev.seq !== i) err("seq_mismatch", i, `seq is ${ev.seq}, expected ${i}`);
    const expectedPrev = i === 0 ? genesisHash(String(runId)) : eventHash(events[i - 1]);
    if (ev.prev_hash !== expectedPrev) err("chain_broken", i, "prev_hash does not match the previous event");
    if (typeof ev.event_id === "string") {
      if (seen.has(ev.event_id)) err("duplicate_event_id", i, `event_id ${ev.event_id} repeats`);
      seen.add(ev.event_id);
    }
    if (typeof ev.parent_id === "string" && !seen.has(ev.parent_id)) {
      err("dangling_parent", i, "parent_id does not refer to an earlier event");
    }
    if (typeof ev.ts === "string") {
      if (prevTs !== null && ev.ts < prevTs) warn("clock_went_backwards", i, `ts ${ev.ts} is earlier than ${prevTs}`);
      prevTs = ev.ts;
    }
    if (ev.sig === null || ev.sig === undefined) {
      anyUnsigned = true;
      if (ev.key_id != null) err("signature_missing", i, "key_id is set but sig is null");
    } else {
      anySigned = true;
      const key = typeof ev.key_id === "string" ? keys.get(ev.key_id) : undefined;
      if (!key) err("unknown_key", i, `no trusted key for key_id ${ev.key_id}`);
      else if (!key.verify(signingBytes(ev), ev.sig)) err("bad_signature", i, "signature does not verify");
    }
    if (getPayload && typeof ev.payload_hash === "string") {
      const data = getPayload(ev.payload_hash);
      if (!data) err("payload_missing", i, "payload blob not found");
      else if (sha256Hex(data) !== ev.payload_hash) err("payload_mismatch", i, "payload bytes do not match payload_hash");
    }
  });
  if (anyUnsigned) (requireSignatures ? err : warn)("unsigned_events", null, "run contains unsigned events");
  if (anySigned && anyUnsigned) err("mixed_signing", null, "run mixes signed and unsigned events");
  const last = events[events.length - 1];
  if (events[0].type !== "run.start") err("missing_run_start", 0, "first event is not run.start");
  if (last.type !== "run.end") (requireComplete ? err : warn)("missing_run_end", events.length - 1, "run does not end with run.end");
  events.forEach((ev, i) => {
    if (ev.type === "run.start" && i !== 0) err("misplaced_run_start", i, "run.start must be the first event");
    if (ev.type === "run.end" && i !== events.length - 1) err("misplaced_run_end", i, "run.end must be the last event");
  });
  return {
    ok: !issues.some((x) => x.severity === "error"),
    runId,
    eventCount: events.length,
    headHash: eventHash(last),
    signed: anySigned && !anyUnsigned,
    issues,
  };
}
