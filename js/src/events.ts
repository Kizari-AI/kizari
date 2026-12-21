/** Event envelope and hash chain rules, schema v0.1 (same as kizari/events.py). */
import { canonicalBytes, hashObj, sha256Hex } from "./canonical.ts";

export const SCHEMA_VERSION = "0.1";

export const EVENT_TYPES: ReadonlySet<string> = new Set([
  "run.start", "run.end", "config.snapshot", "model.request", "model.response", "tool.call",
  "tool.result", "retrieval.result", "memory.read", "memory.write", "approval.request",
  "approval.decision", "authority.grant", "authority.use", "authority.revoke", "nondeterminism", "gap",
]);
export const EXTENSION_PREFIX = "x.";

export const ENVELOPE_FIELDS = [
  "v", "event_id", "run_id", "parent_id", "seq", "ts", "type", "actor",
  "payload_hash", "payload_ref", "prev_hash", "key_id", "sig",
] as const;

export interface Envelope {
  v: string;
  event_id: string;
  run_id: string;
  parent_id: string | null;
  seq: number;
  ts: string;
  type: string;
  actor: string;
  payload_hash: string;
  payload_ref: string;
  prev_hash: string;
  key_id: string | null;
  sig: string | null;
}

export function isKnownType(t: string): boolean {
  return EVENT_TYPES.has(t) || (t.startsWith(EXTENSION_PREFIX) && t.length > EXTENSION_PREFIX.length);
}

/** prev_hash of the first event; binds the chain to its run_id. */
export function genesisHash(runId: string): string {
  return hashObj({ kizari: "genesis", run_id: runId, v: SCHEMA_VERSION });
}

/** The bytes that are hashed and signed: the envelope without sig. */
export function signingBytes(env: Envelope | Record<string, unknown>): Uint8Array {
  const { sig: _sig, ...rest } = env as Record<string, unknown>;
  return canonicalBytes(rest);
}

export function eventHash(env: Envelope | Record<string, unknown>): string {
  return sha256Hex(signingBytes(env));
}

export function blobRef(payloadHash: string): string {
  return "blob://" + payloadHash;
}

/** RFC 3339 UTC with milliseconds, e.g. 2026-12-11T19:30:00.123Z (the Python recorder's format). */
export function utcNow(): string {
  return new Date().toISOString();
}
