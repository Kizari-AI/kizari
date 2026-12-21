/**
 * Recorder: capture an agent's runs as signed, hash-chained Kizari events.
 *
 * Recording is synchronous and cheap: the payload is encoded (which is also
 * the snapshot, so later changes by the agent cannot alter the record),
 * redacted, hashed and chained at once. Signing and writing happen in
 * flush(), in order, because an event's hash excludes its signature; a
 * signer in another process (the keyd sidecar, a KMS) stays off the agent's
 * own path. Runs written this way verify with `kizari verify`.
 *
 * Fail-open by default: a payload that cannot be encoded is recorded as an
 * error note rather than thrown, and a failing sink is retried, then the
 * batch is kept for the next flush. Tools listed in failClosedTools refuse to
 * run while the recorder is unhealthy.
 */
import { AsyncLocalStorage } from "node:async_hooks";
import { sha256Hex } from "./canonical.ts";
import type { Signer } from "./crypto.ts";
import { currentCustomer, type Customer, customerLabel, saltBytes } from "./customers.ts";
import { encodePayload } from "./encode.ts";
import { cleanGroups, cleanLabel, suffixWarning } from "./identity.ts";
import {
  blobRef, type Envelope, eventHash, genesisHash, isKnownType, SCHEMA_VERSION, signingBytes, utcNow,
} from "./events.ts";
import type { Redactor } from "./redact.ts";
import { MemorySink, type Sink } from "./sinks.ts";
import { newUlid } from "./ulid.ts";

export const CAPTURED_TYPES = [
  "config.snapshot", "model.request", "model.response", "tool.call", "tool.result",
  "retrieval.result", "memory.read", "memory.write", "approval.request", "approval.decision",
  "nondeterminism",
] as const;

export class RecorderUnavailable extends Error {}

export interface RecorderOptions {
  agentId: string;
  agentVersion?: string;
  signer?: Signer;
  sink?: Sink;
  redactor?: Redactor;
  failClosedTools?: Iterable<string>;
  /** Flush automatically once this many events are waiting. Default 200. */
  batchSize?: number;
  maxRetries?: number;
  clock?: () => string;
  idFactory?: () => string;
  /**
   * Hash end customer ids with this salt (HMAC-SHA256, at least 16 bytes) before
   * they are recorded. Default: KIZARI_CUSTOMER_SALT, else ids are recorded as given.
   */
  customerSalt?: string | Uint8Array;
  /** Where the run happened, such as "production" or "staging". */
  environment?: string;
  /** Which copy of the agent ran: a session, pod or deployment id. agentId stays the same. */
  instance?: string;
  /** Labels for the agent's job, such as "refunds". A label only adds the agent to a group. */
  groups?: string[];
}

export interface RecordOptions {
  actor?: string;
  parentId?: string | null;
}

export interface RecorderStats {
  recorded: number;
  written: number;
  writeFailures: number;
  signFailures: number;
  encodeFailures: number;
  lastError: string | null;
}

const current = new AsyncLocalStorage<Run>();

/** The run the current async context is recording into, if any. */
export function currentRun(): Run | undefined {
  return current.getStore();
}

export class Run {
  readonly recorder: Recorder;
  readonly runId: string;
  readonly actor: string;
  private prevHash: string;
  private seq = 0;
  headHash: string | null = null;
  closed = false;
  readonly typesSeen = new Set<string>();

  constructor(recorder: Recorder, runId: string, actor: string) {
    this.recorder = recorder;
    this.runId = runId;
    this.actor = actor;
    this.prevHash = genesisHash(runId);
  }

  get eventCount(): number {
    return this.seq;
  }

  /** Record one event. Returns its event_id, or null if the run is closed. */
  record(type: string, payload: unknown, opts: RecordOptions = {}): string | null {
    if (!isKnownType(type)) throw new Error(`unknown event type ${JSON.stringify(type)}`);
    if (this.closed) return null;
    const rec = this.recorder;
    let data: Uint8Array;
    try {
      data = encodePayload(payload, rec.redactor, type);
    } catch (e) {
      rec.stats.encodeFailures += 1;
      data = encodePayload({ error: `payload not capturable: ${(e as Error)?.name ?? "Error"}` }, undefined, type);
    }
    const env = this.seal(type, data, opts.actor ?? this.actor, opts.parentId ?? null);
    this.typesSeen.add(type);
    return env.event_id;
  }

  /** @internal run.start is not redacted, as in the Python recorder. */
  start(payload: Record<string, unknown>): void {
    this.seal("run.start", encodePayload(payload, undefined, "run.start"), this.actor, null);
    this.typesSeen.add("run.start");
  }

  /** What the agent was told and allowed: system prompt, model, tools, permissions. */
  snapshotConfig(config: Record<string, unknown>): string | null {
    return this.record("config.snapshot", config);
  }

  end(outcome = "completed", error: string | null = null, extra: Record<string, unknown> = {}): void {
    if (this.closed) return;
    const data = encodePayload({ ...extra, outcome, error }, undefined, "run.end");
    this.seal("run.end", data, this.actor, null);
    this.closed = true;
  }

  /** Record a tool call and its result around fn. */
  async recordTool<T>(tool: string, args: unknown, fn: () => T | Promise<T>): Promise<T> {
    this.recorder.checkTool(tool);
    const callId = this.record("tool.call", { tool, args });
    const t0 = performance.now();
    const finish = (result: unknown, error: string | null) =>
      this.record("tool.result", {
        tool, call_id: callId, result, error, latency_ms: Math.round((performance.now() - t0) * 1000) / 1000,
      }, { actor: `tool:${tool}`, parentId: callId });
    try {
      const result = await fn();
      finish(result, null);
      return result;
    } catch (e) {
      finish(null, e instanceof Error ? `${e.name}: ${e.message}` : String(e));
      throw e;
    }
  }

  recordRetrieval(query: string, documents: unknown[], source = "retriever"): string | null {
    return this.record("retrieval.result", { query, documents }, { actor: `retriever:${source}` });
  }

  /** A human approval: approval.request then approval.decision. */
  recordApproval(a: {
    action: string; details?: unknown; decision: "approved" | "rejected"; approver: string;
    reason?: string; requestId?: string;
  }): string | null {
    if (a.decision !== "approved" && a.decision !== "rejected") throw new Error("decision must be 'approved' or 'rejected'");
    const req = this.record("approval.request", {
      action: a.action, details: a.details ?? null, approver: a.approver, request_id: a.requestId ?? "",
    });
    return this.record("approval.decision", {
      decision: a.decision, approver: a.approver, reason: a.reason ?? "", request_id: a.requestId ?? "",
    }, { actor: a.approver.includes(":") ? a.approver : `human:${a.approver}`, parentId: req });
  }

  recordMemory(op: "read" | "write", key: string, value: unknown = null, store = "default"): string | null {
    if (op !== "read" && op !== "write") throw new Error("op must be 'read' or 'write'");
    return this.record(`memory.${op}`, { store, key, value });
  }

  private seal(type: string, data: Uint8Array, actor: string, parentId: string | null): Envelope {
    const rec = this.recorder;
    const payloadHash = sha256Hex(data);
    const env: Envelope = {
      v: SCHEMA_VERSION,
      event_id: rec.idFactory(),
      run_id: this.runId,
      parent_id: parentId,
      seq: this.seq,
      ts: rec.clock(),
      type,
      actor,
      payload_hash: payloadHash,
      payload_ref: blobRef(payloadHash),
      prev_hash: this.prevHash,
      key_id: rec.signer ? rec.signer.keyId : null,
      sig: null,
    };
    this.seq += 1;
    this.prevHash = eventHash(env);
    this.headHash = this.prevHash;
    rec.enqueue(env, data);
    return env;
  }
}

export class Recorder {
  readonly agentId: string;
  readonly agentVersion: string;
  readonly signer?: Signer;
  readonly sink: Sink;
  readonly redactor?: Redactor;
  readonly failClosedTools: Set<string>;
  readonly batchSize: number;
  readonly maxRetries: number;
  readonly clock: () => string;
  readonly idFactory: () => string;
  readonly environment?: string;
  readonly instance?: string;
  readonly groups: string[];
  readonly stats: RecorderStats = {
    recorded: 0, written: 0, writeFailures: 0, signFailures: 0, encodeFailures: 0, lastError: null,
  };
  private pending: Array<[Envelope, Uint8Array]> = [];
  private flushing: Promise<void> = Promise.resolve();
  private healthy = true;
  private readonly customerSalt?: Buffer;

  constructor(opts: RecorderOptions) {
    if (!opts.agentId) throw new Error("agentId is required");
    this.agentId = opts.agentId;
    this.agentVersion = opts.agentVersion ?? "0";
    this.signer = opts.signer;
    this.sink = opts.sink ?? new MemorySink();
    this.redactor = opts.redactor;
    this.failClosedTools = new Set(opts.failClosedTools ?? []);
    this.batchSize = opts.batchSize ?? 200;
    this.maxRetries = opts.maxRetries ?? 3;
    this.clock = opts.clock ?? utcNow;
    this.idFactory = opts.idFactory ?? (() => newUlid());
    // Read once, so a bad salt fails here and not inside an agent's run.
    this.customerSalt = saltBytes(opts.customerSalt);
    // Set up mistakes are thrown here, once, never while the agent runs.
    this.environment = cleanLabel(opts.environment, "environment");
    this.instance = cleanLabel(opts.instance, "instance");
    this.groups = cleanGroups(opts.groups);
    const hint = suffixWarning(this.agentId);
    if (hint) console.warn(hint);
  }

  get actor(): string {
    return `agent:${this.agentId}@${this.agentVersion}`;
  }

  get isHealthy(): boolean {
    return this.healthy;
  }

  /**
   * Start a run. `customer` names the end customer it serves (an id or
   * { id, account, kind }); without it, the one of an enclosing withCustomer(),
   * if any. A run with neither has no `customer` key, as before.
   */
  startRun(start: {
    trigger?: string; subject?: string; runId?: string; customer?: string | Customer; [k: string]: unknown;
  } = {}): Run {
    const { trigger = "", subject = "", runId, customer, ...extra } = start;
    const who = customer ?? currentCustomer();
    const label = who === undefined || who === null ? undefined : customerLabel(who, this.customerSalt);
    const run = new Run(this, runId ?? this.idFactory(), this.actor);
    const payload: Record<string, unknown> = {
      agent_id: this.agentId, agent_version: this.agentVersion, trigger, subject, source: "sdk",
    };
    // Only fields that were given: a run without them is byte for byte what it was before.
    if (this.environment) payload.environment = this.environment;
    if (this.instance) payload.instance = this.instance;
    if (this.groups.length) payload.groups = [...this.groups];
    for (const key of ["environment", "instance"] as const) {
      if (key in extra) {
        const v = cleanLabel(extra[key], key);
        if (v === undefined) delete extra[key];
        else extra[key] = v;
      }
    }
    if ("groups" in extra) {
      const g = cleanGroups(extra.groups);
      if (g.length) extra.groups = g;
      else delete extra.groups;
    }
    Object.assign(payload, extra);
    if (label !== undefined) payload.customer = label;
    if (this.signer?.publicKey) payload.public_key = this.signer.publicKey.toText();
    run.start(payload);
    return run;
  }

  /**
   * Run fn inside a recorded run: run.end is "completed" or "error", and the
   * run is flushed before this returns. currentRun() works inside fn.
   */
  async run<T>(start: Parameters<Recorder["startRun"]>[0], fn: (run: Run) => T | Promise<T>): Promise<T> {
    const r = this.startRun(start);
    try {
      const out = await current.run(r, () => fn(r));
      r.end("completed");
      return out;
    } catch (e) {
      r.end("error", e instanceof Error ? `${e.name}: ${e.message}` : String(e));
      throw e;
    } finally {
      await this.flush();
    }
  }

  checkTool(tool: string): void {
    if (this.failClosedTools.has(tool) && !this.healthy) {
      throw new RecorderUnavailable(`kizari capture is down; ${tool} is fail-closed`);
    }
  }

  /** @internal called by Run when an event is sealed. */
  enqueue(env: Envelope, data: Uint8Array): void {
    this.stats.recorded += 1;
    this.pending.push([env, data]);
    if (this.pending.length >= this.batchSize) void this.flush().catch(() => undefined);
  }

  /** Sign and write everything recorded so far, in order. */
  flush(): Promise<void> {
    const next = this.flushing.then(() => this.ship());
    this.flushing = next.catch(() => undefined);
    return next;
  }

  private async ship(): Promise<void> {
    if (!this.pending.length) return;
    const batch = this.pending.splice(0);
    const events = batch.map(([e]) => e);
    const blobs = new Map(batch.map(([e, d]) => [e.payload_hash, d]));
    for (let attempt = 0; attempt <= this.maxRetries; attempt++) {
      try {
        if (this.signer) {
          for (const e of events) {
            if (e.sig !== null) continue;
            try {
              e.sig = await this.signer.sign(signingBytes(e));
            } catch (err) {
              this.stats.signFailures += 1;
              throw err;
            }
          }
        }
        await this.sink.write(events, blobs);
        this.stats.written += events.length;
        this.healthy = true;
        return;
      } catch (err) {
        this.stats.writeFailures += 1;
        this.stats.lastError = err instanceof Error ? `${err.name}: ${err.message}` : String(err);
        this.healthy = false;
        if (attempt < this.maxRetries) await new Promise((r) => setTimeout(r, Math.min(2000, 50 * 2 ** attempt)));
      }
    }
    // keep the batch, in order, ahead of anything recorded since
    this.pending = [...batch, ...this.pending];
    throw new Error(`kizari: could not write ${events.length} events: ${this.stats.lastError}`);
  }

  /** Share of the captured event types this recorder has seen, as in the Python recorder. */
  completeness(runs: Run[]): { score: number; present: string[]; missing: string[] } {
    const seen = new Set(runs.flatMap((r) => [...r.typesSeen]));
    const present = CAPTURED_TYPES.filter((t) => seen.has(t));
    const missing = CAPTURED_TYPES.filter((t) => !seen.has(t));
    return { score: Math.round((present.length / CAPTURED_TYPES.length) * 1000) / 1000, present, missing };
  }
}
