/**
 * Where recorded events go.
 *
 * - MemorySink: in process, for tests
 * - FileSink: <dir>/<run_id>/events.jsonl plus blobs/<hex>, the layout
 *   `kizari verify` and `kizari bundle` read
 * - HttpSink: POST {url}/v1/events to the Kizari ingest API, the same
 *   body as the Python HttpSink
 */
import { appendFileSync, existsSync, mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { canonicalJson } from "./canonical.ts";
import type { Envelope } from "./events.ts";

export interface Sink {
  write(events: Envelope[], blobs: Map<string, Uint8Array>): void | Promise<void>;
}

export class MemorySink implements Sink {
  readonly runs = new Map<string, Envelope[]>();
  readonly blobs = new Map<string, Uint8Array>();
  batches = 0;

  write(events: Envelope[], blobs: Map<string, Uint8Array>): void {
    this.batches += 1;
    for (const e of events) {
      const list = this.runs.get(e.run_id) ?? [];
      list.push({ ...e });
      this.runs.set(e.run_id, list);
    }
    for (const [h, d] of blobs) this.blobs.set(h, d);
  }
}

export class FileSink implements Sink {
  readonly dir: string;

  constructor(dir: string) {
    this.dir = dir;
  }

  write(events: Envelope[], blobs: Map<string, Uint8Array>): void {
    const byRun = new Map<string, Envelope[]>();
    for (const e of events) byRun.set(e.run_id, [...(byRun.get(e.run_id) ?? []), e]);
    for (const [runId, evs] of byRun) {
      const d = join(this.dir, runId);
      mkdirSync(join(d, "blobs"), { recursive: true });
      for (const e of evs) {
        const p = join(d, "blobs", e.payload_hash.split(":", 2)[1]);
        const data = blobs.get(e.payload_hash);
        if (!data) throw new Error(`missing payload for ${e.payload_hash}`);
        if (!existsSync(p)) writeFileSync(p, data);
      }
      appendFileSync(join(d, "events.jsonl"), evs.map((e) => canonicalJson(e) + "\n").join(""));
    }
  }
}

export class HttpSink implements Sink {
  readonly url: string;
  private readonly apiKey: string;
  readonly timeoutMs: number;

  /** With no url or key, uses KIZARI_INGEST_URL and KIZARI_API_KEY from the environment. */
  constructor(url?: string, apiKey?: string, { timeoutMs = 10_000 } = {}) {
    url = url ?? process.env.KIZARI_INGEST_URL;
    apiKey = apiKey ?? process.env.KIZARI_API_KEY;
    if (!url) throw new Error("no ingest address: pass a url or set KIZARI_INGEST_URL");
    if (!apiKey) throw new Error("no Kizari API key: pass one or set KIZARI_API_KEY (made in the Workbench)");
    if (!/^https:\/\//.test(url) && !/^http:\/\/(localhost|127\.0\.0\.1)(:|\/|$)/.test(url)) {
      throw new Error("the ingest URL must be https (http only for localhost)");
    }
    this.url = url.replace(/\/+$/, "") + "/v1/events";
    this.apiKey = apiKey;
    this.timeoutMs = timeoutMs;
  }

  async write(events: Envelope[], blobs: Map<string, Uint8Array>): Promise<void> {
    const body = JSON.stringify({
      events,
      blobs: Object.fromEntries([...blobs].map(([h, d]) => [h, Buffer.from(d).toString("base64")])),
    });
    const resp = await fetch(this.url, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${this.apiKey}` },
      body,
      signal: AbortSignal.timeout(this.timeoutMs),
    });
    if (!resp.ok) throw new Error(`ingest returned HTTP ${resp.status}`);
  }
}
