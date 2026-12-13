/**
 * Record tool calls made through an MCP client.
 *
 *     import { Client } from "@modelcontextprotocol/sdk/client/index.js";
 *     import { recordMcp } from "@kizari/recorder/mcp";
 *
 *     const client = recordMcp(new Client({ name: "support-agent", version: "1.0.0" }));
 *     await client.connect(transport);
 *     await recorder.run({ trigger: "ticket 4411" }, async () => {
 *       await client.callTool({ name: "refund_order", arguments: { order_id: "B2210", amount: "800.00" } });
 *     });
 *
 * Inside a recorded run each callTool writes tool.call before the request
 * and tool.result after it, with the server's name and version when the
 * client knows them. A result the server marks isError is kept in full and
 * also named in error. Everything else on the client passes through.
 *
 * The record is what the MCP server returned to this client. Whether the
 * action happened in the system behind the server is a separate question,
 * answered by an independent export (`kizari reconcile`).
 *
 * No dependency on the MCP SDK: any object with callTool({ name, arguments })
 * works, so the package keeps no runtime dependencies.
 */
import { type Recorder, RecorderUnavailable, type Run } from "../recorder.ts";
import { elapsedMs, errorText, targetRun, warn } from "./common.ts";

const SOURCE = "mcp";
const STATE = Symbol.for("kizari.mcp.recorded");

export interface McpClientLike {
  callTool(params: { name: string; arguments?: Record<string, unknown>; [k: string]: unknown }, ...rest: any[]): Promise<any>;
  getServerVersion?(): { name?: string; version?: string } | undefined;
}

export interface RecordMcpOptions {
  /** Names the server when the client cannot, or overrides the name it reports (both are kept). */
  server?: string;
  /** Pin the calls to this run instead of the run current in the async context. */
  run?: Run;
  /** Refuse every tool on this client while capture is down. The recorder's failClosedTools also apply. */
  failClosed?: boolean;
  /** Recorder whose health applies outside a run (inside one, the run's own recorder decides). */
  recorder?: Recorder;
}

interface State {
  target: McpClientLike;
  opts: Required<Pick<RecordMcpOptions, "failClosed">> & Omit<RecordMcpOptions, "failClosed">;
}

function serverIdentity(client: McpClientLike, server?: string): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  let info: { name?: string; version?: string } | undefined;
  try {
    info = client.getServerVersion?.();
  } catch {
    info = undefined; // an unconnected client may throw; identity is optional
  }
  if (server) {
    out.server = server;
    if (info?.name && info.name !== server) out.server_reported_name = info.name;
  } else if (info?.name) {
    out.server = info.name;
  }
  if (info?.version) out.server_version = info.version;
  return out;
}

function isErrorResult(result: unknown): boolean {
  return !!result && typeof result === "object" && (result as { isError?: unknown }).isError === true;
}

async function recordedCall(state: State, params: Parameters<McpClientLike["callTool"]>[0], rest: unknown[]) {
  const { target, opts } = state;
  const name = String(params?.name ?? "unknown");
  const pinned = opts.run;
  const run = targetRun(pinned);
  // Health rules come from the recorder that owns the pinned or current run, even after a
  // pinned run has ended; outside a run, from the recorder option.
  const rec = pinned?.recorder ?? run?.recorder ?? opts.recorder;
  if (rec) {
    if (opts.failClosed && !rec.isHealthy) throw new RecorderUnavailable(`kizari capture is down; ${name} is fail-closed`);
    rec.checkTool(name);
    // A strict call pinned to a run that has ended could not be recorded at all.
    if (pinned?.closed && (opts.failClosed || rec.failClosedTools.has(name))) {
      throw new RecorderUnavailable(`kizari run ${pinned.runId} has ended; ${name} is fail-closed`);
    }
  }
  if (!run) return target.callTool(params, ...rest);

  const ident = serverIdentity(target, opts.server);
  let callId: string | null = null;
  try {
    callId = run.record("tool.call", { tool: name, args: params?.arguments ?? {}, source: SOURCE, mcp: ident });
  } catch (e) {
    warn(`could not record MCP tool.call for ${name}: ${errorText(e)}`);
  }
  const t0 = performance.now();
  const finish = (result: unknown, error: string | null) => {
    const payload: Record<string, unknown> = {
      tool: name, result, error, source: SOURCE, mcp: ident, latency_ms: elapsedMs(t0),
    };
    if (callId !== null) payload.call_id = callId;
    try {
      run.record("tool.result", payload, { actor: `tool:${name}`, parentId: callId });
    } catch (e) {
      warn(`could not record MCP tool.result for ${name}: ${errorText(e)}`);
    }
  };
  let result: unknown;
  try {
    result = await target.callTool(params, ...rest);
  } catch (e) {
    finish(null, errorText(e));
    throw e;
  }
  finish(result, isErrorResult(result) ? "MCP server returned isError" : null);
  return result;
}

/**
 * Wrap an MCP client so its tool calls are recorded. Returns a proxy; every
 * other property and method is the client's own.
 *
 * Wrapping an already recorded client returns one proxy, never two layers, so
 * nothing is recorded twice. New options are added, failClosed can only be
 * turned on, and a different server or run from the one already set throws.
 */
export function recordMcp<T extends McpClientLike>(client: T, options: RecordMcpOptions = {}): T {
  const prior = (client as unknown as Record<symbol, State | undefined>)[STATE];
  let target: McpClientLike = client;
  let merged: State["opts"] = { ...options, failClosed: !!options.failClosed };
  if (prior) {
    const p = prior.opts;
    if (options.server !== undefined && p.server !== undefined && options.server !== p.server) {
      throw new Error(`client is already recorded as server ${JSON.stringify(p.server)}, not ${JSON.stringify(options.server)}`);
    }
    if (options.run !== undefined && p.run !== undefined && options.run !== p.run) {
      throw new Error("client is already pinned to another run");
    }
    if (options.recorder !== undefined && p.recorder !== undefined && options.recorder !== p.recorder) {
      throw new Error("client is already recorded with another recorder");
    }
    merged = {
      server: options.server ?? p.server,
      run: options.run ?? p.run,
      recorder: options.recorder ?? p.recorder,
      failClosed: p.failClosed || !!options.failClosed,
    };
    if (merged.server === p.server && merged.run === p.run && merged.recorder === p.recorder && merged.failClosed === p.failClosed) {
      return client;
    }
    target = prior.target;
  } else if (typeof (client as McpClientLike)?.callTool !== "function") {
    throw new TypeError("recordMcp needs an MCP client with a callTool method");
  }
  const state: State = { target, opts: merged };
  const call = (params: Parameters<McpClientLike["callTool"]>[0], ...rest: unknown[]) => recordedCall(state, params, rest);
  return new Proxy(target, {
    get(obj, prop) {
      if (prop === STATE) return state;
      if (prop === "callTool") return call;
      const value = Reflect.get(obj, prop, obj);
      // Methods run on the client itself, so private fields keep working.
      return typeof value === "function" ? value.bind(obj) : value;
    },
  }) as T;
}
