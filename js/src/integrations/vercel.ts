/**
 * Send signed runs from an agent deployed on Vercel, with no key to store.
 *
 *     import { getVercelOidcToken } from "@vercel/oidc";
 *     import { vercelRecorder } from "@kizari/recorder/vercel";
 *
 *     export const recorder = vercelRecorder({
 *       agentId: "support-agent",
 *       token: (audience) => getVercelOidcToken({ audience }),
 *     });
 *
 *     export async function POST(req: Request) {
 *       return recorder.run({ trigger: "chat" }, async (run) => { ...; return Response.json(answer); });
 *     }
 *
 * For a project connected through Kizari's Vercel integration, which sets
 * KIZARI_INGEST_URL and KIZARI_API_KEY on the project.
 *
 * Each running copy of the deployment makes its own Ed25519 key in memory.
 * Before its first write it sends Kizari the public half, with a token in
 * which Vercel names the project, the deployment and the environment, and a
 * signature that shows the copy holds the private half. The private half is
 * never written down or sent, and is gone when the copy stops.
 *
 * What the signature shows: these events were signed with the registered key and
 * were not changed since. The registration shows that whoever made it held the
 * project's API key, a token Vercel issued for the project and the private half.
 * It is not remote attestation: the token is not tied to the key or to a process,
 * so it does not prove where or by which code an event was signed, and copied
 * credentials could register another key. The key lives in the agent's own
 * process, so code running there can use it.
 *
 * Creating the recorder reads no variable, calls nothing and cannot fail on
 * a missing one, so it is safe at module level during a build. The token is
 * asked for inside the request that writes first, where Vercel provides it.
 *
 * On a developer's machine (VERCEL_ENV is neither "production" nor "preview")
 * without the two variables, runs are not kept or sent, and one warning says so.
 */
import { createHash } from "node:crypto";
import { LocalSigner } from "../crypto.ts";
import type { Envelope } from "../events.ts";
import { Recorder, type RecorderOptions } from "../recorder.ts";
import { HttpSink, type Sink } from "../sinks.ts";

export interface VercelRecorderOptions extends Omit<RecorderOptions, "signer" | "sink"> {
  /** Returns this deployment's Vercel OIDC token for the audience: `(audience) => getVercelOidcToken({ audience })`. */
  token: (audience: string) => string | Promise<string>;
  /** The ingest address. Default: KIZARI_INGEST_URL, read at the first write. */
  url?: string;
  /** The project's Kizari API key. Default: KIZARI_API_KEY, read at the first write. */
  apiKey?: string;
  /** For each request to Kizari. Default 10000. */
  timeoutMs?: number;
}

const PROOF = "kizari-vercel-key/1\n";

/** Registers the signer's public key once, then sends events as HttpSink does. */
class VercelSink implements Sink {
  private readonly signer: LocalSigner;
  private readonly opts: VercelRecorderOptions;
  private ready?: HttpSink;
  private warned = false;

  constructor(signer: LocalSigner, opts: VercelRecorderOptions) {
    this.signer = signer;
    this.opts = opts;
  }

  async write(events: Envelope[], blobs: Map<string, Uint8Array>): Promise<void> {
    if (!this.ready) {
      const url = this.opts.url ?? process.env.KIZARI_INGEST_URL;
      const apiKey = this.opts.apiKey ?? process.env.KIZARI_API_KEY;
      if (!url && !apiKey && !["production", "preview"].includes(process.env.VERCEL_ENV ?? "")) {
        if (!this.warned) console.warn("kizari: not on a Vercel deployment and KIZARI_INGEST_URL is not set, so runs are not recorded");
        this.warned = true;
        return;
      }
      if (!url || !apiKey) {
        throw new Error("KIZARI_INGEST_URL and KIZARI_API_KEY are not both set: connect this project in Kizari, then deploy it again");
      }
      const sink = new HttpSink(url, apiKey, { timeoutMs: this.opts.timeoutMs }); // checks the address before the token goes there
      await this.register(url.replace(/\/+$/, ""), apiKey);
      this.ready = sink;
    }
    await this.ready.write(events, blobs);
  }

  private async register(base: string, apiKey: string): Promise<void> {
    const token = await this.opts.token(base);
    if (typeof token !== "string" || !token) throw new Error("token() returned no Vercel token");
    const proof = this.signer.sign(Buffer.from(PROOF + createHash("sha256").update(token).digest("hex")));
    const resp = await fetch(base + "/v1/vercel/signing-keys", {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${apiKey}` },
      body: JSON.stringify({ token, public_key: this.signer.publicKey.toText(), proof }),
      redirect: "error", // the token and key go to this address only
      signal: AbortSignal.timeout(this.opts.timeoutMs ?? 10_000),
    });
    if (resp.ok) return;
    const said = (await resp.json().catch(() => null)) as { message?: unknown } | null;
    const why = typeof said?.message === "string" ? `: ${said.message.slice(0, 300)}` : "";
    throw new Error(`Kizari did not register this deployment's signing key (HTTP ${resp.status})${why}`);
  }
}

/** A Recorder for one running copy of a Vercel deployment. Make it once, at module level. */
export function vercelRecorder(opts: VercelRecorderOptions): Recorder {
  if (typeof opts.token !== "function") throw new Error("pass token: (audience) => getVercelOidcToken({ audience })");
  const { token, url, apiKey, timeoutMs, ...rest } = opts;
  const signer = LocalSigner.generate();
  return new Recorder({
    ...rest,
    environment: rest.environment ?? (process.env.VERCEL_TARGET_ENV || process.env.VERCEL_ENV || undefined),
    instance: rest.instance ?? (process.env.VERCEL_DEPLOYMENT_ID || undefined),
    signer,
    sink: new VercelSink(signer, { ...rest, token, url, apiKey, timeoutMs }),
  });
}
