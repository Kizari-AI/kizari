/**
 * Signer that asks the `kizari keyd` sidecar to sign, so the agent process
 * never holds the private key. Wire format (same as kizari/keyd.py): request =
 * 1 byte op ("S" sign, "P" public key) + 4 byte big-endian length + body;
 * response = 4 byte length + UTF-8 text, or length 0 for an error.
 */
import { connect, type Socket } from "node:net";
import { PublicKey, type Signer } from "./crypto.ts";

export class SocketSigner implements Signer {
  readonly socketPath: string;
  readonly timeoutMs: number;
  publicKey!: PublicKey;
  private sock: Socket | null = null;
  private buf = Buffer.alloc(0);
  private waiters: Array<() => void> = [];
  private chain: Promise<unknown> = Promise.resolve();

  private constructor(socketPath: string, timeoutMs: number) {
    this.socketPath = socketPath;
    this.timeoutMs = timeoutMs;
  }

  /** Connect and fetch the public key. */
  static async connect(socketPath: string, { timeoutMs = 5000 } = {}): Promise<SocketSigner> {
    const s = new SocketSigner(socketPath, timeoutMs);
    s.publicKey = PublicKey.fromText(await s.call("P", Buffer.alloc(0)));
    return s;
  }

  get keyId(): string {
    return this.publicKey.keyId;
  }

  sign(message: Uint8Array): Promise<string> {
    return this.call("S", Buffer.from(message));
  }

  close(): void {
    this.sock?.destroy();
    this.sock = null;
  }

  private open(): Promise<Socket> {
    if (this.sock) return Promise.resolve(this.sock);
    return new Promise((resolve, reject) => {
      const s = connect(this.socketPath);
      s.setTimeout(this.timeoutMs, () => s.destroy(new Error("keyd timed out")));
      s.once("connect", () => {
        this.sock = s;
        this.buf = Buffer.alloc(0);
        resolve(s);
      });
      s.on("data", (d) => {
        this.buf = Buffer.concat([this.buf, d]);
        this.waiters.splice(0).forEach((w) => w());
      });
      const fail = (e?: Error) => {
        if (this.sock === s) this.sock = null;
        this.waiters.splice(0).forEach((w) => w());
        reject(e ?? new Error("keyd closed the connection"));
      };
      s.once("error", fail);
      s.once("close", () => fail());
    });
  }

  private async read(sock: Socket, n: number): Promise<Buffer> {
    while (this.buf.length < n) {
      if (sock.destroyed) throw new Error("keyd closed the connection");
      await new Promise<void>((r) => this.waiters.push(r));
    }
    const out = this.buf.subarray(0, n);
    this.buf = this.buf.subarray(n);
    return out;
  }

  private call(op: "S" | "P", body: Buffer): Promise<string> {
    const attempt = async (): Promise<string> => {
      const sock = await this.open();
      const head = Buffer.alloc(5);
      head.write(op, 0, "ascii");
      head.writeUInt32BE(body.length, 1);
      sock.write(Buffer.concat([head, body]));
      const n = (await this.read(sock, 4)).readUInt32BE(0);
      if (n === 0) throw new Error("keyd refused the request");
      return (await this.read(sock, n)).toString("utf8");
    };
    const run = async () => {
      try {
        return await attempt();
      } catch (e) {
        this.close();
        if (e instanceof Error && e.message === "keyd refused the request") throw e;
        return attempt(); // one reconnect, as the Python client does
      }
    };
    const p = this.chain.then(run, run);
    this.chain = p.catch(() => undefined);
    return p;
  }
}
