/**
 * Ed25519 keys and signatures, compatible with kizari/crypto.py.
 *
 * Text forms: a public key is "ed25519:<base64url raw 32 bytes>", a signature
 * is "ed25519:<base64url 64 bytes>", unpadded. A key id is the first 16 hex
 * digits of the SHA-256 of the raw public key: "sha256:0123456789abcdef".
 * A key file (from `kizari keygen`) holds the raw 32-byte seed.
 */
import {
  createPrivateKey,
  createPublicKey,
  randomBytes,
  sign as edSign,
  verify as edVerify,
  type KeyObject,
} from "node:crypto";
import { readFileSync, statSync } from "node:fs";
import { sha256Hex } from "./canonical.ts";

export const SIG_PREFIX = "ed25519:";
const PKCS8_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");
const SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

/** Anything that can sign: an in-process key, the keyd sidecar, a KMS. */
export interface Signer {
  readonly keyId: string;
  /** The public key, when the signer can tell it; written into run.start. */
  readonly publicKey?: PublicKey;
  /** Return "ed25519:<base64url>" over the message bytes. */
  sign(message: Uint8Array): string | Promise<string>;
}

export class PublicKey {
  readonly raw: Buffer;
  private readonly key: KeyObject;

  constructor(raw: Uint8Array) {
    if (raw.length !== 32) throw new RangeError("Ed25519 public key must be 32 bytes");
    this.raw = Buffer.from(raw);
    this.key = createPublicKey({ key: Buffer.concat([SPKI_PREFIX, this.raw]), format: "der", type: "spki" });
  }

  get keyId(): string {
    return sha256Hex(this.raw).slice(0, "sha256:".length + 16);
  }

  toText(): string {
    return SIG_PREFIX + this.raw.toString("base64url");
  }

  static fromText(text: string): PublicKey {
    if (!text.startsWith(SIG_PREFIX)) throw new Error("public key must start with 'ed25519:'");
    return new PublicKey(Buffer.from(text.slice(SIG_PREFIX.length), "base64url"));
  }

  verify(message: Uint8Array, sig: string): boolean {
    if (typeof sig !== "string" || !sig.startsWith(SIG_PREFIX)) return false;
    const raw = Buffer.from(sig.slice(SIG_PREFIX.length), "base64url");
    if (raw.length !== 64) return false;
    try {
      return edVerify(null, message, this.key, raw);
    } catch {
      return false;
    }
  }
}

/** In-memory Ed25519 signer. For tests, demos and local recording, not for production agent processes. */
export class LocalSigner implements Signer {
  readonly publicKey: PublicKey;
  private readonly key: KeyObject;

  private constructor(seed: Uint8Array) {
    if (seed.length !== 32) throw new RangeError("an Ed25519 seed is 32 bytes");
    this.key = createPrivateKey({ key: Buffer.concat([PKCS8_PREFIX, Buffer.from(seed)]), format: "der", type: "pkcs8" });
    const spki = createPublicKey(this.key).export({ format: "der", type: "spki" });
    this.publicKey = new PublicKey(spki.subarray(spki.length - 32));
  }

  static fromSeed(seed: Uint8Array): LocalSigner {
    return new LocalSigner(seed);
  }

  static generate(): LocalSigner {
    return new LocalSigner(randomBytes(32));
  }

  /** Load a raw 32-byte seed, refusing a file that group or others can read (as `kizari keyd` does). */
  static fromKeyFile(path: string, { checkMode = true }: { checkMode?: boolean } = {}): LocalSigner {
    if (checkMode && process.platform !== "win32") {
      const mode = statSync(path).mode & 0o777;
      if (mode & 0o077) throw new Error(`${path} must not be readable by group or others (mode ${mode.toString(8)})`);
    }
    return new LocalSigner(readFileSync(path));
  }

  get keyId(): string {
    return this.publicKey.keyId;
  }

  sign(message: Uint8Array): string {
    return SIG_PREFIX + edSign(null, message, this.key).toString("base64url");
  }
}
