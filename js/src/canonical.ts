/**
 * Canonical JSON and hashing, byte-for-byte the same as kizari/canonical.py:
 * UTF-8, keys sorted by Unicode code point, no insignificant whitespace,
 * non-ASCII characters left as they are, and no NaN or Infinity.
 *
 * Envelopes hold only strings, integers and nulls, so they encode the same in
 * every language. Payloads are hashed as the exact bytes that were stored, so
 * a payload only has to be encoded once, at capture time. (One difference
 * from Python that cannot matter for verification: floats are written the
 * JavaScript way, so 3.0 is "3" here and "3.0" in Python, and 1e-7 is "1e-7"
 * here and "1e-07" in Python. Integers and strings encode identically.)
 */
import { createHash } from "node:crypto";

export const HASH_PREFIX = "sha256:";

/** Compare two strings by Unicode code point, as Python's sort does. */
export function compareCodePoints(a: string, b: string): number {
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i++) {
    const x = a.charCodeAt(i);
    const y = b.charCodeAt(i);
    if (x === y) continue;
    // UTF-16 order equals code point order except where a surrogate meets U+E000..U+FFFF
    const xs = x >= 0xd800 && x <= 0xdfff;
    const ys = y >= 0xd800 && y <= 0xdfff;
    if (xs !== ys) return xs ? 1 : -1;
    return x < y ? -1 : 1;
  }
  return a.length - b.length;
}

function encode(v: unknown, out: string[]): void {
  if (v === null) {
    out.push("null");
  } else if (typeof v === "boolean") {
    out.push(v ? "true" : "false");
  } else if (typeof v === "number") {
    if (!Number.isFinite(v)) throw new TypeError("canonical JSON has no NaN or Infinity");
    out.push(Object.is(v, -0) ? "0" : JSON.stringify(v));
  } else if (typeof v === "bigint") {
    out.push(v.toString());
  } else if (typeof v === "string") {
    out.push(JSON.stringify(v));
  } else if (Array.isArray(v)) {
    out.push("[");
    v.forEach((x, i) => {
      if (i) out.push(",");
      encode(x, out);
    });
    out.push("]");
  } else if (typeof v === "object") {
    const obj = v as Record<string, unknown>;
    const keys = Object.keys(obj).sort(compareCodePoints);
    out.push("{");
    keys.forEach((k, i) => {
      if (i) out.push(",");
      out.push(JSON.stringify(k), ":");
      encode(obj[k], out);
    });
    out.push("}");
  } else {
    throw new TypeError(`canonical JSON cannot hold a ${typeof v}`);
  }
}

/** Canonical JSON text. Throws on undefined, functions, symbols, NaN and Infinity. */
export function canonicalJson(value: unknown): string {
  const out: string[] = [];
  encode(value, out);
  return out.join("");
}

export function canonicalBytes(value: unknown): Uint8Array {
  return Buffer.from(canonicalJson(value), "utf8");
}

export function sha256Hex(data: Uint8Array | string): string {
  return HASH_PREFIX + createHash("sha256").update(data).digest("hex");
}

export function hashObj(value: unknown): string {
  return sha256Hex(canonicalBytes(value));
}
