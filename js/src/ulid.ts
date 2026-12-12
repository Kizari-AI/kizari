/** ULID: 26 characters, Crockford base32, sortable by time. Same as kizari/ids.py. */
import { randomBytes } from "node:crypto";

const ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

export function newUlid(ms: number = Date.now(), rand: Uint8Array = randomBytes(10)): string {
  if (rand.length !== 10) throw new RangeError("ULID randomness must be 10 bytes");
  let value = BigInt(ms) << 80n;
  let r = 0n;
  for (const b of rand) r = (r << 8n) | BigInt(b);
  value |= r;
  const out: string[] = [];
  for (let i = 0; i < 26; i++) {
    out.push(ALPHABET[Number(value & 31n)]);
    value >>= 5n;
  }
  return out.reverse().join("");
}
