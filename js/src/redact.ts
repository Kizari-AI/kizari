/**
 * Redaction that keeps hashes (same markers as kizari/recorder/redact.py).
 *
 * A redacted value becomes {"$redacted": "sha256:...", "rule": "field:password"},
 * where the hash is over the original value's canonical bytes. Inside strings,
 * each pattern match becomes "[redacted:<rule>:sha256:...]". If the original is
 * later disclosed, checkDisclosure proves it is the value that was recorded.
 * Redaction runs in the agent process, before the payload is stored or sent.
 */
import { canonicalBytes, sha256Hex } from "./canonical.ts";

export const DEFAULT_FIELDS: ReadonlySet<string> = new Set([
  "password", "passwd", "secret", "api_key", "apikey", "access_token", "refresh_token",
  "authorization", "ssn", "card_number", "cvv", "cvc",
]);

// The same expressions as the Python recorder (phone uses lookbehind, supported by V8).
export const PATTERNS: Record<string, string> = {
  email: "[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}",
  card: "\\b(?:\\d[ -]?){13,19}\\b",
  us_ssn: "\\b\\d{3}-\\d{2}-\\d{4}\\b",
  phone: "(?<!\\d)\\+?1?[ .-]?\\(?\\d{3}\\)?[ .-]?\\d{3}[ .-]?\\d{4}(?!\\d)",
};

export type Hook = (eventType: string, payload: unknown) => unknown;

export function valueHash(value: unknown): string {
  return sha256Hex(canonicalBytes(value));
}

export function marker(value: unknown, rule: string): { $redacted: string; rule: string } {
  return { $redacted: valueHash(value), rule };
}

export function checkDisclosure(redacted: unknown, original: unknown): boolean {
  if (redacted && typeof redacted === "object" && "$redacted" in (redacted as object)) {
    return (redacted as { $redacted: string }).$redacted === valueHash(original);
  }
  if (typeof redacted === "string") {
    const m = /^\[redacted:[^:\]]+:(sha256:[0-9a-f]{64})\]$/.exec(redacted);
    return !!m && m[1] === valueHash(original);
  }
  return false;
}

export interface RedactorOptions {
  /** Keys whose values are always redacted (case-insensitive). Default: DEFAULT_FIELDS. */
  fields?: Iterable<string>;
  /** Names from PATTERNS, or [name, regex source] pairs, applied inside strings. */
  patterns?: Array<string | [string, string]>;
  /** Run after the rules; use marker(value, rule) inside a hook to redact a value. */
  hooks?: Hook[];
}

export class Redactor {
  private readonly fields: Set<string>;
  private readonly patterns: Array<[string, RegExp]>;
  private readonly hooks: Hook[];

  constructor(opts: RedactorOptions = {}) {
    this.fields = new Set([...(opts.fields ?? DEFAULT_FIELDS)].map((f) => f.toLowerCase()));
    this.patterns = (opts.patterns ?? []).map((p) => {
      const [name, rx] = typeof p === "string" ? [p, PATTERNS[p]] : p;
      if (rx === undefined) throw new Error(`unknown redaction pattern ${p}`);
      return [name, new RegExp(rx, "g")];
    });
    this.hooks = opts.hooks ?? [];
  }

  apply(eventType: string, value: unknown): unknown {
    let out = this.walk(value);
    for (const h of this.hooks) out = h(eventType, out);
    return out;
  }

  private walk(v: unknown): unknown {
    if (Array.isArray(v)) return v.map((x) => this.walk(x));
    if (v && typeof v === "object") {
      if ("$redacted" in v) return v;
      const out: Record<string, unknown> = {};
      for (const [k, x] of Object.entries(v)) {
        out[k] = this.fields.has(k.toLowerCase()) && x !== null ? marker(x, `field:${k.toLowerCase()}`) : this.walk(x);
      }
      return out;
    }
    if (typeof v === "string" && this.patterns.length) {
      let s = v;
      for (const [name, rx] of this.patterns) {
        s = s.replace(rx, (m) => `[redacted:${name}:${valueHash(m)}]`);
      }
      return s;
    }
    return v;
  }
}
