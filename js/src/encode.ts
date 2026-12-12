/** Turn arbitrary agent values into JSON-safe payloads (mirrors kizari/recorder/encode.py). */
import { canonicalBytes } from "./canonical.ts";
import type { Redactor } from "./redact.ts";

const MAX_DEPTH = 64;

export function toJsonable(v: unknown, depth = 0, seen: WeakSet<object> = new WeakSet()): unknown {
  if (depth > MAX_DEPTH) return { $truncated: "max depth" };
  if (v === null || v === undefined) return null;
  switch (typeof v) {
    case "boolean":
    case "string":
      return v;
    case "number":
      if (Number.isFinite(v)) return v;
      return { $float: Number.isNaN(v) ? "nan" : v > 0 ? "inf" : "-inf" };
    case "bigint":
      return v;
    case "function":
    case "symbol":
      return { $repr: String(v).slice(0, 2000), $type: typeof v };
  }
  const obj = v as object;
  if (seen.has(obj)) return { $truncated: "cycle" };
  seen.add(obj);
  try {
    if (obj instanceof Date) return Number.isNaN(obj.getTime()) ? null : obj.toISOString();
    if (obj instanceof Uint8Array) return { $bytes: Buffer.from(obj).toString("base64") };
    if (obj instanceof ArrayBuffer) return { $bytes: Buffer.from(obj).toString("base64") };
    if (ArrayBuffer.isView(obj)) {
      return { $bytes: Buffer.from(obj.buffer, obj.byteOffset, obj.byteLength).toString("base64") };
    }
    if (obj instanceof Error) {
      return { $error: obj.name, message: obj.message };
    }
    if (Array.isArray(obj)) return obj.map((x) => toJsonable(x, depth + 1, seen));
    if (obj instanceof Set) return [...obj].map((x) => toJsonable(x, depth + 1, seen));
    if (obj instanceof Map) {
      const out: Record<string, unknown> = {};
      for (const [k, x] of obj) out[String(k)] = toJsonable(x, depth + 1, seen);
      return out;
    }
    const toJSON = (obj as { toJSON?: unknown }).toJSON;
    if (typeof toJSON === "function") return toJsonable(toJSON.call(obj), depth + 1, seen);
    const out: Record<string, unknown> = {};
    for (const [k, x] of Object.entries(obj)) {
      if (x === undefined || typeof x === "function" || typeof x === "symbol") continue; // as JSON.stringify does
      out[k] = toJsonable(x, depth + 1, seen);
    }
    return out;
  } finally {
    seen.delete(obj);
  }
}

export function encodePayload(payload: unknown, redactor: Redactor | undefined, eventType: string): Uint8Array {
  let value = toJsonable(payload);
  if (redactor) value = redactor.apply(eventType, value);
  return canonicalBytes(value);
}
