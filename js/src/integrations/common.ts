/** Helpers shared by the framework integrations (same rules as kizari/integrations/_common.py). */
import { currentRun, type Run } from "../recorder.ts";

/**
 * The run to write to: the one given, else the run current in this async
 * context. A run that has already ended counts as absent, so a late callback
 * from a framework never throws into the agent.
 */
export function targetRun(explicit?: Run | null): Run | undefined {
  const run = explicit ?? currentRun();
  if (!run || run.closed) return undefined;
  return run;
}

/**
 * Tool arguments often arrive as JSON text. Parse it without changing any
 * value, keeping its structure so redaction still sees every field: an integer
 * beyond 2^53 becomes a BigInt (written as the same digits), and a number the
 * recorder would write differently (0.10000000000000001, 1e400) becomes
 * `{"$number": "<the original text>"}`. Text that is not JSON is kept as is.
 */
export function parseJson(value: unknown): unknown {
  if (typeof value !== "string") return value;
  try {
    return new ExactJsonParser(value).parse();
  } catch {
    return value;
  }
}

const NUMBER = /-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?/y;
const STRING = /"(?:[^"\\\u0000-\u001f]|\\(?:["\\/bfnrt]|u[0-9a-fA-F]{4}))*"/y;

/** A JSON parser that keeps every number exact (JSON.parse rounds them silently). */
class ExactJsonParser {
  private i = 0;
  private readonly text: string;
  constructor(text: string) {
    this.text = text;
  }

  parse(): unknown {
    const v = this.value();
    this.ws();
    if (this.i !== this.text.length) throw new SyntaxError("trailing text");
    return v;
  }

  private ws(): void {
    while (this.i < this.text.length && " \t\n\r".includes(this.text[this.i])) this.i++;
  }

  private match(re: RegExp): string | null {
    re.lastIndex = this.i;
    const m = re.exec(this.text);
    if (!m) return null;
    this.i = re.lastIndex;
    return m[0];
  }

  private value(): unknown {
    this.ws();
    const c = this.text[this.i];
    if (c === "{") {
      this.i++;
      const obj: Record<string, unknown> = {};
      this.ws();
      if (this.text[this.i] === "}") { this.i++; return obj; }
      for (;;) {
        this.ws();
        const k = this.match(STRING);
        if (k === null) throw new SyntaxError("expected a key");
        this.ws();
        if (this.text[this.i++] !== ":") throw new SyntaxError("expected ':'");
        // an own property even for "__proto__", as JSON.parse does
        Object.defineProperty(obj, JSON.parse(k), { value: this.value(), enumerable: true, writable: true, configurable: true });
        this.ws();
        const d = this.text[this.i++];
        if (d === "}") return obj;
        if (d !== ",") throw new SyntaxError("expected ',' or '}'");
      }
    }
    if (c === "[") {
      this.i++;
      const arr: unknown[] = [];
      this.ws();
      if (this.text[this.i] === "]") { this.i++; return arr; }
      for (;;) {
        arr.push(this.value());
        this.ws();
        const d = this.text[this.i++];
        if (d === "]") return arr;
        if (d !== ",") throw new SyntaxError("expected ',' or ']'");
      }
    }
    if (c === "\"") {
      const t = this.match(STRING);
      if (t === null) throw new SyntaxError("bad string");
      return JSON.parse(t);
    }
    for (const [word, v] of [["true", true], ["false", false], ["null", null]] as const) {
      if (this.text.startsWith(word, this.i)) { this.i += word.length; return v; }
    }
    const tok = this.match(NUMBER);
    if (tok === null) throw new SyntaxError("unexpected character");
    return exactNumber(tok);
  }
}

/** Sign, significant digits and decimal exponent: equal for two spellings of the same number. */
function decimalKey(text: string): string | null {
  const m = /^(-?)(\d+)(?:\.(\d+))?(?:[eE]([+-]?\d+))?$/.exec(text);
  if (!m) return null;
  const digits = m[2] + (m[3] ?? "");
  const first = digits.search(/[1-9]/);
  if (first < 0) return "0";
  const sig = digits.slice(first).replace(/0+$/, "");
  return `${m[1]}${sig}e${m[2].length + Number(m[4] ?? 0) - first - 1}`;
}

function exactNumber(tok: string): number | bigint | { $number: string } {
  const n = Number(tok);
  if (/^-?\d+$/.test(tok) && !Number.isSafeInteger(n)) return BigInt(tok);
  // The recorder writes a number as JSON.stringify does; keep it only if that names the same value.
  if (Number.isFinite(n) && decimalKey(JSON.stringify(n)) === decimalKey(tok)) return n;
  return { $number: tok };
}

/** Same actor rule as recordApproval: a bare name is a human. */
export function approverActor(approver: string): string {
  return approver.includes(":") ? approver : `human:${approver}`;
}

export function checkApprover(approver: unknown): string {
  if (typeof approver !== "string" || !approver.trim()) {
    throw new TypeError("approver must name who decides, for example 'human:ops@example.com' or 'policy:refunds'");
  }
  return approver;
}

export function errorText(e: unknown): string {
  return e instanceof Error ? `${e.name}: ${e.message}` : String(e);
}

/** Capture problems are reported, never thrown into the agent. */
export function warn(message: string): void {
  try {
    process.emitWarning(`kizari: ${message}`, { type: "KizariWarning" });
  } catch {
    // reporting must not fail either
  }
}

export function elapsedMs(t0: number): number {
  return Math.round((performance.now() - t0) * 1000) / 1000;
}
