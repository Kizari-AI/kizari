/**
 * End customers: whom a run served. The same label as the Python package
 * (kizari.customers): run.start gets a `customer` object with `id`, `account`
 * (a person's business, when there is one), `kind` and `hashed`.
 *
 * Hashing is off unless a salt is given (`customerSalt`, or the
 * KIZARI_CUSTOMER_SALT environment variable). With a salt, each id becomes
 * `h1:` and the hex HMAC-SHA256 of its UTF-8 bytes under the salt, computed
 * here; the salt is never sent. A plain hash is not used, because a plain hash
 * of an email address or a short id can be found again by hashing guesses.
 *
 * A label shows that the recorder said the run was for this end customer. It
 * does not show that every run for that customer was labelled.
 */
import { AsyncLocalStorage } from "node:async_hooks";
import { createHmac } from "node:crypto";

export const SALT_ENV = "KIZARI_CUSTOMER_SALT";
export const CUSTOMER_KINDS = ["organisation", "person"] as const;
export type CustomerKind = (typeof CUSTOMER_KINDS)[number];
const MAX_ID = 128;
const MIN_SALT = 16;

export class CustomerError extends Error {}

/** `id` is the company's own id; `account` is the business a person belongs to. */
export interface Customer {
  id: string;
  account?: string;
  kind?: CustomerKind;
}

export interface CustomerLabel {
  id: string;
  account?: string;
  kind: CustomerKind;
  hashed: boolean;
}

const current = new AsyncLocalStorage<Customer>();

function checkId(value: unknown, what: string): string {
  if (typeof value !== "string" || value.trim() === "") throw new CustomerError(`customer ${what} must be a non-empty string`);
  if ([...value].length > MAX_ID) throw new CustomerError(`customer ${what} is longer than ${MAX_ID} characters`);
  // eslint-disable-next-line no-control-regex
  if (/[\u0000-\u001f\u007f]/.test(value)) throw new CustomerError(`customer ${what} has a control character`);
  return value;
}

export function asCustomer(value: unknown): Customer {
  let c: Customer;
  if (typeof value === "string") c = { id: value };
  else if (value !== null && typeof value === "object" && !Array.isArray(value)) {
    const unknown = Object.keys(value).filter((k) => !["id", "account", "kind"].includes(k)).sort();
    if (unknown.length) throw new CustomerError(`customer has an unknown key '${unknown[0]}'; it may give id, account and kind`);
    const v = value as Record<string, unknown>;
    c = { id: v.id as string };
    if (v.account !== undefined && v.account !== null) c.account = v.account as string;
    if (v.kind !== undefined && v.kind !== null) c.kind = v.kind as CustomerKind;
  } else {
    throw new CustomerError("customer must be an id (a string) or an object with id, account and kind");
  }
  checkId(c.id, "id");
  if (c.account !== undefined) {
    checkId(c.account, "account");
    if (c.account === c.id) throw new CustomerError("customer account must differ from its id");
  }
  if (c.kind !== undefined && !CUSTOMER_KINDS.includes(c.kind)) {
    throw new CustomerError("customer kind must be 'organisation' or 'person'");
  }
  return c;
}

/** The salt to hash with: the one given, else KIZARI_CUSTOMER_SALT, else undefined (no hashing). */
export function saltBytes(salt?: string | Uint8Array | null): Buffer | undefined {
  const s = salt ?? (process.env[SALT_ENV] || undefined);
  if (s === undefined || s === null) return undefined;
  const raw = typeof s === "string" ? Buffer.from(s, "utf8") : Buffer.from(s);
  if (raw.length < MIN_SALT) throw new CustomerError(`the customer salt must be at least ${MIN_SALT} bytes`);
  return raw;
}

/** The key an id is recorded under when hashing is on. Same id and salt, same key. */
export function customerKey(rawId: string, salt: string | Uint8Array): string {
  const key = saltBytes(salt)!;
  checkId(rawId, "id");
  return "h1:" + createHmac("sha256", key).update(Buffer.from(rawId, "utf8")).digest("hex");
}

/** The `customer` object written into run.start. */
export function customerLabel(value: unknown, salt?: Buffer): CustomerLabel {
  const c = asCustomer(value);
  const kind: CustomerKind = c.kind ?? (c.account !== undefined ? "person" : "organisation");
  const put = (v: string) => (salt === undefined ? v : customerKey(v, salt));
  const out: CustomerLabel = { id: put(c.id), kind, hashed: salt !== undefined };
  if (c.account !== undefined) out.account = put(c.account);
  return out;
}

/**
 * Runs started inside fn (by recorder.run, recorder.startRun or an
 * integration) are for this end customer unless they name another.
 */
export function withCustomer<T>(customer: string | Customer, fn: () => T): T {
  return current.run(asCustomer(customer), fn);
}

export function currentCustomer(): Customer | undefined {
  return current.getStore();
}
