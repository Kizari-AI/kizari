/**
 * Who ran: the parts of an agent's identity that are not its id (the same rules as
 * kizari.identity in the Python package).
 *
 * environment: where the run happened (production, staging, synthetic).
 * instance: which copy of the agent ran (a session, pod or deployment id).
 * groups: labels for the agent's job (refunds, support). A label adds the agent to a group;
 * it never takes it out of one.
 *
 * Keep agentId the same for every run. A part that changes per session belongs in instance;
 * a part that names your own customer belongs in the customer label.
 */

export const MAX_GROUPS = 10;
const GROUP = /^[a-z0-9][a-z0-9_-]{0,39}$/;
const LABEL = /^[A-Za-z0-9][A-Za-z0-9._:/-]{0,63}$/;
const UUID = /[0-9a-fA-F]{8}-?[0-9a-fA-F]{4}-?[0-9a-fA-F]{4}-?[0-9a-fA-F]{4}-?[0-9a-fA-F]{12}$/;
const HEX = /^[0-9a-fA-F]{8,}$/;
const DIGITS = /^[0-9]{6,}$/;

export function cleanLabel(value: unknown, what: string): string | undefined {
  if (value === undefined || value === null || value === "") return undefined;
  if (typeof value !== "string" || !LABEL.test(value)) {
    throw new Error(`${what} must be 1 to 64 letters, digits or . _ : / - and start with a letter or digit`);
  }
  return value;
}

export function cleanGroups(values: unknown): string[] {
  if (values === undefined || values === null) return [];
  const list = typeof values === "string" ? [values] : values;
  if (!Array.isArray(list)) throw new Error("groups must be a list of names");
  const out: string[] = [];
  for (const v of list) {
    if (typeof v !== "string" || !GROUP.test(v.toLowerCase())) {
      throw new Error(`group ${JSON.stringify(v)} must be 1 to 40 lower case letters, digits, _ or -, starting with a letter or digit`);
    }
    if (!out.includes(v.toLowerCase())) out.push(v.toLowerCase());
  }
  if (out.length > MAX_GROUPS) throw new Error(`a run may name at most ${MAX_GROUPS} groups`);
  return out;
}

/** The end of an agent id when it looks like a per session or per customer part, else null. */
export function suffixHint(agentId: string): string | null {
  if (typeof agentId !== "string" || !agentId) return null;
  const m = UUID.exec(agentId);
  if (m && m.index > 0 && "-_.:".includes(agentId[m.index - 1])) return m[0];
  const parts = agentId.split(/[-_.:]/);
  if (parts.length < 2) return null;
  const tail = parts[parts.length - 1];
  if (DIGITS.test(tail) || (HEX.test(tail) && /[0-9]/.test(tail))) return tail;
  return null;
}

export function suffixWarning(agentId: string): string | null {
  const tail = suffixHint(agentId);
  if (tail === null) return null;
  return `kizari: agentId ${JSON.stringify(agentId)} ends in ${JSON.stringify(tail)}, which looks like a per session or per customer part. Each distinct id is listed as its own agent. Keep agentId the same for every run and pass the changing part as instance (a session, pod or deployment) or customer (your customer; see the end customers guide).`;
}
