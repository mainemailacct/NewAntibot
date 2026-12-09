/** Flattens a nested metrics object (meta.json) into `path -> value` rows, depth-limited, numbers and strings/booleans only. */
export function flattenMetrics(m: Record<string, unknown> | undefined, prefix = "", depth = 0): { key: string; value: string }[] {
  if (!m) return [];
  const out: { key: string; value: string }[] = [];
  for (const [k, v] of Object.entries(m)) {
    const key = prefix ? `${prefix}.${k}` : k;
    if (typeof v === "number") out.push({ key, value: Number.isInteger(v) ? String(v) : v.toFixed(4).replace(/0+$/, "").replace(/\.$/, "") });
    else if (typeof v === "string" || typeof v === "boolean") out.push({ key, value: String(v) });
    else if (v && typeof v === "object" && !Array.isArray(v) && depth < 2) out.push(...flattenMetrics(v as Record<string, unknown>, key, depth + 1));
  }
  return out;
}

export interface ActivationInput {
  mode: "shadow" | "active";
  /** Comma / whitespace separated org ids (only meaningful for mode active). */
  orgs: string;
}

const ORG_ID = /^[A-Za-z0-9_-]{1,64}$|^\*$/;

/** Parses the org list; an empty list means every org is active. */
export function parseOrgs(s: string): { ids: string[]; invalid: string[] } {
  const ids = [...new Set(s.split(/[\s,]+/).filter(Boolean))];
  return { ids, invalid: ids.filter((i) => !ORG_ID.test(i)) };
}

/** Validation of the activation form; returns a message or null. */
export function validateActivation(a: ActivationInput, opts: { deployable?: boolean }): string | null {
  if (a.mode === "active" && opts.deployable === false) return "This model is not deployable (human false positives above the limit). It can only run in shadow.";
  if (a.mode === "active") {
    const { invalid } = parseOrgs(a.orgs);
    if (invalid.length > 0) return `Not a valid organisation id: ${invalid[0]}`;
  }
  return null;
}

/** Sentence shown in the confirmation dialog. */
export function activationSummary(version: string, a: ActivationInput): string {
  if (a.mode === "shadow") return `${version} will run in shadow for every organisation: its score is computed and logged but never changes a decision.`;
  const { ids } = parseOrgs(a.orgs);
  if (ids.length === 0) return `${version} will be active for every organisation: its score is added to every decision.`;
  return `${version} will be active for ${ids.length} organisation${ids.length === 1 ? "" : "s"} (${ids.join(", ")}). All other organisations run it in shadow.`;
}
