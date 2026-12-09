import type { TargetingRule } from "./types";

export const DEVICES = ["mobile", "tablet", "desktop", "bot", "unknown"] as const;
export const OSES = ["ios", "android", "windows", "macos", "linux", "chromeos", "other"] as const;

/** Rules in evaluation order (priority desc, stable). */
export function sortRules(rules: TargetingRule[]): TargetingRule[] {
  return rules.map((r, i) => ({ r, i })).sort((a, b) => b.r.priority - a.r.priority || a.i - b.i).map((x) => x.r);
}

/** Re-assigns priorities 10 apart so list order == evaluation order. */
export function renumber(rules: TargetingRule[]): TargetingRule[] {
  const n = rules.length;
  return rules.map((r, i) => ({ ...r, priority: (n - i) * 10 }));
}

/** Moves the rule at `index` by `delta` (-1 up / +1 down) in evaluation order. */
export function moveRule(rules: TargetingRule[], index: number, delta: -1 | 1): TargetingRule[] {
  const sorted = sortRules(rules);
  const j = index + delta;
  if (index < 0 || j < 0 || index >= sorted.length || j >= sorted.length) return rules;
  const next = [...sorted];
  const [item] = next.splice(index, 1);
  if (!item) return rules;
  next.splice(j, 0, item);
  return renumber(next);
}

export function newRule(rules: TargetingRule[]): TargetingRule {
  const top = rules.reduce((m, r) => Math.max(m, r.priority), 0);
  let n = rules.length + 1;
  while (rules.some((r) => r.id === `r${n}`)) n++;
  return { id: `r${n}`, priority: top + 10, match: {}, destinationUrl: "" };
}
