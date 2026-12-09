import { hash64 } from "../util.js";

/** Containers whose member names are data (probe timings): their children are not renamed and not validated by the edge. */
export const DYNAMIC_PATHS: readonly string[] = ["perf.probes"];

/** Per-variant field name of a payload key path: 5 base-36 characters derived from the variant seed and the dotted path. */
export function fieldName(seed: number, path: string): string {
  return parseInt(hash64(seed + "|" + path).slice(0, 10), 16).toString(36).slice(0, 5).padStart(5, "a");
}

/** Return a copy of `v` with every object key renamed by path (arrays do not add a path segment). Pure. */
export function renameKeys(v: unknown, seed: number, path = ""): unknown {
  if (Array.isArray(v)) return v.map((x) => renameKeys(x, seed, path));
  if (v === null || typeof v !== "object") return v;
  const o = v as Record<string, unknown>;
  const out: Record<string, unknown> = {};
  const dynamic = DYNAMIC_PATHS.indexOf(path) >= 0;
  for (const k of Object.keys(o)) {
    if (dynamic) out[k] = o[k];
    else {
      const p = path ? path + "." + k : k;
      out[fieldName(seed, p)] = renameKeys(o[k], seed, p);
    }
  }
  return out;
}
