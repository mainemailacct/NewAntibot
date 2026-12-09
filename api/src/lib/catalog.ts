import { createHash } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { z } from "zod";

const here = dirname(fileURLToPath(import.meta.url));

/** One registered signal definition (`contracts/signal-catalog.json`, architecture 15.9). */
export interface SignalDef {
  id: string;
  layer: number;
  defaultWeight: number;
  category: string;
  description: string;
  veto: "none" | "allow" | "bot";
}

const defSchema = z.object({
  id: z.string().min(1),
  layer: z.number().int().min(1).max(8),
  defaultWeight: z.number(),
  category: z.string(),
  description: z.string(),
  veto: z.enum(["none", "allow", "bot"]),
});

export interface Catalog {
  signals: readonly SignalDef[];
  ids: ReadonlySet<string>;
  /** Strong ETag of the file content. */
  etag: string;
  /** JSON body served by `GET /signals` (serialized once). */
  json: string;
}

/** Locate contracts/signal-catalog.json: explicit path, else walk up from this file. */
function findCatalog(override?: string): string {
  if (override) return resolve(override);
  let dir = here;
  for (let i = 0; i < 7; i++) {
    const p = join(dir, "contracts", "signal-catalog.json");
    if (existsSync(p)) return p;
    dir = dirname(dir);
  }
  throw new Error("contracts/signal-catalog.json not found (set AB_SIGNAL_CATALOG_PATH)");
}

const cache = new Map<string, Catalog>();

/** Load (once per path) and validate the signal catalogue; throws on a missing or malformed file. */
export function loadCatalog(path?: string): Catalog {
  const file = findCatalog(path);
  const hit = cache.get(file);
  if (hit) return hit;
  const raw = readFileSync(file);
  const signals = z.array(defSchema).min(1).parse(JSON.parse(raw.toString("utf8"))) as SignalDef[];
  signals.sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
  const cat: Catalog = {
    signals,
    ids: new Set(signals.map((s) => s.id)),
    etag: `"${createHash("sha256").update(raw).digest("hex").slice(0, 32)}"`,
    json: JSON.stringify(signals),
  };
  cache.set(file, cat);
  return cat;
}
