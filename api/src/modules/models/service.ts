import { ConfigEventsChannel, ModelActiveKey, ModelChangedEventType, type ModelRegistry } from "@antibot/contracts";
import { createHash } from "node:crypto";
import { readFile, readdir } from "node:fs/promises";
import { join } from "node:path";
import type { Redis } from "ioredis";
import { notFound, unprocessable } from "../../lib/errors.js";

/** Same rule as the edge registry (decision/model/registry): a version is a plain directory name. */
export const VERSION_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
const MAX_MODEL_BYTES = 64 << 20;

export interface ModelMeta {
  version: string;
  sha256: string;
  createdAt: string;
  deployable: boolean | null;
  synthetic: boolean | null;
  metrics: Record<string, unknown> | null;
  thresholds: Record<string, { challenge: number; bot: number }> | null;
}

async function readJson(path: string): Promise<Record<string, unknown> | null> {
  try {
    const v: unknown = JSON.parse(await readFile(path, "utf8"));
    return typeof v === "object" && v !== null && !Array.isArray(v) ? (v as Record<string, unknown>) : null;
  } catch {
    return null;
  }
}

/** `<dir>/<version>/meta.json` parsed leniently (null when missing or not an object). */
export async function readMeta(dir: string, version: string): Promise<ModelMeta | null> {
  if (!VERSION_RE.test(version)) return null;
  const m = await readJson(join(dir, version, "meta.json"));
  if (!m) return null;
  const sha = typeof m.sha256 === "string" ? m.sha256.toLowerCase() : "";
  if (!/^[0-9a-f]{64}$/.test(sha)) return null;
  return {
    version,
    sha256: sha,
    createdAt: typeof m.createdAt === "string" && Number.isFinite(Date.parse(m.createdAt)) ? new Date(m.createdAt).toISOString() : new Date(0).toISOString(),
    deployable: typeof m.deployable === "boolean" ? m.deployable : null,
    synthetic: typeof m.synthetic === "boolean" ? m.synthetic : null,
    metrics: typeof m.metrics === "object" && m.metrics !== null ? (m.metrics as Record<string, unknown>) : null,
    thresholds: typeof m.thresholds === "object" && m.thresholds !== null ? (m.thresholds as ModelMeta["thresholds"]) : null,
  };
}

/** Every model directory with a readable meta.json, newest first. */
export async function listMetas(dir: string): Promise<ModelMeta[]> {
  let names: string[];
  try {
    names = await readdir(dir);
  } catch {
    return [];
  }
  const metas = (await Promise.all(names.filter((n) => VERSION_RE.test(n)).map((n) => readMeta(dir, n)))).filter((m): m is ModelMeta => m !== null);
  return metas.sort((a, b) => (a.createdAt === b.createdAt ? (a.version < b.version ? 1 : -1) : a.createdAt < b.createdAt ? 1 : -1));
}

/** Current `ab:model:active` (null when absent or unreadable). */
export async function readActive(redis: Redis): Promise<ModelRegistry | null> {
  const raw = await redis.get(ModelActiveKey);
  if (!raw) return null;
  try {
    const v = JSON.parse(raw) as ModelRegistry;
    return typeof v.version === "string" ? v : null;
  } catch {
    return null;
  }
}

/** API representation of a model (contracts/openapi.yaml `Model`, plus meta extras). */
export function toApiModel(m: ModelMeta, active: ModelRegistry | null) {
  const isActive = active?.version === m.version;
  return {
    version: m.version,
    sha256: m.sha256,
    file: "model.json",
    createdAt: m.createdAt,
    active: isActive,
    mode: isActive ? active.mode : null,
    activeOrgs: isActive ? (active.activeOrgs ?? []) : [],
    deployable: m.deployable,
    synthetic: m.synthetic,
    metrics: m.metrics,
    thresholds: m.thresholds,
  };
}

/**
 * Activate a model: verify the model file against the sha256 of `meta.json`, write `ab:model:active` exactly as the Go registry
 * marshals `contract.ModelRegistry` (`{"version","sha256","file","mode"[,"activeOrgs"]}`, `activeOrgs` omitted when empty = every org)
 * and publish `{"type":"model.changed"}` on `ab:config:events`.
 */
export async function activateModel(
  redis: Redis, dir: string, version: string, mode: "shadow" | "active", activeOrgs: string[] | undefined,
): Promise<{ registry: ModelRegistry; meta: ModelMeta }> {
  const meta = await readMeta(dir, version);
  if (!meta) throw notFound("Unknown model");
  if (mode === "active" && meta.deployable === false) {
    throw unprocessable("This model failed the deployability gate; it can only run in shadow", "model_not_deployable");
  }
  let data: Buffer;
  try {
    data = await readFile(join(dir, version, "model.json"));
  } catch {
    throw notFound("Model file not found");
  }
  if (data.length > MAX_MODEL_BYTES) throw unprocessable("Model file too large", "model_invalid");
  if (createHash("sha256").update(data).digest("hex") !== meta.sha256) {
    throw unprocessable("model.json does not match the sha256 in meta.json", "model_integrity");
  }
  const orgs = [...new Set(activeOrgs ?? [])];
  const registry: ModelRegistry = {
    version, sha256: meta.sha256, file: "model.json", mode,
    ...(orgs.length > 0 ? { activeOrgs: orgs } : {}),
  };
  await redis
    .multi()
    .set(ModelActiveKey, JSON.stringify(registry))
    .publish(ConfigEventsChannel, JSON.stringify({ type: ModelChangedEventType }))
    .exec();
  return { registry, meta };
}
