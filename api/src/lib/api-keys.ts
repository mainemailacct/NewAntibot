import { and, eq } from "drizzle-orm";
import type { Redis } from "ioredis";
import type { Db } from "../db/index.js";
import { apiKeys, memberships } from "../db/schema.js";
import type { Role } from "../types/fastify.js";
import { randomAlnum, safeEqual, sha256Hex } from "./crypto.js";

export const API_KEY_SCOPES = ["links:read", "links:write", "analytics:read", "whitelist:write", "conversions:write", "risk:write", "alerts:write", "labels:harness"] as const;
/** Dev-only scope: lets the test harness post ground-truth labels (`POST /v1/analytics/labels` with `source: harness`). Keys with it can only be created when AB_ENV=dev. */
export const HARNESS_SCOPE = "labels:harness" as const;
export type ApiKeyScope = (typeof API_KEY_SCOPES)[number];

const KEY_RE = /^ab_([A-Za-z0-9]{8})_([A-Za-z0-9]{32})$/;

/** Generate a new key `ab_<8>_<32>` with its prefix and SHA-256 hash. */
export function generateApiKey(): { key: string; prefix: string; hash: string } {
  const prefix = randomAlnum(8);
  const key = `ab_${prefix}_${randomAlnum(32)}`;
  return { key, prefix, hash: sha256Hex(key) };
}

/**
 * Scope required for a request, or null when API keys are not accepted on the route (default deny).
 *
 * Scope <-> route map (`url` is the Fastify route pattern, e.g. `/v1/links/:id`):
 *  - `links:read`      GET    /v1/links, /v1/links/:id, /v1/links/:id/qr (any GET under /v1/links)
 *  - `links:write`     POST/PATCH/PUT/DELETE under /v1/links
 *  - `analytics:read`  GET    /v1/analytics/*, /v1/stream/*, /v1/signals
 *  - `labels:harness`  POST   /v1/analytics/labels (dev only; the key then also carries `request.apiKey.scopes` for the harness-source check)
 *  - `conversions:write` POST /v1/conversions (server postback; GET /v1/analytics/conversions needs `analytics:read`)
 *  - `risk:write`      POST   /v1/risk/login (credential-abuse scoring of the operator's own logins)
 *  - `alerts:write`    every method under /v1/alerts (a write scope that also allows reading; writes additionally need the creator's role admin+)
 *  - `whitelist:write` every method under /v1/whitelist (a write scope that also allows reading the list)
 * Everything else (auth, org/members, api-keys, admin, domains, audit-log, abuse reports, privacy, analytics writes other than harness labels) is session-only and answers 403 `api_key_not_allowed` to a key.
 */
export function requiredScope(method: string, url: string): ApiKeyScope | null {
  const m = method.toUpperCase();
  const read = m === "GET" || m === "HEAD";
  const under = (p: string) => url === p || url.startsWith(`${p}/`);
  if (under("/v1/links")) return read ? "links:read" : "links:write";
  if (url === "/v1/analytics/labels" && m === "POST") return HARNESS_SCOPE;
  if (under("/v1/analytics") || under("/v1/stream") || url === "/v1/signals") return read ? "analytics:read" : null;
  if (url === "/v1/conversions" && m === "POST") return "conversions:write";
  if (url === "/v1/risk/login" && m === "POST") return "risk:write";
  if (under("/v1/alerts")) return "alerts:write";
  if (under("/v1/whitelist")) return "whitelist:write";
  return null;
}

export interface ResolvedKey {
  id: string;
  orgId: string;
  userId: string;
  role: Role;
  scopes: string[];
  lastUsedAt: Date | null;
}

/**
 * Look a presented key up by prefix and compare the SHA-256 in constant time. Returns null for malformed, unknown,
 * revoked or expired keys, and when the creator is no longer a member of the org (the key acts with the creator's
 * current role, so demotions apply immediately).
 */
export async function resolveApiKey(db: Db, presented: string, now = new Date()): Promise<ResolvedKey | null> {
  const m = KEY_RE.exec(presented);
  if (!m) return null;
  const [row] = await db.select().from(apiKeys).where(eq(apiKeys.prefix, m[1] ?? "")).limit(1);
  // Compare against a dummy hash when unknown so lookup timing does not reveal prefix existence.
  const ok = safeEqual(row?.keyHash ?? sha256Hex("none"), sha256Hex(presented));
  if (!row || !ok || row.revokedAt || (row.expiresAt && row.expiresAt <= now)) return null;
  const [mem] = await db
    .select({ role: memberships.role })
    .from(memberships)
    .where(and(eq(memberships.userId, row.createdBy), eq(memberships.orgId, row.orgId)))
    .limit(1);
  if (!mem) return null;
  return {
    id: row.id,
    orgId: row.orgId,
    userId: row.createdBy,
    role: mem.role,
    scopes: row.scopes,
    lastUsedAt: row.lastUsedAt,
  };
}

/** Fixed-window per-key rate limit in Redis. Returns the remaining retry delay in ms when over the limit, else 0. */
export async function keyRateLimit(redis: Redis, keyId: string, max: number, nowMs = Date.now()): Promise<number> {
  const window = 60_000;
  const k = `ab:rl:apikey:${keyId}:${Math.floor(nowMs / window)}`;
  const n = await redis.incr(k);
  if (n === 1) await redis.pexpire(k, window + 1000);
  return n > max ? window - (nowMs % window) : 0;
}
