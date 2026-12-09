import { and, eq } from "drizzle-orm";
import type { FastifyReply, FastifyRequest } from "fastify";
import fp from "fastify-plugin";
import { apiKeys, memberships, orgs, users } from "../db/schema.js";
import { resolveApiKey, keyRateLimit, requiredScope } from "../lib/api-keys.js";
import { writeAudit } from "../lib/audit.js";
import { ApiError, forbidden } from "../lib/errors.js";
import { SESSION_COOKIE, loadSession } from "../lib/sessions.js";
import { isUuid } from "../lib/uuid.js";
import type { Role } from "../types/fastify.js";
import "./types.js";

const ROLES: readonly Role[] = ["owner", "admin", "member", "viewer"];
const RANK: Record<Role, number> = { viewer: 0, member: 1, admin: 2, owner: 3 };

const unauthorized = (reply: FastifyReply) =>
  reply
    .code(401)
    .send({ error: { code: "unauthorized", message: "Authentication required", details: {} } });

/**
 * Provides `app.authenticate` (signed `ab_session` cookie -> Redis session `ab:sess:{id}`, sliding 7 d TTL)
 * and `app.requireRole`. With AB_ENV=dev and AB_AUTH_STUB=1 the dev headers `X-AB-Dev-User` / `X-AB-Dev-Org`
 * (optional `X-AB-Dev-Role`, default owner) are accepted too; UUID ids get user/org rows created on first use
 * so foreign keys hold.
 */
export default fp(
  async (app) => {
    const stubEnabled = app.config.AB_ENV === "dev" && app.config.AB_AUTH_STUB;
    const ensured = new Set<string>();
    app.decorateRequest("auth");

    async function ensureStubRows(userId: string, orgId: string, role: Role): Promise<void> {
      const k = `${userId}:${orgId}:${role}`;
      if (ensured.has(k)) return;
      const { db } = app.ctx;
      await db
        .insert(users)
        .values({ id: userId, email: `${userId}@dev-stub.local`, name: "Dev stub", passwordHash: "!" })
        .onConflictDoNothing();
      await db.insert(orgs).values({ id: orgId, name: "Dev stub org" }).onConflictDoNothing();
      await db.insert(memberships).values({ userId, orgId, role }).onConflictDoNothing();
      ensured.add(k);
    }

    /** API-key path: lookup by prefix, constant-time hash compare, scope + per-key rate limit. */
    async function authenticateKey(request: FastifyRequest, reply: FastifyReply, presented: string) {
      const { db, redis } = app.ctx;
      const key = await resolveApiKey(db, presented);
      if (!key) return unauthorized(reply);
      const need = requiredScope(request.method, request.routeOptions.url ?? "");
      if (!need) throw forbidden("API keys are not accepted on this route", "api_key_not_allowed");
      if (!key.scopes.includes(need)) {
        throw forbidden(`API key lacks the required scope`, "insufficient_scope");
      }
      const retry = await keyRateLimit(redis, key.id, app.config.AB_API_KEY_RATE_LIMIT);
      if (retry > 0) {
        reply.header("retry-after", Math.ceil(retry / 1000));
        throw new ApiError(429, "rate_limited", "Too many requests", { retryAfterMs: retry });
      }
      request.auth = { userId: key.userId, orgId: key.orgId, role: key.role };
      request.apiKey = { id: key.id, scopes: key.scopes };
      // lastUsedAt + audit entry at most once a minute per key.
      if (await redis.set(`ab:apikey:used:${key.id}`, "1", "EX", 60, "NX")) {
        await db.update(apiKeys).set({ lastUsedAt: new Date() }).where(eq(apiKeys.id, key.id));
        await writeAudit(db, {
          orgId: key.orgId,
          actorId: key.userId,
          action: "apikey.use",
          entityType: "api_key",
          entityId: key.id,
          diff: { method: request.method, route: request.routeOptions.url ?? "", scope: need },
        });
      }
    }

    app.decorate("authenticate", async (request: FastifyRequest, reply: FastifyReply) => {
      if (stubEnabled) {
        const userId = request.headers["x-ab-dev-user"];
        const orgId = request.headers["x-ab-dev-org"];
        const roleHeader = request.headers["x-ab-dev-role"];
        if (typeof userId === "string" && typeof orgId === "string" && userId && orgId) {
          const role = ROLES.find((r) => r === roleHeader) ?? "owner";
          // UUID ids get real rows so foreign keys hold; other ids only work for routes that avoid Postgres.
          if (isUuid(userId) && isUuid(orgId)) await ensureStubRows(userId, orgId, role);
          request.auth = { userId, orgId, role };
          return;
        }
      }
      const authz = request.headers.authorization;
      if (typeof authz === "string" && /^bearer /i.test(authz)) {
        return authenticateKey(request, reply, authz.slice(7).trim());
      }
      const raw = request.cookies[SESSION_COOKIE];
      if (raw) {
        const un = request.unsignCookie(raw);
        if (un.valid && un.value) {
          const s = await loadSession(app.ctx.redis, un.value);
          if (s) {
            // Role is re-read so demotions apply immediately.
            const [m] = await app.ctx.db
              .select({ role: memberships.role })
              .from(memberships)
              .where(and(eq(memberships.userId, s.userId), eq(memberships.orgId, s.orgId)))
              .limit(1);
            if (m) {
              request.auth = { userId: s.userId, orgId: s.orgId, role: m.role };
              return;
            }
          }
        }
      }
      return unauthorized(reply);
    });

    app.decorate("requireRole", (min: Role) => async (request: FastifyRequest) => {
      if (RANK[request.auth.role] < RANK[min]) throw forbidden("Insufficient role");
    });
  },
  { name: "auth", dependencies: ["@fastify/cookie"] },
);
