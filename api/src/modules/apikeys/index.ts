import { hashIp } from "@antibot/contracts";
import { and, desc, eq, isNull, lt } from "drizzle-orm";
import type { FastifyInstance } from "fastify";
import { z } from "zod";
import { apiKeys, type ApiKeyRow } from "../../db/schema.js";
import { API_KEY_SCOPES, HARNESS_SCOPE, generateApiKey } from "../../lib/api-keys.js";
import { writeAudit } from "../../lib/audit.js";
import { notFound } from "../../lib/errors.js";
import { decodeCursor, pageQuery, toPage } from "../../lib/pagination.js";
import { isUuid, uuidv7 } from "../../lib/uuid.js";

const createBody = z.object({
  name: z.string().trim().min(1).max(100),
  scopes: z.array(z.enum(API_KEY_SCOPES)).min(1).max(API_KEY_SCOPES.length),
  expiresAt: z.string().datetime({ offset: true }).nullable().optional(),
});

const toDto = (r: ApiKeyRow) => ({
  id: r.id,
  name: r.name,
  prefix: r.prefix,
  scopes: r.scopes,
  createdAt: r.createdAt.toISOString(),
  createdBy: r.createdBy,
  lastUsedAt: r.lastUsedAt?.toISOString() ?? null,
  expiresAt: r.expiresAt?.toISOString() ?? null,
});

/** API keys (session-only, admin+): create / list / revoke. The full key is returned once; only SHA-256 is stored. */
export default async function apiKeysModule(app: FastifyInstance): Promise<void> {
  const { ctx } = app;
  const admin = { preHandler: [app.authenticate, app.requireRole("admin")] };

  app.get("/api-keys", admin, async (req) => {
    const q = pageQuery.parse(req.query);
    const cursor = decodeCursor(q.cursor);
    const rows = await ctx.db
      .select()
      .from(apiKeys)
      .where(and(eq(apiKeys.orgId, req.auth.orgId), isNull(apiKeys.revokedAt), cursor ? lt(apiKeys.id, cursor) : undefined))
      .orderBy(desc(apiKeys.id))
      .limit(q.limit + 1);
    return toPage(rows, q.limit, toDto);
  });

  app.post(
    "/api-keys",
    {
      ...admin,
      config: {
        rateLimit: {
          max: 20,
          timeWindow: "1 minute",
          keyGenerator: (r: { ip: string }) => hashIp(app.config.AB_IP_HASH_KEY, r.ip),
        },
      },
    },
    async (req, reply) => {
      const body = createBody.parse(req.body);
      if (body.scopes.includes(HARNESS_SCOPE) && app.config.AB_ENV !== "dev") {
        return reply.code(422).send({
          error: { code: "harness_scope_dev_only", message: `Scope ${HARNESS_SCOPE} can only be granted when AB_ENV=dev`, details: {} },
        });
      }
      const expiresAt = body.expiresAt ? new Date(body.expiresAt) : null;
      if (expiresAt && expiresAt.getTime() <= Date.now()) {
        return reply.code(400).send({
          error: { code: "bad_request", message: "expiresAt must be in the future", details: {} },
        });
      }
      const { key, prefix, hash } = generateApiKey();
      const id = uuidv7();
      const row = await ctx.db.transaction(async (tx) => {
        const [r] = await tx
          .insert(apiKeys)
          .values({
            id,
            orgId: req.auth.orgId,
            createdBy: req.auth.userId,
            name: body.name,
            prefix,
            keyHash: hash,
            scopes: [...new Set(body.scopes)],
            expiresAt,
          })
          .returning();
        await writeAudit(tx, {
          orgId: req.auth.orgId,
          actorId: req.auth.userId,
          action: "apikey.create",
          entityType: "api_key",
          entityId: id,
          diff: { name: body.name, prefix, scopes: body.scopes },
        });
        return r;
      });
      if (!row) throw new Error("api key insert returned no row");
      return reply.code(201).send({ apiKey: toDto(row), key });
    },
  );

  app.delete<{ Params: { id: string } }>("/api-keys/:id", admin, async (req, reply) => {
    const { id } = req.params;
    if (!isUuid(id)) throw notFound();
    const ok = await ctx.db.transaction(async (tx) => {
      const rows = await tx
        .update(apiKeys)
        .set({ revokedAt: new Date() })
        .where(and(eq(apiKeys.id, id), eq(apiKeys.orgId, req.auth.orgId), isNull(apiKeys.revokedAt)))
        .returning();
      const r = rows[0];
      if (!r) return false;
      await writeAudit(tx, {
        orgId: req.auth.orgId,
        actorId: req.auth.userId,
        action: "apikey.revoke",
        entityType: "api_key",
        entityId: id,
        diff: { name: r.name, prefix: r.prefix },
      });
      return true;
    });
    if (!ok) throw notFound();
    return reply.code(204).send();
  });
}
