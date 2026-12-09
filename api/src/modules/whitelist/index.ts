import { and, desc, eq, lt } from "drizzle-orm";
import type { FastifyInstance } from "fastify";
import { z } from "zod";
import { whitelistEntries, type WhitelistRow } from "../../db/schema.js";
import { writeAudit } from "../../lib/audit.js";
import { CidrError, normalizeCidr } from "../../lib/cidr.js";
import { badRequest, conflict, isUniqueViolation, notFound } from "../../lib/errors.js";
import { decodeCursor, pageQuery, toPage } from "../../lib/pagination.js";
import { publishWhitelist } from "../../lib/publish/index.js";
import { isUuid, uuidv7 } from "../../lib/uuid.js";

const createBody = z.object({
  cidr: z.string().trim().min(1).max(64),
  note: z.string().trim().max(200).nullish(),
});

const toDto = (e: WhitelistRow) => ({
  id: e.id,
  cidr: e.cidr,
  note: e.note ?? null,
  createdAt: e.createdAt.toISOString(),
  createdBy: e.createdBy,
});

export default async function whitelistModule(app: FastifyInstance): Promise<void> {
  const { ctx } = app;
  const read = { preHandler: [app.authenticate] };
  const admin = { preHandler: [app.authenticate, app.requireRole("admin")] };

  app.get("/whitelist", read, async (req) => {
    const q = pageQuery.parse(req.query);
    const cursor = decodeCursor(q.cursor);
    const rows = await ctx.db
      .select()
      .from(whitelistEntries)
      .where(and(eq(whitelistEntries.orgId, req.auth.orgId), cursor ? lt(whitelistEntries.id, cursor) : undefined))
      .orderBy(desc(whitelistEntries.id))
      .limit(q.limit + 1);
    return toPage(rows, q.limit, toDto);
  });

  app.post("/whitelist", admin, async (req, reply) => {
    const body = createBody.parse(req.body);
    let cidr: string;
    try {
      cidr = normalizeCidr(body.cidr);
    } catch (err) {
      if (err instanceof CidrError) throw badRequest(err.message, "invalid_cidr");
      throw err;
    }
    const id = uuidv7();
    try {
      const row = await ctx.db.transaction(async (tx) => {
        const [r] = await tx
          .insert(whitelistEntries)
          .values({ id, orgId: req.auth.orgId, cidr, note: body.note ?? null, createdBy: req.auth.userId })
          .returning();
        if (!r) throw new Error("whitelist insert returned no row");
        await writeAudit(tx, {
          orgId: req.auth.orgId,
          actorId: req.auth.userId,
          action: "whitelist.create",
          entityType: "whitelist_entry",
          entityId: id,
          diff: { after: { cidr, note: r.note } },
        });
        return r;
      });
      await publishWhitelist(ctx, req.auth.orgId);
      return reply.code(201).send(toDto(row));
    } catch (err) {
      if (isUniqueViolation(err)) throw conflict("Already whitelisted", "whitelist_duplicate");
      throw err;
    }
  });

  app.delete<{ Params: { id: string } }>("/whitelist/:id", admin, async (req, reply) => {
    const { id } = req.params;
    if (!isUuid(id)) throw notFound();
    const removed = await ctx.db.transaction(async (tx) => {
      const [r] = await tx
        .delete(whitelistEntries)
        .where(and(eq(whitelistEntries.id, id), eq(whitelistEntries.orgId, req.auth.orgId)))
        .returning();
      if (!r) return null;
      await writeAudit(tx, {
        orgId: req.auth.orgId,
        actorId: req.auth.userId,
        action: "whitelist.delete",
        entityType: "whitelist_entry",
        entityId: id,
        diff: { before: { cidr: r.cidr, note: r.note } },
      });
      return r;
    });
    if (!removed) throw notFound();
    await publishWhitelist(ctx, req.auth.orgId);
    return reply.code(204).send();
  });
}
