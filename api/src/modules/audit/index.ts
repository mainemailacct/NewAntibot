import { and, desc, eq, lt } from "drizzle-orm";
import type { FastifyInstance } from "fastify";
import { auditLog } from "../../db/schema.js";
import { decodeCursor, pageQuery, toPage } from "../../lib/pagination.js";

export default async function auditModule(app: FastifyInstance): Promise<void> {
  const { ctx } = app;
  app.get(
    "/audit-log",
    { preHandler: [app.authenticate, app.requireRole("admin")] },
    async (req) => {
      const q = pageQuery.parse(req.query);
      const cursor = decodeCursor(q.cursor);
      const rows = await ctx.db
        .select()
        .from(auditLog)
        .where(and(eq(auditLog.orgId, req.auth.orgId), cursor ? lt(auditLog.id, cursor) : undefined))
        .orderBy(desc(auditLog.id))
        .limit(q.limit + 1);
      return toPage(rows, q.limit, (r) => ({
        id: r.id,
        actorId: r.actorId,
        action: r.action,
        entityType: r.entityType,
        entityId: r.entityId,
        diff: r.diff ?? null,
        createdAt: r.createdAt.toISOString(),
      }));
    },
  );
}
