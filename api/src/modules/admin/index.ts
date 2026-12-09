import { and, desc, eq, lt, or, sql } from "drizzle-orm";
import type { FastifyInstance, FastifyRequest } from "fastify";
import { z } from "zod";
import { abuseReports, users, type AbuseReportRow } from "../../db/schema.js";
import { writeAudit } from "../../lib/audit.js";
import { forbidden, notFound } from "../../lib/errors.js";
import { decodeCursor, pageQuery, toPage } from "../../lib/pagination.js";
import { isUuid } from "../../lib/uuid.js";
import { disableForAbuse } from "../links/service.js";

const NIL_ORG = "00000000-0000-0000-0000-000000000000";
const STATUS = ["open", "actioned", "dismissed"] as const;
const listQuery = z.object({
  status: z.enum(STATUS).optional(),
  /** Host of the reported URL (case-insensitive exact match, port ignored). */
  host: z
    .string()
    .trim()
    .toLowerCase()
    .regex(/^[a-z0-9.-]{1,253}$/)
    .optional(),
});
const patchBody = z.object({ status: z.enum(STATUS) });

const toDto = (r: AbuseReportRow) => ({
  id: r.id,
  url: r.url,
  reason: r.reason,
  details: r.details ?? null,
  status: r.status,
  createdAt: r.createdAt.toISOString(),
  orgId: r.orgId ?? null,
  linkId: r.linkId ?? null,
});

/**
 * Platform admin: cross-organisation abuse triage only (platform admins get no other org data access).
 * Session-only; the platform role is re-read from Postgres on every request.
 */
export default async function adminModule(app: FastifyInstance): Promise<void> {
  const { ctx } = app;
  const platformAdmin = async (req: FastifyRequest) => {
    const [u] = await ctx.db
      .select({ platformRole: users.platformRole })
      .from(users)
      .where(eq(users.id, req.auth.userId))
      .limit(1);
    if (u?.platformRole !== "admin") throw forbidden("Platform admin only");
  };
  const guard = { preHandler: [app.authenticate, platformAdmin] };

  app.get("/admin/abuse/reports", guard, async (req) => {
    const q = { ...pageQuery.parse(req.query), ...listQuery.parse(req.query) };
    const cursor = decodeCursor(q.cursor);
    const hostMatch = q.host
      ? or(
          sql`lower(${abuseReports.url}) like ${`http://${q.host}/%`}`,
          sql`lower(${abuseReports.url}) like ${`https://${q.host}/%`}`,
          sql`lower(${abuseReports.url}) like ${`http://${q.host}:%`}`,
          sql`lower(${abuseReports.url}) like ${`https://${q.host}:%`}`,
          sql`lower(${abuseReports.url}) in (${`http://${q.host}`}, ${`https://${q.host}`})`,
        )
      : undefined;
    const rows = await ctx.db
      .select()
      .from(abuseReports)
      .where(
        and(
          cursor ? lt(abuseReports.id, cursor) : undefined,
          q.status ? eq(abuseReports.status, q.status) : undefined,
          hostMatch,
        ),
      )
      .orderBy(desc(abuseReports.id))
      .limit(q.limit + 1);
    return toPage(rows, q.limit, toDto);
  });

  app.patch<{ Params: { id: string } }>("/admin/abuse/reports/:id", guard, async (req) => {
    const { id } = req.params;
    if (!isUuid(id)) throw notFound();
    const { status } = patchBody.parse(req.body);
    const [cur] = await ctx.db.select().from(abuseReports).where(eq(abuseReports.id, id)).limit(1);
    if (!cur) throw notFound();
    const [row] = await ctx.db.transaction(async (tx) => {
      const r = await tx
        .update(abuseReports)
        .set({ status, updatedAt: new Date() })
        .where(eq(abuseReports.id, id))
        .returning();
      await writeAudit(tx, {
        orgId: cur.orgId ?? NIL_ORG,
        actorId: req.auth.userId,
        action: "admin.abuse_update",
        entityType: "abuse_report",
        entityId: id,
        diff: { before: { status: cur.status }, after: { status } },
      });
      return r;
    });
    if (!row) throw notFound();
    // Takedown: sets the link to disabled_abuse in whatever org owns it and republishes (link.upsert) so the edge stops serving it.
    if (status === "actioned" && row.linkId) {
      await disableForAbuse(ctx, { userId: req.auth.userId, orgId: cur.orgId ?? NIL_ORG, role: "owner" }, row.linkId);
    }
    return toDto(row);
  });
}
