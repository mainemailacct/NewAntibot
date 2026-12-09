import { hashIp } from "@antibot/contracts";
import { and, desc, eq, lt } from "drizzle-orm";
import type { FastifyInstance } from "fastify";
import { z } from "zod";
import { defaultHosts } from "../../config.js";
import { abuseReports, links, type AbuseReportRow } from "../../db/schema.js";
import { writeAudit } from "../../lib/audit.js";
import type { Ctx } from "../../lib/ctx.js";
import { notFound, unprocessable } from "../../lib/errors.js";
import { decodeCursor, pageQuery, toPage } from "../../lib/pagination.js";
import { isUuid, uuidv7 } from "../../lib/uuid.js";
import { disableForAbuse } from "../links/service.js";

const STATUS = ["open", "actioned", "dismissed"] as const;
const createBody = z.object({
  url: z.string().trim().min(1).max(2048),
  reason: z.string().trim().min(1).max(100),
  details: z.string().trim().max(2000).optional(),
});
const patchBody = z.object({ status: z.enum(STATUS) });
const listQuery = z.object({ status: z.enum(STATUS).optional() });

const toDto = (r: AbuseReportRow) => ({
  id: r.id,
  url: r.url,
  reason: r.reason,
  details: r.details ?? null,
  status: r.status,
  createdAt: r.createdAt.toISOString(),
});

/** Map a reported short URL to (host, slug); `_default` for the shared default hosts. */
function parseShortUrl(ctx: Ctx, raw: string): { host: string; slug: string } | null {
  let u: URL;
  try {
    u = new URL(raw);
  } catch {
    return null;
  }
  const host = u.hostname.toLowerCase();
  const slug = decodeURIComponent(u.pathname.split("/").filter(Boolean)[0] ?? "");
  if (!slug) return null;
  const publicHost = (() => {
    try {
      return new URL(ctx.config.AB_PUBLIC_BASE_URL).hostname.toLowerCase();
    } catch {
      return "";
    }
  })();
  const isDefault = host === publicHost || defaultHosts(ctx.config).includes(host);
  return { host: isDefault ? "_default" : host, slug };
}

export default async function abuseModule(app: FastifyInstance): Promise<void> {
  const { ctx } = app;
  const admin = { preHandler: [app.authenticate, app.requireRole("admin")] };

  app.post(
    "/abuse/reports",
    {
      config: {
        rateLimit: {
          max: 5,
          timeWindow: "1 minute",
          keyGenerator: (req: { ip: string }) => hashIp(app.config.AB_IP_HASH_KEY, req.ip),
        },
      },
    },
    async (req, reply) => {
      const body = createBody.parse(req.body);
      let parsed: URL;
      try {
        parsed = new URL(body.url);
      } catch {
        throw unprocessable("url must be a valid URL", "invalid_url");
      }
      if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
        throw unprocessable("url must be http(s)", "invalid_url");
      }
      const target = parseShortUrl(ctx, body.url);
      let link: { id: string; orgId: string } | undefined;
      if (target) {
        [link] = await ctx.db
          .select({ id: links.id, orgId: links.orgId })
          .from(links)
          .where(and(eq(links.host, target.host), eq(links.slug, target.slug)))
          .limit(1);
      }
      const [row] = await ctx.db
        .insert(abuseReports)
        .values({
          id: uuidv7(),
          url: body.url,
          reason: body.reason,
          details: body.details ?? null,
          linkId: link?.id ?? null,
          orgId: link?.orgId ?? null,
          reporterHash: hashIp(app.config.AB_IP_HASH_KEY, req.ip),
        })
        .returning();
      if (!row) throw new Error("abuse insert returned no row");
      return reply.code(201).send(toDto(row));
    },
  );

  app.get("/abuse/reports", admin, async (req) => {
    const q = { ...pageQuery.parse(req.query), ...listQuery.parse(req.query) };
    const cursor = decodeCursor(q.cursor);
    const rows = await ctx.db
      .select()
      .from(abuseReports)
      .where(
        and(
          eq(abuseReports.orgId, req.auth.orgId),
          cursor ? lt(abuseReports.id, cursor) : undefined,
          q.status ? eq(abuseReports.status, q.status) : undefined,
        ),
      )
      .orderBy(desc(abuseReports.id))
      .limit(q.limit + 1);
    return toPage(rows, q.limit, toDto);
  });

  app.patch<{ Params: { id: string } }>("/abuse/reports/:id", admin, async (req) => {
    const { id } = req.params;
    if (!isUuid(id)) throw notFound();
    const { status } = patchBody.parse(req.body);
    const [cur] = await ctx.db
      .select()
      .from(abuseReports)
      .where(and(eq(abuseReports.id, id), eq(abuseReports.orgId, req.auth.orgId)))
      .limit(1);
    if (!cur) throw notFound();
    const [row] = await ctx.db.transaction(async (tx) => {
      const r = await tx
        .update(abuseReports)
        .set({ status, updatedAt: new Date() })
        .where(eq(abuseReports.id, id))
        .returning();
      await writeAudit(tx, {
        orgId: req.auth.orgId,
        actorId: req.auth.userId,
        action: "abuse.update",
        entityType: "abuse_report",
        entityId: id,
        diff: { before: { status: cur.status }, after: { status } },
      });
      return r;
    });
    if (!row) throw notFound();
    if (status === "actioned" && row.linkId) await disableForAbuse(ctx, req.auth, row.linkId);
    return toDto(row);
  });
}
