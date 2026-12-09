import { randomBytes } from "node:crypto";
import { isIP } from "node:net";
import { and, desc, eq, lt } from "drizzle-orm";
import type { FastifyInstance } from "fastify";
import { z } from "zod";
import { defaultHosts } from "../../config.js";
import { domains, links, type DomainRow } from "../../db/schema.js";
import { writeAudit } from "../../lib/audit.js";
import type { Ctx } from "../../lib/ctx.js";
import { conflict, isUniqueViolation, notFound, unprocessable } from "../../lib/errors.js";
import { decodeCursor, pageQuery, toPage } from "../../lib/pagination.js";
import { publishDomain, unpublishDomain } from "../../lib/publish/index.js";
import { parseDestination } from "../../lib/urls.js";
import { isUuid, uuidv7 } from "../../lib/uuid.js";

const HOST_RE = /^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;
const createBody = z.object({
  host: z.string().trim().toLowerCase().max(253),
  defaultDecoyUrl: z.string().max(2048).nullish(),
});

const VERIFY_PREFIX = "_antibot-verify.";

/** TLS status written by the edge at ab:acme:status:{host} (architecture 17.2); null when the edge has none. */
export interface TlsStatus {
  state: "pending" | "valid" | "failed";
  notAfter: string | null;
  lastError: string | null;
  updatedAt: string;
}

const TLS_STATES = new Set(["pending", "valid", "failed"]);

/** Parses a status record defensively: an unreadable or foreign value counts as "no status". */
export function parseTlsStatus(raw: string | null): TlsStatus | null {
  if (!raw) return null;
  try {
    const v = JSON.parse(raw) as Record<string, unknown>;
    if (typeof v.state !== "string" || !TLS_STATES.has(v.state) || typeof v.updatedAt !== "string") return null;
    return {
      state: v.state as TlsStatus["state"],
      notAfter: typeof v.notAfter === "string" ? v.notAfter : null,
      lastError: typeof v.lastError === "string" ? v.lastError : null,
      updatedAt: v.updatedAt,
    };
  } catch {
    return null;
  }
}

async function loadTls(ctx: Ctx, hosts: string[]): Promise<Map<string, TlsStatus | null>> {
  const out = new Map<string, TlsStatus | null>();
  if (hosts.length === 0) return out;
  try {
    const raws = await ctx.redis.mget(...hosts.map((h) => `ab:acme:status:${h}`));
    hosts.forEach((h, i) => out.set(h, parseTlsStatus(raws[i] ?? null)));
  } catch {
    // Redis trouble must not break the domain list; the status is informational.
  }
  return out;
}

const toDto = (d: DomainRow, tls: TlsStatus | null = null) => ({
  id: d.id,
  host: d.host,
  status: d.status,
  verification: {
    recordName: `${VERIFY_PREFIX}${d.host}`,
    recordType: "TXT" as const,
    recordValue: d.verifyToken,
  },
  defaultDecoyUrl: d.defaultDecoyUrl ?? null,
  createdAt: d.createdAt.toISOString(),
  verifiedAt: d.verifiedAt ? d.verifiedAt.toISOString() : null,
  tls,
});

async function findOwned(ctx: Ctx, orgId: string, id: string): Promise<DomainRow> {
  if (!isUuid(id)) throw notFound();
  const [d] = await ctx.db
    .select()
    .from(domains)
    .where(and(eq(domains.id, id), eq(domains.orgId, orgId)))
    .limit(1);
  if (!d) throw notFound();
  return d;
}

export default async function domainsModule(app: FastifyInstance): Promise<void> {
  const { ctx } = app;
  const read = { preHandler: [app.authenticate] };
  const admin = { preHandler: [app.authenticate, app.requireRole("admin")] };

  app.get("/domains", read, async (req) => {
    const q = pageQuery.parse(req.query);
    const cursor = decodeCursor(q.cursor);
    const rows = await ctx.db
      .select()
      .from(domains)
      .where(and(eq(domains.orgId, req.auth.orgId), cursor ? lt(domains.id, cursor) : undefined))
      .orderBy(desc(domains.id))
      .limit(q.limit + 1);
    const page = rows.slice(0, q.limit);
    const tls = await loadTls(ctx, page.map((r) => r.host));
    return toPage(rows, q.limit, (r) => toDto(r, tls.get(r.host) ?? null));
  });

  app.post("/domains", admin, async (req, reply) => {
    const body = createBody.parse(req.body);
    const host = body.host.replace(/\.$/, "");
    const dev = ctx.config.AB_ENV === "dev";
    if (
      !HOST_RE.test(host) ||
      isIP(host) ||
      defaultHosts(ctx.config).includes(host) ||
      (!dev && (host.endsWith(".local") || host.endsWith(".internal") || host.endsWith(".localhost")))
    ) {
      throw unprocessable("Invalid domain host", "invalid_host", { host });
    }
    if (body.defaultDecoyUrl) parseDestination(body.defaultDecoyUrl, { allowPrivate: dev }, "defaultDecoyUrl");
    const id = uuidv7();
    try {
      const row = await ctx.db.transaction(async (tx) => {
        const [r] = await tx
          .insert(domains)
          .values({
            id,
            orgId: req.auth.orgId,
            host,
            verifyToken: `antibot-verify=${randomBytes(24).toString("hex")}`,
            defaultDecoyUrl: body.defaultDecoyUrl ?? null,
          })
          .returning();
        if (!r) throw new Error("domain insert returned no row");
        await writeAudit(tx, {
          orgId: req.auth.orgId,
          actorId: req.auth.userId,
          action: "domain.create",
          entityType: "domain",
          entityId: id,
          diff: { after: { host } },
        });
        return r;
      });
      return reply.code(201).send(toDto(row));
    } catch (err) {
      if (isUniqueViolation(err)) throw conflict("Domain already registered", "domain_taken");
      throw err;
    }
  });

  app.post<{ Params: { id: string } }>("/domains/:id/verify", admin, async (req) => {
    const d = await findOwned(ctx, req.auth.orgId, req.params.id);
    let ok = false;
    try {
      const records = await ctx.txtResolver(`${VERIFY_PREFIX}${d.host}`);
      ok = records.some((r) => r.trim() === d.verifyToken);
    } catch (err) {
      req.log.warn({ err, host: d.host }, "domain TXT lookup failed");
    }
    const status = ok ? "verified" : "failed";
    const [row] = await ctx.db.transaction(async (tx) => {
      const r = await tx
        .update(domains)
        .set({ status, verifiedAt: ok ? new Date() : null })
        .where(eq(domains.id, d.id))
        .returning();
      await writeAudit(tx, {
        orgId: req.auth.orgId,
        actorId: req.auth.userId,
        action: "domain.verify",
        entityType: "domain",
        entityId: d.id,
        diff: { before: { status: d.status }, after: { status } },
      });
      return r;
    });
    if (!row) throw notFound();
    if (ok) await publishDomain(ctx, row);
    else if (d.status === "verified") await unpublishDomain(ctx, d.host);
    return toDto(row, (await loadTls(ctx, [row.host])).get(row.host) ?? null);
  });

  app.delete<{ Params: { id: string } }>("/domains/:id", admin, async (req, reply) => {
    const d = await findOwned(ctx, req.auth.orgId, req.params.id);
    const [inUse] = await ctx.db.select({ id: links.id }).from(links).where(eq(links.host, d.host)).limit(1);
    if (inUse) throw conflict("Domain still has links; delete them first", "domain_in_use");
    await ctx.db.transaction(async (tx) => {
      await tx.delete(domains).where(eq(domains.id, d.id));
      await writeAudit(tx, {
        orgId: req.auth.orgId,
        actorId: req.auth.userId,
        action: "domain.delete",
        entityType: "domain",
        entityId: d.id,
        diff: { before: { host: d.host, status: d.status } },
      });
    });
    await unpublishDomain(ctx, d.host);
    return reply.code(204).send();
  });
}
