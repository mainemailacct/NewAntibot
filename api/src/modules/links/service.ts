import { clicksKey } from "@antibot/contracts";
import { and, desc, eq, ilike, lt, or, sql, type SQL } from "drizzle-orm";
import { randomInt } from "node:crypto";
import { defaultHosts } from "../../config.js";
import { links, domains, type LinkRow } from "../../db/schema.js";
import { diffOf, writeAudit } from "../../lib/audit.js";
import type { Actor, Ctx } from "../../lib/ctx.js";
import {
  badRequest,
  conflict,
  forbidden,
  isUniqueViolation,
  notFound,
  unprocessable,
} from "../../lib/errors.js";
import { loadCatalog } from "../../lib/catalog.js";
import { decodeCursor, toPage } from "../../lib/pagination.js";
import { publishLink, unpublishLink } from "../../lib/publish/index.js";
import { parseDestination } from "../../lib/urls.js";
import { isUuid, uuidv7 } from "../../lib/uuid.js";
import type {
  Tracking,
  GeoFence,
  LinkCreateInput,
  LinkUpdateInput,
  Protection,
  TargetingRule,
} from "./schemas.js";

export const RESERVED_SLUGS = new Set(["__ab", "healthz", "readyz", "robots.txt", "favicon.ico", "api"]);
const BASE62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

/** Random base62 slug (7 chars ~ 41 bits). */
export function generateSlug(len = 7): string {
  let s = "";
  for (let i = 0; i < len; i++) s += BASE62[randomInt(BASE62.length)];
  return s;
}

const allowPrivate = (ctx: Ctx) => ({ allowPrivate: ctx.config.AB_ENV === "dev" });

/** Public short URL for a link. */
export function shortUrl(ctx: Ctx, host: string, slug: string): string {
  if (host === "_default") return `${ctx.config.AB_PUBLIC_BASE_URL.replace(/\/+$/, "")}/${slug}`;
  return `https://${host}/${slug}`;
}

/** API representation of a link (contracts/openapi.yaml `Link`). */
export function toApiLink(ctx: Ctx, l: LinkRow, clickCount: number) {
  return {
    id: l.id,
    orgId: l.orgId,
    host: l.host,
    slug: l.slug,
    shortUrl: shortUrl(ctx, l.host, l.slug),
    destinationUrl: l.destinationUrl,
    title: l.title,
    tags: l.tags,
    status: l.status,
    tracking: trackingOf(l.protection),
    canary: l.protection.canary ?? false,
    protection: {
      ...stripM3(l.protection),
      decoyUrl: l.protection.decoyUrl ?? null,
      sensor: l.protection.sensor ?? "auto",
      overrides: {
        weights: l.protection.overrides?.weights ?? {},
        disabled: l.protection.overrides?.disabled ?? [],
      },
    },
    targeting: l.targeting,
    geoFence: l.geoFence ?? null,
    expiresAt: l.expiresAt ? l.expiresAt.toISOString() : null,
    clickCap: l.clickCap ?? null,
    clickCount,
    paramMode: l.paramMode,
    appendParams: l.appendParams ?? null,
    fallbackUrl: l.fallbackUrl ?? null,
    createdAt: l.createdAt.toISOString(),
    updatedAt: l.updatedAt.toISOString(),
  };
}

const DEFAULT_TRACKING: Tracking = { clickId: false, clickIdParam: "ab_cid", beacon: false };
/** Effective tracking config of a stored link (M2-shaped rows have none). */
export const trackingOf = (p: Protection): Tracking => ({ ...DEFAULT_TRACKING, ...(p.tracking ?? {}) });
const stripM3 = ({ tracking: _t, canary: _c, ...rest }: Protection): Protection => rest;

/** `tracking.clickIdParam` must not collide with a key of the link's `appendParams` (case-insensitive). */
function checkTracking(t: Tracking, appendParams: Record<string, string> | null | undefined): void {
  const param = t.clickIdParam.toLowerCase();
  if (Object.keys(appendParams ?? {}).some((k) => k.toLowerCase() === param)) {
    throw unprocessable("tracking.clickIdParam collides with appendParams", "invalid_tracking", { field: "tracking.clickIdParam", param: t.clickIdParam });
  }
}

async function clickCounts(ctx: Ctx, ids: string[]): Promise<number[]> {
  if (ids.length === 0) return [];
  const vals = await ctx.redis.mget(ids.map(clicksKey));
  return vals.map((v) => {
    const n = v === null ? 0 : Number.parseInt(v, 10);
    return Number.isFinite(n) && n > 0 ? n : 0;
  });
}

/** Validate + screen every URL field. Normalizes nothing; throws 422. */
async function checkUrls(
  ctx: Ctx,
  u: {
    destinationUrl?: string;
    fallbackUrl?: string | null;
    protection?: { decoyUrl?: string | null };
    targeting?: { destinationUrl: string }[];
  },
): Promise<void> {
  const policy = allowPrivate(ctx);
  const items: [string, string][] = [];
  if (u.destinationUrl !== undefined) items.push(["destinationUrl", u.destinationUrl]);
  if (u.fallbackUrl) items.push(["fallbackUrl", u.fallbackUrl]);
  if (u.protection?.decoyUrl) items.push(["protection.decoyUrl", u.protection.decoyUrl]);
  u.targeting?.forEach((r, i) => items.push([`targeting[${i}].destinationUrl`, r.destinationUrl]));
  const parsed = items.map(([field, raw]) => [field, parseDestination(raw, policy, field)] as const);
  for (const [field, url] of parsed) await ctx.screener.assertClean(url, field);
}

function checkProtection(ctx: Ctx, p: Protection): void {
  const cat = loadCatalog(ctx.config.AB_SIGNAL_CATALOG_PATH);
  const unknown = [...Object.keys(p.overrides?.weights ?? {}), ...(p.overrides?.disabled ?? [])].filter((id) => !cat.ids.has(id));
  if (unknown.length > 0) {
    throw unprocessable("Unknown signal IDs in protection.overrides", "unknown_signal", { signals: [...new Set(unknown)].sort() });
  }
  if (p.mode === "permissive" && p.challengeType === "interactive") {
    throw unprocessable("Interactive challenges are not allowed on permissive links", "invalid_protection");
  }
}

function normalizeTargeting(rules: LinkCreateInput["targeting"]): TargetingRule[] {
  return (rules ?? []).map((r, i) => ({
    id: r.id ?? `r${i + 1}`,
    priority: r.priority,
    match: r.match,
    destinationUrl: r.destinationUrl,
  }));
}

/** Normalize a protection input; sensor/overrides fall back to `cur` (update) or to `auto` / none (create). */
function normalizeProtection(
  p: LinkCreateInput["protection"], cur?: Protection, extra: { tracking?: LinkCreateInput["tracking"]; canary?: boolean | undefined } = {},
): Protection {
  const ov = p?.overrides ?? cur?.overrides;
  const weights = ov?.weights ?? {};
  const disabled = [...new Set(ov?.disabled ?? [])].sort();
  const v: Protection = {
    mode: p?.mode ?? "balanced",
    // new links: pow for strict/balanced, invisible for permissive; stored links keep their value
    challengeType: p?.challengeType ?? cur?.challengeType ?? ((p?.mode ?? "balanced") === "permissive" ? "invisible" : "pow"),
    botAction: p?.botAction ?? "decoy",
    decoyUrl: p?.decoyUrl ?? null,
    sensor: p?.sensor ?? cur?.sensor ?? "auto",
  };
  const tr = { ...(cur?.tracking ?? {}), ...(extra.tracking ?? {}) };
  if (cur?.tracking || extra.tracking) v.tracking = { ...DEFAULT_TRACKING, ...tr };
  const canary = extra.canary ?? cur?.canary;
  if (canary !== undefined && (canary || cur?.canary !== undefined)) v.canary = canary;
  if (Object.keys(weights).length > 0 || disabled.length > 0) {
    v.overrides = {
      ...(Object.keys(weights).length > 0 ? { weights: Object.fromEntries(Object.entries(weights).sort(([a], [b]) => (a < b ? -1 : 1))) } : {}),
      ...(disabled.length > 0 ? { disabled } : {}),
    };
  }
  return v;
}

async function resolveHost(ctx: Ctx, actor: Actor, host: string | undefined): Promise<string> {
  const h = host?.trim().toLowerCase();
  if (!h || h === "_default" || defaultHosts(ctx.config).includes(h)) return "_default";
  const [d] = await ctx.db
    .select({ status: domains.status })
    .from(domains)
    .where(and(eq(domains.host, h), eq(domains.orgId, actor.orgId)))
    .limit(1);
  if (!d) throw unprocessable("Unknown domain", "unknown_domain", { host: h });
  if (d.status !== "verified") throw unprocessable("Domain is not verified", "domain_unverified", { host: h });
  return h;
}

/** Create a link (validates, screens, persists with audit, publishes to Redis). */
export async function createLink(ctx: Ctx, actor: Actor, input: LinkCreateInput) {
  const protection = normalizeProtection(input.protection, undefined, { tracking: input.tracking, canary: input.canary });
  checkProtection(ctx, protection);
  checkTracking(trackingOf(protection), input.appendParams);
  const targeting = normalizeTargeting(input.targeting);
  await checkUrls(ctx, {
    destinationUrl: input.destinationUrl,
    fallbackUrl: input.fallbackUrl,
    protection,
    targeting,
  });
  const host = await resolveHost(ctx, actor, input.host);
  if (input.slug && RESERVED_SLUGS.has(input.slug.toLowerCase())) {
    throw unprocessable("Slug is reserved", "slug_reserved", { slug: input.slug });
  }

  const attempts = input.slug ? 1 : 6;
  for (let i = 0; i < attempts; i++) {
    const slug = input.slug ?? generateSlug();
    if (RESERVED_SLUGS.has(slug.toLowerCase())) continue;
    const id = uuidv7();
    try {
      const row = await ctx.db.transaction(async (tx) => {
        const [r] = await tx
          .insert(links)
          .values({
            id,
            orgId: actor.orgId,
            host,
            slug,
            destinationUrl: input.destinationUrl,
            title: input.title ?? "",
            tags: input.tags ?? [],
            protection,
            targeting,
            geoFence: input.geoFence ?? null,
            expiresAt: input.expiresAt ? new Date(input.expiresAt) : null,
            clickCap: input.clickCap ?? null,
            paramMode: input.paramMode ?? "destination_wins",
            appendParams: input.appendParams ?? null,
            fallbackUrl: input.fallbackUrl ?? null,
            createdBy: actor.userId,
          })
          .returning();
        if (!r) throw new Error("link insert returned no row");
        await writeAudit(tx, {
          orgId: actor.orgId,
          actorId: actor.userId,
          action: "link.create",
          entityType: "link",
          entityId: id,
          diff: { after: { host, slug, destinationUrl: r.destinationUrl, title: r.title, protection: stripM3(protection), tracking: trackingOf(protection), canary: protection.canary ?? false } },
        });
        return r;
      });
      await publishLink(ctx, row);
      return toApiLink(ctx, row, 0);
    } catch (err) {
      if (isUniqueViolation(err, "links_host_slug_uq")) {
        if (input.slug) throw conflict("Slug already in use on this host", "slug_taken");
        continue;
      }
      throw err;
    }
  }
  throw conflict("Could not allocate a unique slug", "slug_exhausted");
}

async function findOwned(ctx: Ctx, actor: Actor, id: string): Promise<LinkRow> {
  if (!isUuid(id)) throw notFound();
  const [row] = await ctx.db
    .select()
    .from(links)
    .where(and(eq(links.id, id), eq(links.orgId, actor.orgId)))
    .limit(1);
  if (!row) throw notFound();
  return row;
}

/** Fetch one link scoped to the actor's org (404 otherwise). */
export async function getLink(ctx: Ctx, actor: Actor, id: string) {
  const row = await findOwned(ctx, actor, id);
  const [n] = await clickCounts(ctx, [row.id]);
  return toApiLink(ctx, row, n ?? 0);
}

/** Row accessor used by the QR route. */
export const getLinkRow = findOwned;

const escapeLike = (s: string): string => s.replace(/[\\%_]/g, (c) => `\\${c}`);

/** List links (cursor pagination; search by slug/title/destination; filter by status/tag). */
export async function listLinks(
  ctx: Ctx,
  actor: Actor,
  q: { limit: number; cursor?: string; status?: LinkRow["status"]; q?: string; tag?: string },
) {
  const cursor = decodeCursor(q.cursor);
  const conds: (SQL | undefined)[] = [eq(links.orgId, actor.orgId)];
  if (cursor) conds.push(lt(links.id, cursor));
  if (q.status) conds.push(eq(links.status, q.status));
  if (q.tag) conds.push(sql`${links.tags} @> ARRAY[${q.tag}]::text[]`);
  if (q.q) {
    const pat = `%${escapeLike(q.q)}%`;
    conds.push(or(ilike(links.slug, pat), ilike(links.title, pat), ilike(links.destinationUrl, pat)));
  }
  const rows = await ctx.db
    .select()
    .from(links)
    .where(and(...conds))
    .orderBy(desc(links.id))
    .limit(q.limit + 1);
  const page = toPage(rows, q.limit, (r) => r);
  const counts = await clickCounts(ctx, page.items.map((r) => r.id));
  return {
    items: page.items.map((r, i) => toApiLink(ctx, r, counts[i] ?? 0)),
    nextCursor: page.nextCursor,
  };
}

/** Update a link; re-validates/screens changed URLs, audits the diff and republishes. */
export async function updateLink(ctx: Ctx, actor: Actor, id: string, input: LinkUpdateInput) {
  const cur = await findOwned(ctx, actor, id);
  if (input.status !== undefined && input.status !== cur.status) {
    if (cur.status === "disabled_abuse") {
      throw forbidden("Link was disabled after an abuse report", "disabled_abuse");
    }
    if (input.status === "disabled_abuse") {
      throw unprocessable("disabled_abuse can only be set through abuse handling", "invalid_status");
    }
  }
  const protection =
    input.protection || input.tracking || input.canary !== undefined
      ? normalizeProtection(input.protection ?? cur.protection, cur.protection, { tracking: input.tracking, canary: input.canary })
      : undefined;
  if (protection) checkProtection(ctx, protection);
  if (protection || input.appendParams !== undefined) {
    checkTracking(trackingOf(protection ?? cur.protection), input.appendParams !== undefined ? input.appendParams : cur.appendParams);
  }
  const targeting = input.targeting ? normalizeTargeting(input.targeting) : undefined;
  const urlChecks: Parameters<typeof checkUrls>[1] = {};
  if (input.destinationUrl !== undefined && input.destinationUrl !== cur.destinationUrl) {
    urlChecks.destinationUrl = input.destinationUrl;
  }
  if (input.fallbackUrl !== undefined && input.fallbackUrl !== cur.fallbackUrl) {
    urlChecks.fallbackUrl = input.fallbackUrl;
  }
  if (protection) urlChecks.protection = protection;
  if (targeting) urlChecks.targeting = targeting;
  await checkUrls(ctx, urlChecks);

  const patch: Partial<typeof links.$inferInsert> = {};
  if (input.destinationUrl !== undefined) patch.destinationUrl = input.destinationUrl;
  if (input.title !== undefined) patch.title = input.title;
  if (input.tags !== undefined) patch.tags = input.tags;
  if (input.status !== undefined) patch.status = input.status;
  if (protection) patch.protection = protection;
  if (targeting) patch.targeting = targeting;
  if (input.geoFence !== undefined) patch.geoFence = input.geoFence as GeoFence | null;
  if (input.expiresAt !== undefined) patch.expiresAt = input.expiresAt ? new Date(input.expiresAt) : null;
  if (input.clickCap !== undefined) patch.clickCap = input.clickCap;
  if (input.paramMode !== undefined) patch.paramMode = input.paramMode;
  if (input.appendParams !== undefined) patch.appendParams = input.appendParams;
  if (input.fallbackUrl !== undefined) patch.fallbackUrl = input.fallbackUrl;
  if (Object.keys(patch).length === 0) throw badRequest("No changes");

  const row = await ctx.db.transaction(async (tx) => {
    const [r] = await tx
      .update(links)
      .set({ ...patch, updatedAt: new Date() })
      .where(and(eq(links.id, id), eq(links.orgId, actor.orgId)))
      .returning();
    if (!r) throw notFound();
    await writeAudit(tx, {
      orgId: actor.orgId,
      actorId: actor.userId,
      action: "link.update",
      entityType: "link",
      entityId: id,
      diff: diffOf(cur as unknown as Record<string, unknown>, patch as Record<string, unknown>),
    });
    return r;
  });
  await publishLink(ctx, row);
  const [n] = await clickCounts(ctx, [row.id]);
  return toApiLink(ctx, row, n ?? 0);
}

/** Delete a link and remove it from Redis. */
export async function deleteLink(ctx: Ctx, actor: Actor, id: string): Promise<void> {
  const cur = await findOwned(ctx, actor, id);
  await ctx.db.transaction(async (tx) => {
    await tx.delete(links).where(and(eq(links.id, id), eq(links.orgId, actor.orgId)));
    await writeAudit(tx, {
      orgId: actor.orgId,
      actorId: actor.userId,
      action: "link.delete",
      entityType: "link",
      entityId: id,
      diff: { before: { host: cur.host, slug: cur.slug, destinationUrl: cur.destinationUrl } },
    });
  });
  await unpublishLink(ctx, cur);
}

/** Set a link to `disabled_abuse` (admin takedown) and republish. Returns false if the link is gone. */
export async function disableForAbuse(ctx: Ctx, actor: Actor, linkId: string): Promise<boolean> {
  const [cur] = await ctx.db.select().from(links).where(eq(links.id, linkId)).limit(1);
  if (!cur) return false;
  const [row] = await ctx.db.transaction(async (tx) => {
    const r = await tx
      .update(links)
      .set({ status: "disabled_abuse", updatedAt: new Date() })
      .where(eq(links.id, linkId))
      .returning();
    await writeAudit(tx, {
      orgId: cur.orgId,
      actorId: actor.userId,
      action: "link.disable_abuse",
      entityType: "link",
      entityId: linkId,
      diff: { before: { status: cur.status }, after: { status: "disabled_abuse" } },
    });
    return r;
  });
  if (row) await publishLink(ctx, row);
  return true;
}
