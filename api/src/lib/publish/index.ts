import {
  ConfigEventsChannel,
  ConfigVersionKey,
  GLOBAL_ORG_ID,
  LegacyWhitelistSetKey,
  WhitelistSetPrefix,
  WhitelistVersionKey,
  clicksKey,
  domainKey,
  linkIdKey,
  linkKey,
  whitelistKey,
  type ConfigEvent,
  type DomainConfig,
  type LinkConfig,
} from "@antibot/contracts";
import { eq } from "drizzle-orm";
import type { Redis } from "ioredis";
import type { Config } from "../../config.js";
import type { Db } from "../../db/index.js";
import { domains, links, orgs, whitelistEntries, type DomainRow, type LinkRow, type OrgRow } from "../../db/schema.js";

type PubCtx = { config: Config; db: Db; redis: Redis };

/** Build the exact LinkConfig JSON (contracts/schemas/link-config.schema.json) for a link row. */
export function buildLinkConfig(link: LinkRow, orgDefaultDecoyUrl: string): LinkConfig {
  const cfg: LinkConfig = {
    v: 1,
    id: link.id,
    orgId: link.orgId,
    host: link.host,
    slug: link.slug,
    destinationUrl: link.destinationUrl,
    status: link.status,
    protection: {
      mode: link.protection.mode,
      challengeType: link.protection.challengeType,
      botAction: link.protection.botAction,
      decoyUrl: link.protection.decoyUrl ?? null,
      // challengeType "none" forces the sensor off at the edge (architecture 15.7); the stored value is published unchanged.
      sensor: link.protection.sensor ?? "auto",
      ...(link.protection.overrides && (link.protection.overrides.weights || link.protection.overrides.disabled?.length)
        ? { overrides: link.protection.overrides }
        : {}),
    },
    // M3 (architecture 16.6): only links that have them stored carry tracking / canary, so an M2 link publishes exactly as before.
    ...(link.protection.tracking ? { tracking: link.protection.tracking } : {}),
    ...(link.protection.canary ? { canary: true } : {}),
    targeting: link.targeting,
    geoFence: link.geoFence ?? null,
    expiresAt: link.expiresAt ? link.expiresAt.toISOString() : null,
    clickCap: link.clickCap ?? null,
    paramMode: link.paramMode,
    appendParams: link.appendParams ?? null,
    fallbackUrl: link.fallbackUrl ?? null,
    orgDefaultDecoyUrl,
    updatedAt: link.updatedAt.toISOString(),
  };
  return cfg;
}

/** Org default decoy: org settings, falling back to AB_DEFAULT_DECOY_URL. */
export async function orgDecoyUrl(ctx: PubCtx, orgId: string): Promise<string> {
  const [org] = await ctx.db.select({ settings: orgs.settings }).from(orgs).where(eq(orgs.id, orgId)).limit(1);
  return org?.settings?.defaultDecoyUrl || ctx.config.AB_DEFAULT_DECOY_URL;
}

const event = (e: ConfigEvent): string => JSON.stringify(e);

async function exec(p: ReturnType<Redis["multi"]>): Promise<void> {
  const res = await p.exec();
  const failed = res?.find(([err]) => err);
  if (!res || failed) throw failed?.[0] ?? new Error("redis transaction aborted");
}

/** Publish a link config: SET link + reverse index, INCR config version, PUBLISH link.upsert. */
export async function publishLink(ctx: PubCtx, link: LinkRow): Promise<void> {
  const cfg = buildLinkConfig(link, await orgDecoyUrl(ctx, link.orgId));
  await exec(
    ctx.redis
      .multi()
      .set(linkKey(link.host, link.slug), JSON.stringify(cfg))
      .set(linkIdKey(link.id), `${link.host}:${link.slug}`)
      .incr(ConfigVersionKey)
      .publish(ConfigEventsChannel, event({ type: "link.upsert", host: link.host, slug: link.slug, linkId: link.id })),
  );
}

/** Remove a link from Redis (also its click counter) and notify the edge. */
export async function unpublishLink(
  ctx: PubCtx,
  link: Pick<LinkRow, "id" | "host" | "slug">,
): Promise<void> {
  await exec(
    ctx.redis
      .multi()
      .del(linkKey(link.host, link.slug), linkIdKey(link.id), clicksKey(link.id))
      .incr(ConfigVersionKey)
      .publish(ConfigEventsChannel, event({ type: "link.delete", host: link.host, slug: link.slug, linkId: link.id })),
  );
}

const domainConfig = (d: DomainRow): DomainConfig => ({
  orgId: d.orgId,
  verified: d.status === "verified",
  defaultDecoyUrl: d.defaultDecoyUrl ?? null,
});

/** Publish a verified domain: SET ab:domain:{host}, INCR config version, PUBLISH domain.upsert. */
export async function publishDomain(ctx: PubCtx, d: DomainRow): Promise<void> {
  await exec(
    ctx.redis
      .multi()
      .set(domainKey(d.host), JSON.stringify(domainConfig(d)))
      .incr(ConfigVersionKey)
      .publish(ConfigEventsChannel, event({ type: "domain.upsert", host: d.host })),
  );
}

/** Remove a domain key and notify the edge. */
export async function unpublishDomain(ctx: PubCtx, host: string): Promise<void> {
  await exec(
    ctx.redis
      .multi()
      .del(domainKey(host))
      .incr(ConfigVersionKey)
      .publish(ConfigEventsChannel, event({ type: "domain.delete", host })),
  );
}

/**
 * Rewrite one org's whitelist SET `ab:whitelist:cidrs:{orgId}` from Postgres (CC-1), INCR the global version
 * and PUBLISH `whitelist.changed {orgId}`. `_global` is never writable through the org API.
 */
export async function publishWhitelist(ctx: PubCtx, orgId: string): Promise<void> {
  assertOrgWritable(orgId);
  const cidrs = await orgCidrs(ctx.db, orgId);
  const m = ctx.redis.multi();
  writeWhitelist(m, orgId, cidrs);
  m.incr(WhitelistVersionKey).publish(ConfigEventsChannel, event({ type: "whitelist.changed", orgId }));
  await exec(m);
}

/** Redis key the edge reads for an org's pooling mode (architecture 17.3); an absent key means `consume`. */
export const orgPoolingKey = (orgId: string): string => `ab:orgcfg:pool:${orgId}`;

/** Publish an org's pooling mode (`off` | `consume` | `contribute`) to the edge's org config. */
export async function publishOrgPooling(ctx: PubCtx, orgId: string, mode: string): Promise<void> {
  await ctx.redis.set(orgPoolingKey(orgId), mode);
}

/** Redis key the edge reads for an org's external CAPTCHA setting (architecture 18.2). */
export const orgCaptchaKey = (orgId: string): string => `ab:orgcfg:captcha:${orgId}`;

type CaptchaOrg = Pick<
  OrgRow,
  "id" | "captchaProvider" | "captchaSiteKey" | "captchaSecretEnc" | "captchaMinScore" | "captchaUseForInteractive"
>;

/** The published JSON (`secretEnc` only, never a plaintext secret), or null when the org has no usable provider. */
export function captchaConfigJson(o: CaptchaOrg): string | null {
  if (o.captchaProvider === "none" || !o.captchaSiteKey || !o.captchaSecretEnc) return null;
  return JSON.stringify({
    v: 1,
    provider: o.captchaProvider,
    siteKey: o.captchaSiteKey,
    secretEnc: o.captchaSecretEnc,
    minScore: o.captchaMinScore,
    useForInteractive: o.captchaUseForInteractive,
  });
}

/** Publish (or delete) an org's CAPTCHA setting for the edge, which caches it for 15 s. */
export async function publishOrgCaptcha(ctx: PubCtx, org: CaptchaOrg): Promise<void> {
  const json = captchaConfigJson(org);
  if (json === null) await ctx.redis.del(orgCaptchaKey(org.id));
  else await ctx.redis.set(orgCaptchaKey(org.id), json);
}

function assertOrgWritable(orgId: string): void {
  if (!orgId || orgId === GLOBAL_ORG_ID) throw new Error(`org id ${JSON.stringify(orgId)} cannot own a whitelist`);
}

async function orgCidrs(db: Db, orgId: string): Promise<string[]> {
  const rows = await db.select({ cidr: whitelistEntries.cidr }).from(whitelistEntries).where(eq(whitelistEntries.orgId, orgId));
  return rows.map((r) => r.cidr).sort();
}

function writeWhitelist(m: ReturnType<Redis["multi"]>, orgId: string, cidrs: string[]): void {
  const key = whitelistKey(orgId);
  if (cidrs.length === 0) {
    m.del(key);
  } else {
    const tmp = `ab:whitelist:tmp:${orgId}`;
    m.del(tmp).sadd(tmp, ...cidrs).rename(tmp, key);
  }
}

async function scanKeys(redis: Redis, match: string): Promise<string[]> {
  const out: string[] = [];
  let cursor = "0";
  do {
    const [next, keys] = await redis.scan(cursor, "MATCH", match, "COUNT", 500);
    cursor = next;
    out.push(...keys);
  } while (cursor !== "0");
  return out;
}

/**
 * Full idempotent resync Postgres -> Redis: (re)writes every link, reverse index, verified domain and
 * the whitelist, deletes stale keys, bumps both versions once and publishes `whitelist.changed`.
 */
export async function resyncAll(ctx: PubCtx): Promise<{ links: number; domains: number; whitelist: number }> {
  const [allLinks, allDomains, orgRows, wlRows] = await Promise.all([
    ctx.db.select().from(links),
    ctx.db.select().from(domains),
    ctx.db.select().from(orgs),
    ctx.db.select({ orgId: whitelistEntries.orgId, cidr: whitelistEntries.cidr }).from(whitelistEntries),
  ]);
  const decoy = new Map(orgRows.map((o) => [o.id, o.settings?.defaultDecoyUrl || ctx.config.AB_DEFAULT_DECOY_URL]));
  const verified = allDomains.filter((d) => d.status === "verified");

  const wantLink = new Set<string>();
  const wantId = new Set<string>();
  const wantDomain = new Set<string>();
  const byOrg = new Map<string, Set<string>>();
  for (const r of wlRows) {
    if (r.orgId === GLOBAL_ORG_ID) continue;
    (byOrg.get(r.orgId) ?? byOrg.set(r.orgId, new Set()).get(r.orgId)!).add(r.cidr);
  }
  const wantWl = new Set([...byOrg.keys()].map(whitelistKey));
  const m = ctx.redis.multi();
  for (const l of allLinks) {
    const cfg = buildLinkConfig(l, decoy.get(l.orgId) ?? ctx.config.AB_DEFAULT_DECOY_URL);
    wantLink.add(linkKey(l.host, l.slug));
    wantId.add(linkIdKey(l.id));
    m.set(linkKey(l.host, l.slug), JSON.stringify(cfg)).set(linkIdKey(l.id), `${l.host}:${l.slug}`);
  }
  for (const d of verified) {
    wantDomain.add(domainKey(d.host));
    m.set(domainKey(d.host), JSON.stringify(domainConfig(d)));
  }

  const clickPrefix = clicksKey("");
  const stale = [
    ...(await scanKeys(ctx.redis, "ab:link:*")).filter((k) => !k.startsWith(clickPrefix) && !wantLink.has(k)),
    ...(await scanKeys(ctx.redis, "ab:linkid:*")).filter((k) => !wantId.has(k)),
    ...(await scanKeys(ctx.redis, "ab:domain:*")).filter((k) => !wantDomain.has(k)),
    // CC-1: the legacy global set must not survive; per-org sets without entries are stale. `_global` is ops-owned: keep.
    LegacyWhitelistSetKey,
    ...(await scanKeys(ctx.redis, `${WhitelistSetPrefix}*`)).filter(
      (k) => k !== whitelistKey(GLOBAL_ORG_ID) && !wantWl.has(k),
    ),
  ];
  const wantPool = new Set(orgRows.map((o) => orgPoolingKey(o.id)));
  for (const o of orgRows) m.set(orgPoolingKey(o.id), o.pooling);
  const stalePool = (await scanKeys(ctx.redis, orgPoolingKey("*"))).filter((k) => !wantPool.has(k));
  const wantCaptcha = new Set<string>();
  for (const o of orgRows) {
    const json = captchaConfigJson(o);
    if (json === null) continue;
    wantCaptcha.add(orgCaptchaKey(o.id));
    m.set(orgCaptchaKey(o.id), json);
  }
  const staleCaptcha = (await scanKeys(ctx.redis, orgCaptchaKey("*"))).filter((k) => !wantCaptcha.has(k));
  m.del(...stale, ...stalePool, ...staleCaptcha);
  for (const [orgId, cidrs] of byOrg) writeWhitelist(m, orgId, [...cidrs].sort());
  m.incr(ConfigVersionKey)
    .incr(WhitelistVersionKey)
    .publish(ConfigEventsChannel, event({ type: "whitelist.changed" }));
  await exec(m);
  return { links: allLinks.length, domains: verified.length, whitelist: wlRows.length };
}

