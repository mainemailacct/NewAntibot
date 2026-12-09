import { randomUUID } from "node:crypto";
import { Redis } from "ioredis";
import {
  ConfigEventsChannel,
  ConfigVersionKey,
  WhitelistVersionKey,
  DefaultHostKey,
  linkIdKey,
  linkKey,
  type ConfigEvent,
  type LinkConfig,
} from "@antibot/contracts";
import type { Scenario } from "./types.js";

export interface LinkSpec {
  slug: string;
  runId: string;
  scenario: Scenario;
  /** Outcome-server base URL, e.g. http://localhost:7070 */
  outcomeBase: string;
  orgId: string;
}

/** Build the per-case LinkConfig (architecture section 9.1). Pure. */
export function buildLinkConfig(spec: LinkSpec, now: Date = new Date()): LinkConfig {
  const { slug, runId, scenario, outcomeBase, orgId } = spec;
  const m3 = scenario.m3;
  return {
    v: 1,
    id: randomUUID(),
    orgId,
    host: DefaultHostKey,
    slug,
    destinationUrl: `${outcomeBase}/dest/${runId}/${slug}`,
    status: "active",
    protection: {
      mode: scenario.mode,
      challengeType: scenario.challengeType,
      botAction: scenario.botAction ?? "decoy",
      // noDecoy: no link / org / platform decoy URL, the edge answers with its generated decoy page (/__ab/d/<seed>)
      ...(m3?.noDecoy ? {} : { decoyUrl: `${outcomeBase}/decoy/${runId}/${slug}` }),
      ...(scenario.sensor ? { sensor: scenario.sensor } : {}),
    },
    targeting: scenario.targeted
      ? [{ id: "r1", priority: 10, match: {}, destinationUrl: `${outcomeBase}/targeted/${runId}/${slug}` }]
      : [],
    geoFence: null,
    expiresAt: null,
    clickCap: null,
    paramMode: "destination_wins",
    appendParams: null,
    fallbackUrl: null,
    orgDefaultDecoyUrl: null,
    ...(m3?.tracking ? { tracking: { clickId: m3.tracking.clickId, clickIdParam: "ab_cid", beacon: m3.tracking.beacon } } : {}),
    ...(m3?.canary ? { canary: true } : {}),
    updatedAt: now.toISOString(),
  } as LinkConfig;
}

/** Per-org whitelist SET key (`_global` = platform-wide). Single place to adjust the contract. */
export function whitelistKey(orgId: string): string {
  return `ab:whitelist:cidrs:${orgId}`;
}

const changed = (orgId: string): string => JSON.stringify({ type: "whitelist.changed", orgId } satisfies ConfigEvent & { orgId: string });

/** Redis-side fixture management for one harness run. Never touches keys it did not create. */
export class Fixtures {
  private created: { key: string; idKey: string; slug: string; id: string }[] = [];
  private whitelisted: { orgId: string; cidr: string }[] = [];
  constructor(private readonly redis: Redis) {}

  async createLinks(specs: LinkSpec[]): Promise<void> {
    const pipe = this.redis.pipeline();
    for (const s of specs) {
      const cfg = buildLinkConfig(s);
      const key = linkKey(DefaultHostKey, s.slug);
      pipe.set(key, JSON.stringify(cfg), "EX", 6 * 3600);
      pipe.set(linkIdKey(cfg.id), `${DefaultHostKey}:${s.slug}`, "EX", 6 * 3600);
      this.created.push({ key, idKey: linkIdKey(cfg.id), slug: s.slug, id: cfg.id });
    }
    pipe.incr(ConfigVersionKey);
    for (const s of specs) {
      const ev: ConfigEvent = { type: "link.upsert", host: DefaultHostKey, slug: s.slug };
      pipe.publish(ConfigEventsChannel, JSON.stringify(ev));
    }
    await pipe.exec();
  }

  /** Add an IP to the global whitelist per contract: SADD, INCR version, PUBLISH. */
  async whitelistAdd(orgId: string, ip: string): Promise<void> {
    const cidr = `${ip}/32`;
    this.whitelisted.push({ orgId, cidr });
    await this.redis.sadd(whitelistKey(orgId), cidr);
    await this.redis.incr(WhitelistVersionKey);
    await this.redis.publish(ConfigEventsChannel, changed(orgId));
  }

  async whitelistRemove(orgId: string, ip: string): Promise<void> {
    const cidr = `${ip}/32`;
    await this.redis.srem(whitelistKey(orgId), cidr);
    await this.redis.incr(WhitelistVersionKey);
    await this.redis.publish(ConfigEventsChannel, changed(orgId));
    this.whitelisted = this.whitelisted.filter((w) => !(w.orgId === orgId && w.cidr === cidr));
  }

  /** Delete every key this run created and tell the edge to drop its cache. */
  async cleanup(): Promise<void> {
    for (const w of this.whitelisted) {
      await this.redis.srem(whitelistKey(w.orgId), w.cidr).catch(() => 0);
      await this.redis.publish(ConfigEventsChannel, changed(w.orgId)).catch(() => 0);
    }
    if (this.whitelisted.length) await this.redis.incr(WhitelistVersionKey).catch(() => 0);
    this.whitelisted = [];
    if (this.created.length === 0) return;
    const pipe = this.redis.pipeline();
    for (const c of this.created) {
      pipe.del(c.key, c.idKey);
      pipe.del(`ab:link:clicks:${c.id}`);
      const ev: ConfigEvent = { type: "link.delete", host: DefaultHostKey, slug: c.slug, linkId: c.id };
      pipe.publish(ConfigEventsChannel, JSON.stringify(ev));
    }
    pipe.incr(ConfigVersionKey);
    await pipe.exec();
    this.created = [];
  }
}
