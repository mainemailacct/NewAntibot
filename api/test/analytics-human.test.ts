/**
 * Human-verified counting (fix 7): challenge_pass events count as human (and as challengedPassed) but never as
 * extra clicks. Exact numbers on both the raw path and the rollup path. Uses ClickHouse db ab_t024b; skipped
 * when ClickHouse is unreachable.
 */
import { createClient, type ClickHouseClient } from "@clickhouse/client";
import type { FastifyInstance } from "fastify";
import { randomBytes } from "node:crypto";
import { Redis } from "ioredis";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { buildApp } from "../src/app.js";
import { eventToRow, type ParsedEvent } from "../src/clickhouse/event.js";
import { runMigrations } from "../src/clickhouse/migrate.js";
import { registerServices } from "../src/clickhouse/services.js";
import { generateEvent, makeRng } from "../src/clickhouse/synthetic.js";
import { loadConfig } from "../src/config.js";

const DB = `ab_t037_h${randomBytes(4).toString("hex")}`; // per-run name: concurrent runs must not collide
const HOUR = 3600_000;
const env = { AB_ENV: "dev", AB_AUTH_STUB: "1", AB_CLICKHOUSE_DB: DB, AB_REDIS_URL: "redis://localhost:6379/7" };

async function reachable(): Promise<boolean> {
  try {
    const ch = createClient({ url: "http://localhost:8123", username: "antibot", password: "antibot", request_timeout: 2000 });
    const ok = (await ch.ping()).success;
    await ch.close();
    return ok;
  } catch {
    return false;
  }
}
const up = await reachable();
const headers = (org: string) => ({ "x-ab-dev-user": "u1", "x-ab-dev-org": org, "x-ab-dev-role": "owner" });

type Kind = "allow" | "block" | "challenge" | "pass" | "fail" | "whitelist";
interface Spec { kind: Kind; link: string; country?: string }

/** The dataset: 21 clicks (10 allow, 4 block, 6 challenge, 1 whitelist) + 4 passes + 2 fails. */
function dataset(): Spec[] {
  const out: Spec[] = [];
  const add = (kind: Kind, n: number, link: string, country = "US") => {
    for (let i = 0; i < n; i++) out.push({ kind, link, country });
  };
  add("allow", 8, "L1"); add("allow", 2, "L2", "DE");
  add("block", 4, "L1");
  add("challenge", 5, "L1"); add("challenge", 1, "L2", "DE");
  add("pass", 3, "L1"); add("pass", 1, "L2", "DE"); // 4 of the 6 challenged visitors passed
  add("fail", 2, "L1"); // the other 2 failed
  add("whitelist", 1, "L1");
  return out;
}

function toEvent(rng: () => number, org: string, s: Spec, ms: number): ParsedEvent {
  const e = generateEvent(rng, { orgId: org, linkIds: [s.link] }, ms);
  const base = { ...e, link_id: s.link, country: s.country ?? "US", whitelisted: false, verified_agent: false, category: "" };
  switch (s.kind) {
    case "allow": return { ...base, event_type: "decision", action: "ALLOW", is_human: true };
    case "whitelist": return { ...base, event_type: "decision", action: "WHITELIST", is_human: true, whitelisted: true };
    case "block": return { ...base, event_type: "decision", action: "BLOCK", is_human: false, category: "datacenter" };
    case "challenge": return { ...base, event_type: "decision", action: "CHALLENGE", is_human: false };
    case "pass": return { ...base, event_type: "challenge_pass", action: "ALLOW", is_human: true };
    case "fail": return { ...base, event_type: "challenge_fail", action: "BLOCK", is_human: false };
  }
}

describe.skipIf(!up)("human-verified counting (challenge_pass)", () => {
  let ch: ClickHouseClient;
  let app: FastifyInstance;
  let redis: Redis;
  const now = Date.now();

  const get = async (org: string, path: string) => {
    const res = await app.inject({ method: "GET", url: `/v1${path}`, headers: headers(org) });
    expect(res.statusCode, res.body).toBe(200);
    return res.json();
  };

  beforeAll(async () => {
    const config = loadConfig(env);
    ch = createClient({ url: config.AB_CLICKHOUSE_URL, username: "antibot", password: "antibot" });
    await ch.command({ query: `DROP DATABASE IF EXISTS ${DB}` });
    await runMigrations(ch, DB);
    redis = new Redis(config.AB_REDIS_URL);
    const rng = makeRng(14);
    const rows: ReturnType<typeof eventToRow>[] = [];
    dataset().forEach((s, i) => {
      // raw org: within the last 3 h; rollup org: 3 days back (hour-aligned middle of a 5-day range), spread over hours
      rows.push(eventToRow(toEvent(rng, "h_raw", s, now - 60_000 - (i % 150) * 60_000)));
      rows.push(eventToRow(toEvent(rng, "h_roll", s, now - 3 * 24 * HOUR - (i % 40) * 3 * 60_000)));
    });
    // rollup org: also one click + one pass inside the partial edge hour (read from raw rows)
    rows.push(eventToRow(toEvent(rng, "h_roll", { kind: "challenge", link: "L1" }, now - 30_000)));
    rows.push(eventToRow(toEvent(rng, "h_roll", { kind: "pass", link: "L1" }, now - 20_000)));
    await ch.insert({ table: `${DB}.decision_events`, values: rows, format: "JSONEachRow" });

    registerServices(config, { ch, redis, nats: async () => { throw new Error("no nats"); } });
    app = await buildApp({ config, probes: { postgres: async () => true, redis: async () => true, clickhouse: async () => true, nats: async () => true } });
    await app.ready();
  }, 60_000);

  afterAll(async () => {
    await app?.close();
    await ch?.command({ query: `DROP DATABASE IF EXISTS ${DB}` }).catch(() => undefined);
    await ch?.close();
    await redis?.quit().catch(() => undefined);
  }, 30_000);

  const q = (hours: number) => {
    const to = new Date(now + 60_000);
    const from = new Date(to.getTime() - hours * HOUR - 7 * 60_000);
    return `from=${encodeURIComponent(from.toISOString())}&to=${encodeURIComponent(to.toISOString())}`;
  };

  for (const [label, org, hours, extra] of [["raw path", "h_raw", 24, 0], ["rollup path", "h_roll", 120, 1]] as const) {
    it(`overview, timeseries, breakdown and per-link are exact - ${label}`, async () => {
      // extra = the edge-hour challenge (+1 click, +1 challenged) and its pass (+1 human, +1 challengedPassed)
      const ov = await get(org, `/analytics/overview?${q(hours)}`);
      expect(ov.totals).toEqual({
        clicks: 21 + extra, human: 15 + extra, bots: 4, challenged: 6 + extra, challengedPassed: 4 + extra,
        whitelisted: 1, verifiedAgents: 0, unresolved: 0, sensorChecked: 0,
        challengeServed: 0, challengePassed: 0, challengePassRate: 0, honeypotHits: 0, canaryHits: 0, clickQuality: null,
      });
      expect(ov.humanRate).toBeCloseTo((15 + extra) / (21 + extra), 10);
      expect(ov.botsByCategory).toEqual({ datacenter: 4 });

      for (const interval of ["hour", "day"]) {
        const ts = (await get(org, `/analytics/timeseries?${q(hours)}&interval=${interval}`)).items as Record<string, number>[];
        const sum = (k: string) => ts.reduce((s, p) => s + (p[k] as number), 0);
        expect([sum("total"), sum("human"), sum("bot"), sum("challenged"), sum("challengedPassed")])
          .toEqual([21 + extra, 15 + extra, 4, 6 + extra, 4 + extra]);
      }

      const byAction = (await get(org, `/analytics/breakdown?${q(hours)}&dimension=action`)).items as { key: string; total: number; human: number; bot: number }[];
      expect(Object.fromEntries(byAction.map((r) => [r.key, [r.total, r.human, r.bot]]))).toEqual({
        ALLOW: [10, 10, 0], BLOCK: [4, 0, 4], CHALLENGE: [6 + extra, 4 + extra, 0], WHITELIST: [1, 1, 0],
      });
      const byCountry = (await get(org, `/analytics/breakdown?${q(hours)}&dimension=country`)).items as { key: string; total: number; human: number }[];
      const c = Object.fromEntries(byCountry.map((r) => [r.key, [r.total, r.human]]));
      expect(c.DE).toEqual([3, 3]); // 2 allow + 1 challenge, 1 pass
      expect(c.US).toEqual([18 + extra, 12 + extra]);

      const l2 = await get(org, `/analytics/overview?${q(hours)}&linkId=L2`);
      expect(l2.totals).toMatchObject({ clicks: 3, human: 3, challenged: 1, challengedPassed: 1, bots: 0 });
      const l1 = await get(org, `/analytics/overview?${q(hours)}&linkId=L1`);
      expect(l1.totals).toMatchObject({ clicks: 18 + extra, human: 12 + extra, challenged: 5 + extra, challengedPassed: 3 + extra });
    });
  }

  it("keeps rollup and raw results identical (migration backfill is idempotent)", async () => {
    await runMigrations(ch, DB);
    await runMigrations(ch, DB);
    const ov = await get("h_roll", `/analytics/overview?${q(120)}`);
    expect(ov.totals.challengedPassed).toBe(5);
  });
});
