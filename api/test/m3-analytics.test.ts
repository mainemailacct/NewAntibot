/**
 * Milestone 3 analytics semantics (architecture 16.8): final verdict = latest phase event (challenge > sensor > request),
 * unresolved incl. PoW/puzzle pages after 120 s, challengePassRate, honeypotHits, canaryHits, clickQuality, signals of the new layers/phases,
 * decision log grouping of all phases, conversions by verdict. Exact numbers on the raw path and on the rollup path over one mixed
 * fixture (M1 rows, M2 two-phase rows, M3 challenge/beacon/honeypot/conversion rows). Per-run ClickHouse database ab_t037_*; skipped without ClickHouse.
 */
import { createClient, type ClickHouseClient } from "@clickhouse/client";
import type { FastifyInstance } from "fastify";
import { randomBytes, randomUUID } from "node:crypto";
import { Redis } from "ioredis";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { buildApp } from "../src/app.js";
import { createPostgres } from "../src/clients/postgres.js";
import { eventToRow, toClickHouseTs3, type ParsedEvent } from "../src/clickhouse/event.js";
import { runMigrations } from "../src/clickhouse/migrate.js";
import { overviewQuery, unresolvedQuery, type Scope } from "../src/clickhouse/queries.js";
import { registerServices } from "../src/clickhouse/services.js";
import { generateEvent, makeRng } from "../src/clickhouse/synthetic.js";
import { loadConfig } from "../src/config.js";
import { TEST_DB_URL, TEST_REDIS_URL } from "./global-setup.js";
import { checkResponse } from "./openapi.js";

const DB = `ab_t037_m${randomBytes(4).toString("hex")}`;
const HOUR = 3600_000;
const env = { AB_ENV: "dev", AB_AUTH_STUB: "1", AB_CLICKHOUSE_DB: DB, AB_REDIS_URL: TEST_REDIS_URL, AB_DATABASE_URL: TEST_DB_URL };
const up = await (async () => {
  try {
    const c = createClient({ url: "http://localhost:8123", username: "antibot", password: "antibot", request_timeout: 2000 });
    const ok = (await c.ping()).success;
    await c.close();
    return ok;
  } catch {
    return false;
  }
})();

const ORG_RAW = randomUUID();
const ORG_ROLL = randomUUID();
const USER = randomUUID();
const headers = (org: string) => ({ "x-ab-dev-user": USER, "x-ab-dev-org": org, "x-ab-dev-role": "owner" });

type Sig = [string, number, number];
interface Mk {
  org?: string; ms: number; request: string; type: ParsedEvent["event_type"]; phase: ParsedEvent["phase"];
  action: ParsedEvent["action"]; outcome: ParsedEvent["outcome"]; human?: boolean; category?: string; verified?: boolean;
  signals?: Sig[]; risk?: number; link?: string; extra?: Partial<ParsedEvent>;
}
function mk(rng: () => number, o: Mk & { org: string }): ParsedEvent {
  const e = generateEvent(rng, { orgId: o.org, linkIds: [o.link ?? "L1"] }, o.ms);
  return {
    ...e, request_id: o.request, event_type: o.type, phase: o.phase, action: o.action, outcome: o.outcome, is_human: o.human ?? false,
    category: o.category ?? "", country: "US", verified_agent: o.verified ?? false, whitelisted: false, risk: o.risk ?? 10, link_id: o.link ?? "L1",
    signals: (o.signals ?? []).map(([id, layer, points]) => ({ id, layer, score: 1, conf: 1, weight: points, points })),
    ...o.extra,
  };
}

const HOSTING: Sig = ["l1.asn.hosting", 1, 1.5];
const DC: Sig = ["l1.asn.datacenter", 1, 3];
const WEBDRIVER: Sig = ["l3.auto.webdriver", 3, 10];

interface Fx { events: ParsedEvent[]; conversions: Record<string, unknown>[] }

/**
 * Requests R1..R15 (all link L1): R1-R3 M1 ALLOW humans, R4 M1 BLOCK datacenter, R5 sensor pass, R6 sensor fail (webdriver),
 * R7 sensor page abandoned (unresolved), R8 sensor -> PoW -> pass, R9 sensor -> PoW -> fail, R10 PoW page straight from the request phase
 * abandoned (unresolved), R11 sensor -> PoW -> puzzle page -> pass, R12 sensor -> PoW page abandoned (unresolved), R13 canary hit (bot),
 * R14 pending PoW page (dated in the future), R15 verified agent. Beacons for R1 (10), R2 (30), R8 (70) humans and R6 (90) bot; honeypot hits on R6 and R9.
 */
function fixture(rng: () => number, org: string, base: number, now: number): Fx {
  const events: ParsedEvent[] = [];
  const n = (i: number) => `${org.slice(0, 8)}-R${i}`;
  let t = base;
  const next = () => (t += 10_000);
  const E = (o: Mk) => events.push(mk(rng, { ...o, org }));
  const reqAt: Record<number, number> = {};
  const req = (i: number, o: Partial<Mk> & Pick<Mk, "action" | "outcome">, at?: number) => {
    reqAt[i] = at ?? next();
    E({ ms: reqAt[i] as number, request: n(i), type: "decision", phase: "request", ...o });
  };
  const later = (i: number, plus: number, o: Partial<Mk> & Pick<Mk, "type" | "phase" | "action" | "outcome">) =>
    E({ ms: (reqAt[i] as number) + plus, request: n(i), ...o });

  for (const i of [1, 2, 3]) req(i, { action: "ALLOW", outcome: "destination", human: true });
  req(4, { action: "BLOCK", outcome: "block", category: "datacenter", signals: [DC] });
  req(5, { action: "ALLOW", outcome: "sensor", signals: [HOSTING] });
  later(5, 2000, { type: "challenge_pass", phase: "sensor", action: "ALLOW", outcome: "destination", human: true, signals: [HOSTING] });
  req(6, { action: "ALLOW", outcome: "sensor", signals: [HOSTING] });
  later(6, 2000, { type: "challenge_fail", phase: "sensor", action: "DECEIVE", outcome: "decoy", category: "headless", risk: 99, signals: [HOSTING, WEBDRIVER] });
  later(6, 3000, { type: "honeypot", phase: "request", action: "NONE", outcome: "destination" });
  req(7, { action: "ALLOW", outcome: "sensor", signals: [HOSTING] });
  // R8: sensor -> PoW -> pass (kid / model / pow_ms on the challenge event)
  req(8, { action: "ALLOW", outcome: "sensor", signals: [HOSTING] });
  later(8, 2000, { type: "decision", phase: "sensor", action: "CHALLENGE", outcome: "pow", signals: [HOSTING] });
  later(8, 4000, {
    type: "challenge_pass", phase: "challenge", action: "ALLOW", outcome: "destination", human: true, signals: [HOSTING, ["l7.pow.solved", 7, 0]],
    extra: { kid: "kid-r8", model_log_odds: 0.4, model_version: "m-1", model_applied: false, pow_ms: 800, variant: 5 },
  });
  // R9: sensor -> PoW -> fail
  req(9, { action: "ALLOW", outcome: "sensor", signals: [HOSTING] });
  later(9, 2000, { type: "decision", phase: "sensor", action: "CHALLENGE", outcome: "pow", signals: [HOSTING] });
  later(9, 4000, { type: "challenge_fail", phase: "challenge", action: "DECEIVE", outcome: "decoy", category: "automation", risk: 90, signals: [HOSTING, ["l7.pow.failed", 7, 3]] });
  later(9, 5000, { type: "honeypot", phase: "challenge", action: "NONE", outcome: "destination" });
  req(10, { action: "CHALLENGE", outcome: "pow" });
  // R11: sensor -> PoW -> puzzle page -> puzzle pass
  req(11, { action: "ALLOW", outcome: "sensor", signals: [HOSTING] });
  later(11, 2000, { type: "decision", phase: "sensor", action: "CHALLENGE", outcome: "pow", signals: [HOSTING] });
  later(11, 4000, { type: "decision", phase: "challenge", action: "CHALLENGE", outcome: "puzzle", signals: [HOSTING] });
  later(11, 8000, { type: "challenge_pass", phase: "challenge", action: "ALLOW", outcome: "destination", human: true, signals: [HOSTING, ["l7.puzzle.solved", 7, -1]] });
  // R12: sensor -> PoW page, abandoned
  req(12, { action: "ALLOW", outcome: "sensor", signals: [HOSTING] });
  later(12, 2000, { type: "decision", phase: "sensor", action: "CHALLENGE", outcome: "pow", signals: [HOSTING] });
  req(13, { action: "BLOCK", outcome: "decoy", category: "headless", signals: [["l8.canary.hit", 8, 10]] });
  req(14, { action: "CHALLENGE", outcome: "pow" }, now + 30 * 60_000);
  req(15, { action: "ALLOW", outcome: "destination", verified: true, category: "verified_agent" });
  // beacons (post-hoc, never change the verdict)
  const beacon = (i: number, risk: number, sig: Sig) =>
    later(i, 20_000, { type: "behavior", phase: "beacon", action: "ALLOW", outcome: "destination", risk, signals: [sig], human: true });
  beacon(1, 10, ["l6.input.natural", 6, -1]);
  beacon(2, 30, ["l6.pointer.linear", 6, 1.5]);
  beacon(8, 70, ["l6.pointer.linear", 6, 1.5]);
  beacon(6, 90, ["l6.pointer.linear", 6, 1.5]);

  const conv = (i: number, id: string, value: number, plus = 60_000) => ({
    event_id: randomUUID(), ts: toClickHouseTs3(new Date((reqAt[i] as number) + plus).toISOString()), org_id: org, link_id: "L1", request_id: n(i),
    conversion_id: id, value, currency: "CHF", source: "postback",
  });
  const conversions = [
    conv(1, "c1", 10), conv(1, "c1", 10, 90_000), // re-delivered: one conversion
    conv(2, "c2", 20), conv(8, "c8", 5), conv(6, "c6", 100), conv(13, "c13", 50), conv(12, "c12", 7),
    { ...conv(1, "x", 1), request_id: "no-such-request" },
  ];
  return { events, conversions };
}

const TOTALS = {
  clicks: 15, human: 6, bots: 4, challenged: 2, challengedPassed: 0, whitelisted: 0, verifiedAgents: 1, unresolved: 3, sensorChecked: 7,
  challengeServed: 6, challengePassed: 2, challengePassRate: 2 / 6, honeypotHits: 2, canaryHits: 1,
  clickQuality: {
    beacons: 3, mean: 36.67, p50: 30, p90: 62,
    buckets: [{ from: 0, to: 20, count: 1 }, { from: 20, to: 40, count: 1 }, { from: 40, to: 60, count: 0 }, { from: 60, to: 80, count: 1 }, { from: 80, to: null, count: 0 }],
  },
};

describe.skipIf(!up)("M3 analytics semantics", () => {
  let ch: ClickHouseClient;
  let app: FastifyInstance;
  let redis: Redis;
  let pg: ReturnType<typeof createPostgres>;
  const now = Date.now();
  const get = async (org: string, path: string) => {
    const res = await app.inject({ method: "GET", url: `/v1${path}`, headers: headers(org) });
    expect(res.statusCode, res.body).toBe(200);
    return res;
  };
  const range = (hours: number) => {
    const to = new Date(now + HOUR);
    return `from=${encodeURIComponent(new Date(to.getTime() - hours * HOUR - 7 * 60_000).toISOString())}&to=${encodeURIComponent(to.toISOString())}`;
  };

  beforeAll(async () => {
    const config = loadConfig(env);
    ch = createClient({ url: config.AB_CLICKHOUSE_URL, username: "antibot", password: "antibot" });
    await ch.command({ query: `DROP DATABASE IF EXISTS ${DB}` });
    await runMigrations(ch, DB);
    redis = new Redis(config.AB_REDIS_URL);
    pg = createPostgres(TEST_DB_URL);
    const rng = makeRng(37);
    const a = fixture(rng, ORG_RAW, now - 2 * HOUR, now);
    const b = fixture(rng, ORG_ROLL, now - 3 * 24 * HOUR, now);
    await ch.insert({ table: `${DB}.decision_events`, values: [...a.events, ...b.events].map(eventToRow), format: "JSONEachRow" });
    await ch.insert({ table: `${DB}.conversions`, values: [...a.conversions, ...b.conversions], format: "JSONEachRow" });
    registerServices(config, { ch, redis, nats: async () => { throw new Error("no nats"); } });
    app = await buildApp({ config, db: pg.db, redis, probes: { postgres: async () => true, redis: async () => true, clickhouse: async () => true, nats: async () => true } });
    await app.ready();
  }, 60_000);

  afterAll(async () => {
    await app?.close();
    await pg?.close();
    await ch?.command({ query: `DROP DATABASE IF EXISTS ${DB}` }).catch(() => undefined);
    await ch?.close();
    await redis?.quit().catch(() => undefined);
  }, 30_000);

  for (const [label, org, hours] of [["raw path", ORG_RAW, 24], ["rollup path", ORG_ROLL, 120]] as const) {
    describe(label, () => {
      it("overview totals follow the M3 definitions", async () => {
        const res = await get(org, `/analytics/overview?${range(hours)}`);
        checkResponse("/analytics/overview", "get", res);
        const ov = res.json();
        expect(ov.totals).toEqual(TOTALS);
        expect(ov.humanRate).toBeCloseTo(6 / 15, 10);
        expect(ov.botsByCategory).toEqual({ datacenter: 1, headless: 2, automation: 1 });
      });

      it("timeseries and breakdowns use the final verdict", async () => {
        const ts = (await get(org, `/analytics/timeseries?${range(hours)}&interval=day`)).json().items as Record<string, number>[];
        const sum = (k: string) => ts.reduce((s, p) => s + (p[k] as number), 0);
        expect([sum("total"), sum("human"), sum("bot"), sum("challenged")]).toEqual([15, 6, 4, 2]);
        const rowsOf = async (dim: string) =>
          Object.fromEntries(((await get(org, `/analytics/breakdown?${range(hours)}&dimension=${dim}`)).json().items as { key: string; total: number; human: number; bot: number }[]).map((r) => [r.key, [r.total, r.human, r.bot]]));
        // finals: R1-R4, R13, R15 (request), R5, R6 (sensor), R8, R9, R11 (challenge) = 11
        expect(await rowsOf("category")).toEqual({ "": [6, 6, 0], datacenter: [1, 0, 1], headless: [2, 0, 2], automation: [1, 0, 1], verified_agent: [1, 0, 0] });
        expect(await rowsOf("action")).toEqual({ ALLOW: [7, 6, 0], BLOCK: [2, 0, 2], DECEIVE: [2, 0, 2] });
      });

      it("signals include the new layers and phases, over final-verdict events and beacons only", async () => {
        const items = (await get(org, `/analytics/signals?${range(hours)}`)).json() as { signalId: string; layer: number; hits: number; hitRate: number; byPhase: Record<string, number>; byAction: Record<string, number> }[];
        const by = Object.fromEntries(items.map((s) => [s.signalId, s]));
        // 11 final-verdict events; sensor events that served the PoW page and the puzzle page are not final
        expect(by["l1.asn.hosting"]).toMatchObject({ hits: 5, byPhase: { sensor: 2, challenge: 3 } });
        expect(by["l1.asn.hosting"]?.hitRate).toBeCloseTo(5 / 11, 10);
        expect(by["l7.pow.solved"]).toMatchObject({ layer: 7, hits: 1, byPhase: { challenge: 1 }, byAction: { ALLOW: 1 } });
        expect(by["l7.pow.failed"]).toMatchObject({ hits: 1, byAction: { DECEIVE: 1 } });
        expect(by["l7.puzzle.solved"]).toMatchObject({ hits: 1 });
        expect(by["l8.canary.hit"]).toMatchObject({ layer: 8, hits: 1, byPhase: { request: 1 }, byAction: { BLOCK: 1 } });
        expect(by["l3.auto.webdriver"]).toMatchObject({ hits: 1, byPhase: { sensor: 1 } });
        expect(by["l6.pointer.linear"]).toMatchObject({ layer: 6, hits: 3, byPhase: { beacon: 3 } });
        expect(by["l6.input.natural"]).toMatchObject({ hits: 1, byPhase: { beacon: 1 } });
      });

      it("the decision log groups all phases of a request and shows kid, model_log_odds and pow_ms", async () => {
        const res = await get(org, `/analytics/decisions?${range(hours)}&limit=50`);
        checkResponse("/analytics/decisions", "get", res);
        const items = res.json().items as Record<string, any>[]; // eslint-disable-line @typescript-eslint/no-explicit-any
        const byReq = Object.fromEntries(items.map((i) => [String(i.request_id).split("-R")[1], i]));
        expect(items).toHaveLength(15);
        const r8 = byReq["8"];
        expect(r8).toMatchObject({ phase: "challenge", action: "ALLOW", outcome: "destination", is_human: true, kid: "kid-r8", model_log_odds: 0.4, model_version: "m-1", pow_ms: 800, request_action: "ALLOW" });
        expect(r8.phases.map((p: { phase: string }) => p.phase)).toEqual(["request", "sensor", "challenge", "beacon"]);
        expect(r8.beacon).toMatchObject({ risk: 70 });
        expect(r8.challenge_signals.map((s: { id: string }) => s.id)).toEqual(["l7.pow.solved"]);
        expect(r8.sensor_signals).toEqual([]);
        const r11 = byReq["11"];
        expect(r11).toMatchObject({ phase: "challenge", outcome: "destination", action: "ALLOW" });
        expect(r11.phases).toHaveLength(4);
        expect(byReq["6"]).toMatchObject({ phase: "sensor", action: "DECEIVE", honeypot_hits: 1 });
        expect(byReq["6"].beacon).toMatchObject({ risk: 90 });
        expect(byReq["9"]).toMatchObject({ phase: "challenge", action: "DECEIVE", honeypot_hits: 1, category: "automation" });
        expect(byReq["1"]).toMatchObject({ phase: "request", beacon: { risk: 10 } });
        expect(byReq["12"]).toMatchObject({ phase: "sensor", outcome: "pow" });
        // filters match the final verdict
        const f = (await get(org, `/analytics/decisions?${range(hours)}&action=DECEIVE`)).json().items as { request_id: string }[];
        expect(f.map((x) => x.request_id.split("-R")[1]).sort()).toEqual(["6", "9"]);
      });

      it("conversions are joined to the final verdict (dedup on the key, requests outside the window ignored)", async () => {
        const res = await get(org, `/analytics/conversions?${range(hours)}`);
        checkResponse("/analytics/conversions", "get", res);
        const c = res.json();
        expect(c.totals).toEqual({ clicks: 15, conversions: 6, value: 192, botConversions: 2 });
        expect(c.byVerdict).toEqual([
          { verdict: "human", clicks: 6, conversions: 3, conversionRate: 0.5, value: 35 },
          { verdict: "bot", clicks: 4, conversions: 2, conversionRate: 0.5, value: 150 },
          { verdict: "unresolved", clicks: 3, conversions: 1, conversionRate: 1 / 3, value: 7 },
        ]);
        expect(c.byLink).toEqual([{ linkId: "L1", clicks: 15, conversions: 6, value: 192, botConversions: 2 }]);
        expect(c.botConversionList.map((b: { conversionId: string; value: number }) => [b.conversionId, b.value]).sort()).toEqual([["c13", 50], ["c6", 100]]);
        const l2 = (await get(org, `/analytics/conversions?${range(hours)}&linkId=L2`)).json();
        expect(l2.totals).toEqual({ clicks: 0, conversions: 0, value: 0, botConversions: 0 });
      });

      it("the export has one row per event with the M3 columns", async () => {
        const res = await get(org, `/analytics/export?${range(hours)}&format=json`);
        const rows = res.json() as Record<string, unknown>[];
        expect(rows.length).toBe(31); // 15 request events + 16 later-phase events (sensor, challenge, beacon, honeypot)
        const r8 = rows.find((r) => r.phase === "challenge" && r.kid === "kid-r8");
        expect(r8).toMatchObject({ model_log_odds: 0.4, model_version: "m-1", pow_ms: 800, variant: 5, model_applied: 0 });
        expect(rows.find((r) => r.phase === "request")).toMatchObject({ variant: -1, kid: "" });
        expect(new Set(rows.map((r) => r.phase))).toEqual(new Set(["request", "sensor", "challenge", "beacon"]));
        const csv = (await get(org, `/analytics/export?${range(hours)}&format=csv`)).body.split("\r\n")[0] as string;
        expect(csv.endsWith("kid,model_log_odds,model_version,model_applied,pow_ms,variant")).toBe(true);
      });
    });
  }

  it("raw and rollup read paths return identical facts over the same range", async () => {
    const to = new Date(now + HOUR);
    const base: Scope = { db: DB, orgId: ORG_ROLL, from: new Date(to.getTime() - 120 * HOUR), to, now: new Date(now) };
    const run = async (path: "raw" | "rollup") => {
      const sc = { ...base, path };
      const q = overviewQuery(sc);
      const rs = await ch.query({ query: q.sql, query_params: q.params, format: "JSONEachRow", clickhouse_settings: { output_format_json_quote_64bit_integers: 0 } });
      const u = unresolvedQuery(sc);
      const ur = await (await ch.query({ query: u.sql, query_params: u.params, format: "JSONEachRow", clickhouse_settings: { output_format_json_quote_64bit_integers: 0 } })).json<{ n: number }>();
      return { rows: (await rs.json<Record<string, unknown>>()).sort((x, y) => String(x.category).localeCompare(String(y.category))), unresolved: Number(ur[0]?.n) };
    };
    const [raw, roll] = [await run("raw"), await run("rollup")];
    expect(roll).toEqual(raw);
    expect(raw.unresolved).toBe(3);
  });

  it("does not leak across orgs", async () => {
    const ov = (await get(randomUUID(), `/analytics/overview?${range(120)}`)).json();
    expect(ov.totals.clicks).toBe(0);
    expect(ov.totals.clickQuality).toBeNull();
  });
});
