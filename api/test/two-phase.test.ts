/**
 * Two-phase analytics (architecture 15.8): exact numbers on the raw path and on the rollup path, decision log grouping,
 * signal hit rates, labels, export columns, SSE trimming and the M1 -> M2 ClickHouse migration.
 * Uses per-run ClickHouse databases ab_t037_* and Postgres/Redis of the test setup; skipped when ClickHouse is unreachable.
 */
import { createClient, type ClickHouseClient } from "@clickhouse/client";
import type { FastifyInstance } from "fastify";
import { execFileSync } from "node:child_process";
import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { randomBytes, randomUUID } from "node:crypto";
import { eq } from "drizzle-orm";
import { Redis } from "ioredis";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { buildApp } from "../src/app.js";
import { createPostgres } from "../src/clients/postgres.js";
import { eventToRow, type EventRow, type ParsedEvent } from "../src/clickhouse/event.js";
import { loadMigrations, runMigrations } from "../src/clickhouse/migrate.js";
import { finalsQuery, overviewQuery, planScope, signalsQuery, unresolvedQuery, type Scope } from "../src/clickhouse/queries.js";
import { registerServices } from "../src/clickhouse/services.js";
import { generateEvent, makeRng } from "../src/clickhouse/synthetic.js";
import { loadConfig } from "../src/config.js";
import { auditLog } from "../src/db/schema.js";
import { createLabel } from "../src/modules/analytics/labels.js";
import { TEST_DB_URL, TEST_REDIS_URL } from "./global-setup.js";
import { call, makeEnv, register } from "./helpers.js";
import { checkResponse } from "./openapi.js";

const RUN = randomBytes(4).toString("hex");
const DB = `ab_t037_p${RUN}`;
const HOUR = 3600_000;
const env = { AB_ENV: "dev", AB_AUTH_STUB: "1", AB_CLICKHOUSE_DB: DB, AB_REDIS_URL: TEST_REDIS_URL, AB_DATABASE_URL: TEST_DB_URL };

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

const ORG_RAW = randomUUID();
const ORG_ROLL = randomUUID();
const OTHER = randomUUID();
const USER = randomUUID();
const headers = (org: string) => ({ "x-ab-dev-user": USER, "x-ab-dev-org": org, "x-ab-dev-role": "owner" });

interface Mk {
  org: string; link: string; ms: number; request: string; type: ParsedEvent["event_type"]; phase: "request" | "sensor";
  action: ParsedEvent["action"]; outcome: ParsedEvent["outcome"]; human: boolean; category?: string; country?: string;
  verified?: boolean; whitelisted?: boolean; signals?: [string, number, number][]; risk?: number;
}

function mk(rng: () => number, o: Mk): ParsedEvent {
  const e = generateEvent(rng, { orgId: o.org, linkIds: [o.link] }, o.ms);
  return {
    ...e,
    request_id: o.request, event_type: o.type, phase: o.phase, action: o.action, outcome: o.outcome, is_human: o.human,
    category: o.category ?? "", country: o.country ?? "US", verified_agent: o.verified ?? false, whitelisted: o.whitelisted ?? false,
    risk: o.risk ?? 10, link_id: o.link,
    signals: (o.signals ?? []).map(([id, layer, points]) => ({ id, layer, score: 1, conf: 1, weight: points, points })),
    ...(o.phase === "sensor" ? { sensor_ms: 420, sensor_build: "b1", device_hash: "dev-hash-1" } : {}),
  };
}

const HOSTING: [string, number, number] = ["l1.asn.hosting", 1, 1.5];
const DC: [string, number, number] = ["l1.asn.datacenter", 1, 3];
const WEBDRIVER: [string, number, number] = ["l3.auto.webdriver", 3, 10];
const UAJS: [string, number, number] = ["l5.ua.js_mismatch", 5, 2];
const GOODHIST: [string, number, number] = ["l4.device.good_history", 4, -1];

/**
 * The mixed fixture of one org (identical numbers on both paths), `base` = epoch ms of the first event.
 * L1: M1-style (3 ALLOW, 2 BLOCK datacenter, 1 CHALLENGE + M1 pass), 4 passing sensor flows, 3 failing, 2 unresolved,
 * 2 ambiguous (CHALLENGE -> sensor ALLOW), 1 whitelisted, 1 verified agent. L2 (country DE): 2 passing flows.
 * Extras (recent): a pending request (20 s old, no sensor event yet) and a passing flow 3 min old.
 */
function fixture(rng: () => number, org: string, base: number, now: number): ParsedEvent[] {
  const out: ParsedEvent[] = [];
  let n = 0;
  let t = base;
  const rid = () => `${org.slice(0, 8)}-r${++n}`;
  const next = () => (t += 7_000);
  const req = (o: Partial<Mk> & Pick<Mk, "action" | "human">, link = "L1"): string => {
    const request = o.request ?? rid();
    out.push(mk(rng, { org, link, ms: next(), request, type: "decision", phase: "request", outcome: "destination", ...o }));
    return request;
  };
  const sensorReq = (action: ParsedEvent["action"], link = "L1", country = "US", ms?: number): { request: string; ms: number } => {
    const request = rid();
    const at = ms ?? next();
    out.push(mk(rng, { org, link, ms: at, request, type: "decision", phase: "request", action, outcome: "sensor", human: false, country, signals: [HOSTING] }));
    return { request, ms: at };
  };
  const resolve = (r: { request: string; ms: number }, o: Partial<Mk> & Pick<Mk, "type" | "action" | "human">, link = "L1", country = "US") =>
    out.push(mk(rng, { org, link, ms: r.ms + 2_000, request: r.request, phase: "sensor", outcome: o.action === "ALLOW" ? "destination" : "decoy", country, ...o }, ));

  for (let i = 0; i < 3; i++) req({ action: "ALLOW", human: true });
  for (let i = 0; i < 2; i++) req({ action: "BLOCK", human: false, outcome: "block", category: "datacenter", signals: [DC] });
  const ch = req({ action: "CHALLENGE", human: false, outcome: "challenge" });
  out.push(mk(rng, { org, link: "L1", ms: next(), request: ch, type: "challenge_pass", phase: "request", action: "ALLOW", outcome: "destination", human: true }));
  for (let i = 0; i < 4; i++) resolve(sensorReq("ALLOW"), { type: "challenge_pass", action: "ALLOW", human: true, signals: [HOSTING] });
  for (let i = 0; i < 3; i++) resolve(sensorReq("ALLOW"), { type: "challenge_fail", action: "DECEIVE", human: false, category: "headless", signals: [WEBDRIVER, UAJS], risk: 99 });
  for (let i = 0; i < 2; i++) sensorReq("ALLOW"); // unresolved
  for (let i = 0; i < 2; i++) resolve(sensorReq("CHALLENGE"), { type: "challenge_pass", action: "ALLOW", human: true, signals: [HOSTING, GOODHIST] });
  req({ action: "WHITELIST", human: true, whitelisted: true });
  req({ action: "ALLOW", human: false, verified: true, category: "verified_agent" });
  for (let i = 0; i < 2; i++) resolve(sensorReq("ALLOW", "L2", "DE"), { type: "challenge_pass", action: "ALLOW", human: true, signals: [HOSTING] }, "L2", "DE");
  sensorReq("ALLOW", "L1", "US", now + 30 * 60_000); // pending (dated 30 min ahead so the 60 s rule cannot expire during a slow run)
  resolve(sensorReq("ALLOW", "L1", "US", now - 180_000), { type: "challenge_pass", action: "ALLOW", human: true, signals: [HOSTING] });
  return out;
}

/** Totals of the fixture (see `fixture`). */
const TOTALS = {
  clicks: 23, human: 14, bots: 5, challenged: 3, challengedPassed: 1, whitelisted: 1, verifiedAgents: 1,
  unresolved: 2, sensorChecked: 15,
  challengeServed: 0, challengePassed: 0, challengePassRate: 0, honeypotHits: 0, canaryHits: 0, clickQuality: null,
};

describe.skipIf(!up)("two-phase analytics", () => {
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
    const from = new Date(to.getTime() - hours * HOUR - 7 * 60_000);
    return `from=${encodeURIComponent(from.toISOString())}&to=${encodeURIComponent(to.toISOString())}`;
  };

  beforeAll(async () => {
    const config = loadConfig(env);
    ch = createClient({ url: config.AB_CLICKHOUSE_URL, username: "antibot", password: "antibot" });
    await ch.command({ query: `DROP DATABASE IF EXISTS ${DB}` });
    await runMigrations(ch, DB);
    redis = new Redis(config.AB_REDIS_URL);
    pg = createPostgres(TEST_DB_URL);
    const rows: EventRow[] = [];
    const rng = makeRng(24);
    for (const e of fixture(rng, ORG_RAW, now - 2 * HOUR, now)) rows.push(eventToRow(e));
    for (const e of fixture(rng, ORG_ROLL, now - 3 * 24 * HOUR, now)) rows.push(eventToRow(e));
    // another org shares nothing: one request that only it knows
    rows.push(eventToRow(mk(rng, { org: OTHER, link: "LX", ms: now - HOUR, request: "other-r1", type: "decision", phase: "request", action: "ALLOW", outcome: "destination", human: true })));
    await ch.insert({ table: `${DB}.decision_events`, values: rows, format: "JSONEachRow" });

    registerServices(config, { ch, redis, nats: async () => { throw new Error("no nats"); } });
    app = await buildApp({
      config, db: pg.db, redis,
      probes: { postgres: async () => true, redis: async () => true, clickhouse: async () => true, nats: async () => true },
    });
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
    it(`overview, timeseries, breakdown and per-link are exact - ${label}`, async () => {
      const ov = (await get(org, `/analytics/overview?${range(hours)}`)).json();
      checkResponse("/analytics/overview", "get", { statusCode: 200, json: () => ov } as never);
      expect(ov.totals).toEqual(TOTALS);
      expect(ov.humanRate).toBeCloseTo(14 / 23, 10);
      expect(ov.botsByCategory).toEqual({ datacenter: 2, headless: 3 });

      for (const interval of ["hour", "day"]) {
        const ts = (await get(org, `/analytics/timeseries?${range(hours)}&interval=${interval}`)).json().items as Record<string, number>[];
        const sum = (k: string) => ts.reduce((s, p) => s + (p[k] as number), 0);
        expect([sum("total"), sum("human"), sum("bot"), sum("challenged"), sum("challengedPassed")]).toEqual([23, 14, 5, 3, 1]);
      }

      const rowsOf = async (dim: string) =>
        Object.fromEntries(((await get(org, `/analytics/breakdown?${range(hours)}&dimension=${dim}`)).json().items as { key: string; total: number; human: number; bot: number }[]).map((r) => [r.key, [r.total, r.human, r.bot]]));
      // verdict dimensions: total = final verdicts (the 2 unresolved and 2 pending/edge-sensor requests are not attributed)
      expect(await rowsOf("action")).toEqual({
        ALLOW: [13, 12, 0], BLOCK: [2, 0, 2], CHALLENGE: [1, 1, 0], DECEIVE: [3, 0, 3], WHITELIST: [1, 1, 0],
      });
      expect(await rowsOf("category")).toEqual({
        "": [14, 14, 0], datacenter: [2, 0, 2], headless: [3, 0, 3], verified_agent: [1, 0, 0],
      });
      // request dimensions: total = clicks
      expect(await rowsOf("country")).toEqual({ US: [21, 12, 5], DE: [2, 2, 0] });

      const l1 = (await get(org, `/analytics/overview?${range(hours)}&linkId=L1`)).json();
      expect(l1.totals).toEqual({ ...TOTALS, clicks: 21, human: 12, sensorChecked: 13 });
      const l2 = (await get(org, `/analytics/overview?${range(hours)}&linkId=L2`)).json();
      expect(l2.totals).toMatchObject({ clicks: 2, human: 2, bots: 0, challenged: 0, sensorChecked: 2, unresolved: 0 });
    });
  }

  it("raw and rollup read paths return identical facts (forced paths over the same range)", async () => {
    const to = new Date(now + HOUR);
    const from = new Date(to.getTime() - 120 * HOUR);
    const base: Scope = { db: DB, orgId: ORG_ROLL, from, to, now: new Date(now) };
    const run = async (path: "raw" | "rollup") => {
      const sc = { ...base, path };
      const q = overviewQuery(sc);
      const rs = await ch.query({ query: q.sql, query_params: q.params, format: "JSONEachRow", clickhouse_settings: { output_format_json_quote_64bit_integers: 0 } });
      const u = unresolvedQuery(sc);
      const us = await ch.query({ query: u.sql, query_params: u.params, format: "JSONEachRow", clickhouse_settings: { output_format_json_quote_64bit_integers: 0 } });
      const data = (await rs.json<Record<string, unknown>>()).sort((a, b) => String(a.category).localeCompare(String(b.category)));
      return { data, unresolved: (await us.json<{ n: number }>())[0]?.n, plan: planScope(sc) };
    };
    const raw = await run("raw");
    const roll = await run("rollup");
    expect(raw.plan.mid).toBeUndefined();
    expect(roll.plan.mid).toBeDefined();
    expect(roll.data).toEqual(raw.data);
    expect(raw.unresolved).toBe(2);
    expect(roll.unresolved).toBe(2);
    const fold = async (path: "raw" | "rollup") => {
      const sc = { ...base, path };
      const out = [];
      for (const q of [signalsQuery(sc), finalsQuery(sc)]) {
        const rs = await ch.query({ query: q.sql, query_params: q.params, format: "JSONEachRow", clickhouse_settings: { output_format_json_quote_64bit_integers: 0 } });
        out.push(await rs.json<Record<string, unknown>>());
      }
      const key = (r: Record<string, unknown>) => `${r.signal_id}|${r.action}|${r.phase}`;
      const agg = new Map<string, number[]>();
      for (const r of out[0] ?? []) { const a: number[] = agg.get(key(r)) ?? [0, 0]; a[0] = (a[0] ?? 0) + Number(r.hits); a[1] = (a[1] ?? 0) + Number(r.points_sum); agg.set(key(r), a); }
      return { signals: [...agg.entries()].sort(([a], [b]) => (a < b ? -1 : 1)), total: Number((out[1] as Record<string, unknown>[])[0]?.total) };
    };
    const sraw = await fold("raw");
    const sroll = await fold("rollup");
    expect(sroll).toEqual(sraw);
    expect(sraw.total).toBe(20); // final verdicts of the fixture
    expect(sraw.signals.length).toBe(5);
  });

  it("decision log groups both phases by request and keeps their signals apart", async () => {
    const page = (await get(ORG_RAW, `/analytics/decisions?limit=200&${range(24)}`)).json();
    checkResponse("/analytics/decisions", "get", { statusCode: 200, json: () => page } as never);
    const items = page.items as Record<string, any>[]; // eslint-disable-line @typescript-eslint/no-explicit-any
    // 23 requests + the M1 challenge_pass event row
    expect(items).toHaveLength(24);
    const failed = items.filter((i) => i.event_type === "challenge_fail");
    expect(failed).toHaveLength(3);
    for (const f of failed) {
      expect(f).toMatchObject({ phase: "sensor", action: "DECEIVE", category: "headless", request_action: "ALLOW", sensor_ms: 420, device_hash: "dev-hash-1", sensor_build: "b1" });
      expect(f.request_signals.map((s: { id: string }) => s.id)).toEqual(["l1.asn.hosting"]);
      expect(f.sensor_signals.map((s: { id: string }) => s.id)).toEqual(["l3.auto.webdriver", "l5.ua.js_mismatch"]);
    }
    const unresolved = items.filter((i) => i.outcome === "sensor");
    expect(unresolved).toHaveLength(3); // 2 unresolved + 1 pending, still showing their request-phase verdict
    for (const u of unresolved) expect(u).toMatchObject({ phase: "request", sensor_signals: [] });
    // filters apply to the final verdict
    const byAction = async (a: string) => ((await get(ORG_RAW, `/analytics/decisions?limit=200&action=${a}&${range(24)}`)).json().items as unknown[]).length;
    expect(await byAction("DECEIVE")).toBe(3);
    expect(await byAction("BLOCK")).toBe(2);
    expect(await byAction("CHALLENGE")).toBe(1); // ambiguous requests resolved to ALLOW no longer match their phase-1 CHALLENGE
    // filtered pagination: pages may be short but never lose or repeat rows
    const seen: string[] = [];
    let cur: string | null = null;
    for (let i = 0; i < 10; i++) {
      const pgd = (await get(ORG_RAW, `/analytics/decisions?limit=2&action=ALLOW&${range(24)}${cur ? `&cursor=${cur}` : ""}`)).json();
      for (const it of pgd.items as { event_id: string; action: string }[]) { expect(it.action).toBe("ALLOW"); seen.push(it.event_id); }
      cur = pgd.nextCursor as string | null;
      if (!cur) break;
    }
    expect(seen).toHaveLength(17);
    expect(new Set(seen).size).toBe(17);
    // pagination
    const p1 = (await get(ORG_RAW, `/analytics/decisions?limit=10&${range(24)}`)).json();
    expect(p1.items).toHaveLength(10);
    const p2 = (await get(ORG_RAW, `/analytics/decisions?limit=10&cursor=${p1.nextCursor}&${range(24)}`)).json();
    expect(p2.items[0].event_id).not.toBe(p1.items[9].event_id);
    expect(new Set([...p1.items, ...p2.items].map((i: { event_id: string }) => i.event_id)).size).toBe(20);
  });

  it("signal hit rates over final-verdict events", async () => {
    const res = await get(ORG_RAW, `/analytics/signals?${range(24)}`);
    const body = res.json();
    // 20 final-verdict events: 8 request-phase (3 ALLOW, 2 BLOCK, 1 CHALLENGE, whitelist, verified agent) + 12 sensor-phase
    expect(body).toEqual([
      { signalId: "l1.asn.hosting", layer: 1, hits: 9, hitRate: 9 / 20, avgPoints: 1.5, byAction: { ALLOW: 9 }, byPhase: { sensor: 9 } },
      { signalId: "l3.auto.webdriver", layer: 3, hits: 3, hitRate: 3 / 20, avgPoints: 10, byAction: { DECEIVE: 3 }, byPhase: { sensor: 3 } },
      { signalId: "l5.ua.js_mismatch", layer: 5, hits: 3, hitRate: 3 / 20, avgPoints: 2, byAction: { DECEIVE: 3 }, byPhase: { sensor: 3 } },
      { signalId: "l1.asn.datacenter", layer: 1, hits: 2, hitRate: 2 / 20, avgPoints: 3, byAction: { BLOCK: 2 }, byPhase: { request: 2 } },
      { signalId: "l4.device.good_history", layer: 4, hits: 2, hitRate: 2 / 20, avgPoints: -1, byAction: { ALLOW: 2 }, byPhase: { sensor: 2 } },
    ]);
    const l2 = (await get(ORG_RAW, `/analytics/signals?${range(24)}&linkId=L2`)).json();
    expect(l2).toEqual([{ signalId: "l1.asn.hosting", layer: 1, hits: 2, hitRate: 1, avgPoints: 1.5, byAction: { ALLOW: 2 }, byPhase: { sensor: 2 } }]);
    expect((await get(OTHER, `/analytics/signals?${range(24)}`)).json()).toEqual([]);
  });

  it("exports both phases with phase, device_hash and sensor_ms", async () => {
    const csv = (await get(ORG_RAW, `/analytics/export?format=csv&${range(24)}`)).body.split("\r\n").filter(Boolean);
    const head = csv[0]?.split(",") ?? [];
    expect(head.slice(-10)).toEqual(["phase", "device_hash", "sensor_ms", "sensor_build", "kid", "model_log_odds", "model_version", "model_applied", "pow_ms", "variant"]);
    expect(csv).toHaveLength(1 + 24 + 12); // header + 24 request-phase events + 12 sensor-phase events
    const json = JSON.parse((await get(ORG_RAW, `/analytics/export?format=json&${range(24)}`)).body) as Record<string, unknown>[];
    expect(json.filter((r) => r.phase === "sensor")).toHaveLength(12);
    expect(json.find((r) => r.phase === "sensor")).toMatchObject({ device_hash: "dev-hash-1", sensor_ms: 420, sensor_build: "b1" });
  });

  it("labels: org-scoped, audit-logged, harness source gated", async () => {
    const items = (await get(ORG_RAW, `/analytics/decisions?limit=200&action=DECEIVE&${range(24)}`)).json().items as { request_id: string }[];
    const requestId = items[0]?.request_id as string;
    const post = (org: string, body: unknown) =>
      app.inject({ method: "POST", url: "/v1/analytics/labels", headers: { ...headers(org), "content-type": "application/json", origin: "http://localhost:3000" }, payload: JSON.stringify(body) });

    const ok = await post(ORG_RAW, { requestId, label: "bot", note: "confirmed" });
    expect(ok.statusCode, ok.body).toBe(201);
    checkResponse("/analytics/labels", "post", ok);
    expect(ok.json()).toMatchObject({ requestId, label: "bot", source: "manual", note: "confirmed" });
    const stored = await (await ch.query({ query: `SELECT label, source, note, org_id FROM ${DB}.decision_labels WHERE request_id = {r:String}`, query_params: { r: requestId }, format: "JSONEachRow" })).json<Record<string, string>>();
    expect(stored).toEqual([{ label: "bot", source: "manual", note: "confirmed", org_id: ORG_RAW }]);
    const audit = await pg.db.select().from(auditLog).where(eq(auditLog.entityId, requestId));
    expect(audit.map((a) => a.action)).toEqual(["label.create"]);

    expect((await post(OTHER, { requestId, label: "human" })).statusCode).toBe(404); // another org's request ID
    expect((await post(ORG_RAW, { requestId: "no-such-request", label: "human" })).statusCode).toBe(404);
    expect((await post(ORG_RAW, { requestId, label: "maybe" })).statusCode).toBe(400);
    // harness source: a session / key without the scope is refused even in dev
    const h = await post(ORG_RAW, { requestId, label: "bot", source: "harness" });
    expect(h.statusCode).toBe(403);
    expect(h.json().error.code).toBe("harness_scope_required");

    const deps = { ch, db: DB, ctx: { db: pg.db }, env: "dev" as const };
    const auth = { userId: USER, orgId: ORG_RAW, role: "member" as const };
    await expect(createLabel({ ...deps, env: "prod" }, { ...auth, scopes: ["labels:harness"] }, { requestId, label: "bot", source: "harness" })).rejects.toMatchObject({ code: "harness_disabled" });
    const hr = await createLabel(deps, { ...auth, scopes: ["labels:harness"] }, { requestId, label: "bot", source: "harness" });
    expect(hr.source).toBe("harness");
  });

  it("harness labels: a labels:harness API key works in dev (scopes reach the route), key creation is refused in prod", async () => {
    const items = (await get(ORG_RAW, `/analytics/decisions?limit=5&action=DECEIVE&${range(24)}`)).json().items as { request_id: string }[];
    const requestId = items[0]?.request_id as string;
    const json = { "content-type": "application/json", origin: "http://localhost:3000" };
    const mkKey = (scopes: string[]) =>
      app.inject({ method: "POST", url: "/v1/api-keys", headers: { ...headers(ORG_RAW), ...json }, payload: JSON.stringify({ name: "harness", scopes }) });
    const created = await mkKey(["labels:harness"]);
    expect(created.statusCode, created.body).toBe(201);
    const key = created.json().key as string;
    const post = (k: string, body: unknown) =>
      app.inject({ method: "POST", url: "/v1/analytics/labels", headers: { authorization: `Bearer ${k}`, ...json }, payload: JSON.stringify(body) });
    const ok = await post(key, { requestId, label: "bot", source: "harness" });
    expect(ok.statusCode, ok.body).toBe(201);
    expect(ok.json().source).toBe("harness");
    // a key without the scope cannot post labels at all
    const other = (await mkKey(["analytics:read"])).json().key as string;
    expect((await post(other, { requestId, label: "bot", source: "harness" })).statusCode).toBe(403);
    // prod: the scope cannot be granted
    const prod = await makeEnv({ AB_ENV: "prod" });
    try {
      const s = await register(prod.app);
      const res = await call(prod.app, "POST", "/v1/api-keys", { cookie: s.cookie, body: { name: "h", scopes: ["labels:harness"] } });
      expect(res.statusCode).toBe(422);
      expect(res.json().error.code).toBe("harness_scope_dev_only");
    } finally {
      await prod.close();
    }
  });

  const mlDir = fileURLToPath(new URL("../../ml/", import.meta.url));
  const py = [join(mlDir, ".venv", "Scripts", "python.exe"), join(mlDir, ".venv", "bin", "python")].find(existsSync);
  it.skipIf(!py)("ml/export_dataset.py exports one row per request with final verdict and label", () => {
    const dir = mkdtempSync(join(tmpdir(), "ab-ml-"));
    try {
      const out = join(dir, "d.parquet");
      const run = (extra: string[], file: string) =>
        execFileSync(py as string, [join(mlDir, "export_dataset.py"), "--org", ORG_RAW, "--database", DB, "--from", new Date(now - 24 * HOUR).toISOString(), "--to", new Date(now + HOUR).toISOString(), "--out", file, ...extra], { encoding: "utf8", env: { ...process.env, AB_CLICKHOUSE_USER: "antibot", AB_CLICKHOUSE_PASSWORD: "antibot" } });
      expect(run([], out)).toContain("wrote 23 rows");
      const summary = (file: string) => JSON.parse(execFileSync(py as string, ["-I", "-c", `
import json, sys, collections, pyarrow.parquet as pq
t = pq.read_table(sys.argv[1]); rows = t.to_pylist()
print(json.dumps({"n": len(rows), "cols": t.schema.names,
  "verdicts": dict(collections.Counter(r["verdict"] for r in rows)),
  "labels": [[r["label"], r["label_source"]] for r in rows if r["label"]],
  "sensor_ran": sum(1 for r in rows if r["sensor_ran"]),
  "fail_signals": sorted({s["id"] for r in rows if r["final_event_type"] == "challenge_fail" for s in r["signals"]}),
  "orgs": sorted({r["org_id"] for r in rows})}))`, file], { encoding: "utf8" })) as Record<string, unknown>;
      const a = summary(out);
      expect(a).toMatchObject({
        n: 23, sensor_ran: 13, orgs: [ORG_RAW],
        verdicts: { human: 14, bot: 5, unresolved: 2, pending: 1, verified_agent: 1 },
        labels: [["bot", "harness"]], // latest label wins (the manual one was superseded by the harness one)
        fail_signals: ["l3.auto.webdriver", "l5.ua.js_mismatch"],
      });
      expect(a.cols).toEqual(expect.arrayContaining(["request_id", "verdict", "final_action", "signals", "request_signals", "features", "device_hash", "sensor_ms", "label", "label_source"]));
      const lab = join(dir, "l.parquet");
      expect(run(["--labelled-only"], lab)).toContain("wrote 1 rows");
      expect(summary(lab).n).toBe(1);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }, 60_000);
});

describe.skipIf(!up)("migration on an existing Milestone 1 database", () => {
  const MDB = `ab_t037_m${RUN}`;
  let ch: ClickHouseClient;
  beforeAll(async () => {
    ch = createClient({ url: "http://localhost:8123", username: "antibot", password: "antibot" });
    await ch.command({ query: `DROP DATABASE IF EXISTS ${MDB}` });
    await ch.command({ query: `CREATE DATABASE ${MDB}` });
    // the M1 migrations exactly as shipped (decision_hourly + its two views), then M1 events without the M2 columns
    for (const stmt of await loadMigrations(MDB, new URL("./fixtures/m1-migrations/", import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, "$1"))) await ch.command({ query: stmt });
    const rng = makeRng(5);
    const rows = Array.from({ length: 40 }, (_, i) => {
      const e = generateEvent(rng, { orgId: "m1org", linkIds: ["L1"] }, Date.now() - 3 * 24 * HOUR - i * 60_000);
      const { phase: _p, device_hash: _d, sensor_ms: _s, sensor_build: _b, ...m1 } = eventToRow(e);
      return m1;
    });
    await ch.insert({ table: `${MDB}.decision_events`, values: rows, format: "JSONEachRow" });
  }, 60_000);
  afterAll(async () => {
    await ch.command({ query: `DROP DATABASE IF EXISTS ${MDB}` }).catch(() => undefined);
    await ch.close();
  });

  const one = async (sql: string) => (await (await ch.query({ query: sql, format: "JSONEachRow", clickhouse_settings: { output_format_json_quote_64bit_integers: 0 } })).json<Record<string, number>>())[0] as Record<string, number>;

  it("applies on top of M1, backfills the rollup once, drops the old views and keeps M1 numbers", async () => {
    const before = await one(`SELECT count() AS n, countIf(event_type = 'decision') AS clicks, countIf(is_human OR event_type = 'challenge_pass') AS human FROM ${MDB}.decision_events`);
    await runMigrations(ch, MDB);
    await runMigrations(ch, MDB); // idempotent: no second backfill
    const cols = await ch.query({ query: `SELECT name FROM system.columns WHERE database = '${MDB}' AND table = 'decision_events' AND name IN ('phase','device_hash','sensor_ms','sensor_build')`, format: "JSONEachRow" });
    expect(await cols.json()).toHaveLength(4);
    const views = await (await ch.query({ query: `SELECT name FROM system.tables WHERE database = '${MDB}' AND engine = 'MaterializedView' ORDER BY name`, format: "JSONEachRow" })).json<{ name: string }>();
    expect(views.map((v) => v.name)).toEqual(["decision_rollup3_mv", "decision_rollup_mv", "decision_signal_rollup3_mv", "decision_signal_rollup_mv"]);
    const after = await one(`SELECT sum(clicks) AS clicks, sum(human) AS human FROM ${MDB}.decision_rollup3`);
    expect(after).toEqual({ clicks: before.clicks, human: before.human });
    // old rows read as phase = request
    expect(await one(`SELECT countIf(phase = 'request') AS n FROM ${MDB}.decision_events`)).toEqual({ n: before.n });
    // the view keeps feeding the rollup
    const e = eventToRow({ ...generateEvent(makeRng(9), { orgId: "m1org", linkIds: ["L1"] }, Date.now()), event_type: "decision", action: "ALLOW", outcome: "destination", is_human: true });
    await ch.insert({ table: `${MDB}.decision_events`, values: [e], format: "JSONEachRow" });
    expect(await one(`SELECT sum(clicks) AS clicks FROM ${MDB}.decision_rollup3`)).toEqual({ clicks: Number(before.clicks) + 1 });
  });
});
