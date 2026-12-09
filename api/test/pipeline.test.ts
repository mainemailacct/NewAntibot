/**
 * Integration test against the shared dev stack (ClickHouse a per-run ClickHouse db ab_t037_<id>, NATS stream t037_<id>_AB_EVENTS, Redis db 7).
 * Skipped automatically when the stack is not reachable.
 */
import { flaggedKey, hashIp } from "@antibot/contracts";
import { createClient, type ClickHouseClient } from "@clickhouse/client";
import type { FastifyInstance } from "fastify";
import { Redis } from "ioredis";
import { connect, type NatsConnection } from "nats";
import { randomBytes } from "node:crypto";
import type { AddressInfo } from "node:net";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { buildApp } from "../src/app.js";
import { loadConfig, type Config } from "../src/config.js";
import { eventToRow } from "../src/clickhouse/event.js";
import { runMigrations } from "../src/clickhouse/migrate.js";
import { registerServices } from "../src/clickhouse/services.js";
import { generateEvent, makeRng } from "../src/clickhouse/synthetic.js";
import type { ParsedEvent } from "../src/clickhouse/event.js";
import { getStreamHub } from "../src/modules/stream/index.js";
import { startIngest, type IngestHandle } from "../src/workers/ingest-core.js";

// Every run gets its own ClickHouse db, NATS stream/subjects/consumer: fixed names let two concurrent runs (other
// worktrees, CI, a developer) share one durable consumer and split each other's events (the original fix-18 failure).
const RUN = randomBytes(4).toString("hex");
const DB = `ab_t037_${RUN}`;
const env = {
  AB_ENV: "dev", AB_AUTH_STUB: "1", AB_CLICKHOUSE_DB: DB, AB_REDIS_URL: process.env.AB_TEST_REDIS_URL ?? "redis://localhost:6379/7",
  AB_EVENTS_STREAM: `t037_${RUN}_AB_EVENTS`, AB_EVENTS_SUBJECTS: `t037${RUN}.ab.events.>`,
  AB_EVENTS_DECISION_SUBJECT: `t037${RUN}.ab.events.decision.v1`, AB_EVENTS_DLQ_SUBJECT: `t037${RUN}.ab.events.dlq`,
  AB_EVENTS_CONSUMER: `t037-${RUN}-ingest`, AB_SSE_HEARTBEAT_MS: "150", AB_INGEST_METRICS_ADDR: "127.0.0.1:0",
};

async function reachable(): Promise<boolean> {
  try {
    const ch = createClient({ url: "http://localhost:8123", username: "antibot", password: "antibot", request_timeout: 2000 });
    const ok = (await ch.ping()).success;
    await ch.close();
    const nc = await connect({ servers: "nats://localhost:4222", timeout: 1500, maxReconnectAttempts: 0 });
    await nc.close();
    return ok;
  } catch {
    return false;
  }
}
const up = await reachable();

/** Polls `probe` until `done(value)` holds (or the deadline passes) and returns the last value: waits on the condition, never on a fixed delay. */
async function waitFor<T>(probe: () => Promise<T>, done: (v: T) => boolean, timeoutMs: number, everyMs = 100): Promise<T> {
  const t0 = Date.now();
  let v = await probe();
  while (!done(v) && Date.now() - t0 < timeoutMs) {
    await new Promise((r) => setTimeout(r, everyMs));
    v = await probe();
  }
  return v;
}

const headers = (org: string, role = "owner") => ({ "x-ab-dev-user": "u1", "x-ab-dev-org": org, "x-ab-dev-role": role });
const HOUR = 3600_000;
const WIDE_FROM = new Date(Date.now() - 10 * 24 * HOUR).toISOString();
const WIDE_TO = new Date(Date.now() + 24 * HOUR).toISOString();

describe.skipIf(!up)("analytics pipeline (integration)", () => {
  let config: Config;
  let ch: ClickHouseClient;
  let nc: NatsConnection;
  let redis: Redis;
  let ingest: IngestHandle;
  let app: FastifyInstance;
  let base: string;
  const events: ParsedEvent[] = [];
  let ingestMs = Infinity;
  const mine = () => events.filter((e) => e.org_id === "org_a");

  const get = async (path: string, org = "org_a") => {
    const res = await app.inject({ method: "GET", url: `/v1${path}`, headers: headers(org) });
    return res;
  };
  const chCount = async (where: string): Promise<number> => {
    const r = await ch.query({ query: `SELECT count() AS n FROM ${DB}.decision_events WHERE ${where}`, format: "JSONEachRow", clickhouse_settings: { output_format_json_quote_64bit_integers: 0 } });
    return Number(((await r.json<{ n: number }>())[0] as { n: number }).n);
  };

  beforeAll(async () => {
    config = loadConfig(env);
    ch = createClient({ url: config.AB_CLICKHOUSE_URL, username: "antibot", password: "antibot" });
    await ch.command({ query: `DROP DATABASE IF EXISTS ${DB}` });
    nc = await connect({ servers: config.AB_NATS_URL });
    const jsm = await nc.jetstreamManager();
    await jsm.streams.delete(config.AB_EVENTS_STREAM).catch(() => undefined);
    redis = new Redis(config.AB_REDIS_URL);

    ingest = await startIngest({
      nc, ch, database: DB, stream: config.AB_EVENTS_STREAM, subjects: [config.AB_EVENTS_SUBJECTS],
      decisionSubject: config.AB_EVENTS_DECISION_SUBJECT, dlqSubject: config.AB_EVENTS_DLQ_SUBJECT,
      consumer: config.AB_EVENTS_CONSUMER, batchSize: 1000, flushMs: 200, metricsAddr: config.AB_INGEST_METRICS_ADDR,
    });

    registerServices(config, { ch, redis, nats: async () => nc });
    app = await buildApp({ config, probes: { postgres: async () => true, redis: async () => true, clickhouse: async () => true, nats: async () => true } });
    await app.listen({ port: 0, host: "127.0.0.1" });
    base = `http://127.0.0.1:${(app.server.address() as AddressInfo).port}`;
  }, 60_000);

  afterAll(async () => {
    await app?.close();
    await ingest?.stop();
    await ch?.command({ query: `DROP DATABASE IF EXISTS ${DB}` }).catch(() => undefined);
    const jsm = await nc?.jetstreamManager();
    await jsm?.streams.delete(config.AB_EVENTS_STREAM).catch(() => undefined);
    redis?.disconnect();
    await ch?.close();
    await nc?.drain();
  }, 30_000);

  it("ingests 5000 events (correctness) and the DLQ receives the invalid one", async () => {
    // per-run seed: concurrent runs would otherwise share the same ipHashes (and so Redis flagged keys); AB_TEST_SEED reproduces a run
    const seed = Number(process.env.AB_TEST_SEED ?? Math.floor(Math.random() * 2 ** 31));
    console.info(`pipeline test seed ${seed}`);
    const rng = makeRng(seed);
    const now = Date.now();
    for (let i = 0; i < 5000; i++) {
      // spread over the last ~4 days so both raw and rollup paths are exercised
      const ms = now - Math.floor(rng() * 4 * 24 * HOUR) - 1000;
      events.push(generateEvent(rng, { orgId: i % 5 === 0 ? "org_b" : "org_a", linkIds: ["lnk_1", "lnk_2", "lnk_3"], ipPool: 300 }, ms));
    }
    const js = nc.jetstream();
    const subject = config.AB_EVENTS_DECISION_SUBJECT;
    // bounded concurrency + generous ack timeout: a busy shared NATS must slow the test down, not fail it
    const payloads = [...events.map((e) => JSON.stringify(e)), "{not json", JSON.stringify({ ...events[0], action: "NOPE" })];
    for (let i = 0; i < payloads.length; i += 250) {
      await Promise.all(payloads.slice(i, i + 250).map((p) => js.publish(subject, p, { timeout: 30_000 })));
    }
    const t0 = Date.now();
    // wait on the condition (rows visible in ClickHouse), with a generous deadline so host load cannot break it
    const n = await waitFor(() => chCount("1"), (c) => c === 5000, 90_000);
    ingestMs = Date.now() - t0;
    // correctness: everything valid arrives (generous deadline so host load cannot break it)
    expect(n).toBe(5000);

    // DLQ
    const jsm = await nc.jetstreamManager();
    const dlq = await waitFor(
      async () => (await jsm.streams.info(config.AB_EVENTS_STREAM, { subjects_filter: config.AB_EVENTS_DLQ_SUBJECT })).state.subjects?.[config.AB_EVENTS_DLQ_SUBJECT] ?? 0,
      (c) => c >= 2,
      60_000,
    );
    expect(dlq).toBe(2);
    const msg = await jsm.streams.getMessage(config.AB_EVENTS_STREAM, { last_by_subj: config.AB_EVENTS_DLQ_SUBJECT });
    expect(msg?.header.get("x-ab-dlq-reason")).toMatch(/schema|malformed/);

    // the counters are bumped after the insert / DLQ publish returns, so poll them instead of reading once
    const metrics = await waitFor(
      async () => (await fetch(`http://127.0.0.1:${ingest.metricsPort}/metrics`)).text(),
      (m) => m.includes("ab_ingest_ingested_total 5000") && m.includes("ab_ingest_invalid_total 2"),
      30_000,
    );
    expect(metrics).toContain("ab_ingest_ingested_total 5000");
    expect(metrics).toContain("ab_ingest_invalid_total 2");
  }, 240_000);

  // latency is asserted separately from correctness; set AB_TEST_INGEST_BUDGET_MS to tune it on slow hosts.
  it("ingests 5000 events within the latency budget (5 s)", () => {
    const budget = Number(process.env.AB_TEST_INGEST_BUDGET_MS ?? 5000);
    console.info(`ingest of 5000 events took ${ingestMs} ms`);
    expect(ingestMs).toBeLessThan(budget);
  });

  const expected = (list: ParsedEvent[]) => {
    const d = list.filter((e) => e.event_type === "decision");
    const bot = (e: ParsedEvent) => (e.action === "BLOCK" || e.action === "DECEIVE") && !e.verified_agent;
    const byCat: Record<string, number> = {};
    for (const e of d.filter(bot)) byCat[e.category || "unknown"] = (byCat[e.category || "unknown"] ?? 0) + 1;
    const passes = list.filter((e) => e.event_type === "challenge_pass");
    return {
      clicks: d.length,
      // challenge_pass events are human-verified but never extra clicks (fix 7)
      human: d.filter((e) => e.is_human).length + passes.length,
      challengedPassed: passes.length,
      passes,
      bots: d.filter(bot).length,
      challenged: d.filter((e) => e.action === "CHALLENGE").length,
      whitelisted: d.filter((e) => e.whitelisted).length,
      verifiedAgents: d.filter((e) => e.verified_agent).length,
      byCat,
      d,
    };
  };

  for (const [label, hours] of [["raw path (last 24 h)", 24], ["rollup path (4.5 days, unaligned edges)", 108]] as const) {
    it(`overview/timeseries/breakdown match direct counts - ${label}`, async () => {
      const to = new Date(Date.now() + 60_000);
      const from = new Date(to.getTime() - hours * HOUR - 17 * 60_000 - 13_000);
      const inRange = mine().filter((e) => Date.parse(e.ts) >= from.getTime() && Date.parse(e.ts) < to.getTime());
      const exp = expected(inRange);
      const q = `from=${encodeURIComponent(from.toISOString())}&to=${encodeURIComponent(to.toISOString())}`;

      const ov = (await get(`/analytics/overview?${q}`)).json();
      expect(ov.totals).toEqual({ clicks: exp.clicks, human: exp.human, bots: exp.bots, challenged: exp.challenged, challengedPassed: exp.challengedPassed, whitelisted: exp.whitelisted, verifiedAgents: exp.verifiedAgents, unresolved: 0, sensorChecked: 0, challengeServed: 0, challengePassed: 0, challengePassRate: 0, honeypotHits: 0, canaryHits: 0, clickQuality: null });
      expect(ov.botsByCategory).toEqual(exp.byCat);
      expect(ov.humanRate).toBeCloseTo(exp.human / exp.clicks, 10);
      expect(exp.clicks).toBeGreaterThan(100);

      for (const interval of ["hour", "day"] as const) {
        const ts = (await get(`/analytics/timeseries?${q}&interval=${interval}`)).json();
        const items = ts.items as { t: string; total: number; human: number; bot: number; challenged: number }[];
        expect(items.reduce((s, p) => s + p.total, 0)).toBe(exp.clicks);
        expect(items.reduce((s, p) => s + p.human, 0)).toBe(exp.human);
        expect(items.reduce((s, p) => s + p.bot, 0)).toBe(exp.bots);
        expect(items.reduce((s, p) => s + p.challenged, 0)).toBe(exp.challenged);
        expect(items.reduce((s, p) => s + (p as unknown as { challengedPassed: number }).challengedPassed, 0)).toBe(exp.challengedPassed);
        const step = interval === "hour" ? HOUR : 24 * HOUR;
        const ts0 = items.map((p) => Date.parse(p.t));
        expect(ts0.every((t, i) => i === 0 || t - (ts0[i - 1] as number) === step)).toBe(true); // gap-filled
        // spot-check one bucket against the raw events
        const mid = items[Math.floor(items.length / 2)] as (typeof items)[number];
        const t = Date.parse(mid.t);
        const inBucket = exp.d.filter((e) => {
          const ms = Date.parse(e.ts);
          return ms >= t && ms < t + step;
        });
        expect(mid.total).toBe(inBucket.length);
      }

      const minute = (await get(`/analytics/timeseries?from=${encodeURIComponent(new Date(to.getTime() - 3 * HOUR).toISOString())}&to=${encodeURIComponent(to.toISOString())}&interval=minute`)).json();
      expect(minute.items.length).toBeGreaterThanOrEqual(180);
      expect(minute.items.length).toBeLessThanOrEqual(181);

      for (const [dim, pick] of [["country", (e: ParsedEvent) => e.country], ["device_type", (e: ParsedEvent) => e.device_type], ["category", (e: ParsedEvent) => e.category], ["action", (e: ParsedEvent) => e.action], ["browser", (e: ParsedEvent) => e.browser]] as const) {
        const bd = (await get(`/analytics/breakdown?${q}&dimension=${dim}`)).json().items as { key: string; total: number; human: number; bot: number }[];
        const tally = new Map<string, { total: number; human: number; bot: number }>();
        for (const e of exp.d) {
          const row = tally.get(pick(e)) ?? { total: 0, human: 0, bot: 0 };
          row.total++;
          if (e.is_human) row.human++;
          if ((e.action === "BLOCK" || e.action === "DECEIVE") && !e.verified_agent) row.bot++;
          tally.set(pick(e), row);
        }
        for (const e of exp.passes) {
          // a pass is attributed to the CHALLENGE click it resolves
          const key = dim === "action" ? "CHALLENGE" : pick(e);
          const row = tally.get(key) ?? { total: 0, human: 0, bot: 0 };
          row.human++;
          tally.set(key, row);
        }
        expect(new Map(bd.map((r) => [r.key, { total: r.total, human: r.human, bot: r.bot }]))).toEqual(tally);
      }
    });
  }

  it("scopes by org and link, and rejects bad input", async () => {
    const other = (await get(`/analytics/overview?from=${WIDE_FROM}&to=${WIDE_TO}`, "org_none")).json();
    expect(other.totals.clicks).toBe(0);
    const link = (await get(`/analytics/overview?from=${WIDE_FROM}&to=${WIDE_TO}&linkId=lnk_1`)).json();
    expect(link.totals.clicks).toBe(expected(mine().filter((e) => e.link_id === "lnk_1")).clicks);
    expect((await get("/analytics/breakdown?dimension=ip_hash")).statusCode).toBe(400);
    expect((await get("/analytics/timeseries?interval=second")).statusCode).toBe(400);
    expect((await app.inject({ method: "GET", url: "/v1/analytics/overview" })).statusCode).toBe(401);
  });

  it("pages through the decision log with a (ts,event_id) cursor", async () => {
    const seen: string[] = [];
    let cursor: string | null = null;
    let pages = 0;
    do {
      const res: { items: { event_id: string }[]; nextCursor: string | null } = (await get(`/analytics/decisions?limit=200${cursor ? `&cursor=${cursor}` : ""}`)).json();
      for (const it of res.items) seen.push(it.event_id);
      expect(res.items.length).toBeLessThanOrEqual(200);
      cursor = res.nextCursor;
      pages++;
    } while (cursor && pages < 100);
    expect(seen).toHaveLength(mine().length);
    expect(new Set(seen).size).toBe(mine().length);

    const blocks = (await get("/analytics/decisions?limit=200&action=BLOCK&category=tor")).json();
    const expTor = mine().filter((e) => e.action === "BLOCK" && e.category === "tor").length;
    expect(blocks.items).toHaveLength(Math.min(expTor, 200));
    const sample = (await get("/analytics/decisions?limit=1")).json().items[0];
    expect(sample).toHaveProperty("signals");
    expect(sample.ts).toMatch(/^\d{4}-\d\d-\d\dT[\d:.]+Z$/);
    expect((await get("/analytics/decisions?cursor=%25%25")).statusCode).toBe(400);
  });

  /** Minimal RFC 4180 parser for the round-trip check. */
  const parseCsv = (text: string): string[][] => {
    const rows: string[][] = [];
    let row: string[] = [];
    let cell = "";
    let q = false;
    for (let i = 0; i < text.length; i++) {
      const c = text[i] as string;
      if (q) {
        if (c === '"' && text[i + 1] === '"') { cell += '"'; i++; }
        else if (c === '"') q = false;
        else cell += c;
      } else if (c === '"') q = true;
      else if (c === ",") { row.push(cell); cell = ""; }
      else if (c === "\n") { row.push(cell.replace(/\r$/, "")); rows.push(row); row = []; cell = ""; }
      else cell += c;
    }
    return rows;
  };

  it("exports csv and json with the same row count as the data", async () => {
    const q = `from=${WIDE_FROM}&to=${WIDE_TO}`;
    const csv = await get(`/analytics/export?format=csv&${q}`);
    expect(csv.statusCode).toBe(200);
    expect(csv.headers["content-type"]).toContain("text/csv");
    expect(csv.headers["content-disposition"]).toMatch(/attachment; filename=".*\.csv"/);
    const rows = parseCsv(csv.body);
    expect(rows[0]?.[0]).toBe("ts");
    expect(rows.length - 1).toBe(mine().length);
    expect(rows.every((r) => r.length === rows[0]?.length)).toBe(true);
    const sigIdx = (rows[0] as string[]).indexOf("signals");
    expect(() => JSON.parse(rows[1]?.[sigIdx] ?? "x")).not.toThrow();

    const json = await get(`/analytics/export?format=json&${q}`);
    expect(json.headers["content-disposition"]).toContain(".json");
    expect(JSON.parse(json.body)).toHaveLength(mine().length);
  });

  it("serves only the caller's org over SSE, heartbeats, and cleans up on disconnect", async () => {
    const ctl = new AbortController();
    const res = await fetch(`${base}/v1/stream/decisions`, { headers: headers("sse_a"), signal: ctl.signal });
    expect(res.status).toBe(200);
    expect(res.headers.get("content-type")).toContain("text/event-stream");
    expect(getStreamHub(config)!.clientCount).toBe(1);
    expect(getStreamHub(config)!.subscribed).toBe(true);

    const rng = makeRng(5);
    for (let i = 0; i < 6; i++) {
      const ev = generateEvent(rng, { orgId: i % 2 === 0 ? "sse_a" : "sse_b", linkIds: ["l"] }, Date.now());
      nc.publish(config.AB_EVENTS_DECISION_SUBJECT, JSON.stringify(ev));
    }
    let buf = "";
    const reader = res.body?.getReader() as ReadableStreamDefaultReader<Uint8Array>;
    const dec = new TextDecoder();
    const t0 = Date.now();
    while (Date.now() - t0 < 4000 && !(/event: decision[\s\S]*event: decision[\s\S]*event: decision/.test(buf) && buf.includes(": hb"))) {
      const { value, done } = await reader.read();
      if (done) break;
      buf += dec.decode(value);
    }
    const payloads = [...buf.matchAll(/^data: (.*)$/gm)].map((m) => JSON.parse(m[1] as string) as Record<string, unknown>);
    expect(payloads).toHaveLength(3);
    expect(buf).toContain(": hb");
    expect(payloads.every((p) => p.org_id === undefined && "event_id" in p && "signals" in p && !("features" in p))).toBe(true);

    ctl.abort();
    const t1 = Date.now();
    while (Date.now() - t1 < 3000 && getStreamHub(config)!.clientCount > 0) await new Promise((r) => setTimeout(r, 50));
    expect(getStreamHub(config)!.clientCount).toBe(0);
    expect(getStreamHub(config)!.subscribed).toBe(false);
    expect((await app.inject({ method: "GET", url: "/v1/stream/decisions" })).statusCode).toBe(401);
  }, 15_000);

  it("privacy delete removes all rows for the hash (ipHash and raw ip), clears redis, enforces role", async () => {
    const target = mine().find((e) => e.event_type === "decision") as ParsedEvent;
    const expectedRows = mine().filter((e) => e.ip_hash === target.ip_hash).length;
    expect(await chCount(`ip_hash = '${target.ip_hash}'`)).toBeGreaterThanOrEqual(expectedRows);
    await redis.set(flaggedKey(target.ip_hash), "1");

    const forbidden = await app.inject({ method: "POST", url: "/v1/privacy/delete", headers: headers("org_a", "viewer"), payload: { ipHash: target.ip_hash } });
    expect(forbidden.statusCode).toBe(403);
    const bad = await app.inject({ method: "POST", url: "/v1/privacy/delete", headers: headers("org_a"), payload: { ipHash: "zz" } });
    expect(bad.statusCode).toBe(400);
    const both = await app.inject({ method: "POST", url: "/v1/privacy/delete", headers: headers("org_a"), payload: { ipHash: target.ip_hash, ip: "1.2.3.4" } });
    expect(both.statusCode).toBe(400);

    const otherOrg = await app.inject({ method: "POST", url: "/v1/privacy/delete", headers: headers("org_zzz"), payload: { ipHash: target.ip_hash } });
    expect(otherOrg.json()).toMatchObject({ deletedEvents: 0, flaggedKeysDeleted: 0 });
    expect(await redis.exists(flaggedKey(target.ip_hash))).toBe(1);
    expect(await chCount(`org_id = 'org_a' AND ip_hash = '${target.ip_hash}'`)).toBe(expectedRows);

    const res = await app.inject({ method: "POST", url: "/v1/privacy/delete", headers: headers("org_a", "admin"), payload: { ipHash: target.ip_hash } });
    expect(res.statusCode).toBe(202);
    expect(res.json()).toMatchObject({ ipHash: target.ip_hash, deletedEvents: expectedRows, flaggedKeysDeleted: 1 });
    expect(await chCount(`org_id = 'org_a' AND ip_hash = '${target.ip_hash}'`)).toBe(0);
    expect(await redis.exists(flaggedKey(target.ip_hash))).toBe(0);

    // raw IP path: hash is computed server-side
    const ip = "203.0.113.77";
    const h = hashIp(config.AB_IP_HASH_KEY, ip);
    const ev = { ...generateEvent(makeRng(9), { orgId: "org_a", linkIds: ["lnk_1"] }, Date.now()), ip_hash: h };
    await ch.insert({ table: `${DB}.decision_events`, values: [eventToRow(ev)], format: "JSONEachRow" });
    expect(await chCount(`ip_hash = '${h}'`)).toBe(1);
    const r2 = await app.inject({ method: "POST", url: "/v1/privacy/delete", headers: headers("org_a"), payload: { ip } });
    expect(r2.statusCode).toBe(202);
    expect(r2.json().ipHash).toBe(h);
    expect(await chCount(`ip_hash = '${h}'`)).toBe(0);
    expect((await app.inject({ method: "POST", url: "/v1/privacy/delete", headers: headers("org_a"), payload: { ip: "not-an-ip" } })).statusCode).toBe(400);
  });

  it("migrations are idempotent", async () => {
    await runMigrations(ch, DB);
    await runMigrations(ch, DB);
  });
});
