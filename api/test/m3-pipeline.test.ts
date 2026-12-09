/**
 * M3 pipeline (integration, per-run ClickHouse db / NATS stream `t037_*`): decision events with the M3 fields, conversions
 * (`POST /conversions` -> NATS -> ingest -> `conversions`), login-risk events, DLQ, conversion analytics, API key scopes.
 * Skipped when ClickHouse/NATS are unreachable.
 */
import { createClient, type ClickHouseClient } from "@clickhouse/client";
import type { FastifyInstance } from "fastify";
import { readFileSync } from "node:fs";
import { Redis } from "ioredis";
import { connect, type NatsConnection } from "nats";
import { randomBytes, randomUUID } from "node:crypto";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { buildApp } from "../src/app.js";
import { createPostgres } from "../src/clients/postgres.js";
import { eventToRow, parseConversion, parseEvent, parseLoginRisk } from "../src/clickhouse/event.js";
import { registerServices } from "../src/clickhouse/services.js";
import { generateEvent, makeRng } from "../src/clickhouse/synthetic.js";
import { loadConfig, type Config } from "../src/config.js";
import { signCid, verifyCid } from "../src/lib/cid.js";
import { requiredScope } from "../src/lib/api-keys.js";
import { startIngest, type IngestHandle } from "../src/workers/ingest-core.js";
import { TEST_DB_URL, TEST_REDIS_URL } from "./global-setup.js";
import { call, makeEnv, register } from "./helpers.js";
import { checkResponse } from "./openapi.js";

const RUN = randomBytes(4).toString("hex");
const DB = `ab_t037_p${RUN}`;
const env = {
  AB_ENV: "dev", AB_AUTH_STUB: "1", AB_CLICKHOUSE_DB: DB, AB_REDIS_URL: TEST_REDIS_URL, AB_DATABASE_URL: TEST_DB_URL,
  AB_EVENTS_STREAM: `t037_${RUN}_AB_EVENTS`, AB_EVENTS_SUBJECTS: `t037${RUN}.ab.events.>`,
  AB_EVENTS_DECISION_SUBJECT: `t037${RUN}.ab.events.decision.v1`, AB_EVENTS_CONVERSION_SUBJECT: `t037${RUN}.ab.events.conversion.v1`,
  AB_EVENTS_LOGIN_SUBJECT: `t037${RUN}.ab.events.login.v1`, AB_EVENTS_DLQ_SUBJECT: `t037${RUN}.ab.events.dlq`,
  AB_EVENTS_CONSUMER: `t037-${RUN}-ingest`, AB_INGEST_METRICS_ADDR: "127.0.0.1:0",
};
const up = await (async () => {
  try {
    const c = createClient({ url: "http://localhost:8123", username: "antibot", password: "antibot", request_timeout: 2000 });
    const ok = (await c.ping()).success;
    await c.close();
    const nc = await connect({ servers: "nats://localhost:4222", timeout: 1500, maxReconnectAttempts: 0 });
    await nc.close();
    return ok;
  } catch {
    return false;
  }
})();

async function waitFor<T>(probe: () => Promise<T>, done: (v: T) => boolean, timeoutMs = 30_000): Promise<T> {
  const t0 = Date.now();
  let v = await probe();
  while (!done(v) && Date.now() - t0 < timeoutMs) {
    await new Promise((r) => setTimeout(r, 100));
    v = await probe();
  }
  return v;
}

describe("click id (contract test vector) and scopes", () => {
  const vec = JSON.parse(readFileSync(new URL("../../contracts/test-vectors/tokens.json", import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, "$1"), "utf8"));
  it("signs and verifies exactly like the Go contract", () => {
    expect(signCid(vec.tokenKey, vec.cid.rid)).toBe(vec.cid.cid);
    expect(verifyCid(vec.tokenKey, vec.cid.cid)).toBe(vec.cid.rid);
    expect(verifyCid(vec.tokenKey, vec.cid.forgedMac)).toBeNull();
    expect(verifyCid("another-token-key-0123456789", vec.cid.cid)).toBeNull();
    for (const m of vec.cid.malformed as string[]) expect(verifyCid(vec.tokenKey, m)).toBeNull();
  });
  it("maps POST /v1/conversions to conversions:write", () => {
    expect(requiredScope("POST", "/v1/conversions")).toBe("conversions:write");
    expect(requiredScope("GET", "/v1/analytics/conversions")).toBe("analytics:read");
    expect(requiredScope("GET", "/v1/models")).toBeNull();
  });
  it("enforces the scope on keys; the postback route needs a verified click id", async () => {
    const t = await makeEnv();
    try {
      const s = await register(t.app);
      const mk = async (scopes: string[]) => (await call(t.app, "POST", "/v1/api-keys", { cookie: s.cookie, ip: "10.9.9.9", body: { name: "k", scopes } })).json().key as string;
      const wr = await mk(["conversions:write"]);
      const an = await mk(["analytics:read", "links:read"]);
      const bad = await call(t.app, "POST", "/v1/conversions", { headers: { authorization: `Bearer ${an}` }, body: { clickId: "abc.def" } });
      expect(bad.statusCode).toBe(403);
      expect(bad.json().error.code).toBe("insufficient_scope");
      const forged = await call(t.app, "POST", "/v1/conversions", { headers: { authorization: `Bearer ${wr}` }, body: { clickId: vec.cid.forgedMac } });
      expect(forged.statusCode).toBe(422);
      // a key with only conversions:write cannot read analytics
      expect((await call(t.app, "GET", "/v1/analytics/conversions", { headers: { authorization: `Bearer ${wr}` } })).statusCode).toBe(403);
      expect((await call(t.app, "GET", "/v1/analytics/conversions", { headers: { authorization: `Bearer ${an}` } })).statusCode).not.toBe(403);
    } finally {
      await t.close();
    }
  });
});

describe("event schemas", () => {
  const rng = makeRng(3);
  const base = () => generateEvent(rng, { orgId: "o", linkIds: ["l"] }, Date.now());
  it("accepts the M3 values, maps absent/null variant to -1 and applies defaults", () => {
    const e = base();
    const row = (extra: object) => {
      const r = parseEvent(JSON.stringify({ ...e, ...extra }));
      if (!r.ok) throw new Error(r.reason);
      return r.row;
    };
    expect(row({})).toMatchObject({ variant: -1, kid: "", model_log_odds: 0, model_version: "", model_applied: 0, pow_ms: 0 });
    expect(row({ variant: null }).variant).toBe(-1);
    expect(row({ variant: 7, kid: "k", model_log_odds: -0.5, model_version: "v", model_applied: true, pow_ms: 12, phase: "challenge", outcome: "puzzle", event_type: "decision" })).toMatchObject({
      variant: 7, kid: "k", model_log_odds: -0.5, model_applied: 1, pow_ms: 12, phase: "challenge", outcome: "puzzle",
    });
    expect(row({ phase: "beacon", event_type: "behavior" }).phase).toBe("beacon");
    expect(row({ event_type: "honeypot" }).event_type).toBe("honeypot");
    for (const bad of [{ phase: "bogus" }, { variant: -2 }, { pow_ms: -1 }, { outcome: "nope" }, { event_type: "x" }, { unknown_field: 1 }]) {
      expect(parseEvent(JSON.stringify({ ...e, ...bad })).ok, JSON.stringify(bad)).toBe(false);
    }
    // eventToRow keeps working for ParsedEvents built in code
    expect(eventToRow(e).variant).toBe(-1);
  });
  it("validates conversion and login-risk events", () => {
    const c = { event_id: "e", ts: "2026-11-30T10:00:00.123456789Z", org_id: "o", link_id: "l", request_id: "r", conversion_id: "c", value: 2.5, currency: "CHF", source: "pixel" };
    expect(parseConversion(JSON.stringify(c))).toMatchObject({ ok: true, row: { ts: "2026-11-30 10:00:00.123", value: 2.5 } });
    expect(parseConversion(JSON.stringify({ ...c, value: undefined, currency: undefined }))).toMatchObject({ ok: true, row: { value: 0, currency: "" } });
    for (const bad of [{ source: "x" }, { value: -1 }, { currency: "chf" }, { extra: 1 }, { conversion_id: "" }]) expect(parseConversion(JSON.stringify({ ...c, ...bad })).ok).toBe(false);
    const l = { event_id: "e", ts: "2026-11-30T10:00:00Z", org_id: "o", request_id: "r", outcome: "failure", risk: 61.5, flags: ["spray"], action: "challenge" };
    expect(parseLoginRisk(JSON.stringify(l))).toMatchObject({ ok: true, row: { user_hash: "", flags: ["spray"], action: "challenge" } });
    for (const bad of [{ outcome: "x" }, { risk: 101 }, { action: "deny" }, { extra: 1 }]) expect(parseLoginRisk(JSON.stringify({ ...l, ...bad })).ok).toBe(false);
  });
});

describe.skipIf(!up)("M3 ingest + conversions (integration)", () => {
  let config: Config;
  let ch: ClickHouseClient;
  let nc: NatsConnection;
  let redis: Redis;
  let ingest: IngestHandle;
  let app: FastifyInstance;
  let pg: ReturnType<typeof createPostgres>;
  const ORG = randomUUID();
  const OTHER = randomUUID();
  const hdr = (org = ORG) => ({ "x-ab-dev-user": randomUUID(), "x-ab-dev-org": org, "x-ab-dev-role": "owner", origin: "http://localhost:3000" });
  const count = async (sql: string): Promise<number> =>
    Number(((await (await ch.query({ query: sql, format: "JSONEachRow", clickhouse_settings: { output_format_json_quote_64bit_integers: 0 } })).json<{ n: number }>())[0] as { n: number }).n);

  beforeAll(async () => {
    config = loadConfig(env);
    ch = createClient({ url: config.AB_CLICKHOUSE_URL, username: "antibot", password: "antibot" });
    await ch.command({ query: `DROP DATABASE IF EXISTS ${DB}` });
    nc = await connect({ servers: config.AB_NATS_URL });
    await (await nc.jetstreamManager()).streams.delete(config.AB_EVENTS_STREAM).catch(() => undefined);
    redis = new Redis(config.AB_REDIS_URL);
    pg = createPostgres(TEST_DB_URL);
    ingest = await startIngest({
      nc, ch, database: DB, stream: config.AB_EVENTS_STREAM, subjects: [config.AB_EVENTS_SUBJECTS],
      decisionSubject: config.AB_EVENTS_DECISION_SUBJECT, conversionSubject: config.AB_EVENTS_CONVERSION_SUBJECT, loginSubject: config.AB_EVENTS_LOGIN_SUBJECT,
      dlqSubject: config.AB_EVENTS_DLQ_SUBJECT, consumer: config.AB_EVENTS_CONSUMER, batchSize: 100, flushMs: 100, metricsAddr: config.AB_INGEST_METRICS_ADDR,
    });
    registerServices(config, { ch, redis, nats: async () => nc });
    app = await buildApp({ config, db: pg.db, redis, probes: { postgres: async () => true, redis: async () => true, clickhouse: async () => true, nats: async () => true } });
    await app.ready();
  }, 60_000);

  afterAll(async () => {
    await app?.close();
    await ingest?.stop();
    await pg?.close();
    await ch?.command({ query: `DROP DATABASE IF EXISTS ${DB}` }).catch(() => undefined);
    await (await nc?.jetstreamManager())?.streams.delete(config.AB_EVENTS_STREAM).catch(() => undefined);
    redis?.disconnect();
    await ch?.close();
    await nc?.drain();
  }, 30_000);

  it("ingests M3 decision events (defaults, variant -1, new enums), conversions, login events and DLQs the invalid ones", async () => {
    const rng = makeRng(77);
    const now = Date.now();
    const mk = (extra: object) => ({ ...generateEvent(rng, { orgId: ORG, linkIds: ["L1"] }, now - 60_000), ...extra });
    const js = nc.jetstream();
    const dec = config.AB_EVENTS_DECISION_SUBJECT;
    const withoutM3 = (() => {
      const { kid: _k, model_log_odds: _m, model_version: _v, model_applied: _a, pow_ms: _p, ...m2 } = mk({ request_id: "ing-1" });
      return m2;
    })();
    await js.publish(dec, JSON.stringify(withoutM3)); // an M2-shaped event (no M3 fields at all)
    await js.publish(dec, JSON.stringify(mk({ request_id: "ing-2", phase: "challenge", event_type: "challenge_pass", outcome: "destination", kid: "kid1", variant: 3, pow_ms: 640, model_log_odds: 0.25, model_version: "mv", model_applied: true })));
    await js.publish(dec, JSON.stringify(mk({ request_id: "ing-2", phase: "beacon", event_type: "behavior", outcome: "destination" })));
    await js.publish(dec, JSON.stringify(mk({ request_id: "ing-2", event_type: "honeypot", outcome: "destination" })));
    await js.publish(dec, JSON.stringify(mk({ phase: "nonsense" }))); // DLQ
    const ts = new Date(now).toISOString();
    const conv = (o: object) => ({ event_id: randomUUID(), ts, org_id: ORG, link_id: "L1", request_id: "ing-2", conversion_id: "c1", value: 3, currency: "CHF", source: "pixel", ...o });
    await js.publish(config.AB_EVENTS_CONVERSION_SUBJECT, JSON.stringify(conv({})));
    await js.publish(config.AB_EVENTS_CONVERSION_SUBJECT, JSON.stringify(conv({ value: -3 }))); // DLQ
    const login = { event_id: randomUUID(), ts, org_id: ORG, request_id: "lr1", user_hash: "u", ip_hash: "i", outcome: "failure", risk: 70, flags: ["spray", "velocity"], action: "block" };
    await js.publish(config.AB_EVENTS_LOGIN_SUBJECT, JSON.stringify(login));
    await js.publish(config.AB_EVENTS_LOGIN_SUBJECT, JSON.stringify({ ...login, action: "nope" })); // DLQ

    expect(await waitFor(() => count(`SELECT count() AS n FROM ${DB}.decision_events`), (n) => n === 4)).toBe(4);
    expect(await waitFor(() => count(`SELECT count() AS n FROM ${DB}.conversions`), (n) => n === 1)).toBe(1);
    expect(await waitFor(() => count(`SELECT count() AS n FROM ${DB}.login_risk_events`), (n) => n === 1)).toBe(1);
    expect(await count(`SELECT count() AS n FROM ${DB}.decision_events WHERE request_id = 'ing-1' AND variant = -1 AND kid = '' AND pow_ms = 0 AND model_applied = 0 AND model_log_odds = 0`)).toBe(1);
    expect(await count(`SELECT count() AS n FROM ${DB}.decision_events WHERE phase = 'challenge' AND kid = 'kid1' AND variant = 3 AND pow_ms = 640 AND model_applied = 1 AND model_version = 'mv' AND model_log_odds = 0.25`)).toBe(1);
    expect(await count(`SELECT count() AS n FROM ${DB}.decision_events WHERE (phase = 'beacon' AND event_type = 'behavior') OR event_type = 'honeypot'`)).toBe(2);
    expect(await count(`SELECT count() AS n FROM ${DB}.login_risk_events WHERE has(flags, 'spray') AND action = 'block' AND outcome = 'failure'`)).toBe(1);
    const jsm = await nc.jetstreamManager();
    const dlq = await waitFor(
      async () => (await jsm.streams.info(config.AB_EVENTS_STREAM, { subjects_filter: config.AB_EVENTS_DLQ_SUBJECT })).state.subjects?.[config.AB_EVENTS_DLQ_SUBJECT] ?? 0,
      (c) => c >= 3,
    );
    expect(dlq).toBe(3);
  }, 90_000);

  it("POST /conversions: verifies the click id, is idempotent per conversionId and the result shows up in the analytics", async () => {
    const rid = "pc-req-1";
    const now = Date.now();
    const rng = makeRng(5);
    const click = { ...generateEvent(rng, { orgId: ORG, linkIds: ["L1"] }, now - 5000), request_id: rid, event_type: "decision" as const, phase: "request" as const, action: "ALLOW" as const, outcome: "destination" as const, is_human: true };
    await nc.jetstream().publish(config.AB_EVENTS_DECISION_SUBJECT, JSON.stringify(click));
    const cidRec = { lid: "L1", org: ORG, dh: "", kid: "", did: "d", iph: "i", destHost: "shop.example", ts: now };
    await redis.set(`ab:cid:${rid}`, JSON.stringify(cidRec), "EX", 600);
    const cid = signCid(config.AB_TOKEN_KEY, rid);
    const post = (body: unknown, org = ORG) => app.inject({ method: "POST", url: "/v1/conversions", headers: { ...hdr(org), "content-type": "application/json" }, payload: JSON.stringify(body) });

    const ok = await post({ clickId: cid, value: 49.9, currency: "CHF", conversionId: "order-1" });
    expect(ok.statusCode, ok.body).toBe(202);
    checkResponse("/conversions", "post", ok);
    expect(ok.json()).toEqual({ requestId: rid, conversionId: "order-1" });
    const again = await post({ clickId: cid, value: 49.9, currency: "CHF", conversionId: "order-1" });
    expect(again.statusCode).toBe(202);
    const dflt = await post({ clickId: cid, value: 10 }); // conversionId defaults to the request id
    expect(dflt.json().conversionId).toBe(rid);
    const before = await count(`SELECT count() AS n FROM ${DB}.conversions WHERE request_id = '${rid}'`);
    expect(await waitFor(() => count(`SELECT count() AS n FROM ${DB}.conversions WHERE request_id = '${rid}'`), (n) => n >= 2)).toBe(2);
    expect(before).toBeLessThanOrEqual(2);

    // 422: forged mac, unknown request (valid signature, no record), malformed, foreign org
    const unknownRid = signCid(config.AB_TOKEN_KEY, "pc-nonexistent");
    for (const bad of [`${cid.split(".")[0]}.AAAAAAAAAAAAAAAA`, unknownRid, "garbage", "x.y"]) {
      const r = await post({ clickId: bad });
      expect(r.statusCode, bad).toBe(422);
      expect(r.json().error.code).toBe("unknown_click_id");
      checkResponse("/conversions", "post", r);
    }
    expect((await post({ clickId: cid }, OTHER)).statusCode).toBe(422);
    expect((await post({ clickId: cid, value: -1 })).statusCode).toBe(400);
    expect((await post({ clickId: cid, currency: "chf" })).statusCode).toBe(400);
    expect((await post({})).statusCode).toBe(400);

    const from = new Date(now - HOUR_MS).toISOString();
    const to = new Date(now + HOUR_MS).toISOString();
    const stats = await waitFor<{ totals: { conversions: number; clicks: number }; byVerdict: { verdict: string }[] }>(
      async () => (await app.inject({ method: "GET", url: `/v1/analytics/conversions?from=${from}&to=${to}`, headers: hdr() })).json(),
      (s: { totals: { conversions: number; clicks: number } }) => s.totals.conversions >= 2 && s.totals.clicks >= 1,
    );
    expect(stats.totals).toMatchObject({ conversions: 2, value: 59.9, botConversions: 0 });
    expect(stats.byVerdict.find((v: { verdict: string }) => v.verdict === "human")).toMatchObject({ conversions: 2, value: 59.9 });
    expect((await app.inject({ method: "GET", url: `/v1/analytics/conversions?from=${from}&to=${to}`, headers: hdr(OTHER) })).json().totals.conversions).toBe(0);
  }, 90_000);
});

const HOUR_MS = 3600_000;
