/**
 * T-055: POST /v1/privacy/delete also erases the M3 tables (conversions, login_risk_events, decision_labels, beacon events) and the
 * shared-address flag candidate set. Per-run ClickHouse database ab_t055_*; skipped without ClickHouse.
 */
import { flaggedKey } from "@antibot/contracts";
import { createClient, type ClickHouseClient } from "@clickhouse/client";
import type { FastifyInstance } from "fastify";
import { Redis } from "ioredis";
import { randomBytes } from "node:crypto";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { buildApp } from "../src/app.js";
import { createPostgres } from "../src/clients/postgres.js";
import { eventToRow } from "../src/clickhouse/event.js";
import { runMigrations } from "../src/clickhouse/migrate.js";
import { registerServices } from "../src/clickhouse/services.js";
import { generateEvent, makeRng } from "../src/clickhouse/synthetic.js";
import { loadConfig } from "../src/config.js";
import { TEST_DB_URL, TEST_REDIS_URL } from "./global-setup.js";

const DB = `ab_t055_p${randomBytes(4).toString("hex")}`;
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
const headers = (org: string, role = "owner") => ({ "x-ab-dev-user": "11111111-1111-4111-8111-111111111111", "x-ab-dev-org": org, "x-ab-dev-role": role });
const ORG = "22222222-2222-4222-8222-222222222222";
const OTHER = "33333333-3333-4333-8333-333333333333";
const HASH = "a".repeat(32);
const KEEP = "b".repeat(32);

describe.skipIf(!up)("privacy deletion covers the M3 tables", () => {
  let ch: ClickHouseClient;
  let app: FastifyInstance;
  let redis: Redis;
  let pg: ReturnType<typeof createPostgres>;
  const count = async (sql: string) => {
    const rs = await ch.query({ query: `SELECT count() AS n FROM ${DB}.${sql}`, format: "JSONEachRow", clickhouse_settings: { output_format_json_quote_64bit_integers: 0 } });
    return Number(((await rs.json<{ n: number }>())[0] as { n: number }).n);
  };

  beforeAll(async () => {
    const config = loadConfig(env);
    ch = createClient({ url: config.AB_CLICKHOUSE_URL, username: "antibot", password: "antibot" });
    await ch.command({ query: `DROP DATABASE IF EXISTS ${DB}` });
    await runMigrations(ch, DB);
    redis = new Redis(config.AB_REDIS_URL);
    pg = createPostgres(TEST_DB_URL);
    const rng = makeRng(55);
    const now = Date.now();
    const mkEv = (org: string, request: string, ipHash: string, phase: "request" | "beacon", type: "decision" | "behavior") => ({
      ...generateEvent(rng, { orgId: org, linkIds: ["L1"] }, now - 1000), request_id: request, ip_hash: ipHash, phase, event_type: type,
    });
    const events = [
      mkEv(ORG, "req-del", HASH, "request", "decision"), mkEv(ORG, "req-del", HASH, "beacon", "behavior"),
      mkEv(ORG, "req-keep", KEEP, "request", "decision"), mkEv(OTHER, "req-other", HASH, "request", "decision"),
    ];
    await ch.insert({ table: `${DB}.decision_events`, values: events.map(eventToRow), format: "JSONEachRow" });
    const conv = (org: string, request: string, id: string) => ({ event_id: id, ts: new Date(now).toISOString().replace("T", " ").replace("Z", ""), org_id: org, link_id: "L1", request_id: request, conversion_id: id, value: 5, currency: "USD", source: "pixel" });
    await ch.insert({ table: `${DB}.conversions`, values: [conv(ORG, "req-del", "c1"), conv(ORG, "req-keep", "c2"), conv(OTHER, "req-other", "c3")], format: "JSONEachRow" });
    const risk = (org: string, ip: string, id: string) => ({ event_id: id, ts: new Date(now).toISOString().replace("T", " ").replace("Z", ""), org_id: org, request_id: id, user_hash: "u", ip_hash: ip, device_id: "", ua_hash: "", outcome: "failure", pw_fp_hash: "", risk: 1, flags: [], action: "allow" });
    await ch.insert({ table: `${DB}.login_risk_events`, values: [risk(ORG, HASH, "l1"), risk(ORG, KEEP, "l2"), risk(OTHER, HASH, "l3")], format: "JSONEachRow" });
    await ch.insert({ table: `${DB}.decision_labels`, values: [{ request_id: "req-del", org_id: ORG, ts: new Date(now).toISOString().replace("T", " ").replace("Z", ""), label: "bot", source: "manual", note: "" }], format: "JSONEachRow" });
    registerServices(config, { ch, redis, nats: async () => { throw new Error("no nats"); } });
    app = await buildApp({ config, db: pg.db, redis, probes: { postgres: async () => true, redis: async () => true, clickhouse: async () => true, nats: async () => true } });
    await app.ready();
  }, 60_000);

  afterAll(async () => {
    await app?.close();
    await pg?.close();
    await ch?.command({ query: `DROP DATABASE IF EXISTS ${DB}` }).catch(() => undefined);
    await ch?.close();
    await redis?.del(flaggedKey(HASH), `ab:ip:flagcand:${HASH}`).catch(() => undefined);
    await redis?.quit().catch(() => undefined);
  }, 30_000);

  it("deletes conversions, login risk events, labels, beacon events and flag state of the org's hash only", async () => {
    await redis.set(flaggedKey(HASH), "1");
    await redis.sadd(`ab:ip:flagcand:${HASH}`, "d:x");
    const res = await app.inject({ method: "POST", url: "/v1/privacy/delete", headers: headers(ORG, "admin"), payload: { ipHash: HASH } });
    expect(res.statusCode).toBe(202);
    expect(res.json()).toMatchObject({ ipHash: HASH, deletedEvents: 2, flaggedKeysDeleted: 2 });
    expect(await count(`decision_events WHERE org_id = '${ORG}' AND ip_hash = '${HASH}'`)).toBe(0);
    expect(await count(`decision_events WHERE phase = 'beacon' AND org_id = '${ORG}'`)).toBe(0);
    expect(await count(`conversions WHERE org_id = '${ORG}' AND request_id = 'req-del'`)).toBe(0);
    expect(await count(`login_risk_events WHERE org_id = '${ORG}' AND ip_hash = '${HASH}'`)).toBe(0);
    expect(await count(`decision_labels WHERE request_id = 'req-del'`)).toBe(0);
    expect(await redis.exists(flaggedKey(HASH), `ab:ip:flagcand:${HASH}`)).toBe(0);
    // untouched: the org's other address and the other org's rows for the same hash
    expect(await count(`decision_events WHERE request_id = 'req-keep'`)).toBe(1);
    expect(await count(`conversions WHERE request_id IN ('req-keep', 'req-other')`)).toBe(2);
    expect(await count(`login_risk_events WHERE (org_id = '${ORG}' AND ip_hash = '${KEEP}') OR org_id = '${OTHER}'`)).toBe(2);
    expect(await count(`decision_events WHERE org_id = '${OTHER}'`)).toBe(1);
  });
});
