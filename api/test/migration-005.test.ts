/**
 * ClickHouse 005 on a database that went through M1 and M2 (the shipped M1 migrations, M1 events, the shipped M2 migration 004,
 * M2 two-phase events): every number of the M2 queries (frozen copy in fixtures/m2/queries.m2.ts) must be identical before and after
 * 005 + the M3 queries, on the raw and on the rollup path. Also validates contracts/clickhouse/003_m3.sql against a real ClickHouse and
 * checks that 005 mirrors it. Per-run databases ab_t037_*; skipped without ClickHouse.
 */
import { createClient, type ClickHouseClient } from "@clickhouse/client";
import { randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { eventToRow } from "../src/clickhouse/event.js";
import { ensureRollupViews, loadMigrations, runMigrations } from "../src/clickhouse/migrate.js";
import * as m3 from "../src/clickhouse/queries.js";
import { generateEvent, makeRng } from "../src/clickhouse/synthetic.js";
import * as m2 from "./fixtures/m2/queries.m2.js";

const RUN = randomBytes(4).toString("hex");
const DB = `ab_t037_g${RUN}`;
const CDB = `ab_t037_k${RUN}`;
const LDB1 = `ab_t037_l1${RUN}`;
const LDB2 = `ab_t037_l2${RUN}`;
const LDB3 = `ab_t037_l3${RUN}`;
const HOUR = 3600_000;
const dir = (p: string) => new URL(p, import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, "$1");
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

const splitSql = (sql: string): string[] =>
  sql.replace(/^\s*--.*$/gm, "").split(/;\s*(?:\r?\n|$)/).map((s) => s.trim()).filter(Boolean);
const norm = (s: string) => s.replace(/\s+/g, " ").trim();

describe.skipIf(!up)("ClickHouse 005 on an M1+M2 database", () => {
  let ch: ClickHouseClient;
  const now = new Date();
  const org = "m12org";
  const q = async <T = Record<string, unknown>>(query: { sql: string; params: Record<string, unknown> }): Promise<T[]> =>
    (await (await ch.query({ query: query.sql, query_params: query.params as Record<string, string>, format: "JSONEachRow", clickhouse_settings: { output_format_json_quote_64bit_integers: 0 } })).json<T>());
  const one = async (sql: string) => (await q<Record<string, number>>({ sql, params: {} }))[0] as Record<string, number>;

  /** Database as left by M1 + M2: shipped M1 migrations, M1 events, shipped migration 004, M2 two-phase events (no 005). */
  async function seed(db: string): Promise<void> {
    await ch.command({ query: `DROP DATABASE IF EXISTS ${db}` });
    await ch.command({ query: `CREATE DATABASE ${db}` });
    for (const stmt of await loadMigrations(db, dir("./fixtures/m1-migrations/"))) await ch.command({ query: stmt });
    const rng = makeRng(12);
    // M1 events: no phase columns
    const m1Rows = Array.from({ length: 400 }, (_, i) => {
      const e = generateEvent(rng, { orgId: org, linkIds: ["L1", "L2"] }, now.getTime() - 4 * 24 * HOUR - i * 7 * 60_000);
      const { phase: _p, device_hash: _d, sensor_ms: _s, sensor_build: _b, kid: _k, model_log_odds: _m, model_version: _v, model_applied: _a, pow_ms: _w, ...m1 } = eventToRow(e);
      return m1;
    });
    await ch.insert({ table: `${db}.decision_events`, values: m1Rows, format: "JSONEachRow" });
    // the shipped M2 migration (creates decision_rollup + views, backfills from the M1 events)
    for (const stmt of await loadMigrations(db, dir("./fixtures/m2-migrations/"))) await ch.command({ query: stmt });
    // M2 two-phase flows over the last 3 days (hour-aligned middle for the rollup path) incl. unresolved and pending ones
    const m2Rows: Record<string, unknown>[] = [];
    for (let i = 0; i < 300; i++) {
      const at = now.getTime() - 3 * 24 * HOUR + i * 13 * 60_000;
      const base = generateEvent(rng, { orgId: org, linkIds: ["L1", "L2"] }, at);
      const rid = `m2-${i}`;
      const strip = (e: ReturnType<typeof eventToRow>) => {
        const { kid: _k, model_log_odds: _m, model_version: _v, model_applied: _a, pow_ms: _w, variant: _x, ...rest } = e;
        return rest;
      };
      const req = strip(eventToRow({ ...base, request_id: rid, event_type: "decision", phase: "request", action: "ALLOW", outcome: i % 3 === 0 ? "sensor" : "destination", is_human: i % 3 !== 0 }));
      m2Rows.push(req);
      if (i % 3 === 0 && i % 9 !== 0) {
        const fail = i % 2 === 0;
        m2Rows.push(strip(eventToRow({
          ...base, event_id: base.event_id.replace(/^.{8}/, "ffffffff"), request_id: rid, ts: new Date(at + 2000).toISOString().replace("Z", "000000Z"),
          event_type: fail ? "challenge_fail" : "challenge_pass", phase: "sensor", action: fail ? "DECEIVE" : "ALLOW", outcome: fail ? "decoy" : "destination",
          is_human: !fail, category: fail ? "headless" : "", sensor_ms: 300,
        })));
      }
    }
    await ch.insert({ table: `${db}.decision_events`, values: m2Rows, format: "JSONEachRow" });
  }

  beforeAll(async () => {
    ch = createClient({ url: "http://localhost:8123", username: "antibot", password: "antibot" });
    await seed(DB);
  }, 120_000);

  afterAll(async () => {
    await ch?.command({ query: `DROP DATABASE IF EXISTS ${DB}` }).catch(() => undefined);
    await ch?.command({ query: `DROP DATABASE IF EXISTS ${CDB}` }).catch(() => undefined);
    for (const d of [LDB1, LDB2, LDB3]) await ch?.command({ query: `DROP DATABASE IF EXISTS ${d}` }).catch(() => undefined);
    await ch?.close();
  }, 30_000);

  const scope = (path: "raw" | "rollup", db = DB): m3.Scope & m2.Scope => ({
    db, orgId: org, from: new Date(now.getTime() - 6 * 24 * HOUR), to: new Date(now.getTime() + HOUR), now, path,
  });

  /** All the numbers an M2 dashboard reads, with the query module of the given milestone. */
  async function numbers(mod: typeof m2 | typeof m3, path: "raw" | "rollup", db = DB) {
    const sc = scope(path, db);
    const ov = (await q(mod.overviewQuery(sc))).map((r) => ({
      category: r.category, clicks: r.clicks, human: r.human, bots: r.bots, challenged: r.challenged, passed: r.challenged_passed,
      whitelisted: r.whitelisted, verified: r.verified_agents, sensor: r.sensor_checked,
    })).sort((a, b) => String(a.category).localeCompare(String(b.category)));
    const un = (await q(mod.unresolvedQuery(sc)))[0]?.n;
    const dims = {} as Record<string, unknown>;
    for (const d of Object.keys(mod.DIMENSIONS)) dims[d] = (await q(mod.breakdownQuery(sc, d as keyof typeof mod.DIMENSIONS))).map((r) => [r.key, r.total, r.human, r.bot]).sort();
    const ts = (await q(mod.timeseriesQuery(sc, "day"))).map((r) => [r.t, r.total, r.human, r.bot, r.challenged, r.challenged_passed]);
    const sig = (await q(mod.signalsQuery(sc))).map((r) => [r.signal_id, r.layer, r.action, r.phase, r.hits, r.points_sum]).sort((a, b) => `${String(a[0])}${String(a[2])}${String(a[3])}`.localeCompare(`${String(b[0])}${String(b[2])}${String(b[3])}`));
    const fin = (await q(mod.finalsQuery(sc)))[0]?.total;
    return { ov, un, dims, ts, sig, fin };
  }

  it("keeps every M2 number (raw and rollup) after 005, is idempotent and does not backfill twice", async () => {
    const before = { raw: await numbers(m2, "raw"), rollup: await numbers(m2, "rollup") };
    const rawEvents = await one(`SELECT count() AS n, countIf(phase = 'request' AND event_type = 'decision') AS clicks FROM ${DB}.decision_events`);
    // M2 itself: the two read paths agree
    expect(before.rollup).toEqual(before.raw);
    expect(before.raw.un).toBeGreaterThan(0);

    await runMigrations(ch, DB);
    await runMigrations(ch, DB); // idempotent
    await runMigrations(ch, DB);

    // schema: M3 event columns with defaults for old rows, new tables, M3 rollups, the M2 views untouched
    const cols = await q<{ name: string }>({ sql: `SELECT name FROM system.columns WHERE database = '${DB}' AND table = 'decision_events' AND name IN ('kid','model_log_odds','model_version','model_applied','pow_ms','variant')`, params: {} });
    expect(cols).toHaveLength(6);
    expect(await one(`SELECT countIf(variant = -1 AND kid = '' AND pow_ms = 0 AND model_applied = 0 AND model_version = '') AS ok, count() AS n FROM ${DB}.decision_events`)).toEqual({ ok: rawEvents.n, n: rawEvents.n });
    const tables = (await q<{ name: string }>({ sql: `SELECT name FROM system.tables WHERE database = '${DB}' ORDER BY name`, params: {} })).map((t) => t.name);
    for (const t of ["conversions", "login_risk_events", "decision_rollup3", "decision_rollup3_mv", "decision_signal_rollup3", "decision_signal_rollup3_mv", "decision_rollup_mv"]) expect(tables).toContain(t);
    expect(await one(`SELECT sum(clicks) AS clicks FROM ${DB}.decision_rollup3`)).toEqual({ clicks: rawEvents.clicks });

    const after = { raw: await numbers(m3, "raw"), rollup: await numbers(m3, "rollup") };
    expect(after.raw).toEqual(before.raw);
    expect(after.rollup).toEqual(before.rollup);

    // the new views keep feeding the rollup
    const e = eventToRow({ ...generateEvent(makeRng(9), { orgId: org, linkIds: ["L1"] }, now.getTime()), event_type: "decision", phase: "request", action: "ALLOW", outcome: "destination", is_human: true });
    await ch.insert({ table: `${DB}.decision_events`, values: [e], format: "JSONEachRow" });
    expect(await one(`SELECT sum(clicks) AS clicks FROM ${DB}.decision_rollup3`)).toEqual({ clicks: Number(rawEvents.clicks) + 1 });

    console.info(
      "005 before/after (M1+M2 seed, 6 d scope): " +
        JSON.stringify({
          events: rawEvents.n, clicks: rawEvents.clicks,
          before: { clicks: before.raw.ov.reduce((s, r) => s + Number(r.clicks), 0), human: before.raw.ov.reduce((s, r) => s + Number(r.human), 0), bots: before.raw.ov.reduce((s, r) => s + Number(r.bots), 0), unresolved: before.raw.un },
          after: { clicks: after.rollup.ov.reduce((s, r) => s + Number(r.clicks), 0), human: after.rollup.ov.reduce((s, r) => s + Number(r.human), 0), bots: after.rollup.ov.reduce((s, r) => s + Number(r.bots), 0), unresolved: after.rollup.un },
        }),
    );
  }, 120_000);

  /** rollup3 totals vs the raw events of the seeded database: must be exactly equal (no doubling, no loss). */
  async function expectRollupEqualsRaw(db: string): Promise<void> {
    const raw = await one(`SELECT countIf(phase = 'request' AND event_type = 'decision') AS clicks, countIf(is_human OR event_type = 'challenge_pass') AS h FROM ${db}.decision_events`);
    expect(await one(`SELECT sum(clicks) AS clicks FROM ${db}.decision_rollup3`)).toEqual({ clicks: raw.clicks });
    const views = (await q<{ name: string }>({ sql: `SELECT name FROM system.tables WHERE database = '${db}' AND name LIKE '%rollup3_mv'`, params: {} })).length;
    expect(views).toBe(2);
    const locks = await one(`SELECT count() AS n FROM system.tables WHERE database = '${db}' AND name LIKE '_migration_lock%'`);
    expect(locks.n).toBe(0);
    expect((await numbers(m3, "rollup", db)).ov).toEqual((await numbers(m3, "raw", db)).ov);
    expect((await numbers(m3, "rollup", db)).sig).toEqual((await numbers(m3, "raw", db)).sig);
  }

  it("three concurrent migration runners on an M1+M2 database backfill exactly once (rollup == raw)", async () => {
    await seed(LDB1);
    const results = await Promise.all([1, 2, 3].map(() => ensureRollupViewsAfterTables(LDB1)));
    expect(results.filter((r) => r === "backfilled")).toHaveLength(1);
    expect(results.filter((r) => r === "waited" || r === "done")).toHaveLength(2);
    await expectRollupEqualsRaw(LDB1);
    await runMigrations(ch, LDB1); // later runners skip: still equal
    await expectRollupEqualsRaw(LDB1);
  }, 120_000);

  it("a stale lock (crashed holder, partial backfill rows) is taken over and the backfill still ends exact", async () => {
    await seed(LDB2);
    await runMigrationsWithoutViews(LDB2);
    // the crashed holder: lock left behind and half a backfill in the rollup table
    await ch.command({ query: `CREATE TABLE ${LDB2}._migration_lock_rollup3 (holder String) ENGINE = Log` });
    await ch.command({ query: `INSERT INTO ${LDB2}.decision_rollup3 (org_id, link_id, hour, action, clicks) VALUES ('junk', 'L', now(), 'ALLOW', 777)` });
    // a fresh lock is respected: the waiter times out with a clear error
    await expect(ensureRollupViews(ch, LDB2, { waitMs: 300, pollMs: 50, staleMs: 3_600_000 })).rejects.toThrow(/held by another runner/);
    // an abandoned lock is stolen
    expect(await ensureRollupViews(ch, LDB2, { waitMs: 5000, pollMs: 50, staleMs: -1 })).toBe("backfilled");
    expect(await one(`SELECT count() AS n FROM ${LDB2}.decision_rollup3 WHERE org_id = 'junk'`)).toEqual({ n: 0 });
    await expectRollupEqualsRaw(LDB2);
  }, 120_000);

  it("a waiter returns once the holder has finished (views present), without backfilling again", async () => {
    await seed(LDB3);
    await runMigrationsWithoutViews(LDB3);
    await ch.command({ query: `CREATE TABLE ${LDB3}._migration_lock_rollup3 (holder String) ENGINE = Log` }); // the holder
    const waiter = ensureRollupViews(ch, LDB3, { waitMs: 20_000, pollMs: 50, staleMs: 3_600_000 });
    await new Promise((r) => setTimeout(r, 300));
    // the holder finishes: here simulated by a stealing runner doing the work, then the lock disappears
    expect(await ensureRollupViews(ch, LDB3, { staleMs: -1, pollMs: 50 })).toBe("backfilled");
    expect(await waiter).toBe("waited");
    await expectRollupEqualsRaw(LDB3);
  }, 120_000);

  /** All statements of the loader (tables, columns) but not the guarded backfill/views, as a concurrent runner would see mid-upgrade. */
  async function runMigrationsWithoutViews(db: string): Promise<void> {
    for (const stmt of await loadMigrations(db)) await ch.command({ query: stmt });
  }
  /** What every runner does: the plain statements (idempotent, may race) then the guarded step. */
  async function ensureRollupViewsAfterTables(db: string) {
    await runMigrationsWithoutViews(db);
    return ensureRollupViews(ch, db, { pollMs: 50 });
  }

  it("005 mirrors contracts/clickhouse/003_m3.sql and the contract file itself runs (twice) on a real ClickHouse", async () => {
    const contract = splitSql(readFileSync(dir("../../contracts/clickhouse/003_m3.sql"), "utf8").replaceAll("antibot.", "{{db}}."));
    const mineRaw = splitSql(readFileSync(dir("../src/clickhouse/migrations/005_m3.sql"), "utf8")).map(norm);
    expect(contract.length).toBeGreaterThanOrEqual(8);
    for (const s of contract) expect(mineRaw, s.slice(0, 60)).toContain(norm(s));

    // the contract init SQL (001-004) on a fresh isolated database, applied twice
    await ch.command({ query: `DROP DATABASE IF EXISTS ${CDB}` });
    await ch.command({ query: `CREATE DATABASE ${CDB}` });
    for (let pass = 0; pass < 2; pass++) {
      for (const f of ["001_decision_events.sql", "002_m2_sensor.sql", "003_m3.sql", "004_m5_captcha.sql"]) {
        for (const stmt of splitSql(readFileSync(dir(`../../contracts/clickhouse/${f}`), "utf8").replaceAll("antibot.", `${CDB}.`))) await ch.command({ query: stmt });
      }
    }
    const names = (await q<{ name: string }>({ sql: `SELECT name FROM system.columns WHERE database = '${CDB}' AND table = 'decision_events'`, params: {} })).map((c) => c.name);
    expect(names).toEqual(expect.arrayContaining(["kid", "model_log_odds", "model_version", "model_applied", "pow_ms", "variant"]));
    // a database created from the contract and one upgraded by 005 end up with the same decision_events columns
    const up = (await q<{ name: string; type: string }>({ sql: `SELECT name, type FROM system.columns WHERE database = '${DB}' AND table = 'decision_events' ORDER BY name`, params: {} }));
    const fresh = (await q<{ name: string; type: string }>({ sql: `SELECT name, type FROM system.columns WHERE database = '${CDB}' AND table = 'decision_events' ORDER BY name`, params: {} }));
    expect(up).toEqual(fresh);
    for (const t of ["conversions", "login_risk_events"]) {
      const a = await q({ sql: `SELECT name, type FROM system.columns WHERE database = '${DB}' AND table = '${t}' ORDER BY name`, params: {} });
      const b = await q({ sql: `SELECT name, type FROM system.columns WHERE database = '${CDB}' AND table = '${t}' ORDER BY name`, params: {} });
      expect(a).toEqual(b);
      expect(a.length).toBeGreaterThan(5);
    }
    // conversions dedupe: the newest ts wins after a merge
    await ch.insert({
      table: `${DB}.conversions`, format: "JSONEachRow",
      values: [
        { event_id: "a", ts: "2026-11-30 10:00:00.000", org_id: "o", link_id: "l", request_id: "r", conversion_id: "c", value: 1, currency: "CHF", source: "pixel" },
        { event_id: "b", ts: "2026-11-30 10:00:05.000", org_id: "o", link_id: "l", request_id: "r", conversion_id: "c", value: 2, currency: "CHF", source: "postback" },
      ],
    });
    await ch.command({ query: `OPTIMIZE TABLE ${DB}.conversions FINAL` });
    expect(await one(`SELECT count() AS n, sum(value) AS v FROM ${DB}.conversions`)).toEqual({ n: 1, v: 2 });
  }, 60_000);
});
