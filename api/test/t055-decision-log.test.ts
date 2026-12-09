/**
 * T-055 (M2 fix 16): the decision-log projection `p_log` (migration 006). It is created idempotently, materialized on parts written before
 * the upgrade, used by the page query, and does not change its result. Per-run ClickHouse database ab_t055_*; skipped without ClickHouse.
 */
import { createClient, type ClickHouseClient } from "@clickhouse/client";
import { randomBytes, randomUUID } from "node:crypto";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { eventToRow } from "../src/clickhouse/event.js";
import { ensureLogProjection, runMigrations } from "../src/clickhouse/migrate.js";
import { decisionPage } from "../src/clickhouse/decision-log.js";
import { decisionsQuery, phaseEventsQuery } from "../src/clickhouse/queries.js";
import { diurnalTimestamp, generateEvent, makeRng } from "../src/clickhouse/synthetic.js";

const DB = `ab_t055_l${randomBytes(4).toString("hex")}`;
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
const ORG = randomUUID();

describe.skipIf(!up)("decision-log projection", () => {
  let ch: ClickHouseClient;
  const rows = async <T>(sql: string, params: Record<string, string | number | string[]> = {}, settings: Record<string, string | number> = {}): Promise<T[]> =>
    (await ch.query({ query: sql, query_params: params, format: "JSONEachRow", clickhouse_settings: { output_format_json_quote_64bit_integers: 0, ...settings } })).json<T>();
  const projectionParts = async () =>
    Number((await rows<{ n: number }>(`SELECT count() AS n FROM system.projection_parts WHERE database = '${DB}' AND table = 'decision_events' AND name = 'p_log' AND active`))[0]?.n);
  const activeParts = async () =>
    Number((await rows<{ n: number }>(`SELECT count() AS n FROM system.parts WHERE database = '${DB}' AND table = 'decision_events' AND active AND rows > 0`))[0]?.n);

  beforeAll(async () => {
    ch = createClient({ url: "http://localhost:8123", username: "antibot", password: "antibot", request_timeout: 120_000 });
    await ch.command({ query: `DROP DATABASE IF EXISTS ${DB}` });
    await runMigrations(ch, DB);
    const rng = makeRng(55);
    const now = Date.now();
    const links = ["L1", "L2", "L3"];
    for (let i = 0; i < 3; i++) {
      // three inserts = three parts, written while the projection exists
      const batch = Array.from({ length: 400 }, () => eventToRow(generateEvent(rng, { orgId: ORG, linkIds: links }, diurnalTimestamp(rng, now - (i + 1) * 86_400_000))));
      await ch.insert({ table: `${DB}.decision_events`, values: batch, format: "JSONEachRow" });
    }
  }, 60_000);

  afterAll(async () => {
    await ch?.command({ query: `DROP DATABASE IF EXISTS ${DB}` }).catch(() => undefined);
    await ch?.close();
  });

  it("is created by the migrations, idempotently, and present on every part", async () => {
    await runMigrations(ch, DB);
    await runMigrations(ch, DB);
    expect(await projectionParts()).toBe(await activeParts());
    expect(await ensureLogProjection(ch, DB)).toBe("present");
  });

  it("is materialized on parts that were written before the projection existed", async () => {
    await ch.command({ query: `ALTER TABLE ${DB}.decision_events DROP PROJECTION p_log` });
    expect(await projectionParts()).toBe(0);
    await runMigrations(ch, DB); // ADD PROJECTION + background MATERIALIZE
    expect(await ensureLogProjection(ch, DB, { wait: true })).toBe("present");
    expect(await projectionParts()).toBe(await activeParts());
    expect(await ensureLogProjection(ch, DB)).toBe("present"); // nothing left to do
  });

  it("the windowed page equals the single-query page, page after page, with and without a link filter", async () => {
    const run = (q: { sql: string; params: Record<string, string | number | string[]> }) => rows<Record<string, unknown>>(q.sql, q.params);
    for (const linkId of [undefined, "L2"]) {
      const scope = { db: DB, orgId: ORG, now: new Date(), ...(linkId ? { linkId } : {}) };
      let cursor: { ts: string; id: string } | undefined;
      const seen: string[] = [];
      for (let page = 0; page < 8; page++) {
        const filter = { limit: 25, ...(cursor ? { cursor } : {}) };
        const single = await run(decisionsQuery(scope, filter));
        const windowed = await decisionPage(run, scope, filter);
        expect(windowed.map((r) => r.event_id), `page ${page} link ${linkId}`).toEqual(single.map((r) => r.event_id));
        const items = windowed.slice(0, 25);
        seen.push(...items.map((r) => String(r.event_id)));
        if (windowed.length <= 25) break;
        const last = items[items.length - 1] as { ts_s: string; event_id: string };
        cursor = { ts: last.ts_s, id: last.event_id };
      }
      expect(new Set(seen).size).toBe(seen.length);
      expect(seen.length).toBeGreaterThan(100); // 1200 events over 3 days: the 10-min to 7-day windows are all exercised
    }
    // an explicit narrow range is honoured (rows outside [from, to) never appear)
    const from = new Date(Date.now() - 2 * 86_400_000);
    const to = new Date(Date.now() - 86_400_000);
    const ranged = await decisionPage(run, { db: DB, orgId: ORG, from, to }, { limit: 1000 });
    expect(ranged.length).toBeGreaterThan(0);
    for (const r of ranged) {
      const t = new Date(`${String(r.ts_s).slice(0, 10)}T${String(r.ts_s).slice(11, 23)}Z`).getTime();
      expect(t >= from.getTime() && t < to.getTime()).toBe(true);
    }
    const single = await run(decisionsQuery({ db: DB, orgId: ORG, from, to }, { limit: 1000 }));
    expect(ranged.map((r) => r.event_id)).toEqual(single.map((r) => r.event_id));
    // the phase lookup keeps working on a page
    const page = await decisionPage(run, { db: DB, orgId: ORG }, { limit: 20 });
    const ts = page.map((r) => String(r.ts_s));
    const pq = phaseEventsQuery({ db: DB, orgId: ORG }, page.map((r) => String(r.request_id)), ts[ts.length - 1] as string, ts[0] as string);
    await rows(pq.sql, pq.params);
  }, 120_000);
});
