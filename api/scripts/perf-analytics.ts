/**
 * Seed a ClickHouse database with N synthetic two-phase events (single INSERT ... SELECT) and time the analytics queries.
 *
 *   npx tsx scripts/perf-analytics.ts --db ab_t037_perf [--rows 10000000] [--keep]
 *
 * Distribution per 10 numbers: 4 allowed requests, 1 blocked, 2 sensor-served requests, 2 sensor passes, 1 sensor fail,
 * 0-4 signals each, timestamps spread over 30 days, one org, five links. Never point it at the production database.
 */
import { parseArgs } from "node:util";
import { createClient } from "@clickhouse/client";
import { loadConfig } from "../src/config.js";
import { assertIdentifier, ensureDatabase, runMigrations } from "../src/clickhouse/migrate.js";
import {
  botConversionsQuery, breakdownQuery, clickQualityQuery, conversionsByVerdictQuery, decisionsQuery, overviewQuery, finalsQuery, phaseEventsQuery, signalsQuery, timeseriesQuery, unresolvedQuery, type Scope,
} from "../src/clickhouse/queries.js";

const { values } = parseArgs({
  options: { db: { type: "string" }, rows: { type: "string", default: "10000000" }, keep: { type: "boolean", default: false } },
});
const db = assertIdentifier(values.db ?? "");
if (db === "antibot") throw new Error("refusing to seed the production database");
const rows = Number(values.rows);
const cfg = loadConfig();
const opts = { url: cfg.AB_CLICKHOUSE_URL, username: cfg.AB_CLICKHOUSE_USER, password: cfg.AB_CLICKHOUSE_PASSWORD };
await ensureDatabase(opts, db);
const ch = createClient({ ...opts, database: db, request_timeout: 600_000 });
await runMigrations(ch, db);

const seedChunk = (off: number, n: number) => `INSERT INTO ${db}.decision_events (event_id, event_type, ts, request_id, org_id, link_id, host, slug, action, outcome, category, is_human, verified_agent, whitelisted, country, device_type, os, browser, asn_class, ip_hash, signals, phase, sensor_ms, risk)
SELECT generateUUIDv4(), multiIf(k IN (7,8), 'challenge_pass', k = 9, 'challenge_fail', 'decision'),
  now64(9) - toIntervalSecond(intHash64(n) % (30*86400)), toString(if(k >= 7, toInt64(n) - toInt64(k - 5), toInt64(n))), 'perf', concat('L', toString(n % 5)), 'h', 's',
  multiIf(k = 4, 'BLOCK', k = 9, 'DECEIVE', 'ALLOW'), multiIf(k = 4, 'block', k IN (5,6), 'sensor', 'destination'),
  multiIf(k = 4, 'datacenter', k = 9, 'headless', ''), k <= 3 OR k IN (7,8), false, false,
  arrayElement(['US','DE','FR','GB','BR','IN'], 1 + n % 6), arrayElement(['mobile','desktop','tablet'], 1 + n % 3), 'os', 'Chrome', 'residential', toString(n % 20000),
  arrayMap(i -> (arrayElement(['l1.asn.datacenter','l2.tls.ja4_known_bot','l3.auto.webdriver','l4.gpu.software_renderer','l5.tz.geo_mismatch','l1.asn.hosting','l4.device.many_ips','l3.sensor.incomplete'], 1 + (intHash32(n + i) % 8)), toUInt8(1 + intHash32(n + i) % 5), toFloat32(1), toFloat32(1), toFloat32(2), toFloat32(1.5)), range(n % 5)),
  if(k >= 7, if(n % 2 = 0, 'sensor', 'challenge'), 'request'), if(k >= 7, 400, 0), 10
FROM (SELECT number AS n, number % 10 AS k FROM numbers(${off}, ${n})) SETTINGS max_insert_threads = 4`;

let t0 = Date.now();
for (let off = 0; off < rows; off += 1_000_000) {
  await ch.command({ query: seedChunk(off, Math.min(1_000_000, rows - off)), clickhouse_settings: { wait_end_of_query: 1 } });
}
console.log(`seeded ${rows} events in ${((Date.now() - t0) / 1000).toFixed(1)} s`);
await ch.command({ query: `OPTIMIZE TABLE ${db}.decision_rollup FINAL` });

const now = new Date();
const scope = (days: number, extra: Partial<Scope> = {}): Scope => ({
  db, orgId: "perf", from: new Date(now.getTime() - days * 86400_000), to: now, now, ...extra,
});
const run = async (name: string, q: { sql: string; params: Record<string, string | number | string[]> }) => {
  const times: number[] = [];
  let n = 0;
  for (let i = 0; i < 3; i++) {
    t0 = Date.now();
    const rs = await ch.query({
      query: q.sql, query_params: q.params, format: "JSONEachRow", clickhouse_settings: { output_format_json_quote_64bit_integers: 0 },
    });
    n = (await rs.json()).length;
    times.push(Date.now() - t0);
  }
  console.log(`${name.padEnd(46)} ${String(n).padStart(4)} rows  ${times.map((x) => `${x} ms`).join(" / ")}`);
};
for (const days of [1, 7, 30]) {
  await run(`overview ${days} d (${days > 2 ? "rollup" : "raw"})`, overviewQuery(scope(days)));
  await run(`unresolved ${days} d`, unresolvedQuery(scope(days)));
  await run(`timeseries ${days} d`, timeseriesQuery(scope(days), days > 2 ? "day" : "hour"));
  await run(`breakdown country ${days} d`, breakdownQuery(scope(days), "country"));
}
await run("overview 30 d forced raw", overviewQuery(scope(30, { path: "raw" })));
{
  const q = decisionsQuery({ db, orgId: "perf" }, { limit: 50, });
  const times: number[] = [];
  for (let i = 0; i < 3; i++) {
    t0 = Date.now();
    const rs = await ch.query({ query: q.sql, query_params: q.params, format: "JSONEachRow" });
    const page = await rs.json<{ ts_s: string; request_id: string }[]>() as unknown as { ts_s: string; request_id: string }[];
    const sq = phaseEventsQuery({ db, orgId: "perf" }, page.map((r) => r.request_id), (page[page.length - 1] as { ts_s: string }).ts_s, (page[0] as { ts_s: string }).ts_s);
    await (await ch.query({ query: sq.sql, query_params: sq.params, format: "JSONEachRow" })).json();
    times.push(Date.now() - t0);
  }
  console.log(`${"decisions page (50 + sensor lookup, 30 d)".padEnd(46)}   51 rows  ${times.map((x) => `${x} ms`).join(" / ")}`);
}
// M3: conversions of 1 % of the requests (+ a beacon event for 0.5 %), then the M3 queries
await ch.command({
  query: `INSERT INTO ${db}.conversions SELECT toString(generateUUIDv4()), now64(3) - toIntervalSecond(intHash64(n) % 86400), 'perf', concat('L', toString(n % 5)), toString(n), 'c', toFloat64(n % 100), 'CHF', 'postback' FROM (SELECT number AS n FROM numbers(0, ${Math.floor(rows / 100)})) SETTINGS max_insert_threads = 4`,
});
await ch.command({
  query: `INSERT INTO ${db}.decision_events (event_id, event_type, ts, request_id, org_id, link_id, action, outcome, is_human, phase, risk) SELECT generateUUIDv4(), 'behavior', now64(9) - toIntervalSecond(intHash64(n) % 86400), toString(n), 'perf', concat('L', toString(n % 5)), 'ALLOW', 'destination', true, 'beacon', toFloat32(n % 100) FROM (SELECT number AS n FROM numbers(0, ${Math.floor(rows / 200)}))`,
});
for (const days of [1, 7, 30]) {
  await run(`click quality ${days} d`, clickQualityQuery(scope(days)));
  await run(`conversions by verdict ${days} d`, conversionsByVerdictQuery(scope(days)));
}
await run("bot conversions list 30 d", botConversionsQuery(scope(30), 100));
for (const days of [1, 7, 30]) {
  await run(`signals ${days} d (${days > 2 ? "rollup" : "raw"})`, signalsQuery(scope(days)));
  await run(`signal totals ${days} d`, finalsQuery(scope(days)));
}
await run("signals 30 d forced raw (ARRAY JOIN)", signalsQuery(scope(30, { path: "raw" })));
const q = signalsQuery(scope(30, { path: "raw" }));
const ex = await ch.query({ query: `EXPLAIN indexes = 1 ${q.sql}`, query_params: q.params, format: "TabSeparated" });
console.log(`--- EXPLAIN indexes=1 (signals 30 d, forced raw)\n${await ex.text()}`);
if (!values.keep) await ch.command({ query: `DROP DATABASE IF EXISTS ${db}` });
await ch.close();
