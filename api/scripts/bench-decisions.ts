/**
 * Time the decision-log page (request-phase page query + its phase-events lookup) over the last 30 days.
 * `--legacy` times the M2 single-query form (`decisionsQuery` over the whole range) instead of the windowed `decisionPage`.
 *
 *   AB_CLICKHOUSE_DB=ab_t055_perf npx tsx scripts/bench-decisions.ts --org <orgId> [--link <linkId>] [--runs 7] [--migrate]
 *
 * `--migrate` first applies the migrations to the database (so the 006 projection is created and materialized). Prints the
 * `explain indexes`-independent wall times (min / median / max in ms) for the first page, a deep page (cursor 15 days back) and
 * a one-link page; the target is a median below 300 ms.
 */
import { createClient } from "@clickhouse/client";
import { parseArgs } from "node:util";
import { runMigrations } from "../src/clickhouse/migrate.js";
import { decisionPage } from "../src/clickhouse/decision-log.js";
import { decisionsQuery, phaseEventsQuery, type Query } from "../src/clickhouse/queries.js";
import { loadConfig } from "../src/config.js";

const { values } = parseArgs({ options: { org: { type: "string" }, link: { type: "string" }, runs: { type: "string", default: "7" }, legacy: { type: "boolean", default: false }, migrate: { type: "boolean", default: false } } });
if (!values.org) throw new Error("--org required");
const cfg = loadConfig();
const db = cfg.AB_CLICKHOUSE_DB;
if (!/^ab_t0\d\d_/.test(db)) throw new Error(`refusing to benchmark database ${db} (only ab_t0xx_* test databases)`);
const ch = createClient({ url: cfg.AB_CLICKHOUSE_URL, database: db, username: cfg.AB_CLICKHOUSE_USER, password: cfg.AB_CLICKHOUSE_PASSWORD, request_timeout: 300_000 });
if (values.migrate) {
  const t = Date.now();
  await runMigrations(ch, db);
  console.log(`migrations applied in ${Date.now() - t} ms`);
}
const rows = async <T>(q: Query): Promise<T[]> => (await (await ch.query({ query: q.sql, query_params: q.params, format: "JSONEachRow" })).json<T>());
const now = new Date();
const base = { db, orgId: values.org, now } as const;
const runs = Number(values.runs);

async function page(label: string, link: string | undefined, cursor?: { ts: string; id: string }): Promise<void> {
  const scope = { ...base, ...(link ? { linkId: link } : {}) };
  const times: number[] = [];
  let n = 0;
  for (let i = 0; i < runs; i++) {
    const t = performance.now();
    const filter = { limit: 50, ...(cursor ? { cursor } : {}) };
    const data = (values.legacy
      ? await rows<{ request_id: string; ts_s: string }>(decisionsQuery(scope, filter))
      : await decisionPage((q) => rows<Record<string, unknown>>(q), scope, filter)) as { request_id: string; ts_s: string }[];
    if (data.length) {
      const ids = data.map((r) => r.request_id);
      const stamps = data.map((r) => r.ts_s).sort();
      await rows(phaseEventsQuery(scope, ids, stamps[0] as string, stamps[stamps.length - 1] as string));
    }
    times.push(performance.now() - t);
    n = data.length;
  }
  times.sort((a, b) => a - b);
  console.log(`${label.padEnd(22)} rows=${n} min=${times[0]?.toFixed(0)} median=${times[Math.floor(times.length / 2)]?.toFixed(0)} max=${times[times.length - 1]?.toFixed(0)} ms`);
}

const total = (await rows<{ n: string }>({ sql: `SELECT count() AS n FROM ${db}.decision_events`, params: {} }))[0]?.n;
console.log(`db=${db} rows=${total}`);
await page("first page, 30 d", undefined);
const mid = new Date(now.getTime() - 15 * 86_400_000).toISOString().replace("T", " ").replace("Z", "");
await page("deep page (-15 d)", undefined, { ts: `${mid}000000`, id: "ffffffff-ffff-4fff-8fff-ffffffffffff" });
if (values.link) await page("one link", values.link);
await ch.close();
