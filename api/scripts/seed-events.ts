/**
 * Seed synthetic decision events straight into ClickHouse (and optionally trickle live events to NATS).
 *
 *   npm run seed -w api -- --org org_1 --links l1,l2 [--days 30] [--per-day 10000] [--seed 1] [--db antibot] [--live] [--rate 20]
 */
import { parseArgs } from "node:util";
import { createClickHouse } from "../src/clients/clickhouse.js";
import { connectNats } from "../src/clients/nats.js";
import { loadConfig } from "../src/config.js";
import { eventToRow, type EventRow } from "../src/clickhouse/event.js";
import { ensureDatabase, runMigrations } from "../src/clickhouse/migrate.js";
import { diurnalTimestamp, generateEvent, makeRng } from "../src/clickhouse/synthetic.js";

const { values } = parseArgs({
  options: {
    org: { type: "string" },
    links: { type: "string" },
    days: { type: "string", default: "30" },
    "per-day": { type: "string", default: "10000" },
    seed: { type: "string", default: "1" },
    db: { type: "string" },
    live: { type: "boolean", default: false },
    rate: { type: "string", default: "20" },
  },
});

if (!values.org || !values.links) {
  console.error("usage: seed-events --org <orgId> --links <id,id,...> [--days 30] [--per-day 10000] [--seed 1] [--db name] [--live] [--rate eps]");
  process.exit(2);
}

const cfg = loadConfig();
const db = values.db ?? cfg.AB_CLICKHOUSE_DB;
const opts = { orgId: values.org, linkIds: values.links.split(",").filter(Boolean) };
const days = Number(values.days);
const perDay = Number(values["per-day"]);
const rng = makeRng(Number(values.seed));
await ensureDatabase({ url: cfg.AB_CLICKHOUSE_URL, username: cfg.AB_CLICKHOUSE_USER, password: cfg.AB_CLICKHOUSE_PASSWORD }, db);
const ch = createClickHouse({
  url: cfg.AB_CLICKHOUSE_URL, database: db, username: cfg.AB_CLICKHOUSE_USER, password: cfg.AB_CLICKHOUSE_PASSWORD,
});

await runMigrations(ch, db);
const today = Math.floor(Date.now() / 86_400_000) * 86_400_000;
const started = Date.now();
let total = 0;
let batch: EventRow[] = [];
const flush = async () => {
  if (!batch.length) return;
  await ch.insert({ table: `${db}.decision_events`, values: batch, format: "JSONEachRow" });
  total += batch.length;
  batch = [];
};
for (let d = days; d >= 1; d--) {
  const dayStart = today - d * 86_400_000;
  for (let i = 0; i < perDay; i++) {
    batch.push(eventToRow(generateEvent(rng, opts, diurnalTimestamp(rng, dayStart))));
    if (batch.length >= 20_000) await flush();
  }
}
await flush();
console.log(`seeded ${total} events into ${db}.decision_events in ${((Date.now() - started) / 1000).toFixed(1)}s`);

if (values.live) {
  const nc = await connectNats(cfg.AB_NATS_URL);
  const eps = Math.max(1, Number(values.rate));
  console.log(`publishing ~${eps} events/s to ${cfg.AB_EVENTS_DECISION_SUBJECT} (Ctrl-C to stop)`);
  const timer = setInterval(() => {
    nc.publish(cfg.AB_EVENTS_DECISION_SUBJECT, JSON.stringify(generateEvent(rng, opts, Date.now())));
  }, 1000 / eps);
  process.on("SIGINT", () => {
    clearInterval(timer);
    void nc.drain().then(() => ch.close()).then(() => process.exit(0));
  });
} else {
  await ch.close();
}
