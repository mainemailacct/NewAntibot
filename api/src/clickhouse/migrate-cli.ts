import { createClickHouse } from "../clients/clickhouse.js";
import { loadConfig } from "../config.js";
import { ensureDatabase, runMigrations } from "./migrate.js";

/**
 * One-shot ClickHouse migration (`docker-entrypoint.sh ch-migrate`): scripts/bootstrap.sh runs it with the new image while the ingest
 * worker is stopped, so the rollup backfill cannot miss events; the runtime runners (API, ingest) then find the views and skip it.
 */
async function main(): Promise<void> {
  const cfg = loadConfig();
  await ensureDatabase({ url: cfg.AB_CLICKHOUSE_URL, username: cfg.AB_CLICKHOUSE_USER, password: cfg.AB_CLICKHOUSE_PASSWORD }, cfg.AB_CLICKHOUSE_DB);
  const ch = createClickHouse({ url: cfg.AB_CLICKHOUSE_URL, database: cfg.AB_CLICKHOUSE_DB, username: cfg.AB_CLICKHOUSE_USER, password: cfg.AB_CLICKHOUSE_PASSWORD });
  try {
    const n = await runMigrations(ch, cfg.AB_CLICKHOUSE_DB);
    console.log(JSON.stringify({ level: "info", worker: "ch-migrate", msg: "clickhouse migrations applied", statements: n, db: cfg.AB_CLICKHOUSE_DB }));
  } finally {
    await ch.close();
  }
}

main().catch((err: unknown) => {
  console.error(JSON.stringify({ level: "error", worker: "ch-migrate", msg: "fatal", err: String(err) }));
  process.exit(1);
});
