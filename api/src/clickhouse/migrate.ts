import { createClient } from "@clickhouse/client";
import type { ClickHouseClient } from "@clickhouse/client";
import { readdir, readFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));

/** Database names are interpolated into DDL, so they must be plain identifiers. */
export function assertIdentifier(name: string): string {
  if (!/^[A-Za-z_][A-Za-z0-9_]{0,62}$/.test(name)) throw new Error(`invalid ClickHouse identifier: ${name}`);
  return name;
}

/** Read `migrations/*.sql` (sorted) with `{{db}}` substituted and split into single statements. */
export async function loadMigrations(db: string, dir = join(here, "migrations")): Promise<string[]> {
  assertIdentifier(db);
  const files = (await readdir(dir)).filter((f) => f.endsWith(".sql")).sort();
  const out: string[] = [];
  for (const f of files) {
    const sql = (await readFile(join(dir, f), "utf8")).replaceAll("{{db}}", db).replace(/^\s*--.*$/gm, "");
    for (const stmt of sql.split(/;\s*(?:\r?\n|$)/)) {
      const s = stmt.trim();
      if (s) out.push(s);
    }
  }
  return out;
}

/** Timing of the cross-process lock around the rollup3 backfill (overridable in tests). */
export interface LockOptions {
  /** A runner waits at most this long for another runner's backfill to finish (default 15 min), then fails with a clear error. */
  waitMs?: number;
  /** A lock older than this is considered abandoned by a crashed holder and is taken over (default 30 min). */
  staleMs?: number;
  pollMs?: number;
}

const LOCK_TABLE = "_migration_lock_rollup3";
/** (backfill, view name) pairs of migrations/guarded/005_rollup3_views.sql, in file order. */
const GUARDED_VIEWS = ["decision_rollup3_mv", "decision_signal_rollup3_mv"] as const;
const GUARDED_TABLES = ["decision_rollup3", "decision_signal_rollup3"] as const;

async function scalar(ch: ClickHouseClient, query: string): Promise<number> {
  const rs = await ch.query({ query, format: "JSONEachRow", clickhouse_settings: { output_format_json_quote_64bit_integers: 0 } });
  const [row] = await rs.json<{ n: number }>();
  return Number(row?.n ?? 0);
}

async function viewsPresent(ch: ClickHouseClient, db: string): Promise<boolean> {
  const names = GUARDED_VIEWS.map((v) => `'${v}'`).join(",");
  return (await scalar(ch, `SELECT count() AS n FROM system.tables WHERE database = '${db}' AND name IN (${names})`)) === GUARDED_VIEWS.length;
}

const isExists = (err: unknown): boolean => Number((err as { code?: string }).code) === 57 || /already exists/i.test(String((err as Error).message));
const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));

/**
 * Backfill the rollup3 tables and create their views exactly once, even when several runners (API, ingest, a one-shot migrate step)
 * start together. The lock is a ClickHouse table created **without** IF NOT EXISTS: only the runner whose CREATE succeeds backfills,
 * the others poll until both views exist (error after `waitMs`). The holder re-checks for the views after taking the lock, and truncates
 * the rollup tables before backfilling (the views do not exist yet, so they only hold a previous crashed attempt's partial rows).
 * A lock older than `staleMs` (crashed holder; `metadata_modification_time` of the lock table) is renamed away and retaken; two runners
 * stealing at the same instant is resolved by the same CREATE race. Rows inserted into `decision_events` between the backfill and the
 * view creation are not in the rollup: stop the ingest worker while this first run happens (scripts/bootstrap.sh does).
 */
export async function ensureRollupViews(ch: ClickHouseClient, db: string, opts: LockOptions = {}): Promise<"done" | "backfilled" | "waited"> {
  assertIdentifier(db);
  if (await viewsPresent(ch, db)) return "done";
  const waitMs = opts.waitMs ?? 15 * 60_000;
  const staleMs = opts.staleMs ?? 30 * 60_000;
  const pollMs = opts.pollMs ?? 500;
  const started = Date.now();
  const sqlFile = (await readFile(join(here, "migrations", "guarded", "005_rollup3_views.sql"), "utf8")).replaceAll("{{db}}", db).replace(/^\s*--.*$/gm, "");
  const stmts = sqlFile.split(/;\s*(?:\r?\n|$)/).map((x) => x.trim()).filter(Boolean);
  if (stmts.length !== 4) throw new Error(`guarded migration 005_rollup3_views.sql: expected 4 statements, found ${stmts.length}`);
  let waited = false;
  for (;;) {
    try {
      await ch.command({ query: `CREATE TABLE ${db}.${LOCK_TABLE} (holder String) ENGINE = Log` });
    } catch (err) {
      if (!isExists(err)) throw err;
      waited = true;
      if (await viewsPresent(ch, db)) return "waited";
      const ageMs = await scalar(ch, `SELECT (now() - metadata_modification_time) * 1000 AS n FROM system.tables WHERE database = '${db}' AND name = '${LOCK_TABLE}'`);
      if (ageMs > staleMs) {
        // abandoned by a crashed holder: move it away atomically (a concurrent stealer's RENAME simply fails) and retry the CREATE race
        const gone = `${db}._migration_lock_stale_${Date.now()}_${Math.floor(Math.random() * 1e6)}`;
        const moved = await ch.command({ query: `RENAME TABLE ${db}.${LOCK_TABLE} TO ${gone}` }).then(() => true, () => false);
        if (moved) await ch.command({ query: `DROP TABLE IF EXISTS ${gone}` }).catch(() => undefined);
        continue;
      }
      if (Date.now() - started > waitMs) {
        throw new Error(`ClickHouse migration lock ${db}.${LOCK_TABLE} is held by another runner (waited ${Math.round((Date.now() - started) / 1000)} s); if no runner is active, drop that table and retry`);
      }
      await sleep(pollMs);
      continue;
    }
    // lock held
    let worked = false;
    try {
      if (!(await viewsPresent(ch, db))) {
        for (let i = 0; i < GUARDED_VIEWS.length; i++) {
          const present = await scalar(ch, `SELECT count() AS n FROM system.tables WHERE database = '${db}' AND name = '${GUARDED_VIEWS[i]}'`);
          if (present > 0) continue;
          worked = true;
          await ch.command({ query: `TRUNCATE TABLE ${db}.${GUARDED_TABLES[i]}` });
          await ch.command({ query: stmts[2 * i] as string });
          await ch.command({ query: stmts[2 * i + 1] as string });
        }
      }
    } finally {
      await ch.command({ query: `DROP TABLE IF EXISTS ${db}.${LOCK_TABLE}` }).catch(() => undefined);
    }
    return worked ? "backfilled" : waited ? "waited" : "done";
  }
}

/**
 * Materialize the decision-log projection `p_log` (migration 006) on parts written before it existed (T-055). Idempotent: nothing happens
 * while every active part already has it, or while a MATERIALIZE mutation for it is still running. The mutation runs in the background
 * (`wait` blocks until it is done, for tests and the benchmark); queries keep working on the raw table meanwhile.
 */
export async function ensureLogProjection(ch: ClickHouseClient, db: string, opts: { wait?: boolean } = {}): Promise<"present" | "materializing"> {
  assertIdentifier(db);
  const missing = await scalar(
    ch,
    `SELECT count() AS n FROM system.parts WHERE database = '${db}' AND table = 'decision_events' AND active AND rows > 0 AND name NOT IN ` +
      `(SELECT parent_name FROM system.projection_parts WHERE database = '${db}' AND table = 'decision_events' AND name = 'p_log' AND active)`,
  );
  if (missing === 0) return "present";
  const running = await scalar(ch, `SELECT count() AS n FROM system.mutations WHERE database = '${db}' AND table = 'decision_events' AND NOT is_done AND command LIKE '%MATERIALIZE PROJECTION p_log%'`);
  if (running === 0) {
    await ch.command({ query: `ALTER TABLE ${db}.decision_events MATERIALIZE PROJECTION p_log` });
  }
  if (opts.wait) {
    const pending = `SELECT count() AS n FROM system.mutations WHERE database = '${db}' AND table = 'decision_events' AND NOT is_done AND command LIKE '%MATERIALIZE PROJECTION p_log%'`;
    while ((await scalar(ch, pending)) > 0) await sleep(500);
    return "present";
  }
  return "materializing";
}

/** Apply all migrations idempotently (every statement is idempotent: IF NOT EXISTS, guarded backfill) and the lock-guarded rollup step. */
export async function runMigrations(ch: ClickHouseClient, db: string, lock?: LockOptions): Promise<number> {
  await ch.command({ query: `CREATE DATABASE IF NOT EXISTS ${assertIdentifier(db)}` });
  const stmts = await loadMigrations(db);
  for (const query of stmts) await ch.command({ query });
  await ensureRollupViews(ch, db, lock);
  await ensureLogProjection(ch, db);
  return stmts.length;
}

/** Create the database using a client that has no default database (a client bound to a missing DB is rejected). */
export async function ensureDatabase(opts: { url: string; username: string; password: string }, db: string): Promise<void> {
  const boot = createClient({ url: opts.url, username: opts.username, password: opts.password });
  try {
    await boot.command({ query: `CREATE DATABASE IF NOT EXISTS ${assertIdentifier(db)}` });
  } finally {
    await boot.close();
  }
}
