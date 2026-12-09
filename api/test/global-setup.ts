import { randomBytes } from "node:crypto";
import postgres from "postgres";
import { Redis } from "ioredis";
import { drizzle } from "drizzle-orm/postgres-js";
import { runMigrations } from "../src/db/index.js";

// Per-run database name (inherited by the vitest workers through the environment) so that concurrent runs
// from several worktrees / CI jobs cannot drop each other's database.
process.env.AB_TEST_RUN_ID ??= randomBytes(4).toString("hex");
export const TEST_DB = process.env.AB_TEST_DB ?? `ab_t037_${process.env.AB_TEST_RUN_ID}`;
const ADMIN_URL = process.env.AB_TEST_PG_ADMIN_URL ?? "postgres://antibot:antibot@localhost:5432/postgres";
export const TEST_DB_URL = ADMIN_URL.replace(/\/[^/]*$/, `/${TEST_DB}`);
export const TEST_REDIS_URL = process.env.AB_TEST_REDIS_URL ?? "redis://localhost:6379/7";

/** Create a fresh per-run ab_t037_<id> database, migrate it, and flush Redis DB 7. */
export async function setup(): Promise<void> {
  const admin = postgres(ADMIN_URL, { max: 1, onnotice: () => {} });
  try {
    await admin.unsafe(`DROP DATABASE IF EXISTS ${TEST_DB} WITH (FORCE)`);
    await admin.unsafe(`CREATE DATABASE ${TEST_DB}`);
  } finally {
    await admin.end();
  }
  const sql = postgres(TEST_DB_URL, { max: 1, onnotice: () => {} });
  try {
    await runMigrations(drizzle(sql));
  } finally {
    await sql.end();
  }
  const redis = new Redis(TEST_REDIS_URL);
  await redis.flushdb();
  await redis.quit();
}

/** Drop the test database and flush Redis DB 7. */
export async function teardown(): Promise<void> {
  const admin = postgres(ADMIN_URL, { max: 1, onnotice: () => {} });
  try {
    await admin.unsafe(`DROP DATABASE IF EXISTS ${TEST_DB} WITH (FORCE)`);
  } finally {
    await admin.end();
  }
  const redis = new Redis(TEST_REDIS_URL);
  await redis.flushdb();
  await redis.quit();
}
