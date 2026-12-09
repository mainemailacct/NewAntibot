import { randomBytes } from "node:crypto";
import { eq } from "drizzle-orm";
import type { FastifyInstance, LightMyRequestResponse } from "fastify";
import type { Redis } from "ioredis";
import { buildApp, type BuildOptions } from "../src/app.js";
import { createPostgres } from "../src/clients/postgres.js";
import { createRedis } from "../src/clients/redis.js";
import { loadConfig } from "../src/config.js";
import type { Db } from "../src/db/index.js";
import { memberships } from "../src/db/schema.js";
import type { TxtResolver } from "../src/lib/ctx.js";
import { TEST_DB_URL, TEST_REDIS_URL } from "./global-setup.js";

export const ORIGIN = "http://localhost:3000";
const up = async () => true;

export interface TestEnv {
  app: FastifyInstance;
  db: Db;
  redis: Redis;
  txt: { records: Record<string, string[]> };
  close: () => Promise<void>;
}

/** Build the real app against the per-run Postgres db + Redis DB 7 (AB_ENV=prod so private destinations are rejected). */
export function testConfig(env: Record<string, string> = {}) {
  return loadConfig({
    AB_ENV: "prod",
    AB_DATABASE_URL: TEST_DB_URL,
    AB_REDIS_URL: TEST_REDIS_URL,
    AB_PUBLIC_BASE_URL: "https://short.test",
    AB_DATA_DIR: "./data-test-nonexistent",
    // Tests never reach the network: no HIBP, an unreachable NATS (login events are fire-and-forget) and no alert worker.
    AB_HIBP_ENABLED: "0",
    AB_NATS_URL: "nats://127.0.0.1:1",
    AB_ALERTS_ENABLED: "0",
    ...env,
  });
}

export async function makeEnv(
  env: Record<string, string> = {},
  opts: Partial<BuildOptions> = {},
): Promise<TestEnv> {
  const pg = createPostgres(TEST_DB_URL);
  const redis = createRedis(TEST_REDIS_URL);
  const txt = { records: {} as Record<string, string[]> };
  const txtResolver: TxtResolver = async (name) => txt.records[name] ?? [];
  const app = await buildApp({
    config: testConfig(env),
    probes: { postgres: up, redis: up, clickhouse: up, nats: up },
    db: pg.db,
    redis,
    txtResolver,
    ...opts,
  });
  await app.ready();
  return {
    app,
    db: pg.db,
    redis,
    txt,
    close: async () => {
      await app.close();
      await pg.close();
      await redis.quit();
    },
  };
}

export interface Session {
  cookie: string;
  userId: string;
  orgId: string;
  email: string;
}

export const uniq = (p = "u") => `${p}-${randomBytes(5).toString("hex")}`;

interface CallOpts {
  cookie?: string;
  body?: unknown;
  origin?: string | null;
  headers?: Record<string, string>;
  ip?: string;
  query?: Record<string, string | number>;
}

/** inject() wrapper with a default allowed Origin and JSON body. */
export function call(
  app: FastifyInstance,
  method: "GET" | "POST" | "PATCH" | "DELETE",
  url: string,
  o: CallOpts = {},
): Promise<LightMyRequestResponse> {
  const headers: Record<string, string> = { ...o.headers };
  if (o.cookie) headers.cookie = o.cookie;
  if (o.origin !== null && method !== "GET") headers.origin = o.origin ?? ORIGIN;
  if (o.body !== undefined) headers["content-type"] = "application/json";
  return app.inject({
    method,
    url,
    headers,
    remoteAddress: o.ip,
    query: o.query as Record<string, string> | undefined,
    payload: o.body === undefined ? undefined : JSON.stringify(o.body),
  });
}

export function cookieOf(res: LightMyRequestResponse): string {
  const c = res.cookies.find((x) => x.name === "ab_session");
  if (!c) throw new Error(`no session cookie (status ${res.statusCode}: ${res.body})`);
  return `ab_session=${c.value}`;
}

/** Register a fresh user + org and return its session. */
export async function register(app: FastifyInstance, prefix = "user"): Promise<Session> {
  const email = `${uniq(prefix)}@example.com`;
  const res = await call(app, "POST", "/v1/auth/register", {
    body: { email, password: "correct-horse-battery", name: "Test User", orgName: `Org ${uniq()}` },
    ip: `10.${Math.floor(Math.random() * 250)}.${Math.floor(Math.random() * 250)}.${1 + Math.floor(Math.random() * 250)}`,
  });
  if (res.statusCode !== 201) throw new Error(`register failed: ${res.statusCode} ${res.body}`);
  const me = res.json();
  return { cookie: cookieOf(res), userId: me.user.id, orgId: me.org.id, email };
}

/** Change the session user's role in its org (roles are re-read on every request). */
export async function setRole(db: Db, s: Session, role: "owner" | "admin" | "member" | "viewer"): Promise<void> {
  await db.update(memberships).set({ role }).where(eq(memberships.userId, s.userId));
}
