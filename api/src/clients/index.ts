import type { Redis } from "ioredis";
import type { NatsConnection } from "nats";
import type { Config } from "../config.js";
import { createClickHouse } from "./clickhouse.js";
import { connectNats } from "./nats.js";
import { createPostgres } from "./postgres.js";
import { createRedis } from "./redis.js";

/** Dependency health probes; each resolves true when the dependency is reachable. */
export interface Probes {
  postgres: () => Promise<boolean>;
  redis: () => Promise<boolean>;
  clickhouse: () => Promise<boolean>;
  nats: () => Promise<boolean>;
}

export interface Clients {
  probes: Probes;
  /** drizzle handle (T-010). */
  db: ReturnType<typeof createPostgres>["db"];
  /** shared ioredis client (T-010). */
  redis: Redis;
  close: () => Promise<void>;
}

const attempt = async (fn: () => Promise<unknown>): Promise<boolean> => {
  try {
    await fn();
    return true;
  } catch {
    return false;
  }
};

/** Create all backing-service clients from config. Connections are established lazily. */
export function createClients(cfg: Config): Clients {
  const pg = createPostgres(cfg.AB_DATABASE_URL);
  const redis = createRedis(cfg.AB_REDIS_URL);
  const ch = createClickHouse({
    url: cfg.AB_CLICKHOUSE_URL,
    database: cfg.AB_CLICKHOUSE_DB,
    username: cfg.AB_CLICKHOUSE_USER,
    password: cfg.AB_CLICKHOUSE_PASSWORD,
  });
  let nc: NatsConnection | undefined;

  return {
    db: pg.db,
    redis,
    probes: {
      postgres: () => attempt(() => pg.sql`select 1`),
      redis: () => attempt(() => redis.ping()),
      clickhouse: () =>
        attempt(async () => {
          const r = await ch.ping();
          if (!r.success) throw r.error;
        }),
      nats: () =>
        attempt(async () => {
          if (!nc || nc.isClosed()) nc = await connectNats(cfg.AB_NATS_URL);
        }),
    },
    close: async () => {
      await Promise.allSettled([pg.close(), redis.quit(), ch.close(), nc?.close()]);
    },
  };
}

export { createClickHouse, connectNats, createPostgres, createRedis };
