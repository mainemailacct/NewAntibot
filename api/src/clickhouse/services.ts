import type { ClickHouseClient } from "@clickhouse/client";
import type { FastifyInstance } from "fastify";
import type { Redis } from "ioredis";
import type { NatsConnection } from "nats";
import { createClickHouse } from "../clients/clickhouse.js";
import { connectNats } from "../clients/nats.js";
import { createRedis } from "../clients/redis.js";
import type { Config } from "../config.js";

/** Backing services used by the analytics / stream / privacy modules. */
export interface Services {
  ch: ClickHouseClient;
  redis: Redis;
  /** Resolves a (shared) NATS connection, connecting lazily. */
  nats: () => Promise<NatsConnection>;
}

interface Entry {
  services: Services;
  owned: boolean;
  refs: number;
  close: () => Promise<void>;
}

// Keyed by the Config object, which buildApp shares with every module.
const entries = new WeakMap<Config, Entry>();

/**
 * Inject services for a config object (tests). Must be called before `buildApp({ config })`.
 * Injected services are never closed by the app.
 */
export function registerServices(config: Config, services: Services): void {
  entries.set(config, { services, owned: false, refs: 0, close: async () => undefined });
}

function create(config: Config): Entry {
  const ch = createClickHouse({
    url: config.AB_CLICKHOUSE_URL,
    database: config.AB_CLICKHOUSE_DB,
    username: config.AB_CLICKHOUSE_USER,
    password: config.AB_CLICKHOUSE_PASSWORD,
  });
  const redis = createRedis(config.AB_REDIS_URL);
  let nc: Promise<NatsConnection> | undefined;
  const services: Services = {
    ch,
    redis,
    nats: () => {
      nc ??= connectNats(config.AB_NATS_URL).catch((err: unknown) => {
        nc = undefined;
        throw err;
      });
      return nc;
    },
  };
  return {
    services,
    owned: true,
    refs: 0,
    close: async () => {
      const conn = nc ? await nc.catch(() => undefined) : undefined;
      await Promise.allSettled([ch.close(), redis.quit(), conn?.close()]);
    },
  };
}

/**
 * Acquire the services for this app (created lazily from config unless injected) and release
 * them when the app closes. Real connections are only opened when a route first uses them.
 */
export function useServices(app: FastifyInstance): Services {
  const config = app.config;
  let entry = entries.get(config);
  if (!entry) {
    entry = create(config);
    entries.set(config, entry);
  }
  const e = entry;
  e.refs++;
  app.addHook("onClose", async () => {
    e.refs--;
    if (e.refs <= 0 && e.owned) {
      entries.delete(config);
      await e.close();
    }
  });
  return e.services;
}
