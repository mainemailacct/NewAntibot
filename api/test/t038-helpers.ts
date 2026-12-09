import type { ClickHouseClient } from "@clickhouse/client";
import { Redis } from "ioredis";
import type { NatsConnection } from "nats";
import { createRedis } from "../src/clients/redis.js";
import { registerServices } from "../src/clickhouse/services.js";
import { makeEnv, testConfig, type TestEnv } from "./helpers.js";

export interface Published {
  subject: string;
  data: string;
}

/** In-memory stand-in for the NATS connection: records what `jetstream().publish` receives. */
export function fakeNats() {
  const msgs: Published[] = [];
  const nc = {
    jetstream: () => ({
      publish: async (subject: string, data: string | Uint8Array) => {
        msgs.push({ subject, data: typeof data === "string" ? data : Buffer.from(data).toString("utf8") });
        return { seq: msgs.length };
      },
    }),
  } as unknown as NatsConnection;
  return { msgs, nats: async () => nc, events: () => msgs.map((m) => JSON.parse(m.data) as Record<string, unknown>) };
}

/** Poll until `cond` holds (events are published fire-and-forget). */
export async function waitFor(cond: () => boolean | Promise<boolean>, ms = 3000): Promise<void> {
  const end = Date.now() + ms;
  while (Date.now() < end) {
    if (await cond()) return;
    await new Promise((r) => setTimeout(r, 10));
  }
  throw new Error("waitFor timed out");
}

export interface Env2 extends TestEnv {
  nats: ReturnType<typeof fakeNats>;
  logs: string[];
}

/** makeEnv with injected services (fake NATS, optional real ClickHouse) and a captured pino log. */
export async function makeEnvWithServices(env: Record<string, string> = {}, ch?: ClickHouseClient): Promise<Env2> {
  const config = testConfig(env);
  const nats = fakeNats();
  const redis: Redis = createRedis(config.AB_REDIS_URL);
  registerServices(config, { ch: ch ?? ({} as ClickHouseClient), redis, nats: nats.nats });
  const logs: string[] = [];
  const t = await makeEnv(env, { config, logger: {
      level: "trace",
      stream: { write: (s: string) => void logs.push(s) },
      // Same req serializer as src/server.ts: client IPs and query strings are never logged.
      serializers: { req: (r: { method: string; url: string; id: string }) => ({ method: r.method, url: r.url.split("?")[0], reqId: r.id }) },
    } });
  return {
    ...t,
    nats,
    logs,
    close: async () => {
      await t.close();
      await redis.quit().catch(() => undefined);
    },
  };
}
