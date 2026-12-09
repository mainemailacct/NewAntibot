import { Redis } from "ioredis";

/** Create a Redis client that connects on first use. */
export function createRedis(url: string): Redis {
  return new Redis(url, { lazyConnect: true, maxRetriesPerRequest: 2, enableOfflineQueue: true });
}
