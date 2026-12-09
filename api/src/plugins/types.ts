import type { Ctx } from "../lib/ctx.js";
import type { Role } from "../types/fastify.js";

declare module "fastify" {
  interface FastifyRequest {
    /** Set when the request was authenticated with an API key (`Authorization: Bearer ab_...`). */
    apiKey?: { id: string; scopes: string[] };
  }
  interface FastifyInstance {
    /** Service-layer dependencies (db, redis, screener, dns). T-010. */
    ctx: Ctx;
    /** Prometheus registry of this app (request durations, process metrics). T-053. */
    metricsRegistry: import("prom-client").Registry;
    /** preHandler factory: 403 unless the actor's role is at least `min`. */
    requireRole: (min: Role) => (request: import("fastify").FastifyRequest) => Promise<void>;
  }
}
export {};
