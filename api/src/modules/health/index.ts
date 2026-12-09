import type { FastifyPluginAsync } from "fastify";

type DepName = "postgres" | "redis" | "clickhouse" | "nats";

/** GET /v1/healthz -> {status, deps:{postgres,redis,clickhouse,nats}}. Always 200; `status` is "degraded" if any dep is down. */
const health: FastifyPluginAsync = async (app) => {
  app.get("/healthz", async () => {
    const names: DepName[] = ["postgres", "redis", "clickhouse", "nats"];
    const results = await Promise.all(
      names.map(async (n) => {
        const timeout = new Promise<boolean>((r) => setTimeout(() => r(false), 3000).unref());
        return (await Promise.race([app.probes[n]().catch(() => false), timeout])) ? "ok" : "down";
      }),
    );
    const deps = Object.fromEntries(names.map((n, i) => [n, results[i]])) as Record<
      DepName,
      "ok" | "down"
    >;
    return { status: results.every((r) => r === "ok") ? "ok" : "degraded", deps };
  });
};

export default health;
