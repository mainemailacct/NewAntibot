import { createServer, type Server } from "node:http";
import type { FastifyInstance } from "fastify";
import { collectDefaultMetrics, Histogram, Registry } from "prom-client";

/** API Prometheus instruments (architecture 17.4). One registry per app instance. */
export interface ApiMetrics {
  registry: Registry;
}

declare module "fastify" {
  interface FastifyRequest {
    /** monotonic start (ns) set by the metrics hook */
    abStart?: bigint;
  }
}

/**
 * Registers the request-duration hooks: `ab_api_request_duration_seconds{method,route,status}`.
 * `route` is the matched route template (never the raw URL, so cardinality is bounded by the route table);
 * unmatched requests (404 probes) fold into "unmatched".
 */
export function registerApiMetrics(app: FastifyInstance, registry = new Registry()): ApiMetrics {
  collectDefaultMetrics({ register: registry, prefix: "ab_api_" });
  const duration = new Histogram({
    name: "ab_api_request_duration_seconds",
    help: "API request duration by method, matched route template and status class.",
    labelNames: ["method", "route", "status"],
    buckets: [0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5],
    registers: [registry],
  });
  app.addHook("onRequest", async (req) => {
    req.abStart = process.hrtime.bigint();
  });
  app.addHook("onResponse", async (req, reply) => {
    if (req.abStart === undefined) return;
    const route = req.routeOptions?.url ?? "unmatched";
    const status = `${Math.floor(reply.statusCode / 100)}xx`;
    duration.labels(req.method, route, status).observe(Number(process.hrtime.bigint() - req.abStart) / 1e9);
  });
  return { registry };
}

/** Parses `host:port` / `:port`. */
export function parseAddr(addr: string): { host: string | undefined; port: number } {
  const i = addr.lastIndexOf(":");
  const host = addr.slice(0, i);
  return { host: host || undefined, port: Number(addr.slice(i + 1)) };
}

/**
 * Serves `/metrics` for registry on its own (private) listener, never on the public API port.
 * Resolves to the server (port 0 picks an ephemeral port).
 */
export async function startMetricsServer(addr: string, registry: Registry): Promise<Server> {
  const { host, port } = parseAddr(addr);
  const server = createServer((req, res) => {
    if (req.method !== "GET" || req.url?.split("?")[0] !== "/metrics") {
      res.writeHead(404).end();
      return;
    }
    registry.metrics().then(
      (body) => res.writeHead(200, { "content-type": registry.contentType }).end(body),
      () => res.writeHead(500).end(),
    );
  });
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(port, host, resolve);
  });
  return server;
}
