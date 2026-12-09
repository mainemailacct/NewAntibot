import autoload from "@fastify/autoload";
import helmet from "@fastify/helmet";
import sensible from "@fastify/sensible";
import Fastify, {
  type FastifyError,
  type FastifyInstance,
  type FastifyServerOptions,
} from "fastify";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { ZodError } from "zod";
import { createClients, type Probes } from "./clients/index.js";
import { loadConfig, type Config } from "./config.js";
import cookie from "@fastify/cookie";
import rateLimit from "@fastify/rate-limit";
import type { Redis } from "ioredis";
import { createScreener, startUrlhausRefresh, type Screener } from "./lib/screening/index.js";
import { createTxtResolver } from "./lib/dns.js";
import type { TxtResolver } from "./lib/ctx.js";
import { hashIp } from "@antibot/contracts";
import type { Db } from "./db/index.js";
import { ApiError } from "./lib/errors.js";
import auth from "./plugins/auth.js";
import authGuard from "./plugins/auth-guard.js";
import openapiDocs from "./plugins/openapi-docs.js";
import { trustedProxies } from "./config.js";
import { registerApiMetrics } from "./telemetry/metrics.js";
import "./plugins/types.js";

export interface BuildOptions {
  /** Defaults to loadConfig(process.env). */
  config?: Config;
  /** Dependency probes; when omitted real clients are created from config and closed on shutdown. */
  probes?: Probes;
  logger?: FastifyServerOptions["logger"];
  /** Postgres handle; defaults to the one created from config. */
  db?: Db;
  /** Redis client; defaults to the one created from config. */
  redis?: Redis;
  /** Destination screener; defaults to blocklist + URLhaus + optional Safe Browsing. */
  screener?: Screener;
  /** TXT resolver for domain verification; defaults to node:dns. */
  txtResolver?: TxtResolver;
}

const here = dirname(fileURLToPath(import.meta.url));

/** Build the Fastify app (does not listen). */
export async function buildApp(opts: BuildOptions = {}): Promise<FastifyInstance> {
  const config = opts.config ?? loadConfig();
  const app = Fastify({ logger: opts.logger ?? false, trustProxy: trustedProxies(config) });

  let probes = opts.probes;
  let db = opts.db;
  let redis = opts.redis;
  if (!probes) {
    const clients = createClients(config);
    probes = clients.probes;
    db ??= clients.db;
    redis ??= clients.redis;
    app.addHook("onClose", async () => clients.close());
  }
  const screener =
    opts.screener ?? createScreener(config, (err) => app.log.warn({ err }, "screening provider error"));
  app.decorate("ctx", {
    config,
    // Absent only in dependency-free unit tests (probes-only); real routes always get both.
    db: db as Db,
    redis: redis as Redis,
    screener,
    txtResolver: opts.txtResolver ?? createTxtResolver(),
  });
  if (config.AB_URLHAUS_FEED && !opts.screener) {
    const stop = startUrlhausRefresh(config.AB_DATA_DIR, (err) => app.log.warn({ err }, "urlhaus refresh failed"));
    app.addHook("onClose", async () => stop());
  }
  app.decorate("config", config);
  app.decorate("probes", probes);

  app.decorate("metricsRegistry", registerApiMetrics(app).registry);
  await app.register(helmet);
  await app.register(sensible);

  app.setErrorHandler((err: FastifyError | ZodError, request, reply) => {
    if (err instanceof ZodError) {
      return reply.code(400).send({
        error: { code: "bad_request", message: "Invalid request", details: { issues: err.issues } },
      });
    }
    const status = err.statusCode && err.statusCode >= 400 ? err.statusCode : 500;
    if (status >= 500) request.log.error({ err }, "unhandled error");
    return reply.code(status).send({
      error: {
        code: status >= 500 ? "internal_error" : (err.code ?? "error").toLowerCase(),
        message: status >= 500 ? "Internal server error" : err.message,
        details: err instanceof ApiError ? err.details : {},
      },
    });
  });
  app.setNotFoundHandler((_req, reply) =>
    reply.code(404).send({ error: { code: "not_found", message: "Not found", details: {} } }),
  );

  await app.register(cookie, { secret: config.AB_SESSION_SECRET });
  if (redis) {
    await app.register(rateLimit, {
      global: false,
      redis,
      nameSpace: "ab:rl:",
      keyGenerator: (req) => hashIp(config.AB_IP_HASH_KEY, req.ip),
      errorResponseBuilder: (_req, ctx) =>
        new ApiError(429, "rate_limited", "Too many requests", { retryAfterMs: ctx.ttl }),
    });
  }
  await app.register(authGuard);
  await app.register(auth);
  await app.register(openapiDocs);

  await app.register(autoload, {
    dir: join(here, "modules"),
    options: { prefix: "/v1" },
    dirNameRoutePrefix: false,
    forceESM: true,
  });

  return app;
}
