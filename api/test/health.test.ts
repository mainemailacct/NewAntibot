import { afterEach, describe, expect, it } from "vitest";
import type { FastifyInstance } from "fastify";
import { buildApp } from "../src/app.js";
import { loadConfig } from "../src/config.js";
import type { Probes } from "../src/clients/index.js";

const up = async () => true;
const probes = (over: Partial<Probes> = {}): Probes => ({
  postgres: up,
  redis: up,
  clickhouse: up,
  nats: up,
  ...over,
});

let app: FastifyInstance | undefined;
afterEach(async () => {
  await app?.close();
  app = undefined;
});

describe("GET /v1/healthz", () => {
  it("reports all deps ok", async () => {
    app = await buildApp({ config: loadConfig({}), probes: probes() });
    const res = await app.inject({ method: "GET", url: "/v1/healthz" });
    expect(res.statusCode).toBe(200);
    expect(res.json()).toEqual({
      status: "ok",
      deps: { postgres: "ok", redis: "ok", clickhouse: "ok", nats: "ok" },
    });
  });

  it("reports degraded when a dep is down", async () => {
    app = await buildApp({
      config: loadConfig({}),
      probes: probes({
        redis: async () => {
          throw new Error("x");
        },
      }),
    });
    const res = await app.inject({ method: "GET", url: "/v1/healthz" });
    expect(res.statusCode).toBe(200);
    expect(res.json()).toMatchObject({
      status: "degraded",
      deps: { redis: "down", postgres: "ok" },
    });
  });
});

describe("error format and auth", () => {
  it("returns the standard 404 error body", async () => {
    app = await buildApp({ config: loadConfig({}), probes: probes() });
    const res = await app.inject({ method: "GET", url: "/v1/nope" });
    expect(res.statusCode).toBe(404);
    expect(res.json().error.code).toBe("not_found");
  });

  it("authenticate returns 401 when the stub is off", async () => {
    app = await buildApp({ config: loadConfig({}), probes: probes() });
    app.get("/t", { preHandler: app.authenticate }, async (req) => req.auth);
    const res = await app.inject({
      method: "GET",
      url: "/t",
      headers: { "x-ab-dev-user": "u", "x-ab-dev-org": "o" },
    });
    expect(res.statusCode).toBe(401);
    expect(res.json().error.code).toBe("unauthorized");
  });

  it("authenticate accepts dev headers when the stub is on", async () => {
    app = await buildApp({
      config: loadConfig({ AB_ENV: "dev", AB_AUTH_STUB: "1" }),
      probes: probes(),
    });
    app.get("/t", { preHandler: app.authenticate }, async (req) => req.auth);
    const ok = await app.inject({
      method: "GET",
      url: "/t",
      headers: { "x-ab-dev-user": "u1", "x-ab-dev-org": "o1" },
    });
    expect(ok.json()).toEqual({ userId: "u1", orgId: "o1", role: "owner" });
    const no = await app.inject({ method: "GET", url: "/t" });
    expect(no.statusCode).toBe(401);
  });

  it("refuses the auth stub in prod", () => {
    expect(() => loadConfig({ AB_ENV: "prod", AB_AUTH_STUB: "1" })).toThrow(/AB_AUTH_STUB/);
  });
});
