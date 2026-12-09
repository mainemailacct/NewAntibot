import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { makeEnv, type TestEnv } from "./helpers.js";
import { operations } from "./openapi.js";

let t: TestEnv;
beforeAll(async () => {
  t = await makeEnv();
});
afterAll(async () => {
  await t.close();
});

describe("OpenAPI contract coverage", () => {
  const ops = operations(["health", "auth", "links", "domains", "whitelist", "abuse", "audit", "analytics", "signals", "detection", "totp", "org", "apikeys", "admin", "conversions", "models", "credential-abuse", "alerts"]);

  it("has operations to check", () => {
    expect(ops.length).toBeGreaterThanOrEqual(27);
  });

  it.each(ops.map((o) => [o.operationId, o] as const))("%s is implemented", (_id, o) => {
    const url = `/v1${o.path.replace(/\{([^}]+)\}/g, ":$1")}`;
    expect(t.app.hasRoute({ method: o.method.toUpperCase() as "GET", url }), `${o.method} ${url}`).toBe(true);
  });

  it("serves the contract and the docs UI", async () => {
    const y = await t.app.inject({ method: "GET", url: "/v1/openapi.yaml" });
    expect(y.statusCode).toBe(200);
    expect(y.body).toMatch(/^openapi: 3\.1\.0/);
    const d = await t.app.inject({ method: "GET", url: "/docs" });
    expect(d.statusCode).toBe(200);
    expect(d.headers["content-type"]).toMatch(/text\/html/);
  });
});
