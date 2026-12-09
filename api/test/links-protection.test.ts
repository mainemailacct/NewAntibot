import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { Ajv2020 } from "ajv/dist/2020.js";
import _addFormats from "ajv-formats";
const addFormats = _addFormats as unknown as typeof _addFormats.default;
import { eq } from "drizzle-orm";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { auditLog } from "../src/db/schema.js";
import { call, makeEnv, register, type Session, type TestEnv } from "./helpers.js";
import { checkResponse } from "./openapi.js";

const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, "..", "..", "contracts");
const ajv = new Ajv2020({ strict: false, allErrors: true });
addFormats(ajv);
const validateConfig = ajv.compile(JSON.parse(readFileSync(join(root, "schemas", "link-config.schema.json"), "utf8")));
const catalog = JSON.parse(readFileSync(join(root, "signal-catalog.json"), "utf8")) as { id: string }[];

let t: TestEnv;
let s: Session;
beforeAll(async () => {
  t = await makeEnv();
  s = await register(t.app);
});
afterAll(async () => {
  await t.close();
});

const create = (body: Record<string, unknown>) => call(t.app, "POST", "/v1/links", { cookie: s.cookie, body });
const cfgOf = async (slug: string) => JSON.parse((await t.redis.get(`ab:link:_default:${slug}`)) ?? "null");

describe("GET /signals", () => {
  it("serves the catalogue sorted by ID with an ETag and 304 on revalidation", async () => {
    const res = await call(t.app, "GET", "/v1/signals", { cookie: s.cookie });
    expect(res.statusCode).toBe(200);
    const body = res.json() as { id: string }[];
    expect(body).toHaveLength(catalog.length);
    expect(body.map((d) => d.id)).toEqual([...catalog.map((d) => d.id)].sort());
    expect(body[0]).toHaveProperty("defaultWeight");
    const etag = res.headers.etag as string;
    expect(etag).toMatch(/^"[0-9a-f]{32}"$/);
    const again = await call(t.app, "GET", "/v1/signals", { cookie: s.cookie, headers: { "if-none-match": etag } });
    expect(again.statusCode).toBe(304);
    expect((await call(t.app, "GET", "/v1/signals")).statusCode).toBe(401);
  });
});

describe("link protection.sensor / protection.overrides", () => {
  const weightId = "l5.tz.geo_mismatch";
  const disabledId = "l4.webrtc.ip_mismatch";

  it("defaults to sensor auto without overrides and publishes it", async () => {
    const res = await create({ slug: "sens-default", destinationUrl: "https://shop.example.com/a" });
    expect(res.statusCode).toBe(201);
    checkResponse("/links", "post", res);
    expect(res.json().protection).toMatchObject({ sensor: "auto", overrides: { weights: {}, disabled: [] } });
    const cfg = await cfgOf("sens-default");
    expect(validateConfig(cfg), JSON.stringify(validateConfig.errors)).toBe(true);
    expect(cfg.protection.sensor).toBe("auto");
    expect(cfg.protection.overrides).toBeUndefined();
  });

  it("stores, returns, publishes, updates and audits overrides", async () => {
    const res = await create({
      slug: "sens-ov", destinationUrl: "https://shop.example.com/b",
      protection: { mode: "balanced", sensor: "adaptive", overrides: { weights: { [weightId]: 0.8 }, disabled: [disabledId, disabledId] } },
    });
    expect(res.statusCode, res.body).toBe(201);
    const link = res.json();
    expect(link.protection).toMatchObject({ sensor: "adaptive", overrides: { weights: { [weightId]: 0.8 }, disabled: [disabledId] } });
    const cfg = await cfgOf("sens-ov");
    expect(validateConfig(cfg), JSON.stringify(validateConfig.errors)).toBe(true);
    expect(cfg.protection).toMatchObject({ sensor: "adaptive", overrides: { weights: { [weightId]: 0.8 }, disabled: [disabledId] } });

    // PATCH without sensor/overrides keeps them; explicit values replace them
    const keep = await call(t.app, "PATCH", `/v1/links/${link.id}`, { cookie: s.cookie, body: { protection: { mode: "strict" } } });
    expect(keep.statusCode, keep.body).toBe(200);
    expect(keep.json().protection).toMatchObject({ mode: "strict", sensor: "adaptive", overrides: { weights: { [weightId]: 0.8 } } });
    const upd = await call(t.app, "PATCH", `/v1/links/${link.id}`, { cookie: s.cookie, body: { protection: { sensor: "off", overrides: { weights: { [weightId]: -5 } } } } });
    expect(upd.json().protection).toMatchObject({ sensor: "off", overrides: { weights: { [weightId]: -5 }, disabled: [] } });
    expect((await cfgOf("sens-ov")).protection).toMatchObject({ sensor: "off", overrides: { weights: { [weightId]: -5 } } });
    const clear = await call(t.app, "PATCH", `/v1/links/${link.id}`, { cookie: s.cookie, body: { protection: { overrides: {} } } });
    expect(clear.json().protection.overrides).toEqual({ weights: {}, disabled: [] });
    expect((await cfgOf("sens-ov")).protection.overrides).toBeUndefined();
    const got = await call(t.app, "GET", `/v1/links/${link.id}`, { cookie: s.cookie });
    checkResponse("/links/{id}", "get", got);

    const audit = await t.db.select().from(auditLog).where(eq(auditLog.entityId, link.id));
    const diffs = audit.map((a) => JSON.stringify(a.diff));
    expect(diffs.some((d) => d.includes("adaptive") && d.includes(weightId))).toBe(true);
    expect(diffs.some((d) => d.includes('"sensor":"off"'))).toBe(true);
  });

  it("validates IDs against the catalogue and weights to [-5, 5], max 50 entries", async () => {
    const bad = await create({ destinationUrl: "https://shop.example.com/c", protection: { overrides: { weights: { "l9.nope": 1 }, disabled: ["also.nope", disabledId] } } });
    expect(bad.statusCode).toBe(422);
    expect(bad.json().error).toMatchObject({ code: "unknown_signal", details: { signals: ["also.nope", "l9.nope"] } });
    for (const w of [5.01, -5.5, "x"]) {
      expect((await create({ destinationUrl: "https://shop.example.com/c", protection: { overrides: { weights: { [weightId]: w } } } })).statusCode).toBe(400);
    }
    expect((await create({ destinationUrl: "https://shop.example.com/c", protection: { sensor: "sometimes" } })).statusCode).toBe(400);
    const ids = catalog.map((d) => d.id);
    const w51 = Object.fromEntries(ids.slice(0, 51).map((id) => [id, 1]));
    expect((await create({ destinationUrl: "https://shop.example.com/c", protection: { overrides: { weights: w51 } } })).statusCode).toBe(400);
    const w50 = Object.fromEntries(ids.slice(0, 50).map((id) => [id, -5]));
    expect((await create({ destinationUrl: "https://shop.example.com/c", protection: { overrides: { weights: w50 } } })).statusCode).toBe(201);
    expect((await create({ destinationUrl: "https://shop.example.com/c", protection: { overrides: { disabled: ids.slice(0, 51) } } })).statusCode).toBe(400);
  });

  it("challengeType none is accepted (it forces the sensor off at the edge) and published as stored", async () => {
    const res = await create({ slug: "sens-none", destinationUrl: "https://shop.example.com/d", protection: { challengeType: "none", sensor: "always" } });
    expect(res.statusCode).toBe(201);
    expect((await cfgOf("sens-none")).protection).toMatchObject({ challengeType: "none", sensor: "always" });
  });
});
