import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { Ajv2020 } from "ajv/dist/2020.js";
import _addFormats from "ajv-formats";
const addFormats = _addFormats as unknown as typeof _addFormats.default;
import { and, eq } from "drizzle-orm";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { auditLog, links } from "../src/db/schema.js";
import { call, makeEnv, register, type Session, type TestEnv } from "./helpers.js";
import { checkResponse } from "./openapi.js";

const here = dirname(fileURLToPath(import.meta.url));
const ajv = new Ajv2020({ strict: false, allErrors: true });
addFormats(ajv);
const validateConfig = ajv.compile(JSON.parse(readFileSync(join(here, "..", "..", "contracts", "schemas", "link-config.schema.json"), "utf8")));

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
const patch = (id: string, body: Record<string, unknown>) => call(t.app, "PATCH", `/v1/links/${id}`, { cookie: s.cookie, body });
const cfgOf = async (slug: string) => JSON.parse((await t.redis.get(`ab:link:_default:${slug}`)) ?? "null");
const dest = "https://shop.example.com/a";

describe("challengeType defaults (architecture 16.1)", () => {
  it.each([
    ["strict", "pow"],
    ["balanced", "pow"],
    ["permissive", "invisible"],
  ])("a new %s link without challengeType gets %s", async (mode, want) => {
    const res = await create({ slug: `def-${mode}`, destinationUrl: dest, protection: { mode } });
    expect(res.statusCode).toBe(201);
    checkResponse("/links", "post", res);
    expect(res.json().protection.challengeType).toBe(want);
    expect((await cfgOf(`def-${mode}`)).protection.challengeType).toBe(want);
  });
  it("no protection object at all = balanced + pow", async () => {
    const res = await create({ slug: "def-none", destinationUrl: dest });
    expect(res.json().protection).toMatchObject({ mode: "balanced", challengeType: "pow" });
  });
  it("an explicit value is kept (invisible, interactive, pow on permissive)", async () => {
    expect((await create({ slug: "x-inv", destinationUrl: dest, protection: { challengeType: "invisible" } })).json().protection.challengeType).toBe("invisible");
    expect((await create({ slug: "x-int", destinationUrl: dest, protection: { mode: "strict", challengeType: "interactive" } })).json().protection.challengeType).toBe("interactive");
    expect((await create({ slug: "x-perm-pow", destinationUrl: dest, protection: { mode: "permissive", challengeType: "pow" } })).json().protection.challengeType).toBe("pow");
  });
  it("a stored M2-shaped row is unchanged: no tracking/canary in the published config, PATCH protection without challengeType keeps it", async () => {
    const id = (await create({ slug: "m2-row", destinationUrl: dest })).json().id as string;
    // rewrite the row exactly as the M2 API stored it (invisible, no M3 keys)
    await t.db.update(links).set({ protection: { mode: "balanced", challengeType: "invisible", botAction: "decoy", decoyUrl: null, sensor: "auto" } }).where(eq(links.id, id));
    const got = await call(t.app, "GET", `/v1/links/${id}`, { cookie: s.cookie });
    checkResponse("/links/{id}", "get", got);
    expect(got.json()).toMatchObject({
      protection: { challengeType: "invisible" }, tracking: { clickId: false, clickIdParam: "ab_cid", beacon: false }, canary: false,
    });
    expect(got.json().protection).not.toHaveProperty("tracking");
    const upd = await patch(id, { protection: { mode: "strict", botAction: "block" } });
    expect(upd.statusCode).toBe(200);
    expect(upd.json().protection).toMatchObject({ mode: "strict", challengeType: "invisible" });
    const cfg = await cfgOf("m2-row");
    expect(cfg).not.toHaveProperty("tracking");
    expect(cfg).not.toHaveProperty("canary");
    expect(validateConfig(cfg), JSON.stringify(validateConfig.errors)).toBe(true);
  });
});

describe("tracking and canary", () => {
  it("accepts tracking + canary, returns and publishes them, audit-logs them", async () => {
    const res = await create({ slug: "trk", destinationUrl: dest, tracking: { clickId: true, clickIdParam: "sub_id", beacon: true }, canary: true });
    expect(res.statusCode).toBe(201);
    checkResponse("/links", "post", res);
    expect(res.json()).toMatchObject({ tracking: { clickId: true, clickIdParam: "sub_id", beacon: true }, canary: true });
    expect(res.json().protection).not.toHaveProperty("tracking");
    const cfg = await cfgOf("trk");
    expect(cfg).toMatchObject({ tracking: { clickId: true, clickIdParam: "sub_id", beacon: true }, canary: true });
    expect(validateConfig(cfg), JSON.stringify(validateConfig.errors)).toBe(true);
    const audit = await t.db.select().from(auditLog).where(and(eq(auditLog.entityId, res.json().id), eq(auditLog.action, "link.create")));
    expect(JSON.stringify(audit[0]?.diff)).toContain("sub_id");
  });
  it("defaults the param to ab_cid and merges partial updates", async () => {
    const id = (await create({ slug: "trk2", destinationUrl: dest, tracking: { clickId: true } })).json().id as string;
    const u = await patch(id, { tracking: { beacon: true }, canary: true });
    expect(u.statusCode).toBe(200);
    checkResponse("/links/{id}", "patch", u);
    expect(u.json()).toMatchObject({ tracking: { clickId: true, clickIdParam: "ab_cid", beacon: true }, canary: true });
    const u2 = await patch(id, { canary: false });
    expect(u2.json()).toMatchObject({ tracking: { clickId: true, beacon: true }, canary: false });
    const audit = await t.db.select().from(auditLog).where(and(eq(auditLog.entityId, id), eq(auditLog.action, "link.update")));
    expect(audit.length).toBe(2);
    expect((await cfgOf("trk2")).canary).toBeUndefined();
  });
  it.each(["Sub", "1abc", "a", "has-dash", "x".repeat(33), "ab cd"])("rejects the param name %j (400)", async (p) => {
    const res = await create({ destinationUrl: dest, tracking: { clickIdParam: p } });
    expect(res.statusCode).toBe(400);
  });
  it("rejects a param colliding with appendParams (422), on create and on later updates", async () => {
    const r = await create({ slug: "coll", destinationUrl: dest, appendParams: { Sub_ID: "x" }, tracking: { clickIdParam: "sub_id" } });
    expect(r.statusCode).toBe(422);
    expect(r.json().error.code).toBe("invalid_tracking");
    const id = (await create({ slug: "coll2", destinationUrl: dest, tracking: { clickIdParam: "sub_id" } })).json().id as string;
    const u = await patch(id, { appendParams: { sub_id: "x" } });
    expect(u.statusCode).toBe(422);
    const id2 = (await create({ slug: "coll3", destinationUrl: dest, appendParams: { sub_id: "x" } })).json().id as string;
    expect((await patch(id2, { tracking: { clickIdParam: "sub_id" } })).statusCode).toBe(422);
    expect((await patch(id2, { tracking: { clickIdParam: "other_id" } })).statusCode).toBe(200);
  });
});
