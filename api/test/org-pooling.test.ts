import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { eq } from "drizzle-orm";
import { orgs } from "../src/db/schema.js";
import { orgPoolingKey, resyncAll } from "../src/lib/publish/index.js";
import { call, makeEnv, register, setRole, uniq, type Session, type TestEnv } from "./helpers.js";
import { rip } from "./keys-helpers.js";
import { checkResponse } from "./openapi.js";

let t: TestEnv;
beforeAll(async () => {
  t = await makeEnv();
});
afterAll(async () => {
  await t.close();
});

const patch = (s: Session, body: unknown) => call(t.app, "PATCH", "/v1/org", { cookie: s.cookie, ip: rip(), body });

describe("org pooling setting", () => {
  it("defaults to consume for new and existing orgs", async () => {
    const o = await register(t.app);
    const res = await call(t.app, "GET", "/v1/org", { cookie: o.cookie });
    expect(res.statusCode).toBe(200);
    expect(res.json()).toMatchObject({ id: o.orgId, pooling: "consume" });
    checkResponse("/org", "get", res);
    // Existing orgs (rows created before the migration) get the column default.
    const [row] = await t.db.select().from(orgs).where(eq(orgs.id, o.orgId));
    expect(row?.pooling).toBe("consume");
  });

  it("owner changes it: audit-logged and published to the edge config", async () => {
    const o = await register(t.app);
    const res = await patch(o, { pooling: "contribute" });
    expect(res.statusCode).toBe(200);
    expect(res.json().pooling).toBe("contribute");
    checkResponse("/org", "patch", res);
    expect(await t.redis.get(orgPoolingKey(o.orgId))).toBe("contribute");
    const audit = JSON.stringify((await call(t.app, "GET", "/v1/audit-log", { cookie: o.cookie })).json());
    expect(audit).toContain("org.pooling_change");
    expect(audit).toContain("contribute");
    expect((await patch(o, { pooling: "off" })).json().pooling).toBe("off");
    expect(await t.redis.get(orgPoolingKey(o.orgId))).toBe("off");
  });

  it("a no-op change writes no audit entry", async () => {
    const o = await register(t.app);
    await patch(o, { pooling: "consume" });
    const audit = JSON.stringify((await call(t.app, "GET", "/v1/audit-log", { cookie: o.cookie })).json());
    expect(audit).not.toContain("org.pooling_change");
  });

  it("is owner/admin only and rejects invalid values", async () => {
    const o = await register(t.app);
    for (const role of ["member", "viewer"] as const) {
      await setRole(t.db, o, role);
      expect((await patch(o, { pooling: "contribute" })).statusCode).toBe(403);
      // everybody may read it
      expect((await call(t.app, "GET", "/v1/org", { cookie: o.cookie })).statusCode).toBe(200);
    }
    await setRole(t.db, o, "admin");
    expect((await patch(o, { pooling: "contribute" })).statusCode).toBe(200);
    for (const bad of [{ pooling: "everything" }, {}, { pooling: "off", name: "x" }, { pooling: 1 }]) {
      expect((await patch(o, bad)).statusCode).toBe(400);
    }
    expect((await call(t.app, "PATCH", "/v1/org", { body: { pooling: "off" }, ip: rip() })).statusCode).toBe(401);
  });

  it("resyncAll rewrites the org config keys and drops stale ones", async () => {
    const o = await register(t.app);
    await t.db.update(orgs).set({ pooling: "contribute" }).where(eq(orgs.id, o.orgId));
    const stale = orgPoolingKey(uniq("gone"));
    await t.redis.set(stale, "off");
    await resyncAll(t.app.ctx);
    expect(await t.redis.get(orgPoolingKey(o.orgId))).toBe("contribute");
    expect(await t.redis.get(stale)).toBeNull();
  });
});
