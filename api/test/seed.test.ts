import { eq } from "drizzle-orm";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { runSeed, SEED_EMAIL } from "../scripts/seed.js";
import { links, memberships, users, whitelistEntries } from "../src/db/schema.js";
import { call, cookieOf, makeEnv, type TestEnv } from "./helpers.js";

let t: TestEnv;
beforeAll(async () => {
  t = await makeEnv();
});
afterAll(async () => {
  await t.close();
});

describe("seed", () => {
  it("is idempotent and the demo user can log in", async () => {
    const a = await runSeed(t.app.ctx, "dev-seed-password");
    const b = await runSeed(t.app.ctx, "dev-seed-password");
    expect(a.created).toBe(4);
    expect(b.created).toBe(0);
    expect(a.orgId).toBe(b.orgId);
    expect(await t.db.select().from(users).where(eq(users.email, SEED_EMAIL))).toHaveLength(1);
    expect(await t.db.select().from(memberships).where(eq(memberships.orgId, a.orgId))).toHaveLength(1);
    const ls = await t.db.select().from(links).where(eq(links.orgId, a.orgId));
    expect(ls.map((l) => l.slug).sort()).toEqual(["demo-balanced", "demo-permissive", "demo-strict", "demo-targeted"]);
    expect(ls.find((l) => l.slug === "demo-targeted")?.targeting).toHaveLength(2);
    expect(await t.db.select().from(whitelistEntries).where(eq(whitelistEntries.orgId, a.orgId))).toHaveLength(1);
    expect(await t.redis.get("ab:link:_default:demo-targeted")).not.toBeNull();
    const login = await call(t.app, "POST", "/v1/auth/login", { body: { email: SEED_EMAIL, password: "dev-seed-password" }, ip: "10.9.9.9" });
    expect(login.statusCode).toBe(200);
    expect(cookieOf(login)).toMatch(/ab_session=/);
  });
});
