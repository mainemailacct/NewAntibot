import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { eq } from "drizzle-orm";
import { seedPlatformAdmin, SEED_ADMIN_EMAIL } from "../scripts/seed.js";
import { links, users } from "../src/db/schema.js";
import { applyPlatformAdmins } from "../src/lib/platform.js";
import { call, makeEnv, register, uniq, type Session, type TestEnv } from "./helpers.js";
import { rip } from "./keys-helpers.js";
import { checkResponse } from "./openapi.js";

let t: TestEnv;
let admin: Session;
beforeAll(async () => {
  t = await makeEnv();
  admin = await register(t.app, "padmin");
  await t.db.update(users).set({ platformRole: "admin" }).where(eq(users.id, admin.userId));
});
afterAll(async () => {
  await t.close();
});

async function linkWithReport(who: Session, slug: string, url = `https://short.test/${slug}`) {
  const l = await call(t.app, "POST", "/v1/links", { cookie: who.cookie, body: { slug, destinationUrl: "https://example.com/bad" } });
  expect(l.statusCode).toBe(201);
  const r = await call(t.app, "POST", "/v1/abuse/reports", { ip: rip(), body: { url, reason: "phishing" } });
  expect(r.statusCode).toBe(201);
  return { link: l.json() as { id: string }, report: r.json() as { id: string } };
}

describe("platform admin", () => {
  it("/auth/me exposes platformRole (null for normal users, admin when granted)", async () => {
    const u = await register(t.app);
    const me = await call(t.app, "GET", "/v1/auth/me", { cookie: u.cookie });
    expect(me.json().platformRole).toBeNull();
    checkResponse("/auth/me", "get", me);
    const am = await call(t.app, "GET", "/v1/auth/me", { cookie: admin.cookie });
    expect(am.json().platformRole).toBe("admin");
    checkResponse("/auth/me", "get", am);
  });

  it("admin routes need authentication and the platform role (org owners are refused)", async () => {
    const owner = await register(t.app);
    expect((await call(t.app, "GET", "/v1/admin/abuse/reports")).statusCode).toBe(401);
    const f = await call(t.app, "GET", "/v1/admin/abuse/reports", { cookie: owner.cookie });
    expect(f.statusCode).toBe(403);
    checkResponse("/admin/abuse/reports", "get", f);
    const p = await call(t.app, "PATCH", `/v1/admin/abuse/reports/${owner.userId}`, { cookie: owner.cookie, body: { status: "dismissed" } });
    expect(p.statusCode).toBe(403);
    checkResponse("/admin/abuse/reports/{id}", "patch", p);
    expect((await call(t.app, "PATCH", `/v1/admin/abuse/reports/${owner.userId}`, { body: { status: "dismissed" } })).statusCode).toBe(401);
  });

  it("lists reports across organisations with status and host filters and pagination", async () => {
    const a = await register(t.app);
    const b = await register(t.app);
    const x = await linkWithReport(a, uniq("ra"));
    const y = await linkWithReport(b, uniq("rb"));
    const z = await call(t.app, "POST", "/v1/abuse/reports", { ip: rip(), body: { url: "https://unmatched-host.example/p", reason: "spam" } });
    const list = await call(t.app, "GET", "/v1/admin/abuse/reports", { cookie: admin.cookie, query: { limit: 200 } });
    expect(list.statusCode).toBe(200);
    checkResponse("/admin/abuse/reports", "get", list);
    const ids = list.json().items.map((i: { id: string }) => i.id);
    for (const id of [x.report.id, y.report.id, z.json().id]) expect(ids).toContain(id);
    // an org admin sees only its own via the org endpoint, not others'
    const own = await call(t.app, "GET", "/v1/abuse/reports", { cookie: a.cookie });
    expect(own.json().items.map((i: { id: string }) => i.id)).toEqual([x.report.id]);

    const host = await call(t.app, "GET", "/v1/admin/abuse/reports", { cookie: admin.cookie, query: { host: "UNMATCHED-host.example" } });
    expect(host.json().items.map((i: { id: string }) => i.id)).toEqual([z.json().id]);
    const none = await call(t.app, "GET", "/v1/admin/abuse/reports", { cookie: admin.cookie, query: { host: "nothing.example" } });
    expect(none.json().items).toEqual([]);
    const bad = await call(t.app, "GET", "/v1/admin/abuse/reports", { cookie: admin.cookie, query: { host: "bad host%" } });
    expect(bad.statusCode).toBe(400);

    const p1 = await call(t.app, "GET", "/v1/admin/abuse/reports", { cookie: admin.cookie, query: { limit: 1, status: "open" } });
    expect(p1.json().items).toHaveLength(1);
    expect(p1.json().nextCursor).toBeTruthy();
    const p2 = await call(t.app, "GET", "/v1/admin/abuse/reports", { cookie: admin.cookie, query: { limit: 1, status: "open", cursor: p1.json().nextCursor } });
    expect(p2.json().items[0].id).not.toBe(p1.json().items[0].id);
    expect((await call(t.app, "GET", "/v1/admin/abuse/reports", { cookie: admin.cookie, query: { status: "weird" } })).statusCode).toBe(400);
  });

  it("dismiss keeps the link; actioned takes it down (disabled_abuse) in any org and republishes to the edge", async () => {
    const a = await register(t.app);
    const slug = uniq("take");
    const { link, report } = await linkWithReport(a, slug);
    const sub = t.redis.duplicate();
    const msgs: string[] = [];
    await sub.subscribe("ab:config:events");
    sub.on("message", (_c, m) => msgs.push(m));

    const dis = await call(t.app, "PATCH", `/v1/admin/abuse/reports/${report.id}`, { cookie: admin.cookie, body: { status: "dismissed" } });
    expect(dis.statusCode).toBe(200);
    checkResponse("/admin/abuse/reports/{id}", "patch", dis);
    expect(dis.json().status).toBe("dismissed");
    expect(JSON.parse((await t.redis.get(`ab:link:_default:${slug}`)) as string).status).toBe("active");

    const act = await call(t.app, "PATCH", `/v1/admin/abuse/reports/${report.id}`, { cookie: admin.cookie, body: { status: "actioned" } });
    expect(act.statusCode).toBe(200);
    checkResponse("/admin/abuse/reports/{id}", "patch", act);
    const [row] = await t.db.select().from(links).where(eq(links.id, link.id));
    expect(row?.status).toBe("disabled_abuse");
    expect(JSON.parse((await t.redis.get(`ab:link:_default:${slug}`)) as string).status).toBe("disabled_abuse");
    await new Promise((r) => setTimeout(r, 100));
    await sub.quit();
    expect(msgs.some((m) => m.includes("link.upsert") && m.includes(link.id))).toBe(true);
    // the owner cannot re-enable
    const re = await call(t.app, "PATCH", `/v1/links/${link.id}`, { cookie: a.cookie, body: { status: "active" } });
    expect(re.statusCode).toBeGreaterThanOrEqual(400);
    // audit in the affected org
    const audit = await call(t.app, "GET", "/v1/audit-log", { cookie: a.cookie });
    const actions = audit.json().items.map((i: { action: string }) => i.action);
    expect(actions).toEqual(expect.arrayContaining(["admin.abuse_update", "link.disable_abuse"]));

    const nf = await call(t.app, "PATCH", `/v1/admin/abuse/reports/${a.userId}`, { cookie: admin.cookie, body: { status: "actioned" } });
    expect(nf.statusCode).toBe(404);
    checkResponse("/admin/abuse/reports/{id}", "patch", nf);
    expect((await call(t.app, "PATCH", "/v1/admin/abuse/reports/nope", { cookie: admin.cookie, body: { status: "actioned" } })).statusCode).toBe(404);
    const bad = await call(t.app, "PATCH", `/v1/admin/abuse/reports/${report.id}`, { cookie: admin.cookie, body: { status: "boom" } });
    expect(bad.statusCode).toBe(400);
    checkResponse("/admin/abuse/reports/{id}", "patch", bad);
  });

  it("platform admins get no org data access beyond abuse triage", async () => {
    const a = await register(t.app);
    const { link } = await linkWithReport(a, uniq("priv"));
    expect((await call(t.app, "GET", `/v1/links/${link.id}`, { cookie: admin.cookie })).statusCode).toBe(404);
    const mine = await call(t.app, "GET", "/v1/links", { cookie: admin.cookie });
    expect(mine.json().items.find((l: { id: string }) => l.id === link.id)).toBeUndefined();
    expect((await call(t.app, "GET", "/v1/org/members", { cookie: admin.cookie })).json().items.some((m: { userId: string }) => m.userId === a.userId)).toBe(false);
    expect((await call(t.app, "GET", "/v1/audit-log", { cookie: admin.cookie })).json().items.every((i: { entityId: string }) => i.entityId !== link.id)).toBe(true);
  });

  it("the role is re-read per request: revoking it takes effect immediately", async () => {
    const tmp = await register(t.app);
    await t.db.update(users).set({ platformRole: "admin" }).where(eq(users.id, tmp.userId));
    expect((await call(t.app, "GET", "/v1/admin/abuse/reports", { cookie: tmp.cookie })).statusCode).toBe(200);
    await t.db.update(users).set({ platformRole: null }).where(eq(users.id, tmp.userId));
    expect((await call(t.app, "GET", "/v1/admin/abuse/reports", { cookie: tmp.cookie })).statusCode).toBe(403);
  });
});

describe("AB_PLATFORM_ADMIN_EMAILS and the seed", () => {
  it("applies the e-mail list (case-insensitive) at startup; grant-only", async () => {
    const u = await register(t.app);
    const env = await makeEnv({ AB_PLATFORM_ADMIN_EMAILS: ` ${u.email.toUpperCase()} , nobody@example.com` });
    try {
      // stored e-mails are lower-case; the config list is normalised
      expect(await applyPlatformAdmins(env.app.ctx)).toBe(1);
      const me = await call(env.app, "GET", "/v1/auth/me", { cookie: u.cookie });
      expect(me.json().platformRole).toBe("admin");
      expect(await applyPlatformAdmins(t.app.ctx)).toBe(0);
    } finally {
      await env.close();
    }
  });

  it("the seed creates admin@antibot.local as platform admin (idempotent) who can log in", async () => {
    await seedPlatformAdmin(t.app.ctx, "dev-seed-password");
    await seedPlatformAdmin(t.app.ctx, "dev-seed-password");
    expect(await t.db.select().from(users).where(eq(users.email, SEED_ADMIN_EMAIL))).toHaveLength(1);
    const login = await call(t.app, "POST", "/v1/auth/login", { body: { email: SEED_ADMIN_EMAIL, password: "dev-seed-password" }, ip: rip() });
    expect(login.statusCode).toBe(200);
    checkResponse("/auth/login", "post", login);
    expect(login.json().platformRole).toBe("admin");
  });
});
