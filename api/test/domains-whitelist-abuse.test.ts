import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { GLOBAL_ORG_ID } from "@antibot/contracts";
import { publishWhitelist, resyncAll } from "../src/lib/publish/index.js";
import { call, makeEnv, register, setRole, type Session, type TestEnv } from "./helpers.js";
import { checkResponse } from "./openapi.js";

let t: TestEnv;
let s: Session;
beforeAll(async () => {
  t = await makeEnv();
  s = await register(t.app);
});
afterAll(async () => {
  await t.close();
});

describe("domains", () => {
  it("creates pending, verifies via TXT, publishes ab:domain, links can use it, delete cleans up", async () => {
    const host = "go.brand-test.example";
    const c = await call(t.app, "POST", "/v1/domains", { cookie: s.cookie, body: { host: host.toUpperCase(), defaultDecoyUrl: "https://example.org/" } });
    expect(c.statusCode).toBe(201);
    checkResponse("/domains", "post", c);
    const d = c.json();
    expect(d.status).toBe("pending");
    expect(d.verification).toMatchObject({ recordName: `_antibot-verify.${host}`, recordType: "TXT" });
    expect(d.verification.recordValue).toMatch(/^antibot-verify=[0-9a-f]{48}$/);
    expect((await call(t.app, "POST", "/v1/domains", { cookie: (await register(t.app)).cookie, body: { host } })).statusCode).toBe(409);

    // unverified domain cannot host links
    const early = await call(t.app, "POST", "/v1/links", { cookie: s.cookie, body: { host, slug: "x-one", destinationUrl: "https://example.com/" } });
    expect(early.statusCode).toBe(422);

    // missing TXT -> failed
    const f = await call(t.app, "POST", `/v1/domains/${d.id}/verify`, { cookie: s.cookie });
    expect(f.json().status).toBe("failed");
    checkResponse("/domains/{id}/verify", "post", f);
    expect(await t.redis.get(`ab:domain:${host}`)).toBeNull();

    t.txt.records[`_antibot-verify.${host}`] = ["unrelated", d.verification.recordValue];
    const v = await call(t.app, "POST", `/v1/domains/${d.id}/verify`, { cookie: s.cookie });
    expect(v.json().status).toBe("verified");
    expect(v.json().verifiedAt).not.toBeNull();
    expect(JSON.parse((await t.redis.get(`ab:domain:${host}`)) as string)).toEqual({ orgId: s.orgId, verified: true, defaultDecoyUrl: "https://example.org/" });

    const l = await call(t.app, "POST", "/v1/links", { cookie: s.cookie, body: { host, slug: "brand1", destinationUrl: "https://example.com/b" } });
    expect(l.statusCode).toBe(201);
    expect(l.json().shortUrl).toBe(`https://${host}/brand1`);
    expect(await t.redis.get(`ab:link:${host}:brand1`)).not.toBeNull();
    // another org cannot use it
    expect((await call(t.app, "POST", "/v1/links", { cookie: (await register(t.app)).cookie, body: { host, destinationUrl: "https://example.com/" } })).statusCode).toBe(422);

    const list = await call(t.app, "GET", "/v1/domains", { cookie: s.cookie });
    checkResponse("/domains", "get", list);
    expect(list.json().items).toHaveLength(1);

    expect((await call(t.app, "DELETE", `/v1/domains/${d.id}`, { cookie: s.cookie })).statusCode).toBe(409);
    await call(t.app, "DELETE", `/v1/links/${l.json().id}`, { cookie: s.cookie });
    const del = await call(t.app, "DELETE", `/v1/domains/${d.id}`, { cookie: s.cookie });
    expect(del.statusCode).toBe(204);
    expect(await t.redis.get(`ab:domain:${host}`)).toBeNull();
  });

  it("validates hosts, enforces roles and org isolation", async () => {
    for (const host of ["localhost", "1.2.3.4", "nodots", "bad_host.example.com", "x.internal", "a b.example.com"]) {
      const r = await call(t.app, "POST", "/v1/domains", { cookie: s.cookie, body: { host } });
      expect(r.statusCode, host).toBe(422);
    }
    const d = (await call(t.app, "POST", "/v1/domains", { cookie: s.cookie, body: { host: "iso.example.net" } })).json();
    const other = await register(t.app);
    expect((await call(t.app, "POST", `/v1/domains/${d.id}/verify`, { cookie: other.cookie })).statusCode).toBe(404);
    expect((await call(t.app, "DELETE", `/v1/domains/${d.id}`, { cookie: other.cookie })).statusCode).toBe(404);
    await setRole(t.db, other, "member");
    expect((await call(t.app, "POST", "/v1/domains", { cookie: other.cookie, body: { host: "m.example.net" } })).statusCode).toBe(403);
  });
});

describe("whitelist", () => {
  it("normalizes, publishes the per-org SET + version + event (CC-1), and removes on delete", async () => {
    const sub = t.redis.duplicate();
    const msgs: string[] = [];
    await sub.subscribe("ab:config:events");
    sub.on("message", (_c, m) => msgs.push(m));
    const v0 = Number((await t.redis.get("ab:whitelist:version")) ?? 0);
    const key = `ab:whitelist:cidrs:${s.orgId}`;

    const c = await call(t.app, "POST", "/v1/whitelist", { cookie: s.cookie, body: { cidr: "203.0.113.55/24", note: "Office" } });
    expect(c.statusCode).toBe(201);
    checkResponse("/whitelist", "post", c);
    expect(c.json()).toMatchObject({ cidr: "203.0.113.0/24", note: "Office", createdBy: s.userId });
    const v6 = await call(t.app, "POST", "/v1/whitelist", { cookie: s.cookie, body: { cidr: "2001:DB8:1::7/48" } });
    expect(v6.json().cidr).toBe("2001:db8:1::/48");
    expect((await t.redis.smembers(key)).sort()).toEqual(["2001:db8:1::/48", "203.0.113.0/24"]);
    expect(Number(await t.redis.get("ab:whitelist:version"))).toBe(v0 + 2);
    await new Promise((r) => setTimeout(r, 100));
    expect(msgs.filter((m) => m === JSON.stringify({ type: "whitelist.changed", orgId: s.orgId }))).toHaveLength(2);
    expect(await t.redis.exists("ab:whitelist:cidrs")).toBe(0); // legacy global key is never written

    const dup = await call(t.app, "POST", "/v1/whitelist", { cookie: s.cookie, body: { cidr: "203.0.113.9/24" } });
    expect(dup.statusCode).toBe(409);
    checkResponse("/whitelist", "post", dup);
    for (const cidr of ["0.0.0.0/0", "10.0.0.0/7", "::/0", "garbage"]) {
      const r = await call(t.app, "POST", "/v1/whitelist", { cookie: s.cookie, body: { cidr } });
      expect(r.statusCode, cidr).toBe(400);
      checkResponse("/whitelist", "post", r);
    }
    const list = await call(t.app, "GET", "/v1/whitelist", { cookie: s.cookie });
    checkResponse("/whitelist", "get", list);
    expect(list.json().items).toHaveLength(2);

    const del = await call(t.app, "DELETE", `/v1/whitelist/${c.json().id}`, { cookie: s.cookie });
    expect(del.statusCode).toBe(204);
    expect(await t.redis.smembers(key)).toEqual(["2001:db8:1::/48"]);
    expect((await call(t.app, "DELETE", `/v1/whitelist/${c.json().id}`, { cookie: s.cookie })).statusCode).toBe(404);
    const other = await register(t.app);
    expect((await call(t.app, "DELETE", `/v1/whitelist/${v6.json().id}`, { cookie: other.cookie })).statusCode).toBe(404);
    await call(t.app, "DELETE", `/v1/whitelist/${v6.json().id}`, { cookie: s.cookie });
    expect(await t.redis.exists(key)).toBe(0);
    await sub.quit();
  });
});

describe("whitelist org isolation (CC-1)", () => {
  it("keeps each org's set separate, never touches _global, and rejects _global", async () => {
    const a = await register(t.app);
    const b = await register(t.app);
    await t.redis.sadd("ab:whitelist:cidrs:_global", "192.0.2.0/24");
    const ra = await call(t.app, "POST", "/v1/whitelist", { cookie: a.cookie, body: { cidr: "198.51.100.0/24" } });
    expect(ra.statusCode).toBe(201);
    expect(await t.redis.smembers(`ab:whitelist:cidrs:${a.orgId}`)).toEqual(["198.51.100.0/24"]);
    expect(await t.redis.exists(`ab:whitelist:cidrs:${b.orgId}`)).toBe(0);
    // same CIDR for org B is independent (no cross-org unique violation) and A's set is untouched
    const rb = await call(t.app, "POST", "/v1/whitelist", { cookie: b.cookie, body: { cidr: "198.51.100.0/24" } });
    expect(rb.statusCode).toBe(201);
    await call(t.app, "DELETE", `/v1/whitelist/${rb.json().id}`, { cookie: b.cookie });
    expect(await t.redis.smembers(`ab:whitelist:cidrs:${a.orgId}`)).toEqual(["198.51.100.0/24"]);
    expect(await t.redis.exists(`ab:whitelist:cidrs:${b.orgId}`)).toBe(0);
    expect(await t.redis.smembers("ab:whitelist:cidrs:_global")).toEqual(["192.0.2.0/24"]);
    await expect(publishWhitelist(t.app.ctx, GLOBAL_ORG_ID)).rejects.toThrow();
    expect(await t.redis.smembers("ab:whitelist:cidrs:_global")).toEqual(["192.0.2.0/24"]);
    await t.redis.del("ab:whitelist:cidrs:_global");
    await call(t.app, "DELETE", `/v1/whitelist/${ra.json().id}`, { cookie: a.cookie });
  });
});

describe("abuse reports + resync", () => {
  it("accepts public reports (rate limited 5/min), admin lists and actions them", async () => {
    const who = await register(t.app);
    const l = (await call(t.app, "POST", "/v1/links", { cookie: who.cookie, body: { slug: "abuse-me", destinationUrl: "https://example.com/phish" } })).json();
    const ip = "198.51.100.200";
    const rep = await call(t.app, "POST", "/v1/abuse/reports", { ip, origin: "https://anywhere.example", body: { url: "https://short.test/abuse-me", reason: "phishing", details: "Looks like a bank" } });
    expect(rep.statusCode).toBe(201);
    checkResponse("/abuse/reports", "post", rep);
    expect((await call(t.app, "POST", "/v1/abuse/reports", { ip, body: { url: "nope", reason: "x" } })).statusCode).toBe(422);
    expect((await call(t.app, "POST", "/v1/abuse/reports", { ip, body: { reason: "x" } })).statusCode).toBe(400);
    expect((await call(t.app, "POST", "/v1/abuse/reports", { ip, body: { url: "https://short.test/unknown-slug", reason: "spam" } })).statusCode).toBe(201);
    expect((await call(t.app, "POST", "/v1/abuse/reports", { ip, body: { url: "https://short.test/abuse-me", reason: "spam" } })).statusCode).toBe(201);
    const sixth = await call(t.app, "POST", "/v1/abuse/reports", { ip, body: { url: "https://short.test/abuse-me", reason: "spam" } });
    expect(sixth.statusCode).toBe(429);
    checkResponse("/abuse/reports", "post", sixth);

    const list = await call(t.app, "GET", "/v1/abuse/reports", { cookie: who.cookie, query: { status: "open" } });
    expect(list.statusCode).toBe(200);
    checkResponse("/abuse/reports", "get", list);
    expect(list.json().items.length).toBeGreaterThanOrEqual(2);
    expect(list.json().items.every((r: { url: string }) => r.url.endsWith("/abuse-me"))).toBe(true);

    const other = await register(t.app);
    expect((await call(t.app, "GET", "/v1/abuse/reports", { cookie: other.cookie })).json().items).toHaveLength(0);
    expect((await call(t.app, "PATCH", `/v1/abuse/reports/${rep.json().id}`, { cookie: other.cookie, body: { status: "actioned" } })).statusCode).toBe(404);
    await setRole(t.db, other, "member");
    expect((await call(t.app, "GET", "/v1/abuse/reports", { cookie: other.cookie })).statusCode).toBe(403);

    const act = await call(t.app, "PATCH", `/v1/abuse/reports/${rep.json().id}`, { cookie: who.cookie, body: { status: "actioned" } });
    expect(act.statusCode).toBe(200);
    checkResponse("/abuse/reports/{id}", "patch", act);
    const after = await call(t.app, "GET", `/v1/links/${l.id}`, { cookie: who.cookie });
    expect(after.json().status).toBe("disabled_abuse");
    expect(JSON.parse((await t.redis.get("ab:link:_default:abuse-me")) as string).status).toBe("disabled_abuse");
    // owners cannot re-enable an abuse-disabled link
    const re = await call(t.app, "PATCH", `/v1/links/${l.id}`, { cookie: who.cookie, body: { status: "active" } });
    expect(re.statusCode).toBe(403);
    expect((await call(t.app, "PATCH", `/v1/abuse/reports/${rep.json().id}`, { cookie: who.cookie, body: { status: "bogus" } })).statusCode).toBe(400);
  });

  it("resyncAll is idempotent, removes stale keys and keeps click counters", async () => {
    const who = await register(t.app);
    const l = (await call(t.app, "POST", "/v1/links", { cookie: who.cookie, body: { slug: "resync-1", destinationUrl: "https://example.com/r" } })).json();
    await t.redis.set(`ab:link:clicks:${l.id}`, "7");
    await t.redis.set("ab:link:_default:stale-zzz", "{}");
    await t.redis.set("ab:linkid:00000000-0000-7000-8000-000000000000", "_default:stale-zzz");
    await t.redis.set("ab:domain:stale.example", "{}");
    await t.redis.sadd("ab:whitelist:cidrs", "9.9.9.0/24"); // legacy global key
    await t.redis.sadd("ab:whitelist:cidrs:stale-org", "9.9.9.0/24");
    await t.redis.sadd("ab:whitelist:cidrs:_global", "9.9.8.0/24");
    const wl = await call(t.app, "POST", "/v1/whitelist", { cookie: who.cookie, body: { cidr: "203.0.113.0/24" } });
    await t.redis.del(`ab:whitelist:cidrs:${who.orgId}`);
    const before = await t.redis.get("ab:link:_default:resync-1");
    const r1 = await resyncAll(t.app.ctx);
    const r2 = await resyncAll(t.app.ctx);
    expect(r1).toEqual(r2);
    expect(await t.redis.get("ab:link:_default:resync-1")).toBe(before);
    expect(await t.redis.get("ab:link:_default:stale-zzz")).toBeNull();
    expect(await t.redis.get("ab:domain:stale.example")).toBeNull();
    expect(wl.statusCode).toBe(201);
    expect(await t.redis.exists("ab:whitelist:cidrs")).toBe(0);
    expect(await t.redis.exists("ab:whitelist:cidrs:stale-org")).toBe(0);
    expect(await t.redis.smembers(`ab:whitelist:cidrs:${who.orgId}`)).toEqual(["203.0.113.0/24"]);
    expect(await t.redis.smembers("ab:whitelist:cidrs:_global")).toEqual(["9.9.8.0/24"]);
    await t.redis.del("ab:whitelist:cidrs:_global");
    expect(await t.redis.get(`ab:link:clicks:${l.id}`)).toBe("7");
  });
});
