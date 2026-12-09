import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { eq } from "drizzle-orm";
import { apiKeys, memberships } from "../src/db/schema.js";
import { requiredScope } from "../src/lib/api-keys.js";
import { safeEqual, sha256Hex } from "../src/lib/crypto.js";
import { rip } from "./keys-helpers.js";
import { call, makeEnv, register, setRole, type Session, type TestEnv } from "./helpers.js";
import { checkResponse } from "./openapi.js";

let t: TestEnv;
let s: Session;
beforeAll(async () => {
  t = await makeEnv({ AB_API_KEY_RATE_LIMIT: "1000" });
  s = await register(t.app);
});
afterAll(async () => {
  await t.close();
});

async function mkKey(scopes: string[], who: Session = s, extra: Record<string, unknown> = {}) {
  const r = await call(t.app, "POST", "/v1/api-keys", { cookie: who.cookie, ip: rip(), body: { name: "ci", scopes, ...extra } });
  expect(r.statusCode).toBe(201);
  return r.json() as { key: string; apiKey: { id: string; prefix: string; scopes: string[] } };
}
const bearer = (key: string) => ({ authorization: `Bearer ${key}` });

describe("scope map", () => {
  it.each([
    ["GET", "/v1/links", "links:read"],
    ["GET", "/v1/links/:id", "links:read"],
    ["GET", "/v1/links/:id/qr", "links:read"],
    ["POST", "/v1/links", "links:write"],
    ["PATCH", "/v1/links/:id", "links:write"],
    ["DELETE", "/v1/links/:id", "links:write"],
    ["GET", "/v1/analytics/overview", "analytics:read"],
    ["GET", "/v1/analytics/export", "analytics:read"],
    ["GET", "/v1/stream/decisions", "analytics:read"],
    ["GET", "/v1/signals", "analytics:read"],
    ["POST", "/v1/analytics/labels", "labels:harness"],
    ["GET", "/v1/whitelist", "whitelist:write"],
    ["POST", "/v1/whitelist", "whitelist:write"],
    ["DELETE", "/v1/whitelist/:id", "whitelist:write"],
    ["GET", "/v1/domains", null],
    ["GET", "/v1/audit-log", null],
    ["POST", "/v1/privacy/delete", null],
    ["GET", "/v1/auth/me", null],
    ["POST", "/v1/auth/totp/setup", null],
    ["GET", "/v1/org/members", null],
    ["GET", "/v1/api-keys", null],
    ["GET", "/v1/admin/abuse/reports", null],
    ["GET", "/v1/abuse/reports", null],
    ["GET", "/v1/linksfoo", null],
  ])("%s %s -> %s", (m, url, scope) => {
    expect(requiredScope(m, url)).toBe(scope);
  });
  it("safeEqual is exact", () => {
    expect(safeEqual(sha256Hex("a"), sha256Hex("a"))).toBe(true);
    expect(safeEqual(sha256Hex("a"), sha256Hex("b"))).toBe(false);
    expect(safeEqual("a", "ab")).toBe(false);
  });
});

describe("api key lifecycle", () => {
  it("creates (key shown once), stores SHA-256 only, lists without the secret, audit-logs", async () => {
    const r = await call(t.app, "POST", "/v1/api-keys", { cookie: s.cookie, ip: rip(), body: { name: "deploy", scopes: ["links:read", "links:write"] } });
    expect(r.statusCode).toBe(201);
    checkResponse("/api-keys", "post", r);
    const { key, apiKey } = r.json();
    expect(key).toMatch(/^ab_[A-Za-z0-9]{8}_[A-Za-z0-9]{32}$/);
    expect(key.slice(3, 11)).toBe(apiKey.prefix);
    expect(apiKey.lastUsedAt).toBeNull();
    const [row] = await t.db.select().from(apiKeys).where(eq(apiKeys.id, apiKey.id));
    expect(row?.keyHash).toBe(sha256Hex(key));
    expect(JSON.stringify(row)).not.toContain(key);
    expect(row?.createdBy).toBe(s.userId);
    expect(row?.orgId).toBe(s.orgId);

    const list = await call(t.app, "GET", "/v1/api-keys", { cookie: s.cookie });
    expect(list.statusCode).toBe(200);
    checkResponse("/api-keys", "get", list);
    expect(JSON.stringify(list.json())).not.toContain(key.slice(12));
    const item = list.json().items.find((i: { id: string }) => i.id === apiKey.id);
    expect(item).toMatchObject({ name: "deploy", prefix: apiKey.prefix, scopes: ["links:read", "links:write"], createdBy: s.userId });

    const audit = await call(t.app, "GET", "/v1/audit-log", { cookie: s.cookie });
    const e = audit.json().items.find((i: { action: string }) => i.action === "apikey.create");
    expect(e).toBeTruthy();
    expect(JSON.stringify(audit.json())).not.toContain(key);
  });

  it("validates input (unknown scope, empty scopes, past expiry, no name) and needs a session", async () => {
    const bad = async (body: unknown) => call(t.app, "POST", "/v1/api-keys", { cookie: s.cookie, ip: rip(), body });
    for (const b of [{ name: "x", scopes: ["root"] }, { name: "x", scopes: [] }, { name: "", scopes: ["links:read"] }, { scopes: ["links:read"] }, { name: "x", scopes: ["links:read"], expiresAt: "2001-01-01T00:00:00Z" }]) {
      const r = await bad(b);
      expect(r.statusCode).toBe(400);
      checkResponse("/api-keys", "post", r);
    }
    expect((await call(t.app, "POST", "/v1/api-keys", { body: { name: "x", scopes: ["links:read"] } })).statusCode).toBe(401);
    expect((await call(t.app, "POST", "/v1/api-keys", { cookie: s.cookie, origin: "https://evil.example", body: { name: "x", scopes: ["links:read"] } })).statusCode).toBe(403);
  });

  it("revokes (204), is org-scoped (404 for others), and a revoked key stops working", async () => {
    const k = await mkKey(["links:read"]);
    expect((await call(t.app, "GET", "/v1/links", { headers: bearer(k.key) })).statusCode).toBe(200);
    const other = await register(t.app);
    const foreign = await call(t.app, "DELETE", `/v1/api-keys/${k.apiKey.id}`, { cookie: other.cookie });
    expect(foreign.statusCode).toBe(404);
    checkResponse("/api-keys/{id}", "delete", foreign);
    const del = await call(t.app, "DELETE", `/v1/api-keys/${k.apiKey.id}`, { cookie: s.cookie });
    expect(del.statusCode).toBe(204);
    expect((await call(t.app, "DELETE", `/v1/api-keys/${k.apiKey.id}`, { cookie: s.cookie })).statusCode).toBe(404);
    expect((await call(t.app, "DELETE", "/v1/api-keys/not-a-uuid", { cookie: s.cookie })).statusCode).toBe(404);
    const r = await call(t.app, "GET", "/v1/links", { headers: bearer(k.key) });
    expect(r.statusCode).toBe(401);
    const list = await call(t.app, "GET", "/v1/api-keys", { cookie: s.cookie });
    expect(list.json().items.some((i: { id: string }) => i.id === k.apiKey.id)).toBe(false);
    const audit = await call(t.app, "GET", "/v1/audit-log", { cookie: s.cookie });
    expect(audit.json().items.some((i: { action: string }) => i.action === "apikey.revoke")).toBe(true);
  });

  it("RBAC: only owner/admin manage keys", async () => {
    const o = await register(t.app);
    const k = await mkKey(["links:read"], o);
    for (const role of ["member", "viewer"] as const) {
      await setRole(t.db, o, role);
      for (const [m, url, body] of [
        ["GET", "/v1/api-keys", undefined],
        ["POST", "/v1/api-keys", { name: "x", scopes: ["links:read"] }],
        ["DELETE", `/v1/api-keys/${k.apiKey.id}`, undefined],
      ] as const) {
        const r = await call(t.app, m, url, { cookie: o.cookie, body });
        expect(r.statusCode, `${role} ${m} ${url}`).toBe(403);
        checkResponse(url.replace(/^\/v1/, "").replace(/\/[0-9a-f-]{36}$/, "/{id}"), m.toLowerCase(), r);
      }
    }
    await setRole(t.db, o, "admin");
    expect((await call(t.app, "GET", "/v1/api-keys", { cookie: o.cookie })).statusCode).toBe(200);
    await setRole(t.db, o, "owner");
  });
});

describe("api key authentication", () => {
  it("enforces scopes on every mapped route and acts within the creator's org", async () => {
    const o = await register(t.app);
    const ro = await mkKey(["links:read"], o);
    const rw = await mkKey(["links:read", "links:write"], o);
    const an = await mkKey(["analytics:read"], o);
    const wl = await mkKey(["whitelist:write"], o);

    const created = await call(t.app, "POST", "/v1/links", { headers: bearer(rw.key), body: { slug: `k-${Date.now()}`, destinationUrl: "https://example.com/x" } });
    expect(created.statusCode).toBe(201);
    const id = created.json().id as string;
    // CSRF unchanged: cookie-less bearer needs no Origin; with a bad Origin it is still refused.
    expect((await call(t.app, "POST", "/v1/links", { headers: bearer(rw.key), origin: "https://evil.example", body: { slug: "evil", destinationUrl: "https://example.com/x" } })).statusCode).toBe(403);

    expect((await call(t.app, "GET", "/v1/links", { headers: bearer(ro.key) })).statusCode).toBe(200);
    expect((await call(t.app, "GET", `/v1/links/${id}`, { headers: bearer(ro.key) })).statusCode).toBe(200);
    const denied = await call(t.app, "PATCH", `/v1/links/${id}`, { headers: bearer(ro.key), body: { title: "x" } });
    expect(denied.statusCode).toBe(403);
    expect(denied.json().error.code).toBe("insufficient_scope");
    checkResponse("/links/{id}", "patch", denied);
    expect((await call(t.app, "DELETE", `/v1/links/${id}`, { headers: bearer(ro.key) })).statusCode).toBe(403);
    expect((await call(t.app, "GET", "/v1/links", { headers: bearer(an.key) })).statusCode).toBe(403);
    expect((await call(t.app, "GET", "/v1/analytics/overview", { headers: bearer(ro.key) })).statusCode).toBe(403);
    expect((await call(t.app, "GET", "/v1/whitelist", { headers: bearer(ro.key) })).statusCode).toBe(403);
    expect((await call(t.app, "GET", "/v1/whitelist", { headers: bearer(wl.key) })).statusCode).toBe(200);
    const w = await call(t.app, "POST", "/v1/whitelist", { headers: bearer(wl.key), body: { cidr: "198.51.100.0/24" } });
    expect(w.statusCode).toBe(201);
    expect((await call(t.app, "POST", "/v1/whitelist", { headers: bearer(ro.key), body: { cidr: "198.51.100.0/24" } })).statusCode).toBe(403);

    // org isolation: the key sees only its org's links
    const foreign = await register(t.app);
    await call(t.app, "POST", "/v1/links", { cookie: foreign.cookie, body: { slug: `f-${Date.now()}`, destinationUrl: "https://example.com/f" } });
    const mine = (await call(t.app, "GET", "/v1/links", { headers: bearer(ro.key) })).json();
    expect(mine.items).toHaveLength(1);
    expect(mine.items[0].id).toBe(id);
  });

  it("refuses keys on session-only routes (auth, members, api-keys, admin, domains, audit-log, privacy)", async () => {
    const k = await mkKey(["links:read", "links:write", "analytics:read", "whitelist:write"]);
    const routes: [("GET" | "POST" | "PATCH" | "DELETE"), string][] = [
      ["GET", "/v1/auth/me"],
      ["POST", "/v1/auth/logout"],
      ["POST", "/v1/auth/totp/setup"],
      ["POST", "/v1/auth/totp/enable"],
      ["POST", "/v1/auth/totp/disable"],
      ["GET", "/v1/org/members"],
      ["POST", "/v1/org/members"],
      ["PATCH", `/v1/org/members/${s.userId}`],
      ["DELETE", `/v1/org/members/${s.userId}`],
      ["GET", "/v1/api-keys"],
      ["POST", "/v1/api-keys"],
      ["DELETE", `/v1/api-keys/${k.apiKey.id}`],
      ["GET", "/v1/admin/abuse/reports"],
      ["PATCH", `/v1/admin/abuse/reports/${k.apiKey.id}`],
      ["GET", "/v1/domains"],
      ["GET", "/v1/audit-log"],
      ["POST", "/v1/privacy/delete"],
      ["GET", "/v1/abuse/reports"],
    ];
    for (const [m, url] of routes) {
      const r = await call(t.app, m, url, { headers: bearer(k.key), ip: rip(), body: m === "GET" ? undefined : {} });
      expect(r.statusCode, `${m} ${url}`).toBe(403);
      expect(r.json().error.code).toBe("api_key_not_allowed");
    }
    // the rule applies to unmatched URLs too (no route -> 404, never a leak)
    expect([403, 404]).toContain((await call(t.app, "GET", "/v1/nope", { headers: bearer(k.key) })).statusCode);
  });

  it("rejects malformed, unknown, wrong-secret, expired keys with a generic 401", async () => {
    const k = await mkKey(["links:read"]);
    const wrong = `ab_${k.apiKey.prefix}_${"a".repeat(32)}`;
    for (const h of [wrong, "ab_zzzzzzzz_" + "b".repeat(32), "garbage", "ab_short_x", ""]) {
      const r = await call(t.app, "GET", "/v1/links", { headers: bearer(h) });
      expect(r.statusCode, h).toBe(401);
      expect(r.json().error.message).toBe("Authentication required");
    }
    // expiry
    const e = await mkKey(["links:read"], s, { expiresAt: new Date(Date.now() + 60_000).toISOString() });
    expect((await call(t.app, "GET", "/v1/links", { headers: bearer(e.key) })).statusCode).toBe(200);
    await t.db.update(apiKeys).set({ expiresAt: new Date(Date.now() - 1000) }).where(eq(apiKeys.id, e.apiKey.id));
    expect((await call(t.app, "GET", "/v1/links", { headers: bearer(e.key) })).statusCode).toBe(401);
    // Bearer wins over a valid cookie: a bad key is not rescued by the session
    expect((await call(t.app, "GET", "/v1/links", { headers: bearer(wrong), cookie: s.cookie })).statusCode).toBe(401);
  });

  it("tracks lastUsedAt and audit-logs use (at most once a minute per key)", async () => {
    const o = await register(t.app);
    const k = await mkKey(["links:read"], o);
    for (let i = 0; i < 3; i++) await call(t.app, "GET", "/v1/links", { headers: bearer(k.key) });
    const list = (await call(t.app, "GET", "/v1/api-keys", { cookie: o.cookie })).json();
    expect(list.items[0].lastUsedAt).toBeTruthy();
    const audit = (await call(t.app, "GET", "/v1/audit-log", { cookie: o.cookie })).json();
    expect(audit.items.filter((i: { action: string }) => i.action === "apikey.use")).toHaveLength(1);
  });

  it("acts with the creator's current role and dies when the creator leaves the org", async () => {
    const o = await register(t.app);
    const k = await mkKey(["links:write", "links:read"], o);
    await setRole(t.db, o, "viewer");
    const r = await call(t.app, "POST", "/v1/links", { headers: bearer(k.key), body: { slug: `v-${Date.now()}`, destinationUrl: "https://example.com/v" } });
    expect(r.statusCode).toBe(403); // viewer cannot mutate links
    await t.db.delete(memberships).where(eq(memberships.userId, o.userId));
    expect((await call(t.app, "GET", "/v1/links", { headers: bearer(k.key) })).statusCode).toBe(401);
  });

  it("applies a per-key rate limit (429 + Retry-After)", async () => {
    const t2 = await makeEnv({ AB_API_KEY_RATE_LIMIT: "3" });
    try {
      const o = await register(t2.app);
      const k = (await call(t2.app, "POST", "/v1/api-keys", { cookie: o.cookie, ip: rip(), body: { name: "rl", scopes: ["links:read"] } })).json();
      const codes: number[] = [];
      let last;
      for (let i = 0; i < 5; i++) {
        last = await call(t2.app, "GET", "/v1/links", { headers: bearer(k.key) });
        codes.push(last.statusCode);
      }
      expect(codes).toEqual([200, 200, 200, 429, 429]);
      expect(last?.headers["retry-after"]).toBeTruthy();
      expect(last?.json().error.code).toBe("rate_limited");
      // another key is unaffected
      const k2 = (await call(t2.app, "POST", "/v1/api-keys", { cookie: o.cookie, ip: rip(), body: { name: "rl2", scopes: ["links:read"] } })).json();
      expect((await call(t2.app, "GET", "/v1/links", { headers: bearer(k2.key) })).statusCode).toBe(200);
    } finally {
      await t2.app.close();
    }
  });
});
