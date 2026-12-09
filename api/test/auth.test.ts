import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { call, cookieOf, makeEnv, register, setRole, uniq, type TestEnv } from "./helpers.js";
import { checkResponse } from "./openapi.js";

let t: TestEnv;
beforeAll(async () => {
  t = await makeEnv();
});
afterAll(async () => {
  await t.close();
});

describe("auth", () => {
  it("registers (org + owner), sets a signed httpOnly cookie, and /me works", async () => {
    const email = `${uniq()}@example.com`;
    const res = await call(t.app, "POST", "/v1/auth/register", {
      body: { email, password: "correct-horse-battery", name: "Alice", orgName: "Acme" },
      ip: "10.0.0.1",
    });
    expect(res.statusCode).toBe(201);
    checkResponse("/auth/register", "post", res);
    expect(res.json().role).toBe("owner");
    const set = String(res.headers["set-cookie"]);
    expect(set).toMatch(/ab_session=/);
    expect(set).toMatch(/HttpOnly/i);
    expect(set).toMatch(/SameSite=Lax/i);
    expect(set).toMatch(/Secure/i); // AB_ENV=prod
    const cookie = cookieOf(res);
    expect(JSON.stringify(res.json())).not.toMatch(/password/i);

    const me = await call(t.app, "GET", "/v1/auth/me", { cookie });
    expect(me.statusCode).toBe(200);
    checkResponse("/auth/me", "get", me);
    expect(me.json().user.email).toBe(email);

    // session is in Redis with a sliding TTL ~7d
    const sid = decodeURIComponent(cookie.split("=")[1] ?? "").split(".")[0] ?? "";
    const ttl = await t.redis.ttl(`ab:sess:${sid}`);
    expect(ttl).toBeGreaterThan(6 * 24 * 3600);
  });

  it("rejects duplicate email (409) and short passwords (400)", async () => {
    const s = await register(t.app);
    const dup = await call(t.app, "POST", "/v1/auth/register", {
      body: { email: s.email, password: "correct-horse-battery", name: "X", orgName: "Y" },
      ip: "10.0.0.2",
    });
    expect(dup.statusCode).toBe(409);
    checkResponse("/auth/register", "post", dup);
    const short = await call(t.app, "POST", "/v1/auth/register", {
      body: { email: `${uniq()}@example.com`, password: "short", name: "X", orgName: "Y" },
      ip: "10.0.0.2",
    });
    expect(short.statusCode).toBe(400);
    checkResponse("/auth/register", "post", short);
  });

  it("logs in, logs out and invalidates the session", async () => {
    const s = await register(t.app);
    const login = await call(t.app, "POST", "/v1/auth/login", {
      body: { email: s.email.toUpperCase(), password: "correct-horse-battery" },
      ip: "10.1.0.1",
    });
    expect(login.statusCode).toBe(200);
    checkResponse("/auth/login", "post", login);
    const cookie = cookieOf(login);
    const out = await call(t.app, "POST", "/v1/auth/logout", { cookie });
    expect(out.statusCode).toBe(204);
    const me = await call(t.app, "GET", "/v1/auth/me", { cookie });
    expect(me.statusCode).toBe(401);
    checkResponse("/auth/me", "get", me);
  });

  it("gives the same generic error for wrong password and unknown user", async () => {
    const s = await register(t.app);
    const bad = await call(t.app, "POST", "/v1/auth/login", { body: { email: s.email, password: "wrong-password!" }, ip: "10.1.0.2" });
    const unk = await call(t.app, "POST", "/v1/auth/login", { body: { email: "nobody@example.com", password: "wrong-password!" }, ip: "10.1.0.2" });
    expect(bad.statusCode).toBe(401);
    expect(unk.statusCode).toBe(401);
    expect(bad.json()).toEqual(unk.json());
    checkResponse("/auth/login", "post", bad);
  });

  it("rate-limits login to 10/min per IP hash (then 429)", async () => {
    const ip = "10.77.7.7";
    const codes: number[] = [];
    for (let i = 0; i < 12; i++) {
      const r = await call(t.app, "POST", "/v1/auth/login", { body: { email: "x@example.com", password: "nope-nope-nope" }, ip });
      codes.push(r.statusCode);
      if (i === 11) {
        expect(r.json().error.code).toBe("rate_limited");
        checkResponse("/auth/login", "post", r);
      }
    }
    expect(codes.slice(0, 10).every((c) => c === 401)).toBe(true);
    expect(codes.slice(10)).toEqual([429, 429]);
    // another client is unaffected
    const other = await call(t.app, "POST", "/v1/auth/login", { body: { email: "x@example.com", password: "nope-nope-nope" }, ip: "10.77.7.8" });
    expect(other.statusCode).toBe(401);
  });
});

describe("request guards", () => {
  it("unauthenticated requests get 401", async () => {
    for (const [m, u] of [
      ["GET", "/v1/links"],
      ["POST", "/v1/links"],
      ["GET", "/v1/domains"],
      ["GET", "/v1/whitelist"],
      ["GET", "/v1/audit-log"],
      ["GET", "/v1/auth/me"],
    ] as const) {
      const r = await call(t.app, m, u, { body: m === "POST" ? { destinationUrl: "https://example.com/" } : undefined });
      expect(r.statusCode, `${m} ${u}`).toBe(401);
    }
  });

  it("rejects bad Origin with 403 and cookie requests without Origin", async () => {
    const s = await register(t.app);
    const body = { destinationUrl: "https://example.com/a" };
    const bad = await call(t.app, "POST", "/v1/links", { cookie: s.cookie, body, origin: "https://evil.example" });
    expect(bad.statusCode).toBe(403);
    expect(bad.json().error.code).toBe("bad_origin");
    const none = await call(t.app, "POST", "/v1/links", { cookie: s.cookie, body, origin: null });
    expect(none.statusCode).toBe(403);
    const ok = await call(t.app, "POST", "/v1/links", { cookie: s.cookie, body });
    expect(ok.statusCode).toBe(201);
  });

  it("requires a JSON content type on mutations", async () => {
    const s = await register(t.app);
    const res = await t.app.inject({
      method: "POST",
      url: "/v1/links",
      headers: { cookie: s.cookie, origin: "http://localhost:3000", "content-type": "text/plain" },
      payload: "destinationUrl=https://example.com",
    });
    expect(res.statusCode).toBe(415);
    const bad = await t.app.inject({
      method: "POST",
      url: "/v1/links",
      headers: { cookie: s.cookie, origin: "http://localhost:3000", "content-type": "application/json" },
      payload: "{not json",
    });
    expect(bad.statusCode).toBe(400);
  });

  it("viewers cannot mutate (403) but can read; demotion applies immediately", async () => {
    const s = await register(t.app);
    const created = await call(t.app, "POST", "/v1/links", { cookie: s.cookie, body: { destinationUrl: "https://example.com/v" } });
    expect(created.statusCode).toBe(201);
    await setRole(t.db, s, "viewer");
    const post = await call(t.app, "POST", "/v1/links", { cookie: s.cookie, body: { destinationUrl: "https://example.com/v2" } });
    expect(post.statusCode).toBe(403);
    checkResponse("/links", "post", post);
    const del = await call(t.app, "DELETE", `/v1/links/${created.json().id}`, { cookie: s.cookie });
    expect(del.statusCode).toBe(403);
    const get = await call(t.app, "GET", `/v1/links/${created.json().id}`, { cookie: s.cookie });
    expect(get.statusCode).toBe(200);
    const audit = await call(t.app, "GET", "/v1/audit-log", { cookie: s.cookie });
    expect(audit.statusCode).toBe(403);
  });
});
