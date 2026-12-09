/**
 * T-038: POST /v1/risk/login (credential-abuse scoring for the operator's own logins) and GET /v1/analytics/login-risk.
 * Exact expectations for every flag (stuffing, spray, velocity, new_device), the risk formula, hashing/privacy, per-key rate limit,
 * RBAC/scope matrix, and the end-to-end path event -> ingest parser -> ClickHouse -> analytics.
 */
import { createClient, type ClickHouseClient } from "@clickhouse/client";
import { hashIp } from "@antibot/contracts";
import { randomBytes } from "node:crypto";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { parseLoginRisk } from "../src/clickhouse/event.js";
import { runMigrations } from "../src/clickhouse/migrate.js";
import { call, makeEnv, register, setRole, type Session } from "./helpers.js";
import { rip } from "./keys-helpers.js";
import { checkResponse } from "./openapi.js";
import { makeEnvWithServices, waitFor, type Env2 } from "./t038-helpers.js";

const DB = `ab_t038_r${randomBytes(4).toString("hex")}`;
const chUp = await (async () => {
  try {
    const c = createClient({ url: "http://localhost:8123", username: "antibot", password: "antibot", request_timeout: 2000 });
    const ok = (await c.ping()).success;
    await c.close();
    return ok;
  } catch {
    return false;
  }
})();

let ch: ClickHouseClient;
let t: Env2;
beforeAll(async () => {
  ch = createClient({ url: "http://localhost:8123", username: "antibot", password: "antibot" });
  if (chUp) {
    await ch.command({ query: `DROP DATABASE IF EXISTS ${DB}` });
    await runMigrations(ch, DB);
  }
  t = await makeEnvWithServices({ AB_CLICKHOUSE_DB: DB, AB_API_KEY_RATE_LIMIT: "5000" }, ch);
}, 60_000);
afterAll(async () => {
  await t?.close();
  if (chUp) await ch.command({ query: `DROP DATABASE IF EXISTS ${DB}` }).catch(() => undefined);
  await ch.close();
});

const bearer = (key: string) => ({ authorization: `Bearer ${key}` });
async function newOrg() {
  const s = await register(t.app, "risk");
  const k = await call(t.app, "POST", "/v1/api-keys", { cookie: s.cookie, ip: rip(), body: { name: "risk", scopes: ["risk:write", "analytics:read"] } });
  expect(k.statusCode).toBe(201);
  return { s, key: k.json().key as string };
}
interface Body {
  username: string;
  ip?: string;
  ipHash?: string;
  outcome: "attempt" | "success" | "failure";
  passwordFingerprint?: string;
  deviceId?: string;
  userAgent?: string;
}
const score = (key: string, b: Body) => call(t.app, "POST", "/v1/risk/login", { headers: bearer(key), body: b });
type Verdict = { risk: number; flags: string[]; action: string; requestId: string };
async function sc(key: string, b: Body): Promise<Verdict> {
  const r = await score(key, b);
  expect(r.statusCode, r.body).toBe(200);
  checkResponse("/risk/login", "post", r);
  return r.json();
}
const IP = (n: number) => `203.0.113.${n}`;

describe("risk formula and flags (exact)", () => {
  it("a legitimate user with a typo: failure then success, never flagged", async () => {
    const { key } = await newOrg();
    const a = await sc(key, { username: "alice@example.com", ip: IP(7), outcome: "failure", deviceId: "dev-A" });
    expect(a).toMatchObject({ risk: 3, flags: [], action: "allow" });
    const b = await sc(key, { username: "alice@example.com", ip: IP(7), outcome: "success", deviceId: "dev-A" });
    expect(b).toMatchObject({ risk: 3, flags: [], action: "allow" });
    const c = await sc(key, { username: "alice@example.com", ip: IP(7), outcome: "attempt", deviceId: "dev-A" });
    expect(c).toMatchObject({ risk: 0, flags: [], action: "allow" }); // the success cleared the streak
  });

  it("stuffing: >= 10 usernames from one ip with a low success ratio -> challenge (45 + failure pressure)", async () => {
    const { key } = await newOrg();
    const out: Verdict[] = [];
    for (let i = 0; i < 10; i++) out.push(await sc(key, { username: `user${i}@example.com`, ip: IP(9), outcome: "failure" }));
    expect(out.slice(0, 9).every((v) => v.flags.length === 0 && v.risk === 3 && v.action === "allow")).toBe(true);
    expect(out[9]).toMatchObject({ risk: 48, flags: ["stuffing"], action: "challenge" });
  });

  it("stuffing is not flagged when most of the attempts succeed (a busy office NAT)", async () => {
    const { key } = await newOrg();
    let last!: Verdict;
    for (let i = 0; i < 12; i++) last = await sc(key, { username: `staff${i}@example.com`, ip: IP(10), outcome: "success" });
    expect(last).toMatchObject({ risk: 0, flags: [], action: "allow" });
  });

  it("stuffing by device id across ips", async () => {
    const { key } = await newOrg();
    let last!: Verdict;
    for (let i = 0; i < 10; i++) last = await sc(key, { username: `d${i}@example.com`, ip: IP(20 + i), outcome: "failure", deviceId: "farm-device" });
    expect(last).toMatchObject({ risk: 48, flags: ["stuffing"], action: "challenge" });
  });

  it("spray: one password fingerprint across 5 usernames in 1 h (from different ips) -> challenge", async () => {
    const { key } = await newOrg();
    const out: Verdict[] = [];
    for (let i = 0; i < 5; i++) out.push(await sc(key, { username: `s${i}@example.com`, ip: IP(40 + i), outcome: "failure", passwordFingerprint: "fp-shared-7d79" }));
    expect(out.slice(0, 4).map((v) => v.flags)).toEqual([[], [], [], []]);
    expect(out[4]).toMatchObject({ risk: 43, flags: ["spray"], action: "challenge" });
    // a different fingerprint is a different counter
    expect(await sc(key, { username: "s9@example.com", ip: IP(60), outcome: "failure", passwordFingerprint: "fp-other" })).toMatchObject({ flags: [], risk: 3 });
  });

  it("stuffing + spray together -> block", async () => {
    const { key } = await newOrg();
    let last!: Verdict;
    for (let i = 0; i < 10; i++) last = await sc(key, { username: `m${i}@example.com`, ip: IP(70), outcome: "failure", passwordFingerprint: "fp-both" });
    expect(last.flags.sort()).toEqual(["spray", "stuffing"]);
    expect(last).toMatchObject({ risk: 88, action: "block" });
  });

  it("velocity: 5 failures of one username in 10 minutes -> challenge (25 + 15)", async () => {
    const { key } = await newOrg();
    const risks: number[] = [];
    let last!: Verdict;
    for (let i = 0; i < 5; i++) {
      last = await sc(key, { username: "bob@example.com", ip: IP(80 + i), outcome: "failure" });
      risks.push(last.risk);
    }
    expect(risks).toEqual([3, 6, 9, 12, 40]);
    expect(last).toMatchObject({ flags: ["velocity"], action: "challenge" });
  });

  it("velocity: 30 observations from one ip within a minute", async () => {
    const { key } = await newOrg();
    // The counter is per wall-clock minute; if the loop straddles a minute boundary, repeat once from another ip.
    let last!: Verdict;
    for (const ip of [IP(99), IP(98)]) {
      for (let i = 0; i < 30; i++) last = await sc(key, { username: "carol@example.com", ip, outcome: "success" });
      if (last.flags.includes("velocity")) break;
    }
    expect(last).toMatchObject({ risk: 25, flags: ["velocity"], action: "allow" });
  });

  it("new_device: a known user on an unknown device (+15); the first device ever is not flagged", async () => {
    const { key } = await newOrg();
    expect(await sc(key, { username: "dave@example.com", ip: IP(110), outcome: "success", deviceId: "laptop" })).toMatchObject({ flags: [], risk: 0 });
    expect(await sc(key, { username: "dave@example.com", ip: IP(110), outcome: "attempt", deviceId: "laptop" })).toMatchObject({ flags: [], risk: 0 });
    const nd = await sc(key, { username: "dave@example.com", ip: IP(111), outcome: "attempt", deviceId: "phone" });
    expect(nd).toMatchObject({ flags: ["new_device"], risk: 15, action: "allow" });
    // a failure on the new device does not make it known; success does
    expect(await sc(key, { username: "dave@example.com", ip: IP(111), outcome: "failure", deviceId: "phone" })).toMatchObject({ flags: ["new_device"], risk: 18 });
    await sc(key, { username: "dave@example.com", ip: IP(111), outcome: "success", deviceId: "phone" });
    expect(await sc(key, { username: "dave@example.com", ip: IP(111), outcome: "attempt", deviceId: "phone" })).toMatchObject({ flags: [], risk: 0 });
  });

  it("state is per org: the same username/ip/fingerprint in another org starts from zero", async () => {
    const a = await newOrg();
    const b = await newOrg();
    for (let i = 0; i < 5; i++) await sc(a.key, { username: `x${i}@example.com`, ip: IP(120), outcome: "failure", passwordFingerprint: "fp-x" });
    expect((await sc(a.key, { username: "x9@example.com", ip: IP(120), outcome: "failure", passwordFingerprint: "fp-x" })).flags).toContain("spray");
    expect(await sc(b.key, { username: "x9@example.com", ip: IP(120), outcome: "failure", passwordFingerprint: "fp-x" })).toMatchObject({ flags: [], risk: 3 });
  });

  it("accepts ipHash as given and rejects a request with neither ip nor ipHash", async () => {
    const { key } = await newOrg();
    expect(await sc(key, { username: "e@example.com", ipHash: "operator-hash-0123456789", outcome: "attempt" })).toMatchObject({ risk: 0 });
    const bad = await score(key, { username: "e@example.com", outcome: "attempt" });
    expect(bad.statusCode).toBe(400);
    expect((await score(key, { username: "e@example.com", ip: "not-an-ip", outcome: "attempt" })).statusCode).toBe(400);
    expect((await score(key, { username: "", ip: IP(1), outcome: "attempt" })).statusCode).toBe(400);
    expect((await score(key, { username: "e", ip: IP(1), outcome: "nope" as "attempt" })).statusCode).toBe(400);
  });
});

describe("privacy: hashing, events, Redis", () => {
  it("publishes a parseable LoginRiskEvent with keyed hashes only; Redis keys hold no raw username/ip/fingerprint/device", async () => {
    const { s, key } = await newOrg();
    t.nats.msgs.splice(0);
    const body: Body = {
      username: "Mallory.Secret@Example.com", ip: "198.51.100.77", outcome: "failure", passwordFingerprint: "opaque-fp-RAW-123",
      deviceId: "device-RAW-777", userAgent: "Mozilla/5.0 RAW-UA-MARKER",
    };
    const v = await sc(key, body);
    await waitFor(() => t.nats.msgs.length === 1);
    const m = t.nats.msgs[0]!;
    expect(m.subject).toBe("ab.events.login.v1");
    const parsed = parseLoginRisk(m.data);
    expect(parsed.ok, JSON.stringify(parsed)).toBe(true);
    const ev = JSON.parse(m.data) as Record<string, unknown>;
    expect(ev).toMatchObject({ org_id: s.orgId, request_id: v.requestId, outcome: "failure", risk: v.risk, action: v.action });
    expect(ev.ip_hash).toBe(hashIp("dev-only-ip-hash-key-0123456789abcdef", "198.51.100.77"));
    expect(ev.user_hash).toMatch(/^[0-9a-f]{64}$/);
    expect(ev.pw_fp_hash).toMatch(/^[0-9a-f]{16}$/);
    for (const raw of ["mallory", "Mallory", "198.51.100.77", "opaque-fp-RAW-123", "device-RAW-777", "RAW-UA-MARKER"]) expect(m.data).not.toContain(raw);
    const keys = await t.redis.keys("ab:login:*");
    expect(keys.length).toBeGreaterThan(0);
    for (const k of keys) {
      for (const raw of ["mallory", "Mallory", "198.51.100.77", "opaque-fp-RAW-123", "device-RAW-777"]) expect(k).not.toContain(raw);
      expect(await t.redis.ttl(k)).not.toBe(-1);
    }
    const logs = t.logs.join("\n");
    for (const raw of ["mallory", "198.51.100.77", "opaque-fp-RAW-123", "device-RAW-777", "RAW-UA-MARKER"]) expect(logs.toLowerCase()).not.toContain(raw.toLowerCase());
  });

  it("the same username hashes differently in different orgs", async () => {
    const a = await newOrg();
    const b = await newOrg();
    t.nats.msgs.splice(0);
    await sc(a.key, { username: "same@example.com", ip: IP(5), outcome: "attempt" });
    await sc(b.key, { username: "same@example.com", ip: IP(5), outcome: "attempt" });
    await waitFor(() => t.nats.msgs.length === 2);
    const [e1, e2] = t.nats.events();
    expect(e1?.user_hash).not.toBe(e2?.user_hash);
  });
});

describe("RBAC and API key scopes", () => {
  let owner: Session;
  let key: string;
  let readKey: string;
  beforeAll(async () => {
    const o = await newOrg();
    owner = o.s;
    key = o.key;
    const k = await call(t.app, "POST", "/v1/api-keys", { cookie: owner.cookie, ip: rip(), body: { name: "ro", scopes: ["links:read"] } });
    readKey = k.json().key;
  });
  const b: Body = { username: "rbac@example.com", ip: IP(3), outcome: "attempt" };

  it("unauthenticated -> 401; wrong scope -> 403 insufficient_scope; risk:write -> 200", async () => {
    expect((await call(t.app, "POST", "/v1/risk/login", { body: b })).statusCode).toBe(401);
    const w = await score(readKey, b);
    expect(w.statusCode).toBe(403);
    expect(w.json().error.code).toBe("insufficient_scope");
    expect((await score(key, b)).statusCode).toBe(200);
  });

  it("a risk:write key cannot reach other routes", async () => {
    const r = await call(t.app, "GET", "/v1/links", { headers: bearer(key) });
    expect(r.statusCode).toBe(403);
    const a = await call(t.app, "GET", "/v1/alerts/rules", { headers: bearer(key) });
    expect(a.statusCode).toBe(403);
  });

  it("session: viewer 403, member and above 200", async () => {
    const s = await register(t.app, "rbac");
    await setRole(t.db, s, "viewer");
    const v = await call(t.app, "POST", "/v1/risk/login", { cookie: s.cookie, ip: rip(), body: b });
    expect(v.statusCode).toBe(403);
    for (const role of ["member", "admin", "owner"] as const) {
      await setRole(t.db, s, role);
      const r = await call(t.app, "POST", "/v1/risk/login", { cookie: s.cookie, ip: rip(), body: b });
      expect(r.statusCode, role).toBe(200);
    }
  });

  it("requires JSON and an allowed Origin for sessions like every mutation", async () => {
    const r = await call(t.app, "POST", "/v1/risk/login", { cookie: owner.cookie, ip: rip(), body: b, origin: "https://evil.example" });
    expect(r.statusCode).toBe(403);
  });

  it("per-key rate limit: the 4th call within a minute answers 429", async () => {
    const small = await makeEnv({ AB_API_KEY_RATE_LIMIT: "3" }, { logger: false });
    try {
      const s = await register(small.app, "rl");
      const k = await call(small.app, "POST", "/v1/api-keys", { cookie: s.cookie, ip: rip(), body: { name: "x", scopes: ["risk:write"] } });
      const kk = k.json().key as string;
      const codes: number[] = [];
      for (let i = 0; i < 4; i++) codes.push((await call(small.app, "POST", "/v1/risk/login", { headers: bearer(kk), body: b })).statusCode);
      expect(codes).toEqual([200, 200, 200, 429]);
    } finally {
      await small.close();
    }
  });
});

describe.skipIf(!chUp)("GET /v1/analytics/login-risk (ClickHouse)", () => {
  it("summarises the org's events: totals, flag counts, series; other orgs are invisible", async () => {
    const a = await newOrg();
    const other = await newOrg();
    t.nats.msgs.splice(0);
    const calls: Body[] = [];
    for (let i = 0; i < 10; i++) calls.push({ username: `an${i}@example.com`, ip: IP(150), outcome: "failure", passwordFingerprint: "fp-an" });
    calls.push({ username: "an0@example.com", ip: IP(151), outcome: "success" });
    for (const c of calls) await sc(a.key, c);
    await sc(other.key, { username: "zz@example.com", ip: IP(152), outcome: "failure" });
    await waitFor(() => t.nats.msgs.length === calls.length + 1);
    // ingest path: parse -> ClickHouse
    const rows = t.nats.msgs.map((m) => {
      const p = parseLoginRisk(m.data);
      if (!p.ok) throw new Error(p.reason);
      return p.row;
    });
    await ch.insert({ table: `${DB}.login_risk_events`, values: rows, format: "JSONEachRow" });
    const res = await call(t.app, "GET", "/v1/analytics/login-risk", { headers: bearer(a.key) });
    expect(res.statusCode, res.body).toBe(200);
    checkResponse("/analytics/login-risk", "get", res);
    const j = res.json();
    expect(j.totals).toEqual({ attempts: 11, failures: 10, successes: 1, challenged: expect.any(Number), blocked: expect.any(Number) });
    const flags = Object.fromEntries((j.flags as { flag: string; count: number }[]).map((f) => [f.flag, f.count]));
    expect(flags.stuffing).toBeGreaterThanOrEqual(1);
    expect(j.series.reduce((n: number, p: { attempts: number }) => n + p.attempts, 0)).toBe(11);
    // the other org only sees its own single event
    const o = await call(t.app, "GET", "/v1/analytics/login-risk", { headers: bearer(other.key) });
    expect(o.json().totals.attempts).toBe(1);
    // bad range
    expect((await call(t.app, "GET", "/v1/analytics/login-risk", { cookie: a.s.cookie, query: { from: "2030-01-02T00:00:00Z", to: "2030-01-01T00:00:00Z" } })).statusCode).toBe(400);
    expect((await call(t.app, "GET", "/v1/analytics/login-risk", {})).statusCode).toBe(401);
  });
});
