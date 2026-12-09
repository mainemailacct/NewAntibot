/**
 * T-038: platform login hardening (architecture 16.7) and breached-password checks on every password-set path.
 * Credential stuffing, password spray, a legitimate user with a typo, temporary lockouts, generic responses, LoginRiskEvent per attempt,
 * no secrets in logs/Redis/events, HIBP at register + accept-invite against a fake range server.
 */
import { createHash } from "node:crypto";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { parseLoginRisk } from "../src/clickhouse/event.js";
import { LOGIN_LOCK } from "../src/modules/auth/index.js";
import { call, cookieOf, uniq } from "./helpers.js";
import { rip } from "./keys-helpers.js";
import { makeEnvWithServices, waitFor, type Env2 } from "./t038-helpers.js";

let t: Env2;
beforeAll(async () => {
  t = await makeEnvWithServices();
});
afterAll(async () => {
  await t.close();
});

const PW = "correct-horse-battery";
const mkUser = async (pw = PW) => {
  const email = `${uniq("lg")}@example.com`;
  const r = await call(t.app, "POST", "/v1/auth/register", { ip: rip(), body: { email, password: pw, name: "T", orgName: `Org ${uniq()}` } });
  expect(r.statusCode).toBe(201);
  return email;
};
const login = (email: string, password: string, ip: string) => call(t.app, "POST", "/v1/auth/login", { ip, body: { email, password } });
/** Clear the 10/min route rate limiter (not under test here) so a scenario can exceed it. */
const clearRl = async () => {
  const ks = await t.redis.keys("ab:rl:*");
  if (ks.length) await t.redis.del(...ks);
};
const events = async (n: number) => {
  await waitFor(() => t.nats.msgs.length >= n);
  return t.nats.events();
};
const fresh = () => t.nats.msgs.splice(0);

describe("legitimate user with a typo", () => {
  it("is never flagged or locked; the success clears the failure streak", async () => {
    // A password of its own: the suite shares PW across many accounts, which would (rightly) look like a spray.
    const own = `typo-${uniq("pw")}-correct`;
    const email = await mkUser(own);
    const ip = rip();
    fresh();
    const bad = await login(email, `${own}x`, ip);
    expect(bad.statusCode).toBe(401);
    const ok = await login(email, own, ip);
    expect(ok.statusCode).toBe(200);
    const ev = await events(2);
    expect(ev.map((e) => [e.outcome, e.flags, e.action])).toEqual([["failure", [], "allow"], ["success", [], "allow"]]);
    expect(ev.map((e) => e.risk)).toEqual([3, 3]);
    // another typo later starts from zero again
    const again = await login(email, "nope-nope-nope", ip);
    expect(again.statusCode).toBe(401);
    expect((await events(3))[2]?.risk).toBe(3);
  });

  it("answers identically for an unknown account and a wrong password (generic)", async () => {
    const email = await mkUser();
    const a = await login(email, "wrong-password-1", rip());
    const b = await login(`${uniq("ghost")}@example.com`, "wrong-password-1", rip());
    expect(a.statusCode).toBe(401);
    expect(b.statusCode).toBe(401);
    expect(a.json()).toEqual(b.json());
  });
});

describe("credential stuffing (one ip, many accounts)", () => {
  it("flags at the 10th distinct username, then blocks the ip temporarily with a generic 429", async () => {
    const ip = rip();
    const victim = await mkUser();
    await clearRl();
    fresh();
    for (let i = 0; i < 9; i++) expect((await login(`${uniq("st")}@example.com`, `guess-${i}-abcdef`, ip)).statusCode).toBe(401);
    let ev = await events(9);
    expect(ev.every((e) => (e.flags as string[]).length === 0 && e.action === "allow")).toBe(true);
    expect((await login(`${uniq("st")}@example.com`, "guess-9-abcdef", ip)).statusCode).toBe(401);
    ev = await events(10);
    const tenth = ev[9]!;
    expect(tenth.flags).toEqual(["stuffing"]);
    expect(tenth.risk).toBe(48); // 45 + 3 (one failure for this username)
    expect(tenth.action).toBe("challenge");
    await clearRl();
    // The ip is locked now (5 minutes, temporary): even the right password of a real account answers 429.
    const locked = await login(victim, PW, ip);
    expect(locked.statusCode).toBe(429);
    expect(Number(locked.headers["retry-after"])).toBeGreaterThan(0);
    expect(Number(locked.headers["retry-after"])).toBeLessThanOrEqual(LOGIN_LOCK.ipChallengeSeconds);
    const ipKey = (await t.redis.keys("ab:login:lock:ip:*"))[0]!;
    expect(await t.redis.ttl(ipKey)).toBeGreaterThan(0); // never permanent
    // other ips are unaffected; the lock goes away on its own (simulated by deleting the key)
    expect((await login(victim, PW, rip())).statusCode).toBe(200);
    await t.redis.del(ipKey);
    expect((await login(victim, PW, ip)).statusCode).toBe(200);
  });
});

describe("password spray (one password, many accounts, many ips)", () => {
  it("flags the 5th account hit with the same password fingerprint", async () => {
    const users = [await mkUser(), await mkUser(), await mkUser(), await mkUser(), await mkUser()];
    const SPRAY = "Summer2026!spray";
    fresh();
    for (const u of users) expect((await login(u, SPRAY, rip())).statusCode).toBe(401);
    const ev = await events(5);
    expect(ev.slice(0, 4).map((e) => e.flags)).toEqual([[], [], [], []]);
    expect(ev[4]?.flags).toEqual(["spray"]);
    expect(ev[4]?.risk).toBe(43);
    expect(ev[4]?.action).toBe("challenge");
    // only the keyed, truncated fingerprint is stored: 16 hex chars, identical for all five
    expect(new Set(ev.map((e) => e.pw_fp_hash)).size).toBe(1);
    expect(ev[0]?.pw_fp_hash).toMatch(/^[0-9a-f]{16}$/);
    expect(JSON.stringify(ev)).not.toContain(SPRAY);
    // the legitimate password of a sprayed account still works from a clean ip
    expect((await login(users[0]!, PW, rip())).statusCode).toBe(200);
  });
});

describe("account lockout is temporary", () => {
  it("locks one account after 20 failures from different ips, answers 429, and expires", async () => {
    const email = await mkUser();
    fresh();
    for (let i = 0; i < 20; i++) expect((await login(email, `wrong-password-${i}`, rip())).statusCode).toBe(401);
    const ev = await events(20);
    expect(ev.map((e) => (e.flags as string[]).includes("velocity"))).toEqual([false, false, false, false, ...Array<boolean>(16).fill(true)]);
    expect(await t.redis.keys("ab:login:lock:acct:*")).toHaveLength(1);
    const r = await login(email, PW, rip());
    expect(r.statusCode).toBe(429);
    expect(r.json().error.code).toBe("rate_limited");
    const keys = await t.redis.keys("ab:login:lock:acct:*");
    expect(keys.length).toBeGreaterThan(0);
    for (const k of keys) {
      const ttl = await t.redis.ttl(k);
      expect(ttl).toBeGreaterThan(0);
      expect(ttl).toBeLessThanOrEqual(LOGIN_LOCK.accountSeconds);
    }
    await t.redis.del(...keys); // = the TTL elapsing
    expect((await login(email, PW, rip())).statusCode).toBe(200);
  });
});

describe("every attempt emits a LoginRiskEvent on ab.events.login.v1; no secrets anywhere", () => {
  it("events parse, hash everything, and nothing leaks into Redis keys or logs", async () => {
    const email = await mkUser();
    const SECRET_PW = "Tr0ub4dor&3-unique-marker";
    const ip = rip();
    fresh();
    await login(email, SECRET_PW, ip);
    await login(email, PW, ip);
    await events(2);
    const msgs = t.nats.msgs.slice();
    expect(msgs.every((m) => m.subject === "ab.events.login.v1")).toBe(true);
    for (const m of msgs) {
      const p = parseLoginRisk(m.data);
      expect(p.ok, JSON.stringify(p)).toBe(true);
      expect(JSON.parse(m.data).org_id).toBe("_platform");
      for (const raw of [email, SECRET_PW, PW, ip, email.split("@")[0]!]) expect(m.data).not.toContain(raw);
    }
    const keys = await t.redis.keys("ab:login:*");
    expect(keys.length).toBeGreaterThan(0);
    for (const k of keys) {
      for (const raw of [email, SECRET_PW, ip]) expect(k).not.toContain(raw);
      expect(await t.redis.ttl(k)).not.toBe(-1); // every login key expires (no permanent state)
    }
    const logs = t.logs.join("\n");
    for (const raw of [SECRET_PW, PW, "$argon2", ip, createHash("sha1").update(SECRET_PW).digest("hex")]) expect(logs).not.toContain(raw);
    expect(logs).not.toContain(email);
  });
});

describe("breached passwords on every password-set path", () => {
  const sha1 = (p: string) => createHash("sha1").update(p).digest("hex").toUpperCase();
  const BREACHED = "password12345";
  let range: Server;
  let base = "";
  const seen: string[] = [];
  let mode: "ok" | "down" = "ok";
  let b: Env2;
  beforeAll(async () => {
    range = createServer((req, res) => {
      seen.push(`${req.url ?? ""}|${String(req.headers["add-padding"])}`);
      if (mode === "down") return void res.destroy();
      const prefix = (req.url ?? "").split("/").pop() ?? "";
      const lines = [`${"0".repeat(35)}:0`, `${"1".repeat(35)}:5`];
      if (sha1(BREACHED).startsWith(prefix)) lines.push(`${sha1(BREACHED).slice(5)}:3730471`);
      res.end(lines.join("\r\n"));
    });
    await new Promise<void>((r) => range.listen(0, "127.0.0.1", r));
    base = `http://127.0.0.1:${(range.address() as AddressInfo).port}`;
    b = await makeEnvWithServices({ AB_HIBP_ENABLED: "1", AB_HIBP_API_BASE: base });
  });
  afterAll(async () => {
    await b.close();
    await new Promise((r) => range.close(r));
  });

  it("register: breached -> 400 breached_password; clean -> 201; only the 5-hex prefix is sent", async () => {
    const email = `${uniq("hb")}@example.com`;
    const bad = await call(b.app, "POST", "/v1/auth/register", { ip: rip(), body: { email, password: BREACHED, name: "T", orgName: "O" } });
    expect(bad.statusCode).toBe(400);
    expect(bad.json().error.code).toBe("breached_password");
    const ok = await call(b.app, "POST", "/v1/auth/register", { ip: rip(), body: { email, password: "an-uncommon-passphrase-7", name: "T", orgName: "O" } });
    expect(ok.statusCode).toBe(201);
    expect(seen.length).toBeGreaterThanOrEqual(2);
    for (const s of seen) expect(s).toMatch(/^\/range\/[0-9A-F]{5}\|true$/);
    expect(seen[0]).toBe(`/range/${sha1(BREACHED).slice(0, 5)}|true`);
  });

  it("accept-invite: breached -> 400 and the invite stays usable", async () => {
    const owner = await call(b.app, "POST", "/v1/auth/register", { ip: rip(), body: { email: `${uniq("ow")}@example.com`, password: "an-uncommon-passphrase-8", name: "O", orgName: "O" } });
    const cookie = cookieOf(owner);
    const inv = await call(b.app, "POST", "/v1/org/members", { cookie, ip: rip(), body: { email: `${uniq("iv")}@example.com`, name: "I", role: "member" } });
    expect(inv.statusCode).toBe(201);
    const token = new URL(inv.json().inviteUrl).searchParams.get("token") ?? "";
    const bad = await call(b.app, "POST", "/v1/auth/accept-invite", { ip: rip(), body: { token, password: BREACHED, name: "I" } });
    expect(bad.statusCode).toBe(400);
    expect(bad.json().error.code).toBe("breached_password");
    const good = await call(b.app, "POST", "/v1/auth/accept-invite", { ip: rip(), body: { token, password: "an-uncommon-passphrase-9", name: "I" } });
    expect(good.statusCode).toBe(200);
  });

  it("fails open (accepted, logged without the password) when the range API is unreachable", async () => {
    mode = "down";
    const r = await call(b.app, "POST", "/v1/auth/register", { ip: rip(), body: { email: `${uniq("fo")}@example.com`, password: BREACHED, name: "T", orgName: "O" } });
    expect(r.statusCode).toBe(201);
    mode = "ok";
    const logs = b.logs.join("\n");
    expect(logs).toContain("fail open");
    expect(logs).not.toContain(BREACHED);
    expect(logs).not.toContain(sha1(BREACHED));
  });
});
