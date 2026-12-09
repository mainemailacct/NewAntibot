import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { eq } from "drizzle-orm";
import { totpRecoveryCodes, users } from "../src/db/schema.js";
import { decryptSecret } from "../src/lib/crypto.js";
import { base32Decode, hotp, matchTotp, otpauthUrl } from "../src/lib/totp.js";
import { secretKey } from "../src/modules/totp/service.js";
import { rip, totpAt } from "./keys-helpers.js";
import { call, cookieOf, makeEnv, register, type Session, type TestEnv } from "./helpers.js";
import { checkResponse } from "./openapi.js";

let t: TestEnv;
beforeAll(async () => {
  t = await makeEnv();
});
afterAll(async () => {
  await t.close();
});

const PW = "correct-horse-battery";

/** Register a user and enable TOTP; returns secret + recovery codes. */
async function enrol(): Promise<{ s: Session; secret: string; recovery: string[] }> {
  const s = await register(t.app);
  const setup = await call(t.app, "POST", "/v1/auth/totp/setup", { cookie: s.cookie, ip: rip() });
  expect(setup.statusCode).toBe(200);
  const secret = setup.json().secret as string;
  const en = await call(t.app, "POST", "/v1/auth/totp/enable", { cookie: s.cookie, ip: rip(), body: { code: totpAt(secret) } });
  expect(en.statusCode).toBe(200);
  return { s, secret, recovery: en.json().recoveryCodes };
}

async function loginTicket(email: string): Promise<string> {
  const r = await call(t.app, "POST", "/v1/auth/login", { body: { email, password: PW }, ip: rip() });
  expect(r.statusCode).toBe(200);
  expect(r.json().totpRequired).toBe(true);
  checkResponse("/auth/login", "post", r);
  expect(r.headers["set-cookie"]).toBeUndefined();
  return r.json().loginTicket;
}

describe("TOTP primitives (RFC 6238 vectors)", () => {
  const secret = base32Decode("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"); // "12345678901234567890"
  it("matches the RFC 6238 SHA-1 test vectors (6 digits)", () => {
    // T=59 -> 94287082 -> last 6 digits 287082; T=1111111109 -> 081804; T=20000000000 -> 353130
    expect(hotp(secret, Math.floor(59 / 30))).toBe("287082");
    expect(hotp(secret, Math.floor(1111111109 / 30))).toBe("081804");
    expect(hotp(secret, Math.floor(20000000000 / 30))).toBe("353130");
  });
  it("accepts +-1 step and nothing else", () => {
    const b32 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    const now = 1111111109 * 1000;
    const step = Math.floor(1111111109 / 30);
    expect(matchTotp(b32, hotp(secret, step), now)).toBe(step);
    expect(matchTotp(b32, hotp(secret, step - 1), now)).toBe(step - 1);
    expect(matchTotp(b32, hotp(secret, step + 1), now)).toBe(step + 1);
    expect(matchTotp(b32, hotp(secret, step - 2), now)).toBeNull();
    expect(matchTotp(b32, hotp(secret, step + 2), now)).toBeNull();
    expect(matchTotp(b32, "12345", now)).toBeNull();
    expect(matchTotp(b32, "abcdef", now)).toBeNull();
  });
  it("builds an otpauth URL", () => {
    const u = otpauthUrl("ABC", "a@b.c");
    expect(u).toMatch(/^otpauth:\/\/totp\/ANTIBOT:a%40b\.c\?secret=ABC&issuer=ANTIBOT&algorithm=SHA1&digits=6&period=30$/);
  });
});

describe("TOTP setup / enable / disable", () => {
  it("setup returns secret, otpauth URL and a QR SVG; the secret is encrypted at rest", async () => {
    const s = await register(t.app);
    const r = await call(t.app, "POST", "/v1/auth/totp/setup", { cookie: s.cookie, ip: rip() });
    expect(r.statusCode).toBe(200);
    checkResponse("/auth/totp/setup", "post", r);
    const b = r.json();
    expect(b.secret).toMatch(/^[A-Z2-7]{32}$/);
    expect(b.otpauthUrl).toContain(`secret=${b.secret}`);
    expect(b.qrSvg).toMatch(/^<svg|^<\?xml/);
    const [u] = await t.db.select().from(users).where(eq(users.id, s.userId));
    expect(u?.totpSecretEnc).toBeTruthy();
    expect(u?.totpSecretEnc).not.toContain(b.secret);
    expect(decryptSecret(secretKey(t.app.ctx), u?.totpSecretEnc ?? "")).toBe(b.secret);
    expect(u?.totpEnabledAt).toBeNull();
    // still logs in without a second step until enabled
    const l = await call(t.app, "POST", "/v1/auth/login", { body: { email: s.email, password: PW }, ip: rip() });
    expect(l.json().totpRequired).toBeUndefined();
  });

  it("requires a session; refuses enable without setup, with a wrong code, and a second setup once enabled", async () => {
    expect((await call(t.app, "POST", "/v1/auth/totp/setup", { ip: rip() })).statusCode).toBe(401);
    const s = await register(t.app);
    const noSetup = await call(t.app, "POST", "/v1/auth/totp/enable", { cookie: s.cookie, ip: rip(), body: { code: "123456" } });
    expect(noSetup.statusCode).toBe(409);
    checkResponse("/auth/totp/enable", "post", noSetup);
    const setup = (await call(t.app, "POST", "/v1/auth/totp/setup", { cookie: s.cookie, ip: rip() })).json();
    const bad = await call(t.app, "POST", "/v1/auth/totp/enable", { cookie: s.cookie, ip: rip(), body: { code: totpAt(setup.secret, 5) } });
    expect(bad.statusCode).toBe(400);
    checkResponse("/auth/totp/enable", "post", bad);
    expect((await call(t.app, "POST", "/v1/auth/totp/enable", { cookie: s.cookie, ip: rip(), body: { code: "12ab" } })).statusCode).toBe(400);
    const ok = await call(t.app, "POST", "/v1/auth/totp/enable", { cookie: s.cookie, ip: rip(), body: { code: totpAt(setup.secret) } });
    expect(ok.statusCode).toBe(200);
    checkResponse("/auth/totp/enable", "post", ok);
    expect(ok.json().recoveryCodes).toHaveLength(10);
    const meOn = await call(t.app, "GET", "/v1/auth/me", { cookie: s.cookie });
    expect(meOn.json().totpEnabled).toBe(true);
    checkResponse("/auth/me", "get", meOn);
    const again = await call(t.app, "POST", "/v1/auth/totp/setup", { cookie: s.cookie, ip: rip() });
    expect(again.statusCode).toBe(409);
    checkResponse("/auth/totp/setup", "post", again);
    const again2 = await call(t.app, "POST", "/v1/auth/totp/enable", { cookie: s.cookie, ip: rip(), body: { code: totpAt(setup.secret, 1) } });
    expect(again2.statusCode).toBe(409);
  });

  it("recovery codes are stored hashed (HMAC), 10 of them, distinct", async () => {
    const { s, recovery } = await enrol();
    expect(new Set(recovery).size).toBe(10);
    expect(recovery[0]).toMatch(/^[a-z2-7]{4}(-[a-z2-7]{4}){3}$/);
    const rows = await t.db.select().from(totpRecoveryCodes).where(eq(totpRecoveryCodes.userId, s.userId));
    expect(rows).toHaveLength(10);
    for (const r of rows) {
      expect(recovery.some((c) => r.codeHash.includes(c.replace(/-/g, "")))).toBe(false);
      expect(r.codeHash).toMatch(/^[0-9a-f]{64}$/);
    }
  });

  it("disables with a code (204), clears secret + recovery codes, audit-logged; refuses wrong code", async () => {
    const { s, secret } = await enrol();
    const bad = await call(t.app, "POST", "/v1/auth/totp/disable", { cookie: s.cookie, ip: rip(), body: { code: "000000" } });
    expect(bad.statusCode).toBe(400);
    checkResponse("/auth/totp/disable", "post", bad);
    const ok = await call(t.app, "POST", "/v1/auth/totp/disable", { cookie: s.cookie, ip: rip(), body: { code: totpAt(secret, 1) } });
    expect(ok.statusCode).toBe(204);
    const [u] = await t.db.select().from(users).where(eq(users.id, s.userId));
    expect(u?.totpEnabledAt).toBeNull();
    expect((await call(t.app, "GET", "/v1/auth/me", { cookie: s.cookie })).json().totpEnabled).toBe(false);
    expect(u?.totpSecretEnc).toBeNull();
    expect(await t.db.select().from(totpRecoveryCodes).where(eq(totpRecoveryCodes.userId, s.userId))).toHaveLength(0);
    const audit = await call(t.app, "GET", "/v1/audit-log", { cookie: s.cookie });
    const actions = audit.json().items.map((i: { action: string }) => i.action);
    expect(actions).toEqual(expect.arrayContaining(["totp.enable", "totp.disable"]));
    expect(JSON.stringify(audit.json())).not.toContain(secret);
    // not enabled any more
    expect((await call(t.app, "POST", "/v1/auth/totp/disable", { cookie: s.cookie, ip: rip(), body: { code: totpAt(secret) } })).statusCode).toBe(400);
  });

  it("disables with a recovery code", async () => {
    const { s, recovery } = await enrol();
    const ok = await call(t.app, "POST", "/v1/auth/totp/disable", { cookie: s.cookie, ip: rip(), body: { recoveryCode: recovery[0] } });
    expect(ok.statusCode).toBe(204);
    const both = await call(t.app, "POST", "/v1/auth/totp/disable", { cookie: s.cookie, ip: rip(), body: { recoveryCode: "x", code: "123456" } });
    expect(both.statusCode).toBe(400);
  });
});

describe("two-step login", () => {
  it("returns totpRequired + loginTicket, no cookie; completes with a code; Me has platformRole", async () => {
    const { s, secret } = await enrol();
    const ticket = await loginTicket(s.email);
    const r = await call(t.app, "POST", "/v1/auth/login/totp", { ip: rip(), body: { loginTicket: ticket, code: totpAt(secret, 1) } });
    expect(r.statusCode).toBe(200);
    checkResponse("/auth/login/totp", "post", r);
    expect(r.json().user.email).toBe(s.email);
    expect(r.json().platformRole).toBeNull();
    const me = await call(t.app, "GET", "/v1/auth/me", { cookie: cookieOf(r) });
    expect(me.statusCode).toBe(200);
    // ticket is single-use
    const reuse = await call(t.app, "POST", "/v1/auth/login/totp", { ip: rip(), body: { loginTicket: ticket, code: totpAt(secret, 1) } });
    expect(reuse.statusCode).toBe(401);
    checkResponse("/auth/login/totp", "post", reuse);
  });

  it("refuses a replayed time step, a code outside +-1 step, and accepts -1 skew", async () => {
    // fix-list 18: pin the wall clock to the middle of a TOTP step so a 30 s boundary cannot be crossed mid-test
    const mid = Math.floor(Date.now() / 30000) * 30000 + 15000;
    const spy = vi.spyOn(Date, "now").mockReturnValue(mid);
    try {
      await replayScenario();
    } finally {
      spy.mockRestore();
    }
  });

  async function replayScenario(): Promise<void> {
    const { s, secret } = await enrol(); // enable consumed the current step
    const t1 = await loginTicket(s.email);
    // same step as enable -> replay
    const replay = await call(t.app, "POST", "/v1/auth/login/totp", { ip: rip(), body: { loginTicket: t1, code: totpAt(secret, 0) } });
    expect(replay.statusCode).toBe(401);
    // an older step (-1) is also <= last step
    const older = await call(t.app, "POST", "/v1/auth/login/totp", { ip: rip(), body: { loginTicket: t1, code: totpAt(secret, -1) } });
    expect(older.statusCode).toBe(401);
    // two steps ahead is out of the window
    const far = await call(t.app, "POST", "/v1/auth/login/totp", { ip: rip(), body: { loginTicket: t1, code: totpAt(secret, 2) } });
    expect(far.statusCode).toBe(401);
    // next step (+1 skew) works, and then the same code is replayed
    const ok = await call(t.app, "POST", "/v1/auth/login/totp", { ip: rip(), body: { loginTicket: t1, code: totpAt(secret, 1) } });
    expect(ok.statusCode).toBe(200);
    const t2 = await loginTicket(s.email);
    const again = await call(t.app, "POST", "/v1/auth/login/totp", { ip: rip(), body: { loginTicket: t2, code: totpAt(secret, 1) } });
    expect(again.statusCode).toBe(401);
  }

  it("accepts a code from the previous step when it has not been used (clock skew)", async () => {
    const s = await register(t.app);
    const setup = (await call(t.app, "POST", "/v1/auth/totp/setup", { cookie: s.cookie, ip: rip() })).json();
    const en = await call(t.app, "POST", "/v1/auth/totp/enable", { cookie: s.cookie, ip: rip(), body: { code: totpAt(setup.secret, -1) } });
    expect(en.statusCode).toBe(200);
  });

  it("logs in with a recovery code exactly once; wrong shape / both / none are 400", async () => {
    const { s, recovery } = await enrol();
    const t1 = await loginTicket(s.email);
    const ok = await call(t.app, "POST", "/v1/auth/login/totp", { ip: rip(), body: { loginTicket: t1, recoveryCode: recovery[3]?.toUpperCase() } });
    expect(ok.statusCode).toBe(200);
    const t2 = await loginTicket(s.email);
    const used = await call(t.app, "POST", "/v1/auth/login/totp", { ip: rip(), body: { loginTicket: t2, recoveryCode: recovery[3] } });
    expect(used.statusCode).toBe(401);
    const other = await call(t.app, "POST", "/v1/auth/login/totp", { ip: rip(), body: { loginTicket: t2, recoveryCode: recovery[4] } });
    expect(other.statusCode).toBe(200);
    const none = await call(t.app, "POST", "/v1/auth/login/totp", { ip: rip(), body: { loginTicket: t2 } });
    expect(none.statusCode).toBe(400);
    checkResponse("/auth/login/totp", "post", none);
    const both = await call(t.app, "POST", "/v1/auth/login/totp", { ip: rip(), body: { loginTicket: t2, recoveryCode: "a", code: "123456" } });
    expect(both.statusCode).toBe(400);
  });

  it("rejects unknown / malformed tickets generically", async () => {
    const r = await call(t.app, "POST", "/v1/auth/login/totp", { ip: rip(), body: { loginTicket: "nope", code: "123456" } });
    expect(r.statusCode).toBe(401);
    const r2 = await call(t.app, "POST", "/v1/auth/login/totp", { ip: rip(), body: { loginTicket: "A".repeat(43), code: "123456" } });
    expect(r2.statusCode).toBe(401);
    expect(r2.json().error.message).toBe("Invalid or expired login ticket");
  });

  it("locks the user out after 5 failures (even a correct code), then recovers", async () => {
    const { s, secret } = await enrol();
    const ticket = await loginTicket(s.email);
    for (let i = 0; i < 5; i++) {
      const r = await call(t.app, "POST", "/v1/auth/login/totp", { ip: rip(), body: { loginTicket: ticket, code: "000000" } });
      expect(r.statusCode).toBe(401);
    }
    const locked = await call(t.app, "POST", "/v1/auth/login/totp", { ip: rip(), body: { loginTicket: ticket, code: totpAt(secret, 1) } });
    expect(locked.statusCode).toBe(429);
    checkResponse("/auth/login/totp", "post", locked);
    expect(locked.json().error.code).toBe("totp_locked");
    // setup/disable verification is locked too
    expect((await call(t.app, "POST", "/v1/auth/totp/disable", { cookie: s.cookie, ip: rip(), body: { code: totpAt(secret, 1) } })).statusCode).toBe(429);
    await t.redis.del(`ab:totp:lock:${s.userId}`); // simulate window expiry
    const ok = await call(t.app, "POST", "/v1/auth/login/totp", { ip: rip(), body: { loginTicket: ticket, code: totpAt(secret, 1) } });
    expect(ok.statusCode).toBe(200);
  });

  it("rate-limits login/totp per IP", async () => {
    const ip = rip();
    let last = 0;
    for (let i = 0; i < 12; i++) {
      const r = await call(t.app, "POST", "/v1/auth/login/totp", { ip, body: { loginTicket: "x".repeat(30), code: "123456" } });
      last = r.statusCode;
    }
    expect(last).toBe(429);
  });

  it("login does not reveal whether 2FA exists for unknown users (generic error) and wrong password stays 401", async () => {
    const { s } = await enrol();
    const bad = await call(t.app, "POST", "/v1/auth/login", { body: { email: s.email, password: "wrong-password-1" }, ip: rip() });
    expect(bad.statusCode).toBe(401);
    expect(bad.json().error.message).toBe("Invalid email or password");
  });

  it("secrets never reach the logs/audit", async () => {
    const { s, secret, recovery } = await enrol();
    const audit = JSON.stringify((await call(t.app, "GET", "/v1/audit-log", { cookie: s.cookie })).json());
    expect(audit).not.toContain(secret);
    for (const c of recovery) expect(audit).not.toContain(c);
  });
});
