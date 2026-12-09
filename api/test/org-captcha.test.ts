import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { eq } from "drizzle-orm";
import { orgs } from "../src/db/schema.js";
import { decryptSecret, deriveKey } from "../src/lib/crypto.js";
import { orgCaptchaKey, resyncAll } from "../src/lib/publish/index.js";
import { call, makeEnv, register, setRole, uniq, type Session, type TestEnv } from "./helpers.js";
import { rip } from "./keys-helpers.js";
import { checkResponse } from "./openapi.js";

const KEY = "unit-test-captcha-key-0123456789abcdef";
let t: TestEnv;
let noKey: TestEnv;
beforeAll(async () => {
  t = await makeEnv({ AB_CAPTCHA_KEY: KEY });
  noKey = await makeEnv();
});
afterAll(async () => {
  await t.close();
  await noKey.close();
});

const patch = (env: TestEnv, s: Session, body: unknown) => call(env.app, "PATCH", "/v1/org", { cookie: s.cookie, ip: rip(), body });
const SECRET = "very-secret-provider-key";

describe("org captcha setting", () => {
  it("defaults to none and never exposes a secret", async () => {
    const o = await register(t.app);
    const res = await call(t.app, "GET", "/v1/org", { cookie: o.cookie });
    expect(res.json().captcha).toEqual({ provider: "none", siteKey: null, secretSet: false, minScore: 0.5, useForInteractive: true });
    checkResponse("/org", "get", res);
  });

  it("stores the secret encrypted, publishes secretEnc only, audits without the secret", async () => {
    const o = await register(t.app);
    const res = await patch(t, o, { captcha: { provider: "recaptcha_v3", siteKey: "SK", secret: SECRET, minScore: 0.7, useForInteractive: false } });
    expect(res.statusCode).toBe(200);
    checkResponse("/org", "patch", res);
    expect(res.json().captcha).toEqual({ provider: "recaptcha_v3", siteKey: "SK", secretSet: true, minScore: 0.7, useForInteractive: false });
    expect(res.body).not.toContain(SECRET);
    const [row] = await t.db.select().from(orgs).where(eq(orgs.id, o.orgId));
    expect(row?.captchaSecretEnc).toMatch(/^v1\./);
    expect(row?.captchaSecretEnc).not.toContain(SECRET);
    expect(decryptSecret(deriveKey(KEY, "captcha-secret-v1"), row?.captchaSecretEnc ?? "")).toBe(SECRET);
    const pub = await t.redis.get(orgCaptchaKey(o.orgId));
    expect(pub).not.toBeNull();
    expect(pub).not.toContain(SECRET);
    const j = JSON.parse(pub ?? "{}");
    expect(Object.keys(j).sort()).toEqual(["minScore", "provider", "secretEnc", "siteKey", "useForInteractive", "v"]);
    expect(decryptSecret(deriveKey(KEY, "captcha-secret-v1"), j.secretEnc)).toBe(SECRET);
    const audit = JSON.stringify((await call(t.app, "GET", "/v1/audit-log", { cookie: o.cookie })).json());
    expect(audit).toContain("org.captcha_change");
    expect(audit).not.toContain(SECRET);
    expect(audit).not.toContain(j.secretEnc);
    expect(JSON.stringify((await call(t.app, "GET", "/v1/org", { cookie: o.cookie })).json())).not.toContain(SECRET);
  });

  it("keeps the stored secret when omitted for the same provider and rotates it when sent", async () => {
    const o = await register(t.app);
    await patch(t, o, { captcha: { provider: "turnstile", siteKey: "A", secret: SECRET } });
    const stored = async () => (await t.db.select().from(orgs).where(eq(orgs.id, o.orgId)))[0]?.captchaSecretEnc;
    const first = await stored();
    const same = await patch(t, o, { captcha: { provider: "turnstile", siteKey: "A2", useForInteractive: false } });
    expect(same.statusCode).toBe(200);
    expect(same.json().captcha).toMatchObject({ siteKey: "A2", secretSet: true, useForInteractive: false });
    expect(await stored()).toBe(first);
    await patch(t, o, { captcha: { provider: "turnstile", secret: "other-secret" } });
    expect(await stored()).not.toBe(first);
  });

  it("a provider change needs a new site key and a new secret (the old secret would fail open)", async () => {
    const o = await register(t.app);
    await patch(t, o, { captcha: { provider: "turnstile", siteKey: "A", secret: SECRET } });
    const stored = async () => (await t.db.select().from(orgs).where(eq(orgs.id, o.orgId)))[0];
    const before = await stored();
    const pubBefore = await t.redis.get(orgCaptchaKey(o.orgId));
    const noSecret = await patch(t, o, { captcha: { provider: "hcaptcha", siteKey: "B" } });
    expect(noSecret.statusCode).toBe(400);
    expect(noSecret.json().error.code).toBe("captcha_secret_required");
    const noSiteKey = await patch(t, o, { captcha: { provider: "hcaptcha", secret: "hc-secret" } });
    expect(noSiteKey.statusCode).toBe(400);
    expect(noSiteKey.json().error.code).toBe("captcha_site_key_required");
    // Rejected changes leave the row and the published config untouched.
    expect(await stored()).toEqual(before);
    expect(await t.redis.get(orgCaptchaKey(o.orgId))).toBe(pubBefore);
    const ok = await patch(t, o, { captcha: { provider: "hcaptcha", siteKey: "B", secret: "hc-secret" } });
    expect(ok.statusCode).toBe(200);
    expect(ok.json().captcha).toMatchObject({ provider: "hcaptcha", siteKey: "B", secretSet: true });
    const after = await stored();
    expect(decryptSecret(deriveKey(KEY, "captcha-secret-v1"), after?.captchaSecretEnc ?? "")).toBe("hc-secret");
  });

  it("requires a site key and a secret for a provider", async () => {
    const o = await register(t.app);
    expect((await patch(t, o, { captcha: { provider: "turnstile", secret: SECRET } })).statusCode).toBe(400);
    expect((await patch(t, o, { captcha: { provider: "turnstile", siteKey: "A" } })).statusCode).toBe(400);
    for (const bad of [{ provider: "x" }, { provider: "turnstile", siteKey: "A", secret: SECRET, minScore: 2 }, { provider: "none", extra: 1 }]) {
      expect((await patch(t, o, { captcha: bad })).statusCode).toBe(400);
    }
    expect((await patch(t, o, {})).statusCode).toBe(400);
  });

  it("switching to none deletes the secret and the published config", async () => {
    const o = await register(t.app);
    await patch(t, o, { captcha: { provider: "turnstile", siteKey: "A", secret: SECRET } });
    const res = await patch(t, o, { captcha: { provider: "none" } });
    expect(res.json().captcha).toMatchObject({ provider: "none", siteKey: null, secretSet: false });
    const [row] = await t.db.select().from(orgs).where(eq(orgs.id, o.orgId));
    expect(row?.captchaSecretEnc).toBeNull();
    expect(await t.redis.get(orgCaptchaKey(o.orgId))).toBeNull();
  });

  it("answers 409 captcha_key_missing without AB_CAPTCHA_KEY (but none still works)", async () => {
    const o = await register(noKey.app);
    const res = await patch(noKey, o, { captcha: { provider: "turnstile", siteKey: "A", secret: SECRET } });
    expect(res.statusCode).toBe(409);
    expect(res.json().error.code ?? res.json().code).toBe("captcha_key_missing");
    expect((await patch(noKey, o, { captcha: { provider: "none" } })).statusCode).toBe(200);
  });

  it("is owner/admin only; a pooling-only patch leaves captcha alone and vice versa", async () => {
    const o = await register(t.app);
    await patch(t, o, { captcha: { provider: "turnstile", siteKey: "A", secret: SECRET } });
    await patch(t, o, { pooling: "off" });
    expect((await call(t.app, "GET", "/v1/org", { cookie: o.cookie })).json()).toMatchObject({ pooling: "off", captcha: { provider: "turnstile" } });
    await patch(t, o, { captcha: { provider: "turnstile", siteKey: "A", useForInteractive: false } });
    expect((await call(t.app, "GET", "/v1/org", { cookie: o.cookie })).json().pooling).toBe("off");
    await setRole(t.db, o, "member");
    expect((await patch(t, o, { captcha: { provider: "none" } })).statusCode).toBe(403);
  });

  it("a no-op change writes no audit entry", async () => {
    const o = await register(t.app);
    await patch(t, o, { captcha: { provider: "none" } });
    expect(JSON.stringify((await call(t.app, "GET", "/v1/audit-log", { cookie: o.cookie })).json())).not.toContain("org.captcha_change");
  });

  it("resyncAll republishes configured orgs and drops stale keys", async () => {
    const o = await register(t.app);
    await patch(t, o, { captcha: { provider: "hcaptcha", siteKey: "A", secret: SECRET } });
    await t.redis.del(orgCaptchaKey(o.orgId));
    const stale = orgCaptchaKey(uniq("gone"));
    await t.redis.set(stale, "{}");
    await resyncAll(t.app.ctx);
    expect(JSON.parse((await t.redis.get(orgCaptchaKey(o.orgId))) ?? "{}").provider).toBe("hcaptcha");
    expect(await t.redis.get(stale)).toBeNull();
  });
});
