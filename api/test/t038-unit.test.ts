/**
 * T-038 pure/unit tests: HIBP range check against a fake range server, webhook signature vector, SSRF table, retry/backoff against a fake
 * receiver, risk formula, API key scope mapping, LoginRiskEvent vs the ingest parser. No network beyond 127.0.0.1 fakes.
 */
import { createServer, type IncomingMessage, type Server } from "node:http";
import { readFileSync } from "node:fs";
import { createHash } from "node:crypto";
import type { AddressInfo } from "node:net";
import { afterEach, describe, expect, it } from "vitest";
import { parseLoginRisk } from "../src/clickhouse/event.js";
import { loadConfig } from "../src/config.js";
import { API_KEY_SCOPES, requiredScope } from "../src/lib/api-keys.js";
import { assertNotBreached, hibpCount } from "../src/lib/hibp.js";
import {
  BLOCK_AT, CHALLENGE_AT, buildLoginEvent, pwFingerprint, scoreOf, shortHash, userHash,
} from "../src/lib/login-risk.js";
import {
  checkWebhookUrlSyntax, deliverTelegram, deliverWebhook, guardWebhookUrl, isBlockedAddress, signatureHeader, withRetries,
} from "../src/modules/alerts/delivery.js";
import { parseThreshold } from "../src/modules/alerts/rules.js";

const servers: Server[] = [];
afterEach(async () => {
  await Promise.all(servers.splice(0).map((s) => new Promise((r) => s.close(r))));
});
async function listen(h: (req: IncomingMessage, body: string, n: number) => { status: number; body?: string; delayMs?: number }) {
  let n = 0;
  const seen: { headers: IncomingMessage["headers"]; body: string; url: string }[] = [];
  const s = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      const body = Buffer.concat(chunks).toString("utf8");
      seen.push({ headers: req.headers, body, url: req.url ?? "" });
      const r = h(req, body, ++n);
      setTimeout(() => {
        res.statusCode = r.status;
        res.end(r.body ?? "");
      }, r.delayMs ?? 0);
    });
  });
  servers.push(s);
  await new Promise<void>((r) => s.listen(0, "127.0.0.1", r));
  return { port: (s.address() as AddressInfo).port, seen, base: `http://127.0.0.1:${(s.address() as AddressInfo).port}` };
}

describe("HIBP k-anonymity", () => {
  const sha1 = (p: string) => createHash("sha1").update(p).digest("hex").toUpperCase();
  const PW = "correct-horse-battery";
  const cfg = (base: string, extra: Record<string, string> = {}) => loadConfig({ AB_ENV: "dev", AB_HIBP_API_BASE: base, AB_HIBP_ENABLED: "1", ...extra });
  const log = { warn: () => undefined };

  it("sends only the first 5 hex of the SHA-1, with Add-Padding, and finds the suffix", async () => {
    const h = sha1(PW);
    const fake = await listen(() => ({ status: 200, body: `0018A45C4D1DEF81644B54AB7F969B88D65:0\r\n${h.slice(5)}:42\r\nFFFFF00000000000000000000000000000A:7\r\n` }));
    expect(await hibpCount(cfg(fake.base), PW)).toBe(42);
    expect(fake.seen).toHaveLength(1);
    expect(fake.seen[0]?.url).toBe(`/range/${h.slice(0, 5)}`);
    expect(fake.seen[0]?.headers["add-padding"]).toBe("true");
    expect(fake.seen[0]?.body).toBe("");
    expect(JSON.stringify(fake.seen)).not.toContain(h.slice(5));
    expect(JSON.stringify(fake.seen)).not.toContain(PW);
  });

  it("ignores padding entries with count 0 (even when the suffix matches)", async () => {
    const h = sha1(PW);
    const fake = await listen(() => ({ status: 200, body: `${h.slice(5)}:0\r\nABCDEF00000000000000000000000000000:3\r\n` }));
    expect(await hibpCount(cfg(fake.base), PW)).toBe(0);
    await expect(assertNotBreached(cfg(fake.base), PW, log)).resolves.toBeUndefined();
  });

  it("refuses a breached password with 400 breached_password", async () => {
    const fake = await listen(() => ({ status: 200, body: `${sha1(PW).slice(5)}:9001\r\n` }));
    await expect(assertNotBreached(cfg(fake.base), PW, log)).rejects.toMatchObject({ statusCode: 400, code: "breached_password" });
  });

  it("fails open and logs without the password on a network error, a 500 and a timeout", async () => {
    const warns: string[] = [];
    const l = { warn: (o: Record<string, unknown>, m: string) => warns.push(JSON.stringify(o) + m) };
    await expect(assertNotBreached(cfg("http://127.0.0.1:1"), PW, l)).resolves.toBeUndefined();
    const bad = await listen(() => ({ status: 500 }));
    await expect(assertNotBreached(cfg(bad.base), PW, l)).resolves.toBeUndefined();
    const slow = await listen(() => ({ status: 200, body: "", delayMs: 400 }));
    await expect(assertNotBreached(cfg(slow.base, { AB_HIBP_TIMEOUT_MS: "100" }), PW, l)).resolves.toBeUndefined();
    expect(warns).toHaveLength(3);
    expect(warns.join("")).not.toContain(PW);
  });

  it("is off when AB_HIBP_ENABLED=0 (no request is made)", async () => {
    const fake = await listen(() => ({ status: 200, body: `${sha1(PW).slice(5)}:1\r\n` }));
    await assertNotBreached(cfg(fake.base, { AB_HIBP_ENABLED: "0" }), PW, log);
    expect(fake.seen).toHaveLength(0);
  });

  it("defaults: on in prod, off in dev", async () => {
    const { hibpEnabled } = await import("../src/config.js");
    expect(hibpEnabled(loadConfig({ AB_ENV: "prod" }))).toBe(true);
    expect(hibpEnabled(loadConfig({ AB_ENV: "dev" }))).toBe(false);
  });
});

describe("webhook signature (architecture 16.6)", () => {
  const v = JSON.parse(readFileSync(new URL("./fixtures/t038/webhook-signature.json", import.meta.url), "utf8")) as {
    secret: string; t: number; body: string; header: string;
  };
  it("matches the committed test vector", () => {
    expect(signatureHeader(v.secret, v.t, v.body)).toBe(v.header);
  });
  it("is delivered as X-Antibot-Signature over the exact bytes sent", async () => {
    const fake = await listen(() => ({ status: 200 }));
    const r = await deliverWebhook(`${fake.base}/hook`, v.secret, { a: 1 }, { dev: true, timeoutMs: 2000, retryBaseMs: 1, now: () => v.t * 1000 });
    expect(r).toEqual({ status: "delivered", attempts: 1, httpStatus: 200, error: null });
    const got = fake.seen[0];
    expect(got?.headers["x-antibot-signature"]).toBe(signatureHeader(v.secret, v.t, '{"a":1}'));
    expect(got?.headers["content-type"]).toBe("application/json");
  });
});

describe("SSRF guard", () => {
  const table: [string, string, boolean, "prod" | "dev"][] = [
    // [description, url, allowed, env]
    ["public https", "https://hooks.example.com/x", true, "prod"],
    ["plain http", "http://hooks.example.com/x", false, "prod"],
    ["ftp", "ftp://hooks.example.com/x", false, "prod"],
    ["credentials", "https://user:pw@hooks.example.com/x", false, "prod"],
    ["localhost name", "https://localhost/x", false, "prod"],
    ["sub.localhost", "https://a.localhost/x", false, "prod"],
    [".internal", "https://svc.internal/x", false, "prod"],
    [".local", "https://printer.local/x", false, "prod"],
    ["single label", "https://intranet/x", false, "prod"],
    ["loopback v4", "https://127.0.0.1/x", false, "prod"],
    ["loopback v4 other", "https://127.5.6.7/x", false, "prod"],
    ["private 10/8", "https://10.1.2.3/x", false, "prod"],
    ["private 172.16/12", "https://172.20.0.5/x", false, "prod"],
    ["private 192.168/16", "https://192.168.1.1/x", false, "prod"],
    ["link-local", "https://169.254.1.1/x", false, "prod"],
    ["cloud metadata", "https://169.254.169.254/latest/meta-data", false, "prod"],
    ["cgnat", "https://100.64.0.1/x", false, "prod"],
    ["unspecified", "https://0.0.0.0/x", false, "prod"],
    ["multicast", "https://224.0.0.1/x", false, "prod"],
    ["v6 loopback", "https://[::1]/x", false, "prod"],
    ["v6 ULA / aws metadata", "https://[fd00:ec2::254]/x", false, "prod"],
    ["v6 link-local", "https://[fe80::1]/x", false, "prod"],
    ["v4-mapped loopback", "https://[::ffff:127.0.0.1]/x", false, "prod"],
    ["v4-mapped metadata (hex)", "https://[::ffff:a9fe:a9fe]/x", false, "prod"],
    ["public v4 literal", "https://93.184.216.34/x", true, "prod"],
    ["public v6 literal", "https://[2606:2800:220:1::1]/x", true, "prod"],
    ["dev: http localhost", "http://localhost:9999/x", true, "dev"],
    ["dev: http loopback", "http://127.0.0.1:9999/x", true, "dev"],
    ["dev: http other host", "http://hooks.example.com/x", false, "dev"],
    ["dev: https private", "https://10.0.0.5/x", true, "dev"],
  ];
  it.each(table)("syntax: %s", (_d, url, allowed, env) => {
    expect(checkWebhookUrlSyntax(url, { dev: env === "dev" }).ok).toBe(allowed);
  });

  it("isBlockedAddress covers metadata and mapped forms", () => {
    for (const a of ["169.254.169.254", "::ffff:169.254.169.254", "64:ff9b::a00:1", "fd00:ec2::254", "::", "198.18.0.1", "not-an-ip"]) expect(isBlockedAddress(a), a).toBe(true);
    for (const a of ["8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"]) expect(isBlockedAddress(a), a).toBe(false);
  });

  it("resolves the host and refuses when ANY address is private (DNS rebinding / mixed answers)", async () => {
    const dns: Record<string, string[]> = {
      "good.example": ["93.184.216.34"],
      "meta.example": ["169.254.169.254"],
      "mixed.example": ["93.184.216.34", "10.0.0.7"],
      "v6.example": ["::1"],
      "empty.example": [],
    };
    const resolve = async (h: string) => {
      const r = dns[h];
      if (!r) throw new Error("ENOTFOUND");
      return r;
    };
    expect((await guardWebhookUrl("https://good.example/x", { dev: false }, resolve)).ok).toBe(true);
    for (const h of ["meta.example", "mixed.example", "v6.example"]) {
      expect(await guardWebhookUrl(`https://${h}/x`, { dev: false }, resolve), h).toEqual({ ok: false, reason: "blocked_address" });
    }
    expect(await guardWebhookUrl("https://empty.example/x", { dev: false }, resolve)).toEqual({ ok: false, reason: "dns_failed" });
    expect(await guardWebhookUrl("https://nx.example/x", { dev: false }, resolve)).toEqual({ ok: false, reason: "dns_failed" });
    // In dev the private answer is allowed.
    expect((await guardWebhookUrl("https://meta.example/x", { dev: true }, resolve)).ok).toBe(true);
  });

  it("a delivery to a name that resolves to a private address is refused without connecting (1 attempt, no retries)", async () => {
    const r = await deliverWebhook("https://rebind.example/x", "s".repeat(20), { a: 1 }, {
      dev: false, timeoutMs: 500, retryBaseMs: 1, resolver: async () => ["10.0.0.9"], sleep: async () => undefined,
    });
    expect(r).toEqual({ status: "failed", attempts: 1, httpStatus: null, error: "blocked_address" });
  });
});

describe("retry / backoff / timeout with a fake receiver", () => {
  const secret = "s".repeat(24);
  it("retries 5xx with exponential backoff and succeeds on the 3rd attempt", async () => {
    const fake = await listen((_r, _b, n) => ({ status: n < 3 ? 503 : 200 }));
    const sleeps: number[] = [];
    const r = await deliverWebhook(`${fake.base}/h`, secret, { x: 1 }, { dev: true, timeoutMs: 2000, retryBaseMs: 100, sleep: async (ms) => void sleeps.push(ms) });
    expect(r).toEqual({ status: "delivered", attempts: 3, httpStatus: 200, error: null });
    expect(sleeps).toEqual([100, 200]);
    expect(fake.seen).toHaveLength(3);
    // each attempt carries a signature over its own timestamp
    expect(new Set(fake.seen.map((s) => s.body)).size).toBe(1);
  });

  it("gives up after 3 attempts and records the last status", async () => {
    const fake = await listen(() => ({ status: 500 }));
    const sleeps: number[] = [];
    const r = await deliverWebhook(`${fake.base}/h`, secret, {}, { dev: true, timeoutMs: 2000, retryBaseMs: 50, sleep: async (ms) => void sleeps.push(ms) });
    expect(r).toEqual({ status: "failed", attempts: 3, httpStatus: 500, error: "http_500" });
    expect(sleeps).toEqual([50, 100]);
    expect(fake.seen).toHaveLength(3);
  });

  it("times out a slow receiver (per-attempt timeout) and reports `timeout`", async () => {
    const fake = await listen(() => ({ status: 200, delayMs: 600 }));
    const r = await deliverWebhook(`${fake.base}/h`, secret, {}, { dev: true, timeoutMs: 100, retryBaseMs: 1, sleep: async () => undefined });
    expect(r).toMatchObject({ status: "failed", attempts: 3, error: "timeout" });
  });

  it("does not follow redirects", async () => {
    const fake = await listen(() => ({ status: 302 }));
    const r = await deliverWebhook(`${fake.base}/h`, secret, {}, { dev: true, timeoutMs: 1000, retryBaseMs: 1, sleep: async () => undefined });
    expect(r).toMatchObject({ status: "failed", httpStatus: 302 });
    expect(fake.seen).toHaveLength(3);
  });

  it("withRetries uses base * 2^(n-1)", async () => {
    const sleeps: number[] = [];
    await withRetries(async () => ({ ok: false, error: "x" }), { retryBaseMs: 1000, sleep: async (ms) => void sleeps.push(ms) });
    expect(sleeps).toEqual([1000, 2000]);
  });

  it("telegram sendMessage goes to the fake Bot API and never echoes the token", async () => {
    const fake = await listen(() => ({ status: 200, body: '{"ok":true}' }));
    const r = await deliverTelegram(fake.base, "123456:ABC-def_ghi", "-100123", "hello", { timeoutMs: 1000, retryBaseMs: 1, sleep: async () => undefined });
    expect(r.status).toBe("delivered");
    expect(fake.seen[0]?.url).toBe("/bot123456:ABC-def_ghi/sendMessage");
    expect(JSON.parse(fake.seen[0]?.body ?? "{}")).toEqual({ chat_id: "-100123", text: "hello", disable_web_page_preview: true });
    const bad = await listen(() => ({ status: 401, body: '{"ok":false}' }));
    const f = await deliverTelegram(bad.base, "123456:ABC-def_ghi", "1", "x", { timeoutMs: 500, retryBaseMs: 1, sleep: async () => undefined });
    expect(f).toEqual({ status: "failed", attempts: 3, httpStatus: 401, error: "http_401" });
    expect(JSON.stringify(f)).not.toContain("ABC-def");
  });
});

describe("risk formula", () => {
  it("is the documented sum of flag weights plus capped failure pressure", () => {
    expect(scoreOf([], 0)).toEqual({ risk: 0, action: "allow" });
    expect(scoreOf([], 1)).toEqual({ risk: 3, action: "allow" }); // a typo
    expect(scoreOf([], 99)).toEqual({ risk: 15, action: "allow" });
    expect(scoreOf(["new_device"], 0)).toEqual({ risk: 15, action: "allow" });
    expect(scoreOf(["velocity"], 0)).toEqual({ risk: 25, action: "allow" });
    expect(scoreOf(["velocity", "new_device"], 0)).toEqual({ risk: CHALLENGE_AT, action: "challenge" });
    expect(scoreOf(["spray"], 0)).toEqual({ risk: 40, action: "challenge" });
    expect(scoreOf(["stuffing"], 0)).toEqual({ risk: 45, action: "challenge" });
    expect(scoreOf(["stuffing", "spray"], 0)).toEqual({ risk: BLOCK_AT + 5, action: "block" });
    expect(scoreOf(["stuffing", "spray", "velocity", "new_device"], 9)).toEqual({ risk: 100, action: "block" });
  });
});

describe("LoginRiskEvent", () => {
  it("passes the ingest parser and carries no raw username, ip, password or device id", () => {
    const secret = "unit-test-session-secret-0123456789";
    const uh = userHash(secret, "org-1", "Alice@Example.com");
    expect(uh).toBe(userHash(secret, "org-1", " alice@example.com "));
    expect(uh).not.toBe(userHash(secret, "org-2", "alice@example.com"));
    const fp = pwFingerprint(secret, "org-1", "opaque-fingerprint");
    expect(fp).toMatch(/^[0-9a-f]{16}$/);
    const ev = buildLoginEvent(
      { orgId: "org-1", userHash: uh, ipHash: "a".repeat(32), deviceHash: shortHash(secret, "org-1", "device", "dev-1"), uaHash: "b".repeat(32), pwFp: fp, outcome: "failure" },
      { risk: 48, flags: ["stuffing"], action: "challenge", userFailures: 1 },
    );
    const parsed = parseLoginRisk(JSON.stringify(ev));
    expect(parsed.ok).toBe(true);
    const text = JSON.stringify(ev);
    for (const raw of ["alice", "example.com", "opaque-fingerprint", "dev-1"]) expect(text).not.toContain(raw);
  });
});

describe("API key scopes", () => {
  it("risk:write and alerts:write exist and map to their routes", () => {
    expect(API_KEY_SCOPES).toContain("risk:write");
    expect(API_KEY_SCOPES).toContain("alerts:write");
    expect(requiredScope("POST", "/v1/risk/login")).toBe("risk:write");
    expect(requiredScope("GET", "/v1/risk/login")).toBeNull();
    for (const m of ["GET", "POST", "PATCH", "DELETE"]) {
      for (const u of ["/v1/alerts/rules", "/v1/alerts/rules/:id", "/v1/alerts/channels", "/v1/alerts/channels/:id/test", "/v1/alerts/events"]) {
        expect(requiredScope(m, u), `${m} ${u}`).toBe("alerts:write");
      }
    }
    expect(requiredScope("GET", "/v1/analytics/login-risk")).toBe("analytics:read");
    expect(requiredScope("POST", "/v1/auth/login")).toBeNull();
  });
});

describe("alert thresholds", () => {
  it("fill documented defaults and reject unknown keys / bad values", () => {
    expect(parseThreshold("bot_rate_spike", {})).toEqual({ minFinals: 50, rate: 0.5 });
    expect(parseThreshold("canary_hits", { count: 3 })).toEqual({ count: 3 });
    expect(() => parseThreshold("canary_hits", { cnt: 3 })).toThrow();
    expect(() => parseThreshold("bot_rate_spike", { rate: 2 })).toThrow();
    expect(() => parseThreshold("traffic_spike", { factor: 0.5 })).toThrow();
  });
});
