import { createCipheriv, createDecipheriv, randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { buildEnvelope, cleanChromePayload, parseSensorPage } from "../src/clients/forge.js";
import { chromiumArgs, chromiumPrefs, firefoxUserJs, startUrl } from "../src/clients/human.js";
import { SENSOR_PATH, decryptEnvelope, evaluateSensor, makeTicket, sensorPage, verifyTicket, envelopeKey, type SensorContext } from "../src/mock-sensor.js";
import { resolveSensor } from "../src/mock-edge.js";
import type { CaseContext } from "../src/types.js";
import type { LinkConfig } from "@antibot/contracts";

const key = randomBytes(32);
const ctx = (o: Partial<SensorContext> = {}): SensorContext => ({ ua: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0", acceptLanguage: "en-US,en;q=0.9", ip: "73.158.0.10", scriptSeen: true, cookiePersisted: true, encNone: false, ...o });

describe("mock sensor wire format", () => {
  it("ticket: signed, expiring, tamper-evident", () => {
    const { ticket, tid } = makeTicket(key, { rid: "r", lid: "l", iph: "h" }, 1000);
    expect(verifyTicket(key, ticket, 1500)?.tid).toBe(tid);
    expect(verifyTicket(key, ticket, 1000 + 61_000)).toBeUndefined();
    expect(verifyTicket(randomBytes(32), ticket, 1500)).toBeUndefined();
    expect(verifyTicket(key, `${ticket}x`, 1500)).toBeUndefined();
  });

  it("forge envelope decrypts on the edge side (AES-256-GCM, AAD = tid, key = HMAC(tid))", () => {
    const { ticket, tid } = makeTicket(key, { rid: "r", lid: "l", iph: "h" });
    const html = sensorPage(ticket, envelopeKey(key, tid).toString("base64"), "nonce1");
    const boot = parseSensorPage(html);
    expect(boot.script).toBe(SENSOR_PATH);
    expect(boot.ticket).toBe(ticket);
    expect(boot.key).toBeDefined();
    const env = buildEnvelope(boot.ticket as string, boot.key as string, cleanChromePayload("mock1"));
    const p = decryptEnvelope(key, tid, env.iv, env.ct);
    expect(p?.l5?.lang).toBe("en-US");
    // wrong tid / tampered ciphertext are rejected
    expect(decryptEnvelope(key, "other", env.iv, env.ct)).toBeUndefined();
    const iv = randomBytes(12);
    const c = createCipheriv("aes-256-gcm", envelopeKey(key, tid), iv);
    c.setAAD(Buffer.from("wrong"));
    const ct = Buffer.concat([c.update("{}"), c.final(), c.getAuthTag()]);
    expect(decryptEnvelope(key, tid, iv.toString("base64"), ct.toString("base64"))).toBeUndefined();
  });

  it("sensor page references the script under /__ab/s/, has noscript fallbacks and SRI", () => {
    const html = sensorPage("a.b", "k", "n");
    expect(html).toContain(`src="${SENSOR_PATH}"`);
    expect(html).toContain("integrity=\"sha384-");
    expect(html).toContain("/__ab/s/nojs?t=");
  });
});

describe("evaluateSensor (toy rules)", () => {
  const ids = (p: Parameters<typeof evaluateSensor>[0], c = ctx()): string[] => evaluateSensor(p, c).map((s) => s.id);
  it("clean Chrome payload with a seen script and persisted cookie yields no signal", () => {
    expect(ids(cleanChromePayload("b") as never, ctx({ ua: cleanChromePayload("b") && (cleanChromePayload("b").l5 as { ua: string }).ua }))).toEqual([]);
  });
  it("webdriver and framework globals veto; noise/tamper add points", () => {
    const s = evaluateSensor({ l3: { webdriver: true, autoGlobals: ["__playwright"], nativeTamper: ["x"] }, l4: { canvas: { noise: true } } }, ctx());
    expect(s.filter((x) => x.veto === "bot").map((x) => x.id).sort()).toEqual(["l3.auto.globals", "l3.auto.webdriver"]);
    expect(s.map((x) => x.id)).toContain("l4.canvas.noise");
  });
  it("UA / platform / language / timezone consistency", () => {
    expect(ids({ l5: { ua: "other" } })).toContain("l5.ua.js_mismatch");
    expect(ids({ l4: { hw: { platform: "Win32" } } }, ctx({ ua: "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5)" }))).toContain("l5.platform.impossible");
    expect(ids({ l5: { lang: "ja-JP" } })).toContain("l5.lang.header_mismatch");
    expect(ids({ l5: { tz: "Asia/Tokyo" } })).toContain("l5.tz.geo_mismatch");
    expect(ids({ l5: { tz: "America/Chicago" } })).not.toContain("l5.tz.geo_mismatch");
  });
  it("missing sub-resource fetch / cookie and weights override", () => {
    expect(ids({}, ctx({ scriptSeen: false, cookiePersisted: false }))).toEqual(["l2.subres.script_missing", "l2.cookie.not_persisted"]);
    expect(evaluateSensor({}, ctx({ scriptSeen: false }), { "l2.subres.script_missing": 0 })).toEqual([]);
  });
});

describe("sensor resolution (15.7)", () => {
  const link = (mode: string, challengeType: string, sensor?: string): LinkConfig => ({ protection: { mode, challengeType, ...(sensor ? { sensor } : {}) } }) as unknown as LinkConfig;
  it("auto: strict/balanced always, permissive adaptive; none forces off; explicit off", () => {
    expect(resolveSensor(link("strict", "invisible"))).toBe("always");
    expect(resolveSensor(link("balanced", "invisible", "auto"))).toBe("always");
    expect(resolveSensor(link("permissive", "invisible"))).toBe("adaptive");
    expect(resolveSensor(link("balanced", "none"))).toBe("off");
    expect(resolveSensor(link("balanced", "invisible", "off"))).toBe("off");
    expect(resolveSensor(link("permissive", "invisible", "always"))).toBe("always");
  });
});

describe("normal-launch driver configuration (no automation)", () => {
  const c = { edgeBase: "https://localhost:8443", slug: "tx1", url: "https://localhost:8443/tx1", testIp: "85.4.0.10" } as CaseContext;
  it("uses the as-ip dev hook with a simulated IP, else the link itself", () => {
    expect(startUrl(c)).toBe("https://localhost:8443/__ab/dev/as-ip?ip=85.4.0.10&next=%2Ftx1");
    expect(startUrl({ ...c, testIp: undefined })).toBe(c.url);
  });
  it("variants map to flags / prefs and never contain automation switches", () => {
    const a = chromiumArgs({ browser: "edge", private: true, lang: "de-CH", dark: true, nojs: true }, "D", "U");
    expect(a).toEqual(expect.arrayContaining(["--user-data-dir=D", "--inprivate", "--lang=de-CH", "--force-dark-mode", "--blink-settings=scriptEnabled=false", "U"]));
    expect(chromiumArgs({ browser: "chrome", private: true }, "D", "U")).toContain("--incognito");
    for (const bad of ["--remote-debugging-port", "--enable-automation", "--headless"]) expect(a.join(" ")).not.toContain(bad);
    expect(chromiumArgs({ browser: "chrome", small: true }, "D", "U")).toContain("--window-size=420,720");
    expect(chromiumPrefs({ browser: "chrome", nojs: true })["profile"]).toEqual({ default_content_setting_values: { javascript: 2 } });
    expect(chromiumPrefs({ browser: "chrome", lang: "de-CH" })["intl"]).toBeDefined();
    expect(chromiumPrefs({ browser: "edge", trackingStrict: true })["tracking_prevention"]).toBeDefined();
    expect(firefoxUserJs({ browser: "firefox", rfp: true })).toContain('user_pref("privacy.resistFingerprinting", true);');
    expect(firefoxUserJs({ browser: "firefox" })).not.toContain("resistFingerprinting");
  });
});

describe("contract test vectors (contracts/test-vectors/sensor-envelope.json)", () => {
  const v = JSON.parse(readFileSync(resolve(import.meta.dirname, "../../../contracts/test-vectors/sensor-envelope.json"), "utf8")) as {
    cases: { tokenKey: string; tid: string; derivedKeyB64: string; ivB64: string; plaintext: string; ctB64: string }[];
  };
  it.each(v.cases)("key derivation, AAD = tid string, ct||tag ($name)", (c) => {
    const tk = Buffer.from(c.tokenKey, "utf8");
    expect(envelopeKey(tk, c.tid).toString("base64")).toBe(c.derivedKeyB64);
    const iv = Buffer.from(c.ivB64, "base64");
    const enc = createCipheriv("aes-256-gcm", envelopeKey(tk, c.tid), iv);
    enc.setAAD(Buffer.from(c.tid, "utf8"));
    expect(Buffer.concat([enc.update(c.plaintext, "utf8"), enc.final(), enc.getAuthTag()]).toString("base64")).toBe(c.ctB64);
    expect(JSON.stringify(decryptEnvelope(tk, c.tid, c.ivB64, c.ctB64))).toBe(JSON.stringify(JSON.parse(c.plaintext)));
    void createDecipheriv;
  });
  it("page markup follows 15.4 (head refresh, body link, ab-boot data block)", () => {
    const h = sensorPage("a.b", "k", "n");
    expect(h).toMatch(/<head>[\s\S]*<noscript><meta http-equiv="refresh" content="0;url=\/__ab\/s\/nojs\?t=a\.b"><\/noscript><\/head>/);
    expect(h).toContain('<script id="ab-boot" type="application/json">');
    expect(h).toContain('crossorigin="anonymous" defer');
  });
});
