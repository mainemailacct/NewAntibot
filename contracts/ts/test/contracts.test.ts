import { readFileSync, readdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { Ajv2020 } from "ajv/dist/2020.js";
import addFormats from "ajv-formats";
import { parse } from "yaml";
import {
  canonicalIp, hashIp, linkKey, domainKey, DecisionSubject, whitelistKey, GLOBAL_ORG_ID,
  resolveSensorMode, sensorCsp, sensorSnapshotKey, sensorJsKey, deviceKey, deviceIpsKey, deviceByIpKey, deviceFlaggedKey,
  AttrSensorStatus, type SensorBootstrap, type SensorPayload, type SensorEnvelope,
} from "../src/index.js";

const contracts = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const readJson = (p: string) => JSON.parse(readFileSync(join(contracts, p), "utf8"));

describe("hashIp", () => {
  const vf = readJson("test-vectors/iphash.json") as {
    vectors: { key: string; input: string; canonical: string; expected: string }[];
  };
  it("has enough vectors", () => expect(vf.vectors.length).toBeGreaterThanOrEqual(8));
  for (const v of vf.vectors) {
    it(`matches ${v.input}`, () => {
      expect(canonicalIp(v.input)).toBe(v.canonical);
      expect(hashIp(v.key, v.input)).toBe(v.expected);
    });
  }
});

describe("keys", () => {
  it("builds per-org whitelist keys (CC-1)", () => {
    expect(whitelistKey("org-1")).toBe("ab:whitelist:cidrs:org-1");
    expect(whitelistKey(GLOBAL_ORG_ID)).toBe("ab:whitelist:cidrs:_global");
  });
  it("builds keys", () => {
    expect(linkKey("Go.Brand.Example", "x")).toBe("ab:link:go.brand.example:x");
    expect(linkKey("", "x")).toBe("ab:link:_default:x");
    expect(domainKey("A.com")).toBe("ab:domain:a.com");
    expect(DecisionSubject).toBe("ab.events.decision.v1");
  });
});

describe("schemas", () => {
  const ajv = new Ajv2020({ strict: false, allErrors: true });
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  ((addFormats as any).default ?? addFormats)(ajv);
  const cases: [string, string, number][] = [
    ["schemas/link-config.schema.json", "link-config", 3],
    ["schemas/decision-event.schema.json", "decision-event", 5],
    ["schemas/sensor-payload.schema.json", "sensor-payload", 4],
  ];
  for (const [schemaPath, prefix, min] of cases) {
    const validate = ajv.compile(readJson(schemaPath));
    const files = readdirSync(join(contracts, "schemas/examples")).filter((f) =>
      f.startsWith(prefix),
    );
    it(`has examples for ${prefix}`, () => expect(files.length).toBeGreaterThanOrEqual(min));
    for (const f of files) {
      it(`${f} validates`, () => {
        const ok = validate(readJson(`schemas/examples/${f}`));
        expect(validate.errors ?? []).toEqual([]);
        expect(ok).toBe(true);
      });
    }
  }
  it("rejects an invalid link", () => {
    const validate = ajv.getSchema("https://antibot.dev/schemas/link-config.schema.json")!;
    expect(validate({ v: 1 })).toBe(false);
  });
});

describe("openapi", () => {
  it("covers every architecture endpoint", () => {
    const doc = parse(readFileSync(join(contracts, "openapi.yaml"), "utf8")) as {
      paths: Record<string, Record<string, unknown>>;
    };
    const expected: [string, string][] = [
      ["/auth/register", "post"],
      ["/auth/login", "post"],
      ["/auth/logout", "post"],
      ["/auth/me", "get"],
      ["/links", "get"],
      ["/links", "post"],
      ["/links/{id}", "get"],
      ["/links/{id}", "patch"],
      ["/links/{id}", "delete"],
      ["/links/{id}/qr", "get"],
      ["/domains", "get"],
      ["/domains", "post"],
      ["/domains/{id}/verify", "post"],
      ["/domains/{id}", "delete"],
      ["/whitelist", "get"],
      ["/whitelist", "post"],
      ["/whitelist/{id}", "delete"],
      ["/analytics/overview", "get"],
      ["/analytics/timeseries", "get"],
      ["/analytics/breakdown", "get"],
      ["/analytics/decisions", "get"],
      ["/analytics/export", "get"],
      ["/stream/decisions", "get"],
      ["/abuse/reports", "post"],
      ["/abuse/reports", "get"],
      ["/abuse/reports/{id}", "patch"],
      ["/privacy/delete", "post"],
      ["/audit-log", "get"],
      ["/healthz", "get"],
      ["/auth/totp/setup", "post"],
      ["/auth/totp/enable", "post"],
      ["/auth/totp/disable", "post"],
      ["/auth/login/totp", "post"],
      ["/auth/accept-invite", "post"],
      ["/org/members", "get"],
      ["/org/members", "post"],
      ["/org/members/{userId}", "patch"],
      ["/org/members/{userId}", "delete"],
      ["/api-keys", "get"],
      ["/api-keys", "post"],
      ["/api-keys/{id}", "delete"],
      ["/admin/abuse/reports", "get"],
      ["/admin/abuse/reports/{id}", "patch"],
      ["/signals", "get"],
      ["/analytics/signals", "get"],
      ["/analytics/labels", "post"],
    ];
    for (const [p, m] of expected) expect(doc.paths[p]?.[m], `${m} ${p}`).toBeDefined();
  });
});

describe("sensor contracts (M2)", () => {
  it("resolveSensorMode matches the shared table", () => {
    const tf = readJson("test-vectors/sensor-mode.json") as {
      cases: { mode: string; sensor: string; challengeType: string; expected: string }[];
    };
    expect(tf.cases.length).toBeGreaterThanOrEqual(10);
    for (const c of tf.cases) expect(resolveSensorMode(c.mode, c.sensor, c.challengeType), JSON.stringify(c)).toBe(c.expected);
  });

  it("builds keys and CSP", () => {
    expect(sensorSnapshotKey("t")).toBe("ab:sensor:t:t");
    expect(sensorJsKey("d")).toBe("ab:sensor:js:d");
    expect([deviceKey("h"), deviceIpsKey("h"), deviceByIpKey("i"), deviceFlaggedKey("h")]).toEqual([
      "ab:dh:h", "ab:dh:ips:h", "ab:dh:byip:i", "ab:dh:flagged:h",
    ]);
    expect(sensorCsp("abc")).toContain("script-src 'nonce-abc' 'wasm-unsafe-eval'");
    expect(AttrSensorStatus).toBe("sensor_status");
  });

  it("types accept the examples", () => {
    const p = readJson("schemas/examples/sensor-payload.chrome-windows.json") as SensorPayload;
    const e: SensorEnvelope = { v: 1, t: "a.b", enc: "none", p };
    const b: SensorBootstrap = { t: "a.b", k: "AA==", s: null };
    expect(e.v + b.t.length).toBeGreaterThan(0);
  });

  it("envelope schema validates both forms", () => {
    const ajv = new Ajv2020({ strict: false, allErrors: true });
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    ((addFormats as any).default ?? addFormats)(ajv);
      ajv.addSchema(readJson("schemas/sensor-payload.schema.json"));
    const validate = ajv.compile(readJson("schemas/sensor-envelope.schema.json"));
    expect(validate({ v: 1, t: "a.b", iv: "AAECAwQFBgcICQoL", ct: "AAAA" })).toBe(true);
    expect(validate({ v: 1, t: "a.b", enc: "none", p: { v: 1, dur: 3 } })).toBe(true);
    expect(validate({ v: 1, t: "a.b" })).toBe(false);
  });

  it("verifies envelope and ticket vectors with WebCrypto", async () => {
    const vf = readJson("test-vectors/sensor-envelope.json") as {
      cases: { tokenKey: string; tid: string; derivedKeyB64: string; ivB64: string; plaintext: string; ctB64: string }[];
      ticket: { tokenKey: string; json: string; signatureB64u: string; ticket: string };
    };
    expect(vf.cases.length).toBeGreaterThanOrEqual(3);
    const subtle = globalThis.crypto.subtle;
    const enc = new TextEncoder();
    const b64 = (s: string) => Uint8Array.from(Buffer.from(s, "base64"));
    const hmac = async (key: string, msg: string) => {
      const k = await subtle.importKey("raw", enc.encode(key), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
      return new Uint8Array(await subtle.sign("HMAC", k, enc.encode(msg)));
    };
    for (const c of vf.cases) {
      const raw = await hmac(c.tokenKey, "ab-sensor-k1|" + c.tid);
      expect(Buffer.from(raw).toString("base64")).toBe(c.derivedKeyB64);
      const key = await subtle.importKey("raw", raw, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
      const params = { name: "AES-GCM", iv: b64(c.ivB64), additionalData: enc.encode(c.tid) };
      const ct = new Uint8Array(await subtle.encrypt(params, key, enc.encode(c.plaintext)));
      expect(Buffer.from(ct).toString("base64")).toBe(c.ctB64);
      const pt = new Uint8Array(await subtle.decrypt(params, key, b64(c.ctB64)));
      expect(new TextDecoder().decode(pt)).toBe(c.plaintext);
    }
    const sig = await hmac(vf.ticket.tokenKey, "ab-sensor-t1|" + vf.ticket.json);
    expect(Buffer.from(sig).toString("base64url")).toBe(vf.ticket.signatureB64u);
    expect(`${Buffer.from(vf.ticket.json).toString("base64url")}.${Buffer.from(sig).toString("base64url")}`).toBe(vf.ticket.ticket);
  });
});
