import * as nodeCrypto from "node:crypto";
import { createHash } from "node:crypto";
import { readFileSync, readdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { Ajv2020 } from "ajv/dist/2020.js";
import addFormats from "ajv-formats";
import { parse } from "yaml";
import {
  bitsFor, check, checkArgon2, decodeSeed, formatNonce, parseNonce, leadingZeroBits, powInput,
  resolveChallengeLadder, kid, keyThumbprint, thumbprintInput, verifyKeySignature, keyStatus,
  cidRequestId, splitToken, challengeCsp, powKey, keyHistKey, hpDeviceKey, cidKey, cidSeenKey, loginSprayKey,
  ConversionSubject, LoginSubject, ModelActiveKey,
  type PublicJwk, type DeviceKeyProof, type SensorPayload,
} from "../src/index.js";

const contracts = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const readJson = (p: string) => JSON.parse(readFileSync(join(contracts, p), "utf8"));
// crypto.argon2Sync exists in Node >= 24.7; @types/node 22 does not declare it yet.
const argon2Sync = (nodeCrypto as unknown as {
  argon2Sync: (alg: string, p: { message: Buffer; nonce: Buffer; parallelism: number; tagLength: number; memory: number; passes: number }) => Buffer;
}).argon2Sync;
const sha256 = (d: Uint8Array): Uint8Array => new Uint8Array(createHash("sha256").update(d).digest());
const argon2id = (pwd: Uint8Array, salt: Uint8Array): Uint8Array =>
  new Uint8Array(argon2Sync("argon2id", { message: Buffer.from(pwd), nonce: Buffer.from(salt), parallelism: 1, tagLength: 32, memory: 1024, passes: 1 }));

describe("M3 schemas", () => {
  const ajv = new Ajv2020({ strict: false, allErrors: true });
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  ((addFormats as any).default ?? addFormats)(ajv);
  const names = ["sensor-payload", "link-config", "decision-event", "beacon-payload", "pow-verify", "puzzle-verify",
    "conversion-event", "login-risk-event", "model-registry", "sensor-manifest"];
  for (const n of names) ajv.addSchema(readJson(`schemas/${n}.schema.json`));
  const cases: [string, string, number][] = [
    ["sensor-payload", "sensor-payload.m3-", 2], ["beacon-payload", "beacon-payload.", 1], ["pow-verify", "pow-verify.", 1],
    ["puzzle-verify", "puzzle-verify.", 1], ["conversion-event", "conversion-event.", 2], ["login-risk-event", "login-risk-event.", 1],
    ["model-registry", "model-registry.", 1], ["sensor-manifest", "sensor-manifest.", 2], ["link-config", "link-config.m3", 2],
    ["decision-event", "decision-event.m3_", 4],
  ];
  const all = readdirSync(join(contracts, "schemas/examples"));
  for (const [schema, prefix, min] of cases) {
    const validate = ajv.getSchema(`https://antibot.dev/schemas/${schema}.schema.json`)!;
    const files = all.filter((f) => f.startsWith(prefix));
    it(`${prefix}* has examples`, () => expect(files.length).toBeGreaterThanOrEqual(min));
    for (const f of files) {
      it(`${f} validates`, () => {
        const ok = validate(readJson(`schemas/examples/${f}`));
        expect(validate.errors ?? []).toEqual([]);
        expect(ok).toBe(true);
      });
    }
  }
  it("rejects bad M3 payloads", () => {
    const sp = ajv.getSchema("https://antibot.dev/schemas/sensor-payload.schema.json")!;
    expect(sp({ v: 1, l6: { pointer: { straightness: 5 } } })).toBe(false);
    expect(sp({ v: 1, l6: { surprise: 1 } })).toBe(false);
    expect(sp({ v: 1, key: { kid: "short" } })).toBe(false);
    const pv = ajv.getSchema("https://antibot.dev/schemas/pow-verify.schema.json")!;
    expect(pv({ v: 1, t: "a.b", n: "xyz" })).toBe(false);
    const dm = ajv.getSchema("https://antibot.dev/schemas/decision-event.schema.json")!;
    expect(dm({ phase: "weird" })).toBe(false);
  });
  it("keeps every M2 example valid against the M3 schemas", () => {
    const sp = ajv.getSchema("https://antibot.dev/schemas/sensor-payload.schema.json")!;
    for (const f of all.filter((x) => x.startsWith("sensor-payload."))) expect(sp(readJson(`schemas/examples/${f}`)), f).toBe(true);
  });
  it("typed examples compile", () => {
    const p = readJson("schemas/examples/sensor-payload.m3-human.json") as SensorPayload;
    const b = p.l6;
    expect(b?.pointer?.n).toBe(11);
    expect(p.vm?.var).toBe(17);
  });
});

describe("PoW vectors", () => {
  const f = readJson("test-vectors/pow.json") as {
    sha256: { seed: string; nonce: number; nonceHex: string; bits: number; ok: boolean; zeroBits: number }[];
    argon2id: { seed: string; nonce: number; nonceHex: string; bits: number; ok: boolean; zeroBits: number; digest: string }[];
    bitsFor: { thresholds: { challenge: number; bot: number }; cases: { risk: number; min: number; max: number; expected: number }[] };
  };
  it("sha256", () => {
    expect(f.sha256.length).toBeGreaterThanOrEqual(15);
    for (const c of f.sha256) {
      const seed = decodeSeed(c.seed);
      expect(formatNonce(c.nonce)).toBe(c.nonceHex);
      expect(parseNonce(c.nonceHex)).toBe(BigInt(c.nonce));
      expect(leadingZeroBits(sha256(powInput(seed, c.nonce)))).toBe(c.zeroBits);
      expect(check(seed, c.nonce, c.bits, sha256), JSON.stringify(c)).toBe(c.ok);
    }
  });
  it("argon2id", () => {
    expect(f.argon2id.length).toBeGreaterThanOrEqual(4);
    for (const c of f.argon2id) {
      const seed = decodeSeed(c.seed);
      expect(checkArgon2(seed, c.nonce, c.bits, argon2id), JSON.stringify(c)).toBe(c.ok);
    }
  });
  it("bitsFor", () => {
    for (const c of f.bitsFor.cases) expect(bitsFor(c.risk, f.bitsFor.thresholds, c.min, c.max), JSON.stringify(c)).toBe(c.expected);
    expect(bitsFor(50, { challenge: 80, bot: 80 }, 17, 21)).toBe(21);
    expect(bitsFor(Number.NaN, { challenge: 35, bot: 80 }, 17, 21)).toBe(17);
  });
  it("rejects malformed nonces", () => {
    expect(() => parseNonce("zz")).toThrow();
    expect(() => parseNonce("ABCDEF0123456789")).toThrow();
  });
});

describe("challenge ladder vectors", () => {
  const f = readJson("test-vectors/challenge-ladder.json") as {
    cases: { mode: string; challengeType: string; interactiveEnabled: boolean; expected: unknown }[];
  };
  it("matches the shared table", () => {
    expect(f.cases.length).toBeGreaterThanOrEqual(12);
    for (const c of f.cases) expect(resolveChallengeLadder(c.mode, c.challengeType, c.interactiveEnabled), JSON.stringify(c)).toEqual(c.expected);
  });
});

describe("token formats", () => {
  const f = readJson("test-vectors/tokens.json") as {
    powTicket: { json: string; ticket: string };
    cid: { rid: string; cid: string; malformed: string[] };
    honeypot: { json: string; token: string };
  };
  it("parses cid, honeypot and ticket shapes", () => {
    expect(cidRequestId(f.cid.cid)).toBe(f.cid.rid);
    for (const m of f.cid.malformed.filter((x) => x === "" || x.endsWith(".") || x.startsWith("."))) expect(cidRequestId(m)).toBeNull();
    expect(splitToken(f.cid.cid)!.mac).toHaveLength(16);
    const hp = splitToken(f.honeypot.token)!;
    expect(new TextDecoder().decode(hp.payload)).toBe(f.honeypot.json);
    expect(hp.mac).toHaveLength(16);
    const pt = splitToken(f.powTicket.ticket)!;
    expect(new TextDecoder().decode(pt.payload)).toBe(f.powTicket.json);
  });
});

describe("device key vectors", () => {
  const f = readJson("test-vectors/device-key.json") as {
    jwk: PublicJwk; thumbprintInput: string; thumbprint: string; kid: string; tid: string;
    verify: { name: string; jwk: PublicJwk; tid: string; sig: string; ok: boolean }[];
    status: { name: string; key: DeviceKeyProof | null; tid: string; expected: string }[];
  };
  it("thumbprint and kid", () => {
    expect(thumbprintInput(f.jwk)).toBe(f.thumbprintInput);
    expect(keyThumbprint(f.jwk, sha256)).toBe(f.thumbprint);
    expect(kid(f.jwk, sha256)).toBe(f.kid);
  });
  it("verifies signatures", async () => {
    for (const c of f.verify) expect(await verifyKeySignature(c.jwk, c.tid, c.sig), c.name).toBe(c.ok);
  });
  it("key status", async () => {
    for (const c of f.status) expect(await keyStatus(c.key, c.tid, sha256), c.name).toBe(c.expected);
  });
  it("the human example's key verifies for the documented tid", async () => {
    const p = readJson("schemas/examples/sensor-payload.m3-human.json") as { key: DeviceKeyProof };
    expect(await keyStatus(p.key, "cTF3MmUzcjR0NXk2dTdpOA", sha256)).toBe("ok");
  });
});

describe("M3 keys and constants", () => {
  it("builds keys", () => {
    expect(powKey("c")).toBe("ab:pow:c");
    expect(keyHistKey("k")).toBe("ab:kh:k");
    expect(hpDeviceKey("d")).toBe("ab:hp:d:d");
    expect(cidKey("r")).toBe("ab:cid:r");
    expect(cidSeenKey("r")).toBe("ab:cid:seen:r");
    expect(loginSprayKey("o", "p")).toBe("ab:login:spray:o:p");
    expect(ModelActiveKey).toBe("ab:model:active");
    expect(ConversionSubject).toBe("ab.events.conversion.v1");
    expect(LoginSubject).toBe("ab.events.login.v1");
    expect(challengeCsp("abc")).toContain("style-src 'nonce-abc'");
    expect(challengeCsp("abc")).not.toContain("{N}");
  });
});

describe("openapi M3", () => {
  const doc = parse(readFileSync(join(contracts, "openapi.yaml"), "utf8")) as { paths: Record<string, Record<string, unknown>> };
  it("documents every M3 endpoint", () => {
    const expected: [string, string][] = [
      ["/conversions", "post"], ["/analytics/conversions", "get"], ["/risk/login", "post"], ["/analytics/login-risk", "get"],
      ["/alerts/rules", "get"], ["/alerts/rules", "post"], ["/alerts/rules/{id}", "patch"], ["/alerts/rules/{id}", "delete"],
      ["/alerts/channels", "get"], ["/alerts/channels", "post"], ["/alerts/channels/{id}", "patch"], ["/alerts/channels/{id}", "delete"],
      ["/alerts/channels/{id}/test", "post"], ["/alerts/events", "get"],
      ["/models", "get"], ["/models/{version}/activate", "post"], ["/models/{version}/shadow-metrics", "get"],
    ];
    for (const [p, m] of expected) expect(doc.paths[p]?.[m], `${m} ${p}`).toBeDefined();
  });
});
