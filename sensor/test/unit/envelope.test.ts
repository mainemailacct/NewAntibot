import { describe, expect, it } from "vitest";
import { createDecipheriv } from "node:crypto";
import { buildEnvelope, parseBootstrap, ticketId } from "../../src/envelope.js";
import { b64, unb64 } from "../../src/util.js";
import type { SensorPayload } from "../../src/types.js";
import { readJson, validateEnvelope, validatePayload } from "../helpers/schema.js";

interface Vec { name: string; tid: string; derivedKeyB64: string; ivB64: string; plaintext: string; ctB64: string }
const vectors = readJson("contracts/test-vectors/sensor-envelope.json") as { cases: Vec[]; ticket: { ticket: string } };

describe("envelope test vectors", () => {
  for (const c of vectors.cases) {
    it(`${c.name}: byte-identical ciphertext for the fixed IV`, async () => {
      const ticket = vectors.ticket.ticket;
      const boot = { t: ticket, k: c.derivedKeyB64, s: null };
      // The ticket vector's tid differs from the case tid, so build a ticket carrying the case tid.
      const json = JSON.stringify({ tid: c.tid });
      boot.t = btoa(json).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "") + ".sig";
      const env = await buildEnvelope(JSON.parse(c.plaintext) as SensorPayload, boot, { iv: unb64(c.ivB64) });
      expect(env).toMatchObject({ v: 1, iv: c.ivB64 });
      if (!("ct" in env)) throw new Error("expected encrypted form");
      expect(env.ct).toBe(c.ctB64);
      expect(validateEnvelope(env)).toEqual([]);
    });

    it(`${c.name}: decrypts with Node crypto (AAD = tid)`, () => {
      const raw = Buffer.from(c.ctB64, "base64");
      const d = createDecipheriv("aes-256-gcm", Buffer.from(c.derivedKeyB64, "base64"), Buffer.from(c.ivB64, "base64"));
      d.setAAD(Buffer.from(c.tid));
      d.setAuthTag(raw.subarray(raw.length - 16));
      const pt = Buffer.concat([d.update(raw.subarray(0, raw.length - 16)), d.final()]).toString("utf8");
      expect(pt).toBe(c.plaintext);
      expect(validatePayload(JSON.parse(pt))).toEqual([]);
    });
  }

  it("extracts tid from the vector ticket", () => {
    expect(ticketId(vectors.ticket.ticket)).toBe("cTF3MmUzcjR0NXk2dTdpOA");
  });
});

describe("buildEnvelope", () => {
  const boot = { t: vectors.ticket.ticket, k: vectors.cases[0]!.derivedKeyB64, s: null };
  const payload: SensorPayload = { v: 1, dur: 5 };

  it("uses a fresh 12-byte IV each time", async () => {
    const a = await buildEnvelope(payload, boot);
    const b = await buildEnvelope(payload, boot);
    if (!("iv" in a) || !("iv" in b)) throw new Error("expected encrypted form");
    expect(a.iv).not.toBe(b.iv);
    expect(unb64(a.iv)).toHaveLength(12);
    expect(validateEnvelope(a)).toEqual([]);
  });

  it("falls back to enc:none without WebCrypto", async () => {
    const e = await buildEnvelope(payload, boot, { subtle: undefined });
    expect(e).toEqual({ v: 1, t: boot.t, enc: "none", p: payload });
    expect(validateEnvelope(e)).toEqual([]);
  });

  it("falls back to enc:none when the key is unusable", async () => {
    const e = await buildEnvelope(payload, { ...boot, k: b64(new Uint8Array(5)) });
    expect("enc" in e && e.enc).toBe("none");
  });
});

describe("parseBootstrap", () => {
  it("normalises s and rejects garbage", () => {
    expect(parseBootstrap('{"t":"a.b","k":"AA==","s":null}').s).toBeNull();
    expect(parseBootstrap('{"t":"a.b","k":"AA==","s":"stun:h:3478"}').s).toBe("stun:h:3478");
    expect(() => parseBootstrap("nope")).toThrow();
    expect(() => parseBootstrap('{"k":"x"}')).toThrow();
    expect(() => parseBootstrap(null)).toThrow();
  });
});

describe("contract example payloads", () => {
  for (const n of ["chrome-windows", "headless-chromium", "iphone-safari", "sparse"]) {
    it(`${n} validates`, () => {
      expect(validatePayload(readJson(`contracts/schemas/examples/sensor-payload.${n}.json`))).toEqual([]);
    });
  }
});
