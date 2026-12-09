import { describe, expect, it } from "vitest";
import { webcrypto } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { deviceKey, keyId, KEY_BUDGET_MS } from "../../src/key.js";
import { repoRoot } from "../helpers/schema.js";

interface Vectors {
  jwk: { kty: "EC"; crv: "P-256"; x: string; y: string };
  kid: string;
  tid: string;
  sig: string;
  thumbprint: string;
}
const vec = JSON.parse(readFileSync(join(repoRoot, "contracts/test-vectors/device-key.json"), "utf8")) as Vectors;
const subtle = webcrypto.subtle as unknown as SubtleCrypto;

describe("device key (unit)", () => {
  it("kid matches the T-030 device-key vectors (RFC 7638 thumbprint, first 22 chars)", async () => {
    expect(await keyId(vec.jwk, subtle)).toBe(vec.kid);
    expect(vec.kid).toBe(vec.thumbprint.slice(0, 22));
  });

  it("is absent (null, never an error) without IndexedDB or WebCrypto", async () => {
    expect(await deviceKey("tid", 50, { idb: undefined, subtle })).toBeNull();
    expect(await deviceKey("tid", 50, { idb: {} as IDBFactory, subtle: undefined })).toBeNull();
  });

  it("is absent when IndexedDB throws or never answers, within the 50 ms budget", async () => {
    const throwing = { open: () => { throw new Error("SecurityError"); } } as unknown as IDBFactory;
    expect(await deviceKey("tid", 50, { idb: throwing, subtle })).toBeNull();
    const hanging = { open: () => ({}) } as unknown as IDBFactory; // request never fires
    const t0 = Date.now();
    expect(await deviceKey("tid", KEY_BUDGET_MS, { idb: hanging, subtle })).toBeNull();
    const ms = Date.now() - t0;
    expect(ms).toBeGreaterThanOrEqual(KEY_BUDGET_MS - 5);
    expect(ms).toBeLessThan(KEY_BUDGET_MS + 150);
  });
});
