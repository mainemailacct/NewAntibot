import { describe, expect, it } from "vitest";
import { createHash } from "node:crypto";
import { argonDigest } from "../../src/challenge/argon.js";
import { leadingZeros, nonceHex, shaSolve } from "../../src/challenge/kernel.js";

const seed = Uint8Array.from({ length: 16 }, (_, i) => i * 17 + 3);

function shaLz(n: number): number {
  const h = createHash("sha256");
  h.update("ab-pow-1|");
  h.update(seed);
  h.update(Buffer.from(nonceHex(n), "hex"));
  const d = h.digest();
  return leadingZeros(d.readInt32BE(0), d.readInt32BE(4));
}

describe("PoW kernels", () => {
  it("nonceHex is 8 little-endian bytes", () => {
    expect(nonceHex(0)).toBe("0000000000000000");
    expect(nonceHex(0x01020304)).toBe("0403020100000000");
    expect(nonceHex(2 ** 32 + 5)).toBe("0500000001000000");
  });
  it("shaSolve returns the first nonce meeting the target (checked with node:crypto)", () => {
    for (const bits of [4, 8, 12, 16]) {
      const n = shaSolve(seed, 0, 1 << 22, bits);
      expect(n).toBeGreaterThanOrEqual(0);
      expect(shaLz(n)).toBeGreaterThanOrEqual(bits);
      for (let k = 0; k < Math.min(n, 3000); k++) expect(shaLz(k)).toBeLessThan(bits);
    }
  });
  it("BigInt argon2id equals the Go reference vector", () => {
    // Vector from Go: contract.PowArgon2Digest(seed, 7) first 8 bytes (see edge/internal/variant/pow_vectors_test.go).
    const [a, b] = argonDigest(seed, 7);
    expect([a >>> 0, b >>> 0].map((x) => x.toString(16).padStart(8, "0")).join("")).toBe("02985e5bd724dae2");
  }, 120000);
});
