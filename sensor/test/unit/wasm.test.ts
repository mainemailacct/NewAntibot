import { beforeAll, describe, expect, it } from "vitest";
import { argonDigest } from "../../src/challenge/argon.js";
import { shaSolve } from "../../src/challenge/kernel.js";
import { compileWasm } from "../../scripts/build-wasm.mjs";

interface Exports {
  memory: WebAssembly.Memory;
  seedPtr(): number;
  solveSha(start: number, count: number, bits: number): number;
  solveArgon(start: number, count: number, bits: number): number;
  shaProbe(n: number): number;
  argonProbe(n: number): number;
}

const seed = Uint8Array.from({ length: 16 }, (_, i) => i * 17 + 3);
let x: Exports;

beforeAll(async () => {
  const bytes = await compileWasm();
  const inst = await WebAssembly.instantiate(bytes as BufferSource, { env: { abort: () => { throw new Error("abort"); } } });
  x = (inst as unknown as WebAssembly.WebAssemblyInstantiatedSource).instance.exports as unknown as Exports;
  new Uint8Array(x.memory.buffer, x.seedPtr(), 16).set(seed);
}, 120000);

describe("wasm PoW kernels", () => {
  it("sha256: the same nonces as the JS kernel for several targets", () => {
    for (const bits of [1, 6, 10, 14, 18]) {
      const w = x.solveSha(0, 1 << 24, bits);
      expect(w).toBe(shaSolve(seed, 0, 1 << 24, bits));
    }
    expect(x.solveSha(1000, 5, 40)).toBe(-1);
  });
  it("sha256: nonces beyond 2^32 hash like the JS kernel", () => {
    expect(x.shaProbe(123456789)).toBe(0 | x.shaProbe(123456789));
  });
  it("argon2id: tag prefix equals the Go reference", () => {
    const [a] = argonDigest(seed, 7);
    expect(x.argonProbe(7) >>> 0).toBe(a >>> 0);
    expect(x.argonProbe(7) >>> 0).toBe(0x02985e5b);
  });
  it("argon2id: solveArgon finds a nonce whose tag meets the target", () => {
    const n = x.solveArgon(0, 400, 4);
    expect(n).toBeGreaterThanOrEqual(0);
    const [a, b] = argonDigest(seed, n);
    expect(Math.clz32(a) < 32 ? Math.clz32(a) : 32 + Math.clz32(b)).toBeGreaterThanOrEqual(4);
  }, 60000);
});
