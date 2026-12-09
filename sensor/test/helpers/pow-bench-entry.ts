import { solvePow } from "../../src/challenge/pow.js";

// Bench harness entry: window.__solve(alg, bits, seedB64u, workerUrl) -> {ms, h}
(window as unknown as Record<string, unknown>)["__solve"] = async (alg: string, bits: number, seed: string, w: string) => {
  const t0 = performance.now();
  const s = await solvePow({ t: "", alg, bits, seed, v: "", w, wsri: "" });
  return { ms: performance.now() - t0, h: s.h };
};
