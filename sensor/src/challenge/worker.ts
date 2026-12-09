import { argonSolve } from "./argon.js";
import { shaSolve } from "./kernel.js";

/** PoW worker (classic script, WebAssembly inlined by the build). Protocol: in {alg, seed: Uint8Array, bits}; out {t:"r"} ready, {t:"p", h} progress, {t:"d", n, h} solved, {t:"e"} failed. */
declare const __AB_WASM__: string;

interface Wasm {
  memory: WebAssembly.Memory;
  seedPtr(): number;
  solveSha(start: number, count: number, bits: number): number;
  solveArgon(start: number, count: number, bits: number): number;
}

const ctx = self as unknown as { postMessage(m: unknown): void; onmessage: ((e: MessageEvent) => void) | null };

async function loadWasm(): Promise<Wasm | null> {
  try {
    if (typeof __AB_WASM__ === "undefined" || typeof WebAssembly === "undefined") return null;
    const bin = atob(__AB_WASM__);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    const { instance } = await WebAssembly.instantiate(bytes, { env: { abort: () => { throw new Error("abort"); } } });
    return instance.exports as unknown as Wasm;
  } catch {
    return null; // blocked by the worker CSP or unsupported: use the JS kernels
  }
}

ctx.postMessage({ t: "r" });
ctx.onmessage = (ev: MessageEvent): void => {
  const m = ev.data as { alg: string; seed: Uint8Array; bits: number };
  void (async () => {
    try {
      const wasm = await loadWasm();
      if (wasm) new Uint8Array(wasm.memory.buffer, wasm.seedPtr(), 16).set(m.seed);
      const argon = m.alg === "argon2id";
      const batch = argon ? 4 : 1 << 16;
      let start = 0;
      for (;;) {
        const n = wasm
          ? argon ? wasm.solveArgon(start, batch, m.bits) : wasm.solveSha(start, batch, m.bits)
          : argon ? argonSolve(m.seed, start, batch, m.bits) : shaSolve(m.seed, start, batch, m.bits);
        if (n >= 0) {
          ctx.postMessage({ t: "d", n, h: n - 0 + 1 });
          return;
        }
        start += batch;
        ctx.postMessage({ t: "p", h: start });
        await new Promise<void>((r) => setTimeout(r, 0)); // let a "stop" or a terminate() in between
      }
    } catch {
      ctx.postMessage({ t: "e" });
    }
  })();
};
