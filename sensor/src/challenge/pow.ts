import { argonSolve } from "./argon.js";
import { nonceHex, shaSolve } from "./kernel.js";
import { unb64 } from "../util.js";
import type { PowBoot } from "./types.js";

/** Result of a solved PoW: the nonce in the verify-body format, the hashes tried and the client solve time. */
export interface Solution {
  n: string;
  h: number;
  ms: number;
}

export type Progress = (hashesTried: number) => void;

/** Expected number of hashes for `bits` (progress is shown against this; the real count is geometric). */
export const expectedHashes = (alg: string, bits: number): number => 2 ** bits * (alg === "argon2id" ? 1 : 1);

function viaWorker(boot: PowBoot, seed: Uint8Array, onProgress: Progress, ownWorker: { w: Worker | null }): Promise<{ n: number; h: number }> {
  return new Promise((resolve, reject) => {
    let w: Worker;
    try {
      w = new Worker(boot.w);
    } catch (e) {
      reject(e);
      return;
    }
    ownWorker.w = w;
    const startup = setTimeout(() => reject(new Error("worker start")), 4000);
    w.onerror = (): void => {
      clearTimeout(startup);
      reject(new Error("worker error"));
    };
    w.onmessage = (ev: MessageEvent): void => {
      const d = ev.data as { t: string; n?: number; h?: number };
      if (d.t === "r") {
        clearTimeout(startup);
        w.postMessage({ alg: boot.alg, seed, bits: boot.bits });
      } else if (d.t === "p") onProgress(d.h ?? 0);
      else if (d.t === "d") resolve({ n: d.n ?? 0, h: d.h ?? 0 });
      else reject(new Error("worker failed"));
    };
  });
}

/** Main-thread solver in <= 16 ms slices (the challenge page CSP has no 'wasm-unsafe-eval': pure JS). */
async function onMainThread(boot: PowBoot, seed: Uint8Array, onProgress: Progress): Promise<{ n: number; h: number }> {
  const argon = boot.alg === "argon2id";
  let start = 0;
  let batch = argon ? 1 : 2048;
  for (;;) {
    const t0 = performance.now();
    const n = argon ? argonSolve(seed, start, batch, boot.bits) : shaSolve(seed, start, batch, boot.bits);
    if (n >= 0) return { n, h: n + 1 };
    start += batch;
    onProgress(start);
    const dt = performance.now() - t0;
    if (!argon) batch = Math.max(256, Math.min(1 << 20, Math.round((batch * 12) / Math.max(dt, 0.5)))); // aim for ~12 ms slices
    await new Promise<void>((r) => setTimeout(r, 0));
  }
}

/** Solve the PoW of a page boot block: dedicated worker (WASM) first, the main-thread JS solver when no Worker can run. */
export async function solvePow(boot: PowBoot, onProgress: Progress = () => undefined): Promise<Solution> {
  const seed = unb64(boot.seed);
  const t0 = performance.now();
  const own: { w: Worker | null } = { w: null };
  let r: { n: number; h: number };
  try {
    r = await viaWorker(boot, seed, onProgress, own);
  } catch {
    r = await onMainThread(boot, seed, onProgress);
  } finally {
    try {
      own.w?.terminate();
    } catch {
      /* already gone */
    }
  }
  return { n: nonceHex(r.n), h: r.h, ms: Math.round(performance.now() - t0) };
}
