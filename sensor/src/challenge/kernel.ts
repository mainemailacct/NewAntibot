import { compress, SHA256_IV } from "../poly/sha256.js";

/** Pure-JS PoW kernels: the main-thread fallback (the challenge page CSP forbids WebAssembly there) and the worker's fallback. */

const DOMAIN = "ab-pow-1|";

/** Nonce `n` (< 2^53) as 8 little-endian bytes in lowercase hex (the verify body's `n`). */
export function nonceHex(n: number): string {
  let lo = n % 4294967296;
  let hi = Math.floor(n / 4294967296);
  let s = "";
  for (let i = 0; i < 4; i++, lo = Math.floor(lo / 256)) s += ((lo & 255) | 256).toString(16).slice(1);
  for (let i = 0; i < 4; i++, hi = Math.floor(hi / 256)) s += ((hi & 255) | 256).toString(16).slice(1);
  return s;
}

/** Leading zero bits of the first 64 bits (h0, h1). */
export function leadingZeros(h0: number, h1: number): number {
  return h0 !== 0 ? Math.clz32(h0) : 32 + Math.clz32(h1);
}

const W = new Int32Array(64);
const ST = new Int32Array(8);

/** First nonce in [start, start+count) whose SHA-256("ab-pow-1|" || seed || nonce_le64) has >= bits leading zero bits, or -1. */
export function shaSolve(seed: Uint8Array, start: number, count: number, bits: number): number {
  const m = new Uint8Array(32);
  for (let i = 0; i < DOMAIN.length; i++) m[i] = DOMAIN.charCodeAt(i);
  m.set(seed.subarray(0, 16), 9);
  for (let i = 0; i < 6; i++) W[i] = ((m[i * 4] as number) << 24) | ((m[i * 4 + 1] as number) << 16) | ((m[i * 4 + 2] as number) << 8) | (m[i * 4 + 3] as number);
  for (let i = 9; i < 15; i++) W[i] = 0;
  W[15] = 264;
  const s15 = (seed[15] as number) << 24;
  for (let k = 0; k < count; k++) {
    const n = start + k;
    const lo = n % 4294967296;
    const hi = Math.floor(n / 4294967296);
    W[6] = s15 | ((lo & 255) << 16) | (((lo >>> 8) & 255) << 8) | ((lo >>> 16) & 255);
    W[7] = (((lo >>> 24) & 255) << 24) | ((hi & 255) << 16) | (((hi >>> 8) & 255) << 8) | ((hi >>> 16) & 255);
    W[8] = (((hi >>> 24) & 255) << 24) | 0x800000;
    ST.set(SHA256_IV);
    compress(ST, W);
    if (leadingZeros(ST[0] as number, ST[1] as number) >= bits) return n;
  }
  return -1;
}
