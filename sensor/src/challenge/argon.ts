import { leadingZeros } from "./kernel.js";

/**
 * Argon2id (RFC 9106: t=1, m=1024 KiB, p=1, len=32) with BigInt arithmetic: the main-thread fallback for `alg = argon2id` when no Worker /
 * WebAssembly is available. Slow (BigInt) but correct; the worker uses the WebAssembly kernel. Checked against Go's x/crypto/argon2.
 */
const M = 0xffffffffffffffffn;
const L32 = 0xffffffffn;
const rotr = (x: bigint, n: bigint): bigint => ((x >> n) | (x << (64n - n))) & M;
const IV = [0x6a09e667f3bcc908n, 0xbb67ae8584caa73bn, 0x3c6ef372fe94f82bn, 0xa54ff53a5f1d36f1n, 0x510e527fade682d1n, 0x9b05688c2b3e6c1fn, 0x1f83d9abfb41bd6bn, 0x5be0cd19137e2179n];
const SIGMA = [
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15], [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3], [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
  [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8], [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13], [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
  [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11], [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10], [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
  [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];

function blake2b(input: Uint8Array, outLen: number): Uint8Array {
  const h = IV.slice();
  h[0] = (h[0] as bigint) ^ 0x01010000n ^ BigInt(outLen);
  const v = new Array<bigint>(16);
  const m = new Array<bigint>(16);
  const dv = (b: Uint8Array): DataView => new DataView(b.buffer, b.byteOffset, b.byteLength);
  const comp = (blk: Uint8Array, t: number, last: boolean): void => {
    const d = dv(blk);
    for (let i = 0; i < 16; i++) m[i] = d.getBigUint64(i * 8, true);
    for (let i = 0; i < 8; i++) {
      v[i] = h[i] as bigint;
      v[i + 8] = IV[i] as bigint;
    }
    v[12] = (v[12] as bigint) ^ BigInt(t);
    if (last) v[14] = (v[14] as bigint) ^ M;
    const g = (a: number, b: number, c: number, e: number, x: bigint, y: bigint): void => {
      v[a] = ((v[a] as bigint) + (v[b] as bigint) + x) & M;
      v[e] = rotr((v[e] as bigint) ^ (v[a] as bigint), 32n);
      v[c] = ((v[c] as bigint) + (v[e] as bigint)) & M;
      v[b] = rotr((v[b] as bigint) ^ (v[c] as bigint), 24n);
      v[a] = ((v[a] as bigint) + (v[b] as bigint) + y) & M;
      v[e] = rotr((v[e] as bigint) ^ (v[a] as bigint), 16n);
      v[c] = ((v[c] as bigint) + (v[e] as bigint)) & M;
      v[b] = rotr((v[b] as bigint) ^ (v[c] as bigint), 63n);
    };
    for (let r = 0; r < 12; r++) {
      const s = SIGMA[r % 10] as number[];
      const x = (i: number): bigint => m[s[i] as number] as bigint;
      g(0, 4, 8, 12, x(0), x(1)); g(1, 5, 9, 13, x(2), x(3)); g(2, 6, 10, 14, x(4), x(5)); g(3, 7, 11, 15, x(6), x(7));
      g(0, 5, 10, 15, x(8), x(9)); g(1, 6, 11, 12, x(10), x(11)); g(2, 7, 8, 13, x(12), x(13)); g(3, 4, 9, 14, x(14), x(15));
    }
    for (let i = 0; i < 8; i++) h[i] = (h[i] as bigint) ^ (v[i] as bigint) ^ (v[i + 8] as bigint);
  };
  let off = 0;
  while (input.length - off > 128) {
    comp(input.subarray(off, off + 128), off + 128, false);
    off += 128;
  }
  const last = new Uint8Array(128);
  last.set(input.subarray(off));
  comp(last, input.length, true);
  const out = new Uint8Array(64);
  const od = dv(out);
  for (let i = 0; i < 8; i++) od.setBigUint64(i * 8, h[i] as bigint, true);
  return out.slice(0, outLen);
}

const le32 = (n: number): Uint8Array => new Uint8Array([n & 255, (n >>> 8) & 255, (n >>> 16) & 255, (n >>> 24) & 255]);
const cat = (...p: Uint8Array[]): Uint8Array => {
  const o = new Uint8Array(p.reduce((a, b) => a + b.length, 0));
  let k = 0;
  for (const x of p) { o.set(x, k); k += x.length; }
  return o;
};

function hprime(input: Uint8Array, outLen: number): Uint8Array {
  const src = cat(le32(outLen), input);
  if (outLen <= 64) return blake2b(src, outLen);
  const out = new Uint8Array(outLen);
  let v = blake2b(src, 64);
  out.set(v.subarray(0, 32), 0);
  let done = 32;
  while (outLen - done > 64) {
    v = blake2b(v, 64);
    out.set(v.subarray(0, 32), done);
    done += 32;
  }
  v = blake2b(v, outLen - done);
  out.set(v, done);
  return out;
}

const BLOCKS = 1024;
const SEG = 256;

function gb(q: BigUint64Array, a: number, b: number, c: number, d: number): void {
  let va = q[a] as bigint, vb = q[b] as bigint, vc = q[c] as bigint, vd = q[d] as bigint;
  va = (va + vb + 2n * (va & L32) * (vb & L32)) & M;
  vd = rotr(vd ^ va, 32n);
  vc = (vc + vd + 2n * (vc & L32) * (vd & L32)) & M;
  vb = rotr(vb ^ vc, 24n);
  va = (va + vb + 2n * (va & L32) * (vb & L32)) & M;
  vd = rotr(vd ^ va, 16n);
  vc = (vc + vd + 2n * (vc & L32) * (vd & L32)) & M;
  vb = rotr(vb ^ vc, 63n);
  q[a] = va; q[b] = vb; q[c] = vc; q[d] = vd;
}

function perm(q: BigUint64Array, i: number[]): void {
  const [a, b, c, d, e, f, g, h, j, k, l, m, n, o, p, r] = i as [number, number, number, number, number, number, number, number, number, number, number, number, number, number, number, number];
  gb(q, a, e, j, n); gb(q, b, f, k, o); gb(q, c, g, l, p); gb(q, d, h, m, r);
  gb(q, a, f, l, r); gb(q, b, g, m, n); gb(q, c, h, j, o); gb(q, d, e, k, p);
}

function fill(out: BigUint64Array, x: BigUint64Array, y: BigUint64Array): void {
  const r = new BigUint64Array(128);
  for (let i = 0; i < 128; i++) r[i] = (x[i] as bigint) ^ (y[i] as bigint);
  const q = r.slice();
  for (let i = 0; i < 8; i++) perm(q, Array.from({ length: 16 }, (_, k) => i * 16 + k));
  for (let i = 0; i < 8; i++) perm(q, [0, 1, 16, 17, 32, 33, 48, 49, 64, 65, 80, 81, 96, 97, 112, 113].map((k) => k + i * 2));
  for (let i = 0; i < 128; i++) out[i] = (q[i] as bigint) ^ (r[i] as bigint);
}

/** First 64 bits of the tag as two 32-bit words [h0, h1] (big-endian bytes). */
export function argonDigest(seed: Uint8Array, nonce: number): [number, number] {
  const nb = new Uint8Array(8);
  new DataView(nb.buffer).setBigUint64(0, BigInt(nonce), true);
  const pwd = cat(seed, nb);
  const h0 = blake2b(cat(le32(1), le32(32), le32(1024), le32(1), le32(19), le32(2), le32(pwd.length), pwd, le32(seed.length), seed, le32(0), le32(0)), 64);
  const mem = Array.from({ length: BLOCKS }, () => new BigUint64Array(128));
  for (let i = 0; i < 2; i++) {
    const b = hprime(cat(h0, le32(i), le32(0)), 1024);
    const dv = new DataView(b.buffer, b.byteOffset, 1024);
    for (let k = 0; k < 128; k++) (mem[i] as BigUint64Array)[k] = dv.getBigUint64(k * 8, true);
  }
  const zero = new BigUint64Array(128);
  const inb = new BigUint64Array(128);
  const addr = new BigUint64Array(128);
  const gen = (): void => {
    inb[6] = (inb[6] as bigint) + 1n;
    fill(addr, zero, inb);
    fill(addr, zero, addr);
  };
  for (let slice = 0; slice < 4; slice++) {
    const indep = slice < 2;
    inb.fill(0n);
    inb[2] = BigInt(slice); inb[3] = BigInt(BLOCKS); inb[4] = 1n; inb[5] = 2n;
    let start = 0;
    if (slice === 0) {
      start = 2;
      if (indep) gen();
    }
    for (let i = start; i < SEG; i++) {
      if (indep && (i & 127) === 0) gen();
      const cur = slice * SEG + i;
      const prev = cur - 1;
      const rnd = indep ? (addr[i & 127] as bigint) : ((mem[prev] as BigUint64Array)[0] as bigint);
      const j1 = rnd & L32;
      const area = BigInt(slice === 0 ? i - 1 : slice * SEG + i - 1);
      const rel = (j1 * j1) >> 32n;
      const ref = Number((area - 1n - ((area * rel) >> 32n)) % BigInt(BLOCKS));
      fill(mem[cur] as BigUint64Array, mem[prev] as BigUint64Array, mem[ref] as BigUint64Array);
    }
  }
  const last = mem[BLOCKS - 1] as BigUint64Array;
  const bytes = new Uint8Array(1024);
  const dv = new DataView(bytes.buffer);
  for (let k = 0; k < 128; k++) dv.setBigUint64(k * 8, last[k] as bigint, true);
  const tag = hprime(bytes, 32);
  const td = new DataView(tag.buffer, tag.byteOffset, 32);
  return [td.getUint32(0), td.getUint32(4)];
}

/** First nonce in [start, start+count) whose Argon2id tag has >= bits leading zero bits, or -1. */
export function argonSolve(seed: Uint8Array, start: number, count: number, bits: number): number {
  for (let k = 0; k < count; k++) {
    const [a, b] = argonDigest(seed, start + k);
    if (leadingZeros(a, b) >= bits) return start + k;
  }
  return -1;
}
