/* eslint-disable */
// @ts-nocheck
// PoW kernels compiled to WebAssembly with AssemblyScript (sensor/scripts/build-wasm.mjs; the binary is inlined in the PoW worker).
//  - solveSha(start, count, bits): SHA-256("ab-pow-1|" || seed || nonce_le64) with >= bits leading zero bits (architecture 16.3).
//  - solveArgon(start, count, bits): argon2id(pwd = seed || nonce_le64, salt = seed, t=1, m=1024 KiB, p=1, len=32), >= bits leading zero bits.
// Both return the first solving nonce in [start, start+count) or -1. The seed (16 bytes) is written at seedPtr() by the worker.

const seed = new StaticArray<u8>(16);
export function seedPtr(): usize {
  return changetype<usize>(seed);
}

// ---------------------------------------------------------------- SHA-256
const SK = memory.data<u32>([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
  0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
  0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
  0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);
const W = new StaticArray<u32>(64);

// Returns the first two digest words (H0, H1) packed as (h0 << 32) | h1 for the one-block message in W[0..15].
@inline function shaBlock(): u64 {
  for (let i = 16; i < 64; i++) {
    const a = unchecked(W[i - 15]);
    const b = unchecked(W[i - 2]);
    unchecked((W[i] = (rotr<u32>(b, 17) ^ rotr<u32>(b, 19) ^ (b >>> 10)) + unchecked(W[i - 7]) + (rotr<u32>(a, 7) ^ rotr<u32>(a, 18) ^ (a >>> 3)) + unchecked(W[i - 16])));
  }
  let a: u32 = 0x6a09e667, b: u32 = 0xbb67ae85, c: u32 = 0x3c6ef372, d: u32 = 0xa54ff53a;
  let e: u32 = 0x510e527f, f: u32 = 0x9b05688c, g: u32 = 0x1f83d9ab, h: u32 = 0x5be0cd19;
  for (let i = 0; i < 64; i++) {
    const t1 = h + (rotr<u32>(e, 6) ^ rotr<u32>(e, 11) ^ rotr<u32>(e, 25)) + ((e & f) ^ (~e & g)) + load<u32>(SK + (<usize>i << 2)) + unchecked(W[i]);
    const t2 = (rotr<u32>(a, 2) ^ rotr<u32>(a, 13) ^ rotr<u32>(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
    h = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
  }
  return ((<u64>(a + 0x6a09e667)) << 32) | <u64>(b + 0xbb67ae85);
}

function lzBits(h01: u64): i32 {
  const hi = <u32>(h01 >>> 32);
  if (hi != 0) return <i32>clz<u32>(hi);
  return 32 + <i32>clz<u32>(<u32>h01);
}

export function solveSha(start: u32, count: u32, bits: i32): f64 {
  const s = seed;
  // Constant words: "ab-p" "ow-1" "|"+s0..s2, s3..s6, s7..s10, s11..s14.
  unchecked((W[0] = 0x61622d70));
  unchecked((W[1] = 0x6f772d31));
  unchecked((W[2] = 0x7c000000 | (<u32>s[0] << 16) | (<u32>s[1] << 8) | <u32>s[2]));
  unchecked((W[3] = (<u32>s[3] << 24) | (<u32>s[4] << 16) | (<u32>s[5] << 8) | <u32>s[6]));
  unchecked((W[4] = (<u32>s[7] << 24) | (<u32>s[8] << 16) | (<u32>s[9] << 8) | <u32>s[10]));
  unchecked((W[5] = (<u32>s[11] << 24) | (<u32>s[12] << 16) | (<u32>s[13] << 8) | <u32>s[14]));
  const s15 = <u32>s[15] << 24;
  for (let i = 9; i < 15; i++) unchecked((W[i] = 0));
  unchecked((W[15] = 264));
  for (let i: u32 = 0; i < count; i++) {
    const n = <u64>start + <u64>i;
    // nonce little endian: n0 is the lowest byte.
    unchecked((W[6] = s15 | (<u32>(n & 0xff) << 16) | (<u32>((n >>> 8) & 0xff) << 8) | <u32>((n >>> 16) & 0xff)));
    unchecked((W[7] = (<u32>((n >>> 24) & 0xff) << 24) | (<u32>((n >>> 32) & 0xff) << 16) | (<u32>((n >>> 40) & 0xff) << 8) | <u32>((n >>> 48) & 0xff)));
    unchecked((W[8] = (<u32>((n >>> 56) & 0xff) << 24) | 0x00800000));
    if (lzBits(shaBlock()) >= bits) return <f64>n;
  }
  return -1.0;
}

// ---------------------------------------------------------------- BLAKE2b
const BIV = memory.data<u64>([
  0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1, 0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
]);
const SIGMA = memory.data<u8>([
  0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3, 11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4,
  7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8, 9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13, 2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9,
  12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11, 13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10, 6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5,
  10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0,
]);
const bh = new StaticArray<u64>(8);
const bv = new StaticArray<u64>(16);
const bm = new StaticArray<u64>(16);
const bpad = new StaticArray<u8>(128);

@inline function bg(a: i32, b: i32, c: i32, d: i32, x: u64, y: u64): void {
  unchecked((bv[a] = bv[a] + bv[b] + x));
  unchecked((bv[d] = rotr<u64>(bv[d] ^ bv[a], 32)));
  unchecked((bv[c] = bv[c] + bv[d]));
  unchecked((bv[b] = rotr<u64>(bv[b] ^ bv[c], 24)));
  unchecked((bv[a] = bv[a] + bv[b] + y));
  unchecked((bv[d] = rotr<u64>(bv[d] ^ bv[a], 16)));
  unchecked((bv[c] = bv[c] + bv[d]));
  unchecked((bv[b] = rotr<u64>(bv[b] ^ bv[c], 63)));
}

function bCompress(block: usize, t: u64, last: bool): void {
  for (let i = 0; i < 16; i++) unchecked((bm[i] = load<u64>(block + (<usize>i << 3))));
  for (let i = 0; i < 8; i++) {
    unchecked((bv[i] = bh[i]));
    unchecked((bv[i + 8] = load<u64>(BIV + (<usize>i << 3))));
  }
  unchecked((bv[12] = bv[12] ^ t));
  if (last) unchecked((bv[14] = ~bv[14]));
  for (let r = 0; r < 12; r++) {
    const s = SIGMA + <usize>((r % 10) << 4);
    bg(0, 4, 8, 12, unchecked(bm[load<u8>(s)]), unchecked(bm[load<u8>(s + 1)]));
    bg(1, 5, 9, 13, unchecked(bm[load<u8>(s + 2)]), unchecked(bm[load<u8>(s + 3)]));
    bg(2, 6, 10, 14, unchecked(bm[load<u8>(s + 4)]), unchecked(bm[load<u8>(s + 5)]));
    bg(3, 7, 11, 15, unchecked(bm[load<u8>(s + 6)]), unchecked(bm[load<u8>(s + 7)]));
    bg(0, 5, 10, 15, unchecked(bm[load<u8>(s + 8)]), unchecked(bm[load<u8>(s + 9)]));
    bg(1, 6, 11, 12, unchecked(bm[load<u8>(s + 10)]), unchecked(bm[load<u8>(s + 11)]));
    bg(2, 7, 8, 13, unchecked(bm[load<u8>(s + 12)]), unchecked(bm[load<u8>(s + 13)]));
    bg(3, 4, 9, 14, unchecked(bm[load<u8>(s + 14)]), unchecked(bm[load<u8>(s + 15)]));
  }
  for (let i = 0; i < 8; i++) unchecked((bh[i] = bh[i] ^ bv[i] ^ bv[i + 8]));
}

/** BLAKE2b (no key) of inLen (> 0) bytes at inPtr; writes outLen (<= 64) bytes at outPtr. */
function blake2b(outPtr: usize, outLen: i32, inPtr: usize, inLen: i32): void {
  for (let i = 0; i < 8; i++) unchecked((bh[i] = load<u64>(BIV + (<usize>i << 3))));
  unchecked((bh[0] = bh[0] ^ 0x01010000 ^ <u64>outLen));
  let off = 0;
  let t: u64 = 0;
  while (inLen - off > 128) {
    t += 128;
    bCompress(inPtr + <usize>off, t, false);
    off += 128;
  }
  const rest = inLen - off;
  memory.fill(changetype<usize>(bpad), 0, 128);
  memory.copy(changetype<usize>(bpad), inPtr + <usize>off, <usize>rest);
  t += <u64>rest;
  bCompress(changetype<usize>(bpad), t, true);
  for (let i = 0; i < 8; i++) store<u64>(changetype<usize>(bpad) + (<usize>i << 3), unchecked(bh[i]));
  memory.copy(outPtr, changetype<usize>(bpad), <usize>outLen);
}

// ---------------------------------------------------------------- Argon2id (t=1, m=1024, p=1, len=32)
const BLOCKS = 1024;
const SEG = 256;
const mem = new StaticArray<u64>(BLOCKS * 128);
const zeroBlk = new StaticArray<u64>(128);
const addrBlk = new StaticArray<u64>(128);
const inBlk = new StaticArray<u64>(128);
const tmpR = new StaticArray<u64>(128);
const tmpQ = new StaticArray<u64>(128);
const buf = new StaticArray<u8>(1200);
const h0 = new StaticArray<u8>(72); // 64 bytes of H0 + 8 bytes (block index, lane)
const vtmp = new StaticArray<u8>(64);
const MASK32: u64 = 0xffffffff;

@inline function gb(q: usize, a: i32, b: i32, c: i32, d: i32): void {
  let va = load<u64>(q + (<usize>a << 3)), vb = load<u64>(q + (<usize>b << 3)), vc = load<u64>(q + (<usize>c << 3)), vd = load<u64>(q + (<usize>d << 3));
  va = va + vb + 2 * (va & MASK32) * (vb & MASK32);
  vd = rotr<u64>(vd ^ va, 32);
  vc = vc + vd + 2 * (vc & MASK32) * (vd & MASK32);
  vb = rotr<u64>(vb ^ vc, 24);
  va = va + vb + 2 * (va & MASK32) * (vb & MASK32);
  vd = rotr<u64>(vd ^ va, 16);
  vc = vc + vd + 2 * (vc & MASK32) * (vd & MASK32);
  vb = rotr<u64>(vb ^ vc, 63);
  store<u64>(q + (<usize>a << 3), va);
  store<u64>(q + (<usize>b << 3), vb);
  store<u64>(q + (<usize>c << 3), vc);
  store<u64>(q + (<usize>d << 3), vd);
}

// One permutation P over 16 words addressed as q + 8 * idx[k]; idx are 16 word indices.
@inline function perm(q: usize, i0: i32, i1: i32, i2: i32, i3: i32, i4: i32, i5: i32, i6: i32, i7: i32, i8: i32, i9: i32, i10: i32, i11: i32, i12: i32, i13: i32, i14: i32, i15: i32): void {
  gb(q, i0, i4, i8, i12);
  gb(q, i1, i5, i9, i13);
  gb(q, i2, i6, i10, i14);
  gb(q, i3, i7, i11, i15);
  gb(q, i0, i5, i10, i15);
  gb(q, i1, i6, i11, i12);
  gb(q, i2, i7, i8, i13);
  gb(q, i3, i4, i9, i14);
}

/** out = G(x, y) for 1 KiB blocks given as u64 pointers. */
function fillBlock(out: usize, x: usize, y: usize): void {
  const r = changetype<usize>(tmpR);
  const q = changetype<usize>(tmpQ);
  for (let i = 0; i < 128; i++) {
    const v = load<u64>(x + (<usize>i << 3)) ^ load<u64>(y + (<usize>i << 3));
    store<u64>(r + (<usize>i << 3), v);
    store<u64>(q + (<usize>i << 3), v);
  }
  for (let i = 0; i < 8; i++) {
    const o = i * 16;
    perm(q, o, o + 1, o + 2, o + 3, o + 4, o + 5, o + 6, o + 7, o + 8, o + 9, o + 10, o + 11, o + 12, o + 13, o + 14, o + 15);
  }
  for (let i = 0; i < 8; i++) {
    const o = i * 2;
    perm(q, o, o + 1, o + 16, o + 17, o + 32, o + 33, o + 48, o + 49, o + 64, o + 65, o + 80, o + 81, o + 96, o + 97, o + 112, o + 113);
  }
  for (let i = 0; i < 128; i++) store<u64>(out + (<usize>i << 3), load<u64>(q + (<usize>i << 3)) ^ load<u64>(r + (<usize>i << 3)));
}

/** H'(outLen) over (LE32(outLen) || in); outLen is 32 or 1024. in is `inLen` bytes at `inPtr`. */
function hprime(outPtr: usize, outLen: i32, inPtr: usize, inLen: i32): void {
  const b = changetype<usize>(buf);
  store<u32>(b, <u32>outLen);
  memory.copy(b + 4, inPtr, <usize>inLen);
  if (outLen <= 64) {
    blake2b(outPtr, outLen, b, inLen + 4);
    return;
  }
  const v = changetype<usize>(vtmp);
  blake2b(v, 64, b, inLen + 4);
  memory.copy(outPtr, v, 32);
  let done = 32;
  while (outLen - done > 64) {
    blake2b(v, 64, v, 64);
    memory.copy(outPtr + <usize>done, v, 32);
    done += 32;
  }
  blake2b(v, outLen - done, v, 64);
  memory.copy(outPtr + <usize>done, v, <usize>(outLen - done));
}

function indexAlpha(j1: u64, slice: i32, index: i32): i32 {
  let area: i32 = slice == 0 ? index - 1 : slice * SEG + index - 1;
  let rel = (j1 * j1) >>> 32;
  rel = <u64>area - 1 - ((<u64>area * rel) >>> 32);
  return <i32>(rel % <u64>BLOCKS);
}

function genAddress(): void {
  unchecked((inBlk[6] = inBlk[6] + 1));
  fillBlock(changetype<usize>(addrBlk), changetype<usize>(zeroBlk), changetype<usize>(inBlk));
  fillBlock(changetype<usize>(addrBlk), changetype<usize>(zeroBlk), changetype<usize>(addrBlk));
}

/** argon2id(pwd = seed || nonce_le64, salt = seed) -> first two output words packed (h0 << 32) | h1 (big-endian words of the tag). */
function argonDigest(nonce: u64): u64 {
  // H0 input: LE32(1) LE32(32) LE32(1024) LE32(1) LE32(19) LE32(2) LE32(24) pwd LE32(16) salt LE32(0) LE32(0)
  const p = changetype<usize>(tmpR); // scratch (128 u64) is free here
  store<u32>(p, 1); store<u32>(p + 4, 32); store<u32>(p + 8, 1024); store<u32>(p + 12, 1); store<u32>(p + 16, 19); store<u32>(p + 20, 2); store<u32>(p + 24, 24);
  memory.copy(p + 28, changetype<usize>(seed), 16);
  store<u64>(p + 44, nonce);
  store<u32>(p + 52, 16);
  memory.copy(p + 56, changetype<usize>(seed), 16);
  store<u32>(p + 72, 0);
  store<u32>(p + 76, 0);
  const h = changetype<usize>(h0);
  blake2b(h, 64, p, 80);
  store<u32>(h + 64, 0); store<u32>(h + 68, 0);
  hprime(changetype<usize>(mem), 1024, h, 72);
  store<u32>(h + 64, 1);
  hprime(changetype<usize>(mem) + 1024, 1024, h, 72);
  // Fill: one pass, four slices; slices 0 and 1 are data-independent (Argon2id).
  for (let slice = 0; slice < 4; slice++) {
    const indep = slice < 2;
    if (indep) {
      memory.fill(changetype<usize>(inBlk), 0, 1024);
      unchecked((inBlk[0] = 0)); // pass
      unchecked((inBlk[1] = 0)); // lane
      unchecked((inBlk[2] = <u64>slice));
      unchecked((inBlk[3] = <u64>BLOCKS));
      unchecked((inBlk[4] = 1)); // passes
      unchecked((inBlk[5] = 2)); // argon2id
    }
    let start = 0;
    if (slice == 0) {
      start = 2;
      if (indep) genAddress();
    }
    for (let i = start; i < SEG; i++) {
      if (indep && (i & 127) == 0) genAddress();
      const cur = slice * SEG + i;
      const prev = cur == 0 ? BLOCKS - 1 : cur - 1;
      const rnd: u64 = indep ? unchecked(addrBlk[i & 127]) : unchecked(mem[prev * 128]);
      const ref = indexAlpha(rnd & MASK32, slice, i);
      fillBlock(changetype<usize>(mem) + (<usize>cur << 10), changetype<usize>(mem) + (<usize>prev << 10), changetype<usize>(mem) + (<usize>ref << 10));
    }
  }
  // Tag = H'(32)(last block).
  const out = changetype<usize>(vtmp);
  hprime(out, 32, changetype<usize>(mem) + (<usize>(BLOCKS - 1) << 10), 1024);
  return (<u64>bswap<u32>(load<u32>(out)) << 32) | <u64>bswap<u32>(load<u32>(out + 4));
}

export function solveArgon(start: u32, count: u32, bits: i32): f64 {
  for (let i: u32 = 0; i < count; i++) {
    const n = <u64>start + <u64>i;
    if (lzBits(argonDigest(n)) >= bits) return <f64>n;
  }
  return -1.0;
}

/** Test hooks: the first 32 bits of the digest / tag for one nonce. */
export function argonProbe(nonce: u32): u32 {
  return <u32>(argonDigest(<u64>nonce) >>> 32);
}
export function shaProbe(nonce32: u32): u32 {
  const s = seed;
  unchecked((W[0] = 0x61622d70));
  unchecked((W[1] = 0x6f772d31));
  unchecked((W[2] = 0x7c000000 | (<u32>s[0] << 16) | (<u32>s[1] << 8) | <u32>s[2]));
  unchecked((W[3] = (<u32>s[3] << 24) | (<u32>s[4] << 16) | (<u32>s[5] << 8) | <u32>s[6]));
  unchecked((W[4] = (<u32>s[7] << 24) | (<u32>s[8] << 16) | (<u32>s[9] << 8) | <u32>s[10]));
  unchecked((W[5] = (<u32>s[11] << 24) | (<u32>s[12] << 16) | (<u32>s[13] << 8) | <u32>s[14]));
  for (let i = 9; i < 15; i++) unchecked((W[i] = 0));
  unchecked((W[15] = 264));
  const n = <u64>nonce32;
  unchecked((W[6] = (<u32>s[15] << 24) | (<u32>(n & 0xff) << 16) | (<u32>((n >>> 8) & 0xff) << 8) | <u32>((n >>> 16) & 0xff)));
  unchecked((W[7] = (<u32>((n >>> 24) & 0xff) << 24) | (<u32>((n >>> 32) & 0xff) << 16) | (<u32>((n >>> 40) & 0xff) << 8) | <u32>((n >>> 48) & 0xff)));
  unchecked((W[8] = (<u32>((n >>> 56) & 0xff) << 24) | 0x00800000));
  return <u32>(shaBlock() >>> 32);
}
