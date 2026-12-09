// Build-time / test-time generators for the polymorphic VM (src/poly/vm.ts is the interpreter; this file only emits programs).
// Canonical opcodes: see the header of src/poly/vm.ts. Never imported by the browser bundle.
export const OP = { PUSH: 0, LDB: 1, LDR: 2, STR: 3, DUP: 4, SWAP: 5, DROP: 6, ADD: 7, SUB: 8, MUL: 9, XOR: 10, AND: 11, OR: 12, ROL: 13, SHR: 14, SHL: 15, ROR: 16, OUT: 17, JNZ: 18, JMP: 19, LDM: 20, LT: 21, NOT: 22 };
export const OPS = 23;
export const IMMEDIATES = [1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0];

/** Deterministic PRNG (mulberry32) so test vectors are reproducible. */
export function makeRng(seed) {
  let a = seed >>> 0;
  const next = () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  const int = (n) => Math.floor(next() * n);
  return { next, int, u32: () => (int(65536) * 65536 + int(65536)) >>> 0, pick: (arr) => arr[int(arr.length)] };
}

/** A random permutation: perm[canonical] = shipped code; decode[shipped] = canonical. */
export function shufflePerm(rng) {
  const perm = Array.from({ length: OPS }, (_, i) => i);
  for (let i = OPS - 1; i > 0; i--) {
    const j = rng.int(i + 1);
    [perm[i], perm[j]] = [perm[j], perm[i]];
  }
  const decode = new Array(OPS);
  perm.forEach((shipped, canon) => (decode[shipped] = canon));
  return { perm, decode };
}

/** Re-encode a canonical program with an opcode permutation (immediates are copied). */
export function encodeProgram(prog, perm) {
  const out = [];
  for (let pc = 0; pc < prog.length; ) {
    const op = prog[pc];
    out.push(perm[op]);
    for (let k = 0; k < IMMEDIATES[op]; k++) out.push(prog[pc + 1 + k]);
    pc += 1 + IMMEDIATES[op];
  }
  return out;
}

const BIN = [OP.ADD, OP.SUB, OP.MUL, OP.XOR, OP.AND, OP.OR, OP.LT];
const UN = [OP.ROL, OP.ROR, OP.SHR, OP.SHL];

/** Expression leaving exactly one value on the stack (depth <= 6). */
function expr(rng, d, regLimit, a) {
  const leaf = d <= 0 || rng.int(4) === 0;
  if (leaf) {
    switch (rng.int(4)) {
      case 0: a.push(OP.PUSH, rng.u32()); return;
      case 1: a.push(OP.LDB, rng.int(300)); return;
      case 2: a.push(OP.LDR, rng.int(regLimit)); return;
      default: a.push(OP.PUSH, rng.int(1000)); a.push(OP.LDM); return;
    }
  }
  switch (rng.int(8)) {
    case 0: expr(rng, d - 1, regLimit, a); a.push(rng.pick(UN), rng.int(40)); return;
    case 1: expr(rng, d - 1, regLimit, a); a.push(OP.NOT); return;
    case 2: expr(rng, d - 1, regLimit, a); a.push(OP.DUP, rng.pick(BIN)); return;
    case 3: expr(rng, d - 1, regLimit, a); expr(rng, d - 2, regLimit, a); a.push(OP.SWAP, rng.pick(BIN)); return;
    case 4: expr(rng, d - 1, regLimit, a); expr(rng, d - 2, regLimit, a); a.push(OP.DROP); return;
    case 5: expr(rng, d - 1, regLimit, a); a.push(OP.LDM); return;
    default: expr(rng, d - 1, regLimit, a); expr(rng, d - 1, regLimit, a); a.push(rng.pick(BIN)); return;
  }
}

function statement(rng, depth, a, lr = 15) {
  const k = rng.int(10);
  if (k < 5) { expr(rng, 3, 15, a); a.push(OP.STR, rng.int(12)); return; }
  if (k < 7) { expr(rng, 3, 15, a); a.push(OP.OUT, rng.int(20)); return; }
  if (k < 8 && depth > 0) { // forward conditional skip over a stack-neutral block
    expr(rng, 2, 15, a);
    const sub = [];
    for (let i = 1 + rng.int(3); i > 0; i--) statement(rng, depth - 1, sub, lr);
    a.push(OP.JNZ, sub.length);
    a.push(...sub);
    return;
  }
  if (k < 9 && depth > 0) { // bounded loop on r15
    a.push(OP.PUSH, 1 + rng.int(4), OP.STR, lr);
    const body = [];
    for (let i = 1 + rng.int(3); i > 0; i--) statement(rng, depth - 1, body, lr - 1);
    body.push(OP.LDR, lr, OP.PUSH, 1, OP.SUB, OP.DUP, OP.STR, lr);
    a.push(...body, OP.JNZ, -(body.length + 2));
    return;
  }
  a.push(OP.JMP, 0); // no-op jump
}

/** Random valid program (parity tests): arbitrary opcodes, nested skips and loops, immediates out of range. */
export function genRandomProgram(rng) {
  const a = [];
  for (let n = 3 + rng.int(25); n > 0; n--) statement(rng, 2, a);
  for (let i = 0; i < 16; i++) { expr(rng, 3, 15, a); a.push(OP.OUT, i); }
  return a;
}

/** Production variant program: fold every input byte into 8 registers, run keyed mixing rounds in a loop, emit 16 bytes. */
export function genVariantProgram(rng, memLen = 54) {
  const a = [];
  const idx = Array.from({ length: memLen }, (_, i) => i);
  for (let i = idx.length - 1; i > 0; i--) { const j = rng.int(i + 1); [idx[i], idx[j]] = [idx[j], idx[i]]; }
  for (let r = 0; r < 8; r++) a.push(OP.PUSH, rng.u32(), OP.STR, r);
  idx.forEach((m, n) => {
    const r = rng.int(8);
    a.push(OP.LDB, m, rng.pick([OP.ROL, OP.ROR]), 1 + rng.int(31), OP.LDR, r, rng.pick([OP.XOR, OP.ADD]), OP.STR, r);
    if (n % 5 === 0) { const q = rng.int(8); a.push(OP.LDR, q, OP.PUSH, rng.u32() | 1, OP.MUL, OP.STR, q); }
  });
  a.push(OP.PUSH, 6 + rng.int(8), OP.STR, 15);
  const body = [];
  for (let i = 0; i < 18 + rng.int(14); i++) {
    const x = rng.int(8), y = rng.int(8);
    let z = rng.int(8);
    while (z === x || z === y) z = rng.int(8);
    body.push(OP.LDR, x, OP.LDR, y);
    switch (rng.int(4)) {
      case 0: body.push(OP.ADD, rng.pick([OP.ROL, OP.ROR]), 1 + rng.int(31)); break;
      case 1: body.push(OP.XOR, OP.PUSH, rng.u32(), OP.ADD); break;
      case 2: body.push(OP.SWAP, OP.SUB, OP.PUSH, rng.u32() | 1, OP.MUL); break;
      default: body.push(OP.XOR, OP.DUP, OP.SHR, 1 + rng.int(30), OP.XOR); break;
    }
    body.push(OP.LDR, z, OP.XOR, OP.STR, z); // accumulate into a register distinct from the operands: the round stays a bijection
  }
  body.push(OP.LDR, 15, OP.PUSH, 1, OP.SUB, OP.DUP, OP.STR, 15);
  a.push(...body, OP.JNZ, -(body.length + 2));
  for (let i = 0; i < 16; i++) {
    const r = (i + rng.int(8)) % 8, q = rng.int(8);
    a.push(OP.LDR, r, OP.SHR, 8 * (i % 4), OP.LDR, q, OP.XOR, OP.OUT, i);
  }
  return a;
}
