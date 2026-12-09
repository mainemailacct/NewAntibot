/**
 * Stack bytecode VM of the polymorphic sensor (architecture 16.3). A program is a flat array of integers: an opcode followed by its
 * immediates. Each variant ships its program in a variant-specific opcode numbering (`decode` maps a shipped code to the canonical
 * opcode below), so two variants differ in data and in dispatch numbering. The Go interpreter (edge/internal/variant/vm.go) implements the
 * same canonical ISA; both are checked against shared vectors (edge/internal/variant/testdata/vm_vectors.json).
 *
 * Machine: 32-bit unsigned words; a stack (max 64), 16 registers (r0..r15, start 0), the input `mem` (bytes) and a 16-byte output.
 * Limits: 200 000 steps; stack under/overflow, a bad opcode, a jump outside the program or a step overrun fault (`null`).
 *
 * Canonical opcodes (immediates in brackets):
 *  0 PUSH[k]  1 LDB[i] push mem[i % len]  2 LDR[r]  3 STR[r] pop  4 DUP  5 SWAP  6 DROP  7 ADD  8 SUB (a-b)  9 MUL  10 XOR  11 AND  12 OR
 *  13 ROL[n]  14 SHR[n]  15 SHL[n]  16 ROR[n]  17 OUT[i] pop -> out[i & 15] = v & 255  18 JNZ[rel] pop, jump when != 0  19 JMP[rel]
 *  20 LDM pop i, push mem[i % len]  21 LT (a < b unsigned)  22 NOT (~a)
 * `rel` is signed and relative to the instruction following the jump.
 */
export const OPS = 23;
export const MAX_STEPS = 200000;
const MAX_STACK = 64;

/** Number of immediates after a canonical opcode (used by generators and disassemblers). */
export const IMMEDIATES: readonly number[] = [1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0];

/** Run a program. `decode[code]` gives the canonical opcode (omit for identity). Returns the 16 output bytes or null on a fault. */
export function runVm(prog: ArrayLike<number>, mem: Uint8Array, decode?: ArrayLike<number>): Uint8Array | null {
  const st = new Uint32Array(MAX_STACK);
  const reg = new Uint32Array(16);
  const out = new Uint8Array(16);
  const n = prog.length;
  const ml = mem.length;
  if (ml === 0) return null;
  let sp = 0;
  let pc = 0;
  for (let steps = 0; pc < n; steps++) {
    if (steps >= MAX_STEPS) return null;
    const code = prog[pc++] as number;
    const op = decode ? (decode[code] as number) : code;
    if (op === undefined) return null;
    // Stack effect check up front: pops / pushes.
    switch (op) {
      case 0: case 1: case 2: case 4: // push-like (DUP needs 1 below)
        if (sp >= MAX_STACK || (op === 4 && sp < 1)) return null;
        break;
      case 3: case 6: case 17: case 18: case 20: case 22: case 13: case 14: case 15: case 16:
        if (sp < 1) return null;
        break;
      case 5: case 7: case 8: case 9: case 10: case 11: case 12: case 21:
        if (sp < 2) return null;
        break;
      case 19:
        break;
      default:
        return null;
    }
    if (pc + (IMMEDIATES[op] as number) > n) return null;
    switch (op) {
      case 0: st[sp++] = (prog[pc++] as number) >>> 0; break;
      case 1: st[sp++] = mem[(prog[pc++] as number) % ml] as number; break;
      case 2: st[sp++] = reg[(prog[pc++] as number) & 15] as number; break;
      case 3: reg[(prog[pc++] as number) & 15] = st[--sp] as number; break;
      case 4: st[sp] = st[sp - 1] as number; sp++; break;
      case 5: { const t = st[sp - 1] as number; st[sp - 1] = st[sp - 2] as number; st[sp - 2] = t; break; }
      case 6: sp--; break;
      case 7: sp--; st[sp - 1] = ((st[sp - 1] as number) + (st[sp] as number)) >>> 0; break;
      case 8: sp--; st[sp - 1] = ((st[sp - 1] as number) - (st[sp] as number)) >>> 0; break;
      case 9: sp--; st[sp - 1] = Math.imul(st[sp - 1] as number, st[sp] as number) >>> 0; break;
      case 10: sp--; st[sp - 1] = ((st[sp - 1] as number) ^ (st[sp] as number)) >>> 0; break;
      case 11: sp--; st[sp - 1] = ((st[sp - 1] as number) & (st[sp] as number)) >>> 0; break;
      case 12: sp--; st[sp - 1] = ((st[sp - 1] as number) | (st[sp] as number)) >>> 0; break;
      case 13: { const k = (prog[pc++] as number) & 31, v = st[sp - 1] as number; st[sp - 1] = ((v << k) | (v >>> ((32 - k) & 31))) >>> 0; break; }
      case 14: st[sp - 1] = (st[sp - 1] as number) >>> ((prog[pc++] as number) & 31); break;
      case 15: st[sp - 1] = ((st[sp - 1] as number) << ((prog[pc++] as number) & 31)) >>> 0; break;
      case 16: { const k = (prog[pc++] as number) & 31, v = st[sp - 1] as number; st[sp - 1] = ((v >>> k) | (v << ((32 - k) & 31))) >>> 0; break; }
      case 17: out[(prog[pc++] as number) & 15] = (st[--sp] as number) & 255; break;
      case 18: { const rel = prog[pc++] as number; if (st[--sp] !== 0) { pc += rel; if (pc < 0 || pc > n) return null; } break; }
      case 19: { const rel = prog[pc++] as number; pc += rel; if (pc < 0 || pc > n) return null; break; }
      case 20: st[sp - 1] = mem[(st[sp - 1] as number) % ml] as number; break;
      case 21: sp--; st[sp - 1] = (st[sp - 1] as number) < (st[sp] as number) ? 1 : 0; break;
      default: st[sp - 1] = ~(st[sp - 1] as number) >>> 0; break; // 22
    }
  }
  return out;
}

/** VM input: SHA-256(canonical payload) followed by the ASCII bytes of the ticket id. */
export function vmInput(digest: Uint8Array, tid: string): Uint8Array {
  const m = new Uint8Array(digest.length + tid.length);
  m.set(digest);
  for (let i = 0; i < tid.length; i++) m[digest.length + i] = tid.charCodeAt(i) & 255;
  return m;
}

/** base64url (no padding) of bytes. */
export function b64url(b: Uint8Array): string {
  let s = "";
  for (let i = 0; i < b.length; i++) s += String.fromCharCode(b[i] as number);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
