/**
 * Proof-of-work reference functions (architecture 16.3). Pure and tree-shakeable: the hash function is
 * injected so the challenge client can pass its own SHA-256 / Argon2id (WASM) and tests pass Node crypto.
 * Mirrors internal/contract/pow.go; vectors in test-vectors/pow.json.
 */
import { b64urlDecode, utf8 } from "./b64url.js";

/** Domain prefix of the SHA-256 PoW input. */
export const PowHashDomain = "ab-pow-1|";
export const PowAlgSha256 = "sha256";
export const PowAlgArgon2id = "argon2id";
export type PowAlg = typeof PowAlgSha256 | typeof PowAlgArgon2id;
/** Argon2id parameters: t=1, m=1024 KiB, p=1, tag length 32. */
export const PowArgon2Params = { passes: 1, memoryKiB: 1024, parallelism: 1, tagLength: 32 } as const;

export type Sha256 = (data: Uint8Array) => Uint8Array;
/** `argon2id(pwd, salt)` with {@link PowArgon2Params}. */
export type Argon2id = (pwd: Uint8Array, salt: Uint8Array) => Uint8Array;

export interface PowThresholds {
  challenge: number;
  bot: number;
}

/** Decodes a ticket `seed` (base64url of 16 random bytes) into the raw bytes that are hashed. */
export const decodeSeed = (seed: string): Uint8Array => b64urlDecode(seed);

/** 8-byte little-endian encoding of a uint64 nonce. */
export function nonceBytes(nonce: bigint | number): Uint8Array {
  let n = BigInt(nonce);
  const out = new Uint8Array(8);
  for (let i = 0; i < 8; i++) {
    out[i] = Number(n & 0xffn);
    n >>= 8n;
  }
  return out;
}

/** The verify-body `n` field: the 8 little-endian nonce bytes as 16 lowercase hex characters. */
export function formatNonce(nonce: bigint | number): string {
  return Array.from(nonceBytes(nonce), (b) => b.toString(16).padStart(2, "0")).join("");
}

/** Inverse of {@link formatNonce}; throws on malformed input. */
export function parseNonce(hex: string): bigint {
  if (!/^[0-9a-f]{16}$/.test(hex)) throw new Error("nonce must be 16 lowercase hex chars");
  let n = 0n;
  for (let i = 7; i >= 0; i--) n = (n << 8n) | BigInt(parseInt(hex.slice(i * 2, i * 2 + 2), 16));
  return n;
}

/** `"ab-pow-1|" || seed || nonce_le64` - the SHA-256 input. */
export function powInput(seed: Uint8Array, nonce: bigint | number): Uint8Array {
  const d = utf8(PowHashDomain);
  const out = new Uint8Array(d.length + seed.length + 8);
  out.set(d, 0);
  out.set(seed, d.length);
  out.set(nonceBytes(nonce), d.length + seed.length);
  return out;
}

/** Argon2id password input `seed || nonce_le64` (the salt is `seed`). */
export function argon2Password(seed: Uint8Array, nonce: bigint | number): Uint8Array {
  const out = new Uint8Array(seed.length + 8);
  out.set(seed, 0);
  out.set(nonceBytes(nonce), seed.length);
  return out;
}

/** Leading zero bits of a digest. */
export function leadingZeroBits(digest: Uint8Array): number {
  let n = 0;
  for (const b of digest) {
    if (b === 0) {
      n += 8;
      continue;
    }
    return n + Math.clz32(b) - 24;
  }
  return n;
}

/** True when `digest` has at least `bits` leading zero bits. */
export const checkDigest = (digest: Uint8Array, bits: number): boolean => leadingZeroBits(digest) >= bits;

/** SHA-256 PoW check. */
export function check(seed: Uint8Array, nonce: bigint | number, bits: number, sha256: Sha256): boolean {
  return checkDigest(sha256(powInput(seed, nonce)), bits);
}

/** Argon2id PoW check. */
export function checkArgon2(seed: Uint8Array, nonce: bigint | number, bits: number, argon2id: Argon2id): boolean {
  return checkDigest(argon2id(argon2Password(seed, nonce), seed), bits);
}

/**
 * Difficulty from risk: `min + round((risk - challenge) / (bot - challenge) * (max - min))`, clamped to
 * [min, max]. Degenerate thresholds (bot <= challenge) give `max`; NaN risk gives `min`.
 */
export function bitsFor(risk: number, th: PowThresholds, min: number, max: number): number {
  const hi = Math.max(min, max);
  if (Number.isNaN(risk)) return min;
  if (th.bot <= th.challenge) return hi;
  const f = Math.max(0, Math.min(1, (risk - th.challenge) / (th.bot - th.challenge)));
  return Math.max(min, Math.min(hi, min + Math.round(f * (hi - min))));
}
