import * as nodeCrypto from "node:crypto";
import { createHash } from "node:crypto";

type Argon2 = (alg: string, p: { message: Buffer; nonce: Buffer; parallelism: number; tagLength: number; memory: number; passes: number }) => Buffer;
/** `crypto.argon2Sync` exists from Node 24.7 (this repo runs Node 26); typed loosely because @types/node is older. */
const argon2Sync = (nodeCrypto as unknown as { argon2Sync: Argon2 }).argon2Sync;

/**
 * Proof-of-work wire format (architecture 16.3), native Node implementation used by the `pow-farm` bot and by the
 * mock edge to verify. `sha256`: SHA-256("ab-pow-1|" || seed || nonce) with >= bits leading zero bits, nonce = 8 bytes
 * little-endian. `argon2id`: argon2id(pwd = seed || nonce, salt = seed, t=1, m=1024 KiB, p=1, len=32).
 */

export type PowAlg = "sha256" | "argon2id";

export interface PowTicketBody {
  cid: string;
  rid: string;
  lid: string;
  iph: string;
  exp: number;
  alg: PowAlg;
  bits: number;
  /** base64url, 16 bytes */
  seed: string;
}

const PREFIX = Buffer.from("ab-pow-1|", "utf8");

/** Decode the JSON body of a PoW ticket (`b64url(json).b64url(sig)`) without verifying the signature (clients cannot). */
export function decodeTicket(ticket: string): PowTicketBody | undefined {
  const [a] = ticket.split(".");
  if (!a) return undefined;
  try {
    const j = JSON.parse(Buffer.from(a, "base64url").toString("utf8")) as Partial<PowTicketBody>;
    if (typeof j.seed !== "string" || typeof j.bits !== "number") return undefined;
    return { cid: j.cid ?? "", rid: j.rid ?? "", lid: j.lid ?? "", iph: j.iph ?? "", exp: j.exp ?? 0, alg: j.alg === "argon2id" ? "argon2id" : "sha256", bits: j.bits, seed: j.seed };
  } catch {
    return undefined;
  }
}

/** Number of leading zero bits of a digest. */
export function leadingZeroBits(d: Uint8Array): number {
  let n = 0;
  for (const b of d) {
    if (b === 0) {
      n += 8;
      continue;
    }
    n += Math.clz32(b) - 24;
    break;
  }
  return n;
}

/** 8-byte little-endian nonce. */
export function nonceBytes(n: bigint): Buffer {
  const b = Buffer.alloc(8);
  b.writeBigUInt64LE(n);
  return b;
}

/** The 16-hex-char wire form of a nonce (its 8 little-endian bytes, lowercase hex). */
export const nonceHex = (n: bigint): string => nonceBytes(n).toString("hex");

export function powDigest(alg: PowAlg, seed: Buffer, nonce: Buffer): Buffer {
  if (alg === "argon2id") {
    return argon2Sync("argon2id", { message: Buffer.concat([seed, nonce]), nonce: seed, parallelism: 1, tagLength: 32, memory: 1024, passes: 1 });
  }
  return createHash("sha256").update(PREFIX).update(seed).update(nonce).digest();
}

/** Server-side verify: one hash. `nonceHexStr` is the 16-hex-char wire nonce. */
export function verifyPow(alg: PowAlg, seedB64: string, bits: number, nonceHexStr: string): boolean {
  if (!/^[0-9a-f]{16}$/.test(nonceHexStr)) return false;
  const seed = Buffer.from(seedB64, "base64url");
  return leadingZeroBits(powDigest(alg, seed, Buffer.from(nonceHexStr, "hex"))) >= bits;
}

export interface PowSolution {
  nonce: string;
  hashes: number;
  ms: number;
}

/** Brute-force solve natively (single thread). Throws when `maxHashes` is exceeded. */
export function solvePow(body: Pick<PowTicketBody, "alg" | "bits" | "seed">, maxHashes = 50_000_000): PowSolution {
  const seed = Buffer.from(body.seed, "base64url");
  const t0 = process.hrtime.bigint();
  if (body.alg === "sha256") {
    // hot loop: reuse one buffer for prefix || seed || nonce
    const buf = Buffer.concat([PREFIX, seed, Buffer.alloc(8)]);
    const off = PREFIX.length + seed.length;
    for (let i = 0; i < maxHashes; i++) {
      buf.writeUInt32LE(i % 0x100000000, off);
      buf.writeUInt32LE(Math.floor(i / 0x100000000), off + 4);
      if (leadingZeroBits(createHash("sha256").update(buf).digest()) >= body.bits) {
        return { nonce: nonceHex(BigInt(i)), hashes: i + 1, ms: Number((process.hrtime.bigint() - t0) / 1000n) / 1000 };
      }
    }
  } else {
    for (let i = 0n; i < BigInt(Math.min(maxHashes, 20_000)); i++) {
      if (leadingZeroBits(powDigest("argon2id", seed, nonceBytes(i))) >= body.bits) {
        return { nonce: nonceHex(i), hashes: Number(i) + 1, ms: Number((process.hrtime.bigint() - t0) / 1000n) / 1000 };
      }
    }
  }
  throw new Error("pow: no solution within the hash budget");
}

/**
 * Find the PoW ticket in a PoW page: the `t` query parameter of a `/__ab/c/p?t=` URL, a `data-t`/`"t"` JSON member,
 * or any `body.sig` token whose body decodes to a PoW ticket. Tolerant on purpose: the real page markup belongs to T-033.
 */
export function parsePowPage(html: string, url?: string): { ticket: string; body: PowTicketBody; verifyPath: string } | undefined {
  const cands: string[] = [];
  const u = /[?&]t=([A-Za-z0-9_.-]+)/.exec(url ?? "")?.[1];
  if (u) cands.push(u);
  for (const m of html.matchAll(/["'=\s]([A-Za-z0-9_-]{30,}\.[A-Za-z0-9_-]{20,})["'\s<&]/g)) if (m[1]) cands.push(m[1]);
  for (const c of cands) {
    const body = decodeTicket(c);
    if (body) return { ticket: c, body, verifyPath: /["'](\/__ab\/c\/verify)["']/.exec(html)?.[1] ?? "/__ab/c/verify" };
  }
  return undefined;
}

/** `/__ab/c/p?t=...` URL out of a sensor-phase answer or a redirect. */
export function powUrlIn(s: string | undefined): string | undefined {
  return s && /\/__ab\/c\/p\?t=/.test(s) ? s : undefined;
}
