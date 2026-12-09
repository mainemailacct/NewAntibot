import {
  createCipheriv,
  createDecipheriv,
  createHash,
  createHmac,
  hkdfSync,
  randomBytes,
  timingSafeEqual,
} from "node:crypto";

/** SHA-256 hex digest. */
export const sha256Hex = (s: string): string => createHash("sha256").update(s).digest("hex");

/** Constant-time string comparison (length differences are not secret: both sides are fixed-size digests). */
export function safeEqual(a: string, b: string): boolean {
  const ab = Buffer.from(a);
  const bb = Buffer.from(b);
  if (ab.length !== bb.length) {
    timingSafeEqual(ab, ab);
    return false;
  }
  return timingSafeEqual(ab, bb);
}

/** Derive a 32-byte purpose-bound key from AB_SESSION_SECRET (HKDF-SHA256). */
export function deriveKey(secret: string, purpose: string): Buffer {
  return Buffer.from(hkdfSync("sha256", secret, "antibot-v1", purpose, 32));
}

/** HMAC-SHA256 hex with a derived key (used for recovery codes: keyed, so a DB leak alone cannot be brute-forced offline). */
export const hmacHex = (key: Buffer, data: string): string => createHmac("sha256", key).update(data).digest("hex");

/**
 * AES-256-GCM encrypt. Format `v1.<iv>.<tag>.<ciphertext>` (base64url). The `v1` prefix is the key/format version so a
 * future rotation can try several derived keys.
 */
export function encryptSecret(key: Buffer, plaintext: string): string {
  const iv = randomBytes(12);
  const c = createCipheriv("aes-256-gcm", key, iv);
  const ct = Buffer.concat([c.update(plaintext, "utf8"), c.final()]);
  return ["v1", iv.toString("base64url"), c.getAuthTag().toString("base64url"), ct.toString("base64url")].join(".");
}

/** Decrypt a value produced by {@link encryptSecret}; throws on tampering or a wrong key. */
export function decryptSecret(key: Buffer, enc: string): string {
  const [v, iv, tag, ct] = enc.split(".");
  if (v !== "v1" || !iv || !tag || !ct) throw new Error("unsupported ciphertext format");
  const d = createDecipheriv("aes-256-gcm", key, Buffer.from(iv, "base64url"));
  d.setAuthTag(Buffer.from(tag, "base64url"));
  return Buffer.concat([d.update(Buffer.from(ct, "base64url")), d.final()]).toString("utf8");
}

const ALNUM = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
/** Uniform random alphanumeric string (rejection sampling, no modulo bias). */
export function randomAlnum(n: number): string {
  let out = "";
  while (out.length < n) {
    for (const b of randomBytes(n * 2)) {
      if (b < 248 && out.length < n) out += ALNUM[b % 62];
    }
  }
  return out;
}
