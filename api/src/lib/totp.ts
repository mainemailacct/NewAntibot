import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";

const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
export const TOTP_PERIOD = 30;
export const TOTP_DIGITS = 6;

/** RFC 4648 base32 (no padding). */
export function base32Encode(buf: Buffer): string {
  let bits = 0;
  let val = 0;
  let out = "";
  for (const b of buf) {
    val = (val << 8) | b;
    bits += 8;
    while (bits >= 5) {
      out += B32[(val >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += B32[(val << (5 - bits)) & 31];
  return out;
}

/** Decode RFC 4648 base32 (case-insensitive, padding ignored). */
export function base32Decode(s: string): Buffer {
  let bits = 0;
  let val = 0;
  const out: number[] = [];
  for (const ch of s.replace(/=+$/, "").toUpperCase()) {
    const i = B32.indexOf(ch);
    if (i < 0) throw new Error("invalid base32");
    val = (val << 5) | i;
    bits += 5;
    if (bits >= 8) {
      out.push((val >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}

/** 160-bit random secret, base32. */
export const generateTotpSecret = (): string => base32Encode(randomBytes(20));

/** RFC 4226 HOTP (SHA-1, 6 digits) for a counter. */
export function hotp(secret: Buffer, counter: number): string {
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(counter));
  const h = createHmac("sha1", secret).update(msg).digest();
  const o = (h[19] ?? 0) & 15;
  const bin =
    (((h[o] ?? 0) & 0x7f) << 24) | ((h[o + 1] ?? 0) << 16) | ((h[o + 2] ?? 0) << 8) | (h[o + 3] ?? 0);
  return String(bin % 10 ** TOTP_DIGITS).padStart(TOTP_DIGITS, "0");
}

/** RFC 6238 time step for a timestamp (ms). */
export const stepOf = (nowMs: number): number => Math.floor(nowMs / 1000 / TOTP_PERIOD);

/**
 * Check a 6-digit code against steps `now-1 .. now+1` (all candidates are compared in constant time).
 * Returns the matching time step, or null. Replay protection (step must exceed the last accepted one) is the caller's job.
 */
export function matchTotp(secretB32: string, code: string, nowMs: number): number | null {
  if (!/^[0-9]{6}$/.test(code)) return null;
  const key = base32Decode(secretB32);
  const cur = stepOf(nowMs);
  const given = Buffer.from(code);
  let hit: number | null = null;
  for (const step of [cur - 1, cur, cur + 1]) {
    if (timingSafeEqual(Buffer.from(hotp(key, step)), given)) hit = step;
  }
  return hit;
}

/** `otpauth://` provisioning URL (Google Authenticator key-URI format). */
export function otpauthUrl(secretB32: string, account: string, issuer = "ANTIBOT"): string {
  const label = `${encodeURIComponent(issuer)}:${encodeURIComponent(account)}`;
  return `otpauth://totp/${label}?secret=${secretB32}&issuer=${encodeURIComponent(issuer)}&algorithm=SHA1&digits=${TOTP_DIGITS}&period=${TOTP_PERIOD}`;
}
