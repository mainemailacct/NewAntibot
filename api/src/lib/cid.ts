import { createHmac, timingSafeEqual } from "node:crypto";

const b64u = (b: Buffer): string => b.toString("base64url");

/** `b64url(rid) + "." + b64url(HMAC-SHA256(tokenKey, "ab-cid-1|" + rid))[:16]` (architecture 16.6; mirrors contract.SignCID). */
export function signCid(tokenKey: string, rid: string): string {
  return `${b64u(Buffer.from(rid))}.${b64u(createHmac("sha256", tokenKey).update(`ab-cid-1|${rid}`).digest()).slice(0, 16)}`;
}

/** The request id of a valid click id, or null when it is malformed or forged (constant-time MAC compare). */
export function verifyCid(tokenKey: string, cid: string): string | null {
  const i = cid.indexOf(".");
  if (i <= 0 || cid.length > 512) return null;
  let rid: string;
  try {
    rid = Buffer.from(cid.slice(0, i), "base64url").toString("utf8");
  } catch {
    return null;
  }
  if (rid === "") return null;
  const expected = Buffer.from(signCid(tokenKey, rid).split(".")[1] ?? "");
  const got = Buffer.from(cid.slice(i + 1));
  return got.length === expected.length && timingSafeEqual(got, expected) ? rid : null;
}

/** {@link verifyCid} across a key rotation window: the current key first, then the previous one (AB_TOKEN_KEY_PREV), if any. */
export function verifyCidAny(keys: readonly (string | undefined)[], cid: string): string | null {
  for (const k of keys) {
    if (!k) continue;
    const rid = verifyCid(k, cid);
    if (rid !== null) return rid;
  }
  return null;
}
