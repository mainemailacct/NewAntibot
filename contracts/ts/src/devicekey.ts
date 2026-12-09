/**
 * Device key helpers (architecture 16.3): RFC 7638 thumbprint, kid and ECDSA P-256 verification of
 * `"ab-key-1|" + tid`. Mirrors internal/contract/devicekey.go; vectors in test-vectors/device-key.json.
 */
import { b64urlDecode, b64urlEncode, utf8 } from "./b64url.js";
import type { Sha256 } from "./pow.js";

export const KeySigDomain = "ab-key-1|";
export const KidLength = 22;

/** Public EC P-256 JWK. */
export interface PublicJwk {
  kty: "EC";
  crv: "P-256";
  x: string;
  y: string;
}

/** The sensor payload `key` object. */
export interface DeviceKeyProof {
  kid: string;
  jwk: PublicJwk;
  sig: string;
}

export type KeyStatus = "ok" | "invalid" | "absent";

/** RFC 7638 thumbprint input: `{"crv":"P-256","kty":"EC","x":"..","y":".."}`. */
export const thumbprintInput = (jwk: PublicJwk): string =>
  `{"crv":"${jwk.crv}","kty":"${jwk.kty}","x":"${jwk.x}","y":"${jwk.y}"}`;

/** `b64url(SHA-256(thumbprintInput))`. */
export const keyThumbprint = (jwk: PublicJwk, sha256: Sha256): string => b64urlEncode(sha256(utf8(thumbprintInput(jwk))));

/** Key id: the first 22 characters of the thumbprint. */
export const kid = (jwk: PublicJwk, sha256: Sha256): string => keyThumbprint(jwk, sha256).slice(0, KidLength);

/** The bytes the device key signs for a sensor ticket id. */
export const keySigMessage = (tid: string): Uint8Array => utf8(KeySigDomain + tid);

/** Verifies a P1363 (r||s) ECDSA-SHA-256 signature with WebCrypto (browsers, workers, Node >= 20). */
export async function verifyKeySignature(jwk: PublicJwk, tid: string, sigB64u: string): Promise<boolean> {
  try {
    const sig = b64urlDecode(sigB64u);
    if (sig.length !== 64 || jwk.kty !== "EC" || jwk.crv !== "P-256") return false;
    const key = await crypto.subtle.importKey("jwk", { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y, ext: true }, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
    return await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, sig, keySigMessage(tid));
  } catch {
    return false;
  }
}

/** `ok` / `invalid` (kid != thumbprint, malformed JWK or bad signature) / `absent` for a payload key proof. */
export async function keyStatus(k: Partial<DeviceKeyProof> | null | undefined, tid: string, sha256: Sha256): Promise<KeyStatus> {
  if (!k || (!k.kid && !k.jwk && !k.sig)) return "absent";
  if (!k.jwk || !k.kid || kid(k.jwk, sha256) !== k.kid || !k.sig) return "invalid";
  return (await verifyKeySignature(k.jwk, tid, k.sig)) ? "ok" : "invalid";
}
