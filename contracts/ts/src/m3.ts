/**
 * Milestone 3 contracts (architecture 16): constants, Redis keys, ladder, token formats and hand-written
 * types for structures without a JSON schema. Pure and tree-shakeable. Mirrors internal/contract/m3*.go and
 * decision/signal/attrs.go.
 */
import { b64urlDecode } from "./b64url.js";

// ---- Subjects, routes, limits ----
export const ConversionSubject = "ab.events.conversion.v1";
export const LoginSubject = "ab.events.login.v1";
export const DefaultClickIdParam = "ab_cid";
export const ChallengePrefix = "/__ab/c/";
export const PowPagePath = "/__ab/c/p";
export const PowVerifyPath = "/__ab/c/verify";
export const PuzzlePagePath = "/__ab/c/z";
export const PuzzleImagePath = "/__ab/c/z.png";
export const PuzzleVerifyPath = "/__ab/c/puzzle";
export const HoneypotPrefix = "/__ab/hp/";
export const DecoyPrefix = "/__ab/d/";
export const BeaconScriptPath = "/__ab/b.js";
export const BeaconCollectPath = "/__ab/b/collect";
export const ConversionPixelPath = "/__ab/px";
export const PatPath = "/__ab/s/pat";
export const PowTicketTtlSeconds = 120;
export const PowVerifyMaxBytes = 16 * 1024;
export const BeaconMaxBytes = 8 * 1024;
export const MaxSensorPayloadBytesM3 = 32 * 1024;
export const ChallengeCspTemplate =
  "default-src 'none'; script-src 'nonce-{N}'; worker-src 'self'; connect-src 'self'; img-src 'self'; style-src 'nonce-{N}'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";
export const ChallengeWorkerCsp = "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'";
export const challengeCsp = (nonce: string): string => ChallengeCspTemplate.split("{N}").join(nonce);

// ---- Attrs (mirror decision/signal/attrs.go) ----
export const AttrPowStatus = "pow_status";
export const AttrPowBits = "pow_bits";
export const AttrPowAlg = "pow_alg";
export const AttrPowElapsedMs = "pow_elapsed_ms";
export const AttrPowClientMs = "pow_client_ms";
export const AttrPuzzleStatus = "puzzle_status";
export const AttrPuzzleMs = "puzzle_ms";
export const AttrKeyStatus = "key_status";
export const AttrKid = "kid";
export const AttrPat = "pat";
export const AttrVariant = "variant";
export const AttrCanary = "canary";
export type PowStatus = "solved" | "failed" | "missing";
export type PuzzleStatus = "solved" | "failed" | "missing";

// ---- Challenge ladder (architecture 16.1) ----
export type ChallengeType = "none" | "invisible" | "pow" | "interactive" | "captcha";
export type LadderStep = "allow" | "invisible" | "pow" | "puzzle";
export interface ChallengeLadder {
  /** Request-phase CHALLENGE with the sensor off/unavailable. */
  request: LadderStep;
  /** Sensor-phase CHALLENGE. */
  sensor: LadderStep;
  /** Still-ambiguous challenge-phase result. */
  challenge: LadderStep;
}

/**
 * Resolves the escalation ladder. "" and unknown types behave as invisible; none never challenges; pow escalates
 * to PoW in both phases; interactive adds the puzzle only when `interactiveEnabled` and the mode is not
 * permissive (permissive + interactive degrades to invisible). Mirrors contract.ResolveChallengeLadder.
 */
export function resolveChallengeLadder(mode: string, challengeType: string, interactiveEnabled: boolean): ChallengeLadder {
  switch (challengeType) {
    case "none":
      return { request: "allow", sensor: "allow", challenge: "allow" };
    case "pow":
      return { request: "pow", sensor: "pow", challenge: "allow" };
    case "captcha":
      if (mode === "permissive") return { request: "invisible", sensor: "allow", challenge: "allow" };
      return { request: "pow", sensor: "pow", challenge: "allow" };
    case "interactive":
      if (mode === "permissive") return { request: "invisible", sensor: "allow", challenge: "allow" };
      return { request: "pow", sensor: "pow", challenge: interactiveEnabled ? "puzzle" : "allow" };
    default:
      return { request: "invisible", sensor: "allow", challenge: "allow" };
  }
}

// ---- Redis keys (architecture 16.8) ----
export const powKey = (cid: string): string => `ab:pow:${cid}`;
export const keyHistKey = (kid: string): string => `ab:kh:${kid}`;
export const keyHistDevicesKey = (kid: string): string => `ab:kh:dh:${kid}`;
export const keyHistUaKey = (kid: string): string => `ab:kh:ua:${kid}`;
export const patKey = (tid: string): string => `ab:pat:${tid}`;
export const botAuthDirKey = (host: string): string => `ab:botauth:dir:${host}`;
export const navDeviceKey = (deviceId: string): string => `ab:nav:d:${deviceId}`;
export const navIpKey = (ipHash: string): string => `ab:nav:i:${ipHash}`;
export const nav404Key = (ipHash: string): string => `ab:nav:404:${ipHash}`;
export const hpDeviceKey = (deviceId: string): string => `ab:hp:d:${deviceId}`;
export const hpKidKey = (kid: string): string => `ab:hp:k:${kid}`;
export const hpIpKey = (ipHash: string): string => `ab:hp:i:${ipHash}`;
export const decoyDeviceKey = (deviceId: string): string => `ab:decoy:d:${deviceId}`;
export const cidKey = (rid: string): string => `ab:cid:${rid}`;
export const cidSeenKey = (rid: string): string => `ab:cid:seen:${rid}`;
export const ModelActiveKey = "ab:model:active";
export const LoginKeyPrefix = "ab:login:";
export const loginSprayKey = (orgId: string, pwFp: string): string => `${LoginKeyPrefix}spray:${orgId}:${pwFp}`;
export const loginFailUserKey = (orgId: string, userHash: string): string => `${LoginKeyPrefix}fu:${orgId}:${userHash}`;
export const loginFailIpKey = (orgId: string, ipHash: string): string => `${LoginKeyPrefix}fi:${orgId}:${ipHash}`;
export const loginDevicesKey = (orgId: string, userHash: string): string => `${LoginKeyPrefix}dev:${orgId}:${userHash}`;
export const ModelChangedEventType = "model.changed";

// ---- Token formats (signing needs the server key; verification lives in Go) ----
/** JSON part of a PoW ticket (`b64url(json) + "." + b64url(HMAC(key, "ab-pow-t1|" + json))`). */
export interface PowTicket {
  cid: string;
  rid: string;
  lid: string;
  iph: string;
  /** Unix seconds (issue + 120 s). */
  exp: number;
  alg: "sha256" | "argon2id";
  bits: number;
  /** base64url of 16 random bytes; hash the DECODED bytes. */
  seed: string;
}
/** JSON part of a honeypot token (`b64url(json) + "." + b64url(HMAC(key, "ab-hp-1|" + json))[:16]`). */
export interface HoneypotToken {
  rid: string;
  iph: string;
  ts: number;
}
/** Value of `ab:cid:{rid}`. */
export interface CidRecord {
  lid: string;
  org: string;
  dh: string;
  kid: string;
  did: string;
  iph: string;
  destHost: string;
  /** Unix ms. */
  ts: number;
}

/** Splits `b64url(payload) "." mac` (cid and honeypot formats). Does not verify the MAC. */
export function splitToken(token: string): { payload: Uint8Array; mac: string } | null {
  const i = token.indexOf(".");
  if (i <= 0 || i === token.length - 1) return null;
  try {
    return { payload: b64urlDecode(token.slice(0, i)), mac: token.slice(i + 1) };
  } catch {
    return null;
  }
}

/** The request id inside a click id (unverified). */
export function cidRequestId(cid: string): string | null {
  const t = splitToken(cid);
  return t ? new TextDecoder().decode(t.payload) : null;
}

/** `?<param>=<cid>` parameter name for a link's tracking config. */
export const clickIdParam = (t?: { clickIdParam?: string } | null): string => t?.clickIdParam || DefaultClickIdParam;

// ---- Model registry / manifest ----
export type { ModelRegistry } from "./generated/model-registry.js";
export type { SensorManifest } from "./generated/sensor-manifest.js";
