import { createHash, createHmac, randomUUID } from "node:crypto";
import type { FastifyInstance } from "fastify";
import type { Redis } from "ioredis";
import { useServices } from "../clickhouse/services.js";
import { deriveKey } from "./crypto.js";

/**
 * Credential-abuse scoring (architecture 16.7), shared by the platform login and `POST /v1/risk/login`.
 *
 * State lives in Redis under `ab:login:{scope}:*` (scope = org id, or `_platform` for the platform's own logins); every key has a TTL,
 * so nothing is ever blocked permanently. Usernames and password fingerprints are keyed hashes; the password itself is never stored.
 *
 * Risk formula (0..100):
 *   risk = min(100, sum(FLAG_WEIGHTS[flag]) + min(FAILURE_CAP, FAILURE_STEP * userFailures10m))
 *   action = block if risk >= BLOCK_AT, challenge if risk >= CHALLENGE_AT, else allow.
 */
export const FLAG_WEIGHTS = { stuffing: 45, spray: 40, velocity: 25, new_device: 15 } as const;
export type LoginFlag = keyof typeof FLAG_WEIGHTS;
export const FAILURE_STEP = 3;
export const FAILURE_CAP = 15;
export const CHALLENGE_AT = 40;
export const BLOCK_AT = 80;

/** Flag rules. */
export const LIMITS = {
  /** stuffing: >= this many distinct usernames from one ip (or device) in 1 h ... */
  stuffingUsers: 10,
  /** ... with a success ratio (successes / observations) below this. */
  stuffingMaxSuccessRatio: 0.2,
  /** spray: one password fingerprint across >= this many distinct usernames in 1 h. */
  sprayUsers: 5,
  /** velocity: >= this many observations from one ip within the current minute ... */
  velocityIpPerMinute: 30,
  /** ... or >= this many failures for one username within 10 minutes. */
  velocityUserFailures: 5,
} as const;
const HOUR_S = 3600;
const USER_FAIL_TTL_S = 600;
const DEVICE_TTL_S = 90 * 86400;

export type LoginOutcome = "attempt" | "success" | "failure";
export type LoginAction = "allow" | "challenge" | "block";

export interface LoginObservation {
  scope: string;
  userHash: string;
  ipHash: string;
  deviceHash?: string | undefined;
  /** Output of {@link pwFingerprint}. */
  pwFp?: string | undefined;
  outcome: LoginOutcome;
}

export interface LoginVerdict {
  risk: number;
  flags: LoginFlag[];
  action: LoginAction;
  /** Failures of this username within 10 minutes (including this call). */
  userFailures: number;
}

/** Keyed hash of a username, scoped per org (never stored raw). */
export const userHash = (sessionSecret: string, scope: string, username: string): string =>
  createHmac("sha256", deriveKey(sessionSecret, `login-user-v1:${scope}`)).update(username.trim().toLowerCase()).digest("hex");

/** Keyed, truncated (8 bytes -> 16 hex) hash of a password or an operator-supplied opaque fingerprint: the only password-derived value that is ever stored. */
export const pwFingerprint = (sessionSecret: string, scope: string, value: string): string =>
  createHmac("sha256", deriveKey(sessionSecret, `login-spray-v1:${scope}`)).update(value).digest().subarray(0, 8).toString("hex");

/** Keyed, truncated hash for device ids and user agents. */
export const shortHash = (sessionSecret: string, scope: string, purpose: string, value: string): string =>
  createHmac("sha256", deriveKey(sessionSecret, `login-${purpose}-v1:${scope}`)).update(value).digest("hex").slice(0, 32);

const k = (scope: string, kind: string, id: string): string => `ab:login:${scope}:${kind}:${id}`;
const ratioLow = (successes: number, total: number): boolean => total > 0 && successes / total < LIMITS.stuffingMaxSuccessRatio;

/** Score from flags and failures (pure; the documented formula). */
export function scoreOf(flags: readonly LoginFlag[], userFailures: number): { risk: number; action: LoginAction } {
  const base = flags.reduce((n, f) => n + FLAG_WEIGHTS[f], 0);
  const risk = Math.min(100, base + Math.min(FAILURE_CAP, FAILURE_STEP * userFailures));
  return { risk, action: risk >= BLOCK_AT ? "block" : risk >= CHALLENGE_AT ? "challenge" : "allow" };
}

/** Record one observation and return the verdict that includes it. */
export async function observeLogin(redis: Redis, o: LoginObservation, nowMs = Date.now()): Promise<LoginVerdict> {
  const { scope } = o;
  const minute = Math.floor(nowMs / 60_000);
  const ipu = k(scope, "ipu", o.ipHash);
  const ipn = k(scope, "ipn", o.ipHash);
  const ips = k(scope, "ips", o.ipHash);
  const ipv = k(scope, "ipv", `${o.ipHash}:${minute}`);
  const uf = k(scope, "uf", o.userHash);
  const dv = k(scope, "dv", o.userHash);
  const ok = o.outcome === "success";

  const m = redis.multi();
  const at: Record<string, number> = {};
  let n = 0;
  const mark = (label?: string): void => {
    if (label) at[label] = n;
    n++;
  };
  m.sadd(ipu, o.userHash); mark();
  m.expire(ipu, HOUR_S); mark();
  m.scard(ipu); mark("ipUsers");
  m.incr(ipn); mark("ipObs");
  m.expire(ipn, HOUR_S); mark();
  if (ok) { m.incr(ips); mark("ipSucc"); m.expire(ips, HOUR_S); mark(); } else { m.get(ips); mark("ipSucc"); }
  m.incr(ipv); mark("ipMin");
  m.expire(ipv, 120); mark();
  if (o.outcome === "failure") { m.incr(uf); mark("uf"); m.expire(uf, USER_FAIL_TTL_S); mark(); } else { m.get(uf); mark("uf"); }
  m.scard(dv); mark("knownDevices");
  if (o.deviceHash) { m.sismember(dv, o.deviceHash); mark("knownDevice"); }
  if (o.deviceHash) {
    const devu = k(scope, "devu", o.deviceHash);
    const devn = k(scope, "devn", o.deviceHash);
    const devs = k(scope, "devs", o.deviceHash);
    m.sadd(devu, o.userHash); mark();
    m.expire(devu, HOUR_S); mark();
    m.scard(devu); mark("devUsers");
    m.incr(devn); mark("devObs");
    m.expire(devn, HOUR_S); mark();
    if (ok) { m.incr(devs); mark("devSucc"); m.expire(devs, HOUR_S); mark(); } else { m.get(devs); mark("devSucc"); }
  }
  if (o.pwFp) {
    const pw = k(scope, "pw", o.pwFp);
    m.sadd(pw, o.userHash); mark();
    m.expire(pw, HOUR_S); mark();
    m.scard(pw); mark("sprayUsers");
  }
  const res = (await m.exec()) ?? [];
  const num = (label: string): number => Number(at[label] === undefined ? 0 : (res[at[label] as number]?.[1] ?? 0));

  const flags: LoginFlag[] = [];
  const stuffIp = num("ipUsers") >= LIMITS.stuffingUsers && ratioLow(num("ipSucc"), num("ipObs"));
  const stuffDev = o.deviceHash !== undefined && num("devUsers") >= LIMITS.stuffingUsers && ratioLow(num("devSucc"), num("devObs"));
  if (stuffIp || stuffDev) flags.push("stuffing");
  if (num("sprayUsers") >= LIMITS.sprayUsers) flags.push("spray");
  const userFailures = num("uf");
  if (num("ipMin") >= LIMITS.velocityIpPerMinute || userFailures >= LIMITS.velocityUserFailures) flags.push("velocity");
  if (o.deviceHash && num("knownDevices") > 0 && num("knownDevice") === 0) flags.push("new_device");

  if (ok) {
    // A success clears the username's failure streak (a legitimate user's typo must not accumulate) and remembers the device.
    const after = redis.multi().del(uf);
    if (o.deviceHash) after.sadd(dv, o.deviceHash).expire(dv, DEVICE_TTL_S);
    await after.exec();
  }
  return { ...scoreOf(flags, userFailures), flags, userFailures };
}

/** Event published on `ab.events.login.v1` (architecture 16.7; mirrors contracts/schemas/login-risk-event.schema.json). */
export interface LoginRiskEventOut {
  event_id: string;
  ts: string;
  org_id: string;
  request_id: string;
  user_hash: string;
  ip_hash: string;
  device_id: string;
  ua_hash: string;
  outcome: LoginOutcome;
  pw_fp_hash: string;
  risk: number;
  flags: string[];
  action: LoginAction;
}

/** Org id used for the platform's own login events (the event schema has no `source` field; see api/README). */
export const PLATFORM_SCOPE = "_platform";

export function buildLoginEvent(
  o: {
    orgId: string;
    requestId?: string;
    userHash: string;
    ipHash: string;
    deviceHash?: string | undefined;
    uaHash?: string | undefined;
    pwFp?: string | undefined;
    outcome: LoginOutcome;
  },
  v: LoginVerdict,
  now = new Date(),
): LoginRiskEventOut {
  return {
    event_id: randomUUID(),
    ts: now.toISOString(),
    org_id: o.orgId,
    request_id: o.requestId ?? randomUUID(),
    user_hash: o.userHash,
    ip_hash: o.ipHash,
    device_id: o.deviceHash ?? "",
    ua_hash: o.uaHash ?? "",
    outcome: o.outcome,
    pw_fp_hash: o.pwFp ?? "",
    risk: v.risk,
    flags: v.flags,
    action: v.action,
  };
}

/** Publisher bound to an app's NATS services; failures are logged and swallowed (a login must never fail because of analytics). */
export function loginEventPublisher(app: FastifyInstance): (e: LoginRiskEventOut) => Promise<void> {
  const { nats } = useServices(app);
  const subject = app.config.AB_EVENTS_LOGIN_SUBJECT;
  return async (e) => {
    try {
      const nc = await nats();
      await nc.jetstream().publish(subject, JSON.stringify(e));
    } catch (err) {
      app.log.warn({ err: (err as Error).name }, "login risk event publish failed");
    }
  };
}

/** SHA-256 hex. */
export const sha256 = (s: string): string => createHash("sha256").update(s).digest("hex");
