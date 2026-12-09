import { randomBytes } from "node:crypto";
import { and, eq, isNull, lt, or } from "drizzle-orm";
import { totpRecoveryCodes, users, type UserRow } from "../../db/schema.js";
import type { Ctx } from "../../lib/ctx.js";
import { decryptSecret, deriveKey, encryptSecret, hmacHex, sha256Hex } from "../../lib/crypto.js";
import { ApiError } from "../../lib/errors.js";
import { base32Encode, matchTotp } from "../../lib/totp.js";
import { uuidv7 } from "../../lib/uuid.js";
import type { SessionData } from "../../lib/sessions.js";

export const MAX_FAILURES = 5;
export const LOCKOUT_SECONDS = 15 * 60;
export const TICKET_TTL_SECONDS = 5 * 60;
const failKey = (userId: string) => `ab:totp:fail:${userId}`;
const lockKey = (userId: string) => `ab:totp:lock:${userId}`;
const ticketKey = (token: string) => `ab:login-ticket:${sha256Hex(token)}`;

/** AES key for TOTP secrets, derived from AB_SESSION_SECRET (rotating that secret requires re-enrolment). */
export const secretKey = (ctx: Ctx): Buffer => deriveKey(ctx.config.AB_SESSION_SECRET, "totp-secret-v1");
const recoveryKey = (ctx: Ctx): Buffer => deriveKey(ctx.config.AB_SESSION_SECRET, "totp-recovery-v1");

export const encryptTotpSecret = (ctx: Ctx, secret: string): string => encryptSecret(secretKey(ctx), secret);

/** Normalise a user-typed recovery code (case/dash/space insensitive). */
export const normalizeRecovery = (c: string): string => c.toLowerCase().replace(/[^a-z0-9]/g, "");
const hashRecovery = (ctx: Ctx, c: string): string => hmacHex(recoveryKey(ctx), normalizeRecovery(c));

/** Ten one-time recovery codes `xxxx-xxxx-xxxx-xxxx` (80 bits each). */
export function generateRecoveryCodes(n = 10): string[] {
  return Array.from({ length: n }, () => {
    const s = base32Encode(randomBytes(10)).toLowerCase();
    return `${s.slice(0, 4)}-${s.slice(4, 8)}-${s.slice(8, 12)}-${s.slice(12, 16)}`;
  });
}

/** Store hashed recovery codes, replacing any previous set. Returns the plaintext codes (shown once). */
export async function replaceRecoveryCodes(
  ctx: Ctx,
  tx: Pick<Ctx["db"], "insert" | "delete">,
  userId: string,
): Promise<string[]> {
  const codes = generateRecoveryCodes();
  await tx.delete(totpRecoveryCodes).where(eq(totpRecoveryCodes.userId, userId));
  await tx
    .insert(totpRecoveryCodes)
    .values(codes.map((c) => ({ id: uuidv7(), userId, codeHash: hashRecovery(ctx, c) })));
  return codes;
}

/** Create a single-use, 5-minute login ticket (stored hashed in Redis) after the password step. */
export async function issueLoginTicket(ctx: Ctx, s: SessionData): Promise<string> {
  const token = randomBytes(32).toString("base64url");
  await ctx.redis.set(ticketKey(token), JSON.stringify(s), "EX", TICKET_TTL_SECONDS);
  return token;
}

/** Read a ticket without consuming it (a typo must not force a new password login). */
export async function peekLoginTicket(ctx: Ctx, token: string): Promise<SessionData | null> {
  if (!/^[A-Za-z0-9_-]{20,64}$/.test(token)) return null;
  const raw = await ctx.redis.get(ticketKey(token));
  if (!raw) return null;
  try {
    return JSON.parse(raw) as SessionData;
  } catch {
    return null;
  }
}

/** Consume a ticket; true only for the caller that actually deleted it. */
export async function consumeLoginTicket(ctx: Ctx, token: string): Promise<boolean> {
  return (await ctx.redis.del(ticketKey(token))) === 1;
}

/** 429 while the user is locked out of second-factor attempts. */
export async function assertNotLocked(ctx: Ctx, userId: string): Promise<void> {
  const ttl = await ctx.redis.ttl(lockKey(userId));
  if (ttl > 0) {
    throw new ApiError(429, "totp_locked", "Too many failed attempts; try again later", {
      retryAfterSeconds: ttl,
    });
  }
}

async function recordFailure(ctx: Ctx, userId: string): Promise<void> {
  const n = await ctx.redis.incr(failKey(userId));
  if (n === 1) await ctx.redis.expire(failKey(userId), LOCKOUT_SECONDS);
  if (n >= MAX_FAILURES) {
    await ctx.redis.set(lockKey(userId), "1", "EX", LOCKOUT_SECONDS);
    await ctx.redis.del(failKey(userId));
  }
}

/** Verify a TOTP code with replay protection. The accepted time step is stored atomically; a step <= the stored one is refused. */
export async function verifyTotpCode(ctx: Ctx, user: UserRow, code: string, nowMs = Date.now()): Promise<boolean> {
  if (!user.totpSecretEnc) return false;
  const step = matchTotp(decryptSecret(secretKey(ctx), user.totpSecretEnc), code, nowMs);
  if (step === null) return false;
  const rows = await ctx.db
    .update(users)
    .set({ totpLastStep: step })
    .where(and(eq(users.id, user.id), or(isNull(users.totpLastStep), lt(users.totpLastStep, step))))
    .returning({ id: users.id });
  return rows.length === 1;
}

/** Burn a recovery code (atomic: a code works once). */
export async function consumeRecoveryCode(ctx: Ctx, userId: string, code: string): Promise<boolean> {
  const rows = await ctx.db
    .update(totpRecoveryCodes)
    .set({ usedAt: new Date() })
    .where(
      and(
        eq(totpRecoveryCodes.userId, userId),
        eq(totpRecoveryCodes.codeHash, hashRecovery(ctx, code)),
        isNull(totpRecoveryCodes.usedAt),
      ),
    )
    .returning({ id: totpRecoveryCodes.id });
  return rows.length === 1;
}

/**
 * Second-factor check with brute-force protection: refuses (429) while locked out, counts failures (5 in 15 min lock
 * the user for 15 min, correct codes included), resets the counter on success.
 */
export async function checkSecondFactor(
  ctx: Ctx,
  user: UserRow,
  input: { code?: string; recoveryCode?: string },
): Promise<boolean> {
  await assertNotLocked(ctx, user.id);
  const ok = input.code
    ? await verifyTotpCode(ctx, user, input.code)
    : input.recoveryCode
      ? await consumeRecoveryCode(ctx, user.id, input.recoveryCode)
      : false;
  if (ok) await ctx.redis.del(failKey(user.id));
  else await recordFailure(ctx, user.id);
  return ok;
}
