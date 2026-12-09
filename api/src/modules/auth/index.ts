import { hashIp } from "@antibot/contracts";
import { eq } from "drizzle-orm";
import type { FastifyInstance } from "fastify";
import { z } from "zod";
import { memberships, orgs, users } from "../../db/schema.js";
import { writeAudit } from "../../lib/audit.js";
import { conflict, isUniqueViolation, unauthorized } from "../../lib/errors.js";
import { hashPassword, verifyPassword } from "../../lib/password.js";
import { SESSION_COOKIE, destroySession } from "../../lib/sessions.js";
import { meDto, primaryMembership, startSession, userDto } from "../../lib/login.js";
import { issueLoginTicket } from "../totp/service.js";
import { uuidv7 } from "../../lib/uuid.js";
import { assertNotBreached } from "../../lib/hibp.js";
import { ApiError } from "../../lib/errors.js";
import {
  PLATFORM_SCOPE, buildLoginEvent, loginEventPublisher, observeLogin, pwFingerprint, shortHash, userHash, type LoginOutcome,
} from "../../lib/login-risk.js";

const registerBody = z.object({
  email: z.string().trim().toLowerCase().email().max(254),
  password: z.string().min(10).max(256),
  name: z.string().trim().min(1).max(120),
  orgName: z.string().trim().min(1).max(120),
});
const loginBody = z.object({
  email: z.string().trim().toLowerCase().email().max(254),
  password: z.string().min(1).max(256),
});

/** Temporary lockouts of the platform login (never permanent: every lock key carries a TTL). */
export const LOGIN_LOCK = { accountFailures: 20, accountSeconds: 15 * 60, ipBlockSeconds: 15 * 60, ipChallengeSeconds: 5 * 60 } as const;
const lockAcct = (uh: string): string => `ab:login:lock:acct:${uh}`;
const lockIp = (ih: string): string => `ab:login:lock:ip:${ih}`;

export default async function authModule(app: FastifyInstance): Promise<void> {
  const { ctx } = app;
  const publish = loginEventPublisher(app);
  const secret = app.config.AB_SESSION_SECRET;
  const limit = (max: number) => ({
    rateLimit: {
      max,
      timeWindow: "1 minute",
      keyGenerator: (req: { ip: string }) => hashIp(app.config.AB_IP_HASH_KEY, req.ip),
    },
  });

  app.post("/auth/register", { config: limit(10) }, async (req, reply) => {
    const body = registerBody.parse(req.body);
    await assertNotBreached(ctx.config, body.password, req.log);
    const userId = uuidv7();
    const orgId = uuidv7();
    const passwordHash = await hashPassword(body.password);
    let user;
    try {
      user = await ctx.db.transaction(async (tx) => {
        const [u] = await tx
          .insert(users)
          .values({ id: userId, email: body.email, name: body.name, passwordHash })
          .returning();
        await tx.insert(orgs).values({ id: orgId, name: body.orgName });
        await tx.insert(memberships).values({ userId, orgId, role: "owner" });
        await writeAudit(tx, {
          orgId,
          actorId: userId,
          action: "auth.register",
          entityType: "user",
          entityId: userId,
          diff: { email: body.email, orgName: body.orgName },
        });
        return u;
      });
    } catch (err) {
      if (isUniqueViolation(err)) throw conflict("Email already registered", "email_taken");
      throw err;
    }
    if (!user) throw new Error("user insert returned no row");
    await startSession(ctx, reply, { userId, orgId, role: "owner" });
    return reply.code(201).send({
      user: userDto(user),
      org: { id: orgId, name: body.orgName },
      role: "owner",
      platformRole: user.platformRole ?? null,
      totpEnabled: false,
    });
  });

  app.post("/auth/login", { config: limit(10) }, async (req, reply) => {
    const body = loginBody.parse(req.body);
    // Hardening (architecture 16.7): every attempt is scored on keyed hashes and emits a LoginRiskEvent. Responses stay generic.
    const ipHash = hashIp(app.config.AB_IP_HASH_KEY, req.ip);
    const uh = userHash(secret, PLATFORM_SCOPE, body.email);
    const pwFp = pwFingerprint(secret, PLATFORM_SCOPE, body.password);
    const uaHash = shortHash(secret, PLATFORM_SCOPE, "ua", String(req.headers["user-agent"] ?? ""));
    const base = { orgId: PLATFORM_SCOPE, userHash: uh, ipHash, uaHash, pwFp };
    const record = async (outcome: LoginOutcome, forceBlock = false) => {
      const v = await observeLogin(ctx.redis, { scope: PLATFORM_SCOPE, userHash: uh, ipHash, pwFp, outcome });
      const verdict = forceBlock ? { ...v, action: "block" as const } : v;
      void publish(buildLoginEvent({ ...base, outcome }, verdict));
      return v;
    };

    const [lockedAcct, lockedIp] = await Promise.all([ctx.redis.pttl(lockAcct(uh)), ctx.redis.pttl(lockIp(ipHash))]);
    const waitMs = Math.max(lockedAcct, lockedIp);
    if (waitMs > 0) {
      await record("attempt", true).catch(() => undefined);
      reply.header("retry-after", Math.ceil(waitMs / 1000));
      throw new ApiError(429, "rate_limited", "Too many login attempts, try again later", { retryAfterMs: waitMs });
    }

    const [u] = await ctx.db.select().from(users).where(eq(users.email, body.email)).limit(1);
    const ok = await verifyPassword(u?.passwordHash ?? null, body.password);
    const m = u && ok ? await primaryMembership(ctx, u.id) : undefined;
    if (!u || !ok || !m) {
      const v = await record("failure");
      const locks: Promise<unknown>[] = [];
      if (v.userFailures >= LOGIN_LOCK.accountFailures) locks.push(ctx.redis.set(lockAcct(uh), "1", "EX", LOGIN_LOCK.accountSeconds));
      if (v.action === "block") locks.push(ctx.redis.set(lockIp(ipHash), "1", "EX", LOGIN_LOCK.ipBlockSeconds));
      else if (v.action === "challenge" && (v.flags.includes("stuffing") || v.flags.includes("spray"))) locks.push(ctx.redis.set(lockIp(ipHash), "1", "EX", LOGIN_LOCK.ipChallengeSeconds));
      await Promise.all(locks);
      throw unauthorized("Invalid email or password");
    }
    await record("success");
    if (u.totpEnabledAt) {
      const loginTicket = await issueLoginTicket(ctx, { userId: u.id, orgId: m.orgId, role: m.role });
      return reply.send({ totpRequired: true, loginTicket });
    }
    await startSession(ctx, reply, { userId: u.id, orgId: m.orgId, role: m.role });
    await writeAudit(ctx.db, {
      orgId: m.orgId,
      actorId: u.id,
      action: "auth.login",
      entityType: "user",
      entityId: u.id,
    });
    return reply.send(meDto(u, { id: m.orgId, name: m.orgName }, m.role));
  });

  app.post("/auth/logout", { preHandler: app.authenticate }, async (req, reply) => {
    const raw = req.cookies[SESSION_COOKIE];
    const un = raw ? req.unsignCookie(raw) : undefined;
    if (un?.valid && un.value) await destroySession(ctx.redis, un.value);
    reply.clearCookie(SESSION_COOKIE, { path: "/" });
    return reply.code(204).send();
  });

  app.get("/auth/me", { preHandler: app.authenticate }, async (req) => {
    const { userId, orgId, role } = req.auth;
    const [row] = await ctx.db
      .select({ user: users, org: orgs })
      .from(users)
      .innerJoin(orgs, eq(orgs.id, orgId))
      .where(eq(users.id, userId))
      .limit(1);
    if (!row) throw unauthorized();
    return meDto(row.user, row.org, role);
  });
}
