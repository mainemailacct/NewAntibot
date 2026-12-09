import { hashIp } from "@antibot/contracts";
import { randomBytes } from "node:crypto";
import { and, asc, eq, gt, isNull } from "drizzle-orm";
import type { FastifyInstance } from "fastify";
import { z } from "zod";
import { apiKeys, memberships, orgInvites, orgs, users, type OrgRow } from "../../db/schema.js";
import { writeAudit } from "../../lib/audit.js";
import { deriveKey, encryptSecret, sha256Hex } from "../../lib/crypto.js";
import { badRequest, conflict, forbidden, isUniqueViolation, notFound } from "../../lib/errors.js";
import { meDto, startSession } from "../../lib/login.js";
import { decodeCursor, encodeCursor, pageQuery } from "../../lib/pagination.js";
import { assertNotBreached } from "../../lib/hibp.js";
import { hashPassword } from "../../lib/password.js";
import { isUuid, uuidv7 } from "../../lib/uuid.js";
import type { Role } from "../../types/fastify.js";
import { allowedOrigins } from "../../config.js";
import { publishOrgCaptcha, publishOrgPooling } from "../../lib/publish/index.js";

/** Invite validity. */
export const INVITE_TTL_MS = 72 * 3600 * 1000;
/** Password hash marker of an invited user who has not accepted yet (never verifies). */
export const PENDING_HASH = "!";

const ROLE = z.enum(["owner", "admin", "member", "viewer"]);
const inviteBody = z.object({
  email: z.string().trim().toLowerCase().email().max(254),
  name: z.string().trim().min(1).max(120),
  role: ROLE,
});
const roleBody = z.object({ role: ROLE });
const POOLING = z.enum(["off", "consume", "contribute"]);
const CAPTCHA_PROVIDER = z.enum(["none", "turnstile", "hcaptcha", "recaptcha_v2", "recaptcha_v3"]);
const captchaBody = z
  .object({
    provider: CAPTCHA_PROVIDER,
    siteKey: z.string().trim().min(1).max(200).nullable().optional(),
    secret: z.string().min(1).max(500).optional(),
    minScore: z.number().min(0).max(1).optional(),
    useForInteractive: z.boolean().optional(),
  })
  .strict();
const orgPatchBody = z
  .object({ pooling: POOLING.optional(), captcha: captchaBody.optional() })
  .strict()
  .refine((b) => b.pooling !== undefined || b.captcha !== undefined, { message: "pooling or captcha is required" });

/** HKDF key of the org CAPTCHA secrets (architecture 18.2); null when the installation has no AB_CAPTCHA_KEY. */
const captchaKey = (secret: string | undefined): Buffer | null => (secret ? deriveKey(secret, "captcha-secret-v1") : null);

/** The org CAPTCHA setting as the API shows it: the secret is never included. */
function captchaDto(o: OrgRow) {
  return {
    provider: o.captchaProvider,
    siteKey: o.captchaSiteKey,
    secretSet: o.captchaSecretEnc !== null,
    minScore: o.captchaMinScore,
    useForInteractive: o.captchaUseForInteractive,
  };
}
const orgDto = (o: OrgRow) => ({ id: o.id, name: o.name, pooling: o.pooling, captcha: captchaDto(o) });
const acceptBody = z.object({
  token: z.string().min(20).max(200),
  password: z.string().min(10).max(256),
  name: z.string().trim().min(1).max(120),
});

/**
 * Who may grant/change/remove a role: owners manage everyone; admins only manage `member` and `viewer`
 * (they cannot create, demote, promote or remove admins/owners).
 */
export function canManage(actor: Role, target: Role): boolean {
  if (actor === "owner") return true;
  if (actor === "admin") return target === "member" || target === "viewer";
  return false;
}

interface MemberDto {
  userId: string;
  email: string;
  name: string;
  role: Role;
  status: "active" | "invited";
  createdAt: string;
}

export default async function orgModule(app: FastifyInstance): Promise<void> {
  const { ctx } = app;
  const admin = { preHandler: [app.authenticate, app.requireRole("admin")] };
  const limit = (max: number) => ({
    rateLimit: {
      max,
      timeWindow: "1 minute",
      keyGenerator: (req: { ip: string }) => hashIp(app.config.AB_IP_HASH_KEY, req.ip),
    },
  });
  const inviteBase = (): string => [...allowedOrigins(app.config)][0] ?? app.config.AB_API_URL;

  async function memberDto(orgId: string, userId: string): Promise<MemberDto | null> {
    const [m] = await ctx.db
      .select({ u: users, role: memberships.role, at: memberships.createdAt })
      .from(memberships)
      .innerJoin(users, eq(users.id, memberships.userId))
      .where(and(eq(memberships.orgId, orgId), eq(memberships.userId, userId)))
      .limit(1);
    if (m) {
      return { userId, email: m.u.email, name: m.u.name, role: m.role, status: "active", createdAt: m.at.toISOString() };
    }
    const [i] = await ctx.db
      .select({ u: users, inv: orgInvites })
      .from(orgInvites)
      .innerJoin(users, eq(users.id, orgInvites.userId))
      .where(and(eq(orgInvites.orgId, orgId), eq(orgInvites.userId, userId), isNull(orgInvites.usedAt)))
      .limit(1);
    if (!i) return null;
    return { userId, email: i.u.email, name: i.u.name, role: i.inv.role, status: "invited", createdAt: i.inv.createdAt.toISOString() };
  }

  /** The caller's organisation (any member). */
  app.get("/org", { preHandler: [app.authenticate] }, async (req) => {
    const [org] = await ctx.db.select().from(orgs).where(eq(orgs.id, req.auth.orgId)).limit(1);
    if (!org) throw notFound();
    return orgDto(org);
  });

  /**
   * Change the organisation's cross-site pooling mode and/or external CAPTCHA provider (owner/admin, audit-logged). The new
   * values are published to the edge's org config (`ab:orgcfg:pool:{orgId}`, `ab:orgcfg:captcha:{orgId}`) after the transaction
   * commits. The CAPTCHA secret is write-only: stored encrypted, never returned, never audited.
   */
  app.patch("/org", admin, async (req) => {
    const body = orgPatchBody.parse(req.body);
    const orgId = req.auth.orgId;
    const ckey = captchaKey(ctx.config.AB_CAPTCHA_KEY);
    if (body.captcha && body.captcha.provider !== "none" && !ckey) {
      throw conflict("Set AB_CAPTCHA_KEY on the API and the edge before configuring a CAPTCHA provider", "captcha_key_missing");
    }
    const { org, captchaChanged } = await ctx.db.transaction(async (tx) => {
      const [before] = await tx.select().from(orgs).where(eq(orgs.id, orgId)).for("update").limit(1);
      if (!before) throw notFound();
      const set: Partial<typeof orgs.$inferInsert> = {};
      if (body.pooling !== undefined) set.pooling = body.pooling;
      let secretChanged = false;
      const c = body.captcha;
      if (c) {
        if (c.provider === "none") {
          Object.assign(set, {
            captchaProvider: "none",
            captchaSiteKey: null,
            captchaSecretEnc: null,
            captchaMinScore: c.minScore ?? before.captchaMinScore,
            captchaUseForInteractive: c.useForInteractive ?? before.captchaUseForInteractive,
          });
          secretChanged = before.captchaSecretEnc !== null;
        } else {
          // Keys belong to one provider: a provider change keeping the old ciphertext would make every siteverify answer
          // `invalid-input-secret`, i.e. fail-open ALLOW for every visitor (§18.2). A change therefore needs both keys anew.
          const providerChanged = c.provider !== before.captchaProvider;
          if (providerChanged && c.siteKey === undefined) {
            throw badRequest("A new site key is required when the provider changes", "captcha_site_key_required");
          }
          if (providerChanged && c.secret === undefined) {
            throw badRequest("A new secret key is required when the provider changes", "captcha_secret_required");
          }
          const siteKey = c.siteKey === undefined ? before.captchaSiteKey : c.siteKey;
          if (!siteKey) throw badRequest("A site key is required for this provider", "captcha_site_key_required");
          let secretEnc = before.captchaSecretEnc;
          if (c.secret !== undefined) {
            secretEnc = encryptSecret(ckey as Buffer, c.secret);
            secretChanged = true;
          }
          if (!secretEnc) throw badRequest("A secret key is required for this provider", "captcha_secret_required");
          Object.assign(set, {
            captchaProvider: c.provider,
            captchaSiteKey: siteKey,
            captchaSecretEnc: secretEnc,
            captchaMinScore: c.minScore ?? before.captchaMinScore,
            captchaUseForInteractive: c.useForInteractive ?? before.captchaUseForInteractive,
          });
        }
      }
      const [after] = await tx.update(orgs).set(set).where(eq(orgs.id, orgId)).returning();
      if (!after) throw notFound();
      if (before.pooling !== after.pooling) {
        await writeAudit(tx, {
          orgId,
          actorId: req.auth.userId,
          action: "org.pooling_change",
          entityType: "org",
          entityId: orgId,
          diff: { before: { pooling: before.pooling }, after: { pooling: after.pooling } },
        });
      }
      const view = (o: OrgRow) => ({
        provider: o.captchaProvider,
        siteKey: o.captchaSiteKey,
        minScore: o.captchaMinScore,
        useForInteractive: o.captchaUseForInteractive,
      });
      const captchaDiffers = JSON.stringify(view(before)) !== JSON.stringify(view(after));
      if (captchaDiffers || secretChanged) {
        // The diff never contains the secret or its ciphertext: only whether one is stored and whether it was replaced.
        await writeAudit(tx, {
          orgId,
          actorId: req.auth.userId,
          action: "org.captcha_change",
          entityType: "org",
          entityId: orgId,
          diff: {
            before: { ...view(before), secretSet: before.captchaSecretEnc !== null },
            after: { ...view(after), secretSet: after.captchaSecretEnc !== null, secretChanged },
          },
        });
      }
      return { org: after, captchaChanged: captchaDiffers || secretChanged };
    });
    if (body.pooling !== undefined) await publishOrgPooling(ctx, orgId, org.pooling);
    if (captchaChanged) await publishOrgCaptcha(ctx, org);
    return orgDto(org);
  });

  app.get("/org/members", admin, async (req) => {
    const q = pageQuery.parse(req.query);
    const cursor = decodeCursor(q.cursor);
    const orgId = req.auth.orgId;
    const active = await ctx.db
      .select({ u: users, role: memberships.role, at: memberships.createdAt })
      .from(memberships)
      .innerJoin(users, eq(users.id, memberships.userId))
      .where(and(eq(memberships.orgId, orgId), cursor ? gt(memberships.userId, cursor) : undefined))
      .orderBy(asc(memberships.userId))
      .limit(q.limit + 1);
    const pending = await ctx.db
      .select({ u: users, inv: orgInvites })
      .from(orgInvites)
      .innerJoin(users, eq(users.id, orgInvites.userId))
      .where(and(eq(orgInvites.orgId, orgId), isNull(orgInvites.usedAt), cursor ? gt(orgInvites.userId, cursor) : undefined))
      .orderBy(asc(orgInvites.userId))
      .limit(q.limit + 1);
    const all: MemberDto[] = [
      ...active.map((m) => ({
        userId: m.u.id,
        email: m.u.email,
        name: m.u.name,
        role: m.role,
        status: "active" as const,
        createdAt: m.at.toISOString(),
      })),
      ...pending.map((p) => ({
        userId: p.u.id,
        email: p.u.email,
        name: p.u.name,
        role: p.inv.role,
        status: "invited" as const,
        createdAt: p.inv.createdAt.toISOString(),
      })),
    ].sort((a, b) => (a.userId < b.userId ? -1 : 1));
    const more = all.length > q.limit;
    const items = all.slice(0, q.limit);
    const last = items[items.length - 1];
    return { items, nextCursor: more && last ? encodeCursor(last.userId) : null };
  });

  app.post("/org/members", { ...admin, config: limit(20) }, async (req, reply) => {
    const body = inviteBody.parse(req.body);
    if (!canManage(req.auth.role, body.role)) {
      throw forbidden("Your role cannot invite members with that role");
    }
    const token = randomBytes(32).toString("base64url");
    const tokenHash = sha256Hex(token);
    const expiresAt = new Date(Date.now() + INVITE_TTL_MS);
    const orgId = req.auth.orgId;
    let userId: string;
    try {
      userId = await ctx.db.transaction(async (tx) => {
        const [existing] = await tx.select().from(users).where(eq(users.email, body.email)).limit(1);
        let uid: string;
        if (existing) {
          if (existing.passwordHash !== PENDING_HASH) {
            throw conflict("That e-mail already has an account", "already_registered");
          }
          uid = existing.id;
          await tx.update(users).set({ name: body.name }).where(eq(users.id, uid));
        } else {
          uid = uuidv7();
          await tx.insert(users).values({ id: uid, email: body.email, name: body.name, passwordHash: PENDING_HASH });
        }
        await tx
          .insert(orgInvites)
          .values({ id: uuidv7(), orgId, userId: uid, role: body.role, tokenHash, expiresAt, createdBy: req.auth.userId })
          .onConflictDoUpdate({
            target: [orgInvites.orgId, orgInvites.userId],
            set: { role: body.role, tokenHash, expiresAt, usedAt: null, createdBy: req.auth.userId, createdAt: new Date() },
          });
        await writeAudit(tx, {
          orgId,
          actorId: req.auth.userId,
          action: "member.invite",
          entityType: "user",
          entityId: uid,
          diff: { email: body.email, role: body.role },
        });
        return uid;
      });
    } catch (err) {
      if (isUniqueViolation(err)) throw conflict("That e-mail already has an account", "already_registered");
      throw err;
    }
    const member = await memberDto(orgId, userId);
    if (!member) throw new Error("invite vanished");
    return reply
      .code(201)
      .send({ member, inviteUrl: `${inviteBase()}/accept-invite?token=${encodeURIComponent(token)}` });
  });

  app.post("/auth/accept-invite", { config: limit(10) }, async (req, reply) => {
    const body = acceptBody.parse(req.body);
    const [inv] = await ctx.db
      .select()
      .from(orgInvites)
      .where(eq(orgInvites.tokenHash, sha256Hex(body.token)))
      .limit(1);
    if (!inv) throw notFound("Invite not found");
    if (inv.usedAt) throw conflict("Invite already used", "invite_used");
    if (inv.expiresAt.getTime() <= Date.now()) throw forbidden("Invite expired", "invite_expired");
    await assertNotBreached(ctx.config, body.password, req.log);
    const passwordHash = await hashPassword(body.password);
    const user = await ctx.db.transaction(async (tx) => {
      // Atomic single use: only one concurrent request can flip used_at.
      const claimed = await tx
        .update(orgInvites)
        .set({ usedAt: new Date() })
        .where(and(eq(orgInvites.id, inv.id), isNull(orgInvites.usedAt), gt(orgInvites.expiresAt, new Date())))
        .returning({ id: orgInvites.id });
      if (claimed.length !== 1) throw conflict("Invite already used", "invite_used");
      const [u] = await tx
        .update(users)
        .set({ passwordHash, name: body.name })
        .where(and(eq(users.id, inv.userId), eq(users.passwordHash, PENDING_HASH)))
        .returning();
      if (!u) throw conflict("Account already activated", "invite_used");
      await tx.insert(memberships).values({ userId: u.id, orgId: inv.orgId, role: inv.role });
      await writeAudit(tx, {
        orgId: inv.orgId,
        actorId: u.id,
        action: "member.accept_invite",
        entityType: "user",
        entityId: u.id,
        diff: { role: inv.role },
      });
      return u;
    });
    const [org] = await ctx.db.select().from(orgs).where(eq(orgs.id, inv.orgId)).limit(1);
    if (!org) throw notFound();
    await startSession(ctx, reply, { userId: user.id, orgId: org.id, role: inv.role });
    return reply.send(meDto(user, org, inv.role));
  });

  app.patch<{ Params: { userId: string } }>("/org/members/:userId", admin, async (req) => {
    const { userId } = req.params;
    if (!isUuid(userId)) throw notFound();
    const { role } = roleBody.parse(req.body);
    const orgId = req.auth.orgId;
    await ctx.db.transaction(async (tx) => {
      // Lock the org's owner rows so the "at least one owner" check is race-free.
      const owners = await tx
        .select({ userId: memberships.userId })
        .from(memberships)
        .where(and(eq(memberships.orgId, orgId), eq(memberships.role, "owner")))
        .for("update");
      const [m] = await tx
        .select()
        .from(memberships)
        .where(and(eq(memberships.orgId, orgId), eq(memberships.userId, userId)))
        .limit(1);
      let before: Role;
      if (m) {
        before = m.role;
      } else {
        const [inv] = await tx
          .select()
          .from(orgInvites)
          .where(and(eq(orgInvites.orgId, orgId), eq(orgInvites.userId, userId), isNull(orgInvites.usedAt)))
          .limit(1);
        if (!inv) throw notFound();
        before = inv.role;
      }
      if (!canManage(req.auth.role, before) || !canManage(req.auth.role, role)) {
        throw forbidden("Your role cannot make this change");
      }
      if (before === "owner" && role !== "owner" && owners.length <= 1) {
        throw conflict("An organisation must keep at least one owner", "last_owner");
      }
      if (m) {
        await tx
          .update(memberships)
          .set({ role })
          .where(and(eq(memberships.orgId, orgId), eq(memberships.userId, userId)));
      } else {
        await tx
          .update(orgInvites)
          .set({ role })
          .where(and(eq(orgInvites.orgId, orgId), eq(orgInvites.userId, userId), isNull(orgInvites.usedAt)));
      }
      await writeAudit(tx, {
        orgId,
        actorId: req.auth.userId,
        action: "member.role_change",
        entityType: "user",
        entityId: userId,
        diff: { before: { role: before }, after: { role } },
      });
    });
    const dto = await memberDto(orgId, userId);
    if (!dto) throw notFound();
    return dto;
  });

  app.delete<{ Params: { userId: string } }>("/org/members/:userId", { preHandler: [app.authenticate] }, async (req, reply) => {
    const { userId } = req.params;
    if (!isUuid(userId)) throw notFound();
    const orgId = req.auth.orgId;
    const self = userId === req.auth.userId;
    if (!self && req.auth.role !== "owner" && req.auth.role !== "admin") throw forbidden("Insufficient role");
    await ctx.db.transaction(async (tx) => {
      const owners = await tx
        .select({ userId: memberships.userId })
        .from(memberships)
        .where(and(eq(memberships.orgId, orgId), eq(memberships.role, "owner")))
        .for("update");
      const [m] = await tx
        .select()
        .from(memberships)
        .where(and(eq(memberships.orgId, orgId), eq(memberships.userId, userId)))
        .limit(1);
      let before: Role;
      if (m) {
        before = m.role;
      } else {
        const [inv] = await tx
          .select()
          .from(orgInvites)
          .where(and(eq(orgInvites.orgId, orgId), eq(orgInvites.userId, userId), isNull(orgInvites.usedAt)))
          .limit(1);
        if (!inv) throw notFound();
        before = inv.role;
      }
      // Leaving the org yourself is always allowed (subject to the last-owner rule); removing others needs authority.
      if (!self && !canManage(req.auth.role, before)) throw forbidden("Your role cannot remove this member");
      if (before === "owner" && m && owners.length <= 1) {
        throw conflict("An organisation must keep at least one owner", "last_owner");
      }
      if (m) {
        await tx.delete(memberships).where(and(eq(memberships.orgId, orgId), eq(memberships.userId, userId)));
        // Keys created by the removed user also stop working via resolveApiKey (membership check); revoke them explicitly.
        await tx
          .update(apiKeys)
          .set({ revokedAt: new Date() })
          .where(and(eq(apiKeys.orgId, orgId), eq(apiKeys.createdBy, userId), isNull(apiKeys.revokedAt)));
      } else {
        await tx.delete(orgInvites).where(and(eq(orgInvites.orgId, orgId), eq(orgInvites.userId, userId)));
        const rest = await tx.select({ id: orgInvites.id }).from(orgInvites).where(eq(orgInvites.userId, userId)).limit(1);
        if (rest.length === 0) {
          await tx.delete(users).where(and(eq(users.id, userId), eq(users.passwordHash, PENDING_HASH)));
        }
      }
      await writeAudit(tx, {
        orgId,
        actorId: req.auth.userId,
        action: m ? "member.remove" : "member.revoke_invite",
        entityType: "user",
        entityId: userId,
        diff: { role: before },
      });
    });
    return reply.code(204).send();
  });
}
