import { hashIp } from "@antibot/contracts";
import { eq } from "drizzle-orm";
import type { FastifyInstance } from "fastify";
import QRCode from "qrcode";
import { z } from "zod";
import { totpRecoveryCodes, users } from "../../db/schema.js";
import { writeAudit } from "../../lib/audit.js";
import { badRequest, conflict, unauthorized } from "../../lib/errors.js";
import { meDto, startSession } from "../../lib/login.js";
import { generateTotpSecret, otpauthUrl } from "../../lib/totp.js";
import { orgs } from "../../db/schema.js";
import {
  checkSecondFactor,
  consumeLoginTicket,
  encryptTotpSecret,
  peekLoginTicket,
  replaceRecoveryCodes,
} from "./service.js";

const codeBody = z.object({ code: z.string().regex(/^[0-9]{6}$/) });
const disableBody = z
  .object({
    code: z.string().regex(/^[0-9]{6}$/).optional(),
    recoveryCode: z.string().min(8).max(40).optional(),
  })
  .refine((b) => (b.code === undefined) !== (b.recoveryCode === undefined), "Provide exactly one of code or recoveryCode");
const loginBody = z
  .object({
    loginTicket: z.string().min(1).max(200),
    code: z.string().regex(/^[0-9]{6}$/).optional(),
    recoveryCode: z.string().min(8).max(40).optional(),
  })
  .refine((b) => (b.code === undefined) !== (b.recoveryCode === undefined), "Provide exactly one of code or recoveryCode");

export default async function totpModule(app: FastifyInstance): Promise<void> {
  const { ctx } = app;
  const limit = (max: number) => ({
    rateLimit: {
      max,
      timeWindow: "1 minute",
      keyGenerator: (req: { ip: string }) => hashIp(app.config.AB_IP_HASH_KEY, req.ip),
    },
  });
  const loadUser = async (id: string) => {
    const [u] = await ctx.db.select().from(users).where(eq(users.id, id)).limit(1);
    if (!u) throw unauthorized();
    return u;
  };

  app.post("/auth/totp/setup", { config: limit(10), preHandler: app.authenticate }, async (req) => {
    const u = await loadUser(req.auth.userId);
    if (u.totpEnabledAt) throw conflict("TOTP is already enabled", "totp_already_enabled");
    const secret = generateTotpSecret();
    await ctx.db.update(users).set({ totpSecretEnc: encryptTotpSecret(ctx, secret), totpLastStep: null }).where(eq(users.id, u.id));
    const url = otpauthUrl(secret, u.email);
    const qrSvg = await QRCode.toString(url, { type: "svg", errorCorrectionLevel: "M", margin: 2 });
    return { secret, otpauthUrl: url, qrSvg };
  });

  app.post("/auth/totp/enable", { config: limit(10), preHandler: app.authenticate }, async (req) => {
    const { code } = codeBody.parse(req.body);
    const u = await loadUser(req.auth.userId);
    if (u.totpEnabledAt) throw conflict("TOTP is already enabled", "totp_already_enabled");
    if (!u.totpSecretEnc) throw conflict("Call /auth/totp/setup first", "totp_not_set_up");
    if (!(await checkSecondFactor(ctx, u, { code }))) throw badRequest("Invalid code", "invalid_code");
    const recoveryCodes = await ctx.db.transaction(async (tx) => {
      await tx.update(users).set({ totpEnabledAt: new Date() }).where(eq(users.id, u.id));
      const codes = await replaceRecoveryCodes(ctx, tx, u.id);
      await writeAudit(tx, {
        orgId: req.auth.orgId,
        actorId: u.id,
        action: "totp.enable",
        entityType: "user",
        entityId: u.id,
      });
      return codes;
    });
    return { recoveryCodes };
  });

  app.post("/auth/totp/disable", { config: limit(10), preHandler: app.authenticate }, async (req, reply) => {
    const body = disableBody.parse(req.body);
    const u = await loadUser(req.auth.userId);
    if (!u.totpEnabledAt) throw badRequest("TOTP is not enabled", "totp_not_enabled");
    if (!(await checkSecondFactor(ctx, u, body))) throw badRequest("Invalid code", "invalid_code");
    await ctx.db.transaction(async (tx) => {
      await tx
        .update(users)
        .set({ totpEnabledAt: null, totpSecretEnc: null, totpLastStep: null })
        .where(eq(users.id, u.id));
      await tx.delete(totpRecoveryCodes).where(eq(totpRecoveryCodes.userId, u.id));
      await writeAudit(tx, {
        orgId: req.auth.orgId,
        actorId: u.id,
        action: "totp.disable",
        entityType: "user",
        entityId: u.id,
        diff: { via: body.code ? "code" : "recovery_code" },
      });
    });
    return reply.code(204).send();
  });

  app.post("/auth/login/totp", { config: limit(10) }, async (req, reply) => {
    const body = loginBody.parse(req.body);
    const t = await peekLoginTicket(ctx, body.loginTicket);
    if (!t) throw unauthorized("Invalid or expired login ticket");
    const u = await loadUser(t.userId);
    if (!u.totpEnabledAt) throw unauthorized("Invalid or expired login ticket");
    if (!(await checkSecondFactor(ctx, u, body))) {
      await writeAudit(ctx.db, { orgId: t.orgId, actorId: u.id, action: "auth.login_totp_failed", entityType: "user", entityId: u.id });
      throw unauthorized("Invalid code");
    }
    if (!(await consumeLoginTicket(ctx, body.loginTicket))) throw unauthorized("Invalid or expired login ticket");
    const [org] = await ctx.db.select().from(orgs).where(eq(orgs.id, t.orgId)).limit(1);
    if (!org) throw unauthorized();
    await startSession(ctx, reply, t);
    await writeAudit(ctx.db, {
      orgId: t.orgId,
      actorId: u.id,
      action: body.recoveryCode ? "auth.login_recovery_code" : "auth.login",
      entityType: "user",
      entityId: u.id,
      diff: { totp: true },
    });
    return reply.send(meDto(u, org, t.role));
  });
}
