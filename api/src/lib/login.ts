import { eq } from "drizzle-orm";
import type { FastifyReply } from "fastify";
import type { Ctx } from "./ctx.js";
import { memberships, orgs, type UserRow } from "../db/schema.js";
import { SESSION_COOKIE, SESSION_TTL_SECONDS, createSession } from "./sessions.js";
import type { Role } from "../types/fastify.js";

/** Public user shape (no secrets). */
export const userDto = (u: { id: string; email: string; name: string; createdAt: Date }) => ({
  id: u.id,
  email: u.email,
  name: u.name,
  createdAt: u.createdAt.toISOString(),
});

/** `Me` response body. */
export const meDto = (u: UserRow, org: { id: string; name: string }, role: Role) => ({
  user: userDto(u),
  org: { id: org.id, name: org.name },
  role,
  platformRole: u.platformRole ?? null,
  totpEnabled: u.totpEnabledAt != null,
});

/** Create a Redis session and set the signed cookie. */
export async function startSession(
  ctx: Ctx,
  reply: FastifyReply,
  s: { userId: string; orgId: string; role: Role },
): Promise<void> {
  const id = await createSession(ctx.redis, s);
  reply.setCookie(SESSION_COOKIE, id, {
    path: "/",
    httpOnly: true,
    sameSite: "lax",
    secure: ctx.config.AB_ENV === "prod",
    maxAge: SESSION_TTL_SECONDS,
    signed: true,
  });
}

/** The user's first (oldest) membership, used as the login org. */
export async function primaryMembership(ctx: Ctx, userId: string) {
  const [m] = await ctx.db
    .select({ orgId: memberships.orgId, role: memberships.role, orgName: orgs.name })
    .from(memberships)
    .innerJoin(orgs, eq(orgs.id, memberships.orgId))
    .where(eq(memberships.userId, userId))
    .orderBy(memberships.createdAt)
    .limit(1);
  return m;
}
