import { inArray } from "drizzle-orm";
import { platformAdminEmails } from "../config.js";
import { users } from "../db/schema.js";
import type { Ctx } from "./ctx.js";

/**
 * Grant `platform_role = 'admin'` to users whose e-mail is in AB_PLATFORM_ADMIN_EMAILS (startup + seed).
 * Grant-only: removing an e-mail from the list does not revoke an existing grant (clear `users.platform_role` in SQL).
 * Returns the number of users updated.
 */
export async function applyPlatformAdmins(ctx: Ctx, extraEmails: string[] = []): Promise<number> {
  const emails = [...new Set([...platformAdminEmails(ctx.config), ...extraEmails.map((e) => e.toLowerCase())])];
  if (emails.length === 0) return 0;
  const rows = await ctx.db
    .update(users)
    .set({ platformRole: "admin" })
    .where(inArray(users.email, emails))
    .returning({ id: users.id });
  return rows.length;
}
