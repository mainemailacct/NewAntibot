import { eq } from "drizzle-orm";
import { pathToFileURL } from "node:url";
import { memberships, orgs, users, whitelistEntries, links } from "../src/db/schema.js";
import type { Actor, Ctx } from "../src/lib/ctx.js";
import { applyPlatformAdmins } from "../src/lib/platform.js";
import { hashPassword } from "../src/lib/password.js";
import { publishWhitelist, resyncAll } from "../src/lib/publish/index.js";
import { normalizeCidr } from "../src/lib/cidr.js";
import { uuidv7 } from "../src/lib/uuid.js";
import { createLink } from "../src/modules/links/service.js";
import type { LinkCreateInput } from "../src/modules/links/schemas.js";
import { scriptCtx } from "./_ctx.js";

export const SEED_EMAIL = "demo@antibot.local";
export const SEED_ADMIN_EMAIL = "admin@antibot.local";

/** Create (if missing) the platform admin `admin@antibot.local` with its own org, and apply AB_PLATFORM_ADMIN_EMAILS. */
export async function seedPlatformAdmin(ctx: Ctx, password: string): Promise<void> {
  const { db } = ctx;
  const [existing] = await db.select().from(users).where(eq(users.email, SEED_ADMIN_EMAIL)).limit(1);
  if (!existing) {
    const userId = uuidv7();
    const orgId = uuidv7();
    const passwordHash = await hashPassword(password);
    await db.transaction(async (tx) => {
      await tx
        .insert(users)
        .values({ id: userId, email: SEED_ADMIN_EMAIL, name: "Platform Admin", passwordHash, platformRole: "admin" });
      await tx.insert(orgs).values({ id: orgId, name: "Platform" });
      await tx.insert(memberships).values({ userId, orgId, role: "owner" });
    });
  }
  await applyPlatformAdmins(ctx, [SEED_ADMIN_EMAIL]);
}

const SEED_LINKS: LinkCreateInput[] = [
  {
    slug: "demo-strict",
    title: "Demo - strict",
    destinationUrl: "https://example.com/strict",
    tags: ["demo"],
    protection: { mode: "strict", challengeType: "invisible", botAction: "decoy" },
  },
  {
    slug: "demo-balanced",
    title: "Demo - balanced",
    destinationUrl: "https://example.com/balanced",
    tags: ["demo"],
    protection: { mode: "balanced", challengeType: "invisible", botAction: "decoy" },
  },
  {
    slug: "demo-permissive",
    title: "Demo - permissive",
    destinationUrl: "https://example.com/permissive",
    tags: ["demo"],
    protection: { mode: "permissive", challengeType: "none", botAction: "decoy" },
  },
  {
    slug: "demo-targeted",
    title: "Demo - device targeting",
    destinationUrl: "https://example.com/desktop",
    tags: ["demo", "targeting"],
    protection: { mode: "balanced", challengeType: "invisible", botAction: "decoy" },
    targeting: [
      {
        id: "ios",
        priority: 20,
        match: { devices: ["mobile", "tablet"], os: ["ios"] },
        destinationUrl: "https://apps.apple.com/app/id284882215",
      },
      {
        id: "android",
        priority: 10,
        match: { devices: ["mobile", "tablet"], os: ["android"] },
        destinationUrl: "https://play.google.com/store/apps/details?id=com.facebook.katana",
      },
    ],
  },
];

/** Create the demo org/user, 4 links and a whitelist entry if missing. Safe to run repeatedly. */
export async function runSeed(ctx: Ctx, password: string): Promise<{ orgId: string; created: number }> {
  const { db } = ctx;
  await seedPlatformAdmin(ctx, password);
  let [user] = await db.select().from(users).where(eq(users.email, SEED_EMAIL)).limit(1);
  let orgId: string;
  if (!user) {
    const userId = uuidv7();
    orgId = uuidv7();
    const passwordHash = await hashPassword(password);
    await db.transaction(async (tx) => {
      await tx.insert(users).values({ id: userId, email: SEED_EMAIL, name: "Demo User", passwordHash });
      await tx.insert(orgs).values({ id: orgId, name: "Demo Org" });
      await tx.insert(memberships).values({ userId, orgId, role: "owner" });
    });
    [user] = await db.select().from(users).where(eq(users.id, userId)).limit(1);
  } else {
    const [m] = await db.select().from(memberships).where(eq(memberships.userId, user.id)).limit(1);
    if (!m) throw new Error("seed user has no membership");
    orgId = m.orgId;
  }
  if (!user) throw new Error("seed user missing");
  const actor: Actor = { userId: user.id, orgId, role: "owner" };

  let created = 0;
  for (const l of SEED_LINKS) {
    const [exists] = await db.select({ id: links.id }).from(links).where(eq(links.slug, l.slug ?? "")).limit(1);
    if (exists) continue;
    await createLink(ctx, actor, l);
    created++;
  }
  const cidr = normalizeCidr("198.51.100.7");
  const [wl] = await db.select({ id: whitelistEntries.id }).from(whitelistEntries).where(eq(whitelistEntries.cidr, cidr)).limit(1);
  if (!wl) {
    await db.insert(whitelistEntries).values({ id: uuidv7(), orgId, cidr, note: "Demo office", createdBy: user.id });
    await publishWhitelist(ctx, orgId);
  }
  await resyncAll(ctx);
  return { orgId, created };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const { ctx, close } = scriptCtx();
  try {
    const password = ctx.config.AB_SEED_PASSWORD;
    if (!password) throw new Error("AB_SEED_PASSWORD must be set to seed the demo user");
    const r = await runSeed(ctx, password);
    console.log(`seeded demo org ${r.orgId}: ${r.created} new links (login ${SEED_EMAIL})`);
  } finally {
    await close();
  }
}
