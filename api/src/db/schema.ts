import { sql } from "drizzle-orm";
import {
  bigint,
  boolean,
  doublePrecision,
  index,
  integer,
  jsonb,
  pgTable,
  primaryKey,
  text,
  timestamp,
  uniqueIndex,
  uuid,
} from "drizzle-orm/pg-core";
import type { Protection, TargetingRule, GeoFence } from "../modules/links/schemas.js";

const ts = (name: string) => timestamp(name, { withTimezone: true, mode: "date" });

export const users = pgTable("users", {
  id: uuid("id").primaryKey(),
  email: text("email").notNull().unique(),
  name: text("name").notNull(),
  passwordHash: text("password_hash").notNull(),
  /** `admin` = platform administrator (abuse triage across orgs); granted via AB_PLATFORM_ADMIN_EMAILS. */
  platformRole: text("platform_role", { enum: ["admin"] }),
  /** AES-256-GCM encrypted base32 TOTP secret (`v1.<iv>.<tag>.<ct>`); set by /auth/totp/setup. */
  totpSecretEnc: text("totp_secret_enc"),
  /** Non-null once TOTP is enabled (a pending secret has this null). */
  totpEnabledAt: ts("totp_enabled_at"),
  /** Last accepted 30 s time step (replay protection). */
  totpLastStep: bigint("totp_last_step", { mode: "number" }),
  createdAt: ts("created_at").notNull().defaultNow(),
});

export const totpRecoveryCodes = pgTable(
  "totp_recovery_codes",
  {
    id: uuid("id").primaryKey(),
    userId: uuid("user_id")
      .notNull()
      .references(() => users.id, { onDelete: "cascade" }),
    /** HMAC-SHA256 hex of the normalised code. */
    codeHash: text("code_hash").notNull(),
    usedAt: ts("used_at"),
    createdAt: ts("created_at").notNull().defaultNow(),
  },
  (t) => [index("totp_recovery_user_idx").on(t.userId)],
);

export const apiKeys = pgTable(
  "api_keys",
  {
    id: uuid("id").primaryKey(),
    orgId: uuid("org_id")
      .notNull()
      .references(() => orgs.id, { onDelete: "cascade" }),
    createdBy: uuid("created_by")
      .notNull()
      .references(() => users.id, { onDelete: "cascade" }),
    name: text("name").notNull(),
    /** 8-character public prefix (lookup key). */
    prefix: text("prefix").notNull(),
    /** SHA-256 hex of the full key. */
    keyHash: text("key_hash").notNull(),
    scopes: text("scopes").array().notNull(),
    expiresAt: ts("expires_at"),
    lastUsedAt: ts("last_used_at"),
    revokedAt: ts("revoked_at"),
    createdAt: ts("created_at").notNull().defaultNow(),
  },
  (t) => [uniqueIndex("api_keys_prefix_uq").on(t.prefix), index("api_keys_org_id_idx").on(t.orgId, t.id)],
);

export const orgInvites = pgTable(
  "org_invites",
  {
    id: uuid("id").primaryKey(),
    orgId: uuid("org_id")
      .notNull()
      .references(() => orgs.id, { onDelete: "cascade" }),
    /** Pending user row (password_hash '!') that becomes the member on acceptance. */
    userId: uuid("user_id")
      .notNull()
      .references(() => users.id, { onDelete: "cascade" }),
    role: text("role", { enum: ["owner", "admin", "member", "viewer"] }).notNull(),
    /** SHA-256 hex of the invite token. */
    tokenHash: text("token_hash").notNull(),
    expiresAt: ts("expires_at").notNull(),
    usedAt: ts("used_at"),
    createdBy: uuid("created_by").notNull(),
    createdAt: ts("created_at").notNull().defaultNow(),
  },
  (t) => [
    uniqueIndex("org_invites_token_uq").on(t.tokenHash),
    uniqueIndex("org_invites_org_user_uq").on(t.orgId, t.userId),
  ],
);

export interface OrgSettings {
  defaultDecoyUrl?: string | null;
}

export const orgs = pgTable("orgs", {
  id: uuid("id").primaryKey(),
  name: text("name").notNull(),
  settings: jsonb("settings").$type<OrgSettings>().notNull().default({}),
  /** Cross-site telemetry pooling (architecture 17.3): off | consume | contribute. */
  pooling: text("pooling", { enum: ["off", "consume", "contribute"] }).notNull().default("consume"),
  /** External CAPTCHA provider (architecture 18.2). The secret is AES-256-GCM encrypted (AB_CAPTCHA_KEY) and never returned. */
  captchaProvider: text("captcha_provider", { enum: ["none", "turnstile", "hcaptcha", "recaptcha_v2", "recaptcha_v3"] }).notNull().default("none"),
  captchaSiteKey: text("captcha_site_key"),
  captchaSecretEnc: text("captcha_secret_enc"),
  captchaMinScore: doublePrecision("captcha_min_score").notNull().default(0.5),
  captchaUseForInteractive: boolean("captcha_use_for_interactive").notNull().default(true),
  createdAt: ts("created_at").notNull().defaultNow(),
});

export const memberships = pgTable(
  "memberships",
  {
    userId: uuid("user_id")
      .notNull()
      .references(() => users.id, { onDelete: "cascade" }),
    orgId: uuid("org_id")
      .notNull()
      .references(() => orgs.id, { onDelete: "cascade" }),
    role: text("role", { enum: ["owner", "admin", "member", "viewer"] }).notNull(),
    createdAt: ts("created_at").notNull().defaultNow(),
  },
  (t) => [primaryKey({ columns: [t.userId, t.orgId] }), index("memberships_org_idx").on(t.orgId)],
);

export const links = pgTable(
  "links",
  {
    id: uuid("id").primaryKey(),
    orgId: uuid("org_id")
      .notNull()
      .references(() => orgs.id, { onDelete: "cascade" }),
    host: text("host").notNull(),
    slug: text("slug").notNull(),
    destinationUrl: text("destination_url").notNull(),
    title: text("title").notNull().default(""),
    tags: text("tags").array().notNull().default(sql`'{}'::text[]`),
    status: text("status", { enum: ["active", "paused", "disabled", "disabled_abuse"] })
      .notNull()
      .default("active"),
    protection: jsonb("protection").$type<Protection>().notNull(),
    targeting: jsonb("targeting").$type<TargetingRule[]>().notNull().default([]),
    geoFence: jsonb("geo_fence").$type<GeoFence | null>(),
    expiresAt: ts("expires_at"),
    clickCap: integer("click_cap"),
    paramMode: text("param_mode", { enum: ["destination_wins", "incoming_wins", "drop_incoming"] })
      .notNull()
      .default("destination_wins"),
    appendParams: jsonb("append_params").$type<Record<string, string> | null>(),
    fallbackUrl: text("fallback_url"),
    createdBy: uuid("created_by").references(() => users.id, { onDelete: "set null" }),
    createdAt: ts("created_at").notNull().defaultNow(),
    updatedAt: ts("updated_at").notNull().defaultNow(),
  },
  (t) => [
    uniqueIndex("links_host_slug_uq").on(t.host, t.slug),
    index("links_org_id_idx").on(t.orgId, t.id),
    index("links_org_status_idx").on(t.orgId, t.status),
    index("links_tags_gin").using("gin", t.tags),
  ],
);

export const domains = pgTable(
  "domains",
  {
    id: uuid("id").primaryKey(),
    orgId: uuid("org_id")
      .notNull()
      .references(() => orgs.id, { onDelete: "cascade" }),
    host: text("host").notNull().unique(),
    status: text("status", { enum: ["pending", "verified", "failed"] })
      .notNull()
      .default("pending"),
    verifyToken: text("verify_token").notNull(),
    defaultDecoyUrl: text("default_decoy_url"),
    createdAt: ts("created_at").notNull().defaultNow(),
    verifiedAt: ts("verified_at"),
  },
  (t) => [index("domains_org_id_idx").on(t.orgId, t.id)],
);

export const whitelistEntries = pgTable(
  "whitelist_entries",
  {
    id: uuid("id").primaryKey(),
    orgId: uuid("org_id")
      .notNull()
      .references(() => orgs.id, { onDelete: "cascade" }),
    cidr: text("cidr").notNull(),
    note: text("note"),
    createdBy: uuid("created_by").notNull(),
    createdAt: ts("created_at").notNull().defaultNow(),
  },
  (t) => [
    uniqueIndex("whitelist_org_cidr_uq").on(t.orgId, t.cidr),
    index("whitelist_org_id_idx").on(t.orgId, t.id),
  ],
);

export const abuseReports = pgTable(
  "abuse_reports",
  {
    id: uuid("id").primaryKey(),
    url: text("url").notNull(),
    reason: text("reason").notNull(),
    details: text("details"),
    status: text("status", { enum: ["open", "actioned", "dismissed"] })
      .notNull()
      .default("open"),
    linkId: uuid("link_id").references(() => links.id, { onDelete: "set null" }),
    orgId: uuid("org_id").references(() => orgs.id, { onDelete: "cascade" }),
    reporterHash: text("reporter_hash"),
    createdAt: ts("created_at").notNull().defaultNow(),
    updatedAt: ts("updated_at").notNull().defaultNow(),
  },
  (t) => [index("abuse_org_id_idx").on(t.orgId, t.id), index("abuse_status_idx").on(t.status)],
);

export const auditLog = pgTable(
  "audit_log",
  {
    id: uuid("id").primaryKey(),
    orgId: uuid("org_id").notNull(),
    actorId: uuid("actor_id").notNull(),
    action: text("action").notNull(),
    entityType: text("entity_type").notNull(),
    entityId: text("entity_id").notNull(),
    diff: jsonb("diff").$type<Record<string, unknown> | null>(),
    createdAt: ts("created_at").notNull().defaultNow(),
  },
  (t) => [index("audit_org_id_idx").on(t.orgId, t.id)],
);

export type UserRow = typeof users.$inferSelect;
export type OrgRow = typeof orgs.$inferSelect;
export type ApiKeyRow = typeof apiKeys.$inferSelect;
export type OrgInviteRow = typeof orgInvites.$inferSelect;
export type LinkRow = typeof links.$inferSelect;
export type DomainRow = typeof domains.$inferSelect;
export type WhitelistRow = typeof whitelistEntries.$inferSelect;
export type AbuseReportRow = typeof abuseReports.$inferSelect;
export type AuditRow = typeof auditLog.$inferSelect;

/** Alert notification channel (architecture 16.6). `secretEnc` = AES-256-GCM (`v1.<iv>.<tag>.<ct>`) of the webhook signing secret or the Telegram bot token. */
export const alertChannels = pgTable(
  "alert_channels",
  {
    id: uuid("id").primaryKey(),
    orgId: uuid("org_id").notNull().references(() => orgs.id, { onDelete: "cascade" }),
    type: text("type", { enum: ["webhook", "telegram"] }).notNull(),
    name: text("name").notNull(),
    enabled: boolean("enabled").notNull().default(true),
    url: text("url"),
    chatId: text("chat_id"),
    secretEnc: text("secret_enc"),
    createdAt: ts("created_at").notNull().defaultNow(),
    updatedAt: ts("updated_at").notNull().defaultNow(),
  },
  (t) => [index("alert_channels_org_idx").on(t.orgId, t.id)],
);

/** Alert rule: type + threshold JSON + window + cooldown + channels. `lastFiredAt` is claimed atomically by the evaluator. */
export const alertRules = pgTable(
  "alert_rules",
  {
    id: uuid("id").primaryKey(),
    orgId: uuid("org_id").notNull().references(() => orgs.id, { onDelete: "cascade" }),
    name: text("name").notNull(),
    type: text("type").notNull(),
    threshold: jsonb("threshold").$type<Record<string, unknown>>().notNull().default({}),
    windowSeconds: integer("window_seconds").notNull(),
    cooldownSeconds: integer("cooldown_seconds").notNull(),
    enabled: boolean("enabled").notNull().default(true),
    channelIds: jsonb("channel_ids").$type<string[]>().notNull().default([]),
    linkId: text("link_id"),
    lastFiredAt: ts("last_fired_at"),
    createdAt: ts("created_at").notNull().defaultNow(),
    updatedAt: ts("updated_at").notNull().defaultNow(),
  },
  (t) => [index("alert_rules_org_idx").on(t.orgId, t.id)],
);

/** A fired alert (no IPs, user agents or PII in `summary` / `payload`). */
export const alertEvents = pgTable(
  "alert_events",
  {
    id: uuid("id").primaryKey(),
    orgId: uuid("org_id").notNull().references(() => orgs.id, { onDelete: "cascade" }),
    ruleId: uuid("rule_id").notNull(),
    ruleType: text("rule_type").notNull(),
    ts: ts("ts").notNull().defaultNow(),
    summary: text("summary").notNull(),
    payload: jsonb("payload").$type<Record<string, unknown>>().notNull().default({}),
  },
  (t) => [index("alert_events_org_idx").on(t.orgId, t.id), index("alert_events_rule_idx").on(t.ruleId, t.id)],
);

/** One delivery of an alert (or of a test send, `eventId` null) through a channel. */
export const alertDeliveries = pgTable(
  "alert_deliveries",
  {
    id: uuid("id").primaryKey(),
    orgId: uuid("org_id").notNull().references(() => orgs.id, { onDelete: "cascade" }),
    eventId: uuid("event_id").references(() => alertEvents.id, { onDelete: "cascade" }),
    channelId: uuid("channel_id").notNull(),
    status: text("status", { enum: ["delivered", "failed"] }).notNull(),
    attempts: integer("attempts").notNull(),
    httpStatus: integer("http_status"),
    error: text("error"),
    ts: ts("ts").notNull().defaultNow(),
  },
  (t) => [index("alert_deliveries_event_idx").on(t.eventId)],
);

export type AlertChannelRow = typeof alertChannels.$inferSelect;
export type AlertRuleRow = typeof alertRules.$inferSelect;
export type AlertEventRow = typeof alertEvents.$inferSelect;
export type AlertDeliveryRow = typeof alertDeliveries.$inferSelect;
