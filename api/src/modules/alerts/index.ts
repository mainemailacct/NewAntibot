import { and, desc, eq, gte, inArray, lt, lte } from "drizzle-orm";
import type { FastifyPluginAsync } from "fastify";
import { z } from "zod";
import {
  alertChannels, alertDeliveries, alertEvents, alertRules, links, type AlertChannelRow, type AlertDeliveryRow, type AlertEventRow, type AlertRuleRow,
} from "../../db/schema.js";
import { keyRateLimit } from "../../lib/api-keys.js";
import { writeAudit } from "../../lib/audit.js";
import { ApiError, badRequest, notFound, unprocessable } from "../../lib/errors.js";
import { decodeCursor, pageQuery, toPage } from "../../lib/pagination.js";
import { isUuid, uuidv7 } from "../../lib/uuid.js";
import { checkWebhookUrlSyntax } from "./delivery.js";
import { ALERT_RULE_TYPES, MAX_WINDOW_SECONDS, parseThreshold, type AlertRuleType } from "./rules.js";
import { dispatch, encryptChannelSecret, newWebhookSecret, type AlertMessage } from "./service.js";

const ruleCreate = z
  .object({
    name: z.string().trim().min(1).max(120),
    type: z.enum(ALERT_RULE_TYPES),
    threshold: z.record(z.unknown()).default({}),
    windowSeconds: z.number().int().min(60).max(MAX_WINDOW_SECONDS).default(900),
    cooldownSeconds: z.number().int().min(60).max(30 * 86400).default(3600),
    enabled: z.boolean().default(true),
    channelIds: z.array(z.string()).max(20).default([]),
    linkId: z.string().min(1).max(128).nullable().optional(),
  })
  .strict();
const ruleUpdate = z
  .object({
    name: z.string().trim().min(1).max(120),
    threshold: z.record(z.unknown()),
    windowSeconds: z.number().int().min(60).max(MAX_WINDOW_SECONDS),
    cooldownSeconds: z.number().int().min(60).max(30 * 86400),
    enabled: z.boolean(),
    channelIds: z.array(z.string()).max(20),
    linkId: z.string().min(1).max(128).nullable(),
  })
  .partial()
  .strict()
  .refine((v) => Object.keys(v).length > 0, { message: "At least one field is required" });

const TOKEN_RE = /^[A-Za-z0-9:_-]{8,200}$/;
const CHAT_RE = /^(-?\d{1,20}|@[A-Za-z0-9_]{4,64})$/;
const channelFields = {
  name: z.string().trim().min(1).max(120),
  enabled: z.boolean(),
  url: z.string().max(2000),
  secret: z.string().min(16).max(256),
  botToken: z.string().regex(TOKEN_RE, "invalid bot token"),
  chatId: z.string().regex(CHAT_RE, "invalid chat id"),
};
const channelCreate = z
  .object({
    type: z.enum(["webhook", "telegram"]),
    name: channelFields.name,
    enabled: channelFields.enabled.default(true),
    url: channelFields.url.optional(),
    secret: channelFields.secret.optional(),
    botToken: channelFields.botToken.optional(),
    chatId: channelFields.chatId.optional(),
  })
  .strict();
const channelUpdate = z
  .object({
    name: channelFields.name,
    enabled: channelFields.enabled,
    url: channelFields.url,
    secret: channelFields.secret,
    botToken: channelFields.botToken,
    chatId: channelFields.chatId,
  })
  .partial()
  .strict()
  .refine((v) => Object.keys(v).length > 0, { message: "At least one field is required" });

const eventsQuery = z
  .object({
    from: z.string().datetime({ offset: true }).optional(),
    to: z.string().datetime({ offset: true }).optional(),
    ruleId: z.string().max(64).optional(),
  })
  .merge(pageQuery);

const ruleDto = (r: AlertRuleRow) => ({
  id: r.id,
  name: r.name,
  type: r.type,
  threshold: r.threshold,
  windowSeconds: r.windowSeconds,
  cooldownSeconds: r.cooldownSeconds,
  enabled: r.enabled,
  channelIds: r.channelIds,
  linkId: r.linkId,
  lastFiredAt: r.lastFiredAt?.toISOString() ?? null,
  createdAt: r.createdAt.toISOString(),
  updatedAt: r.updatedAt.toISOString(),
});
/** Channel secrets and tokens are never returned (`secretSet` only). */
const channelDto = (c: AlertChannelRow) => ({
  id: c.id,
  type: c.type,
  name: c.name,
  enabled: c.enabled,
  url: c.url,
  chatId: c.chatId,
  secretSet: c.secretEnc !== null,
  createdAt: c.createdAt.toISOString(),
});
const deliveryDto = (d: AlertDeliveryRow) => ({
  channelId: d.channelId,
  status: d.status,
  attempts: d.attempts,
  httpStatus: d.httpStatus,
  error: d.error,
  ts: d.ts.toISOString(),
});

/**
 * Alerts (architecture 16.6): rules, channels (webhook / Telegram), test-send and history. Reads need any role; writes need admin+
 * (API key scope `alerts:write` plus the key creator's role). Channel secrets are AES-GCM encrypted and never returned.
 * The evaluator lives in `service.ts` (`startAlertWorker`, started by `server.ts`).
 */
const plugin: FastifyPluginAsync = async (app) => {
  const { ctx } = app;
  const { db } = ctx;
  const dev = app.config.AB_ENV === "dev";
  const read = { preHandler: [app.authenticate] };
  const write = { preHandler: [app.authenticate, app.requireRole("admin")] };

  async function ownedChannelIds(orgId: string, ids: string[]): Promise<string[]> {
    const uniq = [...new Set(ids)];
    if (uniq.some((i) => !isUuid(i))) throw badRequest("Unknown channel id", "unknown_channel");
    for (const i of uniq) {
      const [c] = await db.select({ id: alertChannels.id }).from(alertChannels).where(and(eq(alertChannels.id, i), eq(alertChannels.orgId, orgId))).limit(1);
      if (!c) throw badRequest("Unknown channel id", "unknown_channel");
    }
    return uniq;
  }
  async function assertLink(orgId: string, linkId: string | null | undefined): Promise<void> {
    if (!linkId) return;
    const [l] = isUuid(linkId) ? await db.select({ id: links.id }).from(links).where(and(eq(links.id, linkId), eq(links.orgId, orgId))).limit(1) : [];
    if (!l) throw badRequest("Unknown link", "unknown_link");
  }
  const thresholdOf = (type: AlertRuleType, raw: unknown): Record<string, number> => {
    const r = z.record(z.unknown()).safeParse(raw);
    if (!r.success) throw badRequest("threshold must be an object", "invalid_threshold");
    try {
      return parseThreshold(type, r.data);
    } catch (err) {
      throw badRequest("Invalid threshold for this rule type", "invalid_threshold", { issues: (err as { issues?: unknown }).issues ?? [] });
    }
  };
  const webhookUrl = (raw: string): string => {
    const v = checkWebhookUrlSyntax(raw, { dev });
    if (!v.ok) throw unprocessable("Webhook URL refused", "invalid_webhook_url", { reason: v.reason });
    return v.url.toString();
  };

  // ---- rules ----
  app.get("/alerts/rules", read, async (req) => {
    const q = pageQuery.parse(req.query);
    const cursor = decodeCursor(q.cursor);
    const rows = await db
      .select()
      .from(alertRules)
      .where(and(eq(alertRules.orgId, req.auth.orgId), cursor ? lt(alertRules.id, cursor) : undefined))
      .orderBy(desc(alertRules.id))
      .limit(q.limit + 1);
    return toPage(rows, q.limit, ruleDto);
  });

  app.post("/alerts/rules", write, async (req, reply) => {
    const b = ruleCreate.parse(req.body);
    const threshold = thresholdOf(b.type, b.threshold);
    const channelIds = await ownedChannelIds(req.auth.orgId, b.channelIds);
    await assertLink(req.auth.orgId, b.linkId);
    const id = uuidv7();
    const row = await db.transaction(async (tx) => {
      const [r] = await tx
        .insert(alertRules)
        .values({
          id, orgId: req.auth.orgId, name: b.name, type: b.type, threshold, windowSeconds: b.windowSeconds, cooldownSeconds: b.cooldownSeconds,
          enabled: b.enabled, channelIds, linkId: b.linkId ?? null,
        })
        .returning();
      await writeAudit(tx, { orgId: req.auth.orgId, actorId: req.auth.userId, action: "alert_rule.create", entityType: "alert_rule", entityId: id, diff: { name: b.name, type: b.type } });
      return r;
    });
    if (!row) throw new Error("alert rule insert returned no row");
    return reply.code(201).send(ruleDto(row));
  });

  app.patch<{ Params: { id: string } }>("/alerts/rules/:id", write, async (req) => {
    const { id } = req.params;
    if (!isUuid(id)) throw notFound();
    const b = ruleUpdate.parse(req.body);
    const [cur] = await db.select().from(alertRules).where(and(eq(alertRules.id, id), eq(alertRules.orgId, req.auth.orgId))).limit(1);
    if (!cur) throw notFound();
    const set: Partial<typeof alertRules.$inferInsert> = { updatedAt: new Date() };
    if (b.name !== undefined) set.name = b.name;
    if (b.threshold !== undefined) set.threshold = thresholdOf(cur.type as AlertRuleType, b.threshold);
    if (b.windowSeconds !== undefined) set.windowSeconds = b.windowSeconds;
    if (b.cooldownSeconds !== undefined) set.cooldownSeconds = b.cooldownSeconds;
    if (b.enabled !== undefined) set.enabled = b.enabled;
    if (b.channelIds !== undefined) set.channelIds = await ownedChannelIds(req.auth.orgId, b.channelIds);
    if (b.linkId !== undefined) {
      await assertLink(req.auth.orgId, b.linkId);
      set.linkId = b.linkId;
    }
    const row = await db.transaction(async (tx) => {
      const [r] = await tx.update(alertRules).set(set).where(and(eq(alertRules.id, id), eq(alertRules.orgId, req.auth.orgId))).returning();
      await writeAudit(tx, { orgId: req.auth.orgId, actorId: req.auth.userId, action: "alert_rule.update", entityType: "alert_rule", entityId: id, diff: { fields: Object.keys(b) } });
      return r;
    });
    if (!row) throw notFound();
    return ruleDto(row);
  });

  app.delete<{ Params: { id: string } }>("/alerts/rules/:id", write, async (req, reply) => {
    const { id } = req.params;
    if (!isUuid(id)) throw notFound();
    const ok = await db.transaction(async (tx) => {
      const rows = await tx.delete(alertRules).where(and(eq(alertRules.id, id), eq(alertRules.orgId, req.auth.orgId))).returning({ id: alertRules.id });
      if (rows.length === 0) return false;
      await writeAudit(tx, { orgId: req.auth.orgId, actorId: req.auth.userId, action: "alert_rule.delete", entityType: "alert_rule", entityId: id });
      return true;
    });
    if (!ok) throw notFound();
    return reply.code(204).send();
  });

  // ---- channels ----
  app.get("/alerts/channels", read, async (req) => {
    const q = pageQuery.parse(req.query);
    const cursor = decodeCursor(q.cursor);
    const rows = await db
      .select()
      .from(alertChannels)
      .where(and(eq(alertChannels.orgId, req.auth.orgId), cursor ? lt(alertChannels.id, cursor) : undefined))
      .orderBy(desc(alertChannels.id))
      .limit(q.limit + 1);
    return toPage(rows, q.limit, channelDto);
  });

  app.post("/alerts/channels", write, async (req, reply) => {
    const b = channelCreate.parse(req.body);
    let url: string | null = null;
    let secret: string | null = null;
    let generated: string | undefined;
    let chatId: string | null = null;
    if (b.type === "webhook") {
      if (!b.url) throw badRequest("url is required for webhook channels");
      if (b.botToken || b.chatId) throw badRequest("botToken/chatId are only for telegram channels");
      url = webhookUrl(b.url);
      secret = b.secret ?? (generated = newWebhookSecret());
    } else {
      if (!b.botToken || !b.chatId) throw badRequest("botToken and chatId are required for telegram channels");
      if (b.url || b.secret) throw badRequest("url/secret are only for webhook channels");
      secret = b.botToken;
      chatId = b.chatId;
    }
    const id = uuidv7();
    const row = await db.transaction(async (tx) => {
      const [r] = await tx
        .insert(alertChannels)
        .values({ id, orgId: req.auth.orgId, type: b.type, name: b.name, enabled: b.enabled, url, chatId, secretEnc: encryptChannelSecret(app.config, secret) })
        .returning();
      await writeAudit(tx, { orgId: req.auth.orgId, actorId: req.auth.userId, action: "alert_channel.create", entityType: "alert_channel", entityId: id, diff: { name: b.name, type: b.type } });
      return r;
    });
    if (!row) throw new Error("alert channel insert returned no row");
    // A generated webhook secret is shown exactly once.
    return reply.code(201).send({ ...channelDto(row), ...(generated ? { secret: generated } : {}) });
  });

  app.patch<{ Params: { id: string } }>("/alerts/channels/:id", write, async (req) => {
    const { id } = req.params;
    if (!isUuid(id)) throw notFound();
    const b = channelUpdate.parse(req.body);
    const [cur] = await db.select().from(alertChannels).where(and(eq(alertChannels.id, id), eq(alertChannels.orgId, req.auth.orgId))).limit(1);
    if (!cur) throw notFound();
    const set: Partial<typeof alertChannels.$inferInsert> = { updatedAt: new Date() };
    if (b.name !== undefined) set.name = b.name;
    if (b.enabled !== undefined) set.enabled = b.enabled;
    if (cur.type === "webhook") {
      if (b.botToken !== undefined || b.chatId !== undefined) throw badRequest("botToken/chatId are only for telegram channels");
      if (b.url !== undefined) set.url = webhookUrl(b.url);
      if (b.secret !== undefined) set.secretEnc = encryptChannelSecret(app.config, b.secret);
    } else {
      if (b.url !== undefined || b.secret !== undefined) throw badRequest("url/secret are only for webhook channels");
      if (b.chatId !== undefined) set.chatId = b.chatId;
      if (b.botToken !== undefined) set.secretEnc = encryptChannelSecret(app.config, b.botToken);
    }
    const row = await db.transaction(async (tx) => {
      const [r] = await tx.update(alertChannels).set(set).where(and(eq(alertChannels.id, id), eq(alertChannels.orgId, req.auth.orgId))).returning();
      await writeAudit(tx, { orgId: req.auth.orgId, actorId: req.auth.userId, action: "alert_channel.update", entityType: "alert_channel", entityId: id, diff: { fields: Object.keys(b) } });
      return r;
    });
    if (!row) throw notFound();
    return channelDto(row);
  });

  app.delete<{ Params: { id: string } }>("/alerts/channels/:id", write, async (req, reply) => {
    const { id } = req.params;
    if (!isUuid(id)) throw notFound();
    const ok = await db.transaction(async (tx) => {
      const rows = await tx.delete(alertChannels).where(and(eq(alertChannels.id, id), eq(alertChannels.orgId, req.auth.orgId))).returning({ id: alertChannels.id });
      if (rows.length === 0) return false;
      const rules = await tx.select().from(alertRules).where(eq(alertRules.orgId, req.auth.orgId));
      for (const r of rules.filter((x) => x.channelIds.includes(id))) {
        await tx.update(alertRules).set({ channelIds: r.channelIds.filter((c) => c !== id) }).where(eq(alertRules.id, r.id));
      }
      await writeAudit(tx, { orgId: req.auth.orgId, actorId: req.auth.userId, action: "alert_channel.delete", entityType: "alert_channel", entityId: id });
      return true;
    });
    if (!ok) throw notFound();
    return reply.code(204).send();
  });

  app.post<{ Params: { id: string } }>("/alerts/channels/:id/test", write, async (req) => {
    const { id } = req.params;
    if (!isUuid(id)) throw notFound();
    const [ch] = await db.select().from(alertChannels).where(and(eq(alertChannels.id, id), eq(alertChannels.orgId, req.auth.orgId))).limit(1);
    if (!ch) throw notFound();
    // Test sends reach the outside world: at most 10 per minute per org.
    const retry = await keyRateLimit(ctx.redis, `alerts-test:${req.auth.orgId}`, 10);
    if (retry > 0) throw new ApiError(429, "rate_limited", "Too many test sends", { retryAfterMs: retry });
    const msg: AlertMessage = { kind: "alert.test", id: uuidv7(), ts: new Date(), rule: null, summary: "Test notification from AntiBot", data: { channelId: ch.id } };
    const r = await dispatch({ config: app.config }, ch, msg);
    const [row] = await db
      .insert(alertDeliveries)
      .values({ id: uuidv7(), orgId: req.auth.orgId, eventId: null, channelId: ch.id, status: r.status, attempts: r.attempts, httpStatus: r.httpStatus, error: r.error })
      .returning();
    if (!row) throw new Error("delivery insert returned no row");
    return deliveryDto(row);
  });

  // ---- history ----
  app.get("/alerts/events", read, async (req) => {
    const q = eventsQuery.parse(req.query);
    const cursor = decodeCursor(q.cursor);
    if (q.ruleId !== undefined && !isUuid(q.ruleId)) return { items: [], nextCursor: null };
    const rows = await db
      .select()
      .from(alertEvents)
      .where(
        and(
          eq(alertEvents.orgId, req.auth.orgId),
          cursor ? lt(alertEvents.id, cursor) : undefined,
          q.ruleId ? eq(alertEvents.ruleId, q.ruleId) : undefined,
          q.from ? gte(alertEvents.ts, new Date(q.from)) : undefined,
          q.to ? lte(alertEvents.ts, new Date(q.to)) : undefined,
        ),
      )
      .orderBy(desc(alertEvents.id))
      .limit(q.limit + 1);
    const page = toPage(rows, q.limit, (r: AlertEventRow) => r);
    const ids = page.items.map((e) => e.id);
    const deliveries = ids.length
      ? await db.select().from(alertDeliveries).where(and(eq(alertDeliveries.orgId, req.auth.orgId), inArray(alertDeliveries.eventId, ids))).orderBy(alertDeliveries.id)
      : [];
    const by = new Map<string, AlertDeliveryRow[]>();
    for (const d of deliveries) if (d.eventId && ids.includes(d.eventId)) by.set(d.eventId, [...(by.get(d.eventId) ?? []), d]);
    return {
      items: page.items.map((e) => ({
        id: e.id, ruleId: e.ruleId, ruleType: e.ruleType, ts: e.ts.toISOString(), summary: e.summary, payload: e.payload,
        deliveries: (by.get(e.id) ?? []).map(deliveryDto),
      })),
      nextCursor: page.nextCursor,
    };
  });
};

export default plugin;
