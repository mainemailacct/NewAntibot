import type { ClickHouseClient } from "@clickhouse/client";
import { and, eq, inArray, isNull, lte, or } from "drizzle-orm";
import { randomBytes } from "node:crypto";
import type { Config } from "../../config.js";
import { alertChannels, alertDeliveries, alertEvents, alertRules, type AlertChannelRow, type AlertRuleRow } from "../../db/schema.js";
import type { Ctx } from "../../lib/ctx.js";
import { decryptSecret, deriveKey, encryptSecret } from "../../lib/crypto.js";
import { uuidv7 } from "../../lib/uuid.js";
import { deliverTelegram, deliverWebhook, type DeliveryResult, type HostResolver } from "./delivery.js";
import { evaluateRule, type AlertRuleType } from "./rules.js";

/** AES key for channel secrets (webhook signing secret / Telegram bot token), derived from AB_SESSION_SECRET like the TOTP key. */
export const channelKey = (cfg: Config): Buffer => deriveKey(cfg.AB_SESSION_SECRET, "alert-channel-v1");
export const encryptChannelSecret = (cfg: Config, secret: string): string => encryptSecret(channelKey(cfg), secret);
export const newWebhookSecret = (): string => `whsec_${randomBytes(24).toString("base64url")}`;

export interface AlertMessage {
  /** `alert.fired` | `alert.test` */
  kind: "alert.fired" | "alert.test";
  id: string;
  ts: Date;
  rule: { id: string; name: string; type: string } | null;
  summary: string;
  data: Record<string, unknown>;
}

/** Webhook body (JSON). Contains no IPs, user agents or PII. */
export const webhookBody = (m: AlertMessage): Record<string, unknown> => ({
  id: m.id, type: m.kind, ts: m.ts.toISOString(), rule: m.rule, summary: m.summary, data: m.data,
});

export interface DispatchDeps {
  config: Config;
  resolver?: HostResolver;
  sleep?: (ms: number) => Promise<void>;
  now?: () => number;
}

/** Send `m` through a channel. The channel secret is decrypted only here and never leaves this function. */
export async function dispatch(deps: DispatchDeps, ch: AlertChannelRow, m: AlertMessage): Promise<DeliveryResult> {
  const cfg = deps.config;
  const common = { timeoutMs: cfg.AB_ALERTS_TIMEOUT_MS, retryBaseMs: cfg.AB_ALERTS_RETRY_BASE_MS, ...(deps.sleep ? { sleep: deps.sleep } : {}) };
  let secret: string;
  try {
    secret = ch.secretEnc ? decryptSecret(channelKey(cfg), ch.secretEnc) : "";
  } catch {
    return { status: "failed", attempts: 1, httpStatus: null, error: "secret_unreadable" };
  }
  if (ch.type === "webhook") {
    if (!ch.url || !secret) return { status: "failed", attempts: 1, httpStatus: null, error: "channel_incomplete" };
    return deliverWebhook(ch.url, secret, webhookBody(m), {
      ...common, dev: cfg.AB_ENV === "dev", ...(deps.resolver ? { resolver: deps.resolver } : {}), ...(deps.now ? { now: deps.now } : {}),
    });
  }
  if (!ch.chatId || !secret) return { status: "failed", attempts: 1, httpStatus: null, error: "channel_incomplete" };
  const base = cfg.AB_ENV === "dev" && cfg.AB_TELEGRAM_API_BASE ? cfg.AB_TELEGRAM_API_BASE : "https://api.telegram.org";
  const text = m.kind === "alert.test" ? `[AntiBot] ${m.summary}` : `[AntiBot] ${m.rule?.name ?? "Alert"}: ${m.summary}`;
  return deliverTelegram(base, secret, ch.chatId, text.slice(0, 4000), common);
}

export interface RunResult {
  evaluated: number;
  fired: number;
  skippedCooldown: number;
  errors: number;
}

export interface WorkerDeps extends DispatchDeps {
  ctx: Ctx;
  ch: ClickHouseClient;
  /** Runs before every locked pass (applies the ClickHouse migrations; idempotent). */
  prepare?: () => Promise<unknown>;
  log?: { warn: (o: Record<string, unknown>, msg: string) => void };
}

/**
 * One evaluation pass over every enabled rule of every org (the 60 s worker calls this under a Redis lock). A rule in cooldown is skipped; a firing
 * claims `last_fired_at` with a conditional UPDATE, so two runners can never both fire the same rule within its cooldown. Each firing is stored with
 * its per-channel deliveries (3 attempts each).
 */
export async function runAlertsOnce(d: WorkerDeps, now: Date = new Date()): Promise<RunResult> {
  const { db } = d.ctx;
  const out: RunResult = { evaluated: 0, fired: 0, skippedCooldown: 0, errors: 0 };
  const rules = await db.select().from(alertRules).where(eq(alertRules.enabled, true));
  for (const rule of rules) {
    if (rule.lastFiredAt && now.getTime() - rule.lastFiredAt.getTime() < rule.cooldownSeconds * 1000) {
      out.skippedCooldown++;
      continue;
    }
    out.evaluated++;
    let firing;
    try {
      firing = await evaluateRule(
        d.ch,
        d.config.AB_CLICKHOUSE_DB,
        { orgId: rule.orgId, linkId: rule.linkId, type: rule.type as AlertRuleType, threshold: rule.threshold as Record<string, number>, windowSeconds: rule.windowSeconds },
        now,
      );
    } catch (err) {
      out.errors++;
      d.log?.warn({ rule: rule.id, type: rule.type, err: (err as Error).name }, "alert rule evaluation failed");
      continue;
    }
    if (!firing) continue;
    const claimed = await db
      .update(alertRules)
      .set({ lastFiredAt: now })
      .where(
        and(
          eq(alertRules.id, rule.id),
          or(isNull(alertRules.lastFiredAt), lte(alertRules.lastFiredAt, new Date(now.getTime() - rule.cooldownSeconds * 1000))),
        ),
      )
      .returning({ id: alertRules.id });
    if (claimed.length === 0) {
      out.skippedCooldown++;
      continue;
    }
    out.fired++;
    const eventId = uuidv7(now.getTime());
    await db.insert(alertEvents).values({ id: eventId, orgId: rule.orgId, ruleId: rule.id, ruleType: rule.type, ts: now, summary: firing.summary, payload: firing.payload });
    await notify(d, rule, eventId, now, firing);
  }
  return out;
}

async function notify(d: WorkerDeps, rule: AlertRuleRow, eventId: string, now: Date, firing: { summary: string; payload: Record<string, unknown> }): Promise<void> {
  const ids = rule.channelIds;
  if (ids.length === 0) return;
  const chans = await d.ctx.db
    .select()
    .from(alertChannels)
    .where(and(eq(alertChannels.orgId, rule.orgId), eq(alertChannels.enabled, true), inArray(alertChannels.id, ids)));
  const msg: AlertMessage = {
    kind: "alert.fired", id: eventId, ts: now, rule: { id: rule.id, name: rule.name, type: rule.type }, summary: firing.summary, data: firing.payload,
  };
  await Promise.all(
    chans.map(async (ch) => {
      const r = await dispatch(d, ch, msg);
      await d.ctx.db.insert(alertDeliveries).values({
        id: uuidv7(), orgId: rule.orgId, eventId, channelId: ch.id, status: r.status, attempts: r.attempts, httpStatus: r.httpStatus, error: r.error,
      });
    }),
  );
}

const LOCK_KEY = "ab:alerts:lock";

/**
 * Start the evaluator: every `AB_ALERTS_INTERVAL_MS` (60 s) the process that wins the Redis lock `ab:alerts:lock` (SET NX PX) runs one pass;
 * other API replicas skip that tick. Returns a stop function.
 */
export function startAlertWorker(d: WorkerDeps): () => void {
  const interval = d.config.AB_ALERTS_INTERVAL_MS;
  const holder = randomBytes(8).toString("hex");
  let running = false;
  const tick = async (): Promise<void> => {
    if (running) return;
    running = true;
    try {
      if (await acquireAlertLock(d.ctx.redis, holder, interval)) {
        await d.prepare?.();
        await runAlertsOnce(d);
      }
    } catch (err) {
      d.log?.warn({ err: (err as Error).name }, "alert worker pass failed");
    } finally {
      running = false;
    }
  };
  const timer = setInterval(() => void tick(), interval);
  timer.unref();
  return () => clearInterval(timer);
}

/** Try to become the single runner for roughly one interval. */
export async function acquireAlertLock(redis: Ctx["redis"], holder: string, intervalMs: number): Promise<boolean> {
  const ttl = Math.max(50, Math.floor(intervalMs * 0.8));
  return (await redis.set(LOCK_KEY, holder, "PX", ttl, "NX")) === "OK";
}
