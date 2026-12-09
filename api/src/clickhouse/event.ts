import { z } from "zod";

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const TS_RE = /^(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?(Z|[+-]\d{2}:\d{2})$/;

const str = z.string().default("");
const uint = z.number().int().min(0);

/** zod mirror of contracts/schemas/decision-event.schema.json (strict: unknown keys are rejected). */
export const decisionEventSchema = z
  .object({
    event_id: z.string().regex(UUID_RE),
    event_type: z.enum(["decision", "challenge_pass", "challenge_fail", "behavior", "honeypot"]),
    ts: z.string().regex(TS_RE),
    request_id: z.string(),
    org_id: z.string(),
    link_id: z.string(),
    host: z.string(),
    slug: z.string(),
    action: z.enum(["ALLOW", "CHALLENGE", "BLOCK", "DECEIVE", "WHITELIST", "NONE"]),
    outcome: z.enum([
      "destination", "targeted", "decoy", "tarpit", "block", "bot_404", "cloaked", "challenge", "fallback",
      "not_found", "expired", "paused", "capped", "geofenced", "sensor", "pow", "puzzle",
    ]),
    dest_host: str,
    risk: z.number().min(0).max(100),
    log_odds: z.number(),
    mode: str,
    challenge_type: str,
    bot_action: str,
    category: str,
    is_human: z.boolean(),
    verified_agent: z.boolean(),
    whitelisted: z.boolean(),
    country: str,
    asn: uint.default(0),
    asn_class: str,
    device_type: str,
    os: str,
    browser: str,
    browser_major: uint.max(65535).default(0),
    in_app: str,
    ip_hash: z.string().regex(/^[0-9a-f]{32}$/),
    ja4: str,
    ja3_hash: str,
    h2_fp: str,
    header_fp: str,
    tcp_os: str,
    ua_hash: str,
    signals: z.array(
      z
        .object({
          id: z.string(),
          layer: z.number().int().min(1).max(8),
          score: z.number(),
          conf: z.number(),
          weight: z.number(),
          points: z.number(),
        })
        .strict(),
    ),
    degraded: z.array(z.string()),
    features: z.record(z.number()).default({}),
    latency_us: uint,
    engine_version: z.string(),
    /** Milestone 2 (architecture 15.8); absent on events of older edges. */
    phase: z.enum(["request", "sensor", "challenge", "beacon"]).default("request"),
    device_hash: str,
    sensor_ms: uint.max(4294967295).default(0),
    sensor_build: str,
    /** Milestone 3 (architecture 16.8); absent on events of older edges. `variant` absent/null = none (stored as -1). */
    kid: str,
    model_log_odds: z.number().default(0),
    model_version: str,
    model_applied: z.boolean().default(false),
    pow_ms: uint.max(4294967295).default(0),
    variant: z.number().int().min(0).max(32767).nullish(),
    /** Milestone 5 (architecture 18.2, 18.3); absent on events of older edges. Never the provider token or secret. */
    captcha_provider: str,
    captcha_status: str,
    interactive_reason: str,
  })
  .strict()
  .refine((e) => Number.isFinite(Date.parse(e.ts)), { message: "ts is not a valid date", path: ["ts"] });

export type ParsedEvent = z.infer<typeof decisionEventSchema>;

/** A ClickHouse `decision_events` row in JSONEachRow form. */
export interface EventRow {
  event_id: string;
  event_type: string;
  ts: string;
  request_id: string;
  org_id: string;
  link_id: string;
  host: string;
  slug: string;
  action: string;
  outcome: string;
  dest_host: string;
  risk: number;
  log_odds: number;
  mode: string;
  challenge_type: string;
  bot_action: string;
  category: string;
  is_human: boolean;
  verified_agent: boolean;
  whitelisted: boolean;
  country: string;
  asn: number;
  asn_class: string;
  device_type: string;
  os: string;
  browser: string;
  browser_major: number;
  in_app: string;
  ip_hash: string;
  ja4: string;
  ja3_hash: string;
  h2_fp: string;
  header_fp: string;
  tcp_os: string;
  ua_hash: string;
  signals: { id: string; layer: number; score: number; conf: number; weight: number; points: number }[];
  degraded: string[];
  features: Record<string, number>;
  latency_us: number;
  engine_version: string;
  phase: "request" | "sensor" | "challenge" | "beacon";
  device_hash: string;
  sensor_ms: number;
  sensor_build: string;
  kid: string;
  model_log_odds: number;
  model_version: string;
  model_applied: number;
  pow_ms: number;
  variant: number;
  captcha_provider: string;
  captcha_status: string;
  interactive_reason: string;
}

/**
 * Convert RFC3339(Nano) to the ClickHouse DateTime64(9) text form `YYYY-MM-DD HH:MM:SS.nnnnnnnnn` (UTC),
 * preserving nanosecond precision.
 */
export function toClickHouseTs(ts: string): string {
  const m = TS_RE.exec(ts);
  if (!m) throw new Error(`invalid timestamp: ${ts}`);
  const [, date, time, frac = "", zone] = m;
  const secs = new Date(`${date}T${time}${zone}`);
  const iso = secs.toISOString(); // 2026-01-02T03:04:05.000Z
  return `${iso.slice(0, 10)} ${iso.slice(11, 19)}.${frac.padEnd(9, "0")}`;
}

/** Map a validated event to a ClickHouse row. */
export function eventToRow(e: ParsedEvent): EventRow {
  const { variant, model_applied, ...rest } = e;
  return {
    ...rest,
    model_applied: model_applied ? 1 : 0,
    variant: variant ?? -1,
    ts: toClickHouseTs(e.ts),
    signals: e.signals.map((s) => ({ ...s })),
  };
}

/** Validate raw bytes/JSON text; returns the row or an error reason. */
export function parseEvent(raw: Uint8Array | string): { ok: true; row: EventRow } | { ok: false; reason: string } {
  let json: unknown;
  try {
    json = JSON.parse(typeof raw === "string" ? raw : Buffer.from(raw).toString("utf8"));
  } catch {
    return { ok: false, reason: "malformed_json" };
  }
  const r = decisionEventSchema.safeParse(json);
  if (!r.success) {
    const i = r.error.issues[0];
    return { ok: false, reason: `schema:${i?.path.join(".") ?? ""}:${i?.message ?? "invalid"}` };
  }
  return { ok: true, row: eventToRow(r.data) };
}

/** ClickHouse `DateTime64(3, 'UTC')` text of an RFC3339 timestamp (millisecond precision, truncated). */
export function toClickHouseTs3(ts: string): string {
  return toClickHouseTs(ts).slice(0, 23);
}

/** zod mirror of contracts/schemas/conversion-event.schema.json (`ab.events.conversion.v1`). */
export const conversionEventSchema = z
  .object({
    event_id: z.string().min(1),
    ts: z.string().regex(TS_RE),
    org_id: z.string().min(1),
    link_id: z.string().min(1),
    request_id: z.string().min(1),
    conversion_id: z.string().min(1).max(128),
    value: z.number().min(0).default(0),
    currency: z.string().regex(/^([A-Z]{3})?$/).default(""),
    source: z.enum(["pixel", "postback"]),
  })
  .strict();
export type ParsedConversion = z.infer<typeof conversionEventSchema>;

/** zod mirror of contracts/schemas/login-risk-event.schema.json (`ab.events.login.v1`). */
export const loginRiskEventSchema = z
  .object({
    event_id: z.string().min(1),
    ts: z.string().regex(TS_RE),
    org_id: z.string().min(1),
    request_id: z.string().min(1),
    user_hash: str,
    ip_hash: str,
    device_id: str,
    ua_hash: str,
    outcome: z.enum(["attempt", "success", "failure"]),
    pw_fp_hash: str,
    risk: z.number().min(0).max(100),
    flags: z.array(z.string()).default([]),
    action: z.enum(["allow", "challenge", "block"]),
  })
  .strict();
export type ParsedLoginRisk = z.infer<typeof loginRiskEventSchema>;

function parseWith<T, R>(
  schema: z.ZodType<T, z.ZodTypeDef, unknown>, raw: Uint8Array | string, toRow: (e: T & { ts: string }) => R,
): { ok: true; row: R } | { ok: false; reason: string } {
  let json: unknown;
  try {
    json = JSON.parse(typeof raw === "string" ? raw : Buffer.from(raw).toString("utf8"));
  } catch {
    return { ok: false, reason: "malformed_json" };
  }
  const r = schema.safeParse(json);
  if (!r.success) {
    const i = r.error.issues[0];
    return { ok: false, reason: `schema:${i?.path.join(".") ?? ""}:${i?.message ?? "invalid"}` };
  }
  if (!Number.isFinite(Date.parse((r.data as { ts: string }).ts))) return { ok: false, reason: "schema:ts:ts is not a valid date" };
  return { ok: true, row: toRow(r.data as T & { ts: string }) };
}

/** Validate a conversion message; the row is ready for `antibot.conversions` (JSONEachRow). */
export const parseConversion = (raw: Uint8Array | string) =>
  parseWith(conversionEventSchema, raw, (e) => ({ ...e, ts: toClickHouseTs3(e.ts) }));

/** Validate a login-risk message; the row is ready for `antibot.login_risk_events` (JSONEachRow). */
export const parseLoginRisk = (raw: Uint8Array | string) =>
  parseWith(loginRiskEventSchema, raw, (e) => ({ ...e, ts: toClickHouseTs3(e.ts) }));
