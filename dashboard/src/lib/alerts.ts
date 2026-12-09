import type { AlertChannelCreate, AlertRuleType } from "./types";

export interface ThresholdField {
  key: string;
  label: string;
  default: number;
  min: number;
  max?: number;
  integer?: boolean;
  help: string;
}

export interface RuleTypeInfo {
  type: AlertRuleType;
  label: string;
  description: string;
  fields: ThresholdField[];
}

const minClicks = (d = 100): ThresholdField => ({ key: "minClicks", label: "Minimum clicks", default: d, min: 1, integer: true, help: "Ignore windows with fewer clicks than this." });
const count = (d: number, help: string): ThresholdField => ({ key: "count", label: "Count", default: d, min: 1, integer: true, help });
const baselineWindows: ThresholdField = { key: "baselineWindows", label: "Baseline windows", default: 4, min: 1, max: 48, integer: true, help: "Number of equal windows before the current one used as the baseline." };

/** Rule types with the threshold keys and defaults the API evaluates (api/README, alerts table). */
export const RULE_TYPES: RuleTypeInfo[] = [
  {
    type: "bot_rate_spike",
    label: "Bot rate spike",
    description: "The share of bots among final verdicts is too high.",
    fields: [
      { key: "minFinals", label: "Minimum final verdicts", default: 50, min: 1, integer: true, help: "Ignore windows with fewer verdicts." },
      { key: "rate", label: "Bot rate", default: 0.5, min: 0.01, max: 1, help: "Fires at or above this share (0.5 = 50 %)." },
    ],
  },
  {
    type: "traffic_spike",
    label: "Traffic spike",
    description: "Clicks jump to a multiple of the recent baseline.",
    fields: [minClicks(), { key: "factor", label: "Factor", default: 3, min: 1.1, help: "Fires at this multiple of the baseline mean." }, baselineWindows],
  },
  {
    type: "new_asn_flood",
    label: "New ASN flood",
    description: "A network that never sent traffic before suddenly sends many clicks.",
    fields: [minClicks(), { key: "lookbackDays", label: "Lookback (days)", default: 7, min: 1, max: 30, integer: true, help: "The network must have had no clicks in this period." }],
  },
  { type: "honeypot_hits", label: "Honeypot hits", description: "Hidden honeypot links were requested.", fields: [count(10, "Fires at this many honeypot events in the window.")] },
  { type: "canary_hits", label: "Canary hits", description: "Canary links were clicked.", fields: [count(1, "Fires at this many canary clicks in the window.")] },
  {
    type: "challenge_fail_spike",
    label: "Challenge failure spike",
    description: "Many visitors fail the proof-of-work or puzzle.",
    fields: [count(20, "Fires at this many failures in the window."), { key: "rate", label: "Minimum failure rate", default: 0, min: 0, max: 1, help: "Failures divided by failures plus passes. 0 = no rate condition." }],
  },
  { type: "credential_stuffing", label: "Credential stuffing", description: "Logins scored through the risk API are flagged as stuffing or spray.", fields: [count(10, "Fires at this many flagged login events in the window.")] },
  {
    type: "verified_agent_drop",
    label: "Verified agent drop",
    description: "Traffic from verified crawlers and agents falls sharply.",
    fields: [
      { key: "minBaseline", label: "Minimum baseline", default: 20, min: 1, integer: true, help: "Baseline mean of verified-agent clicks needed before the rule can fire." },
      { key: "dropRatio", label: "Drop ratio", default: 0.5, min: 0.05, max: 1, help: "Fires when the current window is at least this share below the baseline." },
      baselineWindows,
    ],
  },
  { type: "bot_conversions", label: "Bot conversions", description: "Conversions were attributed to bot clicks.", fields: [count(1, "Fires at this many bot conversions in the window.")] },
];

export function ruleInfo(type: AlertRuleType): RuleTypeInfo {
  return RULE_TYPES.find((r) => r.type === type) ?? RULE_TYPES[0]!;
}

export const MIN_SECONDS = 60;
export const WINDOW_OPTIONS = [
  { value: 300, label: "5 minutes" },
  { value: 900, label: "15 minutes" },
  { value: 3600, label: "1 hour" },
  { value: 21600, label: "6 hours" },
  { value: 86400, label: "24 hours" },
];
export const COOLDOWN_OPTIONS = [
  { value: 900, label: "15 minutes" },
  { value: 3600, label: "1 hour" },
  { value: 21600, label: "6 hours" },
  { value: 86400, label: "24 hours" },
];

export function formatSeconds(s: number): string {
  if (s % 86400 === 0) return `${s / 86400} d`;
  if (s % 3600 === 0) return `${s / 3600} h`;
  if (s % 60 === 0) return `${s / 60} min`;
  return `${s} s`;
}

export interface RuleFormValues {
  name: string;
  type: AlertRuleType;
  /** Threshold inputs as text, keyed by threshold key. */
  threshold: Record<string, string>;
  windowSeconds: string;
  cooldownSeconds: string;
  enabled: boolean;
  channelIds: string[];
  linkId: string;
}

export type RuleErrors = Partial<Record<"name" | "threshold" | "windowSeconds" | "cooldownSeconds", string>> & { fields?: Record<string, string> };

export function defaultThreshold(type: AlertRuleType): Record<string, string> {
  return Object.fromEntries(ruleInfo(type).fields.map((f) => [f.key, String(f.default)]));
}

export function emptyRule(type: AlertRuleType = "bot_rate_spike"): RuleFormValues {
  return { name: "", type, threshold: defaultThreshold(type), windowSeconds: "900", cooldownSeconds: "3600", enabled: true, channelIds: [], linkId: "" };
}

export function validateRule(v: RuleFormValues): RuleErrors {
  const e: RuleErrors = {};
  if (!v.name.trim()) e.name = "Required";
  else if (v.name.trim().length > 120) e.name = "At most 120 characters";
  const fields: Record<string, string> = {};
  for (const f of ruleInfo(v.type).fields) {
    const raw = (v.threshold[f.key] ?? "").trim();
    const n = Number(raw);
    if (raw === "" || !Number.isFinite(n)) fields[f.key] = "Enter a number";
    else if (f.integer && !Number.isInteger(n)) fields[f.key] = "Enter a whole number";
    else if (n < f.min) fields[f.key] = `At least ${f.min}`;
    else if (f.max !== undefined && n > f.max) fields[f.key] = `At most ${f.max}`;
  }
  if (Object.keys(fields).length > 0) e.fields = fields;
  for (const k of ["windowSeconds", "cooldownSeconds"] as const) {
    const n = Number(v[k]);
    if (!Number.isInteger(n) || n < MIN_SECONDS) e[k] = `Whole seconds, at least ${MIN_SECONDS}`;
  }
  return e;
}

export function hasRuleErrors(e: RuleErrors): boolean {
  return Object.keys(e).length > 0;
}

export function toThreshold(v: RuleFormValues): Record<string, number> {
  return Object.fromEntries(ruleInfo(v.type).fields.map((f) => [f.key, Number(v.threshold[f.key])]));
}

export function ruleFromApi(r: { name: string; type: AlertRuleType; threshold: Record<string, unknown>; windowSeconds: number; cooldownSeconds: number; enabled: boolean; channelIds: string[]; linkId?: string | null }): RuleFormValues {
  const base = defaultThreshold(r.type);
  for (const f of ruleInfo(r.type).fields) if (typeof r.threshold[f.key] === "number") base[f.key] = String(r.threshold[f.key]);
  return { name: r.name, type: r.type, threshold: base, windowSeconds: String(r.windowSeconds), cooldownSeconds: String(r.cooldownSeconds), enabled: r.enabled, channelIds: [...r.channelIds], linkId: r.linkId ?? "" };
}

/** One-line threshold summary for the rules table. */
export function thresholdSummary(type: AlertRuleType, threshold: Record<string, unknown>): string {
  return ruleInfo(type)
    .fields.filter((f) => threshold[f.key] !== undefined)
    .map((f) => `${f.label.toLowerCase()} ${String(threshold[f.key])}`)
    .join(", ");
}

// ---------- channels ----------

export interface ChannelFormValues {
  type: "webhook" | "telegram";
  name: string;
  enabled: boolean;
  url: string;
  secret: string;
  botToken: string;
  chatId: string;
}
export type ChannelErrors = Partial<Record<"name" | "url" | "secret" | "botToken" | "chatId", string>>;

export const emptyChannel = (): ChannelFormValues => ({ type: "webhook", name: "", enabled: true, url: "", secret: "", botToken: "", chatId: "" });

const LOCAL_HOSTS = new Set(["localhost", "127.0.0.1", "[::1]"]);

/** Webhook URLs must be HTTPS (plain http only for localhost, dev). Mirrors the first checks of the API; the API also enforces an SSRF guard. */
export function validateWebhookUrl(v: string): string | null {
  const s = v.trim();
  if (!s) return "Required";
  let u: URL;
  try {
    u = new URL(s);
  } catch {
    return "Enter a full URL, for example https://hooks.example.com/antibot";
  }
  if (u.username || u.password) return "Do not put credentials in the URL";
  if (u.protocol === "https:") return null;
  if (u.protocol === "http:" && LOCAL_HOSTS.has(u.hostname)) return null;
  return "Webhook URLs must use HTTPS";
}

/** `creating`: secret and token requirements apply; on update they are optional (empty keeps the stored one). */
export function validateChannel(v: ChannelFormValues, opts: { creating: boolean }): ChannelErrors {
  const e: ChannelErrors = {};
  if (!v.name.trim()) e.name = "Required";
  else if (v.name.trim().length > 120) e.name = "At most 120 characters";
  if (v.type === "webhook") {
    const u = validateWebhookUrl(v.url);
    if (u) e.url = u;
    if (v.secret.trim() && v.secret.trim().length < 16) e.secret = "At least 16 characters, or leave empty to generate one";
  } else {
    if (opts.creating && !v.botToken.trim()) e.botToken = "Required";
    if (v.botToken.trim() && !/^\d+:[A-Za-z0-9_-]{8,}$/.test(v.botToken.trim())) e.botToken = "Looks wrong. Expected 123456:ABC-DEF… from @BotFather";
    if (!v.chatId.trim()) e.chatId = "Required";
    else if (!/^-?\d+$|^@[A-Za-z0-9_]{4,}$/.test(v.chatId.trim())) e.chatId = "A numeric chat id (for example -1001234567890) or @channelname";
  }
  return e;
}

export function toChannelCreate(v: ChannelFormValues): AlertChannelCreate {
  if (v.type === "webhook") {
    return { type: "webhook", name: v.name.trim(), enabled: v.enabled, url: v.url.trim(), ...(v.secret.trim() ? { secret: v.secret.trim() } : {}) };
  }
  return { type: "telegram", name: v.name.trim(), enabled: v.enabled, botToken: v.botToken.trim(), chatId: v.chatId.trim() };
}
