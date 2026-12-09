import { randomBytes } from "node:crypto";
import type { ParsedEvent } from "./event.js";

/** Small deterministic PRNG (mulberry32) so seeds are reproducible. */
export function makeRng(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
export type Rng = () => number;

type Weighted<T> = readonly (readonly [T, number])[];
function pick<T>(rng: Rng, items: Weighted<T>): T {
  const total = items.reduce((s, [, w]) => s + w, 0);
  let r = rng() * total;
  for (const [v, w] of items) {
    r -= w;
    if (r < 0) return v;
  }
  return (items[items.length - 1] as readonly [T, number])[0];
}

const COUNTRIES: Weighted<string> = [["US", 30], ["GB", 8], ["DE", 8], ["FR", 6], ["BR", 6], ["IN", 8], ["CA", 4], ["AU", 3], ["NL", 3], ["JP", 4], ["ES", 3], ["IT", 3], ["PL", 2], ["MX", 3], ["", 1]];
const DEVICES: Weighted<string> = [["mobile", 62], ["desktop", 33], ["tablet", 5]];
const BROWSERS: Weighted<[string, string]> = [[["Chrome", "Windows"], 22], [["Chrome", "Android"], 24], [["Safari", "iOS"], 26], [["Safari", "macOS"], 6], [["Firefox", "Windows"], 5], [["Edge", "Windows"], 6], [["Samsung Internet", "Android"], 4], [["Chrome", "macOS"], 5], [["Firefox", "Linux"], 2]];
const IN_APP: Weighted<string> = [["", 80], ["facebook", 8], ["instagram", 6], ["tiktok", 4], ["twitter", 2]];
const BOT_CATEGORIES: Weighted<string> = [["datacenter", 35], ["headless", 20], ["automation_tool", 12], ["proxy", 10], ["residential_proxy", 8], ["tor", 5], ["known_bad", 5], ["click_farm", 3], ["unknown_bot", 2]];

const CATEGORY_SIGNALS: Record<string, [string, number][]> = {
  datacenter: [["l1.asn.datacenter", 1], ["l2.tls.ja4_known_bot", 2]],
  headless: [["l4.js.webdriver", 4], ["l3.http.missing_accept_language", 3]],
  automation_tool: [["l2.tls.ja4_known_bot", 2], ["l3.http.ua_tool", 3]],
  proxy: [["l1.ip.open_proxy", 1], ["l1.asn.hosting", 1]],
  residential_proxy: [["l1.ip.residential_proxy", 1], ["l5.behavior.uniform_timing", 5]],
  tor: [["l1.ip.tor_exit", 1]],
  known_bad: [["l1.ip.blocklist", 1]],
  click_farm: [["l5.behavior.device_reuse", 5], ["l6.session.burst", 6]],
  unknown_bot: [["l3.http.header_order_anomaly", 3]],
};

/** Hour-of-day weights (UTC): quiet at night, evening peak. */
export const DIURNAL: readonly number[] = Array.from({ length: 24 }, (_, h) => 1 + 0.65 * Math.sin(((h - 14) / 24) * 2 * Math.PI));

/** UUIDv7 for a millisecond timestamp. */
export function uuidv7(ms: number, rng: Rng): string {
  const b = randomBytes(16);
  for (let i = 0; i < 16; i++) b[i] = Math.floor(rng() * 256);
  const t = BigInt(ms);
  for (let i = 0; i < 6; i++) b[i] = Number((t >> BigInt(8 * (5 - i))) & 0xffn);
  b[6] = ((b[6] as number) & 0x0f) | 0x70;
  b[8] = ((b[8] as number) & 0x3f) | 0x80;
  const h = b.toString("hex");
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
}

export interface SyntheticOptions {
  orgId: string;
  linkIds: string[];
  /** Pool of distinct client IPs (as ip_hash); bots reuse a smaller pool. */
  ipPool?: number;
}

const hex = (rng: Rng, n: number): string => Array.from({ length: n }, () => Math.floor(rng() * 16).toString(16)).join("");

/** Format a Date plus extra nanoseconds as RFC3339Nano. */
function rfc3339Nano(ms: number, rng: Rng): string {
  const base = new Date(ms).toISOString().slice(0, 19);
  return `${base}.${String(ms % 1000).padStart(3, "0")}${String(Math.floor(rng() * 1e6)).padStart(6, "0")}Z`;
}

/** Generate one realistic event at epoch-millisecond `ms` (~70-85 % human, mixed bot categories). */
export function generateEvent(rng: Rng, o: SyntheticOptions, ms: number): ParsedEvent {
  const linkId = o.linkIds[Math.floor(rng() * o.linkIds.length)] ?? "link";
  const pool = o.ipPool ?? 20000;
  const roll = rng();
  const hour = new Date(ms).getUTCHours();
  // Slightly more bots at night.
  const botShare = 0.15 + (hour < 6 ? 0.06 : 0);

  let kind: "human" | "bot" | "challenge" | "whitelist" | "agent" | "pass" | "fail";
  if (roll < 0.01) kind = "whitelist";
  else if (roll < 0.02) kind = "agent";
  else if (roll < 0.05) kind = "challenge";
  else if (roll < 0.065) kind = "pass";
  else if (roll < 0.07) kind = "fail";
  else if (roll < 0.07 + botShare) kind = "bot";
  else kind = "human";

  const [browser, os] = pick(rng, BROWSERS);
  const category = kind === "bot" ? pick(rng, BOT_CATEGORIES) : kind === "agent" ? "verified_agent" : kind === "fail" ? "unknown_bot" : "";
  const isBot = kind === "bot" || kind === "fail";
  const bot = isBot || kind === "challenge";
  const device = isBot ? (rng() < 0.7 ? "desktop" : "") : pick(rng, DEVICES);

  let action: ParsedEvent["action"] = "ALLOW";
  let outcome: ParsedEvent["outcome"] = "destination";
  if (kind === "bot") {
    action = rng() < 0.6 ? "BLOCK" : "DECEIVE";
    outcome = action === "BLOCK" ? "block" : rng() < 0.8 ? "decoy" : "tarpit";
  } else if (kind === "challenge") {
    action = "CHALLENGE";
    outcome = "challenge";
  } else if (kind === "whitelist") action = "WHITELIST";
  else if (kind === "fail") {
    action = "BLOCK";
    outcome = "block";
  }

  const risk = isBot ? 70 + rng() * 30 : kind === "challenge" ? 35 + rng() * 30 : rng() * 30;
  const signals = (isBot ? CATEGORY_SIGNALS[category] ?? [] : kind === "challenge" ? [["l3.http.header_order_anomaly", 3] as [string, number]] : []).map(
    ([id, layer]) => {
      const points = 0.8 + rng() * 3.2;
      return { id, layer, score: 0.6 + rng() * 0.4, conf: 0.7 + rng() * 0.3, weight: points, points };
    },
  );
  const ipIdx = Math.floor(rng() * (bot ? Math.max(50, pool / 20) : pool));
  const ipHash = (bot ? "b" : "a") + String(ipIdx).padStart(8, "0").padEnd(31, "0");

  return {
    event_id: uuidv7(ms, rng),
    event_type: kind === "pass" ? "challenge_pass" : kind === "fail" ? "challenge_fail" : "decision",
    ts: rfc3339Nano(ms, rng),
    request_id: hex(rng, 16),
    org_id: o.orgId,
    link_id: linkId,
    host: "go.example.test",
    slug: `s${linkId.slice(-4)}`,
    action,
    outcome,
    dest_host: outcome === "destination" || outcome === "decoy" ? "example.org" : "",
    risk: Math.round(risk * 10) / 10,
    log_odds: Math.round((risk / 10 - 4) * 100) / 100,
    mode: "balanced",
    challenge_type: kind === "challenge" || kind === "pass" || kind === "fail" ? "pow" : "",
    bot_action: kind === "bot" ? (action === "BLOCK" ? "block" : "decoy") : "",
    category,
    is_human: kind === "human" || kind === "whitelist" || kind === "pass",
    verified_agent: kind === "agent",
    whitelisted: kind === "whitelist",
    country: isBot && rng() < 0.4 ? "" : pick(rng, COUNTRIES),
    asn: Math.floor(rng() * 60000) + 100,
    asn_class: isBot ? (category === "datacenter" || category === "headless" ? "datacenter" : "unknown") : rng() < 0.9 ? "residential" : "mobile",
    device_type: device,
    os: isBot ? (rng() < 0.5 ? "Linux" : "") : os,
    browser: isBot ? (category === "headless" ? "HeadlessChrome" : "Chrome") : browser,
    browser_major: isBot ? 120 : 100 + Math.floor(rng() * 25),
    in_app: isBot ? "" : pick(rng, IN_APP),
    ip_hash: ipHash,
    ja4: `t13d${hex(rng, 4)}_${hex(rng, 12)}_${hex(rng, 12)}`,
    ja3_hash: hex(rng, 32),
    h2_fp: hex(rng, 8),
    header_fp: hex(rng, 8),
    tcp_os: "",
    ua_hash: hex(rng, 16),
    signals,
    degraded: rng() < 0.01 ? ["l2.tls"] : [],
    features: {},
    latency_us: 200 + Math.floor(rng() * 3000),
    engine_version: "seed-1",
    phase: "request",
    device_hash: "",
    sensor_ms: 0,
    sensor_build: "",
    kid: "",
    model_log_odds: 0,
    model_version: "",
    model_applied: false,
    pow_ms: 0,
    captcha_provider: "",
    captcha_status: "",
    interactive_reason: "",
  };
}

/** Pick a timestamp within `[dayStartMs, dayStartMs + 24h)` following the diurnal curve. */
export function diurnalTimestamp(rng: Rng, dayStartMs: number): number {
  const h = pick(rng, DIURNAL.map((w, i) => [i, w] as const));
  return dayStartMs + h * 3600_000 + Math.floor(rng() * 3600_000);
}
