import { z } from "zod";

const flag = z
  .enum(["0", "1"])
  .default("0")
  .transform((v) => v === "1");

const flagOn = z
  .enum(["0", "1"])
  .default("1")
  .transform((v) => v === "1");

const schema = z.object({
  AB_ENV: z.enum(["dev", "prod"]).default("dev"),
  AB_IP_HASH_KEY: z.string().min(16).default("dev-only-ip-hash-key-0123456789abcdef"),
  AB_TOKEN_KEY: z.string().min(16).default("dev-only-token-key-fedcba9876543210"),
  /** Previous AB_TOKEN_KEY during a rotation window: click ids signed with it still verify (docs/runbook.md). */
  AB_TOKEN_KEY_PREV: z.string().min(16).optional(),
  AB_SESSION_SECRET: z.string().min(16).default("dev-only-session-secret-change-me-0123456789"),
  AB_REDIS_URL: z.string().default("redis://localhost:6379/0"),
  AB_DATABASE_URL: z.string().default("postgres://antibot:antibot@localhost:5432/antibot"),
  AB_CLICKHOUSE_URL: z.string().default("http://localhost:8123"),
  AB_CLICKHOUSE_DB: z.string().default("antibot"),
  AB_CLICKHOUSE_USER: z.string().default("antibot"),
  AB_CLICKHOUSE_PASSWORD: z.string().default("antibot"),
  AB_NATS_URL: z.string().default("nats://localhost:4222"),
  AB_PUBLIC_BASE_URL: z.string().default("https://localhost:8443"),
  AB_DEFAULT_HOSTS: z.string().default("localhost,127.0.0.1"),
  AB_AUTH_STUB: flag,
  AB_API_PORT: z.coerce.number().int().min(0).max(65535).default(4000),
  AB_API_HOST: z.string().default("0.0.0.0"),
  AB_SEED_PASSWORD: z.string().optional(),
  // --- analytics pipeline (T-011) ---
  AB_EVENTS_STREAM: z.string().default("AB_EVENTS"),
  AB_EVENTS_SUBJECTS: z.string().default("ab.events.>"),
  AB_EVENTS_DECISION_SUBJECT: z.string().default("ab.events.decision.v1"),
  AB_EVENTS_CONVERSION_SUBJECT: z.string().default("ab.events.conversion.v1"),
  AB_EVENTS_LOGIN_SUBJECT: z.string().default("ab.events.login.v1"),
  AB_EVENTS_DLQ_SUBJECT: z.string().default("ab.events.dlq"),
  AB_EVENTS_CONSUMER: z.string().default("ab-ingest"),
  AB_INGEST_METRICS_ADDR: z.string().default(":9464"),
  /** `host:port` / `:port` of the API's private Prometheus listener (`/metrics`); empty disables it. */
  AB_API_METRICS_ADDR: z.string().default(":9465"),
  AB_INGEST_BATCH_SIZE: z.coerce.number().int().min(1).max(100_000).default(1000),
  AB_INGEST_FLUSH_MS: z.coerce.number().int().min(10).default(1000),
  AB_SSE_HEARTBEAT_MS: z.coerce.number().int().min(10).default(15_000),
  AB_SSE_BUFFER: z.coerce.number().int().min(1).default(256),
  AB_EXPORT_MAX_ROWS: z.coerce.number().int().min(1).default(100_000),
  // T-010 additions
  AB_API_URL: z.string().default("http://localhost:4000"),
  AB_DEFAULT_DECOY_URL: z.string().default("https://example.com/"),
  AB_DATA_DIR: z.string().default("./data"),
  AB_GSB_API_KEY: z.string().optional(),
  AB_BLOCKLIST_FILE: z.string().optional(),
  /** 1 = download the URLhaus hostfile daily into AB_DATA_DIR/feeds. */
  AB_URLHAUS_FEED: flag,
  /** Comma-separated Origins allowed on state-changing requests (dashboard, api). */
  AB_ALLOWED_ORIGINS: z.string().default("http://localhost:3000,http://127.0.0.1:3000"),
  /** Comma-separated CIDRs of trusted reverse proxies (Fastify trustProxy). */
  AB_TRUSTED_PROXIES: z.string().default(""),
  /** Comma-separated e-mails granted platform-admin rights at startup and in the seed. */
  AB_PLATFORM_ADMIN_EMAILS: z.string().default(""),
  /** Per-API-key requests per minute. */
  AB_API_KEY_RATE_LIMIT: z.coerce.number().int().min(1).default(600),
  /** ML model directory (`<version>/{model.json,meta.json,...}`, architecture 16.5). */
  AB_MODEL_DIR: z.string().default("./ml/models"),
  /** HIBP k-anonymity check on every password set. Unset = on in production, off in dev (architecture 16.7). */
  AB_HIBP_ENABLED: z.enum(["0", "1"]).optional(),
  /** Base URL of the HIBP range API (tests point this at a fake). */
  AB_HIBP_API_BASE: z.string().url().default("https://api.pwnedpasswords.com"),
  AB_HIBP_TIMEOUT_MS: z.coerce.number().int().min(50).default(3000),
  /** Telegram Bot API base; honoured only with AB_ENV=dev (tests use a fake). */
  AB_TELEGRAM_API_BASE: z.string().url().optional(),
  /** 1 = the alert evaluator runs in this process (one runner across replicas via a Redis lock). */
  AB_ALERTS_ENABLED: flagOn,
  AB_ALERTS_INTERVAL_MS: z.coerce.number().int().min(100).default(60_000),
  /** First retry delay of webhook deliveries (doubles per retry, 3 attempts). */
  AB_ALERTS_RETRY_BASE_MS: z.coerce.number().int().min(0).default(1000),
  /** Per-attempt delivery timeout. */
  AB_ALERTS_TIMEOUT_MS: z.coerce.number().int().min(50).default(5000),
  /** Input of the HKDF that encrypts org CAPTCHA secrets (architecture 18.2); unset = providers cannot be configured. */
  AB_CAPTCHA_KEY: z.preprocess((v) => (v === "" ? undefined : v), z.string().min(32).optional()),
  AB_OPENAPI_PATH: z.string().optional(),
  /** contracts/signal-catalog.json; default: found by walking up from the API sources. */
  AB_SIGNAL_CATALOG_PATH: z.string().optional(),
});

export type Config = z.infer<typeof schema>;

/** Parse and validate the AB_* environment. Throws a readable error on invalid values. */
export function loadConfig(env: NodeJS.ProcessEnv = process.env): Config {
  const parsed = schema.safeParse(env);
  if (!parsed.success) {
    const msg = parsed.error.issues.map((i) => `${i.path.join(".")}: ${i.message}`).join("; ");
    throw new Error(`Invalid configuration: ${msg}`);
  }
  const cfg = parsed.data;
  if (cfg.AB_ENV === "prod" && cfg.AB_AUTH_STUB) {
    throw new Error("Invalid configuration: AB_AUTH_STUB is only allowed when AB_ENV=dev");
  }
  return cfg;
}

/** Dev-only defaults of the secrets (they are public: they live in this repository). */
const DEV_SECRET_DEFAULTS = {
  AB_IP_HASH_KEY: "dev-only-ip-hash-key-0123456789abcdef",
  AB_TOKEN_KEY: "dev-only-token-key-fedcba9876543210",
  AB_SESSION_SECRET: "dev-only-session-secret-change-me-0123456789",
  AB_CLICKHOUSE_PASSWORD: "antibot",
} as const;

/**
 * Production start-up check (T-055): with AB_ENV=prod the process must not run on the published dev secrets.
 * Called by the API server and the ingest worker before listening; `loadConfig` itself stays permissive for tests.
 */
export function assertProductionSecrets(cfg: Config): void {
  if (cfg.AB_ENV !== "prod") return;
  const bad = (Object.keys(DEV_SECRET_DEFAULTS) as (keyof typeof DEV_SECRET_DEFAULTS)[]).filter((k) => cfg[k] === DEV_SECRET_DEFAULTS[k]);
  const ck = cfg.AB_CAPTCHA_KEY?.toLowerCase() ?? "";
  if (ck.includes("dev-only") || ck.includes("change-me")) {
    throw new Error("Invalid configuration: AB_ENV=prod but AB_CAPTCHA_KEY is a placeholder (contains dev-only or change-me); set a random key (openssl rand -hex 24)");
  }
  if (bad.length) throw new Error(`Invalid configuration: AB_ENV=prod but ${bad.join(", ")} still ${bad.length > 1 ? "have" : "has"} the published dev default`);
}

/** Whether new passwords are checked against HIBP (default: on in prod, off in dev). */
export const hibpEnabled = (cfg: Config): boolean =>
  cfg.AB_HIBP_ENABLED === undefined ? cfg.AB_ENV === "prod" : cfg.AB_HIBP_ENABLED === "1";

const csv = (s: string): string[] =>
  s
    .split(",")
    .map((x) => x.trim())
    .filter(Boolean);

/** Set of Origins accepted on state-changing requests. */
export function allowedOrigins(cfg: Config): Set<string> {
  const out = new Set(csv(cfg.AB_ALLOWED_ORIGINS).map((o) => o.replace(/\/$/, "")));
  for (const u of [cfg.AB_API_URL, cfg.AB_PUBLIC_BASE_URL]) {
    try {
      out.add(new URL(u).origin);
    } catch {
      /* ignore malformed */
    }
  }
  return out;
}

/** Lower-cased platform-admin e-mails. */
export const platformAdminEmails = (cfg: Config): string[] => csv(cfg.AB_PLATFORM_ADMIN_EMAILS).map((e) => e.toLowerCase());

/** Trusted proxy CIDRs for Fastify, or false when none are configured. */
export function trustedProxies(cfg: Config): string[] | false {
  const l = csv(cfg.AB_TRUSTED_PROXIES);
  return l.length ? l : false;
}

/** Hosts that map to the shared `_default` domain. */
export const defaultHosts = (cfg: Config): string[] =>
  csv(cfg.AB_DEFAULT_HOSTS).map((h) => h.toLowerCase());
