import { createHash } from "node:crypto";
import { hibpEnabled, type Config } from "../config.js";
import { ApiError } from "./errors.js";

/** Minimal logger surface (pino-compatible). */
export interface Log {
  warn: (obj: Record<string, unknown>, msg: string) => void;
}

/**
 * HIBP k-anonymity range check (architecture 16.7). Only the first 5 hex characters of the SHA-1 leave the process; the request
 * carries `Add-Padding: true` so response size does not leak the bucket. Padding entries have count 0 and are ignored.
 * Returns the breach count (0 = not found). Throws on any network/HTTP/parse error (the caller fails open).
 */
export async function hibpCount(
  cfg: Pick<Config, "AB_HIBP_API_BASE" | "AB_HIBP_TIMEOUT_MS">,
  password: string,
  fetchImpl: typeof fetch = fetch,
): Promise<number> {
  const sha1 = createHash("sha1").update(password, "utf8").digest("hex").toUpperCase();
  const prefix = sha1.slice(0, 5);
  const suffix = sha1.slice(5);
  const res = await fetchImpl(`${cfg.AB_HIBP_API_BASE.replace(/\/$/, "")}/range/${prefix}`, {
    headers: { "Add-Padding": "true", "User-Agent": "antibot-api" },
    signal: AbortSignal.timeout(cfg.AB_HIBP_TIMEOUT_MS),
    redirect: "error",
  });
  if (!res.ok) throw new Error(`hibp status ${res.status}`);
  const body = await res.text();
  for (const line of body.split(/\r?\n/)) {
    const [sfx, count] = line.trim().split(":");
    if (sfx && sfx.toUpperCase() === suffix) return Number.parseInt(count ?? "0", 10) || 0;
  }
  return 0;
}

/**
 * Password-set policy hook for register / accept-invite: refuses breached passwords with 400 `breached_password`.
 * Disabled by `AB_HIBP_ENABLED=0`; a network error fails open (accepted, logged without the password).
 */
export async function assertNotBreached(
  cfg: Config,
  password: string,
  log: Log,
  fetchImpl: typeof fetch = fetch,
): Promise<void> {
  if (!hibpEnabled(cfg)) return;
  let n = 0;
  try {
    n = await hibpCount(cfg, password, fetchImpl);
  } catch (err) {
    log.warn({ err: (err as Error).name }, "hibp check failed; password accepted (fail open)");
    return;
  }
  if (n > 0) {
    throw new ApiError(400, "breached_password", "This password appears in a known data breach; choose another one");
  }
}
