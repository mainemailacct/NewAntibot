import { canonicalIp } from "@antibot/contracts";
import { createHmac } from "node:crypto";
import { lookup as dnsLookup } from "node:dns/promises";
import { request as httpRequest } from "node:http";
import { request as httpsRequest } from "node:https";
import { BlockList, isIP } from "node:net";

/** Resolves a host name to its addresses (all A/AAAA records). */
export type HostResolver = (host: string) => Promise<string[]>;

/** Default resolver: the system resolver, all addresses. */
export const systemResolver: HostResolver = async (host) => (await dnsLookup(host, { all: true })).map((a) => a.address);

const blocked = new BlockList();
for (const [net, bits] of [
  ["0.0.0.0", 8], ["10.0.0.0", 8], ["100.64.0.0", 10], ["127.0.0.0", 8], ["169.254.0.0", 16], ["172.16.0.0", 12], ["192.0.0.0", 24],
  ["192.0.2.0", 24], ["192.168.0.0", 16], ["198.18.0.0", 15], ["198.51.100.0", 24], ["203.0.113.0", 24], ["224.0.0.0", 4], ["240.0.0.0", 4],
] as const) blocked.addSubnet(net, bits, "ipv4");
for (const [net, bits] of [["::", 128], ["::1", 128], ["fc00::", 7], ["fe80::", 10], ["ff00::", 8], ["2001:db8::", 32], ["100::", 64]] as const) {
  blocked.addSubnet(net, bits, "ipv6");
}

/**
 * True for private, loopback, link-local, CGNAT, multicast, documentation and cloud-metadata addresses (169.254.169.254, fd00:ec2::254, ...).
 * IPv4-mapped / NAT64 IPv6 forms are unwrapped first. Unparseable input counts as blocked.
 */
export function isBlockedAddress(addr: string): boolean {
  let a = addr.trim().replace(/^\[|\]$/g, "");
  if (a.includes("%")) a = a.slice(0, a.indexOf("%"));
  if (isIP(a) === 0) return true;
  try {
    a = canonicalIp(a); // unmaps ::ffff:a.b.c.d
  } catch {
    return true;
  }
  const nat64 = /^64:ff9b::([0-9a-f]{1,4}):([0-9a-f]{1,4})$/i.exec(a);
  if (nat64) {
    const hi = parseInt(nat64[1] ?? "0", 16);
    const lo = parseInt(nat64[2] ?? "0", 16);
    a = `${hi >> 8}.${hi & 255}.${lo >> 8}.${lo & 255}`;
  }
  return blocked.check(a, isIP(a) === 6 ? "ipv6" : "ipv4");
}

export interface UrlPolicy {
  /** AB_ENV=dev: plain http and private/loopback targets are allowed (http only for `localhost` / loopback). */
  dev: boolean;
}

export type UrlVerdict = { ok: true; url: URL } | { ok: false; reason: string };

const isLocalName = (h: string): boolean => h === "localhost" || h.endsWith(".localhost");

/** Synchronous checks (no DNS): scheme, credentials, literal addresses, local names. */
export function checkWebhookUrlSyntax(raw: string, policy: UrlPolicy): UrlVerdict {
  let u: URL;
  try {
    u = new URL(raw);
  } catch {
    return { ok: false, reason: "invalid_url" };
  }
  if (u.username || u.password) return { ok: false, reason: "credentials_in_url" };
  const host = u.hostname.replace(/^\[|\]$/g, "").toLowerCase();
  const literal = isIP(host) !== 0;
  const loopbackLiteral = literal && (host === "::1" || host.startsWith("127."));
  if (u.protocol === "http:") {
    if (!(policy.dev && (isLocalName(host) || loopbackLiteral))) return { ok: false, reason: "https_required" };
  } else if (u.protocol !== "https:") {
    return { ok: false, reason: "https_required" };
  }
  if (!policy.dev) {
    if (isLocalName(host) || host.endsWith(".local") || host.endsWith(".internal") || !host.includes(".") && !literal) {
      return { ok: false, reason: "blocked_address" };
    }
    if (literal && isBlockedAddress(host)) return { ok: false, reason: "blocked_address" };
  }
  return { ok: true, url: u };
}

/**
 * SSRF guard for webhook targets (architecture 16.6): HTTPS only (plain http only for localhost in dev); outside dev a URL whose host is,
 * or resolves to (any of its addresses), a private / loopback / link-local / metadata address is refused. Returns the validated addresses
 * so the connection can be pinned to them (no DNS-rebinding window between check and connect).
 */
export async function guardWebhookUrl(
  raw: string,
  policy: UrlPolicy,
  resolve: HostResolver = systemResolver,
): Promise<{ ok: true; url: URL; addresses: string[] } | { ok: false; reason: string }> {
  const syn = checkWebhookUrlSyntax(raw, policy);
  if (!syn.ok) return syn;
  const host = syn.url.hostname.replace(/^\[|\]$/g, "");
  if (isIP(host) !== 0) return { ok: true, url: syn.url, addresses: [host] };
  let addresses: string[];
  try {
    addresses = await resolve(host);
  } catch {
    return { ok: false, reason: "dns_failed" };
  }
  if (addresses.length === 0) return { ok: false, reason: "dns_failed" };
  if (!policy.dev && addresses.some(isBlockedAddress)) return { ok: false, reason: "blocked_address" };
  return { ok: true, url: syn.url, addresses };
}

/** `t=<unix>,v1=<hex HMAC-SHA256(secret, t + "." + body)>` (architecture 16.6). */
export function signatureHeader(secret: string, unixSeconds: number, body: string): string {
  const t = String(unixSeconds);
  return `t=${t},v1=${createHmac("sha256", secret).update(`${t}.${body}`).digest("hex")}`;
}

/** Outcome of one HTTP attempt. */
export interface Attempt {
  ok: boolean;
  httpStatus?: number | undefined;
  /** Short machine code, never a raw error message (those can carry URLs or secrets). */
  error?: string | undefined;
  /** Permanent failure: do not retry (e.g. the SSRF guard refused the target). */
  permanent?: boolean | undefined;
}

export interface DeliveryResult {
  status: "delivered" | "failed";
  attempts: number;
  httpStatus: number | null;
  error: string | null;
}

export interface DeliveryOptions {
  dev: boolean;
  timeoutMs: number;
  /** Delay before the 2nd attempt; doubles per retry (3 attempts in total). */
  retryBaseMs: number;
  resolver?: HostResolver;
  sleep?: (ms: number) => Promise<void>;
  now?: () => number;
}

export const MAX_ATTEMPTS = 3;
const realSleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));

/** Run `attempt` up to 3 times with exponential backoff (base, 2*base). */
export async function withRetries(attempt: () => Promise<Attempt>, o: Pick<DeliveryOptions, "retryBaseMs" | "sleep">): Promise<DeliveryResult> {
  const sleep = o.sleep ?? realSleep;
  let last: Attempt = { ok: false, error: "no_attempt" };
  for (let n = 1; n <= MAX_ATTEMPTS; n++) {
    last = await attempt();
    if (last.ok) return { status: "delivered", attempts: n, httpStatus: last.httpStatus ?? null, error: null };
    if (last.permanent || n === MAX_ATTEMPTS) return { status: "failed", attempts: n, httpStatus: last.httpStatus ?? null, error: last.error ?? "failed" };
    await sleep(o.retryBaseMs * 2 ** (n - 1));
  }
  return { status: "failed", attempts: MAX_ATTEMPTS, httpStatus: last.httpStatus ?? null, error: last.error ?? "failed" };
}

/** One POST with a hard timeout; the socket connects only to the already validated addresses; redirects are never followed. */
function postOnce(
  url: URL,
  addresses: string[],
  headers: Record<string, string>,
  body: string,
  timeoutMs: number,
): Promise<Attempt> {
  return new Promise((resolve) => {
    const lib = url.protocol === "https:" ? httpsRequest : httpRequest;
    let done = false;
    const finish = (a: Attempt) => {
      if (!done) {
        done = true;
        resolve(a);
      }
    };
    const req = lib(
      url,
      {
        method: "POST",
        headers: { ...headers, "content-length": String(Buffer.byteLength(body)) },
        timeout: timeoutMs,
        // Pin the connection to the validated addresses (DNS rebinding cannot swap them in).
        lookup: (_host, opts, cb) => {
          const list = addresses.map((address) => ({ address, family: isIP(address) }));
          if ((opts as { all?: boolean }).all) (cb as unknown as (e: null, a: typeof list) => void)(null, list);
          else cb(null, list[0]?.address ?? "", list[0]?.family ?? 4);
        },
      },
      (res) => {
        res.resume();
        res.on("end", () => {
          const s = res.statusCode ?? 0;
          finish(s >= 200 && s < 300 ? { ok: true, httpStatus: s } : { ok: false, httpStatus: s, error: `http_${s}` });
        });
        res.on("error", () => finish({ ok: false, error: "connection_failed" }));
      },
    );
    req.on("timeout", () => {
      finish({ ok: false, error: "timeout" });
      req.destroy();
    });
    req.on("error", () => finish({ ok: false, error: "connection_failed" }));
    req.end(body);
  });
}

/** Deliver a signed JSON webhook (3 attempts, exponential backoff, per-attempt timeout, SSRF-guarded, HTTPS only except localhost in dev). */
export async function deliverWebhook(urlRaw: string, secret: string, payload: unknown, o: DeliveryOptions): Promise<DeliveryResult> {
  const body = JSON.stringify(payload);
  return withRetries(async () => {
    // Re-resolved and re-checked on every attempt.
    const g = await guardWebhookUrl(urlRaw, { dev: o.dev }, o.resolver);
    if (!g.ok) return { ok: false, error: g.reason, permanent: g.reason !== "dns_failed" };
    const t = Math.floor((o.now?.() ?? Date.now()) / 1000);
    return postOnce(
      g.url,
      g.addresses,
      { "content-type": "application/json", "user-agent": "antibot-alerts/1", "x-antibot-signature": signatureHeader(secret, t, body) },
      body,
      o.timeoutMs,
    );
  }, o);
}

/** Deliver a Telegram `sendMessage` (the bot token is part of the URL and is never logged or returned). */
export async function deliverTelegram(
  apiBase: string,
  botToken: string,
  chatId: string,
  text: string,
  o: Pick<DeliveryOptions, "timeoutMs" | "retryBaseMs" | "sleep">,
): Promise<DeliveryResult> {
  const url = `${apiBase.replace(/\/$/, "")}/bot${botToken}/sendMessage`;
  return withRetries(async () => {
    try {
      const res = await fetch(url, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ chat_id: chatId, text, disable_web_page_preview: true }),
        signal: AbortSignal.timeout(o.timeoutMs),
        redirect: "error",
      });
      await res.arrayBuffer().catch(() => undefined);
      return res.ok ? { ok: true, httpStatus: res.status } : { ok: false, httpStatus: res.status, error: `http_${res.status}` };
    } catch (err) {
      return { ok: false, error: (err as Error).name === "TimeoutError" ? "timeout" : "connection_failed" };
    }
  }, o);
}
