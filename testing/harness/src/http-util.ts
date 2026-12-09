import { request as httpsRequest } from "node:https";
import { request as httpRequest } from "node:http";
import type { ClientResult, DevDecision } from "./types.js";

export interface RawResponse {
  status: number;
  headers: Record<string, string>;
  body: string;
}

/** Minimal GET that ignores TLS errors (dev certs), no redirects. */
export function insecureGet(url: string, headers: Record<string, string> = {}, timeoutMs = 10000, maxBody = 4096): Promise<RawResponse> {
  return new Promise((resolve, reject) => {
    const u = new URL(url);
    const req = (u.protocol === "https:" ? httpsRequest : httpRequest)(
      u,
      { method: "GET", headers, rejectUnauthorized: false, timeout: timeoutMs } as Parameters<typeof httpsRequest>[1],
      (res) => {
        const chunks: Buffer[] = [];
        let size = 0;
        res.on("data", (c: Buffer) => {
          if (size < maxBody) chunks.push(c);
          size += c.length;
        });
        res.on("end", () => {
          const h: Record<string, string> = {};
          for (const [k, v] of Object.entries(res.headers)) h[k] = Array.isArray(v) ? v.join(", ") : (v ?? "");
          resolve({ status: res.statusCode ?? 0, headers: h, body: Buffer.concat(chunks).toString("utf8") });
        });
        res.on("error", reject);
      },
    );
    req.on("timeout", () => req.destroy(new Error("timeout")));
    req.on("error", reject);
    req.end();
  });
}

/** Fetch recent decisions for a slug from the edge dev hook (architecture section 12). */
export async function fetchDecisions(edgeBase: string, slug: string, limit = 50): Promise<DevDecision[] | undefined> {
  try {
    const r = await insecureGet(`${edgeBase}/__ab/dev/decisions?slug=${encodeURIComponent(slug)}&limit=${limit}`, { accept: "application/json" }, 5000, 1 << 20);
    if (r.status !== 200) return undefined;
    const j: unknown = JSON.parse(r.body);
    return Array.isArray(j) ? (j as DevDecision[]) : undefined;
  } catch {
    return undefined;
  }
}

/** Parse a raw `curl -i` style response (headers + body). Uses the first response block. */
export function parseRawResponse(text: string): ClientResult {
  let rest = text.replace(/^\s+/, "");
  // skip 1xx / proxy blocks
  for (;;) {
    const m = /^HTTP\/[\d.]+ (\d{3})[^\r\n]*\r?\n/.exec(rest);
    if (!m || !m[1]?.startsWith("1")) break;
    const idx = rest.search(/\r?\n\r?\n/);
    if (idx < 0) break;
    rest = rest.slice(idx).replace(/^\s+/, "");
  }
  const sep = /\r?\n\r?\n/.exec(rest);
  const head = sep ? rest.slice(0, sep.index) : rest;
  const body = sep ? rest.slice(sep.index + sep[0].length) : "";
  const lines = head.split(/\r?\n/);
  const status = Number(/^HTTP\/[\d.]+ (\d{3})/.exec(lines[0] ?? "")?.[1]);
  const res: ClientResult = {};
  if (Number.isFinite(status) && status > 0) res.status = status;
  for (const l of lines.slice(1)) {
    const i = l.indexOf(":");
    if (i < 0) continue;
    const k = l.slice(0, i).trim().toLowerCase();
    const v = l.slice(i + 1).trim();
    if (k === "location" && res.location === undefined) res.location = v;
    if (k === "x-ab-debug" && res.debug === undefined) res.debug = v;
  }
  // If a redirect was followed there would be a second header block; body then is not ours.
  if (body) res.bodyHead = body.slice(0, 2048);
  return res;
}

/** Parse `wget -S` stderr: first status line, Location and X-AB-Debug. */
export function parseWgetHeaders(stderr: string): ClientResult {
  const res: ClientResult = {};
  for (const raw of stderr.split(/\r?\n/)) {
    const l = raw.trim();
    const m = /^HTTP\/[\d.]+ (\d{3})/.exec(l);
    if (m && res.status === undefined) {
      res.status = Number(m[1]);
      continue;
    }
    const i = l.indexOf(":");
    if (i < 0 || res.status === undefined) continue;
    const k = l.slice(0, i).trim().toLowerCase();
    const v = l.slice(i + 1).trim();
    if (k === "location" && res.location === undefined) res.location = v;
    if (k === "x-ab-debug" && res.debug === undefined) res.debug = v;
  }
  return res;
}
