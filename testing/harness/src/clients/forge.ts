import { createCipheriv, randomBytes } from "node:crypto";
import { request as httpsRequest } from "node:https";
import { request as httpRequest } from "node:http";
import { insecureGet } from "../http-util.js";
import type { CaseContext, ClientResult } from "../types.js";
import { CHROME_HEADERS, CHROME_UA, withTestIp } from "./headers.js";

/**
 * Sensor forgery clients (architecture 15.4): an HTTP-only client that never executes the sensor but
 * produces a plausible "clean Chrome" payload encrypted with the page key. `forge` posts it once;
 * `replay` posts the identical envelope twice (single-use ticket) and follows only the replay's answer.
 */

export interface Resp {
  status: number;
  headers: Record<string, string | string[] | undefined>;
  body: string;
}

export function send(method: string, url: string, headers: Record<string, string>, body?: string): Promise<Resp> {
  return new Promise((resolve, reject) => {
    const u = new URL(url);
    const req = (u.protocol === "https:" ? httpsRequest : httpRequest)(
      u,
      { method, headers: body ? { ...headers, "content-length": String(Buffer.byteLength(body)) } : headers, rejectUnauthorized: false, timeout: 15000 } as Parameters<typeof httpsRequest>[1],
      (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (c: Buffer) => chunks.push(c));
        res.on("end", () => resolve({ status: res.statusCode ?? 0, headers: res.headers, body: Buffer.concat(chunks).toString("utf8") }));
        res.on("error", reject);
      },
    );
    req.on("timeout", () => req.destroy(new Error("timeout")));
    req.on("error", reject);
    if (body) req.write(body);
    req.end();
  });
}

/** Minimal cookie jar (name=value only). */
export class Jar {
  private readonly c = new Map<string, string>();
  absorb(h: Resp["headers"]): void {
    const sc = h["set-cookie"];
    for (const line of Array.isArray(sc) ? sc : sc ? [sc] : []) {
      const [pair] = line.split(";");
      const i = pair?.indexOf("=") ?? -1;
      if (pair && i > 0) this.c.set(pair.slice(0, i).trim(), pair.slice(i + 1).trim());
    }
  }
  header(): string | undefined {
    return this.c.size ? [...this.c].map(([k, v]) => `${k}=${v}`).join("; ") : undefined;
  }
}

export interface PageBootstrap {
  script?: string;
  ticket?: string;
  key?: string;
}

/** Tolerant extraction of the sensor script URL, ticket and page key from the sensor page HTML. */
export function parseSensorPage(html: string): PageBootstrap {
  const script = /<script\s[^>]*src\s*=\s*["']?([^"'>\s]*\/__ab\/s\/[^"'>\s]+)/i.exec(html)?.[1];
  const block = /<script\s[^>]*id=["']ab-boot["'][^>]*>([\s\S]*?)<\/script>/i.exec(html)?.[1];
  if (block) {
    try {
      const j = JSON.parse(block) as { t?: string; k?: string };
      return { script, ticket: j.t, key: j.k };
    } catch {
      /* fall through to the tolerant scan */
    }
  }
  const ticket = /([A-Za-z0-9_-]{40,}\.[A-Za-z0-9_-]{40,})/.exec(html)?.[1];
  const key = /[\s,{]["']?k["']?\s*[:=]\s*["']([A-Za-z0-9+/_=-]{43,44})["']/.exec(html)?.[1];
  return { script, ticket, key };
}

/** A "clean Chrome on Windows" payload consistent with CHROME_HEADERS (architecture 15.3). */
export function cleanChromePayload(build: string): Record<string, unknown> {
  return {
    v: 1,
    build,
    dur: 143,
    err: [],
    l3: {
      webdriver: false,
      autoGlobals: [],
      cdp: false,
      nativeTamper: [],
      headless: { outerZero: false, chromeObj: true, plugins: 5, mimeTypes: 2, permNotif: "default", permQuery: "prompt", hasFocus: true, visibility: "visible" },
      iframe: { match: true, diff: [] },
      wasm: { ok: true, t: 3.1, fpDrift: false },
      webcrypto: true,
    },
    l4: {
      canvas: { h: "9f2c1d7a3b5e8f40", noise: false },
      webgl: { vendor: "Google Inc. (Intel)", renderer: "ANGLE (Intel, Intel(R) Iris(R) Xe Graphics (0x000046A6) Direct3D11 vs_5_0 ps_5_0, D3D11)", h: "5a1c0b7e9d3f2a64", ext: 34 },
      audio: { h: "7e3a91c4b2d85f06" },
      fonts: { h: "c41d9e7a0b36f285", n: 17, found: ["Segoe UI", "Calibri", "Arial", "Consolas", "Cambria"] },
      hw: { cores: 8, mem: 8, touch: 0, platform: "Win32", battery: true, media: { audioin: 1, videoin: 1, audioout: 2 } },
      screen: { w: 1920, h: 1080, aw: 1920, ah: 1032, dpr: 1, cd: 24, iw: 1440, ih: 900, ow: 1456, oh: 1000 },
      mq: { dark: false, pointer: "fine", hover: true, gamut: "srgb", reduced: false },
      webrtc: { done: true, publicIps: [], hasLocal: true },
    },
    l5: {
      tz: "America/New_York",
      tzOffset: 300,
      lang: "en-US",
      langs: ["en-US", "en"],
      ua: CHROME_UA,
      uaData: { brands: [{ brand: "Chromium", version: "131" }, { brand: "Google Chrome", version: "131" }], mobile: false, platform: "Windows" },
      rtt: [21.4, 19.8, 20.3],
    },
  };
}

/** AES-256-GCM envelope `{v,t,iv,ct}`: key = base64 page key, AAD = utf8(tid), ct = ciphertext || tag. */
export function buildEnvelope(ticket: string, keyB64: string, payload: unknown): { v: 1; t: string; iv: string; ct: string } {
  const tid = (JSON.parse(Buffer.from(ticket.split(".")[0] ?? "", "base64url").toString("utf8")) as { tid: string }).tid;
  const key = Buffer.from(keyB64.replace(/-/g, "+").replace(/_/g, "/"), "base64");
  const iv = randomBytes(12);
  const c = createCipheriv("aes-256-gcm", key, iv);
  c.setAAD(Buffer.from(tid, "utf8"));
  const ct = Buffer.concat([c.update(JSON.stringify(payload), "utf8"), c.final(), c.getAuthTag()]);
  return { v: 1, t: ticket, iv: iv.toString("base64"), ct: ct.toString("base64") };
}

/** Variant id carried by a sensor ticket (`var`, architecture 16.3), when the edge serves polymorphic sensors. */
export function ticketVariant(ticket: string): number | undefined {
  try {
    const j = JSON.parse(Buffer.from(ticket.split(".")[0] ?? "", "base64url").toString("utf8")) as { var?: number };
    return typeof j.var === "number" ? j.var : undefined;
  } catch {
    return undefined;
  }
}

/**
 * `variant-forger`: the forged clean payload, but with a `vm` member that cannot be right: the canonical (un-renamed) field names are
 * the "wrong variant map", and the token is either computed for another variant (`wrong-var`) or random (`bad-token`).
 */
export function forgeVm(ticket: string, kind: "wrong-var" | "bad-token"): { var: number; tok: string } {
  const v = ticketVariant(ticket) ?? 0;
  return { var: kind === "wrong-var" ? (v + 1) % 64 : v, tok: randomBytes(16).toString("base64url").slice(0, 22) };
}

export async function runSensorForge(ctx: CaseContext, mode: "forge" | "replay" | "variant-wrong-var" | "variant-bad-token"): Promise<ClientResult> {
  const started = Date.now();
  const jar = new Jar();
  const base = withTestIp(CHROME_HEADERS, ctx.testIp);
  try {
    const page = await send("GET", ctx.url, base);
    jar.absorb(page.headers);
    const sensorPageAt = Date.now();
    const res: ClientResult = { status: page.status, bodyHead: page.body.slice(0, 2048), sensorPageAt };
    const debug = page.headers["x-ab-debug"];
    if (typeof debug === "string") res.debug = debug;
    const loc = page.headers["location"];
    if (typeof loc === "string") res.location = loc;
    const boot = parseSensorPage(page.body);
    if (page.status !== 200 || !boot.script || !boot.ticket || !boot.key) return { ...res, durationMs: Date.now() - started };
    const origin = new URL(ctx.url).origin;
    const sub = { ...base, "Sec-Fetch-Dest": "script", "Sec-Fetch-Mode": "no-cors", "Sec-Fetch-Site": "same-origin", Referer: ctx.url, ...(jar.header() ? { Cookie: jar.header() as string } : {}) };
    const scriptUrl = new URL(boot.script, origin).toString();
    const sr = await send("GET", scriptUrl, sub);
    jar.absorb(sr.headers);
    const build = /\/__ab\/s\/([^/.?]+)/.exec(boot.script)?.[1] ?? "unknown";
    const payload = cleanChromePayload(build);
    if (mode === "variant-wrong-var" || mode === "variant-bad-token") payload["vm"] = forgeVm(boot.ticket, mode === "variant-wrong-var" ? "wrong-var" : "bad-token");
    const env = JSON.stringify(buildEnvelope(boot.ticket, boot.key, payload));
    const post = async (): Promise<string | undefined> => {
      const r = await send("POST", `${origin}/__ab/s/collect`, {
        ...base,
        "Content-Type": "application/json",
        Origin: origin,
        Referer: ctx.url,
        "Sec-Fetch-Dest": "empty",
        "Sec-Fetch-Mode": "cors",
        "Sec-Fetch-Site": "same-origin",
        ...(jar.header() ? { Cookie: jar.header() as string } : {}),
      }, env);
      jar.absorb(r.headers);
      try {
        return (JSON.parse(r.body) as { u?: string }).u;
      } catch {
        return undefined;
      }
    };
    let u = await post();
    if (mode === "replay") u = await post();
    if (u) {
      const dest = new URL(u, origin).toString();
      const hit = await insecureGet(dest, {}, 8000).catch(() => undefined);
      res.finalUrl = dest;
      if (hit && hit.status === 0) res.error = "destination unreachable";
    } else res.error = "collect returned no url";
    return { ...res, durationMs: Date.now() - started };
  } catch (e) {
    return { error: String((e as Error).message).slice(0, 200), durationMs: Date.now() - started };
  }
}
