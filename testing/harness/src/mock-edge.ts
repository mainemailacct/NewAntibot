import { createHmac, randomBytes, randomUUID } from "node:crypto";
import { createServer as createHttpsServer, type Server } from "node:https";
import { createServer as createHttpServer } from "node:http";
import type { AddressInfo } from "node:net";
import { pathToFileURL } from "node:url";
import { Redis } from "ioredis";
import selfsigned from "selfsigned";
import { challengeCsp, ConfigEventsChannel, DefaultHostKey, WhitelistVersionKey, linkKey, type LinkConfig } from "@antibot/contracts";
import { whitelistKey } from "./link-fixtures.js";
import { cidrContains, classifyIp } from "./ip-data.js";
import type { DevDecision } from "./types.js";
import { BIAS, THRESHOLDS, MockM3, VARIANTS, type M3Options, type Mode } from "./mock-m3.js";
import {
  DEFAULT_SENSOR_WEIGHTS,
  SENSOR_CSP,
  SENSOR_ETAG,
  SENSOR_PATH,
  SENSOR_SCRIPT,
  variantScript,
  decryptEnvelope,
  envelopeKey,
  evaluateSensor,
  makeTicket,
  sensorPage,
  signalFor,
  verifyTicket,
} from "./mock-sensor.js";

/**
 * Mock edge: a toy stand-in for the real Go edge so the harness mechanics can be verified
 * end-to-end. It implements the Redis link lookup, whitelist, a tiny rule set, the invisible
 * JS-token interstitial, X-AB-Debug and /__ab/dev/decisions. NOT a detection engine.
 */

const TOOL_UA = /(curl|wget|python-requests|python-httpx|go-http-client|^node$|axios|undici|okhttp|libwww|java\/)/i;

export interface MockSignal {
  id: string;
  points: number;
  veto?: "allow" | "bot";
  category?: string;
}

export interface MockEval {
  action: "ALLOW" | "CHALLENGE" | "DECEIVE" | "BLOCK" | "WHITELIST";
  risk: number;
  category: string;
  signals: MockSignal[];
}

export interface MockRequest {
  ip: string;
  headers: Record<string, string | undefined>;
  mode: Mode;
  challengeType: string;
  botAction: string;
  whitelisted: boolean;
  /** Extra request-phase signals (M3: Web Bot Auth, traps, navigation). */
  extra?: MockSignal[];
}

/** The toy rule set (exported for unit tests). */
export function evaluate(r: MockRequest): MockEval {
  if (r.whitelisted) return { action: "WHITELIST", risk: 0, category: "", signals: [] };
  const ua = r.headers["user-agent"] ?? "";
  const chUa = r.headers["sec-ch-ua"] ?? "";
  const sigs: MockSignal[] = [];
  const ipClass = classifyIp(r.ip);
  sigs.push(...(r.extra ?? []));

  if (/googlebot/i.test(ua)) {
    if (ipClass === "googlebot") sigs.push({ id: "l1.agent.verified", points: -10, veto: "allow", category: "verified_agent" });
    else sigs.push({ id: "l1.agent.claimed_unverified", points: 3.5, category: "unknown_bot" });
  }
  if (TOOL_UA.test(ua)) sigs.push({ id: "l2.ua.automation_tool", points: 6, veto: "bot", category: "automation_tool" });
  if (/headlesschrome/i.test(ua) || /headlesschrome/i.test(chUa)) sigs.push({ id: "l3.headless.ua", points: 6, veto: "bot", category: "headless" });
  if (/chrome\//i.test(ua) && !/headlesschrome/i.test(ua) && !r.headers["sec-fetch-site"]) {
    sigs.push({ id: "l2.secfetch.missing", points: 2.5, category: "automation_tool" });
  }
  if (ipClass === "datacenter") sigs.push({ id: "l1.asn.datacenter", points: 3.2, category: "datacenter" });
  if (ipClass === "tor") sigs.push({ id: "l1.ip.tor_exit", points: 4, category: "tor" });
  if (ipClass === "residential") sigs.push({ id: "l1.asn.residential", points: -1.5 });
  if (ipClass === "mobile") sigs.push({ id: "l1.asn.mobile", points: -1.2 });

  const z = BIAS + sigs.reduce((s, x) => s + x.points, 0);
  const risk = 100 / (1 + Math.exp(-z));
  const top = [...sigs].filter((s) => s.points > 0).sort((a, b) => b.points - a.points)[0];
  const category = top?.category ?? "";
  const th = THRESHOLDS[r.mode];
  const allow = sigs.find((s) => s.veto === "allow");
  if (allow) return { action: "ALLOW", risk, category: allow.category ?? "verified_agent", signals: sigs };

  const botAct = r.botAction === "decoy" ? "DECEIVE" : "BLOCK";
  if (sigs.some((s) => s.veto === "bot") || risk >= th.b) return { action: botAct, risk, category, signals: sigs };
  if (risk >= th.c) {
    return { action: r.challengeType === "none" ? "ALLOW" : "CHALLENGE", risk, category, signals: sigs };
  }
  return { action: "ALLOW", risk, category, signals: sigs };
}

export interface MockEdgeOptions {
  port?: number;
  bind?: string;
  redisUrl: string;
  /** Whitelist version poll interval (ms). */
  pollMs?: number;
  /** Override the points of the toy sensor signals (0 disables a rule), see DEFAULT_SENSOR_WEIGHTS. */
  sensorWeights?: Record<string, number>;
  /** Serve plain HTTP on localhost (lets Firefox, which cannot skip certificate errors, run against the mock). */
  plainHttp?: boolean;
  /** Disable the sensor entirely (links behave as in M1, the sensor routes answer 404). */
  noSensor?: boolean;
  /** M3 emulation options (PoW, variants, Web Bot Auth, ...). The M3 routes exist regardless; variants default off. */
  m3?: M3Options;
}

/** Resolve protection.sensor (15.7): auto = strict/balanced -> always, permissive -> adaptive; none forces off. */
export function resolveSensor(cfg: LinkConfig): "always" | "adaptive" | "off" {
  const prot = cfg.protection as LinkConfig["protection"] & { sensor?: string };
  if (prot.challengeType === "none") return "off";
  const v = prot.sensor ?? "auto";
  if (v === "off") return "off";
  if (v === "always" || v === "adaptive") return v;
  return prot.mode === "permissive" ? "adaptive" : "always";
}

interface Snapshot {
  rid: string;
  slug: string;
  ip: string;
  ua: string;
  acceptLanguage: string;
  deviceId: string;
  prior: MockSignal[];
  mode: keyof typeof THRESHOLDS;
  ts: number;
  variant?: number;
}

export interface MockEdge {
  /** https://localhost:{port} */
  url: string;
  port: number;
  decisions: DevDecision[];
  /** The M3 state machine (counters for tests). */
  m3: MockM3;
  close(): Promise<void>;
}

/** Host of a destination URL; relative (edge-served) URLs such as the generated decoy have no host. */
function hostOf(u: string): string {
  try {
    return u.startsWith("/") ? "" : new URL(u).host;
  } catch {
    return "";
  }
}

function parseCookies(h: string | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  for (const part of (h ?? "").split(";")) {
    const i = part.indexOf("=");
    if (i > 0) out[part.slice(0, i).trim()] = part.slice(i + 1).trim();
  }
  return out;
}

/** Destination for an ALLOW: first targeting rule whose match is empty (any visitor), else the default. */
function destFor(cfg: LinkConfig): { url: string; kind: "destination" | "targeted" } {
  const rules = [...((cfg.targeting ?? []) as { priority: number; match?: Record<string, unknown>; destinationUrl: string }[])].sort((a, b) => b.priority - a.priority);
  const hit = rules.find((r) => !r.match || Object.keys(r.match).length === 0);
  return hit ? { url: hit.destinationUrl, kind: "targeted" } : { url: cfg.destinationUrl, kind: "destination" };
}

function challengePage(slug: string, nonce: string, token: string, kind: string): string {
  return `<!doctype html><html><head><meta charset="utf-8"><title>One moment</title></head><body data-ab-challenge="${kind}">
<noscript>Please enable JavaScript to continue.</noscript>
<script>
(function(){
  var b={s:${JSON.stringify(slug)},n:${JSON.stringify(nonce)},t:${JSON.stringify(token)}};
  setTimeout(function(){
    fetch('/__ab/c/verify',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(b)})
      .then(function(r){return r.json();}).then(function(j){ if(j&&j.url) location.replace(j.url); });
  },150);
})();
</script></body></html>`;
}

export async function startMockEdge(opts: MockEdgeOptions): Promise<MockEdge> {
  const redis = new Redis(opts.redisUrl, { maxRetriesPerRequest: 2, lazyConnect: false });
  const sub = new Redis(opts.redisUrl, { maxRetriesPerRequest: 2, enableReadyCheck: false });
  const secret = randomBytes(16);
  const decisions: DevDecision[] = [];
  const whitelists = new Map<string, string[]>();
  let wlVersion = "";

  const reloadWhitelist = async (): Promise<void> => {
    try {
      whitelists.clear();
      wlVersion = (await redis.get(WhitelistVersionKey)) ?? "";
    } catch {
      /* keep previous */
    }
  };
  const cidrsFor = async (orgId: string): Promise<string[]> => {
    let l = whitelists.get(orgId);
    if (!l) {
      l = [...(await redis.smembers(whitelistKey(orgId))), ...(await redis.smembers(whitelistKey("_global")))];
      whitelists.set(orgId, l);
    }
    return l;
  };
  await reloadWhitelist();
  await sub.subscribe(ConfigEventsChannel);
  sub.on("message", (_ch, msg) => {
    if (msg.includes("whitelist.changed")) void reloadWhitelist();
  });
  const poll = setInterval(() => {
    redis
      .get(WhitelistVersionKey)
      .then((v) => {
        if ((v ?? "") !== wlVersion) return reloadWhitelist();
        return undefined;
      })
      .catch(() => undefined);
  }, opts.pollMs ?? 2000);

  const pems = await selfsigned.generate([{ name: "commonName", value: "localhost" }], {
    days: 2,
    keySize: 2048,
    algorithm: "sha256",
    extensions: [{ name: "subjectAltName", altNames: [{ type: 2, value: "localhost" }, { type: 7, ip: "127.0.0.1" }] }],
  });

  const tokenKey = randomBytes(32);
  const weights = { ...DEFAULT_SENSOR_WEIGHTS, ...(opts.sensorWeights ?? {}) };
  const snapshots = new Map<string, Snapshot>();
  const scriptSeen = new Map<string, number>();
  const links = new Map<string, LinkConfig>();
  const ipHash = (ip: string): string => createHmac("sha256", tokenKey).update(ip).digest("hex").slice(0, 32);
  const pushDecision = (d: DevDecision): void => {
    decisions.push(d);
    if (decisions.length > 10000) decisions.shift();
  };
  const m3 = new MockM3(
    {
      tokenKey,
      push: pushDecision,
      links,
      ipHash,
      makeClearance: (did, iph) => makeClearance(did, iph),
      clientIp: (r) => ((r.headers["x-ab-test-client-ip"] as string | undefined) ?? parseCookies(r.headers["cookie"])["__ab_test_ip"] ?? r.socket.remoteAddress ?? "").replace(/^::ffff:/, ""),
      cookies: parseCookies,
      secure: opts.plainHttp ? "" : " Secure;",
    },
    opts.m3,
  );
  const variantCache = new Map<number, ReturnType<typeof variantScript>>();
  const variantFor = (id: number): ReturnType<typeof variantScript> => {
    let v = variantCache.get(id);
    if (!v) {
      v = variantScript(id, m3.variantSalt(id));
      variantCache.set(id, v);
    }
    return v;
  };
  /** Single-use snapshot (GETDEL semantics), 90 s TTL. */
  const takeSnapshot = (tid: string): Snapshot | undefined => {
    const sn = snapshots.get(tid);
    snapshots.delete(tid);
    return sn && Date.now() - sn.ts < 90_000 ? sn : undefined;
  };
  const makeClearance = (did: string, iph: string): string => {
    const body = Buffer.from(JSON.stringify({ iph, did, exp: Date.now() + 1_800_000 })).toString("base64url");
    return `${body}.${createHmac("sha256", tokenKey).update(`clr|${body}`).digest("base64url")}`;
  };
  const verifyClearance = (v: string | undefined, did: string | undefined, iph: string): boolean => {
    if (!v || !did) return false;
    const [body, sig] = v.split(".");
    if (!body || !sig || createHmac("sha256", tokenKey).update(`clr|${body}`).digest("base64url") !== sig) return false;
    try {
      const c = JSON.parse(Buffer.from(body, "base64url").toString("utf8")) as { iph: string; did: string; exp: number };
      return c.exp > Date.now() && c.iph === iph && c.did === did;
    } catch {
      return false;
    }
  };
  const sign = (slug: string, nonce: string): string => createHmac("sha256", secret).update(`${slug}.${nonce}`).digest("hex");
  const sleep = (ms: number): Promise<void> => new Promise((r) => setTimeout(r, ms));

  const secure = opts.plainHttp ? "" : " Secure;";
  const handler = (req: import("node:http").IncomingMessage, res: import("node:http").ServerResponse): void => {
    void (async () => {
      try {
        const u = new URL(req.url ?? "/", "https://localhost");
        const h: Record<string, string | undefined> = {};
        for (const [k, v] of Object.entries(req.headers)) h[k] = Array.isArray(v) ? v.join(", ") : v;

        if (u.pathname === "/__ab/dev/decisions") {
          const slug = u.searchParams.get("slug");
          const limit = Number(u.searchParams.get("limit") ?? "100");
          const items = decisions.filter((d) => !slug || d.slug === slug).slice(-limit);
          res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify(items));
          return;
        }
        if (u.pathname === "/__ab/c/verify" && req.method === "POST") {
          const chunks: Buffer[] = [];
          for await (const c of req) chunks.push(c as Buffer);
          const rawBody = Buffer.concat(chunks);
          const b = JSON.parse(rawBody.toString("utf8") || "{}") as { v?: number; s?: string; n?: string; t?: string };
          if (b.v === 1) {
            // M3 PoW verify: hand the body back to the M3 handler
            const { Readable } = await import("node:stream");
            const again = Object.assign(Readable.from([rawBody]), { headers: req.headers, method: req.method, url: req.url, socket: req.socket }) as unknown as import("node:http").IncomingMessage;
            if (await m3.handle(again, res, u, h)) return;
          }
          const raw = b.s ? await redis.get(linkKey(DefaultHostKey, b.s)) : null;
          if (!raw || !b.s || !b.n || b.t !== sign(b.s, b.n)) {
            res.writeHead(403, { "content-type": "application/json" }).end('{"error":"bad token"}');
            return;
          }
          const cfg = JSON.parse(raw) as LinkConfig;
          res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify({ url: destFor(cfg).url }));
          return;
        }
        if (u.pathname === "/healthz") {
          res.writeHead(200).end("ok");
          return;
        }
        const cookies = parseCookies(h["cookie"]);
        // ---- dev hook (15.13): simulated client IP for normally launched browsers ----
        if (u.pathname === "/__ab/dev/as-ip") {
          if (u.searchParams.get("clear") === "1") {
            res.writeHead(204, { "set-cookie": "__ab_test_ip=; Path=/; Max-Age=0; HttpOnly" }).end();
            return;
          }
          const ipq = u.searchParams.get("ip") ?? "";
          const next = u.searchParams.get("next") ?? "/";
          if (!/^[0-9a-fA-F:.]+$/.test(ipq) || !next.startsWith("/") || next.startsWith("//")) {
            res.writeHead(400).end("bad request");
            return;
          }
          res.writeHead(302, { "set-cookie": `__ab_test_ip=${ipq}; Path=/; HttpOnly`, location: next, "cache-control": "no-store" }).end();
          return;
        }
        const clientIp = (h["x-ab-test-client-ip"] ?? cookies["__ab_test_ip"] ?? req.socket.remoteAddress ?? "").replace(/^::ffff:/, "");

        // ---- M3 routes (16): challenge pages, beacon, pixel, honeypot, generated decoy, conversions, risk/login ----
        if ((u.pathname.startsWith("/__ab/c/") && u.pathname !== "/__ab/c/verify") || u.pathname.startsWith("/__ab/b") || u.pathname === "/__ab/px" || u.pathname.startsWith("/__ab/hp/") || u.pathname.startsWith("/__ab/d/") || u.pathname === "/__ab/dev/conversions" || u.pathname.startsWith("/v1/")) {
          if (await m3.handle(req, res, u, h)) return;
        }

        // ---- sensor routes (15.4) ----
        if (u.pathname.startsWith("/__ab/s/") && !opts.noSensor) {
          if (u.pathname === SENSOR_PATH && req.method === "GET") {
            const id = cookies["__ab_id"];
            if (id) scriptSeen.set(id, Date.now());
            if (h["if-none-match"] === SENSOR_ETAG) {
              res.writeHead(304, { etag: SENSOR_ETAG, "cache-control": "no-cache" }).end();
              return;
            }
            res.writeHead(200, { "content-type": "text/javascript; charset=utf-8", "cache-control": "no-cache", etag: SENSOR_ETAG }).end(SENSOR_SCRIPT);
            return;
          }
          const vm = /^\/__ab\/s\/mock1\.(\d+)\.js$/.exec(u.pathname);
          if (vm && req.method === "GET" && m3.opts.variants) {
            const id = Number(vm[1]);
            const did = cookies["__ab_id"];
            if (did) scriptSeen.set(did, Date.now());
            if (id >= VARIANTS) return void res.writeHead(404).end("not found");
            res.writeHead(200, { "content-type": "text/javascript; charset=utf-8", "cache-control": "no-cache" }).end(variantFor(id).script);
            return;
          }
          if (u.pathname === "/__ab/s/ping") {
            res.writeHead(204, { "cache-control": "no-store" }).end();
            return;
          }
          const m3On = opts.m3 !== undefined;
          const finish = (snap: Snapshot | undefined, extra: MockSignal[], sensorMs: number, lid: string | undefined, rid: string | undefined, kid = ""): { url: string; action: "ALLOW" | "DECEIVE" | "CHALLENGE"; outcome: string } => {
            const cfg0 = lid ? links.get(lid) : undefined;
            const decoy0 = cfg0 ? (cfg0.protection.decoyUrl ?? cfg0.orgDefaultDecoyUrl ?? `/__ab/d/${randomBytes(6).toString("base64url")}`) : "https://example.com/";
            const sigs = [...(snap?.prior ?? []), ...extra];
            if (m3On) sigs.push(m3.mlSignal(sigs));
            const z = BIAS + sigs.reduce((x, y) => x + y.points, 0);
            const risk = 100 / (1 + Math.exp(-z));
            const mode0 = snap?.mode ?? "balanced";
            const th = THRESHOLDS[mode0];
            const bot = sigs.some((x) => x.veto === "bot") || risk >= th.b;
            const top = sigs.filter((x) => x.points > 0).sort((x, y) => y.points - x.points)[0];
            const dest = cfg0 ? destFor(cfg0) : { url: decoy0, kind: "destination" as const };
            const rid0 = snap?.rid ?? rid ?? randomUUID();
            const ct = cfg0?.protection.challengeType;
            // escalation floor (16.1 step 2a): strict/balanced, an ALLOW with l3.auto.cdp fired becomes CHALLENGE (risk unchanged)
            const escalated = m3On && !bot && mode0 !== "permissive" && extra.some((x) => x.id === "l3.auto.cdp" && x.points > 0) ? "l3.auto.cdp" : undefined;
            const challenge = m3On && !bot && !!cfg0 && (ct === "pow" || ct === "interactive") && (risk >= th.c || escalated !== undefined);
            if (challenge && cfg0 && snap) {
              const ticket = m3.issuePow({ rid: rid0, slug: snap.slug, lid: cfg0.id, ip: snap.ip, mode: mode0, prior: sigs, from: "sensor", deviceId: snap.deviceId, risk });
              pushDecision({
                requestId: rid0, ts: new Date().toISOString(), slug: snap.slug, action: "CHALLENGE", outcome: "pow", risk: Math.round(risk * 10) / 10, category: "",
                destinationHost: "", challengeType: ct, signals: sigs.filter((x) => x.points !== 0).map((x) => ({ id: x.id, points: x.points, detail: x.id })), degraded: [],
                phase: "sensor", deviceHash: "", sensorMs, kid, reasons: escalated ? [`escalated by ${escalated}`] : [],
              });
              return { url: m3.powUrl(ticket), action: "CHALLENGE", outcome: "pow" };
            }
            // ambiguous (CHALLENGE band) with invisible/none -> ALLOW: M2 fail-open
            const action = bot || !cfg0 ? "DECEIVE" : "ALLOW";
            let url = action === "DECEIVE" ? decoy0 : dest.url;
            if (action === "ALLOW" && cfg0) url = m3.decorate(url, cfg0, rid0, { did: snap?.deviceId, iph: snap ? ipHash(snap.ip) : "", kid });
            const outcome = action === "DECEIVE" ? "decoy" : dest.kind;
            pushDecision({
              requestId: rid0,
              ts: new Date().toISOString(),
              slug: snap?.slug ?? cfg0?.slug ?? "",
              action,
              outcome,
              risk: Math.round(risk * 10) / 10,
              category: bot ? (top?.category ?? "") : "",
              destinationHost: hostOf(url),
              signals: sigs.filter((x) => x.points !== 0).map((x) => ({ id: x.id, points: x.points, detail: x.id })),
              degraded: [],
              phase: "sensor",
              deviceHash: "",
              sensorMs: sensorMs,
              kid,
              decoyKind: action === "DECEIVE" && url.startsWith("/__ab/d/") ? "generated" : undefined,
            });
            return { url, action, outcome };
          };
          if (u.pathname === "/__ab/s/collect" && req.method === "POST") {
            const chunks: Buffer[] = [];
            let size = 0;
            for await (const c of req) {
              size += (c as Buffer).length;
              if (size > 32768) break;
              chunks.push(c as Buffer);
            }
            let env: { t?: string; iv?: string; ct?: string; enc?: string; p?: unknown } = {};
            try {
              env = JSON.parse(Buffer.concat(chunks).toString("utf8")) as typeof env;
            } catch {
              /* invalid below */
            }
            const body = env.t ? verifyTicket(tokenKey, env.t) : undefined;
            const snap = body ? takeSnapshot(body.tid) : undefined;
            let payload = undefined as import("./mock-sensor.js").SensorPayload | undefined;
            if (body && snap) {
              if (env.enc === "none" && env.p && typeof env.p === "object") payload = env.p as typeof payload;
              else if (env.iv && env.ct) payload = decryptEnvelope(tokenKey, body.tid, env.iv, env.ct);
            }
            if (!body || !snap || !payload) {
              const r = finish(snap, [signalFor("l3.sensor.invalid", weights)], 0, body?.lid, body?.rid);
              res.writeHead(200, { "content-type": "application/json", "cache-control": "no-store" }).end(JSON.stringify({ u: r.url }));
              return;
            }
            const seenAt = scriptSeen.get(snap.deviceId);
            const chk = m3.sensorChecks(payload as Record<string, unknown>, body.tid, body.var, snap.ua);
            const extra = evaluateSensor(
              payload,
              { ua: snap.ua, acceptLanguage: snap.acceptLanguage, ip: snap.ip, scriptSeen: seenAt !== undefined && Date.now() - seenAt < 120_000, cookiePersisted: cookies["__ab_id"] === snap.deviceId, encNone: env.enc === "none" },
              weights,
            );
            extra.push(...chk.sigs);
            const r = finish(snap, extra, payload.dur ?? 0, body.lid, body.rid, chk.kid);
            const hdr: Record<string, string | string[]> = { "content-type": "application/json", "cache-control": "no-store" };
            if (r.action === "ALLOW") hdr["set-cookie"] = [`__ab_clr=${makeClearance(snap.deviceId, ipHash(clientIp))}; Path=/; HttpOnly;${secure} SameSite=Lax; Max-Age=1800`];
            res.writeHead(200, hdr).end(JSON.stringify({ u: r.url }));
            return;
          }
          if (u.pathname === "/__ab/s/nojs" && req.method === "GET") {
            const body = verifyTicket(tokenKey, u.searchParams.get("t") ?? "");
            const snap = body ? takeSnapshot(body.tid) : undefined;
            const r = finish(snap, [snap ? signalFor("l3.sensor.no_js", weights) : signalFor("l3.sensor.invalid", weights)], 0, body?.lid, body?.rid);
            res.writeHead(302, { location: r.url, "cache-control": "no-store" }).end();
            return;
          }
          res.writeHead(404).end("not found");
          return;
        }

        const slug = u.pathname.replace(/^\/+/, "");
        const raw = slug && !slug.includes("/") ? await redis.get(linkKey(DefaultHostKey, slug)) : null;
        if (!raw) {
          // browsers ask for /favicon.ico etc.: only slug-shaped paths count as probes
          if (/^[A-Za-z0-9_-]+$/.test(slug)) m3.noteNav(clientIp, slug, true);
          res.writeHead(404, { "content-type": "text/plain" }).end("not found");
          return;
        }
        const cfg = JSON.parse(raw) as LinkConfig;
        if (cfg.status !== "active") {
          res.writeHead(404).end("not found");
          return;
        }
        links.set(cfg.id, cfg);
        const ip = clientIp;
        const whitelisted = (await cidrsFor(cfg.orgId)).some((c) => cidrContains(c, ip));
        const clean: Record<string, string | undefined> = { ...h };
        delete clean["x-ab-test-client-ip"];
        const mode = cfg.protection.mode as keyof typeof THRESHOLDS;
        const deviceId = cookies["__ab_id"] ?? randomBytes(8).toString("hex");
        const ev = evaluate({
          extra: m3.requestSignals({ cfg, headers: h, ip, deviceId, authority: h["host"] ?? "", whitelisted }),
          ip,
          headers: clean,
          mode,
          challengeType: cfg.protection.challengeType,
          botAction: cfg.protection.botAction,
          whitelisted,
        });
        const requestId = randomUUID();
        const decoy = cfg.protection.decoyUrl ?? cfg.orgDefaultDecoyUrl ?? `/__ab/d/${randomBytes(6).toString("base64url")}`;
        const dest = destFor(cfg);

        // ---- two-phase flow (15.1) ----
        const sensorMode = opts.noSensor ? "off" : resolveSensor(cfg);
        const verifiedAgent = ev.signals.some((x) => x.veto === "allow");
        const botNow = ev.action === "DECEIVE" || ev.action === "BLOCK";
        const clearanceOk = verifyClearance(cookies["__ab_clr"], cookies["__ab_id"], ipHash(ip));
        let serveSensor = false;
        let action = ev.action;
        if (!ev.signals.length && ev.action === "WHITELIST") action = "WHITELIST";
        else if (!verifiedAgent && !botNow && ev.action !== "WHITELIST") {
          if (clearanceOk) action = "ALLOW";
          else if (sensorMode === "always" || (sensorMode === "adaptive" && ev.action === "CHALLENGE")) serveSensor = true;
        }
        const powFlow = action === "CHALLENGE" && !serveSensor && (cfg.protection.challengeType === "pow" || cfg.protection.challengeType === "interactive");
        const outcome = serveSensor
          ? "sensor"
          : { ALLOW: dest.kind, WHITELIST: dest.kind, CHALLENGE: powFlow ? "pow" : "challenge", DECEIVE: "decoy", BLOCK: cfg.protection.botAction === "tarpit" ? "tarpit" : "block" }[action];
        pushDecision({
          requestId,
          ts: new Date().toISOString(),
          slug,
          action: serveSensor ? ev.action : action,
          outcome,
          risk: Math.round(ev.risk * 10) / 10,
          category: ev.category,
          destinationHost: hostOf(action === "DECEIVE" ? decoy : dest.url),
          decoyKind: action === "DECEIVE" && decoy.startsWith("/__ab/d/") ? "generated" : undefined,
          challengeType: action === "CHALLENGE" && !serveSensor ? cfg.protection.challengeType : undefined,
          signals: ev.signals.filter((x) => x.points !== 0).map((x) => ({ id: x.id, points: x.points, detail: x.id })),
          degraded: [],
          phase: "request",
        });
        const debug = `action=${action}; risk=${ev.risk.toFixed(1)}; cat=${ev.category || "-"}; req=${requestId}${serveSensor ? "; out=sensor" : ""}`;
        const base: Record<string, string> = { "x-ab-debug": debug, "cache-control": "no-store" };
        if (serveSensor) {
          const tv = m3.pickVariant();
          const { ticket, tid } = makeTicket(tokenKey, { rid: requestId, lid: cfg.id, iph: ipHash(ip), ...(tv !== undefined ? { var: tv } : {}) });
          snapshots.set(tid, { rid: requestId, slug, ip, ua: h["user-agent"] ?? "", acceptLanguage: h["accept-language"] ?? "", deviceId, prior: ev.signals, mode, ts: Date.now(), variant: tv });
          const nonce = randomBytes(12).toString("base64url");
          const hdrs: Record<string, string | string[]> = {
            ...base,
            "content-type": "text/html; charset=utf-8",
            "content-security-policy": SENSOR_CSP(nonce),
            "x-robots-tag": "noindex",
            "referrer-policy": "no-referrer",
          };
          if (!cookies["__ab_id"]) hdrs["set-cookie"] = [`__ab_id=${deviceId}; Path=/; HttpOnly;${secure} SameSite=Lax; Max-Age=31536000`];
          const vs = tv !== undefined ? variantFor(tv) : undefined;
          res.writeHead(200, hdrs).end(sensorPage(ticket, envelopeKey(tokenKey, tid).toString("base64"), nonce, { variant: vs ? { id: tv as number, path: vs.path, hash: vs.hash } : undefined, extraBody: m3.anchors(requestId, ip) }));
          return;
        }
        switch (action) {
          case "ALLOW":
          case "WHITELIST":
            res.writeHead(302, { ...base, location: m3.decorate(dest.url, cfg, requestId, { did: deviceId, iph: ipHash(ip) }) }).end();
            break;
          case "DECEIVE":
            res.writeHead(302, { ...base, location: decoy }).end();
            break;
          case "BLOCK":
            if (cfg.protection.botAction === "tarpit") await sleep(1500);
            res.writeHead(403, { ...base, "content-type": "text/plain" }).end("Forbidden");
            break;
          case "CHALLENGE": {
            if (powFlow) {
              const ticket = m3.issuePow({ rid: requestId, slug, lid: cfg.id, ip, mode, prior: ev.signals, from: "request", deviceId, risk: ev.risk });
              const pn = randomBytes(9).toString("base64url");
              res
                .writeHead(200, { ...base, "content-type": "text/html; charset=utf-8", "x-robots-tag": "noindex", "content-security-policy": challengeCsp(pn) })
                .end(m3.powPageHtml(ticket, pn, requestId, ip));
              break;
            }
            const nonce = randomBytes(8).toString("hex");
            res
              .writeHead(200, { ...base, "content-type": "text/html; charset=utf-8" })
              .end(challengePage(slug, nonce, sign(slug, nonce), cfg.protection.challengeType));
            break;
          }
        }
      } catch {
        if (!res.headersSent) res.writeHead(500).end("error");
      }
    })();
  };
  const server: Server = (opts.plainHttp ? createHttpServer(handler) : createHttpsServer({ key: pems.private, cert: pems.cert }, handler)) as unknown as Server;

  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(opts.port ?? 0, opts.bind ?? "127.0.0.1", resolve);
  });
  const port = (server.address() as AddressInfo).port;
  return {
    url: `${opts.plainHttp ? "http" : "https"}://localhost:${port}`,
    port,
    decisions,
    m3,
    async close() {
      clearInterval(poll);
      server.closeAllConnections();
      await new Promise<void>((r) => server.close(() => r()));
      sub.disconnect();
      redis.disconnect();
    },
  };
}

// CLI: npm run mock-edge -w testing/harness -- --port 8444 --redis redis://localhost:6379/13
if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) {
  const args = process.argv.slice(2);
  const get = (k: string, d: string): string => {
    const i = args.indexOf(`--${k}`);
    return i >= 0 ? (args[i + 1] ?? d) : d;
  };
  const edge = await startMockEdge({ port: Number(get("port", "8443")), redisUrl: get("redis", "redis://localhost:6379/13"), bind: get("bind", "127.0.0.1") });
  console.log(`mock edge listening on ${edge.url}`);
  process.on("SIGINT", () => void edge.close().then(() => process.exit(0)));
}
