import { createCipheriv, createDecipheriv, createHash, createHmac, randomBytes } from "node:crypto";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { readFileSync } from "node:fs";
import type { AddressInfo } from "node:net";
import { sensorCsp, type SensorBootstrap } from "@antibot/contracts";
import { validateEnvelope, validatePayload } from "./schema.js";

export const TOKEN_KEY = "dev-only-token-key-0123456789abcdef";
const hmac = (m: string): Buffer => createHmac("sha256", TOKEN_KEY).update(m, "utf8").digest();
const b64u = (b: Buffer): string => b.toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

export interface Collected {
  at: number;
  tid: string;
  envelopeErrors: string[];
  payloadErrors: string[];
  payload: Record<string, unknown> | null;
  enc: "gcm" | "none";
  bytes: number;
  cookie: string | undefined;
}

export interface TestServer {
  origin: string;
  port: number;
  collected: Collected[];
  collectAttempts: number;
  hits: Array<{ at: number; method: string; path: string }>;
  htmlAt: number[];
  /** Number of initial /collect POSTs to answer 500 (retry testing); Infinity = always fail. */
  failCollect: number;
  stun: string | null;
  close(): Promise<void>;
}

/** Create the ticket + bootstrap for one page load (architecture 15.4). */
export function makeBoot(stun: string | null): { boot: SensorBootstrap; tid: string } {
  const tid = b64u(randomBytes(16));
  const json = JSON.stringify({ tid, rid: "req-test", lid: "link-test", iph: "0".repeat(32), exp: Math.floor(Date.now() / 1000) + 60 });
  const ticket = b64u(Buffer.from(json)) + "." + b64u(hmac("ab-sensor-t1|" + json));
  const k = hmac("ab-sensor-k1|" + tid).toString("base64");
  return { boot: { t: ticket, k, s: stun }, tid };
}

function readBody(req: IncomingMessage): Promise<Buffer> {
  return new Promise((resolve) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => resolve(Buffer.concat(chunks)));
  });
}

/** Local edge stand-in serving the sensor page with the contract markup and CSP. */
export async function startServer(bundlePath: string, opts: { stun?: string | null } = {}): Promise<TestServer> {
  const js = readFileSync(bundlePath);
  const jsName = bundlePath.split(/[\\/]/).pop() as string;
  const buildId = /sensor\.([0-9a-f]+)\.js/.exec(jsName)?.[1] ?? "dev";
  const sri = "sha384-" + createHash("sha384").update(js).digest("base64");
  const etag = '"' + createHash("sha256").update(js).digest("hex").slice(0, 16) + '"';
  const state: TestServer = {
    origin: "",
    port: 0,
    collected: [],
    collectAttempts: 0,
    hits: [],
    htmlAt: [],
    failCollect: 0,
    stun: opts.stun ?? null,
    close: async () => undefined,
  };
  const pending = new Map<string, string>(); // tid -> key b64

  const handle = async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    const url = new URL(req.url ?? "/", "http://x");
    state.hits.push({ at: Date.now(), method: req.method ?? "", path: url.pathname });
    if (url.pathname === "/go") {
      const { boot, tid } = makeBoot(state.stun);
      pending.set(tid, boot.k);
      const nonce = b64u(randomBytes(12));
      state.htmlAt.push(Date.now());
      res.writeHead(200, {
        "content-type": "text/html; charset=utf-8",
        "content-security-policy": sensorCsp(nonce),
        "cache-control": "no-store",
        "referrer-policy": "no-referrer",
        "x-robots-tag": "noindex",
      });
      res.end(
        `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="robots" content="noindex"><meta name="viewport" content="width=device-width,initial-scale=1"><title>&nbsp;</title></head><body>` +
          `<script id="ab-boot" type="application/json">${JSON.stringify(boot)}</script>` +
          `<script nonce="${nonce}" src="/__ab/s/${buildId}.js" integrity="${sri}" crossorigin="anonymous" defer></script>` +
          `<noscript><a href="/__ab/s/nojs?t=${boot.t}">Continue</a></noscript></body></html>`,
      );
      return;
    }
    if (url.pathname === `/__ab/s/${buildId}.js`) {
      if (req.headers["if-none-match"] === etag) {
        res.writeHead(304, { etag, "cache-control": "no-cache" });
        res.end();
        return;
      }
      res.writeHead(200, { "content-type": "application/javascript", etag, "cache-control": "no-cache" });
      res.end(js);
      return;
    }
    if (url.pathname === "/__ab/s/ping") {
      res.writeHead(204);
      res.end();
      return;
    }
    if (url.pathname === "/__ab/s/collect" && req.method === "POST") {
      state.collectAttempts++;
      const body = await readBody(req);
      if (state.collectAttempts <= state.failCollect) {
        res.writeHead(500);
        res.end("fail");
        return;
      }
      const rec: Collected = { at: Date.now(), tid: "", envelopeErrors: [], payloadErrors: [], payload: null, enc: "gcm", bytes: body.length, cookie: req.headers.cookie };
      try {
        const env = JSON.parse(body.toString("utf8")) as Record<string, unknown>;
        rec.envelopeErrors = validateEnvelope(env);
        if (body.length > 32 * 1024) rec.envelopeErrors.push("envelope > 32KB");
        const t = String(env["t"] ?? "");
        const json = Buffer.from(t.split(".")[0] ?? "", "base64url").toString("utf8");
        rec.tid = (JSON.parse(json) as { tid: string }).tid;
        if (env["enc"] === "none") {
          rec.enc = "none";
          rec.payload = env["p"] as Record<string, unknown>;
        } else {
          const key = Buffer.from(pending.get(rec.tid) ?? "", "base64");
          const raw = Buffer.from(String(env["ct"]), "base64");
          const d = createDecipheriv("aes-256-gcm", key, Buffer.from(String(env["iv"]), "base64"));
          d.setAAD(Buffer.from(rec.tid));
          d.setAuthTag(raw.subarray(raw.length - 16));
          const pt = Buffer.concat([d.update(raw.subarray(0, raw.length - 16)), d.final()]);
          if (pt.length > 32 * 1024) rec.payloadErrors.push("payload > 32KB");
          rec.payload = JSON.parse(pt.toString("utf8")) as Record<string, unknown>;
        }
        rec.payloadErrors.push(...validatePayload(rec.payload));
      } catch (e) {
        rec.envelopeErrors.push("decode: " + String(e));
      }
      state.collected.push(rec);
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ u: "/done" }));
      return;
    }
    if (url.pathname === "/done" || url.pathname === "/__ab/s/nojs") {
      res.writeHead(200, { "content-type": "text/html" });
      res.end(`<!doctype html><title>${url.pathname}</title><p>${url.pathname}`);
      return;
    }
    res.writeHead(404);
    res.end();
  };

  const server: Server = createServer((req, res) => {
    handle(req, res).catch(() => {
      res.writeHead(500);
      res.end();
    });
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  state.port = (server.address() as AddressInfo).port;
  state.origin = `http://localhost:${state.port}`;
  state.close = () => new Promise<void>((r) => server.close(() => r()));
  return state;
}

/** AES-GCM helper used by tests to craft envelopes (kept next to the server for symmetry). */
export function encryptFor(boot: SensorBootstrap, tid: string, plaintext: string, iv = randomBytes(12)): { iv: Buffer; ct: Buffer } {
  const c = createCipheriv("aes-256-gcm", Buffer.from(boot.k, "base64"), iv);
  c.setAAD(Buffer.from(tid));
  const ct = Buffer.concat([c.update(plaintext, "utf8"), c.final(), c.getAuthTag()]);
  return { iv, ct };
}
