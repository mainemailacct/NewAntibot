// Local alert receivers for scripts/m3-e2e.mjs (T-041). Run INSIDE the isolated api container (so `localhost` is loopback, which the
// webhook SSRF guard allows with AB_ENV=dev):  docker compose -p abm3 exec -d api node /tmp/m3-e2e-receivers.mjs
//   webhook  127.0.0.1:39911  POST /hook  -> verifies X-Antibot-Signature (t=<unix>,v1=<hex HMAC-SHA256(secret, t.body)>) with $HOOK_SECRET, appends to /tmp/webhook.log
//   telegram 127.0.0.1:39912  fake Bot API base (AB_TELEGRAM_API_BASE=http://localhost:39912) -> {"ok":true}, appends the path (token redacted) to /tmp/telegram.log
import { createServer } from "node:http";
import { createHmac, timingSafeEqual } from "node:crypto";
import { appendFileSync } from "node:fs";

const SECRET = process.env.HOOK_SECRET ?? "";
createServer((q, r) => {
  const ch = []; q.on("data", (d) => ch.push(d)); q.on("end", () => {
    const body = Buffer.concat(ch).toString("utf8"); const sig = String(q.headers["x-antibot-signature"] ?? "");
    const m = /^t=(\d+),v1=([0-9a-f]{64})$/.exec(sig);
    let valid = false;
    if (m && SECRET) { const mac = createHmac("sha256", SECRET).update(`${m[1]}.${body}`).digest(); valid = timingSafeEqual(mac, Buffer.from(m[2], "hex")); }
    let type = ""; try { type = JSON.parse(body).type; } catch { /* ignore */ }
    appendFileSync("/tmp/webhook.log", JSON.stringify({ at: new Date().toISOString(), path: q.url, sigHeader: sig ? sig.replace(/v1=.*/, "v1=<hmac>") : "", validSignature: valid, type, bytes: body.length }) + "\n");
    r.statusCode = 200; r.end("ok");
  });
}).listen(39911, "127.0.0.1");
createServer((q, r) => {
  appendFileSync("/tmp/telegram.log", JSON.stringify({ at: new Date().toISOString(), path: (q.url ?? "").replace(/bot[^/]+/, "bot<token>"), method: q.method }) + "\n");
  q.resume(); r.setHeader("content-type", "application/json"); r.end(JSON.stringify({ ok: true, result: { message_id: 1 } }));
}).listen(39912, "127.0.0.1");
console.log("receivers up");
