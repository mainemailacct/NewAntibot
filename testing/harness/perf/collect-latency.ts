// Collect latency with a client that writes headers+body in one segment (avoids the 40 ms Nagle/delayed-ACK artefact of k6's Go client).
//   npx tsx perf/collect-latency.ts <slug> [n] [concurrency]
import https from "node:https";
import { buildEnvelope, cleanChromePayload, parseSensorPage } from "../src/clients/forge.js";
import { CHROME_HEADERS } from "../src/clients/headers.js";
const [slug, nStr = "2000", cStr = "4"] = process.argv.slice(2);
const agent = new https.Agent({ keepAlive: true, rejectUnauthorized: false, maxSockets: Number(cStr) });
function req(method: string, path: string, headers: Record<string, string>, body?: string): Promise<{ status: number; body: string; ms: number }> {
  return new Promise((res, rej) => {
    const t = performance.now();
    const r = https.request({ host: "localhost", port: 8443, path, method, agent, headers: { ...headers, ...(body ? { "content-length": String(Buffer.byteLength(body)) } : {}) } }, (x) => {
      const c: Buffer[] = []; x.on("data", (d) => c.push(d)); x.on("end", () => res({ status: x.statusCode ?? 0, body: Buffer.concat(c).toString(), ms: performance.now() - t }));
    });
    r.on("error", rej); r.setNoDelay(true); r.end(body);
  });
}
const lat: number[] = []; let ok = 0, bad = 0, left = Number(nStr);
async function worker() {
  while (left-- > 0) {
    const p = await req("GET", `/${slug}`, CHROME_HEADERS);
    const b = parseSensorPage(p.body);
    if (!b.ticket || !b.key) { bad++; continue; }
    const body = JSON.stringify(buildEnvelope(b.ticket, b.key, cleanChromePayload("perf")));
    const r = await req("POST", "/__ab/s/collect", { "content-type": "application/json", "user-agent": CHROME_HEADERS["User-Agent"]! }, body);
    lat.push(r.ms); if (r.status === 200) ok++;
    else bad++;
  }
}
await Promise.all(Array.from({ length: Number(cStr) }, worker));
lat.sort((a, b) => a - b); const q = (p: number) => lat[Math.min(lat.length - 1, Math.floor(lat.length * p))]!.toFixed(1);
console.log(JSON.stringify({ n: lat.length, ok, bad, concurrency: Number(cStr), client_ms: { p50: q(0.5), p90: q(0.9), p99: q(0.99), max: lat[lat.length - 1]!.toFixed(1) } }));
agent.destroy();
