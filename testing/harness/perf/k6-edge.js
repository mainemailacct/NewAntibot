/* global __ENV */
// k6 load test against the real edge: mixed bot/human-like request headers.
// Host: localhost is sent because host.docker.internal is not a default host of the edge.
//   docker run --rm -i -e SLUG=demo-balanced -e VUS=64 -e DURATION=90s grafana/k6 run - < testing/harness/perf/k6-edge.js
import http from "k6/http";
import { check } from "k6";

export const options = {
  insecureSkipTLSVerify: true,
  scenarios: { mixed: { executor: "constant-vus", vus: Number(__ENV.VUS || 64), duration: __ENV.DURATION || "90s" } },
  thresholds: { http_req_duration: ["p(99)<250"] },
};
const CHROME = {
  "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
  Accept: "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
  "Accept-Language": "en-US,en;q=0.9", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Site": "none", "Sec-Fetch-Dest": "document", "Upgrade-Insecure-Requests": "1",
};
const SAFARI = { "User-Agent": "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1", Accept: "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8", "Accept-Language": "en-US,en;q=0.9" };
const CURL = { "User-Agent": "curl/8.5.0", Accept: "*/*" };
const PY = { "User-Agent": "python-requests/2.32.3", Accept: "*/*", "Accept-Encoding": "gzip, deflate" };
const GBOT = { "User-Agent": "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)" };
const MIX = [CHROME, CHROME, SAFARI, CURL, PY, GBOT];
export default function () {
  const h = MIX[Math.floor(Math.random() * MIX.length)];
  const r = http.get(`https://host.docker.internal:8443/${__ENV.SLUG || "demo-balanced"}`, { headers: Object.assign({ Host: "localhost" }, h), redirects: 0 });
  check(r, { "302 or 200": (x) => x.status === 302 || x.status === 200 });
}
