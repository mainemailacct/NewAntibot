// Headless screenshots of the six Grafana dashboards + one Tempo trace.
// Usage: node infra/grafana/screenshots.mjs <grafanaBase> <outDir> [traceId]
// Always headless (no visible window).
import { chromium } from "playwright";
import { mkdirSync } from "node:fs";

const [base = "http://127.0.0.1:3001", out = "docs/reports/m4/observability", traceId] = process.argv.slice(2);
const dashboards = [
  ["ab-edge-overview", "edge-overview"], ["ab-decisions", "decisions"], ["ab-signals", "signals"],
  ["ab-funnel", "funnel"], ["ab-ingest", "ingest-nats"], ["ab-api", "api"],
];
mkdirSync(out, { recursive: true });
const browser = await chromium.launch({ headless: true });
try {
  const auth = Buffer.from(`admin:${process.env.GRAFANA_PASSWORD ?? "admin"}`).toString("base64");
  const ctx = await browser.newContext({ viewport: { width: 1600, height: 2300 }, extraHTTPHeaders: { Authorization: `Basic ${auth}` } });
  const page = await ctx.newPage();
  for (const [uid, name] of dashboards) {
    await page.goto(`${base}/d/${uid}?orgId=1&from=now-30m&to=now&kiosk`, { waitUntil: "networkidle" });
    await page.waitForTimeout(6000);
    await page.screenshot({ path: `${out}/${name}.png`, fullPage: false });
    console.log("shot", name);
  }
  if (traceId) {
    const left = encodeURIComponent(JSON.stringify({ datasource: "ab-tempo", queries: [{ refId: "A", queryType: "traceql", query: traceId }], range: { from: "now-1h", to: "now" } }));
    await page.goto(`${base}/explore?orgId=1&left=${left}`, { waitUntil: "networkidle" });
    await page.waitForTimeout(6000);
    await page.screenshot({ path: `${out}/trace-edge-ingest.png`, fullPage: false });
    console.log("shot trace");
  }
} finally {
  await browser.close();
}
