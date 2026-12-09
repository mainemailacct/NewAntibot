// Landing beacon in headless Chromium, Firefox and WebKit: a third-party landing page (origin A, strict CSP) loads the beacon
// `async` from the edge stand-in (origin B) and sends exactly one text/plain beacon when the page is left.
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { chromium, firefox, webkit, type Browser } from "playwright";
import { createServer, type IncomingMessage, type Server } from "node:http";
import { readFileSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createHash } from "node:crypto";
import type { AddressInfo } from "node:net";
import { Ajv2020 } from "ajv/dist/2020.js";
import { build } from "../../scripts/build.mjs";
import { readJson } from "../helpers/schema.js";

interface Hit { method: string; path: string; type: string | undefined; cookie: string | undefined; origin: string | undefined; body: string }
let outDir = "";
let beaconJs = Buffer.alloc(0);
let sri = "";
let edge: Server;
let landing: Server;
let edgePort = 0;
let landingPort = 0;
const hits: Hit[] = [];

const readBody = (req: IncomingMessage): Promise<string> =>
  new Promise((resolve) => {
    const c: Buffer[] = [];
    req.on("data", (d: Buffer) => c.push(d));
    req.on("end", () => resolve(Buffer.concat(c).toString("utf8")));
  });

beforeAll(async () => {
  outDir = mkdtempSync(join(tmpdir(), "ab-beacon-"));
  const r = await build({ outDir });
  beaconJs = readFileSync(r.beaconPath);
  sri = r.manifest.beacon.sri;
  expect(sri).toBe("sha384-" + createHash("sha384").update(beaconJs).digest("base64"));
  edge = createServer((req, res) => {
    void (async () => {
      const url = new URL(req.url ?? "/", "http://x");
      if (url.pathname === "/__ab/b.js") {
        res.writeHead(200, { "content-type": "application/javascript", "cache-control": "public, max-age=3600", "access-control-allow-origin": "*" });
        res.end(beaconJs);
        return;
      }
      if (url.pathname === "/__ab/b/collect") {
        hits.push({ method: req.method ?? "", path: url.pathname, type: req.headers["content-type"], cookie: req.headers.cookie, origin: req.headers.origin, body: await readBody(req) });
        res.writeHead(204);
        res.end();
        return;
      }
      res.writeHead(404);
      res.end();
    })();
  });
  await new Promise<void>((r2) => edge.listen(0, "127.0.0.1", r2));
  edgePort = (edge.address() as AddressInfo).port;
  landing = createServer((req, res) => {
    const url = new URL(req.url ?? "/", "http://x");
    const param = url.searchParams.get("p");
    const edgeOrigin = `http://127.0.0.1:${edgePort}`;
    // Strict CSP of an operator page: scripts only from the edge origin (no inline), connections only to it.
    res.writeHead(200, {
      "content-type": "text/html; charset=utf-8",
      "content-security-policy": `default-src 'none'; script-src ${edgeOrigin}; connect-src ${edgeOrigin}; style-src 'unsafe-inline'; base-uri 'none'`,
    });
    res.end(
      `<!doctype html><html><head><meta charset="utf-8"><title>landing</title></head><body style="margin:0">` +
        `<button id="b" style="position:absolute;left:300px;top:200px;width:120px;height:40px">Buy</button>` +
        `<script async src="${edgeOrigin}/__ab/b.js" integrity="${sri}" crossorigin="anonymous"${param ? ` data-param="${param}"` : ""}></script></body></html>`,
    );
  });
  await new Promise<void>((r2) => landing.listen(0, "localhost", r2));
  landingPort = (landing.address() as AddressInfo).port;
});
afterAll(async () => {
  await new Promise((r) => edge.close(r));
  await new Promise((r) => landing.close(r));
  if (outDir) rmSync(outDir, { recursive: true, force: true });
});

const ajv = new Ajv2020({ allErrors: true, strict: false });
ajv.addSchema(readJson("contracts/schemas/sensor-payload.schema.json") as object);
const validate = ajv.compile(readJson("contracts/schemas/beacon-payload.schema.json") as object);
const waitHits = async (n: number, ms = 5000): Promise<void> => {
  const t0 = Date.now();
  while (hits.length < n && Date.now() - t0 < ms) await new Promise((r) => setTimeout(r, 50));
};

for (const [name, type] of [["chromium", chromium], ["firefox", firefox], ["webkit", webkit]] as const) {
  describe(`beacon ${name} (headless)`, () => {
    let browser: Browser;
    beforeAll(async () => {
      browser = await type.launch({ headless: true });
    });
    afterAll(async () => {
      await browser?.close();
    });

    it("records behaviour and sends exactly one text/plain beacon on page leave; no globals, no violations, no cookies", async () => {
      hits.length = 0;
      const ctx = await browser.newContext({ viewport: { width: 800, height: 600 } });
      const page = await ctx.newPage();
      const problems: string[] = [];
      page.on("console", (m) => {
        if (m.type() === "error" && !/favicon/i.test(m.text())) problems.push(m.text());
      });
      page.on("pageerror", (e) => problems.push(String(e)));
      await page.addInitScript(() => {
        (window as unknown as Record<string, unknown>)["__before"] = Object.getOwnPropertyNames(window);
        document.addEventListener("securitypolicyviolation", (e) => problems_push(`${e.violatedDirective} ${e.blockedURI}`));
        const v: string[] = [];
        (window as unknown as Record<string, unknown>)["__viol"] = v;
        function problems_push(s: string): void {
          v.push(s);
        }
      });
      await page.goto(`http://localhost:${landingPort}/p?ab_cid=Y2lkLXRlc3Q.0123456789abcdef`);
      await page.waitForLoadState("load");
      await page.waitForFunction(() => performance.getEntriesByType("resource").some((e) => e.name.includes("/__ab/b.js")));
      await page.waitForTimeout(150);
      await page.mouse.move(40, 40);
      await page.mouse.move(360, 220, { steps: 20 });
      await page.mouse.down();
      await page.mouse.up();
      const leaked = await page.evaluate(() => {
        const w = window as unknown as Record<string, unknown>;
        const before = new Set(w["__before"] as string[]);
        return Object.getOwnPropertyNames(window).filter((k) => !before.has(k) && k !== "__before" && k !== "__viol");
      });
      const violations = await page.evaluate(() => (window as unknown as Record<string, string[]>)["__viol"]);
      expect(hits).toHaveLength(0); // nothing is sent while the page is open
      await page.goto("about:blank");
      await waitHits(1);
      await page.waitForTimeout(300);
      expect(hits).toHaveLength(1);
      const h = hits[0]!;
      expect(h.method).toBe("POST");
      expect(h.type).toMatch(/^text\/plain/);
      expect(h.cookie).toBeUndefined();
      expect(h.body.length).toBeLessThan(8 * 1024);
      const body = JSON.parse(h.body) as { v: number; cid: string; l6: { events: { trusted: number; untrusted: number }; pointer: { n: number }; clicks: { n: number } }; nav: { views: number; dwellMs: number; visible: boolean } };
      expect(validate(body), JSON.stringify(validate.errors)).toBe(true);
      expect(body.cid).toBe("Y2lkLXRlc3Q.0123456789abcdef");
      expect(body.l6.events.trusted).toBeGreaterThanOrEqual(20);
      expect(body.l6.events.untrusted).toBe(0);
      expect(body.l6.pointer.n).toBeGreaterThanOrEqual(20);
      expect(body.nav).toMatchObject({ views: 1, visible: true });
      expect(body.nav.dwellMs).toBeGreaterThan(100);
      console.log(`BEACON ${name} bytes=${h.body.length} dwellMs=${body.nav.dwellMs} origin=${String(h.origin)} types=${JSON.stringify((body.l6 as { events: { types?: string[] } }).events.types)}`);
      expect(leaked).toEqual([]);
      expect((violations ?? []).filter((v) => !/favicon/i.test(v))).toEqual([]); // Firefox requests /favicon.ico itself (img-src blocked by the strict CSP)
      expect(problems).toEqual([]);
      expect(await ctx.cookies()).toEqual([]);
      await ctx.close();
    });

    it("does nothing without a click id", async () => {
      hits.length = 0;
      const ctx = await browser.newContext();
      const page = await ctx.newPage();
      const problems: string[] = [];
      page.on("pageerror", (e) => problems.push(String(e)));
      await page.goto(`http://localhost:${landingPort}/p?other=1`);
      await page.waitForLoadState("load");
      await page.waitForFunction(() => performance.getEntriesByType("resource").some((e) => e.name.includes("/__ab/b.js")));
      await page.mouse.move(100, 100, { steps: 5 });
      await page.goto("about:blank");
      await page.waitForTimeout(500);
      expect(hits).toHaveLength(0);
      expect(problems).toEqual([]);
      await ctx.close();
    });

    it("reads the click id from the parameter named by data-param", async () => {
      hits.length = 0;
      const ctx = await browser.newContext();
      const page = await ctx.newPage();
      await page.goto(`http://localhost:${landingPort}/p?p=clk&clk=abc.def123&ab_cid=ignored.xx`);
      await page.waitForFunction(() => performance.getEntriesByType("resource").some((e) => e.name.includes("/__ab/b.js")));
      await page.waitForTimeout(100);
      await page.goto("about:blank");
      await waitHits(1);
      expect(hits).toHaveLength(1);
      expect((JSON.parse(hits[0]!.body) as { cid: string }).cid).toBe("abc.def123");
      await ctx.close();
    });
  });
}
