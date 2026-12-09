// Font detection parity (canvas metrics vs the M2 DOM method) and the OffscreenCanvas-worker CSP check, headless in all three engines.
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { chromium, firefox, webkit } from "playwright";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { build as esbuild } from "esbuild";
import { sensorCsp } from "@antibot/contracts";

const here = dirname(fileURLToPath(import.meta.url));
let script = "";
let srv: Server;
let origin = "";
let cspMode: "sensor" | "proposed" = "sensor";
beforeAll(async () => {
  const r = await esbuild({
    stdin: { contents: `import {detectFonts} from "./src/probes/l4.ts"; globalThis.__fonts = detectFonts;`, resolveDir: join(here, "..", ".."), loader: "ts" },
    bundle: true, format: "iife", write: false, target: "es2019",
  });
  script = r.outputFiles[0]!.text;
  srv = createServer((req, res) => {
    if (req.url === "/w.js") {
      res.writeHead(200, { "content-type": "application/javascript" });
      res.end("postMessage('hi')");
      return;
    }
    const csp = sensorCsp("abcdef");
    res.writeHead(200, { "content-type": "text/html", "content-security-policy": cspMode === "sensor" ? csp : csp + "; worker-src blob: 'self'" });
    res.end("<!doctype html><title>x</title><body>x");
  });
  await new Promise<void>((r2) => srv.listen(0, "localhost", r2));
  origin = `http://localhost:${(srv.address() as AddressInfo).port}`;
});
afterAll(async () => {
  await new Promise((r) => srv.close(r));
});

for (const [name, type] of [["chromium", chromium], ["firefox", firefox], ["webkit", webkit]] as const) {
  describe(`fonts + worker CSP ${name} (headless)`, () => {
    it("font detection parity: canvas metrics find exactly the fonts the DOM method finds, deterministically", async () => {
      const browser = await type.launch({ headless: true });
      try {
        const page = await browser.newPage();
        await page.goto(origin + "/");
        await page.evaluate(script);
        const r = await page.evaluate(() => {
          const f = (globalThis as unknown as { __fonts: (m: string) => { h: string; n: number; found: string[] } }).__fonts;
          const t = (m: string): [{ h: string; n: number; found: string[] }, number] => { const a = performance.now(); const v = f(m); return [v, performance.now() - a]; };
          const [c1, cMs1] = t("canvas");
          const [d1, dMs1] = t("dom");
          const [c2, cMs2] = t("canvas");
          const [d2, dMs2] = t("dom");
          return { c1, c2, d1, d2, ms: { canvasCold: cMs1, domWarm: dMs1, canvasWarm: cMs2, domWarm2: dMs2 } };
        });
        console.log(`FONTS ${name} n=${r.c1.n} h=${r.c1.h} ms=${JSON.stringify(Object.fromEntries(Object.entries(r.ms).map(([k, v]) => [k, Math.round(v * 10) / 10])))}`);
        expect(r.c1.found).toEqual(r.d1.found);
        expect(r.c2).toEqual(r.c1);
        expect(r.d2).toEqual(r.d1);
        expect(r.c1.h).toMatch(/^[0-9a-f]{16}$/);
      } finally {
        await browser.close();
      }
    });

    it("documents whether a Worker (OffscreenCanvas) is allowed by the sensor-page CSP", async () => {
      const browser = await type.launch({ headless: true });
      const out: Record<string, Record<string, string>> = {};
      try {
        for (const mode of ["sensor", "proposed"] as const) {
          cspMode = mode;
          const page = await browser.newPage();
          await page.goto(origin + "/");
          const res = await page.evaluate(async () => {
            const viol: string[] = [];
            document.addEventListener("securitypolicyviolation", (e) => viol.push(e.violatedDirective));
            const tryWorker = (label: string, make: () => string): Promise<string> =>
              new Promise((resolve) => {
                try {
                  const w = new Worker(make());
                  const t = setTimeout(() => resolve("blocked(timeout)"), 1500);
                  w.onmessage = () => { clearTimeout(t); w.terminate(); resolve("allowed"); };
                  w.onerror = () => { clearTimeout(t); resolve("blocked(error)"); };
                } catch (e) {
                  resolve("blocked(" + (e as Error).name + ")");
                }
                void label;
              });
            const blob = await tryWorker("blob", () => URL.createObjectURL(new Blob(["postMessage(1)"], { type: "text/javascript" })));
            const data = await tryWorker("data", () => "data:text/javascript,postMessage(1)");
            const self = await tryWorker("self", () => "/w.js");
            return { blob, data, self, offscreen: typeof OffscreenCanvas !== "undefined", violations: viol.slice(0, 4) };
          });
          out[mode] = res as unknown as Record<string, string>;
          await page.close();
        }
        console.log(`WORKER-CSP ${name} ${JSON.stringify(out)}`);
        // the sensor page CSP (script-src nonce only) never allows a worker script: the main-thread path is the only one available today
        expect(out["sensor"]).toMatchObject({ blob: expect.stringMatching(/^blocked/), data: expect.stringMatching(/^blocked/), self: expect.stringMatching(/^blocked/) });
      } finally {
        await browser.close();
      }
    });
  });
}
