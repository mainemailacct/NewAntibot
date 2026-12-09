// Behaviour module in real engines (headless Chromium, Firefox, WebKit; never a window) and what CDP / protocol-driven input looks like.
// The BEHAVIOR lines printed here are the measured table in README "CDP-driven input" (T-034 thresholds).
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { chromium, firefox, webkit, type Browser, type BrowserType, type Page } from "playwright";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { build as esbuild } from "esbuild";
import type { Behavior } from "@antibot/contracts";
import { validatePayload } from "../helpers/schema.js";

const here = dirname(fileURLToPath(import.meta.url));
let script = "";
beforeAll(async () => {
  const r = await esbuild({
    stdin: { contents: `import {startBehavior} from "./src/behavior/index.ts"; globalThis.__abBeh = startBehavior;`, resolveDir: join(here, "..", ".."), loader: "ts" },
    bundle: true, format: "iife", write: false, target: "es2019",
  });
  script = r.outputFiles[0]!.text;
});

const PAGE = `<!doctype html><body style="margin:0"><button id="btn" style="position:absolute;left:400px;top:300px;width:120px;height:40px">go</button><input id="inp" style="position:absolute;left:100px;top:100px"><div style="height:3000px"></div></body>`;

async function setup(page: Page): Promise<void> {
  await page.setContent(PAGE);
  await page.evaluate(script);
  await page.evaluate(() => { (globalThis as unknown as { __h: unknown }).__h = (globalThis as unknown as { __abBeh: () => unknown }).__abBeh(); });
}
const snap = (page: Page): Promise<Behavior> => page.evaluate(() => (globalThis as unknown as { __h: { snapshot(): unknown } }).__h.snapshot() as never);

const engines: Array<[string, BrowserType]> = [["chromium", chromium], ["firefox", firefox], ["webkit", webkit]];
for (const [name, type] of engines) {
  describe(`behavior ${name} (headless)`, () => {
    let browser: Browser;
    beforeAll(async () => { browser = await type.launch({ headless: true }); });
    afterAll(async () => { await browser?.close(); });

    it("protocol-driven mouse: trusted events, straight constant-ish path, sequence ok", async () => {
      const page = await browser.newPage({ viewport: { width: 900, height: 700 } });
      await setup(page);
      await page.mouse.move(50, 50);
      await page.mouse.move(460, 320, { steps: 30 });
      await page.mouse.down();
      await page.mouse.up();
      await page.mouse.click(460, 320);
      const b = await snap(page);
      console.log(`BEHAVIOR ${name} mouse steps=30 ` + JSON.stringify({ n: b.events!.n, trusted: b.events!.trusted, untrusted: b.events!.untrusted, types: b.events!.types, seq: b.seq, pointer: b.pointer, clicks: b.clicks, motion: b.motion }));
      expect(b.events!.untrusted).toBe(0);
      expect(b.events!.trusted).toBe(b.events!.n);
      expect(b.seq!.ok).toBe(true);
      expect(b.pointer!.n).toBeGreaterThanOrEqual(30);
      expect(b.pointer!.straightness).toBeGreaterThan(0.99);
      expect(b.pointer!.curvatureEntropy).toBeLessThan(1.2);
      expect(b.pointer!.teleports).toBe(0);
      expect(b.clicks!.n).toBe(2);
      expect(b.clicks!.centerDist![0]).toBeLessThan(0.5); // aimed at the button centre (460,320)
      expect(validatePayload({ v: 1, l6: b })).toEqual([]);
      await page.close();
    });

    it("protocol-driven mouse without steps teleports", async () => {
      const page = await browser.newPage({ viewport: { width: 900, height: 700 } });
      await setup(page);
      await page.mouse.move(20, 20);
      await page.mouse.move(700, 500);
      await page.mouse.move(100, 600);
      await page.mouse.click(460, 320);
      const b = await snap(page);
      console.log(`BEHAVIOR ${name} mouse steps=1 ` + JSON.stringify({ pointer: b.pointer, seq: b.seq, clicks: b.clicks }));
      expect(b.pointer!.teleports).toBeGreaterThanOrEqual(2);
      expect(b.seq!.ok).toBe(true);
      await page.close();
    });

    it("locator click, keyboard and wheel input", async () => {
      const page = await browser.newPage({ viewport: { width: 900, height: 700 } });
      await setup(page);
      await page.click("#btn");
      await page.focus("#inp");
      await page.keyboard.type("hello world", { delay: 25 });
      await page.keyboard.press("Backspace");
      for (let i = 0; i < 5; i++) await page.mouse.wheel(0, 100);
      await page.waitForTimeout(100);
      const b = await snap(page);
      console.log(`BEHAVIOR ${name} keys+wheel ` + JSON.stringify({ keys: b.keys, scroll: b.scroll, clicks: b.clicks, seq: b.seq, types: b.events!.types }));
      expect(b.keys!.n).toBe(12);
      expect(b.keys!.corrections).toBe(1);
      expect(b.seq!.ok).toBe(true);
      expect(JSON.stringify(b)).not.toMatch(/hello|Backspace/);
      expect(b.scroll!.deltaCv).toBeLessThan(0.05);
      expect(b.events!.untrusted).toBe(0);
      await page.close();
    });

    it("script-dispatched events are counted as untrusted and never aggregated", async () => {
      const page = await browser.newPage({ viewport: { width: 900, height: 700 } });
      await setup(page);
      await page.evaluate(() => {
        for (let i = 0; i < 10; i++) document.dispatchEvent(new MouseEvent("mousemove", { clientX: i * 10, clientY: i * 5, bubbles: true }));
        document.getElementById("btn")!.dispatchEvent(new MouseEvent("click", { bubbles: true, clientX: 400, clientY: 300 }));
        document.getElementById("btn")!.click();
        document.dispatchEvent(new KeyboardEvent("keydown", { key: "a", code: "KeyA", bubbles: true }));
      });
      const b = await snap(page);
      console.log(`BEHAVIOR ${name} untrusted ` + JSON.stringify({ events: b.events, pointer: b.pointer, clicks: b.clicks, keys: b.keys }));
      expect(b.events!.untrusted).toBeGreaterThanOrEqual(13);
      expect(b.events!.trusted).toBeLessThanOrEqual(1); // Firefox desktop fires one trusted ambient devicemotion event
      expect(b.pointer!.n).toBe(0);
      expect(b.clicks!.n).toBe(0);
      expect(b.keys!.n).toBe(0);
      await page.close();
    });

    it("stop() detaches the listeners", async () => {
      const page = await browser.newPage({ viewport: { width: 900, height: 700 } });
      await setup(page);
      await page.mouse.move(10, 10);
      await page.mouse.move(40, 40, { steps: 5 });
      await page.evaluate(() => (globalThis as unknown as { __h: { stop(): void } }).__h.stop());
      const a = await snap(page);
      await page.mouse.move(300, 300, { steps: 5 });
      const b = await snap(page);
      expect(b.events!.n).toBe(a.events!.n);
      await page.close();
    });
  });
}

for (const [name, type] of engines.filter(([n]) => n !== "firefox")) {
  describe(`behavior touch ${name} (headless)`, () => {
    it("touch taps are recorded without teleports", async () => {
      const browser = await type.launch({ headless: true });
      try {
        const ctx = await browser.newContext({ hasTouch: true, viewport: { width: 900, height: 700 } });
        const page = await ctx.newPage();
        await setup(page);
        await page.touchscreen.tap(100, 100);
        await page.touchscreen.tap(700, 500);
        await page.touchscreen.tap(430, 320);
        const b = await snap(page);
        console.log(`BEHAVIOR ${name} touch ` + JSON.stringify({ events: b.events, pointer: b.pointer, touch: b.touch, clicks: b.clicks, seq: b.seq }));
        expect(b.events!.untrusted).toBe(0);
        expect(b.pointer!.teleports).toBe(0);
        expect(validatePayload({ v: 1, l6: b })).toEqual([]);
      } finally {
        await browser.close();
      }
    });
  });
}
