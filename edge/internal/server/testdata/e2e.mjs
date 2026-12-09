// Headless E2E driver for the polymorphic sensor + challenge client. Usage: node e2e.mjs <playwright-core dir> <base url> <engine> <scenario>
// Engines: chromium | firefox | webkit (always headless). Scenarios: flow | noworker | puzzle-key | puzzle-drag. Prints one JSON line.
import { pathToFileURL } from "node:url";
import path from "node:path";

const [pwDir, base, engine, scenario] = process.argv.slice(2);
const pw = await import(pathToFileURL(path.join(pwDir, "index.mjs")).href);
const browser = await pw[engine].launch({ headless: true }); // never a visible window
const out = { ok: false, engine, scenario, requests: [], problems: [], collectBody: null, verifyBodies: [], verifyAnswers: [], finalUrl: "" };
try {
  const ctx = await browser.newContext();
  const page = await ctx.newPage();
  page.on("console", (m) => {
    if (/content security policy|refused to|violat/i.test(m.text()) && !/favicon/i.test(m.text())) out.problems.push(m.text()); // the browser own favicon fetch is not page content
  });
  page.on("pageerror", (e) => out.problems.push("pageerror: " + String(e)));
  // The destination is an external host: answer it locally so the run never leaves the machine.
  await page.route("https://shop.example.com/**", (r) => r.fulfill({ status: 200, contentType: "text/html", body: "<title>destination</title>" }));
  page.on("request", (r) => {
    const u = new URL(r.url());
    out.requests.push(r.method() + " " + u.pathname);
    if (u.pathname === "/__ab/s/collect") out.collectBody = r.postData();
    if (u.pathname === "/__ab/c/verify" || u.pathname === "/__ab/c/puzzle") out.verifyBodies.push({ path: u.pathname, body: r.postData() });
  });
  page.on("response", async (r) => {
    const u = new URL(r.url());
    if (u.pathname === "/__ab/c/verify" || u.pathname === "/__ab/c/puzzle") out.verifyAnswers.push(await r.text().catch(() => ""));
  });
  if (scenario === "noworker") await page.addInitScript(() => { Object.defineProperty(window, "Worker", { value: undefined, configurable: true }); });
  const t0 = Date.now();
  await page.goto(base + "/e2e", { waitUntil: "commit" });
  if (scenario.startsWith("puzzle")) {
    await page.waitForSelector("#ab-slider", { timeout: 40000 });
    const ticket = new URL(page.url()).searchParams.get("t");
    const off = Number(await (await fetch(base + "/__test/offset?t=" + encodeURIComponent(ticket))).text());
    out.offset = off;
    if (scenario === "puzzle-key") {
      // Honeypot anchors (architecture 16.4) must be invisible to sighted users, out of the tab order and out of the accessibility tree.
      out.honeypot = await page.evaluate(() => {
        const as = [...document.querySelectorAll('a[href^="/__ab/hp/"]')];
        const info = as.map((a) => {
          const r = a.getBoundingClientRect();
          const cs = getComputedStyle(a);
          let hiddenByAncestor = false;
          for (let n = a; n; n = n.parentElement) if (n.getAttribute("aria-hidden") === "true") hiddenByAncestor = true;
          return { w: r.width, h: r.height, left: r.left, display: cs.display, tabindex: a.getAttribute("tabindex"), rel: a.getAttribute("rel"), ariaHidden: hiddenByAncestor,
            rendered: a.checkVisibility ? a.checkVisibility({ checkOpacity: true, checkVisibilityCSS: true }) : null };
        });
        return { n: as.length, info };
      });
      const reached = [];
      for (let i = 0; i < 12; i++) {
        await page.keyboard.press("Tab");
        reached.push(await page.evaluate(() => (document.activeElement && document.activeElement.getAttribute("href")) || ""));
      }
      out.honeypot.tabbed = reached.filter((h) => h.startsWith("/__ab/hp/")).length;
      await page.focus("#ab-slider");
      await page.fill("#ab-slider", String(off));
      await page.keyboard.press("ArrowRight");
      await page.keyboard.press("ArrowLeft");
      await page.keyboard.press("Enter");
      await page.waitForURL(/shop\.example\.com/, { timeout: 30000 });
    } else {
      const box = await (await page.$("#ab-slider")).boundingBox();
      const y = box.y + box.height / 2;
      await page.mouse.move(box.x + 8, y);
      await page.mouse.down();
      for (let i = 1; i <= 25; i++) await page.mouse.move(box.x + 8 + (box.width - 24) * (i / 25) * 0.6, y + Math.sin(i) * 2);
      await page.mouse.up();
      await page.waitForURL(/(shop\.example\.com|\/decoy|about:)/, { timeout: 30000 }).catch(() => undefined);
    }
  } else {
    await page.waitForURL(/shop\.example\.com/, { timeout: 40000 });
  }
  out.ms = Date.now() - t0;
  out.finalUrl = page.url();
  out.ok = true;
} catch (e) {
  out.error = String(e);
  out.ok = scenario === "puzzle-drag" && out.verifyBodies.length > 0;
} finally {
  await browser.close();
}
console.log(JSON.stringify(out));
