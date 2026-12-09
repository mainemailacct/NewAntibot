/* eslint-disable @typescript-eslint/no-unused-expressions -- terse comma-expression request handlers in a bench script */
// PoW solve-time benchmark in headless Chromium / Firefox / WebKit (never a visible window).
// Usage: node scripts/pow-bench.mjs [runs=15] [engines=chromium,firefox,webkit] [argonBits=3,4,5,6] -> prints a markdown table. Run it while noting the CPU load (Get-Counter) in the report.
import { build as esbuild } from "esbuild";
import { randomBytes } from "node:crypto";
import { createServer } from "node:http";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { compileWasm } from "./build-wasm.mjs";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const runs = Number(process.argv[2] ?? 15);
const wasm = await compileWasm();
const iife = async (entry, define = {}) =>
  (await esbuild({ entryPoints: [join(root, entry)], bundle: true, format: "iife", target: "es2020", minify: true, write: false, define })).outputFiles[0].text;
const page = await iife("test/helpers/pow-bench-entry.ts");
const worker = await iife("src/challenge/worker.ts", { __AB_WASM__: JSON.stringify(Buffer.from(wasm).toString("base64")) });
const srv = createServer((req, res) => {
  if (req.url === "/b.html") res.setHeader("content-type", "text/html"), res.end('<!doctype html><script src="/b.js"></script>');
  else if (req.url === "/b.js") res.setHeader("content-type", "text/javascript"), res.end(page);
  else if (req.url === "/w.js") {
    res.setHeader("content-type", "text/javascript");
    res.setHeader("content-security-policy", "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'"); // the real worker CSP
    res.end(worker);
  } else res.statusCode = 404, res.end();
}).listen(0, "127.0.0.1");
await new Promise((r) => srv.once("listening", r));
const base = `http://127.0.0.1:${srv.address().port}`;
const pw = await import(pathToFileURL(join(root, "../node_modules/playwright-core/index.mjs")).href);
const q = (a, p) => a.slice().sort((x, y) => x - y)[Math.min(a.length - 1, Math.floor(p * a.length))];
const rows = [];
const engines = (process.argv[3] ?? "chromium,firefox,webkit").split(",");
const argonBits = (process.argv[4] ?? "3,4,5,6").split(",").filter(Boolean).map(Number);
for (const engine of engines) {
  const browser = await pw[engine].launch({ headless: true });
  try {
    for (const mode of ["worker (WASM)", "main-thread JS"]) {
      const ctx = await browser.newContext();
      const p = await ctx.newPage();
      if (mode !== "worker (WASM)") await p.addInitScript(() => { Object.defineProperty(window, "Worker", { value: undefined }); });
      await p.goto(base + "/b.html");
      const wasmMode = mode === "worker (WASM)";
      const plan = [["sha256", wasmMode ? [14, 16, 17, 18, 19, 20, 21] : [14, 16, 17, 18, 19]], ...(wasmMode && argonBits.length ? [["argon2id", argonBits]] : [])];
      for (const [alg, list] of plan)
        for (const bits of list) {
          const n = alg === "argon2id" ? Math.max(5, runs >> 1) : wasmMode ? runs : Math.min(runs, 4);
          const ms = [];
          for (let i = 0; i < n; i++) {
            const seed = randomBytes(16).toString("base64url");
            const r = await p.evaluate(([a, b, s]) => window.__solve(a, b, s, "/w.js"), [alg, bits, seed]);
            ms.push(r.ms);
          }
          rows.push({ engine, mode, alg, bits, n, med: q(ms, 0.5), p90: q(ms, 0.9), max: Math.max(...ms) });
          console.error(engine, mode, alg, bits, "median", q(ms, 0.5).toFixed(0), "ms");
        }
      await ctx.close();
    }
  } finally {
    await browser.close();
  }
}
srv.close();
console.log("| engine | solver | alg | bits | runs | median ms | p90 ms | max ms |\n|---|---|---|---|---|---|---|---|");
for (const r of rows) console.log(`| ${r.engine} | ${r.mode} | ${r.alg} | ${r.bits} | ${r.n} | ${r.med.toFixed(0)} | ${r.p90.toFixed(0)} | ${r.max.toFixed(0)} |`);
