// Builds the browser side (npm run build -w sensor):
//   dist/sensor.<buildId>.js            plain sensor (obfuscated, no VM / field map: the M2 bundle)
//   dist/sensor.<buildId>.<i>.js        AB_SENSOR_VARIANTS polymorphic variants (own obfuscation seed, field-name map, VM program, opcode numbering)
//   dist/variants/<i>.json              SERVER-ONLY {id, seed, map, program, perm} (never served; the edge reads them)
//   dist/beacon.<buildId>.js            landing beacon (esbuild only)
//   dist/challenge.<buildId>.js         PoW / puzzle page script;  dist/pow.<buildId>.worker.js  PoW worker with the WebAssembly kernels inlined
//   dist/manifest.json                  schemaVersion 2 (architecture 16.3)
// The build FAILS (non-zero exit) when any part fails. `variants` defaults to 0 for the programmatic API and to $AB_SENSOR_VARIANTS (64) for the CLI.
import { build as esbuild } from "esbuild";
import { createHash, randomInt } from "node:crypto";
import { mkdirSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { availableParallelism } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { Worker } from "node:worker_threads";
import { gzipSync } from "node:zlib";
import { compileWasm } from "./build-wasm.mjs";
import { makeVariant } from "./lib/variants.mjs";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");

/** esbuild one IIFE entry (minified, ASCII only). */
async function bundle(entry, { define = {}, target = "es2019" } = {}) {
  const res = await esbuild({
    entryPoints: [join(root, entry)],
    bundle: true,
    format: "iife",
    target,
    minify: true,
    write: false,
    legalComments: "none",
    charset: "ascii",
    define,
  });
  return res.outputFiles[0].text;
}

const sri = (buf) => "sha384-" + createHash("sha384").update(buf).digest("base64");
const obfOptions = (seed) => ({
  seed,
  target: "browser",
  compact: true,
  simplify: true,
  identifierNamesGenerator: "mangled-shuffled",
  renameGlobals: false,
  stringArray: true,
  stringArrayEncoding: ["base64"],
  stringArrayThreshold: 0.75,
  stringArrayRotate: true,
  stringArrayShuffle: true,
  stringArrayWrappersCount: 1,
  controlFlowFlattening: true,
  controlFlowFlatteningThreshold: 0.1,
  deadCodeInjection: false,
  selfDefending: false,
  debugProtection: false,
  disableConsoleOutput: false,
  splitStrings: false,
  transformObjectKeys: false,
  unicodeEscapeSequence: false,
  numbersToExpressions: false,
});

/** A small worker_threads pool running javascript-obfuscator. */
function obfPool(size) {
  const workers = Array.from({ length: size }, () => new Worker(new URL("./lib/obf-worker.mjs", import.meta.url)));
  const free = [...workers];
  const waiting = [];
  const pending = new Map();
  let nextId = 1;
  for (const w of workers)
    w.on("message", (m) => {
      const p = pending.get(m.id);
      pending.delete(m.id);
      free.push(w);
      const next = waiting.shift();
      if (next) next();
      if (m.error) p.reject(new Error(m.error));
      else p.resolve(m.code);
    });
  return {
    run: async (code, options) => {
      if (!free.length) await new Promise((r) => waiting.push(r));
      const w = free.pop();
      return new Promise((resolve, reject) => {
        const id = nextId++;
        pending.set(id, { resolve, reject });
        w.postMessage({ id, code, options });
      });
    },
    close: () => Promise.all(workers.map((w) => w.terminate())),
  };
}

const marker = (seed, extra) => `\n;/*${createHash("sha256").update(String(seed) + extra + Date.now() + Math.random()).digest("hex").slice(0, 8)}*/`;

/**
 * Build everything. Options: outDir, variants (count), seed (base obfuscation seed), obfuscate:false (debug), jobs (obfuscation threads).
 * Returns the manifest plus sizes and timings (ms) for the report.
 */
export async function build(opts = {}) {
  const t0 = Date.now();
  const outDir = opts.outDir ?? join(root, "dist");
  const nVariants = opts.variants ?? 0;
  const obf = opts.obfuscate !== false;
  const pool = obf ? obfPool(Math.max(1, Math.min(opts.jobs ?? Math.max(1, availableParallelism() - 2), 8))) : null;
  const seed = opts.seed ?? randomInt(1, 2 ** 31 - 1);
  const timings = {};
  try {
    const wasmBytes = await compileWasm();
    timings.wasm = Date.now() - t0;
    const [baseSrc, beaconSrc, challengeSrc, workerSrc] = await Promise.all([
      bundle("src/main.ts"),
      bundle("src/beacon/main.ts"),
      bundle("src/challenge/main.ts", { target: "es2020" }),
      bundle("src/challenge/worker.ts", { target: "es2020", define: { __AB_WASM__: JSON.stringify(Buffer.from(wasmBytes).toString("base64")) } }),
    ]);
    const finish = (code, s) => (obf ? pool.run(code, obfOptions(s)) : Promise.resolve(code)).then((c) => c + marker(s, code.length));
    // Variants: each its own obfuscation seed, define data (field-name seed, program, opcode numbering).
    const t1 = Date.now();
    const variants = [];
    for (let i = 0; i < nVariants; i++) variants.push(await makeVariant(i));
    const variantBufs = await Promise.all(
      variants.map(async (v) => {
        const src = await bundle("src/main.ts", { define: { __AB_V__: JSON.stringify(v.data) } });
        return Buffer.from(await finish(src, randomInt(1, 2 ** 31 - 1)), "utf8");
      }),
    );
    const baseBuf = Buffer.from(await finish(baseSrc, seed), "utf8");
    timings.variants = Date.now() - t1;
    const buildId = createHash("sha256").update(baseBuf).digest("hex").slice(0, 12);
    const beaconBuf = Buffer.from(beaconSrc, "utf8");
    const challengeBuf = Buffer.from(challengeSrc, "utf8");
    const workerBuf = Buffer.from(workerSrc, "utf8");

    mkdirSync(join(outDir, "variants"), { recursive: true });
    for (const f of readdirSync(outDir)) if (/^(sensor|beacon|challenge|pow)\..*\.js$/.test(f)) rmSync(join(outDir, f));
    for (const f of readdirSync(join(outDir, "variants"))) rmSync(join(outDir, "variants", f));
    const out = (name, buf) => writeFileSync(join(outDir, name), buf);
    const file = `sensor.${buildId}.js`;
    out(file, baseBuf);
    out(`beacon.${buildId}.js`, beaconBuf);
    out(`challenge.${buildId}.js`, challengeBuf);
    out(`pow.${buildId}.worker.js`, workerBuf);
    const manifestVariants = variantBufs.map((b, i) => {
      const f = `sensor.${buildId}.${i}.js`;
      out(f, b);
      out(`variants/${i}.json`, JSON.stringify(variants[i].file) + "\n");
      return { id: i, file: f, sri: sri(b) };
    });
    const manifest = {
      buildId,
      file,
      sri: sri(baseBuf),
      schemaVersion: 2,
      createdAt: new Date().toISOString(),
      ...(manifestVariants.length ? { variants: manifestVariants } : {}),
      beacon: { file: `beacon.${buildId}.js`, sri: sri(beaconBuf) },
      challenge: { file: `challenge.${buildId}.js`, sri: sri(challengeBuf), worker: `pow.${buildId}.worker.js`, workerSri: sri(workerBuf) },
    };
    writeFileSync(join(outDir, "manifest.json"), JSON.stringify(manifest, null, 2) + "\n");
    timings.total = Date.now() - t0;
    const gz = (b) => gzipSync(b).length;
    const big = variantBufs.reduce((a, b) => (b.length > a.length ? b : a), baseBuf);
    return {
      manifest,
      path: join(outDir, file),
      raw: baseBuf.length,
      gzip: gz(baseBuf),
      beaconPath: join(outDir, manifest.beacon.file),
      beaconRaw: beaconBuf.length,
      beaconGzip: gz(beaconBuf),
      challengePath: join(outDir, manifest.challenge.file),
      challengeRaw: challengeBuf.length,
      challengeGzip: gz(challengeBuf),
      workerPath: join(outDir, manifest.challenge.worker),
      workerRaw: workerBuf.length,
      workerGzip: gz(workerBuf),
      wasmBytes: wasmBytes.length,
      variantPaths: manifestVariants.map((v) => join(outDir, v.file)),
      variantMaxRaw: big.length,
      variantMaxGzip: gz(big),
      variantMinRaw: variantBufs.reduce((a, b) => Math.min(a, b.length), Infinity),
      timings,
    };
  } finally {
    await pool?.close();
  }
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) {
  const n = Number(process.env.AB_SENSOR_VARIANTS ?? 64);
  if (!Number.isInteger(n) || n < 0 || n > 4096) throw new Error("AB_SENSOR_VARIANTS must be an integer 0..4096");
  const r = await build({ variants: n, ...(process.env.AB_SENSOR_OUT ? { outDir: process.env.AB_SENSOR_OUT } : {}) });
  console.log(`sensor ${r.manifest.buildId}: ${r.raw} B raw, ${r.gzip} B gzip (plain bundle)`);
  if (n) console.log(`variants: ${n} built, largest ${r.variantMaxRaw} B raw / ${r.variantMaxGzip} B gzip, smallest ${r.variantMinRaw} B raw, ${r.timings.variants} ms`);
  console.log(`beacon: ${r.beaconRaw} B raw, ${r.beaconGzip} B gzip`);
  console.log(`challenge: ${r.challengeRaw} B raw, ${r.challengeGzip} B gzip; worker: ${r.workerRaw} B raw, ${r.workerGzip} B gzip (wasm ${r.wasmBytes} B)`);
  console.log(`total build time ${r.timings.total} ms -> ${process.env.AB_SENSOR_OUT ?? join(root, "dist")}`);
  process.exit(0);
}
