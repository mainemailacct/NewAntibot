import { existsSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";
import { createRequire } from "node:module";
import { exec } from "./clients/exec.js";
import { browsersDir } from "./clients/browsers.js";
import { DOCKER_CURL_IMAGE, DOCKER_WGET_IMAGE, venvPython } from "./clients/tools.js";
import { PROFILES, SCENARIOS } from "./profiles.js";
import { planCases, runMatrix, type MatrixOptions } from "./runner.js";
import { selectProfiles, selectScenarios } from "./profiles.js";

export const HARNESS_ROOT = resolve(fileURLToPath(new URL("..", import.meta.url)));
const log = (m: string): void => console.error(`[harness] ${m}`);

const USAGE = `usage:
  npm run matrix -w testing/harness -- [options]
  npm run setup  -w testing/harness [-- --with-uc]     (--with-uc also installs the optional, GPL-3.0 undetected-chromedriver)

matrix options:
  --edge <url>            edge base URL (default https://localhost:8443)
  --mock-edge             start the bundled mock edge instead (use --mock-port, default 0 = ephemeral)
  --mock-http             with --mock-edge: serve plain HTTP (Firefox cannot skip certificate errors)
  --redis <url>           Redis URL (default redis://localhost:6379/0)
  --out <dir>             reports directory (default testing/harness/reports)
  --n <count>             repetitions per profile x scenario (default 5)
  --spread-ips            spread residential/mobile test IPs per case (no longer needed by default)
  --n-human <count>       repetitions for human profiles (default 2)
  --profiles <a,b>        profile ids or prefixes (default: all)       (see --list)
  --scenarios <a,b>       scenario ids or prefixes (default: all)
  --outcome-port <port>   destination/decoy server port (default 7070)
  --outcome-host <addr>   bind address of the destination/decoy server (default 127.0.0.1; use 0.0.0.0 for LAN devices)
  --outcome-public-host <name>  host name put into destination/decoy URLs (default localhost; use the LAN IP for phones)
  --concurrency <k>       parallel non-browser cases (default 4)
  --manual                include the manual human profile (prints links)
  --skip-whitelist        skip the whitelist propagation test
  --timeout <ms>          per-case timeout (default 15000)
  --data-dir <dir>        data dir with dbip-asn-lite.mmdb / feeds (default ./data)
  --docker-host <name>    host name containers use (default host.docker.internal)
  --window-free           (default) skip profiles that open visible windows: they are listed as "skipped (headed)"
  --no-window-free        do not skip them; REFUSED unless --allow-headed is also given
  --allow-headed          run the headed profiles (opens visible windows: prints the list and the estimated wall time first)
  --botauth-trusted <on|off>  edge env AB_BOTAUTH_TRUSTED contains (on, default) / does not contain (off) the harness trusted agent host
  --botauth-port <port>   port of the Web Bot Auth key directory (trusted; untrusted = port+1; default ephemeral: use a fixed port for a real edge)
  --botauth-host <name>   host the edge uses to reach the harness (default localhost; host.docker.internal for the docker edge)
  --api <url>             API base (credential profiles, postback conversions), e.g. http://localhost:4000
  --api-key <key>         API key with scopes risk:write + conversions:write
  --api-platform-login    the API is an ISOLATED instance: also run the platform login attack profiles (never the live stack)
  --no-conversions        do not send simulated pixel / postback conversions
  --no-clear-flags        real edge: do NOT delete the IP/device flag keys (ab:ip:flag*, ab:hp:*, ab:nav:*, ab:decoy:d:*) before/after the run
  --clear-flags-per-case  real edge: before every SERIAL case also delete the flag keys and the device history (ab:dh:*, ab:kh:*, ab:cid:seen:*), so human cells are independent (T-064b)
  --plan                  print the planned cases per profile, headed / window-free split and estimated wall time, then exit (runs nothing)
  --list                  list profiles (with headed flag) and scenarios`;

async function matrix(argv: string[]): Promise<number> {
  const { values } = parseArgs({
    args: argv,
    options: {
      edge: { type: "string", default: "https://localhost:8443" },
      "mock-edge": { type: "boolean", default: false },
      "mock-port": { type: "string", default: "0" },
      "mock-http": { type: "boolean", default: false },
      redis: { type: "string", default: "redis://localhost:6379/0" },
      out: { type: "string", default: join(HARNESS_ROOT, "reports") },
      n: { type: "string", default: "5" },
      "n-human": { type: "string", default: "2" },
      profiles: { type: "string" },
      scenarios: { type: "string" },
      "outcome-port": { type: "string", default: "7070" },
      "outcome-host": { type: "string" },
      "outcome-public-host": { type: "string" },
      concurrency: { type: "string", default: "4" },
      manual: { type: "boolean", default: false },
      "spread-ips": { type: "boolean", default: false },
      "skip-whitelist": { type: "boolean", default: false },
      timeout: { type: "string", default: "15000" },
      "data-dir": { type: "string" },
      "docker-host": { type: "string", default: "host.docker.internal" },
      "window-free": { type: "boolean", default: true },
      "allow-headed": { type: "boolean", default: false },
      "botauth-trusted": { type: "string", default: "on" },
      "botauth-port": { type: "string", default: "0" },
      "botauth-host": { type: "string" },
      api: { type: "string" },
      "api-key": { type: "string" },
      "api-platform-login": { type: "boolean", default: false },
      conversions: { type: "boolean", default: true },
      "clear-flags": { type: "boolean", default: true },
      "clear-flags-per-case": { type: "boolean", default: false },
      plan: { type: "boolean", default: false },
      list: { type: "boolean", default: false },
      help: { type: "boolean", default: false },
    },
  });
  if (values.help) {
    console.log(USAGE);
    return 0;
  }
  if (values.list) {
    for (const p of PROFILES) console.log(`${p.id.padEnd(36)} ${p.expected.padEnd(9)} ${(p.headed ? "HEADED" : "window-free").padEnd(11)} ${p.category.padEnd(20)} ${p.label}`);
    console.log("\nscenarios: " + SCENARIOS.map((s) => s.id).join(", "));
    return 0;
  }
  const num = (v: string | undefined, d: number): number => {
    const x = Number(v);
    return Number.isFinite(x) && x >= 0 ? x : d;
  };
  if (values.plan) {
    const cases = planCases(selectProfiles(values.profiles, values.manual === true), selectScenarios(values.scenarios), Math.max(1, num(values.n, 5)), Math.max(1, num(values["n-human"], 2)), "plan");
    const by = new Map<string, { n: number; sec: number; headed: boolean }>();
    for (const c of cases) {
      const e = by.get(c.profile.id) ?? { n: 0, sec: 0, headed: c.profile.headed };
      e.n++;
      e.sec += c.profile.estSeconds ?? (c.profile.headed ? 15 : 4);
      by.set(c.profile.id, e);
    }
    let headed = 0;
    let free = 0;
    for (const [id, e] of by) {
      console.log(`${id.padEnd(40)} ${e.headed ? "HEADED     " : "window-free"} cases ${String(e.n).padStart(4)}  est ${String(Math.round(e.sec)).padStart(5)} s`);
      if (e.headed) headed += e.sec;
      else free += e.sec;
    }
    console.log(`
window-free: ${Math.round(free / 60)} min (${Math.round(free)} s, serial worst case; parallel HTTP profiles run ${num(values.concurrency, 4)} at a time)`);
    console.log(`headed (needs --allow-headed, opens windows): ${Math.round(headed / 60)} min (${Math.round(headed)} s)`);
    return 0;
  }
  const opts: MatrixOptions = {
    edge: values.edge ?? "https://localhost:8443",
    mockEdge: values["mock-edge"] === true,
    mockPort: num(values["mock-port"], 0),
    mockHttp: values["mock-http"] === true,
    redis: values.redis ?? "redis://localhost:6379/0",
    out: resolve(values.out ?? join(HARNESS_ROOT, "reports")),
    n: Math.max(1, num(values.n, 5)),
    nHuman: Math.max(1, num(values["n-human"], 2)),
    profiles: values.profiles,
    scenarios: values.scenarios,
    outcomePort: num(values["outcome-port"], 7070),
    outcomeHost: values["outcome-host"],
    outcomePublicHost: values["outcome-public-host"],
    concurrency: Math.max(1, num(values.concurrency, 4)),
    manual: values.manual === true,
    spreadIps: values["spread-ips"] === true,
    skipWhitelist: values["skip-whitelist"] === true,
    timeoutMs: num(values.timeout, 15000),
    dataDir: resolve(values["data-dir"] ?? "data"),
    dockerHost: values["docker-host"] ?? "host.docker.internal",
    root: HARNESS_ROOT,
    log,
    windowFree: values["window-free"] !== false && values["allow-headed"] !== true,
    allowHeaded: values["allow-headed"] === true,
    botauthTrusted: values["botauth-trusted"] === "off" ? "off" : "on",
    botauthPort: num(values["botauth-port"], 0),
    botauthHost: values["botauth-host"],
    api: values.api,
    apiKey: values["api-key"] ?? process.env["AB_HARNESS_API_KEY"],
    apiPlatformLogin: values["api-platform-login"] === true,
    conversions: values.conversions !== false,
    clearFlags: values["clear-flags"] !== false,
    clearFlagsPerCase: values["clear-flags-per-case"] === true,
  };
  if (values["window-free"] === false && !opts.allowHeaded) opts.windowFree = false;
  let result;
  try {
    result = await runMatrix(opts);
  } catch (e) {
    console.error(`[harness] ${(e as Error).message}`);
    return 2;
  }
  const { dir, report } = result;
  console.log(`report: ${join(dir, "matrix.md")} (${report.records.length} cases)`);
  return 0;
}

async function step(name: string, fn: () => Promise<boolean>): Promise<void> {
  log(`setup: ${name} ...`);
  try {
    log(`setup: ${name} ${(await fn()) ? "ok" : "FAILED (non-fatal)"}`);
  } catch (e) {
    log(`setup: ${name} FAILED (non-fatal): ${(e as Error).message}`);
  }
}

/** Install Playwright browsers, Python venv, Docker images, chrome-headless-shell. */
async function setup(): Promise<number> {
  const keepAlive = setInterval(() => undefined, 1000);
  await step("playwright browsers (chromium, firefox, webkit)", async () => {
    const pwCli = join(dirname(createRequire(import.meta.url).resolve("playwright/package.json")), "cli.js");
    const r = await exec(process.execPath, [pwCli, "install", "chromium", "firefox"], { cwd: HARNESS_ROOT, timeoutMs: 900000 });
    if (r.code !== 0) log(r.stderr.slice(-400));
    return r.code === 0;
  });
  await step("python venv (requests, httpx[http2])", async () => {
    const py = venvPython(HARNESS_ROOT);
    if (!existsSync(py)) {
      const sys = process.platform === "win32" ? "python" : "python3";
      const mk = await exec(sys, ["-m", "venv", join(HARNESS_ROOT, ".venv")], { timeoutMs: 180000 });
      if (mk.code !== 0) return false;
    }
    const r = await exec(py, ["-m", "pip", "install", "--quiet", "requests", "httpx[http2]"], { timeoutMs: 600000 });
    if (r.code !== 0) log(r.stderr.slice(-400));
    return r.code === 0;
  });
  await step("python venv extras (selenium, curl_cffi, setuptools)", async () => {
    const r = await exec(venvPython(HARNESS_ROOT), ["-m", "pip", "install", "--quiet", "selenium", "curl_cffi", "setuptools"], { timeoutMs: 600000 });
    if (r.code !== 0) log(r.stderr.slice(-400));
    return r.code === 0;
  });
  if (process.argv.includes("--with-uc")) {
    // Optional and GPL-3.0 licensed: installed on request at setup time only, never vendored or redistributed.
    await step("undetected-chromedriver (optional, GPL-3.0)", async () => {
      const r = await exec(venvPython(HARNESS_ROOT), ["-m", "pip", "install", "--quiet", "undetected-chromedriver"], { timeoutMs: 600000 });
      if (r.code !== 0) log(r.stderr.slice(-400));
      return r.code === 0;
    });
  }
  await step("puppeteer chrome-headless-shell", async () => {
    const { install, Browser, detectBrowserPlatform, resolveBuildId } = await import("@puppeteer/browsers");
    const platform = detectBrowserPlatform();
    if (!platform) return false;
    const buildId = await resolveBuildId(Browser.CHROMEHEADLESSSHELL, platform, "stable");
    await install({ browser: Browser.CHROMEHEADLESSSHELL, buildId, cacheDir: browsersDir(HARNESS_ROOT) });
    return true;
  });
  for (const image of [DOCKER_CURL_IMAGE, DOCKER_WGET_IMAGE]) {
    await step(`docker pull ${image}`, async () => (await exec("docker", ["pull", image], { timeoutMs: 600000 })).code === 0);
  }
  await step("go client build", async () => {
    const out = join(HARNESS_ROOT, ".cache", process.platform === "win32" ? "harnessclient.exe" : "harnessclient");
    return (await exec("go", ["build", "-o", out, "."], { cwd: join(HARNESS_ROOT, "clients", "go"), timeoutMs: 180000 })).code === 0;
  });
  clearInterval(keepAlive);
  log("setup finished; unavailable tools are skipped gracefully at runtime");
  return 0;
}

const [cmd, ...rest] = process.argv.slice(2);
const code = cmd === "matrix" ? await matrix(rest) : cmd === "setup" ? await setup() : (console.log(USAGE), cmd ? 2 : 0);
process.exit(code);
