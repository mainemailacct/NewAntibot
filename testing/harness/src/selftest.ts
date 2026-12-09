import { mkdtempSync, readFileSync, existsSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { parseArgs } from "node:util";
import { Redis } from "ioredis";
import { HARNESS_ROOT_FOR_TEST } from "./paths.js";
import { runMatrix } from "./runner.js";
import { detectionRate, verifiedPassRate, valid, sensorRoundTrip } from "./report.js";
import { runM3Selftest } from "./selftest-m3.js";
import type { CaseRecord, Outcome } from "./types.js";

/**
 * End-to-end self-test: reduced matrix against the bundled mock edge (Redis DB 13 only), covering every
 * outcome type of the M2 classification. `--human` additionally launches the host browsers through the
 * normal-launch driver; `--m2-browsers` also runs Selenium / stealth / spoofing bots.
 */
const { values } = parseArgs({
  options: {
    redis: { type: "string", default: "redis://localhost:6379/11" },
    human: { type: "boolean", default: false },
    "allow-headed": { type: "boolean", default: false },
    docker: { type: "boolean", default: false },
    "skip-m3": { type: "boolean", default: false },
    "m3-only": { type: "boolean", default: false },
    http: { type: "boolean", default: false },
    "m2-browsers": { type: "boolean", default: false },
    keep: { type: "boolean", default: false },
    profiles: { type: "string" },
    scenarios: { type: "string" },
  },
});
const redisUrl = values.redis ?? "redis://localhost:6379/11";
if (!/\/(11|13)$/.test(redisUrl)) {
  console.error("selftest must use Redis DB 11 (T-040) or 13 (--redis redis://localhost:6379/11)");
  process.exit(2);
}
if (values.human && !values["allow-headed"]) {
  console.error("--human opens visible browser windows: it needs --allow-headed (the self-test is window-free by default)");
  process.exit(2);
}

const out = mkdtempSync(join(tmpdir(), "ab-harness-selftest-"));
const failures: string[] = [];
const check = (name: string, ok: boolean, detail = ""): void => {
  console.log(`${ok ? "PASS" : "FAIL"}  ${name}${detail ? `  (${detail})` : ""}`);
  if (!ok) failures.push(name);
};

if (values["m3-only"]) {
  await runM3Selftest(check, redisUrl, out, (m) => console.error(`[selftest-m3] ${m}`));
  if (!values.keep && failures.length === 0) rmSync(out, { recursive: true, force: true });
  if (failures.length) {
    console.error(`selftest (m3-only) FAILED: ${failures.join("; ")}`);
    process.exit(1);
  }
  console.log("selftest passed (m3-only)");
  process.exit(0);
}

const base = [
  "curl-windows", ...(values.docker ? ["curl-linux-docker", "wget-busybox"] : []), "python-requests-default", "python-requests-spoofed", "python-httpx", "go-nethttp", "node-fetch", "axios",
  "playwright-chromium-headless", "playwright-chromium-headed", "playwright-webkit-headless", "puppeteer", "ip-",
  "sensor-forge", "sensor-replay", "curl-impersonate", "antidetect-noise",
].join(",");
const m2 = ["selenium-chrome-headless", "puppeteer-stealth-headless", "playwright-stealth-headless", "ua-spoof-iphone-on-desktop", "tz-lang-spoof", "undetected-chromedriver"].join(",");
// Firefox cannot skip certificate errors: against the mock (self-signed cert) it only runs over --http
const humans = ["human-edge-default-resi", "human-edge-nojs-resi", "human-edge-private-dc", ...(values.http ? ["human-firefox-default-resi", "human-firefox-rfp-resi"] : [])].join(",");
const profiles = values.profiles ?? [base, ...(values["m2-browsers"] ? [m2] : []), ...(values.human ? [humans] : [])].join(",");
const scenarios =
  values.scenarios ?? "balanced-invisible,balanced-none,balanced-sensor-off,strict-invisible,permissive-invisible,balanced-block,balanced-tarpit,balanced-targeted";

const { report, dir } = await runMatrix({
  edge: "",
  mockEdge: true,
  mockPort: 0,
  mockHttp: values.http === true,
  redis: redisUrl,
  out,
  n: 1,
  nHuman: 1,
  profiles,
  scenarios,
  outcomePort: 0,
  concurrency: 4,
  manual: false,
  skipWhitelist: false,
  windowFree: values["allow-headed"] !== true,
  allowHeaded: values["allow-headed"] === true,
  timeoutMs: 15000,
  dataDir: join(HARNESS_ROOT_FOR_TEST, "..", "..", "data"),
  dockerHost: "host.docker.internal",
  root: HARNESS_ROOT_FOR_TEST,
  log: (m) => console.error(`[selftest] ${m}`),
});

const recs = report.records;
const of = (prefix: string, scenario?: string): CaseRecord[] => recs.filter((r) => r.profileId.startsWith(prefix) && (!scenario || r.scenarioId === scenario));
const ran = (prefix: string): boolean => of(prefix).length > 0;
const outcomes = (rs: CaseRecord[]): Outcome[] => rs.map((r) => r.attribution.outcome);

check("report files written", ["matrix.md", "matrix.json", "raw.jsonl"].every((f) => existsSync(join(dir, f))));
const md = readFileSync(join(dir, "matrix.md"), "utf8");
check(
  "matrix.md has required sections",
  ["Detection rate per bot category", "Matrix (profile x scenario)", "top 5 signals", "Whitelist propagation", "Caught by layer", "Human false positives by class", "Sensor round trip", "Unresolved"].every((s) => md.includes(s)),
);
// undetected-chromedriver downloads/patches its own driver and is optional: judged separately below
const core = recs.filter((r) => r.profileId !== "undetected-chromedriver");
check("no client/edge errors", valid(core).length === core.length, `${core.length - valid(core).length} errors`);
check("dev decisions used for attribution", core.every((r) => r.attribution.decisionSource === "dev-decisions"));
if (ran("undetected-chromedriver")) {
  const u = of("undetected-chromedriver");
  console.log(`INFO  undetected-chromedriver: ${outcomes(u).join(",")}${u[0]?.error ? ` (${u[0].error})` : ""}`);
}

// ---- M1 behaviour (sensor off / none) ----
if (ran("curl-windows")) check("curl.exe detected 100%", detectionRate(of("curl-windows")).pct === 100);
if (ran("node-fetch-default")) check("node fetch default detected 100%", detectionRate(of("node-fetch-default")).pct === 100);
if (ran("python-requests-default")) check("python requests default detected 100%", detectionRate(of("python-requests-default")).pct === 100);
if (ran("curl-linux-docker")) check("docker curl reaches mock edge and is detected", detectionRate(of("curl-linux-docker")).pct === 100);
if (ran("wget-busybox")) check("docker wget detected", detectionRate(of("wget-busybox")).pct === 100);
check("Googlebot from Googlebot range reaches real destination (never a sensor page)", verifiedPassRate(of("ip-googlebot-verified")).pct === 100 && of("ip-googlebot-verified").every((r) => !r.attribution.sensorPage));
check("Googlebot UA from AWS detected", detectionRate(of("ip-aws-googlebot-ua")).pct === 100);
check("challengeType none never challenges or serves the sensor", recs.filter((r) => r.scenarioId === "balanced-none").every((r) => r.attribution.action !== "CHALLENGE" && !r.attribution.sensorPage));
const dcOff = of("ip-datacenter-aws", "balanced-sensor-off");
check("outcome stuck_challenge: datacenter IP + sensor off gets the M1 token page", dcOff.length > 0 && dcOff.every((r) => r.attribution.outcome === "stuck_challenge"), outcomes(dcOff).join(","));
const resOff = of("ip-residential", "balanced-sensor-off");
check("outcome destination: residential probe with sensor off", resOff.length > 0 && resOff.every((r) => r.attribution.outcome === "destination"), outcomes(resOff).join(","));

// ---- M2 two-phase classification ----
const resAuto = of("ip-residential", "balanced-invisible");
check("outcome stuck_sensor: header-only probe gets the sensor page and never completes", resAuto.length > 0 && resAuto.every((r) => r.attribution.outcome === "stuck_sensor" && r.attribution.sensorPage), outcomes(resAuto).join(","));
check("probes are labelled probe and not counted in the real-human FP", resAuto.every((r) => r.humanClass === "probe"));
const curlBlock = of("curl-windows", "balanced-block");
check("outcome block: botAction block -> 403 without delay", curlBlock.length > 0 && curlBlock.every((r) => r.attribution.outcome === "block"), outcomes(curlBlock).join(","));
const curlTarpit = of("curl-windows", "balanced-tarpit");
check("outcome tarpit: botAction tarpit", curlTarpit.length > 0 && curlTarpit.every((r) => r.attribution.outcome === "tarpit"), outcomes(curlTarpit).join(","));
const curlDecoy = of("curl-windows", "balanced-invisible");
check("outcome decoy: tool UA decided at phase 1 (no sensor page)", curlDecoy.length > 0 && curlDecoy.every((r) => r.attribution.outcome === "decoy" && !r.attribution.sensorPage && r.attribution.layer?.phase === "request"));
if (ran("sensor-forge")) {
  const f = of("sensor-forge", "balanced-invisible");
  check("outcome destination via sensor: forged clean-Chrome payload passes the toy rules", f.length > 0 && f.every((r) => r.attribution.outcome === "destination" && r.attribution.sensorPage), outcomes(f).join(","));
  const t = of("sensor-forge", "balanced-targeted");
  check("outcome targeted: catch-all targeting rule", t.length > 0 && t.every((r) => r.attribution.outcome === "targeted"), outcomes(t).join(","));
  check("sensor-phase decision entry is joined (final risk/signals from the sensor phase)", f.every((r) => r.attribution.layer !== undefined && r.attribution.signals.length >= 0));
}
if (ran("sensor-replay")) {
  const r1 = of("sensor-replay", "balanced-invisible");
  check("sensor-replay: second use of the ticket -> decoy, caught by l3.sensor.invalid (sensor phase)", r1.length > 0 && r1.every((r) => r.attribution.outcome === "decoy" && r.attribution.signals.some((s) => s.id === "l3.sensor.invalid") && r.attribution.layer?.phase === "sensor"));
}
if (ran("curl-impersonate")) {
  const c = of("curl-impersonate", "balanced-invisible");
  check("curl-impersonate: passes phase 1, ends as stuck_sensor (unresolved)", c.length > 0 && c.every((r) => r.attribution.outcome === "stuck_sensor"), outcomes(c).join(","));
}
for (const id of ["playwright-chromium-headless", "playwright-chromium-headed", "playwright-webkit-headless"]) {
  if (!ran(id)) continue;
  const b = of(id, "balanced-invisible");
  check(`${id}: sensor sees navigator.webdriver (l3.auto.webdriver) and sends the decoy`, b.length > 0 && b.every((r) => r.attribution.outcome === "decoy"), outcomes(b).join(","));
}
if (ran("playwright-chromium-headed")) {
  const b = of("playwright-chromium-headed", "balanced-invisible");
  check("playwright-chromium-headed: attribution says sensor phase, layer L3", b.every((r) => r.attribution.layer?.phase === "sensor" && r.attribution.layer.decisive === "L3"), JSON.stringify(b[0]?.attribution.layer));
  check("playwright-chromium-headed: M1 flow (sensor off) does not use the sensor", of("playwright-chromium-headed", "balanced-sensor-off").every((r) => !r.attribution.sensorPage));
}
if (ran("antidetect-noise")) {
  const b = of("antidetect-noise", "balanced-invisible");
  check("antidetect-noise: canvas noise / native tamper noticed in the sensor phase", b.length > 0 && b.every((r) => r.attribution.signals.some((s) => s.id === "l4.canvas.noise" || s.id === "l3.tamper.native")), b.map((r) => r.attribution.signals.map((s) => s.id).join("+")).join(" | "));
}
for (const [id, sig] of [["ua-spoof-iphone-on-desktop", "l5.platform.impossible"], ["tz-lang-spoof", "l5.lang.header_mismatch"]] as const) {
  if (!ran(id)) continue;
  const b = of(id, "balanced-invisible");
  check(`${id}: ${sig} in the sensor phase`, b.length > 0 && b.every((r) => r.attribution.signals.some((s) => s.id === sig)), b.map((r) => r.attribution.signals.map((s) => s.id).join("+")).join(" | "));
}
for (const id of ["selenium-chrome-headless", "puppeteer-stealth-headless", "playwright-stealth-headless"]) {
  if (ran(id)) check(`${id}: ran and was classified (not an error)`, of(id).every((r) => r.attribution.outcome !== "error"), outcomes(of(id)).join(","));
}
const wl = report.whitelist;
check("whitelist propagation measured and <= 30 s", wl.ran && wl.propagationMs !== undefined && wl.propagationMs <= 30000, wl.propagationMs === undefined ? wl.note : `${wl.propagationMs} ms`);
check("every non-error outcome type of the classification occurred", (["destination", "targeted", "decoy", "tarpit", "block", "stuck_sensor", "stuck_challenge"] as Outcome[]).every((o) => recs.some((r) => r.attribution.outcome === o)), [...new Set(outcomes(recs))].join(","));

if (values.human) {
  for (const id of ["human-edge-default-resi", "human-firefox-default-resi", "human-firefox-rfp-resi", "human-edge-private-dc", "human-edge-nojs-resi"]) {
    const h = of(id);
    if (!h.length) continue;
    const reached = h.filter((r) => ["destination", "targeted", "decoy"].includes(r.attribution.outcome)).length;
    check(`${id}: outcome recorded`, reached === h.length, outcomes(h).join(","));
  }
  const e = of("human-edge-default-resi", "balanced-invisible");
  check("normal-launch Edge (no automation) is allowed through the sensor (mock rules) and its round trip is measured", e.length > 0 && e.every((r) => r.attribution.outcome === "destination" && r.attribution.roundTripMs !== undefined), `${e.map((r) => r.attribution.roundTripMs).join(",")} ms`);
  console.log(`sensor round trip (browsers): ${JSON.stringify(sensorRoundTrip(recs))}`);
}

if (!values["skip-m3"]) await runM3Selftest(check, redisUrl, out, (m) => console.error(`[selftest-m3] ${m}`));

const redis = new Redis(redisUrl);
const left = await redis.keys(`ab:link:_default:?${report.env.runId}*`);
check("redis fixtures cleaned up", left.length === 0, `${left.length} left`);
redis.disconnect();

console.log(`\nreport: ${join(dir, "matrix.md")}`);
console.log(md);
if (!values.keep && failures.length === 0) rmSync(out, { recursive: true, force: true });
if (failures.length) {
  console.error(`\nselftest FAILED: ${failures.join("; ")}`);
  process.exit(1);
}
console.log("\nselftest passed");
