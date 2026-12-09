import type { ClientProfile, HumanClass, Scenario } from "./types.js";
import {
  closeAllBrowsers,
  probePlaywright,
  probePuppeteer,
  runPlaywrightHuman,
  runPlaywrightNav,
  runPuppeteer,
} from "./clients/browsers.js";
import { CHROME_HEADERS, CHROME_UA } from "./clients/headers.js";
import { probeRealBrowser, runManual, runNormalLaunch, runNormalLaunchSpec, type HumanSpec, type RealBrowser } from "./clients/human.js";
import { runSensorForge } from "./clients/forge.js";
import { probeCredential, runCredential } from "./clients/credential.js";
import {
  probeBotAuth,
  probeChromiumHeadless,
  runBeaconForger,
  runCanaryClicker,
  runEnumerationScraper,
  runHoneypotCrawler,
  runKeyCloner,
  runMouseBot,
  runPowFarm,
  runWebBotAuth,
  type MouseKind,
} from "./clients/m3bots.js";
import {
  ANTIDETECT_INIT_SCRIPT,
  IPHONE_UA,
  probeCurlCffi,
  probePwEngine,
  probeSelenium,
  probeStealth,
  runCurlCffi,
  runPlaywrightBot,
  runSelenium,
  runStealth,
} from "./clients/m2bots.js";
import {
  DOCKER_CURL_IMAGE,
  DOCKER_WGET_IMAGE,
  probeAxios,
  probeDocker,
  probeGo,
  probeHostCurl,
  probeNode,
  probePython,
  runDockerCurl,
  runDockerWget,
  runGo,
  runHostCurl,
  runNode,
  runPython,
} from "./clients/tools.js";

export { closeAllBrowsers };

/**
 * Scenario catalogue in report order. `{mode}-invisible` = sensor auto (M2 two-phase flow), `{mode}-sensor-off` = M1 token flow,
 * `{mode}-none` = challengeType none (forces sensor off). Opt-in scenarios (bot action / targeting variants used by the
 * self-test) are only selected when named explicitly.
 */
const m3 = (id: string, mode: Scenario["mode"], challengeType: Scenario["challengeType"], extra: Partial<Scenario> = {}): Scenario => ({ id: `m3-${id}`, mode, challengeType, sensor: "auto", set: "m3", ...extra });

/**
 * M3 scenarios (architecture 16): ids `m3-...`, selected with `--scenarios m3` (all), a prefix or exact ids; never part of the default
 * matrix. mode x challengeType (`interactive` needs AB_INTERACTIVE_ENABLED=1 on the edge; permissive never gets the puzzle), PoW straight from the
 * request phase (sensor off), tracking + beacon, canary link, generated decoy (no decoy URL), Web Bot Auth trusted list on / off.
 */
export const M3_SCENARIOS: Scenario[] = [
  ...(["strict", "balanced", "permissive"] as const).flatMap((mode): Scenario[] => (["invisible", "pow", "interactive"] as const).map((ct) => m3(`${mode}-${ct}`, mode, ct))),
  m3("strict-pow-sensor-off", "strict", "pow", { sensor: "off" }),
  m3("balanced-pow-sensor-off", "balanced", "pow", { sensor: "off" }),
  m3("balanced-pow-tracking", "balanced", "pow", { m3: { tracking: { clickId: true, beacon: true } } }),
  m3("permissive-tracking", "permissive", "pow", { m3: { tracking: { clickId: true, beacon: true } } }),
  m3("balanced-canary", "balanced", "pow", { m3: { canary: true } }),
  m3("balanced-gendecoy", "balanced", "pow", { m3: { noDecoy: true } }),
  m3("balanced-gendecoy-sensor-off", "balanced", "pow", { sensor: "off", m3: { noDecoy: true } }),
  m3("balanced-botauth-on", "balanced", "pow", { m3: { botAuth: "on" } }),
  m3("balanced-botauth-off", "balanced", "pow", { m3: { botAuth: "off" } }),
  m3("credential", "balanced", "pow"),
  // T-064a: provider CAPTCHA link (needs the org captcha setting; the harness does not set it, see docs/reports/m5/e2e/)
  m3("strict-captcha", "strict", "captcha"),
  m3("balanced-captcha", "balanced", "captcha"),
];

export const SCENARIOS: Scenario[] = [
  ...(["strict", "balanced", "permissive"] as const).flatMap((mode): Scenario[] => [
    { id: `${mode}-invisible`, mode, challengeType: "invisible", sensor: "auto" },
    { id: `${mode}-none`, mode, challengeType: "none" },
  ]),
  ...(["strict", "balanced", "permissive"] as const).map((mode): Scenario => ({ id: `${mode}-sensor-off`, mode, challengeType: "invisible", sensor: "off" })),
  { id: "balanced-block", mode: "balanced", challengeType: "invisible", sensor: "auto", botAction: "block", optIn: true },
  { id: "balanced-tarpit", mode: "balanced", challengeType: "invisible", sensor: "auto", botAction: "tarpit", optIn: true },
  { id: "balanced-notfound", mode: "balanced", challengeType: "invisible", sensor: "auto", botAction: "notfound", optIn: true },
  { id: "balanced-targeted", mode: "balanced", challengeType: "invisible", sensor: "auto", targeted: true, optIn: true },
  ...M3_SCENARIOS,
];

/** Scenarios used by default for the M2 profiles (sensor auto in all modes + the M1 flow for comparison). */
const M2_BOT_SCENARIOS = ["strict-invisible", "balanced-invisible", "permissive-invisible", "balanced-sensor-off"];
const M2_HUMAN_SCENARIOS = ["strict-invisible", "balanced-invisible", "permissive-invisible"];
/** M3 scenarios the real-browser humans run in the headed batch (defined only here, never launched by the harness developer). */
export const HUMAN_M3_SCENARIOS = ["m3-strict-interactive", "m3-strict-captcha", "m3-balanced-captcha", "m3-strict-pow", "m3-balanced-pow", "m3-permissive-pow", "m3-balanced-interactive", "m3-balanced-pow-tracking"];

export const GOOGLEBOT_UA = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)";
const UA_ONLY = { "User-Agent": CHROME_UA };

const always = (): Promise<{ ok: boolean }> => Promise.resolve({ ok: true });

const RESI = ["comcast", "swisscom", "dtag", "orange"];
/** Dedicated residential pools for the profiles that leave IP-keyed L8 flags behind (honeypot / canary / navigation), so they never poison other profiles' IPs. */
const TRAP_IPS = { honeypot: ["orange"], canary: ["dtag"], enumeration: ["swisscom"] };
const CLEAN_IPS = ["comcast"];
const DC = ["aws", "gcp", "hetzner"];
const MOBILE = ["tmobile", "verizon"];

/** Declarations without `headed`: finalize() fills it from HEADED_M2 for the M1/M2 profiles; M3 profiles declare it themselves. */
type Raw = Omit<ClientProfile, "headed"> & { headed?: boolean };

const bot = (p: Omit<Raw, "expected" | "group" | "scenarios"> & { group?: ClientProfile["group"]; scenarios?: string[] }): Raw => ({
  expected: "bot",
  group: "automation",
  scenarios: M2_BOT_SCENARIOS,
  serial: true,
  maxN: 6,
  ...p,
});

/** M2 bot profiles with the layer expected to catch them (metadata for the "caught by layer" report). */
const M2_BOTS: Raw[] = [
  bot({ id: "selenium-chrome-headless", label: "Selenium + chromedriver, headless", category: "automation_framework", browser: true, ips: RESI, expectedLayer: "L3 sensor (navigator.webdriver, cdc_* globals)", probe: (r) => probeSelenium(r, false), run: (c) => runSelenium(c, "selenium", true) }),
  bot({ id: "selenium-chrome-headed", label: "Selenium + chromedriver, headed", category: "automation_framework", browser: true, ips: RESI, expectedLayer: "L3 sensor (navigator.webdriver, cdc_* globals)", probe: (r) => probeSelenium(r, false), run: (c) => runSelenium(c, "selenium", false) }),
  bot({ id: "undetected-chromedriver", label: "undetected-chromedriver (optional, GPL-3.0, headed)", category: "stealth_automation", browser: true, ips: RESI, expectedLayer: "L3 (CDP side effects, native tamper) / L5 consistency; may evade", probe: (r) => probeSelenium(r, true), run: (c) => runSelenium(c, "uc", false) }),
  bot({ id: "puppeteer-stealth-headless", label: "puppeteer-extra + stealth plugin, headless", category: "stealth_automation", scenarios: [...M2_BOT_SCENARIOS, "m3-strict-pow", "m3-balanced-pow"], browser: true, ips: RESI, expectedLayer: "L3 sensor (CDP, native tamper, headless artifacts)", probe: (r) => Promise.resolve(probeStealth(r, "puppeteer")), run: (c) => runStealth(c, "puppeteer", true) }),
  bot({ id: "puppeteer-stealth-headed", label: "puppeteer-extra + stealth plugin, headed", category: "stealth_automation", browser: true, ips: RESI, expectedLayer: "L3 sensor (CDP side effects, native tamper)", probe: (r) => Promise.resolve(probeStealth(r, "puppeteer")), run: (c) => runStealth(c, "puppeteer", false) }),
  bot({ id: "playwright-stealth-headless", label: "playwright-extra + stealth plugin, headless", category: "stealth_automation", scenarios: [...M2_BOT_SCENARIOS, "m3-strict-pow", "m3-balanced-pow"], browser: true, ips: RESI, expectedLayer: "L3 sensor (CDP, native tamper, headless artifacts)", probe: (r) => Promise.resolve(probeStealth(r, "playwright")), run: (c) => runStealth(c, "playwright", true) }),
  bot({ id: "playwright-stealth-headed", label: "playwright-extra + stealth plugin, headed", category: "stealth_automation", browser: true, ips: RESI, expectedLayer: "L3 sensor (CDP side effects, native tamper)", probe: (r) => Promise.resolve(probeStealth(r, "playwright")), run: (c) => runStealth(c, "playwright", false) }),
  bot({ id: "playwright-webkit-headless", label: "Playwright WebKit headless", category: "headless_browser", browser: true, ips: RESI, expectedLayer: "L3 sensor (navigator.webdriver)", probe: () => probePwEngine("webkit"), run: (c) => runPlaywrightBot(c, { engine: "webkit", headed: false }) }),
  bot({ id: "playwright-chromium-headed", label: "Playwright Chromium headed, direct navigation (automation flags)", category: "headless_browser", browser: true, ips: RESI, expectedLayer: "L3 sensor (navigator.webdriver, __playwright globals)", probe: () => probePwEngine("chromium"), run: (c) => runPlaywrightBot(c, { engine: "chromium", headed: true }) }),
  bot({ id: "antidetect-noise", label: "Headed Chromium + canvas/audio noise and patched navigator (anti-detect imitation)", category: "antidetect", browser: true, ips: RESI, expectedLayer: "L4 canvas noise + L3 native tamper", probe: () => probePwEngine("chromium"), run: (c) => runPlaywrightBot(c, { engine: "chromium", headed: true, quiet: true, initScript: ANTIDETECT_INIT_SCRIPT }) }),
  bot({ id: "ua-spoof-iphone-on-desktop", label: "Desktop Chromium with iPhone UA + viewport", category: "spoofed_device", browser: true, ips: RESI, expectedLayer: "L5 consistency (UA vs platform / uaData / touch)", probe: () => probePwEngine("chromium"), run: (c) => runPlaywrightBot(c, { engine: "chromium", headed: true, quiet: true, context: { userAgent: IPHONE_UA, viewport: { width: 390, height: 844 }, deviceScaleFactor: 3 } }) }),
  bot({ id: "tz-lang-spoof", label: "Datacenter IP + browser tz/locale of another country + mismatching Accept-Language", category: "geo_spoof", browser: true, ips: DC, expectedLayer: "L1 datacenter ASN + L5 (timezone/language vs IP and headers)", probe: () => probePwEngine("chromium"), run: (c) => runPlaywrightBot(c, { engine: "chromium", headed: true, quiet: true, context: { timezoneId: "Asia/Tokyo", locale: "ja-JP" }, headers: { "Accept-Language": "ru-RU,ru;q=0.9" } }) }),
  bot({ id: "curl-impersonate", label: "curl_cffi with Chrome TLS/HTTP2 profile (never runs JS)", category: "tls_impersonation", group: "tool", serial: false, maxN: 6, ips: RESI, expectedLayer: "passes L1/L2; caught only as unresolved (never completes the sensor)", probe: (r) => probeCurlCffi(r), run: (c) => runCurlCffi(c, CHROME_HEADERS) }),
  bot({ id: "sensor-forge", label: "HTTP client posting a forged clean-Chrome payload encrypted with the page key", category: "sensor_forgery", group: "tool", serial: false, maxN: 6, ips: RESI, expectedLayer: "L5 cross-layer (TLS fingerprint vs claimed Chrome) + L2 consistency", probe: always, run: (c) => runSensorForge(c, "forge") }),
  bot({ id: "sensor-replay", label: "HTTP client replaying a captured envelope/ticket", category: "sensor_forgery", group: "tool", serial: false, maxN: 6, ips: RESI, expectedLayer: "sensor ticket (single use -> l3.sensor.invalid, VetoBot)", probe: always, run: (c) => runSensorForge(c, "replay") }),
];

interface Variant {
  id: string;
  label: string;
  cls: HumanClass;
  browsers: RealBrowser[];
  spec: Partial<HumanSpec>;
  /** Also run from datacenter test IPs (VPN / cloud desktop). */
  dc?: boolean;
}

const VARIANTS: Variant[] = [
  { id: "default", label: "default", cls: "normal", browsers: ["edge", "chrome", "firefox", "brave"], spec: {}, dc: true },
  { id: "de-ch", label: "--lang=de-CH", cls: "normal", browsers: ["edge", "chrome"], spec: { lang: "de-CH" } },
  { id: "dark", label: "dark mode", cls: "normal", browsers: ["edge", "chrome"], spec: { dark: true } },
  { id: "small", label: "small window", cls: "normal", browsers: ["edge", "chrome"], spec: { small: true } },
  { id: "private", label: "InPrivate/Incognito", cls: "privacy", browsers: ["edge", "chrome"], spec: { private: true }, dc: true },
  { id: "tracking-strict", label: "strict tracking prevention (prefs, best effort)", cls: "privacy", browsers: ["edge"], spec: { trackingStrict: true } },
  { id: "rfp", label: "privacy.resistFingerprinting=true", cls: "privacy", browsers: ["firefox"], spec: { rfp: true } },
  { id: "devtools", label: "DevTools open (--auto-open-devtools-for-tabs)", cls: "normal", browsers: ["edge", "chrome"], spec: { devtools: true }, dc: true },
  { id: "jitless", label: "T-064b: --js-flags=--jitless (JIT off control for the Edge PoW test)", cls: "normal", browsers: ["edge", "chrome"], spec: { extraArgs: ["--js-flags=--jitless"] }, dc: true },
  { id: "esmoff", label: "T-064b: --enable-features=msEdgeDisableEnhancedSecurityMode (Edge enhanced security off, if the feature name is honoured)", cls: "normal", browsers: ["edge"], spec: { extraArgs: ["--enable-features=msEdgeDisableEnhancedSecurityMode"] }, dc: true },
  { id: "h3alt", label: "HTTP/3 probe: Alt-Svc upgrade only (NetLog)", cls: "normal", browsers: ["edge", "chrome"], spec: { netLog: "env" } },
  { id: "h3force", label: "HTTP/3 probe: QUIC forced for localhost:8443 (NetLog)", cls: "normal", browsers: ["edge", "chrome"], spec: { netLog: "env", forceQuic: "localhost:8443" } },
  { id: "nojs", label: "JavaScript disabled", cls: "nojs", browsers: ["edge", "chrome"], spec: { nojs: true }, dc: true },
];
const BROWSER_NAME: Record<RealBrowser, string> = { edge: "Microsoft Edge", chrome: "Google Chrome", firefox: "Firefox", brave: "Brave" };
const IP_CLASSES = [
  { id: "resi", name: "residential", ips: RESI, dc: false },
  { id: "mobile", name: "mobile", ips: MOBILE, dc: false },
  { id: "dc", name: "datacenter", ips: DC, dc: true },
];

/** Real browsers launched like a person would (no automation), cross product browser x variant x IP class. */
const M2_HUMANS: Raw[] = VARIANTS.flatMap((v) =>
  v.browsers.flatMap((b) =>
    IP_CLASSES.filter((ic) => !ic.dc || v.dc).map(
      (ic): Raw => ({
        id: `human-${b}-${v.id}-${ic.id}`,
        label: `${BROWSER_NAME[b]}, ${v.label}, ${ic.name} IP (normal launch, temp profile, no automation)`,
        expected: "human",
        category: "human",
        group: "human",
        humanClass: v.cls,
        ipClass: ic.name,
        browser: v.cls !== "nojs",
        serial: true,
        maxN: 10,
        ips: ic.ips,
        scenarios: [...M2_HUMAN_SCENARIOS, ...HUMAN_M3_SCENARIOS],
        probe: () => probeRealBrowser(b),
        run: (c) => runNormalLaunchSpec(c, { browser: b, ...v.spec }),
      }),
    ),
  ),
);

// ---------------------------------------------------------------- M3 profiles (architecture 16)

const M3_POW = ["m3-strict-pow", "m3-balanced-pow"];
const M3_INTERACTIVE = ["m3-strict-interactive", "m3-balanced-interactive"];

const m3bot = (p: Omit<Raw, "expected" | "group" | "headed"> & { expected?: Raw["expected"]; group?: Raw["group"]; headed?: boolean }): Raw => ({
  expected: "bot",
  group: "automation",
  serial: false,
  maxN: 6,
  headed: false,
  ...p,
});

const mouseBot = (kind: MouseKind, label: string, layer: string, extra: Partial<Raw> = {}): Raw =>
  m3bot({
    id: `mouse-${kind}`,
    label,
    category: "behavior_synthetic",
    browser: true,
    serial: true,
    estSeconds: 9,
    ips: CLEAN_IPS,
    scenarios: [...M3_POW, ...M3_INTERACTIVE, "m3-balanced-pow-tracking"],
    expectedLayer: layer,
    probe: () => probeChromiumHeadless(),
    run: (c) => runMouseBot(c, kind),
    ...extra,
  });

/**
 * M3 bot profiles. All are headless (`headed: false`) except the four `*-m3` / `mouse-bezier-headed` variants, which are
 * defined for the headed batch (T-042) and never launched by the harness developer. Expected layers are metadata for the report.
 */
const M3_PROFILES: Raw[] = [
  mouseBot("linear", "Headless Chromium (automation switches hidden), straight constant-speed CDP mouse moves + centred click on the PoW wait and the puzzle", "L3 cdp -> PoW (escalation floor), then L6 pointer.linear / uncoalesced / click.centered in the challenge phase"),
  mouseBot("bezier", "Headless Chromium, ghost-cursor-style Bezier mouse (ease, jitter, overshoot) through CDP", "L3 cdp -> PoW; only L6 pointer.uncoalesced (0.8); expected to pass PoW, drag may be judged at the puzzle (strict)"),
  mouseBot("replay", "Headless Chromium replaying one recorded (synthetic stand-in) human mouse trajectory verbatim through CDP", "L3 cdp -> PoW; L6 pointer.uncoalesced; identical replays are a candidate for a replay detector (not in 16.9)"),
  m3bot({
    id: "mouse-hybrid-puzzle",
    label: "Headless Chromium: Bezier mouse on the PoW wait, straight constant-speed drag on the puzzle",
    category: "behavior_synthetic",
    browser: true,
    serial: true,
    estSeconds: 9,
    ips: CLEAN_IPS,
    scenarios: M3_INTERACTIVE,
    expectedLayer: "L6 drag.robotic + L7 puzzle (challenge phase, puzzle round)",
    probe: () => probeChromiumHeadless(),
    run: (c) => runMouseBot(c, "bezier", "linear"),
  }),
  m3bot({ id: "pow-farm", label: "HTTP client: parses the PoW page, solves natively in Node, posts at once (datacenter IP)", category: "pow_farm", ips: DC, scenarios: ["m3-strict-pow-sensor-off", "m3-balanced-pow-sensor-off", "m3-balanced-gendecoy-sensor-off"], expectedLayer: "L7 pow.too_fast (challenge phase)", probe: always, run: (c) => runPowFarm(c, "farm") }),
  m3bot({ id: "pow-refuser", label: "HTTP client that fetches the PoW page and never runs the challenge (datacenter IP)", category: "pow_refuser", ips: DC, scenarios: ["m3-strict-pow-sensor-off", "m3-balanced-pow-sensor-off"], expectedLayer: "unresolved: challenge page served, no challenge-phase event", probe: always, run: (c) => runPowFarm(c, "refuser") }),
  m3bot({ id: "honeypot-crawler", label: "HTTP crawler following every anchor of the sensor/challenge page (hidden honeypots included), then the link again", category: "crawler", ips: TRAP_IPS.honeypot, scenarios: [...M3_POW, "m3-balanced-gendecoy"], expectedLayer: "L8 honeypot.hit (request phase of the second request, VetoBot)", probe: always, run: runHoneypotCrawler }),
  m3bot({ id: "enumeration-scraper", label: "HTTP scraper: sequential slug probes (404s) at a steady rhythm, then the real link", category: "scraper", ips: TRAP_IPS.enumeration, scenarios: ["m3-balanced-pow", "m3-balanced-gendecoy"], expectedLayer: "L8 nav.enumeration (request phase)", probe: always, run: runEnumerationScraper }),
  m3bot({ id: "canary-clicker", label: "HTTP client opening the hidden canary link (looks like a browser)", category: "crawler", ips: TRAP_IPS.canary, scenarios: ["m3-balanced-canary"], expectedLayer: "L8 canary.hit (request phase, VetoBot)", probe: always, run: runCanaryClicker }),
  m3bot({ id: "webbotauth-trusted", label: "Web Bot Auth: Ed25519-signed requests from an agent whose host is in AB_BOTAUTH_TRUSTED (datacenter IP)", expected: "verified", group: "verified", category: "verified_agent", ips: DC, needs: ["botauth"], scenarios: ["m3-balanced-botauth-on", "m3-balanced-botauth-off"], expectedLayer: "L7 botauth.verified (VetoAllow, request phase); with the list off: botauth.declared", probe: async () => probeBotAuth(), run: (c) => runWebBotAuth(c, "trusted") }),
  m3bot({ id: "webbotauth-untrusted", label: "Web Bot Auth: valid signature from an agent that is NOT in the trusted list (an honest, self-identified bot)", category: "declared_agent", ips: DC, needs: ["botauth"], scenarios: ["m3-balanced-botauth-on", "m3-balanced-botauth-off"], expectedLayer: "L7 botauth.declared (3.0)", probe: async () => probeBotAuth(), run: (c) => runWebBotAuth(c, "untrusted") }),
  m3bot({ id: "webbotauth-invalid", label: "Web Bot Auth: signature made with a key that is not in the agent's directory", category: "spoofed_agent", ips: DC, needs: ["botauth"], scenarios: ["m3-balanced-botauth-on", "m3-balanced-botauth-off"], expectedLayer: "L7 botauth.invalid (2.5)", probe: async () => probeBotAuth(), run: (c) => runWebBotAuth(c, "invalid") }),
  m3bot({ id: "credential-stuffer", group: "credential", category: "credential_abuse", label: "Credential stuffing against POST /v1/risk/login (many accounts, one source, failures)", needs: ["api"], detectVia: "login", maxN: 3, scenarios: ["m3-credential"], expectedLayer: "credential abuse: stuffing / velocity flags", probe: async () => probeCredential("risk"), run: (c) => runCredential(c, { pattern: "stuffing", target: "risk" }) }),
  m3bot({ id: "password-sprayer", group: "credential", category: "credential_abuse", label: "Password spray against POST /v1/risk/login (one password, many accounts)", needs: ["api"], detectVia: "login", maxN: 3, scenarios: ["m3-credential"], expectedLayer: "credential abuse: spray flag", probe: async () => probeCredential("risk"), run: (c) => runCredential(c, { pattern: "spray", target: "risk" }) }),
  m3bot({ id: "credential-stuffer-platform", group: "credential", category: "credential_abuse", label: "Credential stuffing against the platform login of an ISOLATED API (POST /v1/auth/login)", needs: ["api"], detectVia: "login", maxN: 2, scenarios: ["m3-credential"], expectedLayer: "platform login throttling / velocity", probe: async () => probeCredential("platform"), run: (c) => runCredential(c, { pattern: "stuffing", target: "platform" }) }),
  m3bot({ id: "password-sprayer-platform", group: "credential", category: "credential_abuse", label: "Password spray against the platform login of an ISOLATED API (one password, 5+ accounts)", needs: ["api"], detectVia: "login", maxN: 2, scenarios: ["m3-credential"], expectedLayer: "platform login: spray counters (16.7)", probe: async () => probeCredential("platform"), run: (c) => runCredential(c, { pattern: "spray", target: "platform" }) }),
  m3bot({ id: "beacon-forger", label: "HTTP client: takes the click id from a real redirect, then POSTs fabricated beacons (perfect pointer), a replay and a forged cid", category: "beacon_forgery", ips: CLEAN_IPS, detectVia: "beacon", scenarios: ["m3-permissive-tracking"], expectedLayer: "L6 beacon (post-hoc: l6.pointer.linear / uncoalesced / click.centered); replay and forged cid ignored", probe: always, run: runBeaconForger }),
  m3bot({ id: "variant-forger", label: "HTTP client posting the forged clean-Chrome payload with a wrong variant map / bad VM token", category: "sensor_forgery", ips: CLEAN_IPS, scenarios: [...M3_POW, "m3-balanced-gendecoy"], expectedLayer: "L3 sensor.invalid (VetoBot, sensor phase: wrong variant / bad vm.tok)", probe: always, run: (c) => runSensorForge(c, Number([...c.slug].reduce((a, ch) => a + ch.charCodeAt(0), 0)) % 2 === 0 ? "variant-wrong-var" : "variant-bad-token") }),
  m3bot({ id: "key-cloner", label: "Headless Chromium keeping ONE IndexedDB device key across rotating fingerprints (UA family, timezone, hardware, canvas)", category: "device_key_cloning", browser: true, serial: true, estSeconds: 8, maxN: 6, ips: CLEAN_IPS, scenarios: ["m3-balanced-pow"], expectedLayer: "L7 key.fp_drift (>= 3 device hashes / >= 2 UA families per kid in 24 h)", probe: () => probeChromiumHeadless(), run: runKeyCloner }),
  // ---- headed variants (defined for the T-042 batch; never launched without --allow-headed) ----
  m3bot({ id: "puppeteer-stealth-headed-m3", headed: true, estSeconds: 35, label: "puppeteer-extra + stealth plugin, headed, against PoW / puzzle", category: "stealth_automation", browser: true, serial: true, maxN: 5, ips: RESI, scenarios: [...M3_POW, ...M3_INTERACTIVE], expectedLayer: "L3 cdp -> PoW (escalation floor); M2: passed strict/balanced 0/9", probe: (r) => Promise.resolve(probeStealth(r, "puppeteer")), run: (c) => runStealth(c, "puppeteer", false) }),
  m3bot({ id: "playwright-stealth-headed-m3", headed: true, estSeconds: 35, label: "playwright-extra + stealth plugin, headed, against PoW / puzzle", category: "stealth_automation", browser: true, serial: true, maxN: 5, ips: RESI, scenarios: [...M3_POW, ...M3_INTERACTIVE], expectedLayer: "L3 cdp -> PoW (escalation floor); M2: passed strict/balanced 0/9", probe: (r) => Promise.resolve(probeStealth(r, "playwright")), run: (c) => runStealth(c, "playwright", false) }),
  m3bot({ id: "antidetect-noise-m3", headed: true, estSeconds: 35, label: "Headed Chromium + canvas/audio noise and patched navigator (anti-detect imitation) against PoW / puzzle", category: "antidetect", browser: true, serial: true, maxN: 5, ips: RESI, scenarios: [...M3_POW, ...M3_INTERACTIVE], expectedLayer: "L4 canvas noise + L3 native tamper -> PoW; M2: passed (1/5, 0/5)", probe: () => probePwEngine("chromium"), run: (c) => runPlaywrightBot(c, { engine: "chromium", headed: true, quiet: true, initScript: ANTIDETECT_INIT_SCRIPT }) }),
  mouseBot("bezier", "Headed Chromium, Bezier mouse through CDP on the PoW wait and the puzzle (real window)", "L3 cdp -> PoW; L6 uncoalesced; real compositor timing", { id: "mouse-bezier-headed", headed: true, estSeconds: 25, scenarios: [...M3_POW, ...M3_INTERACTIVE], run: (c) => runMouseBot(c, "bezier", "bezier", true) }),
];

/**
 * The client profile catalogue (stable order = report order). To add a profile, append an
 * object here: `id`, `expected`, `category`, `group`, a `probe` (can this run on the host?)
 * and a `run` that performs one request/navigation and returns what it saw.
 */
const RAW_PROFILES: Raw[] = [
  // ---- non-browser tools ----
  { id: "curl-windows", label: "curl.exe (Windows host)", expected: "bot", category: "http_tool", group: "tool", probe: () => probeHostCurl(), run: runHostCurl },
  { id: "curl-linux-docker", label: "curl in container (curlimages/curl)", expected: "bot", category: "http_tool", group: "tool", probe: () => probeDocker(DOCKER_CURL_IMAGE), run: runDockerCurl },
  { id: "wget-busybox-docker", label: "busybox wget in container (alpine)", expected: "bot", category: "http_tool", group: "tool", probe: () => probeDocker(DOCKER_WGET_IMAGE), run: runDockerWget },
  { id: "python-requests-default", label: "Python requests, default UA", expected: "bot", category: "http_library", group: "tool", probe: (r) => probePython(r, "requests"), run: (c) => runPython(c, "requests", {}) },
  { id: "python-requests-spoofed", label: "Python requests, spoofed Chrome UA", expected: "bot", category: "spoofed_ua_library", group: "tool", probe: (r) => probePython(r, "requests"), run: (c) => runPython(c, "requests", UA_ONLY) },
  { id: "python-httpx-h2-chrome", label: "Python httpx HTTP/2, spoofed Chrome headers", expected: "bot", category: "spoofed_ua_library", group: "tool", probe: (r) => probePython(r, "httpx"), run: (c) => runPython(c, "httpx", CHROME_HEADERS) },
  { id: "go-nethttp-spoofed", label: "Go net/http, spoofed Chrome UA", expected: "bot", category: "spoofed_ua_library", group: "tool", probe: (r) => probeGo(r), run: (c) => runGo(c, UA_ONLY) },
  { id: "node-fetch-default", label: "Node fetch, default UA", expected: "bot", category: "http_library", group: "tool", probe: probeNode, run: (c) => runNode(c, "fetch", {}) },
  { id: "node-fetch-spoofed", label: "Node fetch, spoofed Chrome UA", expected: "bot", category: "spoofed_ua_library", group: "tool", probe: probeNode, run: (c) => runNode(c, "fetch", UA_ONLY) },
  { id: "axios-default", label: "axios, default UA", expected: "bot", category: "http_library", group: "tool", probe: probeAxios, run: (c) => runNode(c, "axios", {}) },
  // ---- automation frameworks ----
  { id: "puppeteer-headless-shell", expectedLayer: "L2/L3 (HeadlessChrome UA; webdriver in sensor)", browser: true, label: "Puppeteer chrome-headless-shell", expected: "bot", category: "headless_browser", group: "automation", serial: true, probe: (r) => probePuppeteer(r), run: runPuppeteer },
  { id: "playwright-chromium-headless", expectedLayer: "L2/L3 (HeadlessChrome UA at phase 1; webdriver in sensor)", browser: true, label: "Playwright Chromium headless (new headless)", expected: "bot", category: "headless_browser", group: "automation", serial: true, probe: () => probePlaywright("chromium-new-headless"), run: (c) => runPlaywrightNav(c, { kind: "chromium-new-headless" }) },
  { id: "playwright-chromium-stealth-lite", expectedLayer: "L3 sensor (webdriver / automation globals)", browser: true, label: "Playwright Chromium headless, UA + sec-ch-ua overridden (stealth-lite)", expected: "bot", category: "stealth_headless", group: "automation", serial: true, probe: () => probePlaywright("chromium-new-headless"), run: (c) => runPlaywrightNav(c, { kind: "chromium-new-headless", stealthLite: true }) },
  { id: "playwright-firefox-headless", expectedLayer: "L3 sensor (navigator.webdriver)", browser: true, label: "Playwright Firefox headless", expected: "bot", category: "headless_browser", group: "automation", serial: true, probe: () => probePlaywright("firefox-headless"), run: (c) => runPlaywrightNav(c, { kind: "firefox-headless" }) },
  // ---- IP profiles (browser-like header client + X-AB-Test-Client-IP) ----
  ...(
    [
      ["aws", "AWS"],
      ["gcp", "GCP"],
      ["azure", "Azure"],
      ["hetzner", "Hetzner"],
      ["digitalocean", "DigitalOcean"],
    ] as const
  ).map(([id, name]): Raw => ({ id: `ip-datacenter-${id}`, label: `Chrome-like headers from ${name} IP`, expected: "bot", category: "datacenter_ip", group: "ip", ips: [id], probe: always, run: (c) => runNode(c, "fetch", CHROME_HEADERS) })),
  { id: "ip-residential", label: "probe: Chrome-like headers from residential ISP IPs (header-only, no JS)", expected: "human", category: "human", group: "ip", humanClass: "probe", ips: ["comcast", "swisscom", "dtag", "orange"], probe: always, run: (c) => runNode(c, "fetch", CHROME_HEADERS) },
  { id: "ip-mobile", label: "probe: Chrome-like headers from mobile carrier IPs (header-only, no JS)", expected: "human", category: "human", group: "ip", humanClass: "probe", ips: ["tmobile", "verizon"], probe: always, run: (c) => runNode(c, "fetch", CHROME_HEADERS) },
  { id: "ip-tor-exit", label: "Chrome-like headers from Tor exit IPs", expected: "bot", category: "tor", group: "ip", ips: ["tor"], probe: always, run: (c) => runNode(c, "fetch", CHROME_HEADERS) },
  { id: "ip-googlebot-verified", label: "Googlebot UA from Googlebot range (verified agent)", expected: "verified", category: "verified_agent", group: "verified", ips: ["googlebot"], probe: always, run: (c) => runNode(c, "fetch", { "User-Agent": GOOGLEBOT_UA }) },
  { id: "ip-aws-googlebot-ua", label: "Googlebot UA from AWS IP (spoofed crawler)", expected: "bot", category: "spoofed_agent", group: "ip", ips: ["aws"], probe: always, run: (c) => runNode(c, "fetch", { "User-Agent": GOOGLEBOT_UA }) },
  // ---- humans ----
  { id: "human-edge-normal", humanClass: "normal", browser: true, label: "Microsoft Edge, normal launch (temp profile, no automation)", expected: "human", category: "human", group: "human", serial: true, maxN: 10, probe: () => probeRealBrowser("edge"), run: (c) => runNormalLaunch(c, "edge") },
  { id: "human-chrome-normal", humanClass: "normal", browser: true, label: "Google Chrome, normal launch (temp profile, no automation)", expected: "human", category: "human", group: "human", serial: true, maxN: 10, probe: () => probeRealBrowser("chrome"), run: (c) => runNormalLaunch(c, "chrome") },
  { id: "human-scripted-chromium-headed", humanClass: "automation", browser: true, expectedLayer: "L3 sensor (automation flags; detected in M2)", label: "Playwright headed Chromium, landing page + human-like mouse (human_scripted)", expected: "human", category: "human", group: "human", humanScripted: true, serial: true, maxN: 10, probe: () => probePlaywright("chromium-headed"), run: (c) => runPlaywrightHuman(c, "chromium-headed") },
  { id: "human-scripted-firefox-headed", humanClass: "automation", browser: true, expectedLayer: "L3 sensor (automation flags; detected in M2)", label: "Playwright headed Firefox, landing page + human-like mouse (human_scripted)", expected: "human", category: "human", group: "human", humanScripted: true, serial: true, maxN: 10, probe: () => probePlaywright("firefox-headed"), run: (c) => runPlaywrightHuman(c, "firefox-headed") },
  { id: "human-scripted-chromium-residential-ip", humanClass: "automation", browser: true, expectedLayer: "L3 sensor (automation flags; detected in M2)", label: "Playwright headed Chromium (real browser fingerprint) from residential ISP IPs (human_scripted)", expected: "human", category: "human", group: "human", humanScripted: true, serial: true, maxN: 10, ips: ["comcast", "swisscom", "dtag", "orange"], probe: () => probePlaywright("chromium-headed"), run: (c) => runPlaywrightHuman(c, "chromium-headed") },
  { id: "human-scripted-chromium-mobile-ip", humanClass: "automation", browser: true, expectedLayer: "L3 sensor (automation flags; detected in M2)", label: "Playwright headed Chromium (real browser fingerprint) from mobile carrier IPs (human_scripted)", expected: "human", category: "human", group: "human", humanScripted: true, serial: true, maxN: 10, ips: ["tmobile", "verizon"], probe: () => probePlaywright("chromium-headed"), run: (c) => runPlaywrightHuman(c, "chromium-headed") },
  { id: "browser-datacenter-ip", expectedLayer: "L1 datacenter ASN + L3 sensor", browser: true, label: "Playwright headed Chromium (real browser fingerprint, human-like) from datacenter IPs: scraper with a real browser", expected: "bot", category: "datacenter_browser", group: "automation", serial: true, maxN: 10, ips: ["aws", "gcp", "hetzner"], probe: () => probePlaywright("chromium-headed"), run: (c) => runPlaywrightHuman(c, "chromium-headed") },
  // ---- M2 automation / evasion bots (browser bots get residential IPs through the as-ip hook so L1 does not decide alone) ----
  ...M2_BOTS,
  // ---- M2 real, non-automated humans (normal OS process, simulated IP via the as-ip hook) ----
  ...M2_HUMANS,
  { id: "human-manual", label: "Real person clicking printed links (--manual)", expected: "human", category: "human", group: "human", manual: true, maxN: 1, scenarios: ["strict-invisible", "balanced-invisible", "permissive-invisible", ...HUMAN_M3_SCENARIOS], probe: always, run: runManual },
  // ---- M3 profiles ----
  ...M3_PROFILES,
];

/** M1/M2 profiles that open a visible window (everything else is headless / HTTP only). */
const HEADED_M2 = (id: string): boolean =>
  id.startsWith("human-") ||
  id === "browser-datacenter-ip" ||
  id.endsWith("-headed") ||
  ["undetected-chromedriver", "antidetect-noise", "ua-spoof-iphone-on-desktop", "tz-lang-spoof"].includes(id);

/** Every profile declares `headed`; the runner skips headed ones unless `--allow-headed` is passed. */
export const PROFILES: ClientProfile[] = RAW_PROFILES.map((p) => ({ ...p, headed: p.headed ?? HEADED_M2(p.id) }));

/** Resolve --profiles selection: comma list of ids or prefixes; empty = all non-manual. */
export function selectProfiles(spec: string | undefined, manual: boolean): ClientProfile[] {
  const wanted = (spec ?? "").split(",").map((s) => s.trim()).filter(Boolean);
  return PROFILES.filter((p) => {
    if (p.manual) return manual && (wanted.length === 0 || wanted.some((w) => p.id.startsWith(w)));
    return wanted.length === 0 || wanted.some((w) => p.id === w || p.id.startsWith(w));
  });
}

/**
 * Resolve --scenarios: ids or prefixes. Opt-in scenarios (M2 `balanced-block`...) only by exact id; M3 scenarios (`m3-...`) are never in
 * the default selection: name them, use a prefix starting with `m3-`, or `m3` for all.
 */
export function selectScenarios(spec: string | undefined): Scenario[] {
  const wanted = (spec ?? "").split(",").map((s) => s.trim()).filter(Boolean);
  return SCENARIOS.filter((s) => {
    if (wanted.length === 0) return !s.optIn && s.set !== "m3";
    return wanted.some((w) => s.id === w || w === `=${s.id}` || (!w.startsWith("=") && s.set === "m3" ? w === "m3" || (w.startsWith("m3-") && s.id.startsWith(w)) : !s.optIn && s.id.startsWith(w)));
  });
}
