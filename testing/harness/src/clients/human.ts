import { spawn } from "node:child_process";
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { CaseContext, ClientResult, ProfileAvailability } from "../types.js";
import { exec } from "./exec.js";

export type RealBrowser = "edge" | "chrome" | "firefox" | "brave";

function candidates(b: RealBrowser): string[] {
  const pf = process.env["ProgramFiles"] ?? "C:\\Program Files";
  const pf86 = process.env["ProgramFiles(x86)"] ?? "C:\\Program Files (x86)";
  const local = process.env["LOCALAPPDATA"] ?? "";
  if (process.platform !== "win32") return [];
  switch (b) {
    case "edge":
      return [join(pf86, "Microsoft", "Edge", "Application", "msedge.exe"), join(pf, "Microsoft", "Edge", "Application", "msedge.exe")];
    case "chrome":
      return [join(pf, "Google", "Chrome", "Application", "chrome.exe"), join(pf86, "Google", "Chrome", "Application", "chrome.exe"), join(local, "Google", "Chrome", "Application", "chrome.exe")];
    case "firefox":
      return [join(pf, "Mozilla Firefox", "firefox.exe"), join(pf86, "Mozilla Firefox", "firefox.exe")];
    case "brave":
      return [join(pf, "BraveSoftware", "Brave-Browser", "Application", "brave.exe"), join(pf86, "BraveSoftware", "Brave-Browser", "Application", "brave.exe"), join(local, "BraveSoftware", "Brave-Browser", "Application", "brave.exe")];
  }
}

export function findBrowser(b: RealBrowser): string | undefined {
  return candidates(b).find((p) => existsSync(p));
}

export function probeRealBrowser(b: RealBrowser): Promise<ProfileAvailability> {
  if (process.platform !== "win32") return Promise.resolve({ ok: false, reason: "normal-launch driver implemented for Windows hosts only" });
  return Promise.resolve(findBrowser(b) ? { ok: true } : { ok: false, reason: `${b} not installed (skipped)` });
}

/** How a normally launched browser is configured (never automation: plain OS process, temp profile). */
export interface HumanSpec {
  browser: RealBrowser;
  /** `--lang` + Accept-Language preference, e.g. "de-CH". */
  lang?: string;
  dark?: boolean;
  small?: boolean;
  /** InPrivate (Edge) / Incognito (Chrome, Brave) / private window (Firefox). */
  private?: boolean;
  /** JavaScript disabled through profile preferences + `--blink-settings=scriptEnabled=false`. */
  nojs?: boolean;
  /** Edge strict tracking prevention (best effort: written to the temp profile preferences). */
  trackingStrict?: boolean;
  /** DevTools opened automatically for every tab (the section 18.3 human cost: CDP-like side effects of an open inspector). */
  devtools?: boolean;
  /** Chromium: force QUIC for this host:port (T-064a HTTP/3 probe); NetLog written to `netLog`. */
  forceQuic?: string;
  /** "env": write a NetLog to $AB_HARNESS_NETLOG_DIR/<slug>.json (set by runNormalLaunchSpec; a path in chromiumArgs). */
  netLog?: string;
  /** Firefox privacy.resistFingerprinting=true. */
  rfp?: boolean;
  /** Extra Chromium command-line switches (T-064b Edge PoW test: `--js-flags=--jitless`, `--enable-features=msEdgeDisableEnhancedSecurityMode`). */
  extraArgs?: string[];
}

/**
 * First URL a normally launched browser opens. With a simulated IP it is the dev hook
 * `/__ab/dev/as-ip?ip=..&next=/slug` (architecture 15.13), which sets the `__ab_test_ip` cookie and redirects,
 * so no automation flag or extra header is needed. Without an IP it is the link itself.
 */
export function startUrl(ctx: CaseContext): string {
  if (!ctx.testIp) return ctx.url;
  return `${ctx.edgeBase}/__ab/dev/as-ip?ip=${encodeURIComponent(ctx.testIp)}&next=${encodeURIComponent(`/${ctx.slug}`)}`;
}

/** Preferences JSON for a Chromium-family temp profile (`Default/Preferences`). Pure. */
export function chromiumPrefs(spec: HumanSpec): Record<string, unknown> {
  const prefs: Record<string, unknown> = { browser: { has_seen_welcome_page: true } };
  if (spec.lang) prefs["intl"] = { accept_languages: `${spec.lang},${spec.lang.split("-")[0]};q=0.9,en;q=0.8` };
  if (spec.nojs) prefs["profile"] = { default_content_setting_values: { javascript: 2 } };
  if (spec.trackingStrict) prefs["tracking_prevention"] = { enabled: true, level: 3, tracking_prevention_level: 3 };
  return prefs;
}

/** Chromium-family command line (without the executable). Pure. */
export function chromiumArgs(spec: HumanSpec, dir: string, url: string): string[] {
  const a = [
    `--user-data-dir=${dir}`,
    "--no-first-run",
    "--no-default-browser-check",
    process.env["AB_HARNESS_SPKI"] ? `--ignore-certificate-errors-spki-list=${process.env["AB_HARNESS_SPKI"]}` : "--ignore-certificate-errors",
    spec.small ? "--window-size=420,720" : "--window-size=1100,720",
    "--window-position=20,20",
    "--new-window",
  ];
  if (spec.lang) a.push(`--lang=${spec.lang}`);
  if (spec.dark) a.push("--force-dark-mode", "--enable-features=WebContentsForceDark");
  if (spec.private) a.push(spec.browser === "edge" ? "--inprivate" : "--incognito");
  if (spec.nojs) a.push("--blink-settings=scriptEnabled=false");
  if (spec.devtools) a.push("--auto-open-devtools-for-tabs");
  if (spec.extraArgs) a.push(...spec.extraArgs);
  if (spec.forceQuic) a.push("--enable-quic", `--origin-to-force-quic-on=${spec.forceQuic}`);
  if (spec.netLog) a.push(`--log-net-log=${spec.netLog}`, "--net-log-capture-mode=Default");
  a.push(url);
  return a;
}

/** user.js for a Firefox temp profile. Pure. */
export function firefoxUserJs(spec: HumanSpec): string {
  const p: Record<string, string | boolean | number> = {
    "browser.shell.checkDefaultBrowser": false,
    "browser.startup.homepage_override.mstone": "ignore",
    "browser.aboutwelcome.enabled": false,
    "datareporting.policy.dataSubmissionEnabled": false,
    "toolkit.telemetry.reportingpolicy.firstRun": false,
    "browser.tabs.warnOnClose": false,
    "startup.homepage_welcome_url": "",
    "browser.startup.page": 0,
    // trust the Windows root store (the dev CA is installed there), like Edge/Chrome do
    "security.enterprise_roots.enabled": true,
    "security.certerrors.mitm.auto_enable_enterprise_roots": true,
  };
  if (spec.rfp) p["privacy.resistFingerprinting"] = true;
  if (spec.lang) p["intl.accept_languages"] = `${spec.lang},${spec.lang.split("-")[0]},en`;
  if (spec.nojs) p["javascript.enabled"] = false;
  return Object.entries(p).map(([k, v]) => `user_pref(${JSON.stringify(k)}, ${JSON.stringify(v)});`).join("\n") + "\n";
}

/** Kill every process whose command line contains our unique temp user-data-dir (Windows). */
export async function killTree(pid: number | undefined, dir: string): Promise<void> {
  if (pid) await exec("taskkill", ["/PID", String(pid), "/T", "/F"], { timeoutMs: 15000 });
  const ps = `Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -like '*${dir.replace(/'/g, "''")}*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }`;
  await exec("powershell", ["-NoProfile", "-NonInteractive", "-Command", ps], { timeoutMs: 20000 });
}

/** Remove a temp profile directory, retrying while the (just killed) browser still holds file handles. */
export async function removeDirRetry(dir: string): Promise<void> {
  for (let i = 0; i < 20; i++) {
    try {
      rmSync(dir, { recursive: true, force: true });
      return;
    } catch {
      await new Promise((r) => setTimeout(r, 500));
    }
  }
}

/**
 * Launch the host browser as an ordinary OS process: temp profile, no CDP, no automation
 * flags. Closed after the outcome is recorded; the temp profile is removed.
 * `--ignore-certificate-errors` is passed only because the dev edge uses a self-signed cert.
 */
export async function runNormalLaunchSpec(ctx: CaseContext, spec: HumanSpec): Promise<ClientResult> {
  const exe = findBrowser(spec.browser);
  if (!exe) return { error: `${spec.browser} not found` };
  const dir = mkdtempSync(join(tmpdir(), `ab-harness-${spec.browser}-`));
  const url = startUrl(ctx);
  let args: string[];
  if (spec.browser === "firefox") {
    writeFileSync(join(dir, "user.js"), firefoxUserJs(spec));
    // dev CA through the temp profile's OWN NSS database (cert9.db/key4.db made with certutil in a container; no certificate-store change)
    const nss = process.env["AB_HARNESS_FF_NSS"];
    if (nss) for (const f of ["cert9.db", "key4.db", "pkcs11.txt"]) if (existsSync(join(nss, f))) copyFileSync(join(nss, f), join(dir, f));
    args = ["-profile", dir, "-no-remote", "-new-instance", ...(spec.private ? ["-private-window"] : ["-new-window"]), url];
  } else {
    mkdirSync(join(dir, "Default"), { recursive: true });
    writeFileSync(join(dir, "Default", "Preferences"), JSON.stringify(chromiumPrefs(spec)));
    const nl = spec.netLog === "env" && process.env["AB_HARNESS_NETLOG_DIR"] ? join(process.env["AB_HARNESS_NETLOG_DIR"], `${ctx.slug}.json`) : undefined;
    args = chromiumArgs({ ...spec, netLog: nl }, dir, url);
  }
  const started = Date.now();
  const child = spawn(exe, args, { stdio: "ignore", windowsHide: false, detached: false });
  try {
    const hit = await ctx.waitForHit(Math.max(ctx.timeoutMs, 15000));
    // brief grace so a decoy/dest page finishes rendering before we close it
    if (hit) await new Promise((r) => setTimeout(r, 400 + ctx.lingerMs));
    return { durationMs: Date.now() - started };
  } finally {
    await killTree(child.pid, dir);
    await removeDirRetry(dir);
  }
}

/** M1-compatible entry: Edge / Chrome with the default configuration. */
export const runNormalLaunch = (ctx: CaseContext, b: RealBrowser): Promise<ClientResult> => runNormalLaunchSpec(ctx, { browser: b });

/** Manual mode: the caller prints the URL; we only wait for a recorded outcome. */
export async function runManual(ctx: CaseContext): Promise<ClientResult> {
  ctx.log(`MANUAL: open this link in a real browser: ${ctx.url}`);
  const hit = await ctx.waitForHit(Math.max(ctx.timeoutMs, 20 * 60_000));
  return hit ? {} : { error: "no outcome observed (timeout)" };
}
