import { appendFileSync, mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { randomBytes, randomUUID } from "node:crypto";
import { Redis } from "ioredis";
import { attribute } from "./attribution.js";
import { CHROME_HEADERS } from "./clients/headers.js";
import { fetchDecisions } from "./http-util.js";
import { pickIp, resolveIpProfiles, type IpProfile } from "./ip-profiles.js";
import { Fixtures, type LinkSpec } from "./link-fixtures.js";
import { startMockEdge, type MockEdge } from "./mock-edge.js";
import type { M3Options } from "./mock-m3.js";
import { setServices } from "./services.js";
import { loadDirectoryTls, startDirectory, type DirectoryServer } from "./clients/webbotauth.js";
import { insecureGet } from "./http-util.js";
import { request as httpsRequestFn } from "node:https";
import { request as httpRequestFn } from "node:http";
import { startOutcomeServer } from "./outcome-server.js";
import { closeAllBrowsers, selectProfiles, selectScenarios } from "./profiles.js";
import { renderMarkdown, detectionRate, falsePositiveRate, challengePassRate, isRealHuman, isUnresolved, powPassRate, powSolveStats, sensorRoundTrip, type MatrixReport, type WhitelistResult } from "./report.js";
import { measureWhitelistPropagation } from "./whitelist.js";
import type { CaseContext, CaseRecord, ClientProfile, ClientResult, ConversionRecord, DevDecision, HarnessServices, OutcomeHit, Scenario } from "./types.js";

export interface MatrixOptions {
  /** Edge base URL; ignored when mockEdge is true. */
  edge: string;
  mockEdge: boolean;
  mockPort: number;
  /** Mock edge over plain HTTP (for Firefox, which cannot ignore certificate errors). */
  mockHttp?: boolean;
  /** M3 options of the bundled mock edge (variants, interactive, ...); the Web Bot Auth trusted list is wired by the runner. */
  mockM3?: M3Options;
  redis: string;
  out: string;
  n: number;
  nHuman: number;
  /** Spread residential/mobile test IPs per case (off by default: the edge no longer flags shared addresses on one bot, T-027b). */
  spreadIps?: boolean;
  profiles?: string;
  scenarios?: string;
  outcomePort: number;
  outcomeHost?: string;
  outcomePublicHost?: string;
  concurrency: number;
  manual: boolean;
  skipWhitelist: boolean;
  timeoutMs: number;
  dataDir: string;
  dockerHost: string;
  root: string;
  log: (m: string) => void;
  /** Window-free (default true): profiles with `headed: true` are skipped and listed as "skipped (headed)". */
  windowFree?: boolean;
  /** Run headed profiles anyway (opens visible windows): prints the list and the estimated wall time first. */
  allowHeaded?: boolean;
  /** Edge env AB_BOTAUTH_TRUSTED as the operator configured it (real edge): "on" (contains the harness trusted agent host) or "off". Default on. */
  botauthTrusted?: "on" | "off";
  /** Port of the Web Bot Auth trusted key directory (untrusted = next port). 0 = ephemeral (mock edge / selftest). */
  botauthPort?: number;
  /** Host name the edge uses to reach the harness key directory (default localhost; host.docker.internal for the docker edge). */
  botauthHost?: string;
  /** API base for the credential profiles and the postback conversions (e.g. http://localhost:4000), and its key (scopes risk:write, conversions:write). */
  api?: string;
  apiKey?: string;
  /** The API is isolated (`ab_t040*` databases): enables the platform-login attack profiles. */
  apiPlatformLogin?: boolean;
  /** Send simulated pixel / postback conversions for runs that carry a click id (default true). */
  conversions?: boolean;
  /** Real edge: delete the IP-/device-keyed flag keys (FLAG_PATTERNS) in the target Redis before and after the run (default true). */
  clearFlags?: boolean;
  /**
   * Real edge, serial cases only (T-064b, fix-list 19): before EVERY serial case also delete the device history (`ab:dh:*`) and the
   * flag keys, so one case's decoy / many_ips / bad_history never leaks into the next (all fresh temp profiles of one machine share
   * one device hash). Off by default.
   */
  clearFlagsPerCase?: boolean;
}

interface PlannedCase {
  idx: number;
  profile: ClientProfile;
  scenario: Scenario;
  iteration: number;
  slug: string;
}

/** Deterministic case plan: profile order, then scenario order, then iteration. */
export function planCases(profiles: ClientProfile[], scenarios: Scenario[], n: number, nHuman: number, runId: string): PlannedCase[] {
  const out: PlannedCase[] = [];
  for (const profile of profiles) {
    const reps = Math.min(profile.group === "human" ? nHuman : n, profile.maxN ?? Infinity);
    for (const scenario of scenarios) {
      // M3 scenarios only run on profiles that name them (a tool or M2 profile never joins an M3 scenario by accident)
      if (scenario.set === "m3") {
        if (!profile.scenarios?.includes(scenario.id)) continue;
      } else if (profile.scenarios && !profile.scenarios.includes(scenario.id) && !scenario.optIn) continue;
      for (let iteration = 0; iteration < reps; iteration++) {
        const idx = out.length;
        out.push({ idx, profile, scenario, iteration, slug: `t${runId}${idx.toString(36).padStart(3, "0")}` });
      }
    }
  }
  return out;
}

/**
 * Optional (`--spread-ips`): residential/mobile test IPs are spread inside their /24 per case (`caseIdx`). Before T-027b
 * the real edge flagged the IP of every bot decided with Risk >= 90 (`ab:ip:flagged`, 7 days), poisoning humans on a
 * 2-3 IP pool; now mobile/CGNAT are never flagged and residential needs 2 distinct bots (24 h, reduced confidence),
 * so spreading is no longer needed by default. Datacenter,
 * Tor and verified-agent IPs stay exact (their detection depends on the exact address / range).
 */
export function spreadIp(ip: string, caseIdx: number): string {
  const m = /^(\d{1,3}\.\d{1,3}\.\d{1,3})\.(\d{1,3})$/.exec(ip);
  if (!m || caseIdx <= 0) return ip;
  return `${m[1]}.${((Number(m[2]) + caseIdx * 7) % 250) + 2}`;
}

/**
 * Simulated IP of a case. Humans in M3 scenarios keep ONE address per profile (fix-list item 20: one physical machine simulating several
 * IPs fires `l4.device.many_ips`, a harness artefact; the report also counts those signals on human runs).
 */
export function ipFor(profile: ClientProfile, ipProfiles: Map<string, IpProfile>, iteration: number, caseIdx = 0, spread = false, scenario?: Scenario): string | undefined {
  if (!profile.ips) return undefined;
  const all = profile.ips.flatMap((id) => (ipProfiles.get(id)?.ips ?? []).map((ip) => ({ ip, cls: ipProfiles.get(id)?.entry.class })));
  if (!all.length) return undefined;
  const pinned = profile.pinIp === true || (profile.group === "human" && scenario?.set === "m3");
  const pick = all[pinned ? 0 : iteration % all.length] as { ip: string; cls?: string };
  return spread && (pick.cls === "residential" || pick.cls === "mobile") ? spreadIp(pick.ip, caseIdx) : pick.ip;
}

async function pool<T>(items: T[], size: number, fn: (t: T) => Promise<void>): Promise<void> {
  let next = 0;
  const workers = Array.from({ length: Math.max(1, Math.min(size, items.length)) }, async () => {
    for (;;) {
      const i = next++;
      const it = items[i];
      if (it === undefined) return;
      await fn(it);
    }
  });
  await Promise.all(workers);
}

function timestamp(d: Date): string {
  const p = (x: number): string => String(x).padStart(2, "0");
  return `${d.getFullYear()}${p(d.getMonth() + 1)}${p(d.getDate())}-${p(d.getHours())}${p(d.getMinutes())}${p(d.getSeconds())}`;
}

export interface MatrixOutcome {
  report: MatrixReport;
  dir: string;
}

export interface HeadedPartition {
  run: ClientProfile[];
  /** Skipped because they open visible windows (window-free mode). */
  skipped: ClientProfile[];
}

/**
 * Window-free by construction: every profile declares `headed`. With `windowFree` (default) headed profiles are skipped; with
 * `allowHeaded` they run; `windowFree: false` without `allowHeaded` is refused with an error (it would open windows silently).
 */
export function partitionHeaded(profiles: ClientProfile[], o: { windowFree?: boolean; allowHeaded?: boolean }): HeadedPartition {
  const headed = profiles.filter((p) => p.headed);
  if (o.allowHeaded === true) return { run: profiles, skipped: [] };
  if (o.windowFree === false && headed.length > 0) {
    throw new Error(`refusing to run ${headed.length} headed profile(s) without --allow-headed: ${headed.map((p) => p.id).join(", ")}`);
  }
  return { run: profiles.filter((p) => !p.headed), skipped: headed };
}

/** Estimated wall seconds of the planned headed cases (default 15 s per case, `estSeconds` per profile; serial). */
export function estimateHeadedSeconds(cases: { profile: ClientProfile }[]): number {
  return cases.filter((c) => c.profile.headed).reduce((s, c) => s + (c.profile.estSeconds ?? 15), 0);
}

/** Scenario-dependent ground truth: the trusted Web Bot Auth agent is only a verified agent while its host is in AB_BOTAUTH_TRUSTED. */
export function expectedFor(profile: ClientProfile, scenario: Scenario): ClientProfile["expected"] {
  if (profile.id === "webbotauth-trusted" && scenario.m3?.botAuth === "off") return "bot";
  return profile.expected;
}

const postJson = (url: string, body: unknown, headers: Record<string, string>): Promise<number> =>
  new Promise((resolve) => {
    const u = new URL(url);
    const data = JSON.stringify(body);
    const req = (u.protocol === "https:" ? httpsRequestFn : httpRequestFn)(
      u,
      { method: "POST", headers: { "content-type": "application/json", "content-length": String(Buffer.byteLength(data)), ...headers }, rejectUnauthorized: false, timeout: 8000 } as Parameters<typeof httpsRequestFn>[1],
      (res) => {
        res.resume();
        res.on("end", () => resolve(res.statusCode ?? 0));
      },
    );
    req.on("error", () => resolve(0));
    req.on("timeout", () => req.destroy());
    req.end(data);
  });

/**
 * Simulated conversion for a run that carried a click id to the destination: humans always convert, bots every other run (a bot that got
 * through and "converts" is the fraud case); pixel and server postback alternate. Weak labels / conversion analytics need this data.
 */
export async function simulateConversion(o: { edgeBase: string; api?: { base: string; key?: string }; hit: OutcomeHit; expected: string; iteration: number; idx: number; slug: string }): Promise<ConversionRecord | undefined> {
  if (!o.hit.cid) return undefined;
  if (o.expected !== "human" && o.iteration % 2 !== 0) return undefined;
  const value = 49.9;
  const currency = "USD";
  const id = `conv-${o.slug}`;
  if (o.idx % 2 === 1 && o.api?.key) {
    const status = await postJson(`${o.api.base.replace(/\/+$/, "").replace(/\/v1$/, "")}/v1/conversions`, { clickId: o.hit.cid, value, currency, conversionId: id }, { authorization: `Bearer ${o.api.key}` });
    return { source: "postback", value, currency, status };
  }
  const r = await insecureGet(`${o.edgeBase}/__ab/px?cid=${encodeURIComponent(o.hit.cid)}&v=${value}&c=${currency}&id=${encodeURIComponent(id)}`, {}, 5000, 64).catch(() => undefined);
  return { source: "pixel", value, currency, status: r?.status ?? 0 };
}

/** Redis key patterns of IP-/device-keyed flags that bot runs leave behind (honeypot, navigation, decoy, shared-IP flags). */
export const FLAG_PATTERNS = ["ab:ip:flag*", "ab:hp:i:*", "ab:hp:d:*", "ab:hp:k:*", "ab:nav:*", "ab:decoy:d:*"];

/** Device-history keys (decision/devhist: device hash, its IP HLL, IP -> devices HLL, flagged marker) cleared per case with `clearFlagsPerCase`. */
export const DEVICE_HISTORY_PATTERNS = ["ab:dh:*", "ab:kh:*", "ab:cid:seen:*"];

/** Delete the flag keys (SCAN, never KEYS) so a human run does not inherit the bots' flags on the 2-3 address pools. Returns the number removed. */
export async function clearFlags(redis: Redis, extra: string[] = []): Promise<number> {
  let n = 0;
  for (const match of [...FLAG_PATTERNS, ...extra]) {
    for await (const keys of redis.scanStream({ match, count: 200 })) {
      const ks = keys as string[];
      if (ks.length) n += await redis.del(...ks);
    }
  }
  return n;
}

/** Run the full matrix and write reports/{timestamp}/{matrix.md,matrix.json,raw.jsonl}. */
export async function runMatrix(opts: MatrixOptions): Promise<MatrixOutcome> {
  const { log } = opts;
  const startedAt = new Date();
  const runId = randomBytes(3).toString("hex");
  const orgId = process.env["AB_HARNESS_ORG_ID"] || randomUUID(); // AB_HARNESS_ORG_ID: use the demo org so ground-truth labels can be posted through the API
  const redis = new Redis(opts.redis, { maxRetriesPerRequest: 2 });
  const fixtures = new Fixtures(redis);
  const outcome = await startOutcomeServer({ port: opts.outcomePort, host: opts.outcomeHost, publicHost: opts.outcomePublicHost });
  let mock: MockEdge | undefined;
  const dirs: DirectoryServer[] = [];
  const notes: string[] = [];
  const scenarioOfSlug = new Map<string, Scenario>();
  try {
    if (!opts.mockEdge && opts.clearFlags !== false) {
      const n = await clearFlags(redis);
      log(`cleared ${n} IP/device flag keys (${FLAG_PATTERNS.join(", ")})`);
    }
    // ---- selection, window-free gate ----
    const selected = selectProfiles(opts.profiles, opts.manual);
    const scenarios = selectScenarios(opts.scenarios);
    if (selected.length === 0 || scenarios.length === 0) throw new Error("no profiles or scenarios selected");
    const gate = partitionHeaded(selected, { windowFree: opts.windowFree ?? true, allowHeaded: opts.allowHeaded });
    const skipped: { profile: string; reason: string }[] = gate.skipped.map((p) => ({ profile: p.id, reason: "skipped (headed)" }));
    for (const p of gate.skipped) log(`skip ${p.id}: skipped (headed)`);
    let profiles = gate.run;
    if (opts.allowHeaded === true) {
      const preview = planCases(profiles, scenarios, opts.n, opts.nHuman, "preview").filter((c) => c.profile.headed);
      if (preview.length) {
        const sec = estimateHeadedSeconds(preview);
        log(`HEADED RUN: ${new Set(preview.map((c) => c.profile.id)).size} headed profile(s), ${preview.length} case(s), est. ${Math.round(sec / 60)} min (${sec} s); visible browser windows will open`);
        for (const id of new Set(preview.map((c) => c.profile.id))) log(`  headed: ${id}`);
        notes.push(`Headed run (--allow-headed): ${preview.length} headed cases, estimated ${Math.round(sec / 60)} min.`);
      }
    }

    // ---- services (Web Bot Auth key directories) ----
    const services: HarnessServices = {};
    const botauthEnv = opts.botauthTrusted ?? "on";
    if (profiles.some((p) => p.needs?.includes("botauth"))) {
      const tls = await loadDirectoryTls(opts.root, [opts.botauthHost ?? "localhost", "localhost", "host.docker.internal"]);
      const publicHost = opts.botauthHost ?? "localhost";
      const base = opts.botauthPort ?? 0;
      const trusted = await startDirectory({ tls, port: base, publicHost, agentName: process.env["AB_HARNESS_BOTAUTH_NAMES"]?.split(",")[0] });
      const untrusted = await startDirectory({ tls, port: base === 0 ? 0 : base + 1, publicHost, agentName: process.env["AB_HARNESS_BOTAUTH_NAMES"]?.split(",")[1] });
      dirs.push(trusted, untrusted);
      services.botauth = { trusted: trusted.agent, untrusted: untrusted.agent, trustedEnv: botauthEnv };
      notes.push(`Web Bot Auth key directories: trusted ${trusted.host}, untrusted ${untrusted.host} (dev CA ${tls.certPath}). Edge env: AB_BOTAUTH_TRUSTED=${botauthEnv === "on" ? trusted.host : "(not containing the trusted host)"} SSL_CERT_FILE=<that CA file>.`);
    }
    if (opts.api) services.api = { base: opts.api, key: opts.apiKey, platformLogin: opts.apiPlatformLogin === true };

    if (opts.mockEdge) {
      const trustedHost = services.botauth?.trusted.host;
      mock = await startMockEdge({
        port: opts.mockPort,
        redisUrl: opts.redis,
        plainHttp: opts.mockHttp,
        m3: { ...(opts.mockM3 ?? {}), botAuthTrusted: (cfg) => (trustedHost && scenarioOfSlug.get(cfg.slug)?.m3?.botAuth !== "off" ? [trustedHost] : []) },
      });
      log(`mock edge on ${mock.url}`);
      services.api ??= { base: mock.url, key: "mock-key", platformLogin: true };
    }
    setServices(services);
    const edgeBase = mock?.url ?? opts.edge.replace(/\/+$/, "");
    outcome.setBeaconOrigin(edgeBase);
    const ipProfiles = await resolveIpProfiles(opts.dataDir);

    // ---- scenarios that depend on the edge's env: skip the ones that cannot apply to the real edge ----
    let usable = scenarios;
    if (!mock && scenarios.some((s) => s.m3?.botAuth)) {
      usable = scenarios.filter((s) => !s.m3?.botAuth || s.m3.botAuth === botauthEnv);
      for (const s of scenarios.filter((x) => !usable.includes(x))) {
        skipped.push({ profile: `scenario ${s.id}`, reason: `needs the edge with AB_BOTAUTH_TRUSTED ${s.m3?.botAuth} (this run declares --botauth-trusted ${botauthEnv})` });
        log(`skip scenario ${s.id}: edge env declared ${botauthEnv}`);
      }
    }

    // ---- profile availability ----
    const runnable: ClientProfile[] = [];
    for (const p of profiles) {
      let a;
      try {
        a = await p.probe(opts.root);
      } catch (e) {
        a = { ok: false, reason: `probe error: ${(e as Error).message}` };
      }
      if (a.ok) runnable.push(p);
      else {
        skipped.push({ profile: p.id, reason: a.reason ?? "unavailable" });
        log(`skip ${p.id}: ${a.reason}`);
      }
    }
    profiles = runnable;

    // ---- fixtures ----
    const cases = planCases(runnable, usable, opts.n, opts.nHuman, runId);
    const specs: LinkSpec[] = cases.map((c) => ({ slug: c.slug, runId, scenario: c.scenario, outcomeBase: outcome.base, orgId }));
    for (const c of cases) scenarioOfSlug.set(c.slug, c.scenario);
    log(`creating ${specs.length} links (run ${runId})`);
    await fixtures.createLinks(specs);
    await new Promise((r) => setTimeout(r, 500));

    const records: CaseRecord[] = new Array<CaseRecord>(cases.length);
    let decisionsMissing = false;

    const runCase = async (c: PlannedCase): Promise<void> => {
      const url = `${edgeBase}/${c.slug}`;
      outcome.registerLanding(c.slug, url);
      const ctx: CaseContext = {
        url,
        edgeBase,
        slug: c.slug,
        caseId: c.slug,
        runId,
        testIp: ipFor(c.profile, ipProfiles, c.iteration, c.idx, opts.spreadIps === true, c.scenario),
        landingUrl: `${outcome.base}/landing/${c.slug}`,
        dockerHost: opts.dockerHost,
        root: opts.root,
        timeoutMs: opts.timeoutMs,
        scenario: c.scenario,
        lingerMs: c.scenario.m3?.tracking?.beacon ? 3200 : 0,
        services,
        waitForHit: (ms) => outcome.waitForHit(runId, c.slug, ms),
        log,
      };
      const started = Date.now();
      let result: ClientResult;
      try {
        // hard per-case cap: a stuck CDP call or page must never hang the whole matrix
        const cap = Math.max(opts.timeoutMs * 3, 60000);
        let timer: NodeJS.Timeout | undefined;
        result = await Promise.race([
          c.profile.run(ctx),
          new Promise<ClientResult>((resolve) => {
            timer = setTimeout(() => resolve({ error: `case timeout after ${cap} ms` }), cap);
          }),
        ]).finally(() => clearTimeout(timer));
      } catch (e) {
        result = { error: String((e as Error).message).slice(0, 200) };
      }
      let decisions: DevDecision[] = [];
      const hitsNow = (): OutcomeHit[] => outcome.hitsFor(runId, c.slug);
      const wantBeacon = (): boolean => c.scenario.m3?.tracking?.beacon === true && (c.profile.browser === true || c.profile.detectVia === "beacon") && hitsNow().some((h) => h.kind === "dest" && h.cid);
      if (!result.login) {
        for (let attempt = 0; attempt < 14; attempt++) {
          const d = await fetchDecisions(edgeBase, c.slug);
          if (d === undefined) {
            decisionsMissing = true;
            break;
          }
          decisions = d;
          // two-phase: a sensor-served request is complete once its sensor-phase entry exists; a PoW page issued to a client that solves it, once its challenge entry exists
          const sensorServed = d.some((x) => x.phase !== "sensor" && x.phase !== "challenge" && x.outcome === "sensor");
          const powIssued = d.some((x) => x.outcome === "pow" || x.outcome === "puzzle");
          const clientSolves = c.profile.browser === true || result.powSolveMs !== undefined;
          const pending =
            (sensorServed && !d.some((x) => x.phase === "sensor")) ||
            (powIssued && clientSolves && !d.some((x) => x.phase === "challenge" && x.outcome !== "puzzle" && x.outcome !== "pow")) ||
            (wantBeacon() && attempt < 13 && !d.some((x) => x.phase === "beacon"));
          if (d.length > 0 && !pending) break;
          if (d.length === 0 && attempt >= 3) break;
          await new Promise((r) => setTimeout(r, wantBeacon() ? 400 : 150));
        }
      }
      const attribution = attribute({ result, hits: hitsNow(), decisions, runId, caseId: c.slug, noDecoy: c.scenario.m3?.noDecoy === true });
      const destHit = hitsNow().find((h) => h.kind === "dest" && h.cid);
      let conversion: ConversionRecord | undefined;
      if (opts.conversions !== false && destHit && c.scenario.m3?.tracking) {
        conversion = await simulateConversion({ edgeBase, api: services.api, hit: destHit, expected: expectedFor(c.profile, c.scenario), iteration: c.iteration, idx: c.idx, slug: c.slug });
        if (!conversion?.status) conversion = undefined;
      }
      records[c.idx] = {
        caseId: c.slug,
        slug: c.slug,
        profileId: c.profile.id,
        scenarioId: c.scenario.id,
        iteration: c.iteration,
        expected: expectedFor(c.profile, c.scenario),
        category: c.profile.category,
        group: c.profile.group,
        humanScripted: c.profile.humanScripted === true,
        humanClass: c.profile.humanClass,
        ipClass: c.profile.ipClass,
        browser: c.profile.browser === true,
        expectedLayer: c.profile.expectedLayer,
        headed: c.profile.headed,
        detectVia: c.profile.detectVia,
        conversion,
        attribution,
        status: result.status,
        location: result.location,
        error: result.error,
        durationMs: Date.now() - started,
      };
    };

    const parallel = cases.filter((c) => !c.profile.serial);
    const serial = cases.filter((c) => c.profile.serial);
    log(`running ${parallel.length} parallel + ${serial.length} serial cases`);
    if (opts.manual) {
      for (const c of cases.filter((x) => x.profile.manual)) log(`MANUAL link for ${c.scenario.id}: ${edgeBase}/${c.slug}`);
    }
    await pool(parallel, opts.concurrency, runCase);
    for (const c of serial) {
      if (!mock && opts.clearFlagsPerCase === true) await clearFlags(redis, DEVICE_HISTORY_PATTERNS).catch(() => 0);
      await runCase(c);
    }
    await closeAllBrowsers();

    if (decisionsMissing) notes.push("GET /__ab/dev/decisions was unavailable for some cases: actions were derived from HTTP responses only (no risk/signals).");
    if (mock) notes.push(`mock M3 counters: ${JSON.stringify(mock.m3.stats)}; conversions recorded: ${mock.m3.conversions.length}`);
    if (mock) notes.push("Edge under test is the bundled MOCK edge (toy rules); results validate the harness mechanics, not detection quality.");
    if (mock && opts.mockM3?.variants) notes.push("Mock edge ran with polymorphic sensor variants (VM token) enabled.");

    // ---- whitelist propagation ----
    let whitelist: WhitelistResult = { ran: false, thresholdMs: 30000, note: "skipped (--skip-whitelist)" };
    if (!opts.skipWhitelist) {
      const aws = ipProfiles.get("aws");
      if (aws) {
        whitelist = await measureWhitelistPropagation({
          edgeBase, fixtures, runId, outcomeBase: outcome.base, orgId, ip: pickIp(aws, 0), headers: CHROME_HEADERS, log,
        });
      }
    }

    for (const [id, p] of ipProfiles) notes.push(`IP profile ${id} (${p.entry.name}, ${p.entry.class}): ${p.ips.length} IPs from ${p.source}`);
    if (runnable.some((p) => p.group === "human")) {
      notes.push("Harness artefact (fix-list 20): the simulated IPs of ONE physical machine can fire l4.device.many_ips on human runs; M3 human scenarios pin one IP per profile and the report counts the signal.");
      notes.push("Harness humans produce little or no input (no real mouse/keyboard, a window the user is not touching): absence of input must never be suspicious, so L6 human-side evidence comes from the headed batch and the Apple check, not from this matrix.");
    }

    const done = records.filter((r): r is CaseRecord => r !== undefined);
    const report: MatrixReport = {
      env: {
        edge: edgeBase,
        mockEdge: opts.mockEdge,
        redis: opts.redis.replace(/\/\/[^@/]*@/, "//***@"),
        node: process.version,
        platform: `${process.platform}/${process.arch}`,
        startedAt: startedAt.toISOString(),
        runId,
        n: opts.n,
        skipped,
        notes,
      },
      records: done,
      whitelist,
      profileOrder: runnable.map((p) => p.id),
      scenarioOrder: usable.map((s) => s.id),
      profileLabels: Object.fromEntries(runnable.map((p) => [p.id, p.label])),
      profileMeta: Object.fromEntries(runnable.map((p) => [p.id, { expectedLayer: p.expectedLayer, browser: p.browser, headed: p.headed }])),
    };
    const dir = join(opts.out, timestamp(startedAt));
    mkdirSync(dir, { recursive: true });
    writeFileSync(join(dir, "matrix.md"), renderMarkdown(report));
    writeFileSync(
      join(dir, "matrix.json"),
      JSON.stringify(
        {
          env: report.env,
          whitelist,
          summary: {
            detectionRate: detectionRate(done),
            falsePositiveRate: falsePositiveRate(done.filter(isRealHuman)),
            challengePassRate: challengePassRate(done),
            unresolved: done.filter((r) => isUnresolved(r.attribution.outcome)).length,
            sensorRoundTrip: sensorRoundTrip(done),
            powSolve: powSolveStats(done),
            powChallengePass: powPassRate(done),
          },
          records: done,
        },
        null,
        2,
      ),
    );
    writeFileSync(join(dir, "raw.jsonl"), "");
    for (const r of done) appendFileSync(join(dir, "raw.jsonl"), JSON.stringify(r) + "\n");
    log(`report written to ${dir}`);
    if (!opts.mockEdge && opts.clearFlags !== false) await clearFlags(redis).catch(() => 0);
    return { report, dir };
  } finally {
    await closeAllBrowsers().catch(() => undefined);
    setServices({});
    for (const d of dirs) await d.close().catch(() => undefined);
    if (process.env["AB_HARNESS_KEEP_LINKS"] !== "1") await fixtures.cleanup().catch((e: unknown) => log(`cleanup error: ${String(e)}`));
    await mock?.close().catch(() => undefined);
    await outcome.close();
    redis.disconnect();
  }
}
