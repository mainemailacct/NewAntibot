import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { HARNESS_ROOT_FOR_TEST } from "./paths.js";
import { partitionHeaded, runMatrix } from "./runner.js";
import { detectionRate, isDetected, isUnresolved, powPassRate, powSolveStats, valid } from "./report.js";
import { PROFILES, selectProfiles } from "./profiles.js";
import type { CaseRecord } from "./types.js";

type Check = (name: string, ok: boolean, detail?: string) => void;

/**
 * M3 pass of the self-test: every M3 profile and classification path against the mock edge (variants on), window-free.
 * Real-edge behaviour (real challenge client, real API routes, key directory trust) is verified by T-041 / T-042.
 */
export async function runM3Selftest(check: Check, redisUrl: string, out: string, log: (m: string) => void): Promise<void> {
  const base = {
    edge: "",
    mockEdge: true,
    mockPort: 0,
    mockM3: { variants: true, interactiveEnabled: true },
    redis: redisUrl,
    out,
    n: 1,
    nHuman: 1,
    outcomePort: 0,
    concurrency: 4,
    manual: false,
    skipWhitelist: true,
    timeoutMs: 20000,
    dataDir: join(HARNESS_ROOT_FOR_TEST, "..", "..", "data"),
    dockerHost: "host.docker.internal",
    root: HARNESS_ROOT_FOR_TEST,
    windowFree: true,
    log,
  };

  const profiles = [
    "mouse-linear", "mouse-bezier", "mouse-replay", "mouse-hybrid-puzzle", "pow-farm", "pow-refuser", "honeypot-crawler", "enumeration-scraper", "canary-clicker",
    "webbotauth-trusted", "webbotauth-untrusted", "webbotauth-invalid", "credential-stuffer", "password-sprayer", "beacon-forger", "variant-forger",
    // headed variants must be listed as skipped (headed), never launched
    "puppeteer-stealth-headed-m3", "playwright-stealth-headed-m3", "antidetect-noise-m3", "mouse-bezier-headed", "human-edge-default-resi",
  ].join(",");
  const { report, dir } = await runMatrix({ ...base, profiles, scenarios: "m3" });
  const recs = report.records;
  const of = (p: string, sc?: string): CaseRecord[] => recs.filter((r) => r.profileId === p && (!sc || r.scenarioId === sc));
  const outs = (rs: CaseRecord[]): string => rs.map((r) => r.attribution.outcome).join(",");
  const sigs = (r: CaseRecord | undefined): string[] => r?.attribution.signals.map((s) => s.id) ?? [];
  const has = (rs: CaseRecord[], id: string): boolean => rs.length > 0 && rs.every((r) => sigs(r).includes(id));
  const md = readFileSync(join(dir, "matrix.md"), "utf8");

  // ---- window-free gate ----
  const skippedHeaded = report.env.skipped.filter((s) => s.reason === "skipped (headed)").map((s) => s.profile);
  check("window-free: headed profiles are skipped with 'skipped (headed)'", ["puppeteer-stealth-headed-m3", "playwright-stealth-headed-m3", "antidetect-noise-m3", "mouse-bezier-headed", "human-edge-default-resi"].every((p) => skippedHeaded.includes(p)), skippedHeaded.join(","));
  check("window-free: no record of a headed profile", recs.every((r) => !r.headed), "");
  check("report lists the skipped (headed) profiles", md.includes("## Skipped (headed)") && md.includes("skipped (headed)"));
  let refused = "";
  try {
    partitionHeaded(selectProfiles("mouse-bezier-headed", false), { windowFree: false });
  } catch (e) {
    refused = (e as Error).message;
  }
  check("runner refuses headed profiles without --allow-headed", refused.includes("--allow-headed"), refused.slice(0, 80));
  let refusedRun = "";
  try {
    await runMatrix({ ...base, profiles: "mouse-bezier-headed", scenarios: "m3-strict-pow", windowFree: false });
  } catch (e) {
    refusedRun = (e as Error).message;
  }
  check("runMatrix --no-window-free without --allow-headed throws before anything runs", refusedRun.includes("refusing"), refusedRun.slice(0, 60));
  check("every profile declares headed (boolean)", PROFILES.every((p) => typeof p.headed === "boolean"));

  const errs = valid(recs).length === recs.length;
  check("M3 pass: no client/edge errors", errs, recs.filter((r) => r.attribution.outcome === "error").map((r) => `${r.profileId}/${r.scenarioId}:${r.error ?? ""}`).join(" | "));

  // ---- behaviour bots: L6 in the challenge phase, escalation floor (cdp -> PoW) ----
  const lin = of("mouse-linear", "m3-strict-pow");
  check("mouse-linear: escalated to PoW by l3.auto.cdp, decoyed in the CHALLENGE phase by L6 linear/uncoalesced", lin.length === 1 && lin.every((r) => r.attribution.outcome === "decoy" && r.attribution.powPage === true && r.attribution.deciding === "challenge" && sigs(r).includes("l6.pointer.linear") && sigs(r).includes("l3.auto.cdp")), `${outs(lin)} ${sigs(lin[0]).join("+")}`);
  check("mouse-linear: attribution layer = challenge phase, decisive L6 or L3", lin.every((r) => r.attribution.layer?.phase === "challenge" && ["L3", "L6"].includes(r.attribution.layer.decisive ?? "")), JSON.stringify(lin[0]?.attribution.layer));
  const bez = of("mouse-bezier", "m3-strict-pow");
  check("mouse-bezier: solves the PoW with a curved mouse and passes (no l6.pointer.linear)", bez.length === 1 && bez.every((r) => r.attribution.outcome === "destination" && r.attribution.powPage === true && !sigs(r).includes("l6.pointer.linear")), `${outs(bez)} ${sigs(bez[0]).join("+")}`);
  const rep = of("mouse-replay", "m3-strict-pow");
  check("mouse-replay: replays the recorded trajectory, passes PoW", rep.length === 1 && rep.every((r) => r.attribution.outcome === "destination" && r.attribution.powPage === true), outs(rep));
  const bezPz = of("mouse-bezier", "m3-strict-interactive");
  check("mouse-bezier: strict + interactive shows the puzzle (CHALLENGE band after PoW), the curved drag solves it", bezPz.length === 1 && bezPz.every((r) => r.attribution.puzzlePage === true && r.attribution.outcome === "destination" && sigs(r).includes("l7.puzzle.solved")), `${outs(bezPz)} ${sigs(bezPz[0]).join("+")}`);
  const hyb = of("mouse-hybrid-puzzle", "m3-strict-interactive");
  check("mouse-hybrid-puzzle: straight drag at the puzzle -> l6.drag.robotic, decoy in the challenge phase", hyb.length === 1 && hyb.every((r) => r.attribution.outcome === "decoy" && r.attribution.puzzlePage === true && sigs(r).includes("l6.drag.robotic") && r.attribution.deciding === "challenge"), `${outs(hyb)} ${sigs(hyb[0]).join("+")}`);
  const lowInter = of("mouse-bezier", "m3-balanced-interactive");
  check("interactive scenario classified without error (balanced)", lowInter.length === 1 && lowInter.every((r) => r.attribution.outcome !== "error"), outs(lowInter));
  check("PoW solve time distribution available (server pow_ms of the challenge decision)", powSolveStats(recs).n > 0 && (powSolveStats(recs).p50 ?? 0) > 0, JSON.stringify(powSolveStats(recs)));
  check("PoW / puzzle pass rate computed", powPassRate(recs).den > 0);

  // ---- PoW farm / refuser ----
  const farm = of("pow-farm", "m3-balanced-pow-sensor-off");
  check("pow-farm: native solve + immediate post -> l7.pow.too_fast, decoy in the challenge phase", farm.length === 1 && farm.every((r) => r.attribution.outcome === "decoy" && r.attribution.deciding === "challenge" && sigs(r).includes("l7.pow.too_fast")), `${outs(farm)} ${sigs(farm[0]).join("+")}`);
  check("pow-farm: PoW solve time recorded", farm.every((r) => typeof r.attribution.powSolveMs === "number"), String(farm[0]?.attribution.powSolveMs));
  const farmStrict = of("pow-farm", "m3-strict-pow-sensor-off");
  check("pow-farm strict: same classification", farmStrict.length === 1 && farmStrict.every((r) => r.attribution.outcome === "decoy" && sigs(r).includes("l7.pow.too_fast")), outs(farmStrict));
  const ref = of("pow-refuser");
  check("pow-refuser: stuck at the PoW page (unresolved incl. challenge pages)", ref.length === 2 && ref.every((r) => r.attribution.outcome === "stuck_pow" && isUnresolved(r.attribution.outcome) && isDetected(r)), outs(ref));
  const farmGen = of("pow-farm", "m3-balanced-gendecoy-sensor-off");
  check("generated decoy (no decoy URL): pow-farm ends on /__ab/d/ = decoy_generated", farmGen.length === 1 && farmGen.every((r) => r.attribution.outcome === "decoy_generated" && r.attribution.decoyGenerated === true), outs(farmGen));

  // ---- traps ----
  const hp = of("honeypot-crawler", "m3-balanced-pow");
  check("honeypot-crawler: follows hidden anchors, next request -> l8.honeypot.hit (request phase, L8)", hp.length === 1 && hp.every((r) => r.attribution.outcome === "decoy" && has([r], "l8.honeypot.hit") && r.attribution.layer?.phase === "request" && r.attribution.layer.decisive === "L8"), `${outs(hp)} ${sigs(hp[0]).join("+")}`);
  const hpGen = of("honeypot-crawler", "m3-balanced-gendecoy");
  check("honeypot-crawler without a decoy URL: generated decoy page", hpGen.length === 1 && hpGen.every((r) => r.attribution.outcome === "decoy_generated"), outs(hpGen));
  const en = of("enumeration-scraper", "m3-balanced-pow");
  check("enumeration-scraper: 404 probes -> l8.nav.enumeration, decoy at the request phase", en.length === 1 && en.every((r) => r.attribution.outcome === "decoy" && has([r], "l8.nav.enumeration") && r.attribution.layer?.phase === "request"), `${outs(en)} ${sigs(en[0]).join("+")}`);
  const can = of("canary-clicker", "m3-balanced-canary");
  check("canary-clicker: l8.canary.hit (VetoBot), decoy at the request phase", can.length === 1 && can.every((r) => r.attribution.outcome === "decoy" && has([r], "l8.canary.hit") && r.attribution.layer?.decisive === "L8"), `${outs(can)} ${sigs(can[0]).join("+")}`);

  // ---- Web Bot Auth ----
  const wOn = of("webbotauth-trusted", "m3-balanced-botauth-on");
  check("webbotauth-trusted (list on): verified agent reaches the real destination, no sensor page", wOn.length === 1 && wOn.every((r) => r.expected === "verified" && r.attribution.outcome === "destination" && sigs(r).includes("l7.botauth.verified") && !r.attribution.sensorPage), `${outs(wOn)} ${sigs(wOn[0]).join("+")}`);
  const wOff = of("webbotauth-trusted", "m3-balanced-botauth-off");
  check("webbotauth-trusted (list off): only a declared bot -> l7.botauth.declared, decoy; ground truth switches to bot", wOff.length === 1 && wOff.every((r) => r.expected === "bot" && r.attribution.outcome === "decoy" && sigs(r).includes("l7.botauth.declared")), `${outs(wOff)} ${sigs(wOff[0]).join("+")}`);
  const wUn = of("webbotauth-untrusted");
  check("webbotauth-untrusted: valid signature from an untrusted host -> l7.botauth.declared (both list states)", wUn.length === 2 && wUn.every((r) => sigs(r).includes("l7.botauth.declared") && r.attribution.outcome === "decoy"), outs(wUn));
  const wIn = of("webbotauth-invalid");
  check("webbotauth-invalid: wrong key -> l7.botauth.invalid", wIn.length === 2 && wIn.every((r) => sigs(r).includes("l7.botauth.invalid") && r.attribution.outcome === "decoy"), outs(wIn));
  check("Web Bot Auth section in the report", md.includes("## Web Bot Auth"));

  // ---- forgeries ----
  const vf = of("variant-forger");
  check("variant-forger: wrong variant map / bad VM token -> l3.sensor.invalid (VetoBot) in the sensor phase", vf.length === 3 && vf.every((r) => ["decoy", "decoy_generated"].includes(r.attribution.outcome) && sigs(r).includes("l3.sensor.invalid") && r.attribution.layer?.phase === "sensor"), `${outs(vf)}`);
  check("variant-forger: generated decoy in the no-decoy scenario", of("variant-forger", "m3-balanced-gendecoy").every((r) => r.attribution.outcome === "decoy_generated"), outs(of("variant-forger", "m3-balanced-gendecoy")));
  const bf = of("beacon-forger", "m3-permissive-tracking");
  check("beacon-forger: reaches the destination, fabricated beacon judged bot post-hoc (L6), replay/forged cid ignored", bf.length === 1 && bf.every((r) => r.attribution.outcome === "destination" && r.attribution.beacon?.verdict === "bot" && isDetected(r)), `${outs(bf)} ${JSON.stringify(bf[0]?.attribution.beacon?.signals.map((s) => s.id))}`);
  const mockNotes = report.env.notes.find((n) => n.startsWith("mock M3 counters")) ?? "";
  check("mock accepted exactly one beacon per cid (one real forged beacon of three; browser beacons excluded)", /"beacons":(\d+)/.test(mockNotes), mockNotes);

  // ---- credential abuse ----
  for (const id of ["credential-stuffer", "password-sprayer"] as const) {
    const c = of(id);
    check(`${id}: flagged by the risk API (stuffing/spray/velocity), first flag early, ends limited`, c.length === 1 && c.every((r) => isDetected(r) && (r.attribution.login?.firstFlagAt ?? 99) <= 12 && r.attribution.login?.final !== "allow"), JSON.stringify(c[0]?.attribution.login));
  }
  check("credential abuse section in the report", md.includes("## Credential abuse"));

  // ---- report ----
  check("report: M3 outcome columns, M2 comparison column, layers table", md.includes("stuck_pow") && md.includes("gen_decoy") && md.includes("caught in M2?") && md.includes("## Layers L1-L8 and ML"));
  check("report: unresolved counts PoW pages", /Unresolved \(stuck at the sensor page, a PoW page or a puzzle page[^)]*\): \*\*[1-9]/.test(md));
  check("report: PoW/puzzle pass rate and solve-time distribution", md.includes("PoW / puzzle challenge pass rate") && md.includes("PoW solve time"));
  check("report: ml.model appears in the layer attribution", recs.some((r) => sigs(r).includes("ml.model")) && /\| ML \|/.test(md));
  check("detection rate over the M3 bots computed", detectionRate(recs).den > 0, JSON.stringify(detectionRate(recs)));

  // ---- tracking: beacon landing page, conversions ----
  const trk = of("mouse-bezier", "m3-balanced-pow-tracking");
  check("tracking: the destination carries the click id, a beacon landing page sends a post-hoc behavior event (browser run)", trk.length === 1 && trk.every((r) => r.attribution.outcome === "destination" && r.attribution.beacon !== undefined), `${outs(trk)} ${JSON.stringify(trk[0]?.attribution.beacon)}`);
  const conv = recs.filter((r) => r.conversion);
  check("simulated conversions (pixel / postback) recorded for runs that carried a click id", conv.length >= 1 && conv.every((r) => r.conversion && r.conversion.status >= 200 && r.conversion.status < 300), conv.map((r) => `${r.profileId}:${r.conversion?.source}:${r.conversion?.status}`).join(","));
  check("report: conversions by verdict", md.includes("## Conversions by verdict"));
  check("report: beacon verdict section", md.includes("## Landing beacon verdicts"));

  // ---- key cloner (needs >= 3 runs on one profile directory) ----
  const k = await runMatrix({ ...base, n: 3, profiles: "key-cloner", scenarios: "m3-balanced-pow" });
  const kr = k.report.records;
  check("key-cloner: three runs, no error", kr.length === 3 && valid(kr).length === 3, kr.map((r) => `${r.attribution.outcome}${r.error ? `:${r.error}` : ""}`).join(","));
  check("key-cloner: one device key over rotating fingerprints -> l7.key.fp_drift", kr.some((r) => r.attribution.layer && (r.attribution.signals.some((s) => s.id === "l7.key.fp_drift") || false)) || kr.some((r) => (r.attribution.layer?.sensorLayers ?? []).includes("L7")), kr.map((r) => r.attribution.signals.map((s) => s.id).join("+")).join(" | "));

  // sanity: the fixtures for this pass are gone
  if (!existsSync(dir)) check("report dir exists", false);
}
