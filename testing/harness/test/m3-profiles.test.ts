import { describe, expect, it } from "vitest";
import { HUMAN_M3_SCENARIOS, M3_SCENARIOS, PROFILES, SCENARIOS, selectProfiles, selectScenarios } from "../src/profiles.js";
import { estimateHeadedSeconds, expectedFor, ipFor, partitionHeaded, planCases } from "../src/runner.js";
import { m2Entry, M2_BASELINE } from "../src/m2-baseline.js";
import type { IpProfile } from "../src/ip-profiles.js";

const M3_BOT_IDS = [
  "mouse-linear", "mouse-bezier", "mouse-replay", "mouse-hybrid-puzzle", "pow-farm", "pow-refuser", "honeypot-crawler", "enumeration-scraper", "canary-clicker",
  "webbotauth-trusted", "webbotauth-untrusted", "webbotauth-invalid", "credential-stuffer", "password-sprayer", "credential-stuffer-platform", "password-sprayer-platform",
  "beacon-forger", "variant-forger", "key-cloner",
];
const M3_HEADED_IDS = ["puppeteer-stealth-headed-m3", "playwright-stealth-headed-m3", "antidetect-noise-m3", "mouse-bezier-headed"];

describe("headed flag (window-free by construction)", () => {
  it("every profile declares a boolean headed", () => {
    for (const p of PROFILES) expect(typeof p.headed, p.id).toBe("boolean");
  });
  it("real-browser humans, headed stealth/anti-detect and headed M3 variants are headed; HTTP tools and headless bots are not", () => {
    for (const id of [...M3_HEADED_IDS, "human-edge-default-resi", "human-chrome-normal", "human-scripted-chromium-headed", "browser-datacenter-ip", "puppeteer-stealth-headed", "playwright-chromium-headed", "antidetect-noise", "undetected-chromedriver", "selenium-chrome-headed", "human-manual"]) {
      expect(PROFILES.find((p) => p.id === id)?.headed, id).toBe(true);
    }
    for (const id of [...M3_BOT_IDS, "curl-windows", "node-fetch-default", "puppeteer-stealth-headless", "playwright-chromium-headless", "playwright-webkit-headless", "sensor-forge", "ip-residential"]) {
      expect(PROFILES.find((p) => p.id === id)?.headed, id).toBe(false);
    }
  });
  it("window-free skips headed profiles and lists them", () => {
    const all = selectProfiles(`${M3_HEADED_IDS.join(",")},mouse-linear,human-edge-default-resi`, false);
    const p = partitionHeaded(all, { windowFree: true });
    expect(p.run.map((x) => x.id)).toEqual(["mouse-linear"]);
    expect(p.skipped.map((x) => x.id).sort()).toEqual([...M3_HEADED_IDS, "human-edge-default-resi"].sort());
  });
  it("the runner REFUSES headed profiles when window-free is off and --allow-headed is missing", () => {
    expect(() => partitionHeaded(selectProfiles("mouse-bezier-headed", false), { windowFree: false })).toThrow(/--allow-headed/);
    expect(partitionHeaded(selectProfiles("mouse-bezier-headed", false), { windowFree: false, allowHeaded: true }).run).toHaveLength(1);
    // without headed profiles nothing is refused
    expect(partitionHeaded(selectProfiles("mouse-linear", false), { windowFree: false }).run).toHaveLength(1);
  });
  it("estimates the headed wall time from per-profile seconds (default 15)", () => {
    const sc = selectScenarios("m3-strict-pow");
    const cases = planCases(selectProfiles("mouse-bezier-headed,mouse-linear,human-edge-default-resi", false), sc, 2, 2, "t");
    const sec = estimateHeadedSeconds(cases);
    expect(sec).toBe(2 * 25 + 2 * 15); // mouse-bezier-headed 25 s x 2 + the headed human (default 15 s) x 2; mouse-linear is headless
  });
});

describe("M3 catalogue", () => {
  it("has every required M3 profile with an expected layer", () => {
    for (const id of [...M3_BOT_IDS, ...M3_HEADED_IDS]) {
      const p = PROFILES.find((x) => x.id === id);
      expect(p, id).toBeDefined();
      expect(p?.expectedLayer?.length, id).toBeGreaterThan(5);
      expect(p?.scenarios?.every((s) => s.startsWith("m3-")), id).toBe(true);
    }
    expect(PROFILES.find((p) => p.id === "webbotauth-trusted")?.expected).toBe("verified");
    expect(PROFILES.find((p) => p.id === "webbotauth-trusted")?.needs).toEqual(["botauth"]);
    expect(PROFILES.find((p) => p.id === "credential-stuffer")?.detectVia).toBe("login");
    expect(PROFILES.find((p) => p.id === "beacon-forger")?.detectVia).toBe("beacon");
  });
  it("scenarios: mode x challengeType, sensor off, tracking, canary, generated decoy, Web Bot Auth on/off", () => {
    const ids = M3_SCENARIOS.map((s) => s.id);
    for (const mode of ["strict", "balanced", "permissive"]) for (const ct of ["invisible", "pow", "interactive"]) expect(ids).toContain(`m3-${mode}-${ct}`);
    for (const id of ["m3-balanced-pow-sensor-off", "m3-balanced-pow-tracking", "m3-permissive-tracking", "m3-balanced-canary", "m3-balanced-gendecoy", "m3-balanced-botauth-on", "m3-balanced-botauth-off"]) expect(ids).toContain(id);
    expect(M3_SCENARIOS.find((s) => s.id === "m3-balanced-pow-tracking")?.m3?.tracking).toEqual({ clickId: true, beacon: true });
    expect(M3_SCENARIOS.find((s) => s.id === "m3-balanced-canary")?.m3?.canary).toBe(true);
    expect(M3_SCENARIOS.find((s) => s.id === "m3-balanced-gendecoy")?.m3?.noDecoy).toBe(true);
    expect(M3_SCENARIOS.find((s) => s.id === "m3-balanced-botauth-off")?.m3?.botAuth).toBe("off");
    expect(M3_SCENARIOS.find((s) => s.id === "m3-balanced-pow-sensor-off")?.sensor).toBe("off");
    expect(M3_SCENARIOS.every((s) => s.set === "m3")).toBe(true);
  });
  it("M3 scenarios are never in the default selection; M2 selection is unchanged", () => {
    expect(selectScenarios(undefined)).toHaveLength(9);
    expect(selectScenarios("balanced").some((s) => s.set === "m3")).toBe(false);
    expect(selectScenarios("m3")).toHaveLength(M3_SCENARIOS.length);
    expect(selectScenarios("m3-strict").map((s) => s.id)).toEqual(["m3-strict-invisible", "m3-strict-pow", "m3-strict-interactive", "m3-strict-pow-sensor-off", "m3-strict-captcha"]);
    expect(selectScenarios("m3-balanced-canary").map((s) => s.id)).toEqual(["m3-balanced-canary"]);
    expect(selectScenarios("=m3-balanced-pow").map((s) => s.id)).toEqual(["m3-balanced-pow"]);
  });
  it("planCases only runs M3 scenarios on profiles that name them", () => {
    const profiles = selectProfiles("curl-windows,human-edge-default-resi,mouse-linear,canary-clicker", false);
    const cases = planCases(profiles, selectScenarios("m3"), 1, 1, "t");
    expect(cases.filter((c) => c.profile.id === "curl-windows")).toHaveLength(0);
    expect(cases.filter((c) => c.profile.id === "canary-clicker").map((c) => c.scenario.id)).toEqual(["m3-balanced-canary"]);
    expect(cases.filter((c) => c.profile.id === "mouse-linear").map((c) => c.scenario.id).sort()).toEqual(["m3-balanced-interactive", "m3-balanced-pow", "m3-balanced-pow-tracking", "m3-strict-interactive", "m3-strict-pow"]);
    expect(cases.filter((c) => c.profile.id === "human-edge-default-resi").map((c) => c.scenario.id).sort()).toEqual([...HUMAN_M3_SCENARIOS].sort());
  });
  it("M2 humans gain the M3 scenarios; M2 scenario lists are kept", () => {
    const h = PROFILES.find((p) => p.id === "human-edge-default-resi");
    expect(h?.scenarios).toEqual(expect.arrayContaining(["strict-invisible", "m3-balanced-pow", "m3-balanced-interactive", "m3-balanced-pow-tracking"]));
    expect(h?.scenarios).not.toContain("m3-balanced-canary");
  });
  it("trusted Web Bot Auth agent is a bot when the list is off", () => {
    const p = PROFILES.find((x) => x.id === "webbotauth-trusted")!;
    expect(expectedFor(p, M3_SCENARIOS.find((s) => s.id === "m3-balanced-botauth-on")!)).toBe("verified");
    expect(expectedFor(p, M3_SCENARIOS.find((s) => s.id === "m3-balanced-botauth-off")!)).toBe("bot");
  });
});

describe("one IP per human profile in M3 scenarios (fix-list 20)", () => {
  const ipProfiles = new Map<string, IpProfile>([
    ["comcast", { entry: { name: "x", cidr: "1.0.0.0/24", ips: ["1.0.0.1", "1.0.0.2", "1.0.0.3"], class: "residential" }, ips: ["1.0.0.1", "1.0.0.2", "1.0.0.3"], source: "test" } as IpProfile],
  ]);
  const human = { ...PROFILES.find((p) => p.id === "human-edge-default-resi")!, ips: ["comcast"] };
  it("pins the first IP in m3 scenarios, rotates in M2 scenarios", () => {
    const m3 = M3_SCENARIOS.find((s) => s.id === "m3-balanced-pow")!;
    const m2 = SCENARIOS.find((s) => s.id === "balanced-invisible")!;
    expect([0, 1, 2, 3].map((i) => ipFor(human, ipProfiles, i, i, false, m3))).toEqual(["1.0.0.1", "1.0.0.1", "1.0.0.1", "1.0.0.1"]);
    expect([0, 1, 2].map((i) => ipFor(human, ipProfiles, i, i, false, m2))).toEqual(["1.0.0.1", "1.0.0.2", "1.0.0.3"]);
  });
});

describe("M2 comparison column", () => {
  it("has an entry for every M3 profile", () => {
    for (const id of [...M3_BOT_IDS, ...M3_HEADED_IDS]) expect(m2Entry(id), id).toBeDefined();
    expect(M2_BASELINE["puppeteer-stealth-headed"]?.caught).toBe("no");
    expect(m2Entry("ip-datacenter-aws")?.caught).toBe("yes");
  });
});
