import { describe, expect, it } from "vitest";
import { PROFILES, SCENARIOS, selectProfiles, selectScenarios } from "../src/profiles.js";
import { planCases } from "../src/runner.js";

describe("profile catalogue", () => {
  it("has unique ids and valid labels", () => {
    const ids = PROFILES.map((p) => p.id);
    expect(new Set(ids).size).toBe(ids.length);
    for (const p of PROFILES) {
      expect(["bot", "human", "verified"]).toContain(p.expected);
      expect(p.category.length).toBeGreaterThan(0);
    }
  });

  it("includes every required client", () => {
    const need = ["curl-windows", "curl-linux-docker", "wget-busybox-docker", "python-requests-default", "python-requests-spoofed", "python-httpx-h2-chrome", "go-nethttp-spoofed", "node-fetch-default", "node-fetch-spoofed", "axios-default", "puppeteer-headless-shell", "playwright-chromium-headless", "playwright-chromium-stealth-lite", "playwright-firefox-headless", "ip-residential", "ip-mobile", "ip-tor-exit", "ip-googlebot-verified", "ip-aws-googlebot-ua", "human-edge-normal", "human-chrome-normal", "human-scripted-chromium-headed", "human-scripted-firefox-headed"];
    for (const id of need) expect(PROFILES.map((p) => p.id)).toContain(id);
    for (const v of ["aws", "gcp", "azure", "hetzner", "digitalocean"]) expect(PROFILES.map((p) => p.id)).toContain(`ip-datacenter-${v}`);
  });

  it("scripted humans are labelled human_scripted; real browsers are not", () => {
    expect(PROFILES.find((p) => p.id === "human-scripted-chromium-headed")?.humanScripted).toBe(true);
    expect(PROFILES.find((p) => p.id === "human-edge-normal")?.humanScripted).toBeFalsy();
  });

  it("covers 3 modes x (sensor auto, sensor off, none); opt-in scenarios only when named", () => {
    expect(selectScenarios(undefined)).toHaveLength(9);
    expect(SCENARIOS.filter((s) => s.optIn).map((s) => s.id)).toEqual(["balanced-block", "balanced-tarpit", "balanced-notfound", "balanced-targeted"]);
    expect(selectScenarios("balanced-tarpit").map((s) => s.id)).toEqual(["balanced-tarpit"]);
    expect(selectScenarios("balanced").some((s) => s.optIn)).toBe(false);
  });

  it("includes every M2 bot profile with an expected layer", () => {
    const need = ["selenium-chrome-headless", "selenium-chrome-headed", "undetected-chromedriver", "puppeteer-stealth-headless", "puppeteer-stealth-headed", "playwright-stealth-headless", "playwright-stealth-headed", "playwright-webkit-headless", "playwright-firefox-headless", "playwright-chromium-headed", "antidetect-noise", "ua-spoof-iphone-on-desktop", "tz-lang-spoof", "curl-impersonate", "sensor-forge", "sensor-replay"];
    for (const id of need) {
      const p = PROFILES.find((x) => x.id === id);
      expect(p, id).toBeDefined();
      expect(p?.expectedLayer?.length, id).toBeGreaterThan(0);
      expect(p?.expected).toBe("bot");
    }
  });

  it("M2 human profiles are real browsers (never automation) across IP classes and variants", () => {
    const hs = PROFILES.filter((p) => p.id.startsWith("human-") && p.humanClass !== "automation" && !p.manual && p.group === "human");
    expect(hs.length).toBeGreaterThan(30);
    for (const h of hs) {
      expect(h.humanScripted).toBeFalsy();
      expect(["normal", "privacy", "nojs"]).toContain(h.humanClass);
    }
    for (const id of ["human-edge-default-resi", "human-chrome-de-ch-mobile", "human-edge-private-dc", "human-edge-tracking-strict-resi", "human-firefox-rfp-resi", "human-firefox-default-resi", "human-brave-default-resi", "human-chrome-nojs-resi", "human-edge-nojs-dc"]) {
      expect(PROFILES.map((p) => p.id), id).toContain(id);
    }
    expect(new Set(PROFILES.filter((p) => p.id.startsWith("human-edge-default-")).map((p) => p.ipClass))).toEqual(new Set(["residential", "mobile", "datacenter"]));
  });

  it("M1 labels: scripted humans = automation, header-only IP probes = probe", () => {
    expect(PROFILES.find((p) => p.id === "human-scripted-chromium-headed")?.humanClass).toBe("automation");
    expect(PROFILES.find((p) => p.id === "ip-residential")?.humanClass).toBe("probe");
    expect(PROFILES.find((p) => p.id === "ip-mobile")?.humanClass).toBe("probe");
  });

  it("selection by id/prefix; manual profile only with --manual", () => {
    expect(selectProfiles("ip-datacenter", false).length).toBe(5);
    expect(selectProfiles(undefined, false).some((p) => p.manual)).toBe(false);
    expect(selectProfiles(undefined, true).some((p) => p.manual)).toBe(true);
    expect(selectScenarios("balanced").map((s) => s.id)).toEqual(["balanced-invisible", "balanced-none", "balanced-sensor-off"]);
  });
});

describe("planCases", () => {
  it("is deterministic and respects n / nHuman / maxN / scenarios", () => {
    const profiles = selectProfiles("curl-windows,human-edge-normal,human-manual", true);
    const scenarios = selectScenarios("balanced");
    const a = planCases(profiles, scenarios, 3, 2, "abc");
    const b = planCases(profiles, scenarios, 3, 2, "abc");
    expect(a.map((c) => c.slug)).toEqual(b.map((c) => c.slug));
    // curl: 3 scenarios x 3; edge: 3 x min(2, maxN 2); manual only balanced-invisible x1
    expect(a.filter((c) => c.profile.id === "curl-windows")).toHaveLength(9);
    expect(a.filter((c) => c.profile.id === "human-edge-normal")).toHaveLength(6);
    expect(a.filter((c) => c.profile.id === "human-manual")).toHaveLength(1);
    expect(new Set(a.map((c) => c.slug)).size).toBe(a.length);
  });
});
