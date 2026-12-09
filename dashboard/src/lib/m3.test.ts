import { describe, expect, it } from "vitest";
import { RULE_TYPES, defaultThreshold, emptyChannel, emptyRule, formatSeconds, hasRuleErrors, ruleFromApi, thresholdSummary, toChannelCreate, toThreshold, validateChannel, validateRule, validateWebhookUrl } from "./alerts";
import { defaultChallengeFor, defaultValues, fromLink, toCreatePayload, toPayload, validateClickIdParam, validateLinkForm } from "./linkForm";
import { loginRiskSnippet, rateText } from "./loginRisk";
import { activationSummary, flattenMetrics, parseOrgs, validateActivation } from "./models";
import { buildRows } from "./signalStats";
import { beaconCsp, beaconSnippet, edgeOrigin } from "./tracking";
import type { Link, SignalStat } from "./types";

describe("link form tracking and canary", () => {
  it("defaults a new link to pow (balanced/strict) or invisible (permissive), as the API does", () => {
    expect(defaultValues.challengeType).toBe("pow");
    expect(defaultChallengeFor("strict")).toBe("pow");
    expect(defaultChallengeFor("balanced")).toBe("pow");
    expect(defaultChallengeFor("permissive")).toBe("invisible");
  });

  it("sends tracking and canary and reads them back from a stored link", () => {
    const v = { ...defaultValues, destinationUrl: "https://a.example/", clickId: true, clickIdParam: "cid", beacon: true, canary: true };
    expect(toPayload(v)).toMatchObject({ tracking: { clickId: true, clickIdParam: "cid", beacon: true }, canary: true });
    expect(toCreatePayload(v).tracking).toEqual({ clickId: true, clickIdParam: "cid", beacon: true });
    const link = { ...fromLinkStub(), tracking: { clickId: true, clickIdParam: "my_id", beacon: false }, canary: true } as Link;
    expect(fromLink(link)).toMatchObject({ clickId: true, clickIdParam: "my_id", beacon: false, canary: true });
    expect(fromLink({ ...link, tracking: undefined, canary: undefined } as unknown as Link)).toMatchObject({ clickId: false, clickIdParam: "ab_cid", beacon: false, canary: false });
  });

  it("empty parameter name falls back to ab_cid", () => {
    expect(toPayload({ ...defaultValues, destinationUrl: "https://a.example/", clickIdParam: "  " }).tracking?.clickIdParam).toBe("ab_cid");
  });

  it("validates the click id parameter name like the API", () => {
    expect(validateClickIdParam("ab_cid")).toBeNull();
    expect(validateClickIdParam("")).toBeNull();
    for (const bad of ["A", "1abc", "a", "a-b", "x".repeat(33), "ab cid"]) expect(validateClickIdParam(bad)).toBeTruthy();
    expect(validateClickIdParam("a".repeat(32))).toBeNull();
  });

  it("rejects a parameter name that collides with an appended parameter when tracking is on", () => {
    const base = { ...defaultValues, destinationUrl: "https://a.example/", appendParams: [{ key: "AB_CID", value: "x" }] };
    expect(validateLinkForm({ ...base, clickId: true }, { creating: false }).clickIdParam).toMatch(/also used/);
    expect(validateLinkForm({ ...base }, { creating: false }).clickIdParam).toBeUndefined();
    expect(validateLinkForm({ ...base, clickId: true, clickIdParam: "BAD" }, { creating: false }).clickIdParam).toBeTruthy();
  });
});

function fromLinkStub(): Link {
  return {
    id: "l1", orgId: "o", host: "_default", slug: "s", shortUrl: "https://go.example.test/s", destinationUrl: "https://shop.example.com/", title: "", tags: [], status: "active",
    protection: { mode: "balanced", challengeType: "pow", botAction: "decoy", decoyUrl: null }, targeting: [], geoFence: null, expiresAt: null, clickCap: null, clickCount: 0,
    paramMode: "destination_wins", appendParams: null, fallbackUrl: null, createdAt: "2026-11-01T00:00:00Z", updatedAt: "2026-11-01T00:00:00Z",
  } as unknown as Link;
}

describe("beacon snippet", () => {
  it("builds the script tag, the CSP and the edge origin", () => {
    expect(edgeOrigin("https://go.example.test/abc")).toBe("https://go.example.test");
    expect(edgeOrigin(undefined)).toBe("https://YOUR-EDGE-HOST");
    expect(beaconSnippet("https://go.example.test", "cid")).toBe('<script src="https://go.example.test/__ab/b.js" async data-param="cid"></script>');
    expect(beaconSnippet("https://x", " ")).toContain('data-param="ab_cid"');
    expect(beaconCsp("https://go.example.test")).toBe("script-src https://go.example.test; connect-src https://go.example.test");
  });
});

describe("alert rules", () => {
  it("covers every rule type with defaults the API evaluates", () => {
    expect(RULE_TYPES.map((r) => r.type).sort()).toEqual(
      ["bot_conversions", "bot_rate_spike", "canary_hits", "challenge_fail_spike", "credential_stuffing", "honeypot_hits", "new_asn_flood", "traffic_spike", "verified_agent_drop"],
    );
    expect(defaultThreshold("bot_rate_spike")).toEqual({ minFinals: "50", rate: "0.5" });
    expect(defaultThreshold("honeypot_hits")).toEqual({ count: "10" });
    expect(defaultThreshold("traffic_spike")).toEqual({ minClicks: "100", factor: "3", baselineWindows: "4" });
  });

  it("validates name, thresholds, window and cooldown", () => {
    const ok = { ...emptyRule("honeypot_hits"), name: "Honeypots" };
    expect(hasRuleErrors(validateRule(ok))).toBe(false);
    expect(validateRule({ ...ok, name: " " }).name).toBe("Required");
    expect(validateRule({ ...ok, threshold: { count: "0" } }).fields?.count).toMatch(/At least 1/);
    expect(validateRule({ ...ok, threshold: { count: "2.5" } }).fields?.count).toMatch(/whole/);
    expect(validateRule({ ...ok, threshold: { count: "" } }).fields?.count).toMatch(/number/);
    expect(validateRule({ ...ok, windowSeconds: "30" }).windowSeconds).toMatch(/at least 60/);
    expect(validateRule({ ...ok, cooldownSeconds: "abc" }).cooldownSeconds).toBeTruthy();
    const rate = { ...emptyRule("bot_rate_spike"), name: "x" };
    expect(validateRule({ ...rate, threshold: { minFinals: "50", rate: "1.5" } }).fields?.rate).toMatch(/At most 1/);
  });

  it("round-trips a rule between API and form", () => {
    const api = { name: "Spike", type: "bot_rate_spike" as const, threshold: { rate: 0.4, minFinals: 80 }, windowSeconds: 900, cooldownSeconds: 3600, enabled: false, channelIds: ["c1"], linkId: null };
    const v = ruleFromApi(api);
    expect(v).toMatchObject({ threshold: { rate: "0.4", minFinals: "80" }, windowSeconds: "900", enabled: false, channelIds: ["c1"], linkId: "" });
    expect(toThreshold(v)).toEqual({ minFinals: 80, rate: 0.4 });
    expect(thresholdSummary("bot_rate_spike", api.threshold)).toBe("minimum final verdicts 80, bot rate 0.4");
    expect(formatSeconds(900)).toBe("15 min");
    expect(formatSeconds(86400)).toBe("1 d");
  });
});

describe("alert channels", () => {
  it("accepts https webhooks and localhost over http only", () => {
    expect(validateWebhookUrl("https://hooks.example.com/x")).toBeNull();
    expect(validateWebhookUrl("http://localhost:9000/hook")).toBeNull();
    expect(validateWebhookUrl("http://hooks.example.com/x")).toMatch(/HTTPS/);
    expect(validateWebhookUrl("https://user:pw@hooks.example.com/")).toMatch(/credentials/);
    expect(validateWebhookUrl("nope")).toMatch(/full URL/);
    expect(validateWebhookUrl("")).toBe("Required");
  });

  it("webhook: secret is optional but at least 16 characters", () => {
    const w = { ...emptyChannel(), name: "Ops", url: "https://hooks.example.com/x" };
    expect(validateChannel(w, { creating: true })).toEqual({});
    expect(validateChannel({ ...w, secret: "short" }, { creating: true }).secret).toMatch(/16/);
    expect(toChannelCreate(w)).toEqual({ type: "webhook", name: "Ops", enabled: true, url: "https://hooks.example.com/x" });
    expect(toChannelCreate({ ...w, secret: "0123456789abcdef" }).secret).toBe("0123456789abcdef");
  });

  it("telegram: token required on create, chat id always", () => {
    const t = { ...emptyChannel(), type: "telegram" as const, name: "Ops" };
    const e = validateChannel(t, { creating: true });
    expect(e.botToken).toBe("Required");
    expect(e.chatId).toBe("Required");
    expect(validateChannel({ ...t, botToken: "123456:ABCdefGHI_jkl", chatId: "-1001234567890" }, { creating: true })).toEqual({});
    expect(validateChannel({ ...t, botToken: "garbage", chatId: "x y" }, { creating: true })).toMatchObject({ botToken: expect.any(String), chatId: expect.any(String) });
    expect(validateChannel({ ...t, chatId: "@ops_alerts" }, { creating: false }).botToken).toBeUndefined();
    expect(toChannelCreate({ ...t, botToken: " 1:abcdefghi ", chatId: "5" })).toEqual({ type: "telegram", name: "Ops", enabled: true, botToken: "1:abcdefghi", chatId: "5" });
  });
});

describe("models", () => {
  it("flattens meta.json metrics", () => {
    expect(flattenMetrics({ auc: 0.97123456, n: 1200, ok: true, test: { humanFp: 0.004, deep: { x: 1, deeper: { y: 2 } } }, list: [1] })).toEqual([
      { key: "auc", value: "0.9712" },
      { key: "n", value: "1200" },
      { key: "ok", value: "true" },
      { key: "test.humanFp", value: "0.004" },
      { key: "test.deep.x", value: "1" },
    ]);
    expect(flattenMetrics(undefined)).toEqual([]);
  });
  it("parses organisations and validates the activation", () => {
    expect(parseOrgs("a, b\nc ,a")).toEqual({ ids: ["a", "b", "c"], invalid: [] });
    expect(parseOrgs("ok, bad id!").invalid).toEqual(["id!"]);
    expect(validateActivation({ mode: "active", orgs: "" }, { deployable: true })).toBeNull();
    expect(validateActivation({ mode: "active", orgs: "" }, { deployable: false })).toMatch(/not deployable/);
    expect(validateActivation({ mode: "shadow", orgs: "" }, { deployable: false })).toBeNull();
    expect(validateActivation({ mode: "active", orgs: "a$" }, {})).toMatch(/valid organisation id/);
  });
  it("summarises what the activation will do", () => {
    expect(activationSummary("v1", { mode: "shadow", orgs: "" })).toMatch(/shadow for every organisation/);
    expect(activationSummary("v1", { mode: "active", orgs: "" })).toMatch(/active for every organisation/);
    expect(activationSummary("v1", { mode: "active", orgs: "o1, o2" })).toMatch(/2 organisations \(o1, o2\).*shadow/);
  });
});

describe("credential abuse helpers", () => {
  it("formats rates and builds the snippet with a placeholder key", () => {
    expect(rateText(0, 0)).toBe("0%");
    expect(rateText(1, 10000)).toBe("<0.1%");
    expect(rateText(25, 100)).toBe("25%");
    const s = loginRiskSnippet("https://app.example.com");
    expect(s).toContain("POST https://app.example.com/v1/risk/login");
    expect(s).toContain("Bearer YOUR_API_KEY");
    expect(s).not.toMatch(/ab_[A-Za-z0-9]{8}_/);
  });
});

describe("signals page stats for the new layers and phases", () => {
  const stats: SignalStat[] = [
    { signalId: "l6.pointer.linear", layer: 6, hits: 10, hitRate: 0.01, avgPoints: 1, byAction: { DECEIVE: 10 }, byPhase: { sensor: 4, challenge: 6 } },
    { signalId: "l8.honeypot.hit", layer: 8, hits: 5, hitRate: 0.005, avgPoints: 5, byAction: { DECEIVE: 5 }, byPhase: { request: 2, beacon: 3 } },
    { signalId: "l1.asn.datacenter", layer: 1, hits: 990, hitRate: 0.99, avgPoints: 2, byAction: { BLOCK: 990 }, byPhase: { request: 990 } },
  ];
  it("filters by layer 6 / 8 and by the challenge and beacon phases", () => {
    expect(buildRows(stats, [], { layer: 6, phase: "all", query: "", includeSilent: false }).map((r) => r.id)).toEqual(["l6.pointer.linear"]);
    expect(buildRows(stats, [], { layer: 8, phase: "all", query: "", includeSilent: false }).map((r) => r.id)).toEqual(["l8.honeypot.hit"]);
    expect(buildRows(stats, [], { layer: "all", phase: "challenge", query: "", includeSilent: false }).map((r) => r.id)).toEqual(["l6.pointer.linear"]);
    expect(buildRows(stats, [], { layer: "all", phase: "beacon", query: "", includeSilent: false }).map((r) => r.id)).toEqual(["l8.honeypot.hit"]);
  });
});
