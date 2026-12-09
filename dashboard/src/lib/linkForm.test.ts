import { describe, expect, it } from "vitest";
import { defaultValues, fromLink, toCreatePayload, toPayload, validateLinkForm, validateOverrides } from "./linkForm";
import type { Link } from "./types";

const link = {
  id: "l1",
  orgId: "o",
  host: "_default",
  slug: "s",
  shortUrl: "https://x/s",
  destinationUrl: "https://shop.example.com/",
  title: "",
  tags: [],
  status: "active",
  protection: { mode: "balanced", challengeType: "invisible", botAction: "decoy", decoyUrl: null, sensor: "adaptive", overrides: { weights: { "l5.tz.geo_mismatch": 0.8 }, disabled: ["l4.webrtc.ip_mismatch"] } },
  targeting: [],
  geoFence: null,
  expiresAt: null,
  clickCap: null,
  clickCount: 0,
  paramMode: "destination_wins",
  appendParams: null,
  fallbackUrl: null,
  createdAt: "2026-11-01T00:00:00Z",
  updatedAt: "2026-11-01T00:00:00Z",
} as unknown as Link;

describe("sensor and overrides in the link form", () => {
  it("round-trips sensor and overrides through the form", () => {
    const v = fromLink(link);
    expect(v.sensor).toBe("adaptive");
    expect(v.overrideWeights).toEqual([{ id: "l5.tz.geo_mismatch", weight: "0.8" }]);
    expect(v.overrideDisabled).toEqual(["l4.webrtc.ip_mismatch"]);
    const p = toPayload(v).protection!;
    expect(p.sensor).toBe("adaptive");
    expect(p.overrides).toEqual({ weights: { "l5.tz.geo_mismatch": 0.8 }, disabled: ["l4.webrtc.ip_mismatch"] });
  });

  it("defaults to auto and sends an empty overrides object to clear them", () => {
    expect(fromLink({ ...link, protection: { ...link.protection, sensor: undefined, overrides: undefined } }).sensor).toBe("auto");
    expect(toPayload(defaultValues).protection).toMatchObject({ sensor: "auto", overrides: {} });
    expect(toCreatePayload({ ...defaultValues, destinationUrl: "https://a.example/" }).protection?.overrides).toEqual({});
  });

  it("validates weights, duplicates, limits and weight/disabled conflicts", () => {
    const ok = { overrideWeights: [{ id: "a", weight: "1.5" }], overrideDisabled: ["b"] };
    expect(validateOverrides(ok)).toBeNull();
    expect(validateOverrides({ ...ok, overrideWeights: [{ id: "a", weight: "5.1" }] })).toMatch(/between -5 and 5/);
    expect(validateOverrides({ ...ok, overrideWeights: [{ id: "a", weight: "-5.5" }] })).toMatch(/between -5 and 5/);
    expect(validateOverrides({ ...ok, overrideWeights: [{ id: "a", weight: "" }] })).toMatch(/must be a number/);
    expect(validateOverrides({ ...ok, overrideWeights: [{ id: "a", weight: "1" }, { id: "a", weight: "2" }] })).toMatch(/only one/);
    expect(validateOverrides({ overrideWeights: [{ id: "b", weight: "1" }], overrideDisabled: ["b"] })).toMatch(/cannot also have a weight/);
    expect(validateOverrides({ overrideWeights: [], overrideDisabled: Array.from({ length: 51 }, (_, i) => `s${i}`) })).toMatch(/At most 50/);
    expect(validateLinkForm({ ...defaultValues, destinationUrl: "https://a.example/", overrideWeights: [{ id: "a", weight: "9" }] }, { creating: false }).overrides).toBeTruthy();
  });
});
