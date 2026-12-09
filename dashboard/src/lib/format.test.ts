import { describe, expect, it } from "vitest";
import { countryName, formatCount, formatPercent, formatPoints, formatRisk, share } from "./format";
import { validateCidr, validateHost, validateSlug, validateUrl } from "./validation";

describe("KPI formatting", () => {
  it("formats counts with separators and compacts large values", () => {
    expect(formatCount(0)).toBe("0");
    expect(formatCount(1234)).toBe("1,234");
    expect(formatCount(99999)).toBe("99,999");
    expect(formatCount(123456)).toBe("123.5K");
    expect(formatCount(2_500_000)).toBe("2.5M");
    expect(formatCount(Number.NaN)).toBe("0");
  });

  it("formats percentages without trailing zeros and guards edge cases", () => {
    expect(formatPercent(0)).toBe("0%");
    expect(formatPercent(0.8)).toBe("80%");
    expect(formatPercent(0.8142)).toBe("81.4%");
    expect(formatPercent(0.0004)).toBe("<0.1%");
    expect(formatPercent(1)).toBe("100%");
    expect(formatPercent(0.99996)).toBe("99.9%");
    expect(formatPercent(0.9996)).toBe("99.9%");
  });

  it("computes safe shares", () => {
    expect(share(1, 4)).toBe(0.25);
    expect(share(5, 0)).toBe(0);
  });

  it("formats signed points and risk", () => {
    expect(formatPoints(1.234)).toBe("+1.23");
    expect(formatPoints(-0.8)).toBe("−0.80");
    expect(formatPoints(0)).toBe("0.00");
    expect(formatRisk(87.46)).toBe("87.5");
    expect(formatRisk(100)).toBe("100");
  });

  it("resolves country names", () => {
    expect(countryName("CH")).toBe("Switzerland");
    expect(countryName("")).toBe("Unknown");
  });
});

describe("validation mirrors API rules", () => {
  it("validates URLs", () => {
    expect(validateUrl("", { required: true })).toBe("Required");
    expect(validateUrl("")).toBeNull();
    expect(validateUrl("example.com")).toMatch(/full URL/);
    expect(validateUrl("ftp://example.com")).toMatch(/http/);
    expect(validateUrl("https://shop.example.com/p?aff=1")).toBeNull();
  });
  it("validates slugs", () => {
    expect(validateSlug("")).toBeNull();
    expect(validateSlug("ab")).not.toBeNull();
    expect(validateSlug("has space")).not.toBeNull();
    expect(validateSlug("ok_slug-1")).toBeNull();
  });
  it("validates CIDRs", () => {
    expect(validateCidr("203.0.113.0/24")).toBeNull();
    expect(validateCidr("203.0.113.7")).toBeNull();
    expect(validateCidr("2001:db8::/48")).toBeNull();
    expect(validateCidr("300.1.1.1")).not.toBeNull();
    expect(validateCidr("10.0.0.0/33")).not.toBeNull();
    expect(validateCidr("hello")).not.toBeNull();
  });
  it("validates hosts", () => {
    expect(validateHost("go.brand.com")).toBeNull();
    expect(validateHost("https://go.brand.com")).not.toBeNull();
    expect(validateHost("nodot")).not.toBeNull();
  });
});

describe("dimension labels", () => {
  it("maps OS, browser and device keys and shows a dash for missing values", async () => {
    const { dimLabel, categoryLabel } = await import("./palette");
    expect(dimLabel("ios")).toBe("iOS");
    expect(dimLabel("macos")).toBe("macOS");
    expect(dimLabel("chromeos")).toBe("ChromeOS");
    expect(dimLabel("samsung_internet")).toBe("Samsung Internet");
    expect(dimLabel("some_new_thing")).toBe("Some New Thing");
    expect(dimLabel("")).toBe("—");
    expect(categoryLabel("")).toBe("—");
  });
});
