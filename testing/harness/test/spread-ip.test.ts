import { describe, expect, it } from "vitest";
import { spreadIp } from "../src/runner.js";

describe("spreadIp (per-case residential/mobile IPs, keeps the /24)", () => {
  it("keeps case 0 and non-IPv4 unchanged", () => {
    expect(spreadIp("73.12.4.20", 0)).toBe("73.12.4.20");
    expect(spreadIp("2001:db8::1", 5)).toBe("2001:db8::1");
  });
  it("gives distinct addresses in the same /24 to many cases", () => {
    const seen = new Set<string>();
    for (let i = 0; i < 100; i++) {
      const ip = spreadIp("73.12.4.20", i);
      expect(ip.startsWith("73.12.4.")).toBe(true);
      const last = Number(ip.split(".")[3]);
      expect(last).toBeGreaterThanOrEqual(2);
      expect(last).toBeLessThanOrEqual(251);
      seen.add(ip);
    }
    expect(seen.size).toBeGreaterThan(90);
  });
});
