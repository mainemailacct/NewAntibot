import { describe, expect, it } from "vitest";
import { cidrContains, classifyIp, IP_ENTRIES } from "../src/ip-data.js";
import { evaluate } from "../src/mock-edge.js";
import { parseRawResponse, parseWgetHeaders } from "../src/http-util.js";

const chrome = { "user-agent": "Mozilla/5.0 Chrome/131.0.0.0 Safari/537.36", "sec-fetch-site": "none" };
const req = (over: Partial<Parameters<typeof evaluate>[0]> = {}) => evaluate({ ip: "10.0.0.1", headers: chrome, mode: "balanced", challengeType: "invisible", botAction: "decoy", whitelisted: false, ...over });

describe("ip data", () => {
  it("all fixture IPs are inside their own CIDR and classify correctly", () => {
    for (const [id, e] of Object.entries(IP_ENTRIES)) for (const ip of e.ips) {
      expect(cidrContains(e.cidr, ip), `${id} ${ip}`).toBe(true);
      expect(classifyIp(ip), `${id} ${ip}`).toBe(e.class);
    }
  });
  it("cidr edge cases", () => {
    expect(cidrContains("1.2.3.4/32", "1.2.3.4")).toBe(true);
    expect(cidrContains("1.2.3.4/32", "1.2.3.5")).toBe(false);
    expect(cidrContains("2001:db8::/48", "1.2.3.4")).toBe(false);
  });
});

describe("mock edge rules", () => {
  it("tool UA -> decoy", () => expect(req({ headers: { "user-agent": "curl/8.5.0" } }).action).toBe("DECEIVE"));
  it("HeadlessChrome -> decoy", () => expect(req({ headers: { ...chrome, "user-agent": "Mozilla/5.0 HeadlessChrome/131" } }).action).toBe("DECEIVE"));
  it("datacenter IP -> challenge (balanced), allow if challengeType none", () => {
    expect(req({ ip: "3.120.0.10" }).action).toBe("CHALLENGE");
    expect(req({ ip: "3.120.0.10", challengeType: "none" }).action).toBe("ALLOW");
    expect(req({ ip: "3.120.0.10", mode: "permissive" }).action).toBe("ALLOW");
  });
  it("residential IP and plain Chrome -> allow", () => {
    expect(req({ ip: "73.158.0.10" }).action).toBe("ALLOW");
    expect(req().action).toBe("ALLOW");
  });
  it("Googlebot UA: verified range allowed with category, elsewhere bot", () => {
    const ua = { "user-agent": "Mozilla/5.0 (compatible; Googlebot/2.1)" };
    const ok = req({ ip: "66.249.66.1", headers: ua });
    expect(ok.action).toBe("ALLOW");
    expect(ok.category).toBe("verified_agent");
    expect(req({ ip: "3.120.0.10", headers: ua }).action).toBe("DECEIVE");
  });
  it("whitelist short-circuits", () => expect(req({ ip: "3.120.0.10", whitelisted: true }).action).toBe("WHITELIST"));
  it("tarpit/block bot action -> BLOCK", () => expect(req({ headers: { "user-agent": "curl/8" }, botAction: "block" }).action).toBe("BLOCK"));
});

describe("response parsers", () => {
  it("parses curl -i output", () => {
    const r = parseRawResponse("HTTP/2 302 \r\nlocation: http://x/dest/r/c\r\nx-ab-debug: action=ALLOW\r\n\r\n");
    expect(r.status).toBe(302);
    expect(r.location).toBe("http://x/dest/r/c");
    expect(r.debug).toContain("ALLOW");
  });
  it("skips 100-continue blocks and keeps body head", () => {
    const r = parseRawResponse("HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\ncontent-type: text/html\r\n\r\n<body data-ab-challenge>");
    expect(r.status).toBe(200);
    expect(r.bodyHead).toContain("data-ab-challenge");
  });
  it("parses wget -S stderr (first response only)", () => {
    const r = parseWgetHeaders("  HTTP/1.1 302 Found\n  Location: http://a/decoy/r/c\n  X-AB-Debug: action=DECEIVE\n  HTTP/1.1 200 OK\n  Location: ignored\n");
    expect(r.status).toBe(302);
    expect(r.location).toBe("http://a/decoy/r/c");
  });
});
