import { describe, expect, it } from "vitest";
import { buildCsp, staticSecurityHeaders } from "./csp";

describe("csp", () => {
  it("is strict in production and carries the nonce", () => {
    const csp = buildCsp("abc123", false);
    expect(csp).toContain("script-src 'self' 'nonce-abc123' 'strict-dynamic'");
    expect(csp).not.toContain("unsafe-eval");
    expect(csp).not.toMatch(/script-src[^;]*unsafe-inline/);
    for (const d of ["frame-ancestors 'none'", "object-src 'none'", "base-uri 'none'", "form-action 'self'", "default-src 'self'"]) expect(csp).toContain(d);
  });
  it("allows eval only in development", () => {
    expect(buildCsp("n", true)).toContain("'unsafe-eval'");
  });
  it("sets HSTS, nosniff, referrer and permissions policy", () => {
    const m = new Map(staticSecurityHeaders.map((h) => [h.key, h.value]));
    expect(m.get("Strict-Transport-Security")).toBe("max-age=31536000; includeSubDomains");
    expect(m.get("X-Content-Type-Options")).toBe("nosniff");
    expect(m.get("Referrer-Policy")).toBe("same-origin");
    expect(m.get("X-Frame-Options")).toBe("DENY");
    expect(m.has("Permissions-Policy")).toBe(true);
  });
});
