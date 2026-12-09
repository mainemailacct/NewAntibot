import { describe, expect, it } from "vitest";
import { CidrError, normalizeCidr } from "../src/lib/cidr.js";
import { isNonPublicIp } from "../src/lib/ip.js";
import { HostListProvider, Screener, SafeBrowsingProvider, hostMatches, parseHostList } from "../src/lib/screening/index.js";
import { parseDestination } from "../src/lib/urls.js";
import { isUuid, uuidv7 } from "../src/lib/uuid.js";
import { redact } from "../src/lib/audit.js";
import { generateSlug } from "../src/modules/links/service.js";
import { decodeCursor, encodeCursor } from "../src/lib/pagination.js";
import { writeFileSync, mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

describe("uuidv7", () => {
  it("is a valid v7 uuid and time-ordered", () => {
    const a = uuidv7(1_700_000_000_000);
    const b = uuidv7(1_700_000_001_000);
    expect(isUuid(a)).toBe(true);
    expect(a[14]).toBe("7");
    expect(a < b).toBe(true);
  });
  it("cursor round-trips and rejects junk", () => {
    const id = uuidv7();
    expect(decodeCursor(encodeCursor(id))).toBe(id);
    expect(() => decodeCursor("not-a-cursor")).toThrow();
  });
});

describe("normalizeCidr", () => {
  it.each([
    ["1.2.3.4", "1.2.3.4/32"],
    ["203.0.113.77/24", "203.0.113.0/24"],
    ["2001:DB8::1", "2001:db8::1/128"],
    ["2001:db8:abcd:1234::5/48", "2001:db8:abcd::/48"],
    ["::ffff:10.1.2.3", "10.1.2.3/32"],
    ["10.0.0.0/8", "10.0.0.0/8"],
  ])("%s -> %s", (i, o) => expect(normalizeCidr(i)).toBe(o));
  it.each(["0.0.0.0/0", "10.0.0.0/7", "::/0", "2001::/15", "1.2.3.4/33", "nope", "1.2.3.4/x", "1.2.3.4/8/8", ""])(
    "rejects %s",
    (i) => expect(() => normalizeCidr(i)).toThrow(CidrError),
  );
});

describe("isNonPublicIp", () => {
  it.each(["10.1.1.1", "127.0.0.1", "192.168.0.1", "172.16.5.5", "169.254.169.254", "100.64.0.1", "0.0.0.0", "::1", "fd00::1", "fe80::1", "::ffff:192.168.1.1", "224.0.0.1"])(
    "%s is non-public",
    (ip) => expect(isNonPublicIp(ip)).toBe(true),
  );
  it.each(["8.8.8.8", "93.184.216.34", "2606:4700:4700::1111", "172.32.0.1"])("%s is public", (ip) =>
    expect(isNonPublicIp(ip)).toBe(false),
  );
});

describe("parseDestination", () => {
  const prod = { allowPrivate: false };
  it("accepts a normal https URL", () => {
    expect(parseDestination("https://shop.example.com/p?aff=1", prod).hostname).toBe("shop.example.com");
  });
  it.each([
    "ftp://example.com/x",
    "javascript:alert(1)",
    "https://user:pw@example.com/",
    "http://localhost/",
    "http://foo.localhost/",
    "http://127.0.0.1/",
    "http://[::1]/",
    "http://192.168.1.10/",
    "http://169.254.169.254/latest",
    "http://printer.local/",
    "http://db.internal/",
    "http://intranet/",
    "http://2130706433/",
    "not a url",
  ])("rejects %s", (u) => {
    expect(() => parseDestination(u, prod)).toThrowError(/URL/);
  });
  it("allows private hosts in dev", () => {
    expect(parseDestination("http://localhost:7070/x", { allowPrivate: true }).port).toBe("7070");
  });
});

describe("screening", () => {
  it("parses comment-able lists and hosts-file lines", () => {
    const s = parseHostList("# c\nEvil.com # trailing\n0.0.0.0 bad.example\n\n127.0.0.1\tworse.example\n*.wild.test\n");
    expect([...s].sort()).toEqual(["bad.example", "evil.com", "wild.test", "worse.example"]);
    expect(hostMatches(s, "a.b.evil.com")).toBe(true);
    expect(hostMatches(s, "notevil.com")).toBe(false);
  });
  it("HostListProvider blocks listed hosts and tolerates a missing file", async () => {
    const dir = mkdtempSync(join(tmpdir(), "ab-scr-"));
    const f = join(dir, "l.txt");
    writeFileSync(f, "bad.test\n");
    const sc = new Screener([new HostListProvider("t", f, "listed"), new HostListProvider("m", join(dir, "none"), "x")]);
    expect((await sc.check(new URL("https://x.bad.test/")))?.provider).toBe("t");
    expect(await sc.check(new URL("https://good.test/"))).toBeNull();
    await expect(sc.assertClean(new URL("https://bad.test/"))).rejects.toMatchObject({ statusCode: 422, code: "destination_blocked" });
  });
  it("Safe Browsing flags matches and fails open on errors", async () => {
    const hit = new SafeBrowsingProvider("k", (async () =>
      new Response(JSON.stringify({ matches: [{ threatType: "MALWARE" }] }))) as typeof fetch);
    expect(await hit.check(new URL("https://m.test/"))).toEqual({ provider: "google_safe_browsing", reason: "malware" });
    const clean = new SafeBrowsingProvider("k", (async () => new Response("{}")) as typeof fetch);
    expect(await clean.check(new URL("https://m.test/"))).toBeNull();
    let errs = 0;
    const down = new SafeBrowsingProvider("k", (async () => {
      throw new Error("net");
    }) as typeof fetch, () => errs++);
    expect(await down.check(new URL("https://m.test/"))).toBeNull();
    expect(errs).toBe(1);
  });
});

describe("misc", () => {
  it("generates 7-char base62 slugs", () => {
    for (let i = 0; i < 50; i++) expect(generateSlug()).toMatch(/^[0-9A-Za-z]{7}$/);
  });
  it("redacts secret-looking keys in audit diffs", () => {
    expect(redact({ a: 1, password: "x", nested: { verifyToken: "t", ok: true }, list: [{ secret: 1 }] })).toEqual({
      a: 1,
      password: "[redacted]",
      nested: { verifyToken: "[redacted]", ok: true },
      list: [{ secret: "[redacted]" }],
    });
  });
});
