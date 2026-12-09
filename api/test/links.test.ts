import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { Ajv2020 } from "ajv/dist/2020.js";
import _addFormats from "ajv-formats";
const addFormats = _addFormats as unknown as typeof _addFormats.default;
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { resyncAll } from "../src/lib/publish/index.js";
import { call, makeEnv, register, setRole, type Session, type TestEnv } from "./helpers.js";
import { checkResponse } from "./openapi.js";

const here = dirname(fileURLToPath(import.meta.url));
const schema = JSON.parse(readFileSync(join(here, "..", "..", "contracts", "schemas", "link-config.schema.json"), "utf8"));
const ajv = new Ajv2020({ strict: false, allErrors: true });
addFormats(ajv);
const validateConfig = ajv.compile(schema);

let t: TestEnv;
let s: Session;
beforeAll(async () => {
  t = await makeEnv();
  s = await register(t.app);
});
afterAll(async () => {
  await t.close();
});

const create = (body: Record<string, unknown>, who: Session = s) =>
  call(t.app, "POST", "/v1/links", { cookie: who.cookie, body });

describe("links CRUD + publishing", () => {
  it("creates a link, publishes an exact LinkConfig, and the keys/channel match the contract", async () => {
    const sub = t.redis.duplicate();
    const msgs: string[] = [];
    await sub.subscribe("ab:config:events");
    sub.on("message", (_c, m) => msgs.push(m));
    const v0 = Number((await t.redis.get("ab:config:version")) ?? 0);

    const res = await create({
      slug: "spring-1",
      destinationUrl: "https://shop.example.com/p?aff=123",
      title: "Spring",
      tags: ["spring", "eu"],
      protection: { mode: "strict", challengeType: "invisible", botAction: "tarpit", decoyUrl: "https://example.org/" },
      targeting: [{ priority: 10, match: { countries: ["CH"], devices: ["mobile"], os: ["ios"] }, destinationUrl: "https://apps.apple.com/ch/app/x/id1" }],
      geoFence: { mode: "allow", countries: ["CH", "FR"] },
      clickCap: 100,
      expiresAt: "2030-01-01T00:00:00Z",
      appendParams: { utm_source: "ab" },
      fallbackUrl: "https://example.com/sorry",
    });
    expect(res.statusCode).toBe(201);
    checkResponse("/links", "post", res);
    const link = res.json();
    expect(link.shortUrl).toBe("https://short.test/spring-1");
    expect(link.clickCount).toBe(0);
    expect(link.paramMode).toBe("destination_wins");

    const raw = await t.redis.get("ab:link:_default:spring-1");
    expect(raw).not.toBeNull();
    const cfg = JSON.parse(raw as string);
    expect(validateConfig(cfg), ajv.errorsText(validateConfig.errors)).toBe(true);
    expect(cfg).toMatchObject({
      v: 1, id: link.id, orgId: s.orgId, host: "_default", slug: "spring-1", status: "active",
      paramMode: "destination_wins", orgDefaultDecoyUrl: "https://example.com/",
      protection: { mode: "strict", botAction: "tarpit", decoyUrl: "https://example.org/" },
    });
    expect(cfg.targeting[0].id).toBe("r1");
    expect(await t.redis.get(`ab:linkid:${link.id}`)).toBe("_default:spring-1");
    expect(Number(await t.redis.get("ab:config:version"))).toBe(v0 + 1);
    await new Promise((r) => setTimeout(r, 100));
    expect(msgs.map((m) => JSON.parse(m))).toContainEqual({ type: "link.upsert", host: "_default", slug: "spring-1", linkId: link.id });

    // patch: updatedAt changes, config republished with new status
    const p = await call(t.app, "PATCH", `/v1/links/${link.id}`, { cookie: s.cookie, body: { status: "paused", title: "Spring 2" } });
    expect(p.statusCode).toBe(200);
    checkResponse("/links/{id}", "patch", p);
    expect(JSON.parse((await t.redis.get("ab:link:_default:spring-1")) as string).status).toBe("paused");

    // click counter is read from Redis
    await t.redis.set(`ab:link:clicks:${link.id}`, "42");
    const g = await call(t.app, "GET", `/v1/links/${link.id}`, { cookie: s.cookie });
    checkResponse("/links/{id}", "get", g);
    expect(g.json().clickCount).toBe(42);

    // delete removes keys and publishes link.delete
    const d = await call(t.app, "DELETE", `/v1/links/${link.id}`, { cookie: s.cookie });
    expect(d.statusCode).toBe(204);
    expect(await t.redis.get("ab:link:_default:spring-1")).toBeNull();
    expect(await t.redis.get(`ab:linkid:${link.id}`)).toBeNull();
    await new Promise((r) => setTimeout(r, 100));
    expect(msgs.map((m) => JSON.parse(m))).toContainEqual({ type: "link.delete", host: "_default", slug: "spring-1", linkId: link.id });
    expect((await call(t.app, "GET", `/v1/links/${link.id}`, { cookie: s.cookie })).statusCode).toBe(404);
    await sub.quit();
  });

  it("generates 7-char base62 slugs and rejects reserved / duplicate custom slugs", async () => {
    const r = await create({ destinationUrl: "https://example.com/gen" });
    expect(r.statusCode).toBe(201);
    expect(r.json().slug).toMatch(/^[0-9A-Za-z]{7}$/);
    for (const slug of ["healthz", "__ab", "API"]) {
      const x = await create({ slug, destinationUrl: "https://example.com/x" });
      expect(x.statusCode, slug).toBe(422);
      checkResponse("/links", "post", x);
    }
    expect((await create({ slug: "bad slug!", destinationUrl: "https://example.com/x" })).statusCode).toBe(400);
    expect((await create({ slug: "dup-1", destinationUrl: "https://example.com/x" })).statusCode).toBe(201);
    const dup = await create({ slug: "dup-1", destinationUrl: "https://example.com/y" });
    expect(dup.statusCode).toBe(409);
    checkResponse("/links", "post", dup);
  });

  it("rejects private-IP / unsafe destinations (422) and blocklisted ones (422 destination_blocked)", async () => {
    for (const u of ["http://127.0.0.1/x", "http://10.0.0.5/", "http://169.254.169.254/", "http://localhost/", "http://x.local/", "http://x.internal/", "https://user:pw@example.com/", "ftp://example.com/"]) {
      const r = await create({ destinationUrl: u });
      expect(r.statusCode, u).toBe(422);
      expect(r.json().error.code).toBe("destination_rejected");
    }
    const blocked = await create({ destinationUrl: "https://sub.blocked.invalid/login" });
    expect(blocked.statusCode).toBe(422);
    expect(blocked.json().error.code).toBe("destination_blocked");
    checkResponse("/links", "post", blocked);
    const viaTarget = await create({ destinationUrl: "https://example.com/ok", targeting: [{ priority: 1, match: {}, destinationUrl: "https://blocked.invalid/" }] });
    expect(viaTarget.json().error.code).toBe("destination_blocked");
    const upd = await create({ destinationUrl: "https://example.com/upd" });
    const bad = await call(t.app, "PATCH", `/v1/links/${upd.json().id}`, { cookie: s.cookie, body: { destinationUrl: "http://192.168.0.1/" } });
    expect(bad.statusCode).toBe(422);
    const bl = await call(t.app, "PATCH", `/v1/links/${upd.json().id}`, { cookie: s.cookie, body: { destinationUrl: "https://malware-test.antibot.invalid/" } });
    expect(bl.json().error.code).toBe("destination_blocked");
  });

  it("allows localhost destinations only in dev", async () => {
    const dev = await makeEnv({ AB_ENV: "dev" });
    try {
      const ds = await register(dev.app);
      const r = await call(dev.app, "POST", "/v1/links", { cookie: ds.cookie, body: { destinationUrl: "http://localhost:7070/dest" } });
      expect(r.statusCode).toBe(201);
    } finally {
      await dev.close();
    }
  });

  it("accepts botAction notfound, publishes it, and rejects unknown actions", async () => {
    const r = await create({ slug: "nf-1", destinationUrl: "https://example.com/p", protection: { mode: "balanced", botAction: "notfound" } });
    expect(r.statusCode).toBe(201);
    checkResponse("/links", "post", r);
    expect(r.json().protection.botAction).toBe("notfound");
    const cfg = JSON.parse((await t.redis.get("ab:link:_default:nf-1")) as string);
    expect(validateConfig(cfg), ajv.errorsText(validateConfig.errors)).toBe(true);
    expect(cfg.protection.botAction).toBe("notfound");
    const upd = await call(t.app, "PATCH", `/v1/links/${r.json().id}`, { cookie: s.cookie, body: { protection: { botAction: "block" } } });
    expect(upd.statusCode).toBe(200);
    const bad = await create({ destinationUrl: "https://example.com/p", protection: { botAction: "not_found" } });
    expect(bad.statusCode).toBe(400);
  });

  it("forbids interactive challenges on permissive links", async () => {
    const r = await create({ destinationUrl: "https://example.com/p", protection: { mode: "permissive", challengeType: "interactive", botAction: "decoy" } });
    expect(r.statusCode).toBe(422);
    expect(r.json().error.code).toBe("invalid_protection");
  });

  it("lists with cursor pagination, search, status and tag filters", async () => {
    const who = await register(t.app);
    const ids: string[] = [];
    for (let i = 0; i < 5; i++) {
      const r = await create({ slug: `pg-${i}`, title: i === 2 ? "Special_100%" : `T${i}`, destinationUrl: `https://example.com/item/${i}`, tags: i % 2 ? ["odd"] : ["even"] }, who);
      ids.push(r.json().id);
    }
    await call(t.app, "PATCH", `/v1/links/${ids[4]}`, { cookie: who.cookie, body: { status: "paused" } });

    const p1 = await call(t.app, "GET", "/v1/links", { cookie: who.cookie, query: { limit: 2 } });
    checkResponse("/links", "get", p1);
    expect(p1.json().items.map((l: { id: string }) => l.id)).toEqual([ids[4], ids[3]]);
    const p2 = await call(t.app, "GET", "/v1/links", { cookie: who.cookie, query: { limit: 2, cursor: p1.json().nextCursor } });
    expect(p2.json().items.map((l: { id: string }) => l.id)).toEqual([ids[2], ids[1]]);
    const p3 = await call(t.app, "GET", "/v1/links", { cookie: who.cookie, query: { limit: 2, cursor: p2.json().nextCursor } });
    expect(p3.json().items).toHaveLength(1);
    expect(p3.json().nextCursor).toBeNull();

    const q = async (query: Record<string, string>) => (await call(t.app, "GET", "/v1/links", { cookie: who.cookie, query })).json().items.map((l: { slug: string }) => l.slug);
    expect(await q({ q: "pg-3" })).toEqual(["pg-3"]);
    expect(await q({ q: "item/1" })).toEqual(["pg-1"]);
    expect(await q({ q: "100%" })).toEqual(["pg-2"]); // % is escaped, not a wildcard
    expect(await q({ q: "%" })).toEqual(["pg-2"]);
    expect(await q({ status: "paused" })).toEqual(["pg-4"]);
    expect((await q({ tag: "odd" })).sort()).toEqual(["pg-1", "pg-3"]);
    expect((await call(t.app, "GET", "/v1/links", { cookie: who.cookie, query: { cursor: "garbage" } })).statusCode).toBe(400);
  });

  it("isolates orgs: cross-org access returns 404", async () => {
    const a = await register(t.app);
    const b = await register(t.app);
    const l = (await create({ destinationUrl: "https://example.com/a-only" }, a)).json();
    for (const [m, body] of [["GET", undefined], ["PATCH", { title: "x" }], ["DELETE", undefined]] as const) {
      const r = await call(t.app, m, `/v1/links/${l.id}`, { cookie: b.cookie, body });
      expect(r.statusCode, m).toBe(404);
      checkResponse("/links/{id}", m.toLowerCase(), r);
    }
    expect((await call(t.app, "GET", `/v1/links/${l.id}/qr`, { cookie: b.cookie })).statusCode).toBe(404);
    expect((await call(t.app, "GET", "/v1/links/not-a-uuid", { cookie: b.cookie })).statusCode).toBe(404);
    expect((await call(t.app, "GET", "/v1/links", { cookie: b.cookie })).json().items).toHaveLength(0);
  });

  it("returns QR codes (png + svg) with cache headers", async () => {
    const l = (await create({ slug: "qr-1", destinationUrl: "https://example.com/qr" })).json();
    const png = await call(t.app, "GET", `/v1/links/${l.id}/qr`, { cookie: s.cookie, query: { format: "png", size: 300 } });
    expect(png.statusCode).toBe(200);
    expect(png.headers["content-type"]).toBe("image/png");
    expect(png.rawPayload.subarray(1, 4).toString()).toBe("PNG");
    expect(String(png.headers["cache-control"])).toMatch(/max-age/);
    const svg = await call(t.app, "GET", `/v1/links/${l.id}/qr`, { cookie: s.cookie, query: { format: "svg" } });
    expect(String(svg.headers["content-type"])).toMatch(/image\/svg\+xml/);
    expect(svg.body).toMatch(/<svg/);
    expect((await call(t.app, "GET", `/v1/links/${l.id}/qr`, { cookie: s.cookie, query: { size: 99999 } })).statusCode).toBe(400);
  });

  it("writes audit entries without secrets and exposes them to admins", async () => {
    const who = await register(t.app);
    const l = (await create({ slug: "aud-1", destinationUrl: "https://example.com/aud" }, who)).json();
    await call(t.app, "PATCH", `/v1/links/${l.id}`, { cookie: who.cookie, body: { title: "New", status: "paused" } });
    await call(t.app, "DELETE", `/v1/links/${l.id}`, { cookie: who.cookie });
    const r = await call(t.app, "GET", "/v1/audit-log", { cookie: who.cookie, query: { limit: 50 } });
    expect(r.statusCode).toBe(200);
    checkResponse("/audit-log", "get", r);
    const actions = r.json().items.map((e: { action: string }) => e.action);
    expect(actions).toEqual(expect.arrayContaining(["auth.register", "link.create", "link.update", "link.delete"]));
    const upd = r.json().items.find((e: { action: string }) => e.action === "link.update");
    expect(upd.diff).toEqual({ before: { title: "", status: "active" }, after: { title: "New", status: "paused" } });
    expect(JSON.stringify(r.json())).not.toMatch(/\$argon2|password/i);
    await setRole(t.db, who, "member");
    expect((await call(t.app, "GET", "/v1/audit-log", { cookie: who.cookie })).statusCode).toBe(403);
  });
});

describe("ab:linkid reverse index (fix 5)", () => {
  it("is maintained on create, update, resync and delete", async () => {
    const res = await create({ slug: "linkid-1", destinationUrl: "https://example.com/li" });
    expect(res.statusCode).toBe(201);
    const id = res.json().id as string;
    const key = `ab:linkid:${id}`;
    expect(await t.redis.get(key)).toBe("_default:linkid-1");

    // update republishes the index (restore it after a manual loss)
    await t.redis.del(key);
    const p = await call(t.app, "PATCH", `/v1/links/${id}`, { cookie: s.cookie, body: { title: "x" } });
    expect(p.statusCode).toBe(200);
    expect(await t.redis.get(key)).toBe("_default:linkid-1");

    // resync recreates a lost index and removes an orphan one
    await t.redis.del(key);
    const orphan = "ab:linkid:00000000-0000-7000-8000-0000000000aa";
    await t.redis.set(orphan, "_default:gone");
    await resyncAll(t.app.ctx);
    expect(await t.redis.get(key)).toBe("_default:linkid-1");
    expect(await t.redis.exists(orphan)).toBe(0);

    expect((await call(t.app, "DELETE", `/v1/links/${id}`, { cookie: s.cookie })).statusCode).toBe(204);
    expect(await t.redis.exists(key)).toBe(0);
  });
});

describe("slug rule (fix 15)", () => {
  it("accepts 3-64 chars of [A-Za-z0-9_-] and rejects the rest", async () => {
    for (const slug of ["a", "ab", "a".repeat(65), "has space", "bad/slug", "dot.dot"]) {
      const r = await create({ slug, destinationUrl: "https://example.com/s" });
      expect(r.statusCode, slug).toBe(400);
    }
    for (const slug of ["abc", "a".repeat(64)]) {
      const r = await create({ slug, destinationUrl: "https://example.com/s" });
      expect(r.statusCode, slug).toBe(201);
      await call(t.app, "DELETE", `/v1/links/${r.json().id}`, { cookie: s.cookie });
    }
  });
});
