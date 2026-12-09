import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { call, makeEnv, register, type Session, type TestEnv } from "./helpers.js";
import { checkResponse } from "./openapi.js";

let t: TestEnv;
let s: Session;
beforeAll(async () => {
  t = await makeEnv();
  s = await register(t.app);
});
afterAll(async () => {
  await t.close();
});

describe("domains tls status (architecture 17.2)", () => {
  it("is null until the edge writes ab:acme:status:{host}, then mirrors it on list and verify", async () => {
    const host = "tls.brand-test.example";
    const c = await call(t.app, "POST", "/v1/domains", { cookie: s.cookie, body: { host } });
    expect(c.statusCode).toBe(201);
    expect(c.json().tls).toBeNull();
    const d = c.json();

    let list = await call(t.app, "GET", "/v1/domains", { cookie: s.cookie });
    checkResponse("/domains", "get", list);
    expect(list.json().items[0].tls).toBeNull();

    const failed = { state: "failed", notAfter: null, lastError: "validation failed", updatedAt: "2026-12-01T10:00:00.000Z" };
    await t.redis.set(`ab:acme:status:${host}`, JSON.stringify(failed));
    list = await call(t.app, "GET", "/v1/domains", { cookie: s.cookie });
    checkResponse("/domains", "get", list);
    expect(list.json().items[0].tls).toEqual(failed);

    const valid = { state: "valid", notAfter: "2027-03-01T00:00:00Z", lastError: null, updatedAt: "2026-12-01T10:05:00Z" };
    await t.redis.set(`ab:acme:status:${host}`, JSON.stringify(valid));
    t.txt.records[`_antibot-verify.${host}`] = [d.verification.recordValue];
    const v = await call(t.app, "POST", `/v1/domains/${d.id}/verify`, { cookie: s.cookie });
    checkResponse("/domains/{id}/verify", "post", v);
    expect(v.json().tls).toEqual(valid);

    // another org's domain list never exposes this status
    const other = await register(t.app);
    const ol = await call(t.app, "GET", "/v1/domains", { cookie: other.cookie });
    expect(ol.json().items).toHaveLength(0);

    // a garbled status record counts as "no status"
    await t.redis.set(`ab:acme:status:${host}`, "{not json");
    list = await call(t.app, "GET", "/v1/domains", { cookie: s.cookie });
    expect(list.json().items[0].tls).toBeNull();
    await t.redis.del(`ab:acme:status:${host}`);
  });
});
