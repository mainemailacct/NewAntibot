import { describe, expect, it, vi, afterEach } from "vitest";
import { readCid, startBeacon, BEACON_MAX_MS, COLLECT_PATH } from "../../src/beacon/collect.js";
import { readJson } from "../helpers/schema.js";
import { Ajv2020 } from "ajv/dist/2020.js";

afterEach(() => vi.useRealTimers());

function fakeEnv(search: string, attrs: Record<string, string> = {}, src = "https://edge.example:8443/__ab/b.js") {
  const win = new EventTarget() as unknown as Window & EventTarget;
  const doc = new EventTarget() as unknown as Document & { visibilityState: string };
  const sent: Array<{ url: string; body: string }> = [];
  Object.assign(win, {
    location: { search, href: "https://landing.example/p" + search },
    navigator: { sendBeacon: (url: string, body: string) => (sent.push({ url, body }), true) },
    fetch: () => Promise.reject(new Error("no")),
    PointerEvent: function () { /* present */ },
  });
  Object.assign(doc, { visibilityState: "visible" });
  const script = { src, getAttribute: (k: string) => attrs[k] ?? null } as unknown as HTMLScriptElement;
  let t = 0;
  return { win, doc, script, sent, setNow: (v: number) => (t = v), env: { win, doc, script, now: () => t } };
}

describe("beacon", () => {
  it("readCid accepts the cid alphabet only and honours the param", () => {
    expect(readCid("?ab_cid=abc.DEF-12_3~", "ab_cid")).toBe("abc.DEF-12_3~");
    expect(readCid("?x=1", "ab_cid")).toBeNull();
    expect(readCid("?ab_cid=a%20b", "ab_cid")).toBeNull();
    expect(readCid("?ab_cid=ab", "ab_cid")).toBeNull();
    expect(readCid("?c=zzz", "c")).toBe("zzz");
  });

  it("does nothing without a click id (no listeners, no timers)", () => {
    vi.useFakeTimers();
    const f = fakeEnv("?other=1");
    expect(startBeacon(f.env)).toBeNull();
    expect(vi.getTimerCount()).toBe(0);
    expect(f.sent).toEqual([]);
  });

  it("sends exactly one text/plain beacon to the script origin on pagehide", () => {
    vi.useFakeTimers();
    const f = fakeEnv("?ab_cid=cid1.mac");
    const b = startBeacon(f.env)!;
    f.setNow(4200);
    f.win.dispatchEvent(new Event("pagehide"));
    f.win.dispatchEvent(new Event("pagehide"));
    (f.doc as unknown as { visibilityState: string }).visibilityState = "hidden";
    f.doc.dispatchEvent(new Event("visibilitychange"));
    expect(b.sent()).toBe(true);
    expect(f.sent).toHaveLength(1);
    expect(f.sent[0]!.url).toBe("https://edge.example:8443" + COLLECT_PATH);
    const body = JSON.parse(f.sent[0]!.body) as { v: number; cid: string; l6: unknown; nav: { views: number; dwellMs: number; visible: boolean } };
    expect(body).toMatchObject({ v: 1, cid: "cid1.mac", nav: { views: 1, dwellMs: 4200, visible: true } });
    expect(body.l6).toBeTruthy();
    expect(f.sent[0]!.body.length).toBeLessThan(8 * 1024);
    expect(vi.getTimerCount()).toBe(0);
  });

  it("sends after 30 s without a page event, uses data-param, and the body validates against the contract schema", () => {
    vi.useFakeTimers();
    const f = fakeEnv("?cid=abc.def", { "data-param": "cid" });
    startBeacon(f.env);
    f.setNow(30000);
    vi.advanceTimersByTime(BEACON_MAX_MS);
    expect(f.sent).toHaveLength(1);
    const ajv = new Ajv2020({ allErrors: true, strict: false });
    ajv.addSchema(readJson("contracts/schemas/sensor-payload.schema.json") as object);
    const v = ajv.compile(readJson("contracts/schemas/beacon-payload.schema.json") as object);
    expect(v(JSON.parse(f.sent[0]!.body)), JSON.stringify(v.errors)).toBe(true);
  });

  it("does not add anything to the page or touch storage / cookies", () => {
    vi.useFakeTimers();
    const f = fakeEnv("?ab_cid=cid1.mac");
    const g = globalThis as unknown as Record<string, unknown>;
    const before = Object.keys(g).sort();
    startBeacon(f.env);
    expect(Object.keys(g).sort()).toEqual(before);
    expect((f.doc as unknown as Record<string, unknown>)["cookie"]).toBeUndefined();
  });
});
