import { describe, expect, it } from "vitest";
import { SseClient, trimEvent } from "../src/modules/stream/hub.js";

describe("trimEvent", () => {
  it("keeps only the public subset and the org", () => {
    const raw = new TextEncoder().encode(JSON.stringify({ org_id: "o", event_id: "e", action: "ALLOW", features: { a: 1 }, h2_fp: "x", signals: [] }));
    const t = trimEvent(raw);
    expect(t?.orgId).toBe("o");
    expect(JSON.parse(t?.json ?? "{}")).toEqual({ event_id: "e", action: "ALLOW", signals: [] });
  });
  it("forwards the two-phase fields; a sensor-phase event shares its request_id", () => {
    const enc = (e: object) => new TextEncoder().encode(JSON.stringify({ org_id: "o", ...e }));
    const a = JSON.parse(trimEvent(enc({ request_id: "r1", phase: "request", outcome: "sensor" }))?.json ?? "{}");
    const b = JSON.parse(trimEvent(enc({ request_id: "r1", phase: "sensor", device_hash: "d", sensor_ms: 9, sensor_build: "b", ja3_hash: "x" }))?.json ?? "{}");
    expect(a).toEqual({ request_id: "r1", phase: "request", outcome: "sensor" });
    expect(b).toEqual({ request_id: "r1", phase: "sensor", device_hash: "d", sensor_ms: 9, sensor_build: "b" });
  });
  it("ignores garbage and org-less events", () => {
    expect(trimEvent(new TextEncoder().encode("nope"))).toBeUndefined();
    expect(trimEvent(new TextEncoder().encode("{}"))).toBeUndefined();
    expect(trimEvent(new TextEncoder().encode("1"))).toBeUndefined();
  });
});

describe("SseClient", () => {
  it("drops the oldest frames when blocked and the buffer is full", () => {
    const written: string[] = [];
    let drain: (() => void) | undefined;
    const out = {
      write: (c: string) => {
        written.push(c);
        return false; // always backpressured
      },
      once: (_e: "drain", cb: () => void) => {
        drain = cb;
      },
    };
    const c = new SseClient("o", out, 3);
    c.push("1"); // written, now blocked
    for (const f of ["2", "3", "4", "5", "6"]) c.push(f);
    expect(c.dropped).toBe(2); // 2 and 3 dropped, 4 5 6 buffered
    drain?.();
    expect(written.slice(0, 2)).toEqual(["1", "4"]);
  });
});
