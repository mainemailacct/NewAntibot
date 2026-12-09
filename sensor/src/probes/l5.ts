import type { Probe } from "../types.js";

const PING_PATH = "/__ab/s/ping";

/**
 * Network-level time of the latest fetch of `url`: responseStart - requestStart from Resource Timing
 * (immune to main-thread jank from other probes), falling back to the wall-clock delta.
 */
function netTime(url: string, wall: number): number {
  try {
    const es = performance.getEntriesByName(url, "resource") as PerformanceResourceTiming[];
    const e = es[es.length - 1];
    if (e && e.responseStart > 0 && e.requestStart > 0 && e.responseStart >= e.requestStart) {
      const d = e.responseStart - e.requestStart;
      if (d > 0) return d;
    }
  } catch {
    /* fall through */
  }
  return wall;
}

export const l5Probes: Probe[] = [
  {
    name: "l5basic",
    run(ctx) {
      const l5: Record<string, unknown> = {
        tzOffset: new Date().getTimezoneOffset(),
        lang: navigator.language,
        langs: navigator.languages ? Array.prototype.slice.call(navigator.languages) : undefined,
        ua: navigator.userAgent,
      };
      for (const k of Object.keys(l5)) ctx.set("l5." + k, l5[k]);
      // Low-entropy UA client hints only (brands, mobile, platform); no getHighEntropyValues.
      const ud = (navigator as unknown as { userAgentData?: { brands?: Array<{ brand: string; version: string }>; mobile?: boolean; platform?: string } }).userAgentData;
      if (ud) {
        ctx.set("l5.uaData", {
          brands: (ud.brands || []).map((b) => ({ brand: b.brand, version: b.version })),
          mobile: ud.mobile,
          platform: ud.platform,
        });
      }
    },
  },
  {
    // Split from l5basic: the first Intl call loads ICU data (about 30 ms cold), so it runs after the device-hash probes.
    name: "tz",
    run(ctx) {
      let tz = "";
      try {
        tz = Intl.DateTimeFormat().resolvedOptions().timeZone || "";
      } catch {
        ctx.err("tz:error");
      }
      if (tz) ctx.set("l5.tz", tz);
    },
  },
  {
    name: "rtt",
    optional: true,
    timeout: 200,
    async run(ctx) {
      const rtt: number[] = [];
      for (let i = 0; i < 3; i++) {
        const t0 = performance.now();
        const r = await fetch(PING_PATH, { cache: "no-store", credentials: "same-origin" });
        if (!r.ok && r.status !== 204) throw new Error("ping");
        rtt.push(Math.round(netTime(r.url, performance.now() - t0) * 10) / 10);
        ctx.set("l5.rtt", rtt.slice());
      }
    },
  },
];
