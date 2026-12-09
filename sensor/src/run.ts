import type { SensorBootstrap } from "@antibot/contracts";
import { startBehavior } from "./behavior/index.js";
import { collect } from "./collect.js";
import { buildEnvelope, importEnvelopeKey, ticketId } from "./envelope.js";
import { applyVariant } from "./poly/index.js";
import { shapePayload } from "./shape.js";
import { allProbes } from "./probes/index.js";

/** Hard cap of the collection (T-027b: 350 ms; collection ends as soon as every essential probe settled, so fast devices never wait for it). */
export const DEADLINE_MS = 350;
/** Device-hash probes (canvas, webgl, fonts) may still start and finish up to this many ms after the start when they are not in by DEADLINE_MS (T-031). */
export const HASH_DEADLINE_MS = 520;
const COLLECT_PATH = "/__ab/s/collect";
const NOJS_PATH = "/__ab/s/nojs";

/** Sensor script build id taken from its own URL (/__ab/s/<buildId>.js); "" when unknown. */
export function buildIdFromDocument(): string {
  try {
    const cs = document.currentScript as HTMLScriptElement | null;
    const src = (cs && cs.src) || (document.querySelector('script[src*="/__ab/s/"]') as HTMLScriptElement | null)?.src || "";
    const m = /\/__ab\/s\/([0-9a-zA-Z_-]{1,64})(?:\.\d{1,4})?\.js/.exec(src);
    return m ? (m[1] as string) : "";
  } catch {
    return "";
  }
}

async function post(body: string): Promise<string | null> {
  const r = await fetch(COLLECT_PATH, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body,
    credentials: "same-origin",
    keepalive: true,
    cache: "no-store",
  });
  if (!r.ok) throw new Error("http " + r.status);
  const j = (await r.json()) as { u?: unknown };
  return typeof j.u === "string" && j.u ? j.u : null;
}

/** Navigate to the no-JS fallback with the error marker (architecture 15.4). */
export function fallback(ticket: string): void {
  location.replace(NOJS_PATH + "?t=" + encodeURIComponent(ticket) + "&e=1");
}

/** Full sensor flow: collect -> encrypt -> POST (retry once) -> follow `{u}`; on failure go to the nojs page. */
export async function runSensor(boot: SensorBootstrap, build: string): Promise<void> {
  let body: string;
  try {
    const bootMs = performance.now(); // ms since navigation start: page load + script fetch/parse
    const t0 = performance.now();
    const key = importEnvelopeKey(boot);
    let encMs = 0;
    void key.then(() => {
      encMs = performance.now() - t0;
    });
    const behavior = startBehavior();
    let tid: string | null = null;
    try {
      tid = ticketId(boot.t);
    } catch {
      /* no key proof without a readable ticket id */
    }
    const { payload } = await collect(allProbes, { deadlineMs: DEADLINE_MS, hashDeadlineMs: HASH_DEADLINE_MS, stun: boot.s, tid, build });
    payload.l6 = behavior.snapshot();
    behavior.stop();
    const k = await key;
    const t1 = performance.now();
    const shaped = shapePayload(payload);
    const r1 = (v: number): number => Math.round(v * 10) / 10;
    if (shaped.perf) Object.assign(shaped.perf, { boot: r1(bootMs), enc: r1(encMs), post: r1(performance.now() - t1) });
    body = JSON.stringify(await buildEnvelope(applyVariant(shaped, tid), boot, k ? { key: Promise.resolve(k) } : {}));
  } catch {
    fallback(boot.t);
    return;
  }
  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      const u = await post(body);
      if (u) {
        location.replace(u);
        return;
      }
    } catch {
      /* retry once */
    }
  }
  fallback(boot.t);
}
