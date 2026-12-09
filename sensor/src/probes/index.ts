import type { Probe } from "../types.js";
import { KEY_BUDGET_MS, startDeviceKey } from "../key.js";
import { l3Probes } from "./l3.js";
import { l4Probes } from "./l4.js";
import { l5Probes } from "./l5.js";

/**
 * Device key (architecture 16.3): scheduled like a probe so it can be gated. It is `early` (the IndexedDB / WebCrypto chain starts
 * before everything else and overlaps with the critical probes) and a `gate`: when the list reaches it, the collection waits for it at
 * most KEY_BUDGET_MS (typically 5-35 ms on a warm profile) before the heavy synchronous probes start, because the chain needs
 * main-thread turns that canvas / fonts / WebGL would otherwise starve until after the budget. A chain that finishes later still
 * records if the collection is open. Absent (no IndexedDB, private mode, too slow) = neutral.
 */
const keyProbe: Probe = {
  name: "key",
  early: true,
  gate: true,
  optional: true,
  gateMs: KEY_BUDGET_MS,
  timeout: 300,
  async run(ctx) {
    if (!ctx.tid) return;
    const proof = await startDeviceKey(ctx.tid);
    if (proof) ctx.set("key", proof);
  },
};

const by = new Map<string, Probe>();
for (const p of [...l3Probes, ...l4Probes, ...l5Probes, keyProbe]) by.set(p.name, p);
const pick = (names: string[]): Probe[] => names.map((n) => by.get(n) as Probe);

/**
 * Start order (T-031, critical-path schedule). Everything is measured by `perf.probes`; see README "Critical path".
 *  1. The verdict-critical L3 probes (`critical`: webdriver, autoGlobals, cdp, nativeTamper), back to back before any yield.
 *  2. Asynchronous kick-offs that only wait on other processes (rtt, webgpu, headless, wasm): near-free on the main thread, they
 *     overlap with everything below. The device key (`early`) also starts here.
 *  3. The cheap synchronous probes (screen, mq, l5basic, tz = first Intl call loads ICU, and the L3 iframe consistency probe, about
 *     10 ms: their verdicts must not depend on how long the hash components overrun), then the key `gate` (<= 50 ms: the IndexedDB
 *     chain has had the cheap probes' time to progress).
 *  4. The device-hash components (`hash`: webgl, canvas, fonts): the only heavy probes that decide history completeness. They are
 *     allowed past the base deadline (see `HASH_DEADLINE_MS`). The first text layout in a renderer (cold font stack) is paid by the
 *     first of canvas/fonts, so nothing else sits in front of them.
 *  5. The optional rest (hw, audio) and finally webrtc (`late`: its constructor can stall a cold main thread for seconds, so it
 *     starts only after every other probe and only with 100 ms of budget left).
 */
export const allProbes: Probe[] = pick([
  "webdriver", "autoGlobals", "cdp", "nativeTamper",
  "rtt", "webgpu", "headless", "wasm",
  "screen", "mq", "l5basic", "tz", "iframe",
  "key",
  "webgl", "canvas", "fonts",
  "hw", "audio",
  "webrtc",
]);
