import type { SensorPayload } from "@antibot/contracts";

export type { SensorPayload };

/** Collection context handed to every probe. */
export interface Ctx {
  /** Record a value at a dotted payload path ("l3.webdriver"). Later calls replace earlier ones; ignored after the deadline. */
  set(path: string, value: unknown): void;
  /** Record a probe error code ("webgpu:timeout"). */
  err(code: string): void;
  /** STUN url from the bootstrap block, or null. */
  stun: string | null;
  /** Ticket id (`tid`) of the sensor ticket, or null (tests). Used by the device-key signature. */
  tid: string | null;
  /** Milliseconds left until the global deadline. */
  remaining(): number;
  /** Yield to the event loop if more than ~30 ms passed since the last yield (keeps timers and I/O responsive). */
  maybeYield(): Promise<void>;
}

/** A probe is isolated: sync throws and async rejections become `name:error`. */
export interface Probe {
  name: string;
  /** Per-probe timeout in ms (default 120). */
  timeout?: number;
  /** Do not start this (synchronous, uninterruptible) probe when less than this many ms remain. */
  minBudget?: number;
  /** Nice-to-have: collection ends once every other probe settled, after at most a short grace period for these. */
  optional?: boolean;
  /** Verdict-critical, microsecond-cost synchronous probe: started first, back to back, before any yield, so a stalled main thread can never cost the L3 verdict (T-027c). */
  critical?: boolean;
  /** Device-hash component (canvas, webgl, fonts): may start and finish after the base deadline, up to `hashDeadlineMs` (T-031). */
  hash?: boolean;
  /** The collection waits for this probe (up to its timeout) before starting the next ones: used by the device key, whose IndexedDB chain would otherwise starve behind synchronous probes. */
  gate?: boolean;
  /** Maximum ms the collection waits at a `gate` probe (default: its timeout). */
  gateMs?: number;
  /** Started before everything else (even the critical probes); a `gate` probe is then only awaited at its list position. For work that is mostly waiting on I/O. */
  early?: boolean;
  /** Layer-3 (automation) verdict probe: a `late` probe waits until every `critical` and `l3` probe has settled (item 17 of the M3 fix list). */
  l3?: boolean;
  /** Start only after every other probe was started and the critical + L3 probes have resolved (WebRTC: a cold `RTCPeerConnection` can stall the main thread for seconds). */
  late?: boolean;
  run(ctx: Ctx): void | Promise<void>;
}
