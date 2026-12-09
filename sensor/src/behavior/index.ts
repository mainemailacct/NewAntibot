import type { Behavior } from "@antibot/contracts";
import { createRecorder, type RawEvent, type Recorder } from "./recorder.js";

export { createRecorder } from "./recorder.js";
export type { RawEvent, Recorder } from "./recorder.js";

export interface BehaviorOptions {
  /** Stop recording after this many ms (the beacon uses 30000). Default: until `stop()`. */
  maxMs?: number;
  /** Listener target for DOM events (default: `document`). */
  target?: Document;
  /** Window for blur / devicemotion (default: `window`). */
  win?: Window;
  now?: () => number;
}

export interface BehaviorHandle {
  /** Aggregates so far, as the `l6` payload object. Callable any number of times. */
  snapshot(): Behavior;
  /** Detach every listener. Idempotent. */
  stop(): void;
}

const keyCode = (code: string): number => {
  let h = 17;
  for (let i = 0; i < code.length; i++) h = (Math.imul(h, 31) + code.charCodeAt(i)) & 0xffff;
  return h;
};

/**
 * Start passive behaviour capture (architecture 16.2): capture-phase, passive listeners that reduce every event to numbers at once.
 * Reusable by the sensor, the challenge pages and the landing beacon. Never throws; without a DOM it returns an empty recorder.
 */
export function startBehavior(opts: BehaviorOptions = {}): BehaviorHandle {
  const rec: Recorder = createRecorder({ ...(opts.now ? { now: opts.now } : {}), ...(opts.maxMs ? { maxMs: opts.maxMs } : {}) });
  const doc = opts.target ?? (typeof document !== "undefined" ? document : undefined);
  const win = opts.win ?? (typeof window !== "undefined" ? window : undefined);
  if (!doc || !win) return { snapshot: () => rec.snapshot(), stop: () => rec.stop() };
  const hasPointer = typeof (win as unknown as { PointerEvent?: unknown }).PointerEvent !== "undefined";
  const remove: Array<() => void> = [];
  const opt = { capture: true, passive: true } as const;
  const on = (t: EventTarget, type: string, fn: (ev: Event) => void): void => {
    try {
      t.addEventListener(type, fn, opt);
      remove.push(() => t.removeEventListener(type, fn, opt));
    } catch {
      /* unsupported event type */
    }
  };
  const base = (ev: Event): RawEvent => ({ type: ev.type, isTrusted: ev.isTrusted === true, t: ev.timeStamp });
  const rectOf = (ev: Event): RawEvent["rect"] => {
    const el = ev.target as Element | null;
    if (el && typeof el.getBoundingClientRect === "function") {
      const r = el.getBoundingClientRect();
      return { left: r.left, top: r.top, width: r.width, height: r.height };
    }
    return undefined;
  };
  let coalLeft = 256; // getCoalescedEvents allocates: sample only the first moves

  const pointer = (ev: Event): void => {
    const p = ev as PointerEvent;
    const e = base(ev);
    e.x = p.clientX;
    e.y = p.clientY;
    e.pointerType = p.pointerType || "mouse";
    if (e.pointerType === "touch") {
      e.radius = Math.max(p.width, p.height) / 2;
      e.force = p.pressure;
    }
    if (ev.type === "pointermove" && coalLeft > 0 && typeof p.getCoalescedEvents === "function") {
      coalLeft--;
      e.coalesced = p.getCoalescedEvents().length;
    }
    if (ev.type === "pointerdown") {
      const r = rectOf(ev);
      if (r) e.rect = r;
    }
    rec.feed(e);
  };
  const mouse = (ev: Event): void => {
    const m = ev as MouseEvent;
    const e = base(ev);
    e.x = m.clientX;
    e.y = m.clientY;
    e.pointerType = "mouse";
    e.detail = m.detail;
    if (ev.type === "click") {
      const r = rectOf(ev);
      if (r) e.rect = r;
    }
    rec.feed(e);
  };
  const touch = (ev: Event): void => {
    const t = (ev as TouchEvent).touches?.[0] ?? (ev as TouchEvent).changedTouches?.[0];
    if (!t) return;
    const e = base(ev);
    e.x = t.clientX;
    e.y = t.clientY;
    e.pointerType = "touch";
    e.radius = Math.max(t.radiusX || 0, t.radiusY || 0);
    e.force = t.force;
    // Touch events only feed contact statistics; positions come from pointer events (absent: pointerType stays touch, no teleports).
    rec.feed(e);
  };
  const key = (ev: Event): void => {
    const k = ev as KeyboardEvent;
    const e = base(ev);
    e.kc = keyCode(k.code || "");
    e.repeat = k.repeat;
    // The key value is read only to count corrections; it is never stored.
    e.corr = ev.type === "keydown" && (k.key === "Backspace" || k.key === "Delete");
    rec.feed(e);
  };
  const wheel = (ev: Event): void => {
    const e = base(ev);
    e.dy = (ev as WheelEvent).deltaY;
    rec.feed(e);
  };
  const plain = (ev: Event): void => rec.feed(base(ev));
  const motion = (ev: Event): void => {
    const a = (ev as DeviceMotionEvent).accelerationIncludingGravity;
    if (!a || a.x == null || a.y == null || a.z == null) return;
    const e = base(ev);
    e.mag = Math.sqrt(a.x * a.x + a.y * a.y + a.z * a.z);
    rec.feed(e);
  };

  if (hasPointer) {
    for (const t of ["pointermove", "pointerdown", "pointerup"]) on(doc, t, pointer);
    // Trusted mouse / touch events duplicate the pointer events; scripted ones (dispatchEvent) are counted as untrusted evidence.
    const scripted = (fn: (ev: Event) => void) => (ev: Event): void => {
      if (!ev.isTrusted) fn(ev);
    };
    for (const t of ["mousemove", "mousedown", "mouseup"]) on(doc, t, scripted(mouse));
    for (const t of ["touchstart", "touchmove"]) on(doc, t, scripted(touch));
  } else {
    for (const t of ["mousemove", "mousedown", "mouseup"]) on(doc, t, mouse);
    for (const t of ["touchstart", "touchmove"]) on(doc, t, touch);
  }
  on(doc, "click", mouse);
  on(doc, "keydown", key);
  on(doc, "keyup", key);
  on(doc, "wheel", wheel);
  on(doc, "scroll", plain);
  on(win, "devicemotion", motion);
  on(win, "blur", () => rec.reset());
  on(doc, "visibilitychange", () => rec.reset());
  on(doc, "pointerout", (ev) => {
    if ((ev as PointerEvent).relatedTarget === null) rec.reset();
  });
  on(doc, "mouseleave", () => rec.reset());

  return {
    snapshot: () => rec.snapshot(),
    stop() {
      rec.stop();
      for (const r of remove.splice(0)) r();
    },
  };
}
