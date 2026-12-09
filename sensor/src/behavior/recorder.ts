import type { Behavior } from "@antibot/contracts";

/**
 * Behaviour aggregation (architecture 16.2). The recorder is DOM-free: the listeners in `index.ts` translate DOM events into
 * `RawEvent`s (numbers and booleans only: never coordinates lists, key values or element text are retained) and feed them in.
 * All state is streaming statistics plus a few capped arrays, so memory is bounded however long it records.
 */

/** Normalised input event. Only the fields a given type needs are set. */
export interface RawEvent {
  type: string;
  isTrusted: boolean;
  /** DOMHighResTimeStamp (ms, same clock as performance.now()). */
  t: number;
  x?: number;
  y?: number;
  pointerType?: string;
  /** MouseEvent.detail (0 for keyboard / script generated clicks). */
  detail?: number;
  /** Mean length of getCoalescedEvents() (pointermove); undefined when unsupported. */
  coalesced?: number;
  /** Bounding box of the event target (click / pointerdown). */
  rect?: { left: number; top: number; width: number; height: number };
  /** wheel deltaY. */
  dy?: number;
  /** keydown: key identity reduced to a small int (never the key value) and flags. */
  kc?: number;
  repeat?: boolean;
  corr?: boolean;
  /** touch contact radius (px) and force. */
  radius?: number;
  force?: number;
  /** devicemotion acceleration magnitude. */
  mag?: number;
}

const MAX_TYPES = 16;
const MAX_LIST = 10;
const CAP = 100000;
const STROKE_GAP_MS = 120;
/** A mouse jump of at least this many px between two consecutive events (the pointer left / lost focus resets the reference). */
const TELEPORT_PX = 150;
const BINS = 12;
const PT_CAP = 160;

const r3 = (v: number): number => (Number.isFinite(v) ? Math.round(v * 1000) / 1000 : 0);
const clamp = (v: number, lo: number, hi: number): number => (v < lo ? lo : v > hi ? hi : v);

/** Welford streaming mean / variance. */
class Stat {
  n = 0;
  mean = 0;
  m2 = 0;
  add(v: number): void {
    this.n++;
    const d = v - this.mean;
    this.mean += d / this.n;
    this.m2 += d * (v - this.mean);
  }
  get variance(): number {
    return this.n > 1 ? this.m2 / (this.n - 1) : 0;
  }
  /** Coefficient of variation (stdev / mean), 0 below 3 samples or a ~0 mean. */
  get cv(): number {
    return this.n >= 3 && this.mean > 1e-9 ? Math.sqrt(this.variance) / this.mean : 0;
  }
}

/** Motion statistics over a sequence of (x, y, t) samples; strokes are separated by `breakStroke()`. */
class Motion {
  n = 0;
  pathLen = 0;
  speed = new Stat();
  accel = new Stat();
  /** Distances between consecutive samples (spatial, timing independent; architecture 18.4). */
  step = new Stat();
  /** Largest absolute turning angle between consecutive segments (rad). */
  turnMax = 0;
  jerkSum = 0;
  jerkN = 0;
  hist = new Array<number>(BINS).fill(0);
  histN = 0;
  overshoots = 0;
  strokes = 0;
  /** Sum of chord and of path over finished strokes with a meaningful length (path-weighted straightness). */
  chordSum = 0;
  strokePathSum = 0;
  durMs = 0;
  private px = 0;
  private py = 0;
  private pt = 0;
  private has = false;
  private pv = -1;
  private pa = -1;
  private ph = NaN;
  private sx = 0;
  private sy = 0;
  private sLen = 0;
  private sN = 0;
  private sT0 = 0;
  private pts: number[] = [];

  add(x: number, y: number, t: number): void {
    this.n++;
    if (!this.has) {
      this.startStroke(x, y, t);
      return;
    }
    const dx = x - this.px;
    const dy = y - this.py;
    const dt = t - this.pt;
    const d = Math.hypot(dx, dy);
    this.sLen += d;
    this.pathLen += d;
    this.sN++;
    if (d > 0) this.step.add(d);
    if (dt > 0.5 && d > 0) {
      const v = d / dt;
      this.speed.add(v);
      if (this.pv >= 0) {
        const a = Math.abs(v - this.pv) / dt;
        this.accel.add(a);
        if (this.pa >= 0) {
          this.jerkSum += Math.abs(a - this.pa);
          this.jerkN++;
        }
        this.pa = a;
      }
      this.pv = v;
    }
    if (d >= 1) {
      const h = Math.atan2(dy, dx);
      if (!Number.isNaN(this.ph)) {
        let dh = h - this.ph;
        if (dh > Math.PI) dh -= 2 * Math.PI;
        else if (dh < -Math.PI) dh += 2 * Math.PI;
        if (Math.abs(dh) > this.turnMax) this.turnMax = Math.abs(dh);
        // Turning angles beyond +-0.5 rad share the outer bins: the entropy measures micro-jitter vs perfectly interpolated lines.
        const bin = Math.min(BINS - 1, Math.floor((clamp(dh, -0.5, 0.5) + 0.5) * BINS));
        this.hist[bin] = (this.hist[bin] as number) + 1;
        this.histN++;
      }
      this.ph = h;
    }
    this.px = x;
    this.py = y;
    this.pt = t;
    this.pts.push(x, y);
    if (this.pts.length > PT_CAP * 2) this.pts.splice(0, PT_CAP);
  }

  private startStroke(x: number, y: number, t: number): void {
    this.has = true;
    this.px = this.sx = x;
    this.py = this.sy = y;
    this.pt = this.sT0 = t;
    this.sLen = 0;
    this.sN = 0;
    this.pv = this.pa = -1;
    this.ph = NaN;
    this.pts = [x, y];
  }

  /** End the current stroke (idle gap, pointer left, button state change). `target` = final position when it is an aim point. */
  breakStroke(aim: boolean): void {
    if (!this.has) return;
    if (aim && this.sN >= 4 && this.sLen >= 20) this.overshoots += this.countOvershoot();
    if (this.sN >= 3 && this.sLen >= 20) {
      this.chordSum += Math.hypot(this.px - this.sx, this.py - this.sy);
      this.strokePathSum += this.sLen;
      this.strokes++;
      this.durMs += this.pt - this.sT0;
    }
    this.has = false;
  }

  /** The pointer passed the end point and came back: distance to the end point falls, rises by a visible amount, falls again. */
  private countOvershoot(): number {
    const p = this.pts;
    const ex = this.px;
    const ey = this.py;
    const n = p.length / 2;
    let minD = Infinity;
    let maxAfter = 0;
    let pass = false;
    for (let i = 0; i < n - 1; i++) {
      const d = Math.hypot((p[i * 2] as number) - ex, (p[i * 2 + 1] as number) - ey);
      if (d < minD) {
        minD = d;
        maxAfter = d;
      } else if (d > maxAfter) {
        maxAfter = d;
      }
      if (!pass && minD < 40 && maxAfter - minD > Math.max(4, minD * 0.3) && d > minD) pass = true;
    }
    return pass ? 1 : 0;
  }

  /** Path-weighted straightness over finished strokes plus the one in progress. */
  get straightness(): number {
    let cs = this.chordSum;
    let ps = this.strokePathSum;
    if (this.has && this.sN >= 3 && this.sLen >= 20) {
      cs += Math.hypot(this.px - this.sx, this.py - this.sy);
      ps += this.sLen;
    }
    return ps > 0 ? clamp(cs / ps, 0, 1) : 0;
  }
  /** Duration of finished strokes plus the one in progress. */
  get liveDurMs(): number {
    return this.durMs + (this.has && this.sN >= 3 && this.sLen >= 20 ? this.pt - this.sT0 : 0);
  }
  get entropy(): number {
    if (this.histN < 3) return 0;
    let e = 0;
    for (const c of this.hist) {
      if (c > 0) {
        const p = c / this.histN;
        e -= p * Math.log2(p);
      }
    }
    return e;
  }
  /** Mean |delta acceleration| relative to the mean acceleration (dimensionless). */
  get jerk(): number {
    return this.jerkN > 0 && this.accel.mean > 1e-9 ? this.jerkSum / this.jerkN / this.accel.mean : 0;
  }
}

export interface RecorderOptions {
  /** Clock for `durMs` (default performance.now). */
  now?: () => number;
  /** Stop recording after this many ms (0 = unlimited). */
  maxMs?: number;
}

export interface Recorder {
  /** Feed one normalised event. Cheap; never throws. */
  feed(e: RawEvent): void;
  /** The pointer left the page / window lost focus: the next position is not a teleport. */
  reset(): void;
  /** Aggregates as the `l6` payload object. */
  snapshot(): Behavior;
  stop(): void;
}

const POINTER_MOVE = new Set(["pointermove", "mousemove"]);
const POINTER_DOWN = new Set(["pointerdown", "mousedown"]);
const POINTER_UP = new Set(["pointerup", "mouseup"]);

/** Create the streaming recorder. */
export function createRecorder(opts: RecorderOptions = {}): Recorder {
  const clock = opts.now ?? ((): number => (typeof performance !== "undefined" ? performance.now() : Date.now()));
  const t0 = clock();
  const maxMs = opts.maxMs ?? 0;
  let stopped = false;

  let n = 0;
  let trusted = 0;
  let untrusted = 0;
  const types: string[] = [];
  let firstType = "";
  let violations = 0;
  let seenKeyDown = false;
  let down = 0; // pointer buttons currently pressed (by down/up pairs)
  let pendingUp = false;

  const ptr = new Motion();
  const drag = new Motion();
  let dragN = 0;
  let dragActive = false;
  let lastX = 0;
  let lastY = 0;
  let haveLast = false;
  let lastMoveT = -1;
  let teleports = 0;
  let idleMs = 0;
  let coalSum = 0;
  let coalN = 0;
  let moveN = 0;

  let clicks = 0;
  const centerDist: number[] = [];
  const dwell: number[] = [];
  let downT = 0;

  let keyN = 0;
  const keyDwell = new Stat();
  const keyFlight = new Stat();
  let corrections = 0;
  const keyDownAt = new Map<number, number>();
  let lastKeyDownT = -1;
  let keysDown = 0;

  let scrollN = 0;
  const wheelDelta = new Stat();
  let wheelRun = 0;
  let wheelPrev = -1;
  let wheelPrevT = -1;
  let inertial = false;
  let wheelDiffer = false;

  let motionN = 0;
  const motionNoise = new Stat();

  let touchN = 0;
  const touchRadius = new Stat();
  const touchForce = new Stat();

  const noteType = (t: string): void => {
    if (types.length < MAX_TYPES && types.indexOf(t) < 0) types.push(t.slice(0, 24));
  };

  const breakAim = (aim: boolean): void => {
    ptr.breakStroke(aim);
  };

  const feed = (e: RawEvent): void => {
    if (stopped) return;
    if (maxMs > 0 && clock() - t0 > maxMs) {
      stopped = true;
      return;
    }
    if (n < CAP) n++;
    noteType(e.type);
    if (!e.isTrusted) {
      if (untrusted < CAP) untrusted++;
      return; // scripted events are counted, never aggregated (they would let a script fake human statistics)
    }
    if (trusted < CAP) trusted++;
    if (!firstType && e.type !== "scroll" && e.type !== "devicemotion") firstType = e.type.slice(0, 24); // ambient events are not "the first input"
    const t = e.t;
    const type = e.type;

    if (POINTER_MOVE.has(type)) {
      const x = e.x ?? 0;
      const y = e.y ?? 0;
      moveN++;
      if (e.coalesced !== undefined && e.coalesced >= 0) {
        coalSum += e.coalesced;
        coalN++;
      }
      if (haveLast && e.pointerType !== "touch") {
        const d = Math.hypot(x - lastX, y - lastY);
        if (d >= TELEPORT_PX) teleports++;
      }
      if (lastMoveT >= 0 && t - lastMoveT >= 100) idleMs += t - lastMoveT;
      if (lastMoveT >= 0 && t - lastMoveT > STROKE_GAP_MS) breakAim(false);
      ptr.add(x, y, t);
      if (dragActive) drag.add(x, y, t);
      if (e.pointerType === "touch") onTouchSample(e);
      lastX = x;
      lastY = y;
      lastMoveT = t;
      haveLast = true;
    } else if (POINTER_DOWN.has(type)) {
      const x = e.x ?? 0;
      const y = e.y ?? 0;
      if (down > 0) violations++; // second press without a release
      down++;
      pendingUp = false;
      downT = t;
      if (haveLast && e.pointerType !== "touch") {
        const d = Math.hypot(x - lastX, y - lastY);
        if (d >= TELEPORT_PX) teleports++;
      }
      // The aim stroke ends at the press; it is also where the drag starts.
      ptr.add(x, y, t);
      breakAim(true);
      lastX = x;
      lastY = y;
      lastMoveT = t;
      haveLast = true;
      if (dragActive) drag.breakStroke(false);
      dragActive = true;
      drag.add(x, y, t);
      if (e.pointerType === "touch") onTouchSample(e);
    } else if (POINTER_UP.has(type)) {
      if (down === 0 && n > 1 && firstType !== type) violations++;
      if (down > 0) down--;
      pendingUp = true;
      if (downT > 0 && dwell.length < MAX_LIST) dwell.push(r3(clamp(t - downT, 0, 600000)));
      if (dragActive) {
        dragActive = false;
        drag.breakStroke(true);
        if (drag.n >= 4 && drag.pathLen >= 20) dragN++;
      }
      if (e.x !== undefined) {
        lastX = e.x;
        lastY = e.y ?? 0;
      }
    } else if (type === "click") {
      clicks++;
      const keyboardOrScript = (e.detail ?? 0) === 0 && !(e.x && e.x > 0) && !(e.y && e.y > 0);
      if (!keyboardOrScript) {
        if (!pendingUp && firstType !== "click") violations++; // a click needs a release before it
        if (e.rect && e.x !== undefined && e.y !== undefined && centerDist.length < MAX_LIST) {
          const r = e.rect;
          const half = Math.hypot(r.width, r.height) / 2;
          if (half > 0) centerDist.push(r3(clamp(Math.hypot(e.x - (r.left + r.width / 2), e.y - (r.top + r.height / 2)) / half, 0, 10)));
        }
      }
      pendingUp = false;
    } else if (type === "keydown") {
      seenKeyDown = true;
      if (e.repeat) {
        if (e.corr) corrections++;
      } else {
        keyN++;
        keysDown++;
        if (e.corr) corrections++;
        if (lastKeyDownT >= 0 && t - lastKeyDownT < 2000) keyFlight.add(t - lastKeyDownT);
        lastKeyDownT = t;
        if (e.kc !== undefined && keyDownAt.size < 16) keyDownAt.set(e.kc, t);
      }
    } else if (type === "keyup") {
      if (!seenKeyDown) {
        /* released on this page after being pressed on the previous one: not a violation */
      } else if (keysDown === 0) violations++;
      else keysDown--;
      if (e.kc !== undefined) {
        const s = keyDownAt.get(e.kc);
        if (s !== undefined) {
          keyDwell.add(t - s);
          keyDownAt.delete(e.kc);
        }
      }
    } else if (type === "wheel") {
      const a = Math.abs(e.dy ?? 0);
      wheelDelta.add(a);
      if (wheelPrev >= 0) {
        if (a !== wheelPrev) wheelDiffer = true;
        if (t - wheelPrevT <= 60 && a <= wheelPrev) {
          wheelRun++;
          if (wheelRun >= 4 && wheelDiffer) inertial = true;
        } else wheelRun = 0;
      }
      wheelPrev = a;
      wheelPrevT = t;
    } else if (type === "scroll") {
      if (scrollN < CAP) scrollN++;
    } else if (type === "devicemotion") {
      if (e.mag !== undefined) {
        motionN++;
        motionNoise.add(e.mag);
      }
    } else if (type === "touchstart" || type === "touchmove") {
      onTouchSample(e);
    }
  };

  function onTouchSample(e: RawEvent): void {
    if (e.radius !== undefined || e.force !== undefined) {
      touchN++;
      if (e.radius !== undefined) touchRadius.add(e.radius);
      if (e.force !== undefined) touchForce.add(e.force);
    }
  }

  const snapshot = (): Behavior => {
    // The generated schema type models maxItems as bounded tuples; the arrays here are capped at the same sizes.
    const now = clock();
    const pStraight = ptr.straightness;
    const dragStraight = drag.straightness;
    return {
      durMs: r3(clamp(now - t0, 0, 600000)),
      events: { n, trusted, untrusted, types: types.slice() },
      seq: { ok: violations === 0, firstType, violations: Math.min(violations, CAP) },
      pointer: {
        n: Math.min(moveN, CAP),
        pathLen: r3(clamp(ptr.pathLen, 0, 1e7)),
        straightness: r3(pStraight),
        speedCv: r3(clamp(ptr.speed.cv, 0, 1000)),
        accelCv: r3(clamp(ptr.accel.cv, 0, 1000)),
        jerk: r3(clamp(ptr.jerk, 0, 1e7)),
        curvatureEntropy: r3(clamp(ptr.entropy, 0, 100)),
        overshoots: Math.min(ptr.overshoots, 10000),
        teleports: Math.min(teleports, 10000),
        idleMs: r3(clamp(idleMs, 0, 600000)),
        coalesced: r3(coalN ? clamp(coalSum / coalN, 0, 1000) : 0),
        // 18.4: optional, only with enough steps to be meaningful (the server treats absent as unknown)
        ...(ptr.step.n >= 3 ? { stepCv: r3(clamp(ptr.step.cv, 0, 1000)), turnMax: r3(clamp(ptr.turnMax, 0, Math.PI)) } : {}),
      },
      clicks: { n: Math.min(clicks, 10000), centerDist: centerDist.slice(), dwellMs: dwell.slice() },
      keys: { n: Math.min(keyN, CAP), dwellCv: r3(clamp(keyDwell.cv, 0, 1000)), flightCv: r3(clamp(keyFlight.cv, 0, 1000)), corrections: Math.min(corrections, CAP) },
      scroll: { n: scrollN, deltaCv: r3(clamp(wheelDelta.cv, 0, 1000)), inertial },
      motion: { available: motionN > 0, samples: Math.min(motionN, CAP), noise: r3(clamp(Math.sqrt(motionNoise.variance), 0, 1e7)) },
      touch: { n: Math.min(touchN, CAP), radiusVar: r3(clamp(touchRadius.variance, 0, 1e7)), forceVar: r3(clamp(touchForce.variance, 0, 1e7)) },
      drag: {
        n: Math.min(dragN, CAP),
        pathLen: r3(clamp(drag.pathLen, 0, 1e7)),
        straightness: r3(dragStraight),
        speedCv: r3(clamp(drag.speed.cv, 0, 1000)),
        overshoots: Math.min(drag.overshoots, 10000),
        durMs: r3(clamp(drag.liveDurMs, 0, 600000)),
      },
    } as unknown as Behavior;
  };

  return {
    feed(e) {
      try {
        feed(e);
      } catch {
        /* never throw into the page */
      }
    },
    reset() {
      haveLast = false;
      lastMoveT = -1;
      breakAim(false);
    },
    snapshot,
    stop() {
      stopped = true;
    },
  };
}
