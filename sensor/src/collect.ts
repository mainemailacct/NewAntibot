import type { Ctx, Probe, SensorPayload } from "./types.js";
import { sleep, withTimeout, yieldNow } from "./util.js";

export interface CollectOptions {
  /** Hard cap for everything except `hash` probes. */
  deadlineMs?: number;
  /**
   * Hard cap for `hash` probes (device-hash components, T-031): they may still be started and finished after `deadlineMs` (and
   * extend the collection) up to this many ms after the start. Default = `deadlineMs` (no extension).
   */
  hashDeadlineMs?: number;
  stun?: string | null;
  /** Ticket id for probes that sign it. */
  tid?: string | null;
  build?: string;
  now?: () => number;
}

export interface CollectResult {
  payload: SensorPayload;
  /** Names of probes that finished within the deadline. */
  done: string[];
}

const MAX_ERR = 32;
/** Max extra wait for optional probes after all essential probes settled. */
const GRACE_MS = 40;
const DEFAULT_PROBE_TIMEOUT = 120;

/** Set a value at a dotted path, creating objects on the way. Refuses prototype-ish keys. */
export function setPath(root: Record<string, unknown>, path: string, value: unknown): void {
  const parts = path.split(".");
  let cur = root;
  for (let i = 0; i < parts.length - 1; i++) {
    const k = parts[i] as string;
    if (k === "__proto__" || k === "constructor" || k === "prototype") return;
    const next = cur[k];
    if (typeof next === "object" && next !== null && !Array.isArray(next)) {
      cur = next as Record<string, unknown>;
    } else {
      const o: Record<string, unknown> = {};
      cur[k] = o;
      cur = o;
    }
  }
  const last = parts[parts.length - 1] as string;
  if (last === "__proto__" || last === "constructor" || last === "prototype") return;
  cur[last] = value;
}

/**
 * Run all probes concurrently, each isolated by try/catch and a per-probe timeout, under one hard
 * deadline. Whatever has been recorded when the deadline hits is returned; unfinished probes are
 * omitted and reported in `err` as `name:timeout`. Never throws.
 */
export async function collect(probes: Probe[], opts: CollectOptions = {}): Promise<CollectResult> {
  const now = opts.now ?? (() => performance.now());
  const start = now();
  const deadline = opts.deadlineMs ?? 250;
  const hashDeadline = Math.max(deadline, opts.hashDeadlineMs ?? deadline);
  const out: Record<string, unknown> = {};
  const errs: string[] = [];
  const done: string[] = [];
  const perf: Record<string, number> = {};
  let closed = false;
  // After the base deadline only `hash` probes may still record (they are allowed to extend the collection up to hashDeadline).
  let softClosed = false;
  let lastYield = start;
  const addErr = (code: string): void => {
    if (errs.length < MAX_ERR && errs.indexOf(code) < 0) errs.push(code.slice(0, 64));
  };
  const open = (p: Probe): boolean => !closed && (!softClosed || p.hash === true);
  const ctxFor = (p: Probe): Ctx => {
    const lim = p.hash ? hashDeadline : deadline;
    return {
      set(path, value) {
        if (open(p) && value !== undefined) setPath(out, path, value);
      },
      err(code) {
        if (open(p)) addErr(code);
      },
      stun: opts.stun ?? null,
      tid: opts.tid ?? null,
      remaining: () => Math.max(0, lim - (now() - start)),
      async maybeYield() {
        if (now() - lastYield < 30) return;
        await yieldNow();
        lastYield = now();
      },
    };
  };
  const baseCtx = ctxFor({ name: "", run: () => undefined });

  const started = new Set<string>();
  const running: Array<Promise<void>> = [];
  const optionalRunning: Array<Promise<void>> = [];
  const hashRunning: Array<Promise<void>> = [];
  const start1 = (p: Probe): Promise<void> => {
    started.add(p.name);
    const t0 = now();
    const ctx = ctxFor(p);
    const settle = (): void => {
      if (open(p)) perf[p.name] = Math.round((now() - t0) * 10) / 10;
    };
    const lim = p.hash ? hashDeadline : deadline;
    const task = (async () => {
      try {
        const r = p.run(ctx);
        if (r && typeof (r as Promise<void>).then === "function") {
          await withTimeout(r as Promise<void>, Math.min(p.timeout ?? DEFAULT_PROBE_TIMEOUT, lim));
        }
        settle();
        if (open(p)) done.push(p.name);
      } catch (e) {
        settle();
        const timeout = e instanceof Error && e.message === "timeout";
        ctx.err(`${p.name}:${timeout ? "timeout" : "error"}`);
      }
    })();
    (p.hash ? hashRunning : p.optional ? optionalRunning : running).push(task);
    return task;
  };
  const canStart = (p: Probe): boolean => {
    if (closed) return false;
    if (softClosed && !p.hash) return false;
    return baseRemaining(p) > Math.max(0, p.minBudget ?? 0);
  };
  const baseRemaining = (p: Probe): number => (p.hash ? hashDeadline : deadline) - (now() - start);
  // Order: critical probes first (back to back, no yield), then the others in list order with a yield in between so the deadline
  // timer can fire; `late` probes (WebRTC: its constructor can stall a cold main thread for seconds) only after every other probe
  // has been started. Once a deadline has passed, probes that are not allowed any more are not started at all (a synchronous
  // probe cannot be interrupted once running).
  let startedAll!: () => void;
  const allHashStarted = new Promise<void>((r) => (startedAll = r));
  const deadlineTimer = sleep(deadline);
  const earlyTasks = new Map<string, Promise<void>>();
  const starter = (async () => {
    for (const p of probes) if (p.early) earlyTasks.set(p.name, start1(p));
    const verdictTasks: Array<Promise<void>> = [];
    for (const p of probes) if (p.critical) verdictTasks.push(start1(p));
    for (const late of [false, true]) {
      if (late) {
        // Item 17: the STUN / WebRTC probe (a cold RTCPeerConnection can stall the page for seconds) starts only after the critical
        // and L3 probes have resolved, so it can never delay an automation verdict. The adaptive rule (budget left) stays in the probe.
        await Promise.all(verdictTasks);
      }
      for (const p of probes) {
        if (p.critical || (p.late === true) !== late) continue;
        const pre = earlyTasks.get(p.name);
        if (!pre && !canStart(p)) continue;
        const task = pre ?? start1(p);
        if (p.l3) verdictTasks.push(task);
        if (p.gate) await Promise.race([task, sleep(Math.min(p.gateMs ?? p.timeout ?? DEFAULT_PROBE_TIMEOUT, Math.max(0, deadline - (now() - start))))]);
        else if (!pre) await baseCtx.maybeYield();
      }
    }
    startedAll();
    await Promise.all([...running, ...hashRunning]);
    // Optional probes (webgpu, audio, rtt, media devices) only get a short grace once everything else is in:
    // waiting for them would put a slow, queued async probe on the critical path.
    if (optionalRunning.length) await Promise.race([Promise.all(optionalRunning), sleep(Math.min(GRACE_MS, Math.max(0, deadline - (now() - start))))]);
  })();

  await Promise.race([starter, deadlineTimer]);
  softClosed = true;
  // Hash probes (canvas / webgl / fonts) are still allowed to start and finish after the base deadline, up to hashDeadline.
  if (hashDeadline > deadline && probes.some((p) => p.hash && !done.includes(p.name) && !errs.some((e) => e.startsWith(p.name + ":")))) {
    const left = hashDeadline - (now() - start);
    if (left > 0) {
      await Promise.race([allHashStarted.then(() => Promise.all(hashRunning)), sleep(left)]);
    }
  }
  for (const p of probes) {
    if (done.indexOf(p.name) < 0 && !errs.some((e) => e.startsWith(p.name + ":"))) {
      addErr(`${p.name}:${started.has(p.name) ? "timeout" : "skipped"}`);
    }
  }
  closed = true;

  const payload = out as SensorPayload;
  payload.v = 1;
  if (opts.build) payload.build = opts.build.slice(0, 64);
  payload.dur = Math.max(0, Math.round(now() - start));
  if (errs.length) payload.err = errs;
  payload.perf = { probes: perf };
  return { payload, done };
}
