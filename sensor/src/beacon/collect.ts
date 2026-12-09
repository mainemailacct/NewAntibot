import type { BeaconPayload } from "@antibot/contracts";
import { startBehavior, type BehaviorHandle } from "../behavior/index.js";

/** Recording window (architecture 16.6). */
export const BEACON_MAX_MS = 30000;
export const DEFAULT_PARAM = "ab_cid";
export const COLLECT_PATH = "/__ab/b/collect";
/** Server limit of the body (8 KB). */
export const MAX_BODY = 8 * 1024;

/** Click id from a query string; null when absent or implausible (3-128 chars of the cid alphabet). */
export function readCid(search: string, param: string): string | null {
  try {
    const v = new URLSearchParams(search).get(param);
    return v && /^[A-Za-z0-9._~-]{3,128}$/.test(v) ? v : null;
  } catch {
    return null;
  }
}

export interface BeaconEnv {
  win: Window;
  doc: Document;
  /** Script element that loaded the beacon (origin + data-param); null when not determinable. */
  script: HTMLScriptElement | null;
  /** Milliseconds since the page's time origin (performance.now()): the dwell time on the landing page. */
  now: () => number;
}

/**
 * The beacon: records behaviour for at most 30 s or until the page is hidden / unloaded, then sends exactly one body with
 * `navigator.sendBeacon` (text/plain, no cookies from the page, nothing stored). Nothing is added to the page, no globals.
 * Returns a handle for tests; real pages never use it.
 */
export function startBeacon(env: BeaconEnv): { sent: () => boolean; flush: () => void; stop: () => void } | null {
  const { win, doc, script } = env;
  let origin = "";
  try {
    origin = script && script.src ? new URL(script.src, win.location.href).origin : "";
  } catch {
    origin = "";
  }
  if (!origin || origin === "null") return null;
  const cid = readCid(win.location.search, (script && script.getAttribute("data-param")) || DEFAULT_PARAM);
  if (!cid) return null; // no click id: do nothing (no listeners, no timers)

  let beh: BehaviorHandle | null = null;
  try {
    beh = startBehavior({ target: doc, win, maxMs: BEACON_MAX_MS });
  } catch {
    return null;
  }
  let visible = doc.visibilityState !== "hidden";
  let sent = false;
  const off: Array<() => void> = [];

  const timer = setTimeout(() => send(), BEACON_MAX_MS);
  const send = (): void => {
    if (sent) return;
    sent = true;
    clearTimeout(timer);
    for (const f of off.splice(0)) f();
    const l6 = beh ? beh.snapshot() : undefined;
    beh?.stop();
    const body: BeaconPayload = { v: 1, cid, ...(l6 ? { l6 } : {}), nav: { views: 1, dwellMs: Math.round(Math.max(0, Math.min(env.now(), 86400000))), visible } };
    let text = JSON.stringify(body);
    if (text.length > MAX_BODY) text = JSON.stringify({ v: 1, cid, nav: body.nav });
    const url = origin + COLLECT_PATH;
    try {
      if (win.navigator.sendBeacon(url, text)) return;
    } catch {
      /* fall through */
    }
    try {
      // sendBeacon refused (queue full / unsupported): one keepalive fetch without credentials, response ignored.
      void win.fetch(url, { method: "POST", body: text, keepalive: true, credentials: "omit", mode: "no-cors", headers: { "content-type": "text/plain" } }).catch(() => undefined);
    } catch {
      /* give up silently */
    }
  };
  const on = (t: EventTarget, type: string, fn: () => void): void => {
    t.addEventListener(type, fn, { capture: true });
    off.push(() => t.removeEventListener(type, fn, { capture: true }));
  };
  on(win, "pagehide", send);
  on(doc, "visibilitychange", () => {
    if (doc.visibilityState === "hidden") send();
    else visible = true;
  });
  return { sent: () => sent, flush: send, stop: () => beh?.stop() };
}
