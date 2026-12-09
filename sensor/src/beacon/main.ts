import { startBeacon } from "./collect.js";

// Landing beacon entry (IIFE, no globals): see collect.ts. Never throws into the host page.
(function () {
  try {
    const cs = document.currentScript as HTMLScriptElement | null;
    // A `currentScript` is null for module/deferred-after-load cases: fall back to the script tag that names the beacon path.
    const script = cs && cs.src ? cs : (document.querySelector('script[src*="/__ab/b"]') as HTMLScriptElement | null);
    startBeacon({ win: window, doc: document, script, now: () => performance.now() });
  } catch {
    /* ignore */
  }
})();
