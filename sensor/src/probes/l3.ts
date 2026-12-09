import type { Probe } from "../types.js";

const w = (typeof window !== "undefined" ? window : globalThis) as unknown as Record<string, unknown>;

/** Global/document property name patterns left by automation frameworks (architecture 15.3 l3.autoGlobals). */
const AUTO_RE =
  /^\$?cdc_|^__playwright|^__pw|^__nightmare|^callPhantom$|^_phantom$|^phantom$|^domAutomation|^__selenium|^_?selenium|^__webdriver|^_webdriver|^webdriver$|^__driver|^_driver|^__fxdriver|^_Selenium_IDE_Recorder$|^calledSelenium$|^__lastWatir|^__webdriverFunc$|^_WEBDRIVER_ELEM_CACHE$|^__\$webdriverAsyncExecutor$|^puppeteer|^__puppeteer|^__cypress|^Cypress$|^__nightwatch|^__protractor|^domAutomationController$/;

function scan(obj: object, found: string[]): void {
  let names: string[] = [];
  try {
    names = Object.getOwnPropertyNames(obj);
  } catch {
    return;
  }
  for (const n of names) {
    if (found.length >= 32) return;
    if (AUTO_RE.test(n) && found.indexOf(n) < 0) found.push(n.slice(0, 96));
  }
}

/** Native-function curation: [label, resolver]. A resolver returns the function (or accessor) to inspect. */
type Target = [string, () => unknown, "fn" | "get"];

function proto(name: string): Record<string, unknown> | undefined {
  const c = w[name] as { prototype?: Record<string, unknown> } | undefined;
  return c && c.prototype ? c.prototype : undefined;
}

function member(owner: string, key: string, kind: "fn" | "get"): Target {
  return [
    `${owner}.${key}`,
    () => {
      const p = owner === "window" ? w : proto(owner);
      if (!p) return undefined;
      if (kind === "get") {
        const d = Object.getOwnPropertyDescriptor(p, key);
        return d ? d.get : undefined;
      }
      const d = Object.getOwnPropertyDescriptor(p, key);
      return d ? d.value : undefined;
    },
    kind,
  ];
}

const TARGETS: Target[] = [
  ["Function.prototype.toString", () => Function.prototype.toString, "fn"],
  member("Navigator", "webdriver", "get"),
  member("Navigator", "userAgent", "get"),
  member("Navigator", "languages", "get"),
  member("Navigator", "plugins", "get"),
  member("Navigator", "hardwareConcurrency", "get"),
  member("Navigator", "platform", "get"),
  member("Permissions", "query", "fn"),
  member("HTMLCanvasElement", "toDataURL", "fn"),
  member("HTMLCanvasElement", "getContext", "fn"),
  member("CanvasRenderingContext2D", "getImageData", "fn"),
  member("CanvasRenderingContext2D", "fillText", "fn"),
  member("WebGLRenderingContext", "getParameter", "fn"),
  member("WebGLRenderingContext", "getExtension", "fn"),
  member("Screen", "width", "get"),
  member("Screen", "colorDepth", "get"),
  member("Element", "getBoundingClientRect", "fn"),
  member("Document", "createElement", "fn"),
  member("Date", "getTimezoneOffset", "fn"),
  member("AudioBuffer", "getChannelData", "fn"),
  ["Intl.DateTimeFormat.prototype.resolvedOptions", () => Intl.DateTimeFormat.prototype.resolvedOptions, "fn"],
  ["window.fetch", () => w["fetch"], "fn"],
  ["Error.captureStackTrace", () => (Error as unknown as Record<string, unknown>)["captureStackTrace"], "fn"],
];

const NATIVE_RE = /\{\s*\[native code\]\s*\}\s*$/;

function looksNative(f: unknown): boolean {
  if (typeof f !== "function") return true; // missing API: not tampering
  try {
    const s = Function.prototype.toString.call(f);
    if (!NATIVE_RE.test(s)) return false;
    // Native methods/accessors have no own "prototype" and no own "toString" override.
    if (Object.prototype.hasOwnProperty.call(f, "toString")) return false;
    if (Object.prototype.hasOwnProperty.call(f, "prototype")) return false;
    return true;
  } catch {
    return false;
  }
}

/** True when a proxy/ordinary object masquerades as the function toString itself. */
function toStringIsNative(): boolean {
  try {
    const s = Function.prototype.toString.call(Function.prototype.toString);
    return NATIVE_RE.test(s);
  } catch {
    return false;
  }
}

function webglInfo(win: Window): string {
  try {
    const c = win.document.createElement("canvas");
    const gl = c.getContext("webgl") as WebGLRenderingContext | null;
    if (!gl) return "";
    const ext = gl.getExtension("WEBGL_debug_renderer_info");
    return String(gl.getParameter(ext ? ext.UNMASKED_VENDOR_WEBGL : gl.VENDOR)) + "|" + String(gl.getParameter(ext ? ext.UNMASKED_RENDERER_WEBGL : gl.RENDERER));
  } catch {
    return "";
  }
}

export const l3Probes: Probe[] = [
  {
    name: "webdriver",
    critical: true,
    run(ctx) {
      ctx.set("l3.webdriver", navigator.webdriver === true);
      ctx.set("l3.webcrypto", typeof crypto !== "undefined" && !!crypto.subtle);
    },
  },
  {
    name: "autoGlobals",
    critical: true,
    run(ctx) {
      const found: string[] = [];
      scan(window, found);
      scan(document, found);
      scan(document.documentElement, found);
      for (const a of ["webdriver", "selenium", "driver"]) {
        if (document.documentElement.hasAttribute(a) && found.indexOf("attr:" + a) < 0) found.push("attr:" + a);
      }
      // Playwright/Puppeteer bindings and CDP-injected helpers are sometimes hidden from enumeration.
      for (const n of ["__playwright__binding__", "__pwInitScripts", "__playwright_evaluation_script__", "callPhantom", "_phantom", "__nightmare", "domAutomation"]) {
        try {
          if (n in w && found.indexOf(n) < 0) found.push(n);
        } catch {
          /* ignore */
        }
      }
      ctx.set("l3.autoGlobals", found.slice(0, 32));
    },
  },
  {
    name: "cdp",
    critical: true,
    run(ctx) {
      // A CDP client with Runtime enabled (Playwright, Puppeteer, DevTools) makes Chromium build a remote-object preview for every
      // console argument; an unattached browser skips that work. The old probe (trapped Error.name/message getters passed to
      // console.debug) fires in EVERY current Chromium (Edge/Chrome 157 read both for the console message text), automated or not,
      // so it was a false positive for all normal launches (T-027b). The cost of console.debug(<Map of 300 objects>) relative to
      // console.debug("x") separates them cleanly: about 1.1 in a normal browser, 15-25 under Playwright/Puppeteer. A visitor with
      // DevTools open also triggers it (the signal has a low weight). console.debug is below the default visible level.
      let hit = false;
      const e = new Error("");
      Object.defineProperty(e, "stack", { configurable: true, get() { hit = true; return ""; } }); // older Chromium
      try {
        console.debug(e);
      } catch {
        /* ignore */
      }
      if (!hit) {
        const map = new Map<string, unknown>();
        for (let i = 0; i < 300; i++) map.set("k" + i, { i });
        const per = (f: () => void, n: number): number => {
          const t = performance.now();
          for (let i = 0; i < n; i++) f();
          return (performance.now() - t) / n;
        };
        const ratio = (): number => {
          const base = per(() => console.debug("x"), 30);
          const heavy = per(() => console.debug(map), 10);
          return heavy / Math.max(base, 0.003);
        };
        try {
          if (ratio() >= 6) {
            const rs = [ratio(), ratio()];
            rs.push(6); // the first round already passed the threshold
            rs.sort((a, b) => a - b);
            hit = (rs[1] as number) >= 6; // median of three
          }
        } catch {
          /* ignore */
        }
      }
      ctx.set("l3.cdp", hit);
    },
  },
  {
    name: "nativeTamper",
    critical: true,
    run(ctx) {
      const bad: string[] = [];
      if (!toStringIsNative()) bad.push("Function.prototype.toString");
      for (const [label, get] of TARGETS) {
        let f: unknown;
        try {
          f = get();
        } catch {
          continue;
        }
        if (f !== undefined && !looksNative(f) && bad.indexOf(label) < 0) bad.push(label);
      }
      ctx.set("l3.nativeTamper", bad.slice(0, 32));
    },
  },
  {
    name: "headless",
    l3: true,
    timeout: 100,
    async run(ctx) {
      const h: Record<string, unknown> = {
        outerZero: window.outerWidth === 0 && window.outerHeight === 0,
        chromeObj: typeof (w["chrome"] as unknown) === "object" && w["chrome"] !== null,
        plugins: navigator.plugins ? navigator.plugins.length : 0,
        mimeTypes: navigator.mimeTypes ? navigator.mimeTypes.length : 0,
        hasFocus: typeof document.hasFocus === "function" ? document.hasFocus() : false,
        visibility: document.visibilityState,
      };
      if (typeof Notification !== "undefined") h["permNotif"] = Notification.permission;
      ctx.set("l3.headless", { ...h });
      if (navigator.permissions && navigator.permissions.query) {
        const r = await navigator.permissions.query({ name: "notifications" as PermissionName });
        h["permQuery"] = r.state;
        ctx.set("l3.headless", { ...h });
      }
    },
  },
  {
    name: "iframe",
    l3: true,
    minBudget: 30,
    run(ctx) {
      const f = document.createElement("iframe");
      f.style.cssText = "position:absolute;left:-9999px;width:1px;height:1px;border:0;visibility:hidden";
      f.setAttribute("aria-hidden", "true");
      f.tabIndex = -1;
      (document.body || document.documentElement).appendChild(f);
      try {
        const cw = f.contentWindow;
        if (!cw) throw new Error("noframe");
        const diff: string[] = [];
        const n2 = cw.navigator;
        const cmp = (k: string, a: unknown, b: unknown): void => {
          if (JSON.stringify(a) !== JSON.stringify(b)) diff.push(k);
        };
        cmp("userAgent", navigator.userAgent, n2.userAgent);
        cmp("platform", navigator.platform, n2.platform);
        cmp("languages", navigator.languages, n2.languages);
        cmp("hardwareConcurrency", navigator.hardwareConcurrency, n2.hardwareConcurrency);
        cmp("webdriver", navigator.webdriver, n2.webdriver);
        cmp("plugins", navigator.plugins.length, n2.plugins.length);
        cmp("screen", [screen.width, screen.height, screen.colorDepth], [cw.screen.width, cw.screen.height, cw.screen.colorDepth]);
        // A second WebGL context is the costly part: only compare it when enough budget is left.
        if (ctx.remaining() > 60) cmp("webgl", webglInfo(window), webglInfo(cw));
        ctx.set("l3.iframe", { match: diff.length === 0, diff });
      } finally {
        f.remove();
      }
    },
  },
  {
    name: "wasm",
    l3: true,
    timeout: 100,
    async run(ctx) {
      if (typeof WebAssembly === "undefined") {
        ctx.set("l3.wasm", { ok: false });
        return;
      }
      // Inline module: (func (export "run") (param i32) (result f64)) summing i*0.1 for n iterations.
      const body = [
        0x02, 0x01, 0x7c, 0x01, 0x7f, // locals: 1 x f64 (acc), 1 x i32 (i)
        0x03, 0x40, // loop
        0x20, 0x01, 0x20, 0x02, 0xb8, 0x44, 0x9a, 0x99, 0x99, 0x99, 0x99, 0x99, 0xb9, 0x3f, 0xa2, 0xa0, 0x21, 0x01, // acc += i*0.1
        0x20, 0x02, 0x41, 0x01, 0x6a, 0x22, 0x02, // i = i+1
        0x20, 0x00, 0x49, 0x0d, 0x00, // br_if (i < n)
        0x0b, 0x20, 0x01, 0x0b, // end loop; get acc; end
      ];
      const bytes = new Uint8Array([
        0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
        0x01, 0x06, 0x01, 0x60, 0x01, 0x7f, 0x01, 0x7c, // type: (i32)->f64
        0x03, 0x02, 0x01, 0x00, // func 0 : type 0
        0x07, 0x07, 0x01, 0x03, 0x72, 0x75, 0x6e, 0x00, 0x00, // export "run"
        0x0a, body.length + 2, 0x01, body.length, ...body,
      ]);
      const t0 = performance.now();
      const mod = await WebAssembly.instantiate(bytes);
      const run = (mod.instance.exports as { run: (n: number) => number }).run;
      const r = run(2000);
      const t = performance.now() - t0;
      let acc = 0;
      let i = 0;
      do {
        acc += i * 0.1;
        i++;
      } while (i < 2000);
      ctx.set("l3.wasm", { ok: true, t: Math.round(t * 100) / 100, fpDrift: r !== acc });
    },
  },
];
