import type { Ctx, Probe } from "../types.js";
import { hash64, sleep } from "../util.js";
import { FONT_LIST } from "./fontlist.js";

const w = (typeof window !== "undefined" ? window : globalThis) as unknown as Record<string, unknown>;

function render2d(): string {
  const c = document.createElement("canvas");
  c.width = 240;
  c.height = 70;
  const g = c.getContext("2d");
  if (!g) throw new Error("no2d");
  g.textBaseline = "alphabetic";
  const grad = g.createLinearGradient(0, 0, 240, 70);
  grad.addColorStop(0, "#f60");
  grad.addColorStop(0.5, "#069");
  grad.addColorStop(1, "#6c0");
  g.fillStyle = grad;
  g.fillRect(2, 2, 236, 66);
  g.fillStyle = "#102030";
  g.font = "16px 'Arial', sans-serif";
  g.fillText("Cwm fjordbank glyphs vext quiz, éüß", 6, 22);
  g.font = "italic 13px serif";
  g.fillStyle = "rgba(255,255,255,0.75)";
  g.fillText("Sphinx of black quartz, judge my vow 1234567890", 6, 44);
  g.beginPath();
  g.arc(190, 40, 22, 0, Math.PI * 1.7, false);
  g.strokeStyle = "#c0f";
  g.lineWidth = 3;
  g.stroke();
  g.globalCompositeOperation = "multiply";
  g.fillStyle = "#f0a";
  g.beginPath();
  g.moveTo(10, 60);
  g.quadraticCurveTo(80, 20, 150, 62);
  g.closePath();
  g.fill();
  return c.toDataURL();
}

const GL_PARAMS = [
  0x0d33, // MAX_TEXTURE_SIZE
  0x0d3a, // MAX_VIEWPORT_DIMS
  0x846e, // ALIASED_LINE_WIDTH_RANGE
  0x846d, // ALIASED_POINT_SIZE_RANGE
  0x8869, // MAX_VERTEX_ATTRIBS
  0x8dfb, // MAX_VERTEX_UNIFORM_VECTORS
  0x8dfd, // MAX_FRAGMENT_UNIFORM_VECTORS
  0x8dfc, // MAX_VARYING_VECTORS
  0x8872, // MAX_TEXTURE_IMAGE_UNITS
  0x8b4c, // MAX_VERTEX_TEXTURE_IMAGE_UNITS
  0x8b4d, // MAX_COMBINED_TEXTURE_IMAGE_UNITS
  0x851c, // MAX_CUBE_MAP_TEXTURE_SIZE
  0x84e8, // MAX_RENDERBUFFER_SIZE
  0x0d50, // SUBPIXEL_BITS
  0x0d52, // RED_BITS
];

function webgl(): Record<string, unknown> {
  const c = document.createElement("canvas");
  const gl = (c.getContext("webgl") || c.getContext("experimental-webgl")) as WebGLRenderingContext | null;
  if (!gl) throw new Error("nogl");
  const dbg = gl.getExtension("WEBGL_debug_renderer_info");
  const vendor = String(gl.getParameter(dbg ? dbg.UNMASKED_VENDOR_WEBGL : gl.VENDOR));
  const renderer = String(gl.getParameter(dbg ? dbg.UNMASKED_RENDERER_WEBGL : gl.RENDERER));
  const exts = gl.getSupportedExtensions() || [];
  const parts: string[] = [];
  for (const p of GL_PARAMS) {
    const v = gl.getParameter(p) as unknown;
    parts.push(v && typeof v === "object" && "length" in (v as object) ? Array.from(v as ArrayLike<number>).join(",") : String(v));
  }
  for (const sh of [gl.VERTEX_SHADER, gl.FRAGMENT_SHADER]) {
    for (const pr of [gl.HIGH_FLOAT, gl.MEDIUM_FLOAT, gl.HIGH_INT]) {
      const f = gl.getShaderPrecisionFormat(sh, pr);
      parts.push(f ? `${f.rangeMin}/${f.rangeMax}/${f.precision}` : "-");
    }
  }
  parts.push(String(gl.getParameter(gl.VERSION)), String(gl.getParameter(gl.SHADING_LANGUAGE_VERSION)));
  parts.push(exts.slice().sort().join(","));
  const lose = gl.getExtension("WEBGL_lose_context");
  if (lose) lose.loseContext();
  return { vendor, renderer, h: hash64(parts.join("|")), ext: exts.length };
}

async function audioHash(): Promise<string> {
  const Ctor = (w["OfflineAudioContext"] || w["webkitOfflineAudioContext"]) as
    | (new (ch: number, len: number, rate: number) => OfflineAudioContext)
    | undefined;
  if (!Ctor) throw new Error("noaudio");
  const ac = new Ctor(1, 4096, 44100);
  const osc = ac.createOscillator();
  osc.type = "triangle";
  osc.frequency.value = 10000;
  const comp = ac.createDynamicsCompressor();
  comp.threshold.value = -50;
  comp.knee.value = 40;
  comp.ratio.value = 12;
  comp.attack.value = 0;
  comp.release.value = 0.25;
  osc.connect(comp);
  comp.connect(ac.destination);
  osc.start(0);
  const buf: AudioBuffer = await new Promise((resolve, reject) => {
    const r = ac.startRendering() as Promise<AudioBuffer> | undefined;
    if (r && typeof r.then === "function") r.then(resolve, reject);
    else (ac as unknown as { oncomplete: (e: { renderedBuffer: AudioBuffer }) => void }).oncomplete = (e) => resolve(e.renderedBuffer);
  });
  const d = buf.getChannelData(0);
  let sum = 0;
  const parts: string[] = [];
  for (let i = 0; i < d.length; i++) {
    const v = Math.abs(d[i] as number);
    if (i >= 3500) sum += v;
    if (i % 512 === 0) parts.push((d[i] as number).toFixed(7));
  }
  return hash64(sum.toFixed(10) + "|" + parts.join(","));
}

const FONT_TEXT = "mmmmmmmmmmlliWWwwi 0123 \uFFFD";
const FONT_BASES = ["monospace", "serif"];

/**
 * Installed fonts by canvas text metrics (T-031): width of a probe string in `"<font>", <base>` against the bare generic base
 * (a font equal to one default still differs from the other). One 2D context, no DOM nodes, no layout: about 20x cheaper than the DOM
 * span measurement on a warm browser and the same result in Chromium, Firefox and WebKit (test "font detection parity"). The one-off
 * cost of a cold text stack (first text layout in a renderer process, 100-250 ms) is the browser's and is paid by whichever probe
 * renders text first.
 */
function fontsCanvas(): string[] | null {
  const g = document.createElement("canvas").getContext("2d");
  if (!g) return null;
  const width = (family: string): number => {
    g.font = `72px ${family}`;
    return g.measureText(FONT_TEXT).width;
  };
  const baseW = FONT_BASES.map((b) => width(b));
  const found: string[] = [];
  for (const name of FONT_LIST) {
    for (let j = 0; j < FONT_BASES.length; j++) {
      if (width(`"${name}", ${FONT_BASES[j] as string}`) !== baseW[j]) {
        found.push(name);
        break;
      }
    }
  }
  return found;
}

/** DOM measurement (the M2 method): fallback when no 2D context is available. All spans are created first and measured afterwards (one layout pass). */
function fontsDom(): string[] {
  const host = document.createElement("div");
  host.setAttribute("aria-hidden", "true");
  host.style.cssText = "position:absolute;left:-9999px;top:0;visibility:hidden;white-space:nowrap;font-size:72px;font-weight:400;font-style:normal;letter-spacing:normal";
  (document.body || document.documentElement).appendChild(host);
  const span = (family: string): HTMLSpanElement => {
    const s = document.createElement("span");
    s.style.fontFamily = family;
    s.textContent = FONT_TEXT;
    host.appendChild(s);
    host.appendChild(document.createElement("br"));
    return s;
  };
  try {
    const baseSpans = FONT_BASES.map((b) => span(b));
    const fontSpans: Array<[string, HTMLSpanElement[]]> = FONT_LIST.map((name) => [name, FONT_BASES.map((b) => span(`"${name}", ${b}`))]);
    const baseW = baseSpans.map((s) => s.offsetWidth);
    const found: string[] = [];
    for (const [name, spans] of fontSpans) {
      for (let j = 0; j < spans.length; j++) {
        if ((spans[j] as HTMLSpanElement).offsetWidth !== baseW[j]) {
          found.push(name);
          break;
        }
      }
    }
    return found;
  } finally {
    host.remove();
  }
}

/** Font list probe; `method` is injectable for the parity test. */
export function detectFonts(method: "canvas" | "dom" | "auto" = "auto"): { h: string; n: number; found: string[] } {
  const found = (method !== "dom" ? fontsCanvas() : null) ?? fontsDom();
  return { h: hash64(found.join("|")), n: found.length, found };
}

async function fonts(ctx: Ctx): Promise<{ h: string; n: number; found: string[] }> {
  // A partial result is never reported (the hash must be stable): the probe is simply omitted when too little time is left.
  if (ctx.remaining() < 15) throw new Error("timeout");
  return detectFonts();
}

async function webrtc(stun: string, ctx: Ctx): Promise<void> {
  const PC = (w["RTCPeerConnection"] || w["webkitRTCPeerConnection"]) as (new (c: RTCConfiguration) => RTCPeerConnection) | undefined;
  if (!PC) throw new Error("nortc");
  const pc = new PC({ iceServers: [{ urls: stun }] });
  const ips: string[] = [];
  let hasLocal = false;
  let done = false;
  const report = (): void => ctx.set("l4.webrtc", { done, publicIps: ips.slice(), hasLocal });
  try {
    pc.createDataChannel("");
    const finished = new Promise<void>((resolve) => {
      pc.onicecandidate = (e) => {
        if (!e.candidate) {
          done = true;
          report();
          resolve();
          return;
        }
        // candidate:<foundation> <comp> <proto> <prio> <address> <port> typ <type> ...
        const parts = e.candidate.candidate.split(" ");
        const typ = parts[7];
        if (typ === "host") hasLocal = true;
        else if (typ === "srflx") {
          const a = parts[4];
          if (a && ips.indexOf(a) < 0 && ips.length < 8) ips.push(a);
          // The srflx address is all the edge needs: report it as soon as it arrives instead of waiting for gathering to complete.
          done = true;
          report();
          resolve();
          return;
        }
        // LAN/host and relay addresses are intentionally dropped here.
        report();
      };
    });
    await pc.setLocalDescription(await pc.createOffer());
    report();
    await Promise.race([finished, sleep(Math.max(20, ctx.remaining() - 50))]);
  } finally {
    report();
    pc.close();
  }
}

export const l4Probes: Probe[] = [
  {
    name: "canvas",
    hash: true,
    minBudget: 30,
    run(ctx) {
      const a = render2d();
      const b = render2d();
      ctx.set("l4.canvas", { h: hash64(a), noise: a !== b });
    },
  },
  {
    name: "webgl",
    hash: true,
    minBudget: 25,
    run(ctx) {
      ctx.set("l4.webgl", webgl());
    },
  },
  {
    name: "webgpu",
    optional: true,
    timeout: 100,
    async run(ctx) {
      const gpu = (navigator as unknown as { gpu?: { requestAdapter(): Promise<unknown> } }).gpu;
      if (!gpu) return;
      const ad = (await gpu.requestAdapter()) as {
        info?: { vendor?: string; architecture?: string };
        requestAdapterInfo?: () => Promise<{ vendor?: string; architecture?: string }>;
      } | null;
      if (!ad) return;
      const info = ad.info || (ad.requestAdapterInfo ? await ad.requestAdapterInfo() : undefined);
      if (info) ctx.set("l4.webgpu", { vendor: info.vendor || "", arch: info.architecture || "" });
    },
  },
  {
    name: "audio",
    optional: true,
    timeout: 150,
    async run(ctx) {
      ctx.set("l4.audio", { h: await audioHash() });
    },
  },
  {
    name: "fonts",
    hash: true,
    timeout: 250,
    async run(ctx) {
      ctx.set("l4.fonts", await fonts(ctx));
    },
  },
  {
    name: "hw",
    optional: true,
    timeout: 100,
    async run(ctx) {
      const nav = navigator as unknown as { deviceMemory?: number; getBattery?: unknown };
      const hw: Record<string, unknown> = {
        cores: navigator.hardwareConcurrency,
        mem: nav.deviceMemory,
        touch: navigator.maxTouchPoints || 0,
        platform: navigator.platform,
        battery: typeof nav.getBattery === "function",
      };
      ctx.set("l4.hw", { ...hw });
      const md = navigator.mediaDevices;
      if (md && typeof md.enumerateDevices === "function") {
        // Counts only: labels and device ids are never read.
        const list = await md.enumerateDevices();
        const m = { audioin: 0, videoin: 0, audioout: 0 };
        for (const d of list) {
          if (d.kind === "audioinput") m.audioin++;
          else if (d.kind === "videoinput") m.videoin++;
          else if (d.kind === "audiooutput") m.audioout++;
        }
        hw["media"] = m;
        ctx.set("l4.hw", { ...hw });
      }
    },
  },
  {
    name: "screen",
    run(ctx) {
      ctx.set("l4.screen", {
        w: screen.width,
        h: screen.height,
        aw: screen.availWidth,
        ah: screen.availHeight,
        dpr: window.devicePixelRatio,
        cd: screen.colorDepth,
        iw: window.innerWidth,
        ih: window.innerHeight,
        ow: window.outerWidth,
        oh: window.outerHeight,
      });
    },
  },
  {
    name: "mq",
    run(ctx) {
      const m = (q: string): boolean => window.matchMedia(q).matches;
      const pick = (qs: Array<[string, string]>): string => {
        for (const [q, v] of qs) if (m(q)) return v;
        return "none";
      };
      ctx.set("l4.mq", {
        dark: m("(prefers-color-scheme: dark)"),
        pointer: pick([["(pointer: fine)", "fine"], ["(pointer: coarse)", "coarse"]]),
        hover: m("(hover: hover)"),
        gamut: pick([["(color-gamut: rec2020)", "rec2020"], ["(color-gamut: p3)", "p3"], ["(color-gamut: srgb)", "srgb"]]),
        reduced: m("(prefers-reduced-motion: reduce)"),
      });
    },
  },
  {
    name: "webrtc",
    late: true,
    timeout: 300,
    async run(ctx) {
      if (!ctx.stun) return; // STUN disabled: probe skipped (absent = unavailable)
      // Started last: a cold RTCPeerConnection can stall the main thread for seconds, so it only runs with real budget left.
      if (ctx.remaining() < 100) {
        ctx.err("webrtc:skipped");
        return;
      }
      const stun = ctx.stun;
      await webrtc(stun, ctx);
    },
  },
];
