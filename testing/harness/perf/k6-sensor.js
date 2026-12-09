/* global __ENV */
// k6 load test of the SENSOR PHASE against the real edge (T-027c).
// Every iteration: GET the sensor page (phase 1) -> extract ticket + page key from the `ab-boot` block -> POST a canned
// "clean Chrome" payload encrypted with k6's WebCrypto (AES-256-GCM, AAD = tid) to /__ab/s/collect (phase 2).
// A fraction of iterations POSTs an invalid envelope (garbage ciphertext) or replays an already used envelope.
// The link must let a Go client past phase 1 (the Go TLS/H2 fingerprint is a bot signal): the harness'
// `perf-sensor-link.mjs` creates a link with the L1/L2 client-fingerprint signals disabled via protection.overrides.
//   docker run --rm -i -e SLUG=<slug> -e VUS=32 -e DURATION=60s -e INVALID=0.1 -e REPLAY=0.1 grafana/k6 run - < testing/harness/perf/k6-sensor.js
import http from "k6/http";
import { check } from "k6";
import { Counter } from "k6/metrics";
import encoding from "k6/encoding";

export const options = {
  insecureSkipTLSVerify: true,
  scenarios: { sensor: { executor: "constant-vus", vus: Number(__ENV.VUS || 32), duration: __ENV.DURATION || "60s" } },
};
const okCollect = new Counter("ab_collect_ok");
const badCollect = new Counter("ab_collect_rejected");
const noSensorPage = new Counter("ab_no_sensor_page");

const UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
const HEADERS = {
  Host: "localhost",
  "User-Agent": UA,
  Accept: "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8",
  "Accept-Language": "en-US,en;q=0.9",
  "Accept-Encoding": "gzip, deflate",
  "sec-ch-ua": '"Google Chrome";v="131", "Chromium";v="131", "Not_A Brand";v="24"',
  "sec-ch-ua-mobile": "?0",
  "sec-ch-ua-platform": '"Windows"',
  "Sec-Fetch-Dest": "document",
  "Sec-Fetch-Mode": "navigate",
  "Sec-Fetch-Site": "none",
  "Sec-Fetch-User": "?1",
  "Upgrade-Insecure-Requests": "1",
};
const PAYLOAD = JSON.stringify({
  v: 1, build: "k6", dur: 143, err: [],
  l3: { webdriver: false, autoGlobals: [], cdp: false, nativeTamper: [],
    headless: { outerZero: false, chromeObj: true, plugins: 5, mimeTypes: 2, permNotif: "default", permQuery: "prompt", hasFocus: true, visibility: "visible" },
    iframe: { match: true, diff: [] }, wasm: { ok: true, t: 3.1, fpDrift: false }, webcrypto: true },
  l4: { canvas: { h: "9f2c1d7a3b5e8f40", noise: false },
    webgl: { vendor: "Google Inc. (Intel)", renderer: "ANGLE (Intel, Intel(R) Iris(R) Xe Graphics (0x000046A6) Direct3D11 vs_5_0 ps_5_0, D3D11)", h: "5a1c0b7e9d3f2a64", ext: 34 },
    audio: { h: "7e3a91c4b2d85f06" }, fonts: { h: "c41d9e7a0b36f285", n: 17, found: ["Segoe UI", "Calibri", "Arial", "Consolas", "Cambria"] },
    hw: { cores: 8, mem: 8, touch: 0, platform: "Win32", battery: true, media: { audioin: 1, videoin: 1, audioout: 2 } },
    screen: { w: 1920, h: 1080, aw: 1920, ah: 1032, dpr: 1, cd: 24, iw: 1440, ih: 900, ow: 1456, oh: 1000 },
    mq: { dark: false, pointer: "fine", hover: true, gamut: "srgb", reduced: false }, webrtc: { done: true, publicIps: [], hasLocal: true } },
  l5: { tz: "America/New_York", tzOffset: 300, lang: "en-US", langs: ["en-US", "en"], ua: UA,
    uaData: { brands: [{ brand: "Chromium", version: "131" }, { brand: "Google Chrome", version: "131" }], mobile: false, platform: "Windows" }, rtt: [21.4, 19.8, 20.3] },
});

const b64u = (s) => s.replace(/-/g, "+").replace(/_/g, "/");

async function envelope(ticket, keyB64) {
  const tid = JSON.parse(encoding.b64decode(ticket.split(".")[0], "rawurl", "s")).tid;
  const key = await crypto.subtle.importKey("raw", encoding.b64decode(b64u(keyB64), "std"), "AES-GCM", false, ["encrypt"]);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: new TextEncoder().encode(tid) }, key, new TextEncoder().encode(PAYLOAD));
  return { v: 1, t: ticket, iv: encoding.b64encode(iv, "std"), ct: encoding.b64encode(ct, "std") };
}

export default async function () {
  const page = http.get(`https://host.docker.internal:8443/${__ENV.SLUG}`, { headers: HEADERS, redirects: 0 });
  const m = /<script[^>]*id=["']ab-boot["'][^>]*>([\s\S]*?)<\/script>/i.exec(page.body || "");
  if (page.status !== 200 || !m) {
    noSensorPage.add(1);
    return;
  }
  const boot = JSON.parse(m[1]);
  const env = await envelope(boot.t, boot.k);
  const r = Math.random();
  const post = (body) => http.post(`https://host.docker.internal:8443/__ab/s/collect`, JSON.stringify(body), { headers: { Host: "localhost", "content-type": "application/json", "User-Agent": UA }, redirects: 0 });
  let res;
  if (r < Number(__ENV.INVALID || 0.1)) {
    res = post({ v: 1, t: boot.t, iv: env.iv, ct: encoding.b64encode(new Uint8Array(64), "std") });
  } else if (r < Number(__ENV.INVALID || 0.1) + Number(__ENV.REPLAY || 0.1)) {
    post(env);
    res = post(env);
  } else {
    res = post(env);
  }
  const ok = res.status === 200;
  check(res, { "collect answered": (x) => x.status === 200 });
  if (ok) okCollect.add(1);
  else badCollect.add(1);
}
