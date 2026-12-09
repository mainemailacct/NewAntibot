/* eslint-disable no-undef -- T-027a diagnostic script (browser-context globals) */
// Debug helper (T-027a): loads a sensor page in Playwright (Edge channel, headed) and prints the decrypted payload summary
// (err list, dur, which probes are present). Automation flags make this payload differ from a normal browser's; use for timing/skip analysis only.
import { chromium } from "playwright";
import { createDecipheriv } from "node:crypto";
const url = process.argv[2];
const b = await chromium.launch({ channel: "msedge", headless: false });
const ctx = await b.newContext({ ignoreHTTPSErrors: true });
const pg = await ctx.newPage();
let key = null, tid = null;
pg.on("response", (r) => console.error(r.status(), r.url().slice(0, 90)));
pg.on("request", (r) => {
  if (!r.url().endsWith("/__ab/s/collect")) return;
  const env = JSON.parse(r.postData());
  if (env.enc === "none") { console.log(JSON.stringify(env.p).slice(0, 3000)); return; }
  const ticket = JSON.parse(Buffer.from(env.t.split(".")[0], "base64url").toString());
  tid = ticket.tid;
  const k = Buffer.from(key, "base64");
  const ct = Buffer.from(env.ct, "base64");
  const d = createDecipheriv("aes-256-gcm", k, Buffer.from(env.iv, "base64"));
  d.setAAD(Buffer.from(tid));
  d.setAuthTag(ct.subarray(ct.length - 16));
  const pt = Buffer.concat([d.update(ct.subarray(0, ct.length - 16)), d.final()]).toString();
  const p = JSON.parse(pt);
  console.log(JSON.stringify({ dur: p.dur, err: p.err, l3: Object.keys(p.l3 || {}), l4: Object.keys(p.l4 || {}), l5: Object.keys(p.l5 || {}), webrtc: p.l4?.webrtc, canvas: p.l4?.canvas && { h: !!p.l4.canvas.h }, fonts: p.l4?.fonts && { n: p.l4.fonts.n }, rtt: p.l5?.rtt }, null, 1));
});
await pg.addInitScript(() => { document.addEventListener("DOMContentLoaded", () => { const e = document.getElementById("ab-boot"); if (e) console.log("ABBOOT" + e.textContent); }); });
pg.on("console", (m) => { const t = m.text(); if (t.startsWith("ABBOOT")) key = JSON.parse(t.slice(6)).k; });
if (process.argv[3] !== "cold") { await pg.goto(new URL(url).origin + "/healthz"); await pg.evaluate(() => { new RTCPeerConnection({ iceServers: [] }).close(); }); }
await pg.goto(url, { waitUntil: "load" }).catch(() => {});
await pg.waitForTimeout(6000);
await b.close();
