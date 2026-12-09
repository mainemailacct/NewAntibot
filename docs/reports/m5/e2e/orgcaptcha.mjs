// T-064a: switch the demo org's CAPTCHA provider to Turnstile's published always-pass TEST keys (on) or back to none (off).
//   node docs/reports/m5/e2e/orgcaptcha.mjs on|off      (cookie login with AB_SEED_PASSWORD from .env, never printed; waits 16 s for the edge's 15 s org cache)
import { readFileSync } from "node:fs";
const API = "http://localhost:4000/v1", H = { "content-type": "application/json", origin: "http://localhost:3000" };
const pw = readFileSync(".env", "utf8").match(/^AB_SEED_PASSWORD=(.*)$/m)[1].trim();
const login = await fetch(API + "/auth/login", { method: "POST", headers: H, body: JSON.stringify({ email: "demo@antibot.local", password: pw }) });
const cookie = login.headers.getSetCookie().map((c) => c.split(";")[0]).join("; ");
const on = process.argv[2] === "on";
const body = on ? { captcha: { provider: "turnstile", siteKey: "1x00000000000000000000AA", secret: "1x0000000000000000000000000000000AA", useForInteractive: true } } : { captcha: { provider: "none" } };
const r = await fetch(API + "/org", { method: "PATCH", headers: { ...H, cookie }, body: JSON.stringify(body) });
console.log("org captcha", on ? "on" : "off", r.status);
await new Promise((x) => setTimeout(x, 16000));
