// Creates (or deletes with --delete <id>) the link used by k6-sensor.js: a two-phase link whose protection.overrides disable the
// L1/L2 client-fingerprint signals a Go (k6) client trips, so phase 1 serves the sensor page instead of a decoy.
//   AB_SEED_PASSWORD=... node testing/harness/perf/perf-sensor-link.mjs [--delete <id>]
const API = "http://localhost:4000/v1", DASH = "http://localhost:3000";
const PW = process.env.AB_SEED_PASSWORD;
const login = await fetch(`${API}/auth/login`, { method: "POST", headers: { "content-type": "application/json", origin: DASH }, body: JSON.stringify({ email: "demo@antibot.local", password: PW }) });
const cookie = login.headers.getSetCookie().map((c) => c.split(";")[0]).join("; ");
const h = { "content-type": "application/json", origin: DASH, cookie };
if (process.argv[2] === "--delete") { console.log((await fetch(`${API}/links/${process.argv[3]}`, { method: "DELETE", headers: h })).status); process.exit(0); }
const slug = `perf-sensor-${Date.now().toString(36)}`;
const r = await fetch(`${API}/links`, { method: "POST", headers: h, body: JSON.stringify({ destinationUrl: "http://localhost:7071/perf", slug, title: "perf sensor (k6)", protection: { mode: "permissive", challengeType: "invisible", botAction: "decoy", sensor: "always", overrides: { disabled: process.env.DISABLE ? process.env.DISABLE.split(",") : ["l1.tls.automation_lib", "l1.tls.ua_mismatch", "l2.headers.order_mismatch", "l2.h2.fingerprint_mismatch", "l2.ch.inconsistent"] } } }) });
const j = await r.json();
console.log(JSON.stringify({ status: r.status, id: j.id, slug, err: j.error ?? j.message }));
