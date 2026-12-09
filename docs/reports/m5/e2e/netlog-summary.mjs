// T-064a: summarise Chromium NetLog files: QUIC-related events and the named net errors per file.
//   node docs/reports/m5/e2e/netlog-summary.mjs <netlog.json> [...]
import { readFileSync } from "node:fs";
for (const f of process.argv.slice(2)) {
  let j; try { j = JSON.parse(readFileSync(f, "utf8")); } catch { const t = readFileSync(f, "utf8"); j = JSON.parse(t.replace(/,\s*$/, "") + (t.trim().endsWith("]}") ? "" : "]}")); }
  const errs = Object.fromEntries(Object.entries(j.constants.netError).map(([k, v]) => [v, k]));
  const types = Object.fromEntries(Object.entries(j.constants.logEventTypes).map(([k, v]) => [v, k]));
  const cnt = {}, ne = {};
  let alt = 0, quicDest = new Set();
  for (const e of j.events ?? []) {
    const t = types[e.type]; if (/QUIC/.test(t)) cnt[t] = (cnt[t] ?? 0) + 1;
    const code = e.params?.net_error; if (code && code < 0) ne[errs[code] ?? code] = (ne[errs[code] ?? code] ?? 0) + 1;
    if (/ALTERNATIVE_SERVICE|ALT_SVC/.test(t)) alt++;
    if (t === "QUIC_SESSION" && e.phase === 1) quicDest.add(e.params?.host ?? "?");
  }
  console.log(f.split(/[/]/).pop(), JSON.stringify({ quicEvents: cnt, altSvcEvents: alt, quicSessionHosts: [...quicDest], netErrors: ne }));
}
