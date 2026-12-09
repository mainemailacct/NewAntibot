// Captures the QUIC fingerprint (ja4q, qtp) of headless browsers against a local qcapture endpoint.
//
//   node capture-browsers.mjs <path-to-qcapture-binary> [chromium] [msedge] [firefox]
//
// Browsers always run headless (headless: true); no window is ever shown. Playwright is resolved from
// the repository's node_modules, or from the directory in AB_PLAYWRIGHT_DIR (a node_modules parent).
import { spawn } from 'node:child_process';
import { createRequire } from 'node:module';
import readline from 'node:readline';

const require = createRequire((process.env.AB_PLAYWRIGHT_DIR || process.cwd()) + '/');
const { chromium, firefox } = require('playwright');

const bin = process.argv[2];
const which = process.argv.slice(3);
const targets = which.length ? which : ['chromium', 'msedge', 'firefox'];

const srv = spawn(bin, ['-addr', '127.0.0.1:0'], { stdio: ['ignore', 'pipe', 'inherit'] });
const hits = [];
const captures = [];
let info;
const ready = new Promise((resolve) => {
  readline.createInterface({ input: srv.stdout }).on('line', (l) => {
    if (l.startsWith('LISTEN ')) { info = JSON.parse(l.slice(7)); resolve(); }
    else if (l.startsWith('HIT ')) hits.push(JSON.parse(l.slice(4)));
    else if (l.startsWith('CAPTURE ')) captures.push(JSON.parse(l.slice(8)));
  });
});
await ready;
const origin = `localhost:${info.port}`;
const url = `https://${origin}/`;
const tcpUrl = `https://localhost:${info.tcpPort}/`;
const results = [];

async function visit(name, launch, base = url, extraCtx = {}) {
  let browser;
  try {
    browser = await launch();
    const ctx = await browser.newContext({ ignoreHTTPSErrors: true, ...extraCtx });
    const page = await ctx.newPage();
    hits.length = 0;
    captures.length = 0;
    // Two navigations: the first may still ride TCP (Firefox discovers h3 via Alt-Svc) and the second uses QUIC.
    for (let i = 0; i < 3; i++) {
      await page.goto(base + '?n=' + i, { timeout: 15000 }).catch(() => {});
      await page.waitForTimeout(500);
    }
    const h3 = hits.filter((h) => h.proto === 'HTTP/3.0' && h.ja4q);
    results.push({ browser: name, version: browser.version(), ua: await page.evaluate(() => navigator.userAgent),
      protos: [...new Set(hits.map((h) => h.proto))], captured: hits.at(-1)?.captured, h3: h3.length ? { ja4q: h3[0].ja4q, qtp: h3[0].qtp, sni: h3[0].sni } : null,
      distinct: [...new Set(h3.map((h) => h.ja4q + ' ' + h.qtp))].length,
      // Initial packets seen even when the handshake never completed (e.g. Firefox rejecting the self-signed certificate).
      initials: [...new Set(captures.map((c) => c.ja4q + ' ' + c.qtp))] });
  } catch (e) {
    results.push({ browser: name, error: String(e).split('\n')[0] });
  } finally {
    if (browser) await browser.close().catch(() => {});
  }
}

const chromiumArgs = [`--origin-to-force-quic-on=${origin}`, `--ignore-certificate-errors-spki-list=${info.spki}`, '--enable-quic', '--host-resolver-rules=MAP localhost 127.0.0.1'];
if (targets.includes('chromium')) await visit('chromium', () => chromium.launch({ headless: true, args: chromiumArgs }));
if (targets.includes('msedge')) await visit('msedge', () => chromium.launch({ headless: true, channel: 'msedge', args: chromiumArgs }));
if (targets.includes('firefox')) {
  await visit('firefox', () => firefox.launch({
    headless: true,
    firefoxUserPrefs: {
      'network.http.http3.enable': true,
      'network.http.http3.enabled': true,
      'network.http.http3.alt-svc-mapping-for-testing': `localhost;h3=":${info.port}"`,
      'network.dns.disableIPv6': true,
      'network.proxy.type': 0,
      'security.enterprise_roots.enabled': false,
    },
  }), tcpUrl);
}
srv.kill();
console.log(JSON.stringify(results, null, 2));
