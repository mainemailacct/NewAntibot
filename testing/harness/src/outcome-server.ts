import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import type { OutcomeHit } from "./types.js";

export interface OutcomeServer {
  /** Base URL, e.g. http://localhost:7070 */
  base: string;
  port: number;
  hits: OutcomeHit[];
  /** Register the edge link a landing page should point at. */
  registerLanding(caseId: string, linkUrl: string): void;
  /** Edge origin whose `/__ab/b.js` the destination pages embed (the beacon landing page, 16.6). Unset = plain destination. */
  setBeaconOrigin(origin: string | undefined): void;
  /** Resolve with the first dest/decoy hit for (run, case) or undefined on timeout. */
  waitForHit(run: string, caseId: string, ms: number): Promise<OutcomeHit | undefined>;
  hitsFor(run: string, caseId: string): OutcomeHit[];
  close(): Promise<void>;
}

const PAGE = (title: string, body: string): string =>
  `<!doctype html><html><head><meta charset="utf-8"><title>${title}</title></head><body>${body}</body></html>`;

function escapeHtml(s: string): string {
  return s.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
}

/**
 * Local destination/decoy server. Records which endpoint each case reached, which works
 * for browsers the harness cannot instrument. Bound to loopback only.
 */
export async function startOutcomeServer(opts: { port: number; host?: string; publicHost?: string }): Promise<OutcomeServer> {
  let beaconOrigin: string | undefined;
  const hits: OutcomeHit[] = [];
  const landing = new Map<string, string>();
  const waiters: { run: string; caseId: string; resolve: (h: OutcomeHit | undefined) => void; timer: NodeJS.Timeout }[] = [];

  const record = (h: OutcomeHit): void => {
    hits.push(h);
    if (h.kind === "landing") return;
    for (let i = waiters.length - 1; i >= 0; i--) {
      const w = waiters[i];
      if (w && w.run === h.run && w.caseId === h.caseId) {
        clearTimeout(w.timer);
        waiters.splice(i, 1);
        w.resolve(h);
      }
    }
  };

  const server: Server = createServer((req, res) => {
    const url = new URL(req.url ?? "/", "http://x");
    const parts = url.pathname.split("/").filter(Boolean);
    const kind = parts[0];
    if ((kind === "dest" || kind === "decoy" || kind === "targeted") && parts.length >= 3) {
      // click id carried by the redirect (any query value shaped like `b64url.b64url16`), recorded for the simulated conversions
      let cid: string | undefined;
      url.searchParams.forEach((v) => {
        if (/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]{16}$/.test(v)) cid = v;
      });
      record({ kind, run: parts[1] ?? "", caseId: parts[2] ?? "", ts: Date.now(), ...(cid ? { cid } : {}) });
      res.writeHead(200, { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" });
      // Beacon landing page: the destination embeds the edge's beacon script (it only acts when the URL carries a click id) and, a few
      // seconds later, fires the page's `pagehide` itself so the single sendBeacon is sent before the harness closes the browser.
      // Harness humans produce little or no input: absence of input must never be suspicious (16.2); L6 human evidence comes from the headed batch.
      const beacon =
        kind === "dest" && beaconOrigin && cid
          ? `<script src="${escapeHtml(beaconOrigin)}/__ab/b.js" async></script><script>setTimeout(function(){try{dispatchEvent(new Event('pagehide'))}catch(e){}},2500)</script>`
          : "";
      res.end(PAGE(kind, `<main><h1>${kind === "dest" ? "Destination" : kind === "targeted" ? "Targeted destination" : "Decoy"} reached</h1></main>${beacon}`));
      return;
    }
    if (kind === "landing" && parts[1]) {
      const link = landing.get(parts[1]);
      if (!link) {
        res.writeHead(404).end("unknown case");
        return;
      }
      res.writeHead(200, { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" });
      res.end(
        PAGE(
          "Landing",
          `<main style="font-family:sans-serif;max-width:640px;margin:60px auto"><h1>Summer offers</h1><p>Hand-picked deals for you.</p><p><a id="go" href="${escapeHtml(link)}" style="display:inline-block;padding:14px 22px;background:#1a73e8;color:#fff;text-decoration:none;border-radius:6px">Open the offer</a></p></main>`,
        ),
      );
      return;
    }
    if (url.pathname === "/healthz") {
      res.writeHead(200).end("ok");
      return;
    }
    res.writeHead(404).end("not found");
  });

  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(opts.port, opts.host ?? "127.0.0.1", resolve);
  });
  const port = (server.address() as AddressInfo).port;
  const hostName = opts.publicHost ?? "localhost";

  return {
    base: `http://${hostName}:${port}`,
    port,
    hits,
    registerLanding: (c, u) => void landing.set(c, u),
    setBeaconOrigin: (o) => void (beaconOrigin = o),
    hitsFor: (run, caseId) => hits.filter((h) => h.run === run && h.caseId === caseId),
    waitForHit(run, caseId, ms) {
      const existing = hits.find((h) => h.run === run && h.caseId === caseId && h.kind !== "landing");
      if (existing) return Promise.resolve(existing);
      return new Promise((resolve) => {
        const timer = setTimeout(() => {
          const i = waiters.findIndex((w) => w.timer === timer);
          if (i >= 0) waiters.splice(i, 1);
          resolve(undefined);
        }, ms);
        waiters.push({ run, caseId, resolve, timer });
      });
    },
    close: () =>
      new Promise((resolve) => {
        for (const w of waiters) clearTimeout(w.timer);
        server.closeAllConnections();
        server.close(() => resolve());
      }),
  };
}
