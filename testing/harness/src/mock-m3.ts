import { createHash, createHmac, createPublicKey, randomBytes, randomUUID, verify as cryptoVerify } from "node:crypto";
import type { IncomingMessage, ServerResponse } from "node:http";
import { request as httpsRequest } from "node:https";
import { challengeCsp, type LinkConfig } from "@antibot/contracts";
import { classifyIp } from "./ip-data.js";
import { decodeTicket, verifyPow, type PowAlg } from "./clients/pow.js";
import { agentHost, verifyRequest } from "./clients/webbotauth.js";
import type { DevDecision } from "./types.js";
import type { MockSignal } from "./mock-edge.js";

/**
 * M3 emulation for the mock edge (architecture 16): PoW + puzzle pages, polymorphic sensor variants (VM token), device key,
 * honeypots / canary / generated decoys / navigation, Web Bot Auth verification, click id + beacon + pixel/postback
 * conversions, and a toy `/v1/risk/login`. A toy like mock-sensor.ts: it validates harness mechanics and wire formats,
 * not detection quality; the weights below are the architecture 16.9 starting weights except where noted.
 */

export const THRESHOLDS = { strict: { c: 30, b: 60 }, balanced: { c: 45, b: 80 }, permissive: { c: 70, b: 92 } } as const;
export const BIAS = -3.0;
export type Mode = keyof typeof THRESHOLDS;

export interface M3Options {
  /** Polymorphic sensor: the page names a variant, the script is variant-specific and posts `vm` (default off = M2 sensor). */
  variants?: boolean;
  /** AB_INTERACTIVE_ENABLED (default true in the mock). */
  interactiveEnabled?: boolean;
  /** PoW bits (default 12: ~4k hashes, a browser needs ~100-300 ms). */
  powBits?: number;
  /** PoW algorithm announced in tickets (default sha256). */
  powAlg?: PowAlg;
  /** AB_BOTAUTH_TRUSTED (hosts incl. port), or a function of the link (the runner switches it per scenario). */
  botAuthTrusted?: string[] | ((cfg: LinkConfig) => string[]);
  /** AB_BOTAUTH_FETCH (default true). */
  botAuthFetch?: boolean;
  /** API key accepted by the mock `/v1/risk/login` and `/v1/conversions` (default: any non-empty bearer). */
  apiKey?: string;
}

const b64u = (b: Buffer | string): string => Buffer.from(b).toString("base64url");
const hmac = (key: Buffer, data: string): Buffer => createHmac("sha256", key).update(data).digest();

export const VARIANTS = 64;
const GIF = Buffer.from("R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7", "base64");

/** Canonical JSON (sorted keys) the VM token is computed over; the browser script implements the same function. */
export function canonicalJson(v: unknown): string {
  if (Array.isArray(v)) return `[${v.map(canonicalJson).join(",")}]`;
  if (v && typeof v === "object") {
    const o = v as Record<string, unknown>;
    return `{${Object.keys(o).filter((k) => o[k] !== undefined).sort().map((k) => `${JSON.stringify(k)}:${canonicalJson(o[k])}`).join(",")}}`;
  }
  return JSON.stringify(v) ?? "null";
}

/** `vm.tok` the mock sensor computes: b64url(SHA-256(tid|var|salt|hex(SHA-256(canonical payload without vm))))[:22]. */
export function vmToken(tid: string, variant: number, salt: string, payload: Record<string, unknown>): string {
  const { vm: _vm, ...rest } = payload;
  void _vm;
  const ph = createHash("sha256").update(canonicalJson(rest)).digest("hex");
  return createHash("sha256").update(`${tid}|${variant}|${salt}|${ph}`).digest("base64url").slice(0, 22);
}

export interface L6 {
  durMs?: number;
  events?: { n?: number; trusted?: number; untrusted?: number };
  seq?: { ok?: boolean };
  pointer?: { n?: number; straightness?: number; speedCv?: number; coalesced?: number; teleports?: number };
  clicks?: { n?: number; centerDist?: number[] };
  drag?: { n?: number; straightness?: number; speedCv?: number };
}

/** Toy L6 scoring (16.2 / 16.9): absence of input is never suspicious; `beacon` ignores `events.untrusted`. */
export function scoreL6(l6: L6 | undefined, phase: "challenge" | "beacon" | "puzzle"): MockSignal[] {
  const out: MockSignal[] = [];
  if (!l6) return out;
  const add = (id: string, points: number): void => void out.push({ id, points, category: "behavior" });
  const p = l6.pointer;
  const n = p?.n ?? 0;
  if (phase !== "beacon" && (l6.events?.untrusted ?? 0) > 0) add("l6.events.untrusted", 3.0);
  if (l6.seq?.ok === false) add("l6.seq.impossible", 2.0);
  if (n >= 6 && ((p?.straightness ?? 0) > 0.998 || (p?.speedCv ?? 1) < 0.05)) add("l6.pointer.linear", 1.5);
  if (n >= 6 && (p?.teleports ?? 0) > 0) add("l6.pointer.teleport", 1.2);
  if (n >= 6 && (p?.coalesced ?? 2) <= 1.05) add("l6.pointer.uncoalesced", 0.8);
  const cd = l6.clicks?.centerDist ?? [];
  if ((l6.clicks?.n ?? 0) > 0 && cd.length > 0 && cd.every((d) => d < 0.03)) add("l6.click.centered", 1.0);
  if (phase === "puzzle" && (l6.drag?.n ?? 0) >= 3 && ((l6.drag?.straightness ?? 0) > 0.99 || (l6.drag?.speedCv ?? 1) < 0.08)) add("l6.drag.robotic", 2.5);
  if (n >= 6 && (p?.coalesced ?? 0) > 1.5 && (p?.speedCv ?? 0) > 0.3 && (p?.straightness ?? 1) < 0.95) add("l6.input.natural", -1.0);
  return out;
}

// ---------------------------------------------------------------- browser scripts

const L6_JS = `
var t0=performance.now(),ev={n:0,trusted:0,untrusted:0,types:{}},pts=[],clicks=[],coal=[],tele=0;
function rec(e){ev.n++;if(e.isTrusted)ev.trusted++;else ev.untrusted++;ev.types[e.type]=1;}
addEventListener('pointermove',function(e){rec(e);var c=(e.getCoalescedEvents?e.getCoalescedEvents().length:1)||1;coal.push(c);var t=performance.now(),l=pts[pts.length-1];if(l&&Math.hypot(e.clientX-l.x,e.clientY-l.y)>400&&t-l.t<20)tele++;pts.push({x:e.clientX,y:e.clientY,t:t});},true);
addEventListener('pointerdown',rec,true);addEventListener('pointerup',rec,true);
addEventListener('click',function(e){rec(e);var m=document.querySelector('main')||document.body,r=m.getBoundingClientRect();var cx=r.x+r.width/2,cy=r.y+r.height/2,h=Math.hypot(r.width,r.height)/2||1;if(clicks.length<10)clicks.push(Math.round(Math.hypot(e.clientX-cx,e.clientY-cy)/h*1000)/1000);},true);
function stat(p){var len=0,sp=[];for(var i=1;i<p.length;i++){var d=Math.hypot(p[i].x-p[i-1].x,p[i].y-p[i-1].y),dt=p[i].t-p[i-1].t;len+=d;if(dt>0)sp.push(d/dt);}
 var ch=p.length?Math.hypot(p[p.length-1].x-p[0].x,p[p.length-1].y-p[0].y):0,m=sp.reduce(function(a,b){return a+b;},0)/(sp.length||1),v=sp.reduce(function(a,b){return a+(b-m)*(b-m);},0)/(sp.length||1);
 return {n:p.length,pathLen:Math.round(len*10)/10,straightness:len>0?Math.round(ch/len*1000)/1000:1,speedCv:m>0?Math.round(Math.sqrt(v)/m*1000)/1000:0};}
function agg(extra){var s=stat(pts),co=coal.reduce(function(a,b){return a+b;},0)/(coal.length||1);
 var o={durMs:Math.round(performance.now()-t0),events:{n:ev.n,trusted:ev.trusted,untrusted:ev.untrusted,types:Object.keys(ev.types)},seq:{ok:true,firstType:Object.keys(ev.types)[0]||'',violations:0},
 pointer:{n:s.n,pathLen:s.pathLen,straightness:s.straightness,speedCv:s.speedCv,coalesced:Math.round(co*100)/100,teleports:tele},clicks:{n:clicks.length,centerDist:clicks,dwellMs:[]},keys:{n:0},scroll:{n:0},motion:{available:false,samples:0,noise:0},touch:{n:0},drag:{n:0}};
 if(extra)for(var k in extra)o[k]=extra[k];return o;}
`;

/** PoW page script: solves with WebCrypto in 12 ms slices, waits >= 450 ms (a real page shows its wait), posts the answer with the L6 aggregate. */
export const CHALLENGE_SCRIPT = `(function(){
var B=JSON.parse(document.getElementById('ab-boot').textContent);
${L6_JS}
function b64(s){var r=atob(s.replace(/-/g,'+').replace(/_/g,'/'));var u=new Uint8Array(r.length);for(var i=0;i<r.length;i++)u[i]=r.charCodeAt(i);return u;}
function lz(u){var n=0;for(var i=0;i<u.length;i++){if(u[i]===0){n+=8;continue;}n+=Math.clz32(u[i])-24;break;}return n;}
function hex(n){var s='';for(var i=0;i<8;i++){var b=i<4?(n>>>(8*i))&255:0;s+=('0'+b.toString(16)).slice(-2);}return s;}
function solve(seed,bits){var pre=new TextEncoder().encode('ab-pow-1|'),buf=new Uint8Array(pre.length+seed.length+8),dv=new DataView(buf.buffer),off=pre.length+seed.length,n=0,h=0;
 buf.set(pre,0);buf.set(seed,pre.length);
 return new Promise(function(resolve){(function step(){var end=Date.now()+12;(function loop(){dv.setUint32(off,n>>>0,true);dv.setUint32(off+4,0,true);h++;
  return crypto.subtle.digest('SHA-256',buf).then(function(d){if(lz(new Uint8Array(d))>=bits){resolve({n:n,h:h});return;}n++;if(Date.now()<end)return loop();setTimeout(step,0);});})();})();});}
var ts=performance.now();
solve(b64(B.s),B.b).then(function(r){var ms=Math.round(performance.now()-ts),wait=Math.max(0,450-(performance.now()-t0));
 setTimeout(function(){fetch(B.v,{method:'POST',credentials:'same-origin',headers:{'content-type':'application/json'},body:JSON.stringify({v:1,t:B.t,n:hex(r.n),ms:ms,h:r.h,l6:agg()})})
  .then(function(x){return x.json();}).then(function(j){if(j&&j.u)location.replace(j.u);});},wait);});
})();`;

/** Puzzle page script: a slider (drag the handle to the end of the track), pointer events only. */
export const PUZZLE_SCRIPT = `(function(){
var B=JSON.parse(document.getElementById('ab-boot').textContent);
${L6_JS}
var tr=document.getElementById('track'),hd=document.getElementById('ab-handle'),down=false,dx=0,dpts=[],ds=0,left=0,over=0;
function max(){return tr.clientWidth-hd.offsetWidth;}
hd.addEventListener('pointerdown',function(e){down=true;dx=e.clientX-left;ds=performance.now();dpts=[];hd.setPointerCapture&&hd.setPointerCapture(e.pointerId);e.preventDefault();});
addEventListener('pointermove',function(e){if(!down)return;left=Math.max(0,Math.min(max()+8,e.clientX-dx));if(left>max())over++;hd.style.left=Math.min(left,max())+'px';dpts.push({x:e.clientX,y:e.clientY,t:performance.now()});});
addEventListener('pointerup',function(){if(!down)return;down=false;var f=Math.min(left,max())/(max()||1),s=stat(dpts);
 fetch('/__ab/c/puzzle',{method:'POST',credentials:'same-origin',headers:{'content-type':'application/json'},body:JSON.stringify({v:1,t:B.t,x:Math.round(f*1000)/1000,l6:agg({drag:{n:s.n,pathLen:s.pathLen,straightness:s.straightness,speedCv:s.speedCv,overshoots:over,durMs:Math.round(performance.now()-ds)}})})})
 .then(function(x){return x.json();}).then(function(j){if(j&&j.u)location.replace(j.u);});});
})();`;

/** Landing beacon (`/__ab/b.js`): records the L6 aggregate for <= 30 s or until pagehide and sends ONE sendBeacon. */
export const BEACON_SCRIPT = `(function(){
var cur=document.currentScript,origin=cur&&cur.src?new URL(cur.src).origin:'';
var cid=null;try{new URL(location.href).searchParams.forEach(function(v){if(/^[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]{16}$/.test(v))cid=v;});}catch(e){}
if(!cid)return;
${L6_JS}
var sent=false,views=1;
function send(){if(sent)return;sent=true;var b=JSON.stringify({v:1,cid:cid,l6:agg(),nav:{views:views,dwellMs:Math.round(performance.now()-t0),visible:document.visibilityState==='visible'}});
 try{navigator.sendBeacon(origin+'/__ab/b/collect',new Blob([b],{type:'text/plain'}));}catch(e){}}
addEventListener('pagehide',send);document.addEventListener('visibilitychange',function(){if(document.visibilityState==='hidden')send();});
setTimeout(send,30000);
})();`;

// ---------------------------------------------------------------- pages

const HEAD = (title: string): string => `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="robots" content="noindex"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${title}</title>`;

/** Hidden honeypot anchors (16.4): hidden, aria-hidden, tabindex -1, rel=nofollow. */
export function honeypotAnchors(token: string): string {
  // the page CSPs (default-src 'none') block inline style attributes, so the mock hides both anchors with the `hidden` attribute
  return `<a href="/__ab/hp/${token}" hidden aria-hidden="true" tabindex="-1" rel="nofollow">more</a><a href="/__ab/hp/${token}x" hidden aria-hidden="true" tabindex="-1" rel="nofollow">archive</a>`;
}

const powPage = (nonce: string, boot: Record<string, unknown>, hp: string): string =>
  `${HEAD("Checking your browser")}</head><body><main style="font-family:sans-serif;max-width:480px;margin:80px auto"><p>Checking your browser&hellip;</p><noscript><p>JavaScript is required to continue.</p></noscript></main>${hp}
<script id="ab-boot" type="application/json">${JSON.stringify(boot).replace(/</g, "\\u003c")}</script>
<script nonce="${nonce}" src="/__ab/c/mock1.js" defer></script></body></html>`;

const puzzlePage = (nonce: string, boot: Record<string, unknown>, hp: string): string =>
  `${HEAD("Quick check")}<style nonce="${nonce}">#track{position:relative;width:300px;height:36px;background:#ddd;border-radius:18px;margin:24px 0}#ab-handle{position:absolute;left:0;top:2px;width:32px;height:32px;border-radius:16px;background:#1a73e8;touch-action:none;cursor:grab}</style></head><body><main style="font-family:sans-serif;max-width:480px;margin:80px auto"><p>Drag the handle to the end of the track.</p><img src="/__ab/c/z.png?t=${encodeURIComponent(String(boot["t"] ?? "").slice(0, 40))}" width="1" height="1" alt=""><div id="track"><div id="ab-handle" data-ab-handle role="slider" aria-valuemin="0" aria-valuemax="100" aria-valuenow="0" tabindex="0"></div></div><p><a href="/__ab/c/p?t=${encodeURIComponent(String(boot["pt"] ?? ""))}">Use the accessible alternative</a></p></main>${hp}
<script id="ab-boot" type="application/json">${JSON.stringify(boot).replace(/</g, "\\u003c")}</script>
<script nonce="${nonce}" src="/__ab/c/mock1.z.js" defer></script></body></html>`;

/** Generated decoy (16.4): generic, deterministic per seed, no external resources, links to further /__ab/d/<seed'> pages. */
export function decoyPage(seed: string): string {
  const h = createHash("sha256").update(seed).digest();
  const kinds = ["Catalogue", "Listing", "Search results", "Article"] as const;
  const kind = kinds[h[0]! % kinds.length] as (typeof kinds)[number];
  const words = ["alpine", "harbor", "linen", "copper", "meadow", "atlas", "ember", "willow", "quartz", "lantern", "river", "cedar"];
  const w = (i: number): string => words[h[i % h.length]! % words.length] as string;
  const items = [0, 1, 2, 3, 4].map((i) => `<li><a href="/__ab/d/${h.subarray(5 + i, 9 + i).toString("hex")}">${w(i + 1)} ${w(i + 4)} no. ${h[i + 10]}</a></li>`).join("");
  return `${HEAD(`${kind} - ${w(1)}`)}</head><body><main style="font-family:sans-serif;max-width:640px;margin:40px auto"><h1>${kind}: ${w(2)} ${w(3)}</h1><p>A selection of ${w(5)} and ${w(6)} items.</p><ul>${items}</ul></main></body></html>`;
}

// ---------------------------------------------------------------- state

interface PowSnap {
  rid: string;
  slug: string;
  lid: string;
  ip: string;
  mode: Mode;
  prior: MockSignal[];
  from: "request" | "sensor";
  issuedMs: number;
  bits: number;
  alg: PowAlg;
  seed: string;
  deviceId: string;
  /** puzzle snapshot only */
  puzzle?: boolean;
}

interface CidEntry {
  lid: string;
  org: string;
  dh: string;
  kid: string;
  did: string;
  iph: string;
  destHost: string;
  rid: string;
  ts: number;
}

export interface Conversion {
  requestId: string;
  linkId: string;
  value: number;
  currency: string;
  conversionId: string;
  source: "pixel" | "postback";
}

export interface RequestCtx {
  cfg: LinkConfig;
  headers: Record<string, string | undefined>;
  ip: string;
  deviceId: string;
  authority: string;
  whitelisted: boolean;
}

export interface M3Host {
  tokenKey: Buffer;
  push: (d: DevDecision) => void;
  links: Map<string, LinkConfig>;
  ipHash: (ip: string) => string;
  makeClearance: (did: string, iph: string) => string;
  clientIp: (req: IncomingMessage) => string;
  cookies: (h: string | undefined) => Record<string, string>;
  secure: string;
}

const readBody = async (req: IncomingMessage, max = 32768): Promise<string> => {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const c of req) {
    size += (c as Buffer).length;
    if (size > max) break;
    chunks.push(c as Buffer);
  }
  return Buffer.concat(chunks).toString("utf8");
};

const sigmoidRisk = (sigs: MockSignal[]): number => 100 / (1 + Math.exp(-(BIAS + sigs.reduce((s, x) => s + x.points, 0))));
const round1 = (n: number): number => Math.round(n * 10) / 10;

/** The M3 state machine of the mock edge. */
export class MockM3 {
  readonly opts: Required<Pick<M3Options, "variants" | "interactiveEnabled" | "powBits" | "powAlg" | "botAuthFetch">> & M3Options;
  readonly conversions: Conversion[] = [];
  private readonly pow = new Map<string, PowSnap>();
  private readonly cids = new Map<string, CidEntry>();
  /** ip -> last challenge-script fetch (a farm never loads the page script). */
  private readonly scripts = new Map<string, number>();
  scriptSeen(ip: string, since: number): boolean {
    return (this.scripts.get(ip) ?? 0) >= since - 1000;
  }
  private readonly beaconSeen = new Set<string>();
  private readonly hpDevice = new Set<string>();
  private readonly hpIp = new Set<string>();
  private readonly decoyDevice = new Set<string>();
  private readonly ipDevices = new Map<string, Set<string>>();
  private readonly nav = new Map<string, { t: number; slug: string; notFound: boolean }[]>();
  private readonly dirCache = new Map<string, { keys: { kty?: string; crv?: string; x?: string }[]; at: number }>();
  private readonly dirFetching = new Set<string>();
  private readonly kidDevices = new Map<string, { dh: Set<string>; fam: Set<string> }>();
  private readonly loginFail = new Map<string, { users: Set<string>; n: number }>();
  private readonly spray = new Map<string, Set<string>>();
  /** Counters for the self-test and unit tests. */
  readonly stats = { powPages: 0, puzzlePages: 0, beacons: 0, honeypotHits: 0, decoyPages: 0, dirFetches: 0 };

  constructor(
    private readonly host: M3Host,
    opts: M3Options = {},
  ) {
    this.opts = { variants: false, interactiveEnabled: true, powBits: 12, powAlg: "sha256", botAuthFetch: true, ...opts };
  }

  // ---- variants ----
  variantSalt(id: number): string {
    return hmac(this.host.tokenKey, `variant|${id}`).subarray(0, 4).toString("hex");
  }
  pickVariant(): number | undefined {
    return this.opts.variants ? randomBytes(1)[0]! % VARIANTS : undefined;
  }

  // ---- signed tickets (sensor ticket format, own domain) ----
  private signTicket(domain: string, body: object): string {
    const json = JSON.stringify(body);
    return `${b64u(json)}.${b64u(hmac(this.host.tokenKey, `${domain}${json}`))}`;
  }
  private checkTicket(domain: string, t: string): Record<string, unknown> | undefined {
    const [a, sig] = t.split(".");
    if (!a || !sig) return undefined;
    const json = Buffer.from(a, "base64url").toString("utf8");
    const want = hmac(this.host.tokenKey, `${domain}${json}`);
    const got = Buffer.from(sig, "base64url");
    if (got.length !== want.length || !got.equals(want)) return undefined;
    try {
      const b = JSON.parse(json) as Record<string, unknown>;
      return typeof b["exp"] === "number" && (b["exp"] as number) >= Math.floor(Date.now() / 1000) ? b : undefined;
    } catch {
      return undefined;
    }
  }

  honeypotToken(rid: string, iph: string): string {
    const json = JSON.stringify({ rid, iph, ts: Date.now() });
    return `${b64u(json)}.${b64u(hmac(this.host.tokenKey, `ab-hp-1|${json}`)).slice(0, 16)}`;
  }
  anchors(rid: string, ip: string): string {
    return honeypotAnchors(this.honeypotToken(rid, this.host.ipHash(ip)));
  }

  // ---- click id ----
  cidFor(rid: string): string {
    return `${b64u(rid)}.${b64u(hmac(this.host.tokenKey, `ab-cid-1|${rid}`)).slice(0, 16)}`;
  }
  private cidValid(cid: string): string | undefined {
    const [a, sig] = cid.split(".");
    if (!a || !sig) return undefined;
    const rid = Buffer.from(a, "base64url").toString("utf8");
    return this.cidFor(rid) === cid ? rid : undefined;
  }
  /** Decorate a destination URL with the click id when the link tracks; remember the click. */
  decorate(url: string, cfg: LinkConfig, rid: string, extra: { dh?: string; kid?: string; did?: string; iph?: string } = {}): string {
    const t = (cfg as LinkConfig & { tracking?: { clickId?: boolean; clickIdParam?: string; beacon?: boolean } }).tracking;
    if (!t || (!t.clickId && !t.beacon)) return url;
    const cid = this.cidFor(rid);
    const u = new URL(url);
    u.searchParams.set(t.clickIdParam ?? "ab_cid", cid);
    this.cids.set(rid, { lid: cfg.id, org: cfg.orgId, dh: extra.dh ?? "", kid: extra.kid ?? "", did: extra.did ?? "", iph: extra.iph ?? "", destHost: u.host, rid, ts: Date.now() });
    return u.toString();
  }

  // ---- request-phase signals ----
  private trusted(cfg: LinkConfig): string[] {
    const t = this.opts.botAuthTrusted;
    return (typeof t === "function" ? t(cfg) : (t ?? [])).map((x) => x.toLowerCase());
  }
  private fetchDirectory(host: string): void {
    if (!this.opts.botAuthFetch || this.dirFetching.has(host) || this.dirCache.has(host)) return;
    this.dirFetching.add(host);
    const [h, port] = host.split(":");
    const req = httpsRequest({ host: h, port: Number(port) || 443, path: "/.well-known/http-message-signatures-directory", method: "GET", rejectUnauthorized: false, timeout: 2000 }, (res) => {
      const chunks: Buffer[] = [];
      res.on("data", (c: Buffer) => chunks.push(c));
      res.on("end", () => {
        this.stats.dirFetches++;
        try {
          const j = JSON.parse(Buffer.concat(chunks).toString("utf8")) as { keys?: { kty?: string; crv?: string; x?: string }[] };
          if (j.keys) this.dirCache.set(host, { keys: j.keys, at: Date.now() });
        } catch {
          /* ignore */
        }
        this.dirFetching.delete(host);
      });
    });
    req.on("error", () => this.dirFetching.delete(host));
    req.on("timeout", () => req.destroy());
    req.end();
  }

  /** Extra request-phase signals: Web Bot Auth, canary, honeypot / decoy flags, navigation (16.3, 16.4). Verified agents and whitelisted clients are exempt from flags. */
  requestSignals(c: RequestCtx): MockSignal[] {
    const out: MockSignal[] = [];
    const h = c.headers;
    const agent = agentHost(h["signature-agent"]);
    if (agent && h["signature-input"] && h["signature"]) {
      const dir = this.dirCache.get(agent);
      if (!dir) this.fetchDirectory(agent); // cache miss: evaluated unsigned, the next request uses the cache
      else {
        const r = verifyRequest({ authority: c.authority, signatureAgent: h["signature-agent"], signatureInput: h["signature-input"], signature: h["signature"], keys: dir.keys });
        if (!r.ok) out.push({ id: "l7.botauth.invalid", points: 2.5, category: "automation_tool" });
        else if (this.trusted(c.cfg).includes(agent)) return [{ id: "l7.botauth.verified", points: -10, veto: "allow", category: "verified_agent" }];
        else out.push({ id: "l7.botauth.declared", points: 3.0, category: "automation_tool" });
      }
    }
    if (c.whitelisted) return out;
    const ipc = classifyIp(c.ip);
    if (this.hpDevice.has(c.deviceId) || (ipc !== "mobile" && this.hpIp.has(this.host.ipHash(c.ip)))) out.push({ id: "l8.honeypot.hit", points: 8, veto: "bot", category: "crawler" });
    if (this.decoyDevice.has(c.deviceId)) out.push({ id: "l8.decoy.followed", points: 8, veto: "bot", category: "crawler" });
    if ((c.cfg as LinkConfig & { canary?: boolean }).canary === true) {
      out.push({ id: "l8.canary.hit", points: 8, veto: "bot", category: "crawler" });
      this.flag(c.deviceId, c.ip);
    }
    const n = this.noteNav(c.ip, c.cfg.slug, false);
    if (n.notFound >= (ipc === "mobile" ? 16 : 8)) out.push({ id: "l8.nav.enumeration", points: 6, category: "scraper" }); // mock weight 6 (architecture: 2.5): the toy bias needs it to decoy on a residential IP
    return out;
  }

  noteNav(ip: string, slug: string, notFound: boolean): { notFound: number; slugs: number } {
    const k = this.host.ipHash(ip);
    const now = Date.now();
    const l = (this.nav.get(k) ?? []).filter((e) => now - e.t < 60_000);
    l.push({ t: now, slug, notFound });
    this.nav.set(k, l.slice(-200));
    return { notFound: l.filter((e) => e.notFound).length, slugs: new Set(l.map((e) => e.slug)).size };
  }

  private flag(deviceId: string, ip: string): void {
    this.hpDevice.add(deviceId);
    const ipc = classifyIp(ip);
    if (ipc === "mobile") return;
    const k = this.host.ipHash(ip);
    const devs = this.ipDevices.get(k) ?? new Set<string>();
    devs.add(deviceId);
    this.ipDevices.set(k, devs);
    if (ipc === "datacenter" || devs.size >= 2) this.hpIp.add(k);
  }

  // ---- sensor phase hooks ----
  /** Validate `vm` and the device key of a decoded payload; returns the new signals (16.3). */
  sensorChecks(payload: Record<string, unknown>, tid: string, variant: number | undefined, ua: string): { sigs: MockSignal[]; kid: string } {
    const sigs: MockSignal[] = [];
    if (this.opts.variants) {
      const vm = payload["vm"] as { var?: number; tok?: string } | undefined;
      if (variant === undefined || !vm || vm.var !== variant || vm.tok !== vmToken(tid, variant, this.variantSalt(variant), payload)) sigs.push({ id: "l3.sensor.invalid", points: 8, veto: "bot", category: "forged_sensor" });
    }
    let kid = "";
    const key = payload["key"] as { kid?: string; jwk?: Record<string, string>; sig?: string } | undefined;
    if (key?.kid && key.jwk && key.sig) {
      const tp = JSON.stringify({ crv: key.jwk["crv"], kty: key.jwk["kty"], x: key.jwk["x"], y: key.jwk["y"] });
      let valid = createHash("sha256").update(tp).digest("base64url").slice(0, 22) === key.kid;
      if (valid) {
        try {
          valid = cryptoVerify("sha256", Buffer.from(`ab-key-1|${tid}`), { key: createPublicKey({ key: key.jwk as never, format: "jwk" }), dsaEncoding: "ieee-p1363" }, Buffer.from(key.sig, "base64url"));
        } catch {
          valid = false;
        }
      }
      if (!valid) sigs.push({ id: "l7.key.invalid", points: 8, veto: "bot", category: "forged_sensor" });
      else {
        kid = key.kid;
        const l4 = payload["l4"] as { canvas?: { h?: string }; webgl?: { renderer?: string }; hw?: { cores?: number; mem?: number }; screen?: { w?: number; h?: number } } | undefined;
        const l5 = payload["l5"] as { tz?: string } | undefined;
        const dh = createHash("sha1").update([l4?.canvas?.h, l4?.webgl?.renderer, l4?.hw?.cores, l4?.hw?.mem, l4?.screen?.w, l4?.screen?.h, l5?.tz].join("|")).digest("hex").slice(0, 12);
        const fam = /OPR\//.test(ua) ? "opera" : /Edg\//.test(ua) ? "edge" : /Firefox\//.test(ua) ? "firefox" : /Chrome\//.test(ua) ? "chrome" : "other";
        const e = this.kidDevices.get(kid) ?? { dh: new Set<string>(), fam: new Set<string>() };
        e.dh.add(dh);
        e.fam.add(fam);
        this.kidDevices.set(kid, e);
        if (e.dh.size >= 3 || e.fam.size >= 2) sigs.push({ id: "l7.key.fp_drift", points: 2.0, category: "antidetect" });
      }
    }
    return { sigs, kid };
  }

  /** The `ml.model` contribution (16.5): a tiny shadow-style log-odds adjustment so the layer tables have an ML row. */
  mlSignal(sigs: MockSignal[]): MockSignal {
    const bad = sigs.some((s) => s.points > 0 && /^l[367]\./.test(s.id));
    return { id: "ml.model", points: bad ? 0.4 : -0.2, category: "ml" };
  }

  // ---- PoW / puzzle issue ----
  issuePow(a: { rid: string; slug: string; lid: string; ip: string; mode: Mode; prior: MockSignal[]; from: "request" | "sensor"; deviceId: string; risk: number }): string {
    const cid = b64u(randomBytes(16));
    const seed = b64u(randomBytes(16));
    const bits = this.opts.powBits + (a.risk >= 70 ? 1 : 0);
    const body = { cid, rid: a.rid, lid: a.lid, iph: this.host.ipHash(a.ip), exp: Math.floor(Date.now() / 1000) + 120, alg: this.opts.powAlg, bits, seed };
    this.pow.set(cid, { rid: a.rid, slug: a.slug, lid: a.lid, ip: a.ip, mode: a.mode, prior: a.prior, from: a.from, issuedMs: Date.now(), bits, alg: this.opts.powAlg, seed, deviceId: a.deviceId });
    return this.signTicket("ab-pow-t1|", body);
  }
  private issuePuzzle(s: PowSnap, prior: MockSignal[]): string {
    const cid = b64u(randomBytes(16));
    this.pow.set(cid, { ...s, prior, puzzle: true, issuedMs: Date.now() });
    return this.signTicket("ab-puz-t1|", { cid, rid: s.rid, lid: s.lid, exp: Math.floor(Date.now() / 1000) + 120 });
  }
  /** The challenge URL answered by the sensor phase / served by the request phase. */
  powUrl(ticket: string): string {
    return `/__ab/c/p?t=${ticket}`;
  }
  powPageHtml(ticket: string, nonce: string, rid: string, ip: string): string {
    this.stats.powPages++;
    const b = decodeTicket(ticket);
    return powPage(nonce, { t: ticket, a: b?.alg, b: b?.bits, s: b?.seed, v: "/__ab/c/verify" }, this.anchors(rid, ip));
  }

  /** Is the interactive puzzle allowed for this link/mode (16.1 step 3)? */
  private puzzleAllowed(cfg: LinkConfig, mode: Mode): boolean {
    return cfg.protection.challengeType === "interactive" && this.opts.interactiveEnabled && mode !== "permissive";
  }

  private finishChallenge(
    s: PowSnap,
    extra: MockSignal[],
    phase: "challenge",
    meta: { powMs?: number; puzzleDone: boolean },
  ): { u: string; action: "ALLOW" | "DECEIVE" | "CHALLENGE"; setClr?: { did: string } } {
    const cfg = this.host.links.get(s.lid);
    const sigs = [...s.prior.filter((x) => !x.id.startsWith("ml.")), ...extra];
    sigs.push(this.mlSignal(sigs));
    const risk = sigmoidRisk(sigs);
    const th = THRESHOLDS[s.mode];
    const bot = sigs.some((x) => x.veto === "bot") || risk >= th.b;
    const band = risk >= th.c || sigs.some((x) => x.id === "l3.auto.cdp" && x.points > 0); // still ambiguous: the escalation floor keeps a cdp client in the band
    const decoy = cfg?.protection.decoyUrl ?? cfg?.orgDefaultDecoyUrl ?? `/__ab/d/${b64u(randomBytes(6))}`;
    const dest = cfg ? destOf(cfg) : decoy;
    let action: "ALLOW" | "DECEIVE" | "CHALLENGE" = bot ? "DECEIVE" : "ALLOW";
    let u = bot ? decoy : dest;
    let outcome = bot ? "decoy" : "destination";
    if (!bot && band && cfg && !meta.puzzleDone && this.puzzleAllowed(cfg, s.mode)) {
      action = "CHALLENGE";
      u = `/__ab/c/z?t=${this.issuePuzzle(s, sigs)}`;
      outcome = "puzzle";
    } else if (!bot && cfg) u = this.decorate(dest, cfg, s.rid, { did: s.deviceId, iph: this.host.ipHash(s.ip) });
    const top = sigs.filter((x) => x.points > 0).sort((a, b) => b.points - a.points)[0];
    this.host.push({
      requestId: s.rid,
      ts: new Date().toISOString(),
      slug: s.slug,
      action,
      outcome,
      risk: round1(risk),
      category: bot ? (top?.category ?? "") : "",
      destinationHost: u.startsWith("/") ? "" : new URL(u).host,
      signals: sigs.filter((x) => x.points !== 0).map((x) => ({ id: x.id, points: x.points, detail: x.id })),
      degraded: [],
      phase,
      powMs: meta.powMs,
      decoyKind: bot && u.startsWith("/__ab/d/") ? "generated" : undefined,
    });
    return { u, action, setClr: action === "ALLOW" ? { did: s.deviceId } : undefined };
  }

  // ---- routes ----
  /** Handle M3 routes. Returns true when the request was answered. */
  async handle(req: IncomingMessage, res: ServerResponse, u: URL, h: Record<string, string | undefined>): Promise<boolean> {
    const p = u.pathname;
    const json = (status: number, body: unknown, extra: Record<string, string | string[]> = {}): void => void res.writeHead(status, { "content-type": "application/json", "cache-control": "no-store", ...extra }).end(JSON.stringify(body));
    const nonce = b64u(randomBytes(9));
    const csp = challengeCsp;
    const page = (html: string, n: string): void =>
      void res.writeHead(200, { "content-type": "text/html; charset=utf-8", "cache-control": "no-store", "content-security-policy": csp(n), "x-robots-tag": "noindex" }).end(html);

    if (p === "/__ab/c/p" && req.method === "GET") {
      const t = u.searchParams.get("t") ?? "";
      const body = this.checkTicket("ab-pow-t1|", t);
      if (!body) return void res.writeHead(404).end("not found"), true;
      const ip = this.host.clientIp(req);
      page(this.powPageHtml(t, nonce, String(body["rid"]), ip), nonce);
      return true;
    }
    if ((p === "/__ab/c/mock1.js" || p === "/__ab/c/mock1.z.js") && req.method === "GET") {
      this.scripts.set(this.host.clientIp(req), Date.now());
      res.writeHead(200, { "content-type": "text/javascript; charset=utf-8", "cache-control": "no-cache" }).end(p.endsWith(".z.js") ? PUZZLE_SCRIPT : CHALLENGE_SCRIPT);
      return true;
    }
    if (p === "/__ab/c/z" && req.method === "GET") {
      const t = u.searchParams.get("t") ?? "";
      const body = this.checkTicket("ab-puz-t1|", t);
      if (!body) return void res.writeHead(404).end("not found"), true;
      this.stats.puzzlePages++;
      page(puzzlePage(nonce, { t, pt: "" }, this.anchors(String(body["rid"]), this.host.clientIp(req))), nonce);
      return true;
    }
    if (p === "/__ab/c/z.png" && req.method === "GET") {
      res.writeHead(200, { "content-type": "image/gif" }).end(GIF);
      return true;
    }
    if (p === "/__ab/c/verify" && req.method === "POST") {
      const raw = await readBody(req, 16384);
      let b: { v?: number; t?: string; n?: string; ms?: number; h?: number; l6?: L6 } = {};
      try {
        b = JSON.parse(raw || "{}") as typeof b;
      } catch {
        /* below */
      }
      if (b.v !== 1 || !b.t) return false; // M1 token verify is handled by the base mock
      const tb = this.checkTicket("ab-pow-t1|", b.t);
      const snap = tb ? this.pow.get(String(tb["cid"])) : undefined;
      if (tb && snap) this.pow.delete(String(tb["cid"])); // GETDEL: single use
      if (!tb || !snap || snap.puzzle) {
        // bad / expired / consumed ticket -> decoy + l7.pow.failed
        const rid = String((tb?.["rid"] as string | undefined) ?? randomUUID());
        const lid = String((tb?.["lid"] as string | undefined) ?? "");
        const cfg = this.host.links.get(lid);
        const fake: PowSnap = { rid, slug: cfg?.slug ?? "", lid, ip: this.host.clientIp(req), mode: (cfg?.protection.mode as Mode) ?? "balanced", prior: [], from: "request", issuedMs: Date.now(), bits: 0, alg: "sha256", seed: "", deviceId: "" };
        const r = this.finishChallenge(fake, [{ id: "l7.pow.failed", points: 3.0, category: "automation" }], "challenge", { puzzleDone: true });
        return json(200, { u: r.u }), true;
      }
      const elapsed = Date.now() - snap.issuedMs;
      const solved = typeof b.n === "string" && verifyPow(snap.alg, snap.seed, snap.bits, b.n);
      const extra: MockSignal[] = [];
      if (!solved) extra.push({ id: "l7.pow.failed", points: 3.0, category: "automation" });
      else if (elapsed < 400 || !this.scriptSeen(snap.ip, snap.issuedMs)) extra.push({ id: "l7.pow.too_fast", points: 2.0, category: "automation" }); // toy: the browser page waits >= 450 ms before posting
      extra.push(...scoreL6(b.l6, "challenge"));
      const r = this.finishChallenge(snap, extra, "challenge", { powMs: elapsed, puzzleDone: false });
      const hdr: Record<string, string | string[]> = {};
      if (r.setClr) hdr["set-cookie"] = [`__ab_clr=${this.host.makeClearance(r.setClr.did, this.host.ipHash(snap.ip))}; Path=/; HttpOnly;${this.host.secure} SameSite=Lax; Max-Age=1800`];
      return json(200, { u: r.u }, hdr), true;
    }
    if (p === "/__ab/c/puzzle" && req.method === "POST") {
      let b: { v?: number; t?: string; x?: number; l6?: L6 } = {};
      try {
        b = JSON.parse((await readBody(req, 16384)) || "{}") as typeof b;
      } catch {
        /* below */
      }
      const tb = b.t ? this.checkTicket("ab-puz-t1|", b.t) : undefined;
      const snap = tb ? this.pow.get(String(tb["cid"])) : undefined;
      if (tb && snap) this.pow.delete(String(tb["cid"]));
      if (!tb || !snap || !snap.puzzle) return json(200, { u: "/__ab/d/" + b64u(randomBytes(6)) }), true;
      const extra: MockSignal[] = [];
      if ((b.x ?? 0) >= 0.95) extra.push({ id: "l7.puzzle.solved", points: -1.0, category: "human" });
      else extra.push({ id: "l7.puzzle.failed", points: 2.5, category: "automation" });
      extra.push(...scoreL6(b.l6, "puzzle"));
      const r = this.finishChallenge(snap, extra, "challenge", { puzzleDone: true });
      const hdr: Record<string, string | string[]> = {};
      if (r.setClr) hdr["set-cookie"] = [`__ab_clr=${this.host.makeClearance(r.setClr.did, this.host.ipHash(snap.ip))}; Path=/; HttpOnly;${this.host.secure} SameSite=Lax; Max-Age=1800`];
      return json(200, { u: r.u }, hdr), true;
    }

    // honeypot / decoy
    if (p.startsWith("/__ab/hp/")) {
      const tok = p.slice("/__ab/hp/".length);
      const [a, sig] = tok.replace(/x$/, "").split(".");
      let rid = "";
      let ok = false;
      try {
        const j = Buffer.from(a ?? "", "base64url").toString("utf8");
        ok = !!sig && b64u(hmac(this.host.tokenKey, `ab-hp-1|${j}`)).slice(0, 16) === sig;
        rid = (JSON.parse(j) as { rid?: string }).rid ?? "";
      } catch {
        /* invalid token: still a plain page (no tell) */
      }
      if (ok) {
        this.stats.honeypotHits++;
        const dev = this.host.cookies(h["cookie"])["__ab_id"] ?? "";
        const ip = this.host.clientIp(req);
        if (dev) this.flag(dev, ip);
        else if (classifyIp(ip) === "datacenter") this.hpIp.add(this.host.ipHash(ip));
        this.host.push({ requestId: rid, ts: new Date().toISOString(), slug: "", action: "ALLOW", outcome: "honeypot", risk: 0, signals: [], degraded: [], phase: "request", eventType: "honeypot" });
      }
      res.writeHead(200, { "content-type": "text/html; charset=utf-8", "cache-control": "no-store", "x-robots-tag": "noindex" }).end(`${HEAD("Archive")}</head><body><p>Nothing here.</p></body></html>`);
      return true;
    }
    if (p.startsWith("/__ab/d/")) {
      this.stats.decoyPages++;
      const dev = this.host.cookies(h["cookie"])["__ab_id"];
      if (dev) this.decoyDevice.add(dev);
      res.writeHead(200, { "content-type": "text/html; charset=utf-8", "cache-control": "no-store", "x-robots-tag": "noindex" }).end(decoyPage(p.slice("/__ab/d/".length)));
      return true;
    }

    // beacon
    if (p === "/__ab/b.js" && req.method === "GET") {
      res.writeHead(200, { "content-type": "text/javascript; charset=utf-8", "cache-control": "public, max-age=3600", "access-control-allow-origin": "*" }).end(BEACON_SCRIPT);
      return true;
    }
    if (p === "/__ab/b/collect") {
      if (req.method === "OPTIONS") return void res.writeHead(204, { "access-control-allow-origin": "*", "access-control-allow-methods": "POST", "access-control-allow-headers": "content-type" }).end(), true;
      if (req.method === "POST") {
        const raw = await readBody(req, 8192);
        res.writeHead(204, { "access-control-allow-origin": "*" }).end(); // 204 always: no oracle
        try {
          const b = JSON.parse(raw) as { v?: number; cid?: string; l6?: L6 };
          const rid = b.cid ? this.cidValid(b.cid) : undefined;
          const entry = rid ? this.cids.get(rid) : undefined;
          const origin = h["origin"];
          if (!rid || !entry || this.beaconSeen.has(rid)) return true;
          if (origin) {
            try {
              if (new URL(origin).host !== entry.destHost) return true;
            } catch {
              return true;
            }
          }
          this.beaconSeen.add(rid);
          this.stats.beacons++;
          const sigs = scoreL6(b.l6, "beacon");
          const risk = sigmoidRisk(sigs);
          this.host.push({
            requestId: rid,
            ts: new Date().toISOString(),
            slug: this.host.links.get(entry.lid)?.slug ?? "",
            action: "ALLOW",
            outcome: "destination",
            risk: round1(risk),
            signals: sigs.filter((x) => x.points !== 0).map((x) => ({ id: x.id, points: x.points, detail: x.id })),
            degraded: [],
            phase: "beacon",
            eventType: "behavior",
          });
        } catch {
          /* ignored */
        }
        return true;
      }
    }

    // conversions
    if (p === "/__ab/px" && req.method === "GET") {
      const rid = this.cidValid(u.searchParams.get("cid") ?? "");
      const e = rid ? this.cids.get(rid) : undefined;
      if (rid && e) {
        this.conversions.push({ requestId: rid, linkId: e.lid, value: Number(u.searchParams.get("v") ?? 0) || 0, currency: u.searchParams.get("c") ?? "", conversionId: u.searchParams.get("id") ?? rid, source: "pixel" });
      }
      res.writeHead(200, { "content-type": "image/gif", "cache-control": "no-store" }).end(GIF);
      return true;
    }
    if (p === "/__ab/dev/conversions" && req.method === "GET") return json(200, this.conversions), true;
    if (p === "/v1/conversions" && req.method === "POST") {
      if (!this.apiOk(h)) return json(401, { error: { code: "unauthorized" } }), true;
      let b: { clickId?: string; value?: number; currency?: string; conversionId?: string } = {};
      try {
        b = JSON.parse((await readBody(req, 4096)) || "{}") as typeof b;
      } catch {
        return json(400, { error: { code: "bad_request" } }), true;
      }
      const rid = b.clickId ? this.cidValid(b.clickId) : undefined;
      const e = rid ? this.cids.get(rid) : undefined;
      if (!rid || !e) return json(404, { error: { code: "not_found" } }), true;
      const id = b.conversionId ?? rid;
      if (!this.conversions.some((c) => c.requestId === rid && c.conversionId === id)) this.conversions.push({ requestId: rid, linkId: e.lid, value: b.value ?? 0, currency: b.currency ?? "", conversionId: id, source: "postback" });
      return json(202, { requestId: rid, conversionId: id }), true;
    }

    // credential abuse (toy)
    if (p === "/v1/risk/login" && req.method === "POST") {
      if (!this.apiOk(h)) return json(401, { error: { code: "unauthorized" } }), true;
      let b: { username?: string; ip?: string; ipHash?: string; outcome?: string; passwordFingerprint?: string } = {};
      try {
        b = JSON.parse((await readBody(req, 4096)) || "{}") as typeof b;
      } catch {
        return json(400, { error: { code: "bad_request" } }), true;
      }
      if (!b.username || !b.outcome) return json(400, { error: { code: "bad_request" } }), true;
      const src = b.ip ?? b.ipHash ?? "";
      const e = this.loginFail.get(src) ?? { users: new Set<string>(), n: 0 };
      if (b.outcome === "failure") {
        e.n++;
        e.users.add(b.username);
        this.loginFail.set(src, e);
      }
      const fp = b.passwordFingerprint ?? "";
      const sp = this.spray.get(fp) ?? new Set<string>();
      if (fp && b.outcome === "failure") {
        sp.add(b.username);
        this.spray.set(fp, sp);
      }
      const flags: string[] = [];
      if (sp.size >= 5) flags.push("spray");
      if (e.users.size >= 6 && e.n >= 10) flags.push("stuffing");
      if (e.n >= 8) flags.push("velocity");
      const risk = Math.min(100, flags.length * 35 + (e.n >= 20 ? 20 : 0));
      const action = risk >= 70 ? "block" : risk >= 35 ? "challenge" : "allow";
      return json(200, { risk, flags, action, requestId: randomUUID() }), true;
    }
    if (p === "/v1/auth/login" && req.method === "POST") {
      let b: { email?: string; password?: string } = {};
      try {
        b = JSON.parse((await readBody(req, 4096)) || "{}") as typeof b;
      } catch {
        return json(400, { error: { code: "bad_request" } }), true;
      }
      const ip = h["x-ab-test-client-ip"] ?? this.host.clientIp(req);
      const e = this.loginFail.get(`p:${ip}`) ?? { users: new Set<string>(), n: 0 };
      e.n++;
      e.users.add(b.email ?? "");
      this.loginFail.set(`p:${ip}`, e);
      const pw = createHash("sha256").update(b.password ?? "").digest("hex").slice(0, 16);
      const sp = this.spray.get(`p:${pw}`) ?? new Set<string>();
      sp.add(b.email ?? "");
      this.spray.set(`p:${pw}`, sp);
      if (sp.size >= 5) return json(429, { error: { code: "password_spray" } }, { "retry-after": "60" }), true;
      if (e.n > 10) return json(429, { error: { code: "rate_limited" } }, { "retry-after": "60" }), true;
      return json(401, { error: { code: "invalid_credentials" } }), true;
    }
    return false;
  }

  private apiOk(h: Record<string, string | undefined>): boolean {
    const a = h["authorization"] ?? "";
    const k = a.replace(/^Bearer\s+/i, "");
    return !!k && (!this.opts.apiKey || k === this.opts.apiKey);
  }
}

function destOf(cfg: LinkConfig): string {
  const rules = [...((cfg.targeting ?? []) as { priority: number; match?: Record<string, unknown>; destinationUrl: string }[])].sort((a, b) => b.priority - a.priority);
  return rules.find((r) => !r.match || Object.keys(r.match).length === 0)?.destinationUrl ?? cfg.destinationUrl;
}
