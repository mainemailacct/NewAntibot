import { createDecipheriv, createHash, createHmac, randomBytes } from "node:crypto";
import { SensorBootId, sensorCsp } from "@antibot/contracts";
import { IP_ENTRIES, cidrContains } from "./ip-data.js";
import type { MockSignal } from "./mock-edge.js";

/**
 * M2 sensor emulation for the mock edge (architecture 15): sensor page + script, ticket, AES-GCM
 * envelope, payload rules. A toy: it validates the harness mechanics and the wire format, not detection quality.
 */

export const SENSOR_BUILD = "mock1";
export const SENSOR_PATH = `/__ab/s/${SENSOR_BUILD}.js`;

/** Default points of the toy sensor signals (override per signal via MockEdgeOptions.sensorWeights; 0 disables). */
export const DEFAULT_SENSOR_WEIGHTS: Record<string, number> = {
  "l3.auto.webdriver": 6,
  "l3.auto.globals": 6,
  "l3.auto.cdp": 3,
  "l3.tamper.native": 3,
  "l3.headless.artifacts": 3,
  "l3.sensor.no_js": 3.6,
  "l3.sensor.no_webcrypto": 1,
  "l3.sensor.invalid": 8,
  "l2.subres.script_missing": 2.5,
  "l2.cookie.not_persisted": 2,
  "l4.canvas.noise": 2.5,
  "l4.gpu.software_renderer": 3,
  "l5.ua.js_mismatch": 3,
  "l5.platform.impossible": 4,
  "l5.lang.header_mismatch": 2.5,
  "l5.tz.geo_mismatch": 2,
};
const VETO_BOT = new Set(["l3.auto.webdriver", "l3.auto.globals", "l3.sensor.invalid"]);

export interface SensorPayload {
  v?: number;
  build?: string;
  dur?: number;
  l3?: { webdriver?: boolean; autoGlobals?: string[]; cdp?: boolean; nativeTamper?: string[]; headless?: { outerZero?: boolean; chromeObj?: boolean; plugins?: number } };
  l4?: { canvas?: { h?: string; noise?: boolean }; webgl?: { vendor?: string; renderer?: string }; hw?: { platform?: string; touch?: number } };
  l5?: { tz?: string; lang?: string; ua?: string };
  [k: string]: unknown;
}

export interface SensorContext {
  /** Request headers of the page request (snapshot). */
  ua: string;
  acceptLanguage: string;
  ip: string;
  scriptSeen: boolean;
  cookiePersisted: boolean;
  encNone: boolean;
}

const COUNTRY: Record<string, string> = { comcast: "US", tmobile: "US", verizon: "US", swisscom: "CH", dtag: "DE", orange: "FR" };
const CONTINENT: Record<string, string> = { US: "America", CH: "Europe", DE: "Europe", FR: "Europe" };

function ipCountry(ip: string): string | undefined {
  for (const [id, e] of Object.entries(IP_ENTRIES)) if (cidrContains(e.cidr, ip)) return COUNTRY[id];
  return undefined;
}

/** Evaluate a decoded payload against the toy rules; returns only the NEW (sensor-phase) signals. */
export function evaluateSensor(p: SensorPayload, c: SensorContext, w: Record<string, number> = DEFAULT_SENSOR_WEIGHTS): MockSignal[] {
  const out: MockSignal[] = [];
  const add = (id: string, category = "automation"): void => {
    const points = w[id] ?? DEFAULT_SENSOR_WEIGHTS[id] ?? 0;
    if (points === 0) return;
    out.push({ id, points, category, ...(VETO_BOT.has(id) ? { veto: "bot" as const } : {}) });
  };
  if (p.l3?.webdriver === true) add("l3.auto.webdriver");
  if ((p.l3?.autoGlobals ?? []).length) add("l3.auto.globals");
  if (p.l3?.cdp) add("l3.auto.cdp");
  if ((p.l3?.nativeTamper ?? []).length) add("l3.tamper.native", "antidetect");
  const h = p.l3?.headless;
  const chromeUa = /chrome\//i.test(c.ua);
  if (h && (h.outerZero || (chromeUa && h.chromeObj === false))) add("l3.headless.artifacts", "headless");
  if (p.l4?.canvas?.noise) add("l4.canvas.noise", "antidetect");
  if (/swiftshader|llvmpipe|software/i.test(p.l4?.webgl?.renderer ?? "")) add("l4.gpu.software_renderer", "headless");
  if (p.l5?.ua !== undefined && p.l5.ua !== c.ua) add("l5.ua.js_mismatch", "spoofed_ua");
  const platform = p.l4?.hw?.platform ?? "";
  if (/iphone|ipad|android/i.test(c.ua) && /^(win|mac|linux)/i.test(platform)) add("l5.platform.impossible", "spoofed_ua");
  const hdr = (c.acceptLanguage.split(",")[0] ?? "").trim().split("-")[0]?.toLowerCase();
  const js = (p.l5?.lang ?? "").split("-")[0]?.toLowerCase();
  if (hdr && js && hdr !== js) add("l5.lang.header_mismatch", "geo_spoof");
  const cc = ipCountry(c.ip);
  const region = p.l5?.tz?.split("/")[0];
  if (cc && region && CONTINENT[cc] && CONTINENT[cc] !== region) add("l5.tz.geo_mismatch", "geo_spoof");
  if (!c.scriptSeen) add("l2.subres.script_missing", "forged_sensor");
  if (!c.cookiePersisted) add("l2.cookie.not_persisted", "forged_sensor");
  if (c.encNone) add("l3.sensor.no_webcrypto");
  return out;
}

export function signalFor(id: string, w: Record<string, number> = DEFAULT_SENSOR_WEIGHTS): MockSignal {
  return { id, points: w[id] ?? DEFAULT_SENSOR_WEIGHTS[id] ?? 3, ...(VETO_BOT.has(id) ? { veto: "bot" as const } : {}), category: "automation" };
}

// ---- ticket / envelope ----
const b64u = (b: Buffer | string): string => Buffer.from(b).toString("base64url");

export interface TicketBody {
  tid: string;
  rid: string;
  lid: string;
  iph: string;
  exp: number;
  /** Polymorphic sensor variant id (architecture 16.3), absent = single bundle. */
  var?: number;
}

export function makeTicket(key: Buffer, body: Omit<TicketBody, "tid" | "exp">, now = Date.now()): { ticket: string; tid: string } {
  const tid = b64u(randomBytes(16));
  const json = JSON.stringify({ tid, ...body, exp: now + 60_000 } satisfies TicketBody);
  return { ticket: `${b64u(json)}.${b64u(createHmac("sha256", key).update(`ab-sensor-t1|${json}`).digest())}`, tid };
}

/** Verify signature and expiry; returns the ticket body or undefined. */
export function verifyTicket(key: Buffer, ticket: string, now = Date.now()): TicketBody | undefined {
  const [a, sig] = ticket.split(".");
  if (!a || !sig) return undefined;
  let json: string;
  try {
    json = Buffer.from(a, "base64url").toString("utf8");
  } catch {
    return undefined;
  }
  const want = createHmac("sha256", key).update(`ab-sensor-t1|${json}`).digest();
  const got = Buffer.from(sig, "base64url");
  if (got.length !== want.length || !got.equals(want)) return undefined;
  try {
    const body = JSON.parse(json) as TicketBody;
    return body.exp >= now && typeof body.tid === "string" ? body : undefined;
  } catch {
    return undefined;
  }
}

export function envelopeKey(key: Buffer, tid: string): Buffer {
  return createHmac("sha256", key).update(`ab-sensor-k1|${tid}`).digest();
}

/** Decrypt an envelope `{v,t,iv,ct}`: AES-256-GCM, AAD = tid, ct = ciphertext || 16-byte tag. */
export function decryptEnvelope(key: Buffer, tid: string, ivB64: string, ctB64: string): SensorPayload | undefined {
  try {
    const ct = Buffer.from(ctB64, "base64");
    const d = createDecipheriv("aes-256-gcm", envelopeKey(key, tid), Buffer.from(ivB64, "base64"));
    d.setAAD(Buffer.from(tid, "utf8"));
    d.setAuthTag(ct.subarray(ct.length - 16));
    const pt = Buffer.concat([d.update(ct.subarray(0, ct.length - 16)), d.final()]);
    return JSON.parse(pt.toString("utf8")) as SensorPayload;
  } catch {
    return undefined;
  }
}

// ---- script and page ----
/** The mock sensor script: collects a small subset of 15.3 and posts the AES-GCM envelope. */
export const SENSOR_SCRIPT = `(function(){/*VM_SALT*/
var B=JSON.parse(document.getElementById('ab-boot').textContent);var t0=performance.now();
function b64(s){var r=atob(s.replace(/-/g,'+').replace(/_/g,'/'));var u=new Uint8Array(r.length);for(var i=0;i<r.length;i++)u[i]=r.charCodeAt(i);return u;}
function enc(u){var s='';for(var i=0;i<u.length;i++)s+=String.fromCharCode(u[i]);return btoa(s);}
function nat(f){try{return /\\[native code\\]/.test(Function.prototype.toString.call(f));}catch(e){return true;}}
function collect(){
var p={v:1,build:'${SENSOR_BUILD}',err:[],l3:{},l4:{},l5:{}};
try{
 p.l3.webdriver=navigator.webdriver===true;
 var g=[],re=/^(\\$?cdc_|__playwright|__pwInitScripts|callPhantom|_phantom|domAutomation|__nightmare|__selenium_unwrapped|__webdriver_|\\$wdc_)/;
 Object.getOwnPropertyNames(window).forEach(function(n){if(re.test(n))g.push(n);});
 Object.getOwnPropertyNames(document).forEach(function(n){if(re.test(n))g.push(n);});
 p.l3.autoGlobals=g;
 var tamper=[];
 var wd=Object.getOwnPropertyDescriptor(Navigator.prototype,'webdriver');
 if(!wd&&('webdriver' in navigator)&&Object.getOwnPropertyDescriptor(navigator,'webdriver'))tamper.push('navigator.webdriver');
 if(wd&&wd.get&&!nat(wd.get))tamper.push('navigator.webdriver');
 if(!nat(HTMLCanvasElement.prototype.toDataURL))tamper.push('canvas.toDataURL');
 if(!nat(CanvasRenderingContext2D.prototype.getImageData))tamper.push('canvas.getImageData');
 p.l3.nativeTamper=tamper;
 p.l3.headless={outerZero:window.outerWidth===0&&window.outerHeight===0,chromeObj:!!window.chrome,plugins:navigator.plugins.length,mimeTypes:navigator.mimeTypes.length,hasFocus:document.hasFocus(),visibility:document.visibilityState};
 p.l3.webcrypto=!!(window.crypto&&crypto.subtle);
 var dbg=false,er=new Error();Object.defineProperty(er,'stack',{get:function(){dbg=true;return '';}});console.debug(er);p.l3.cdp=dbg||window.__ab_harness_cdp===1;
}catch(e){p.err.push('l3:'+e.name);}
try{
 function draw(){var c=document.createElement('canvas');c.width=60;c.height=20;var x=c.getContext('2d');x.fillStyle='#f60';x.fillRect(0,0,60,20);x.fillStyle='#069';x.font='14px Arial';x.fillText('ab-sensor',2,14);return c.toDataURL();}
 var a=draw(),b=draw();var h=0;for(var i=0;i<a.length;i++)h=(h*31+a.charCodeAt(i))|0;
 p.l4.canvas={h:(h>>>0).toString(16),noise:a!==b};
 var gl=document.createElement('canvas').getContext('webgl');
 if(gl){var d=gl.getExtension('WEBGL_debug_renderer_info');if(d)p.l4.webgl={vendor:gl.getParameter(d.UNMASKED_VENDOR_WEBGL),renderer:gl.getParameter(d.UNMASKED_RENDERER_WEBGL)};}
 p.l4.hw={cores:navigator.hardwareConcurrency,mem:navigator.deviceMemory,touch:navigator.maxTouchPoints,platform:navigator.platform};
 p.l4.screen={w:screen.width,h:screen.height,dpr:window.devicePixelRatio,iw:innerWidth,ih:innerHeight};
}catch(e){p.err.push('l4:'+e.name);}
try{
 var u=navigator.userAgentData;
 p.l5={tz:Intl.DateTimeFormat().resolvedOptions().timeZone,tzOffset:new Date().getTimezoneOffset(),lang:navigator.language,langs:Array.prototype.slice.call(navigator.languages||[]),ua:navigator.userAgent};
 if(u)p.l5.uaData={brands:u.brands,mobile:u.mobile,platform:u.platform};
}catch(e){p.err.push('l5:'+e.name);}
p.dur=Math.round(performance.now()-t0);return p;}
function post(body){return fetch('/__ab/s/collect',{method:'POST',credentials:'same-origin',headers:{'content-type':'application/json'},body:JSON.stringify(body)}).then(function(r){return r.json();}).then(function(j){if(j&&j.u)location.replace(j.u);});}
function canon(v){if(Array.isArray(v))return '['+v.map(canon).join(',')+']';if(v&&typeof v==='object')return '{'+Object.keys(v).filter(function(k){return v[k]!==undefined;}).sort().map(function(k){return JSON.stringify(k)+':'+canon(v[k]);}).join(',')+'}';var s=JSON.stringify(v);return s===undefined?'null':s;}
function hexs(buf){return Array.prototype.map.call(new Uint8Array(buf),function(b){return ('0'+b.toString(16)).slice(-2);}).join('');}
function b64u(buf){var s='';var u=new Uint8Array(buf);for(var i=0;i<u.length;i++)s+=String.fromCharCode(u[i]);return btoa(s).replace(/\\+/g,'-').replace(/\\//g,'_').replace(/=+$/,'');}
function sha(s){return crypto.subtle.digest('SHA-256',new TextEncoder().encode(s));}
function getKey(){return new Promise(function(res){try{var rq=indexedDB.open('ab',1);rq.onupgradeneeded=function(){rq.result.createObjectStore('k');};rq.onerror=function(){res(null);};
 rq.onsuccess=function(){var db=rq.result;var g=db.transaction('k','readonly').objectStore('k').get('dev');g.onsuccess=function(){if(g.result)return res(g.result);
  crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},false,['sign']).then(function(kp){var w=db.transaction('k','readwrite');w.objectStore('k').put(kp,'dev');w.oncomplete=function(){res(kp);};w.onerror=function(){res(kp);};},function(){res(null);});};g.onerror=function(){res(null);};};}catch(e){res(null);}});}
function withKey(p,tid){return getKey().then(function(kp){if(!kp)return;return crypto.subtle.exportKey('jwk',kp.publicKey).then(function(j){var jwk={kty:j.kty,crv:j.crv,x:j.x,y:j.y};
 return sha(JSON.stringify({crv:jwk.crv,kty:jwk.kty,x:jwk.x,y:jwk.y})).then(function(d){var kid=b64u(d).slice(0,22);return crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},kp.privateKey,new TextEncoder().encode('ab-key-1|'+tid)).then(function(sg){p.key={kid:kid,jwk:jwk,sig:b64u(sg)};});});});}).catch(function(){});}
function withVm(p,tid){if(typeof B.var!=='number'||typeof VM_SALT==='undefined')return Promise.resolve();return sha(canon(p)).then(function(d){return sha(tid+'|'+B.var+'|'+VM_SALT+'|'+hexs(d));}).then(function(d){p.vm={var:B.var,tok:b64u(d).slice(0,22)};});}
setTimeout(function(){
 var p=collect();var tid=JSON.parse(atob(B.t.split('.')[0].replace(/-/g,'+').replace(/_/g,'/'))).tid;
 if(window.crypto&&crypto.subtle){
  var iv=crypto.getRandomValues(new Uint8Array(12));
  withKey(p,tid).then(function(){return withVm(p,tid);}).then(function(){return crypto.subtle.importKey('raw',b64(B.k),'AES-GCM',false,['encrypt']);}).then(function(k){
   return crypto.subtle.encrypt({name:'AES-GCM',iv:iv,additionalData:new TextEncoder().encode(tid)},k,new TextEncoder().encode(JSON.stringify(p)));
  }).then(function(ct){return post({v:1,t:B.t,iv:enc(iv),ct:enc(new Uint8Array(ct))});});
 }else post({v:1,t:B.t,enc:'none',p:p});
},30);
})();`;

export const SENSOR_HASH = createHash("sha384").update(SENSOR_SCRIPT).digest("base64");

/** Variant-specific sensor script (architecture 16.3): the same script with the variant's salt for the VM token. */
export function variantScript(id: number, salt: string): { path: string; script: string; hash: string } {
  const script = SENSOR_SCRIPT.replace("/*VM_SALT*/", `var VM_SALT=${JSON.stringify(salt)};`);
  return { path: `/__ab/s/${SENSOR_BUILD}.${id}.js`, script, hash: createHash("sha384").update(script).digest("base64") };
}
export const SENSOR_ETAG = `"${createHash("sha1").update(SENSOR_SCRIPT).digest("hex")}"`;

/** The neutral sensor interstitial (architecture 15.4 markup: ab-boot data block, noscript refresh in head + link in body). */
export function sensorPage(ticket: string, keyB64: string, nonce: string, opts: { variant?: { id: number; path: string; hash: string }; extraBody?: string } = {}): string {
  const nojs = `/__ab/s/nojs?t=${encodeURIComponent(ticket)}`;
  const boot = JSON.stringify({ t: ticket, k: keyB64, s: null, ...(opts.variant ? { var: opts.variant.id } : {}) }).replace(/</g, "\u003c");
  const src = opts.variant ? opts.variant.path : SENSOR_PATH;
  const hash = opts.variant ? opts.variant.hash : SENSOR_HASH;
  return `<!doctype html><html><head><meta charset="utf-8"><meta name="robots" content="noindex"><title></title>
<noscript><meta http-equiv="refresh" content="0;url=${nojs}"></noscript></head><body>
<noscript><a href="${nojs}">Continue</a></noscript>${opts.extraBody ?? ""}
<script id="${SensorBootId}" type="application/json">${boot}</script>
<script nonce="${nonce}" src="${src}" integrity="sha384-${hash}" crossorigin="anonymous" defer></script>
</body></html>`;
}

export const SENSOR_CSP = (nonce: string): string => sensorCsp(nonce);
