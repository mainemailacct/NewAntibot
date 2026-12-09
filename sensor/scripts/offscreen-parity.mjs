// T-041 / M3 fix-list item 12: canvas-hash parity and time saving of an OffscreenCanvas worker vs the main-thread canvas probe.
// Headless only (explicit headless: true). Usage: node sensor/scripts/offscreen-parity.mjs [runs=15]
import { chromium, firefox, webkit } from "playwright";

const RUNS = Number(process.argv[2] || 15);
const DRAW = `
function draw(g){
  g.textBaseline = "alphabetic";
  const grad = g.createLinearGradient(0, 0, 240, 70);
  grad.addColorStop(0, "#f60"); grad.addColorStop(0.5, "#069"); grad.addColorStop(1, "#6c0");
  g.fillStyle = grad; g.fillRect(2, 2, 236, 66);
  g.fillStyle = "#102030"; g.font = "16px 'Arial', sans-serif";
  g.fillText("Cwm fjordbank glyphs vext quiz", 6, 22);
  g.font = "italic 13px serif"; g.fillStyle = "rgba(255,255,255,0.75)";
  g.fillText("Sphinx of black quartz, judge my vow 1234567890", 6, 44);
  g.beginPath(); g.arc(190, 40, 22, 0, Math.PI * 1.7, false); g.strokeStyle = "#c0f"; g.lineWidth = 3; g.stroke();
  g.globalCompositeOperation = "multiply"; g.fillStyle = "#f0a";
  g.beginPath(); g.moveTo(10, 60); g.quadraticCurveTo(80, 20, 150, 62); g.closePath(); g.fill();
}`;
const median = (a) => [...a].sort((x, y) => x - y)[Math.floor(a.length / 2)];

async function run(name, type) {
  const browser = await type.launch({ headless: true });
  try {
    const page = await browser.newPage();
    await page.goto("about:blank");
    const r = await page.evaluate(async ({ DRAW, RUNS }) => {
      const mk = new Function(DRAW + "; return draw;");
      const draw = mk();
      const main = [];
      let mainUrl = "";
      for (let i = 0; i < RUNS; i++) {
        const t = performance.now();
        const c = document.createElement("canvas"); c.width = 240; c.height = 70;
        draw(c.getContext("2d"));
        mainUrl = c.toDataURL();
        main.push(performance.now() - t);
      }
      const src = `${DRAW}
        self.onmessage = async () => {
          const t = performance.now();
          const c = new OffscreenCanvas(240, 70); draw(c.getContext("2d"));
          const blob = await c.convertToBlob({ type: "image/png" });
          const buf = new Uint8Array(await blob.arrayBuffer());
          let s = ""; for (let i = 0; i < buf.length; i++) s += String.fromCharCode(buf[i]);
          self.postMessage({ url: "data:image/png;base64," + btoa(s), ms: performance.now() - t });
        };`;
      const url = URL.createObjectURL(new Blob([src], { type: "text/javascript" }));
      const out = { mainUrl, workerOk: false, workerUrl: "", worker: [], wall: [], main };
      if (typeof OffscreenCanvas === "undefined" || typeof OffscreenCanvas.prototype.convertToBlob !== "function") return { ...out, workerOk: false, reason: "no OffscreenCanvas.convertToBlob" };
      for (let i = 0; i < RUNS; i++) {
        const w0 = performance.now();
        const w = new Worker(url);
        const res = await new Promise((ok, no) => { w.onmessage = (e) => ok(e.data); w.onerror = (e) => no(new Error(String(e.message))); w.postMessage(1); }).catch((e) => ({ err: String(e) }));
        w.terminate();
        if (res.err) return { ...out, reason: res.err };
        out.workerUrl = res.url; out.worker.push(res.ms); out.wall.push(performance.now() - w0); out.workerOk = true;
      }
      return out;
    }, { DRAW, RUNS });
    const h = (s) => { let a = 0xdeadbeef, b = 0x41c6ce57; for (let i = 0; i < s.length; i++) { const c = s.charCodeAt(i); a = Math.imul(a ^ c, 2654435761); b = Math.imul(b ^ c, 1597334677); } return (a >>> 0).toString(16) + (b >>> 0).toString(16); };
    const mainMed = median(r.main);
    console.log(JSON.stringify({ engine: name, version: browser.version(), hashMain: h(r.mainUrl), hashWorker: r.workerOk ? h(r.workerUrl) : null, identical: r.workerOk && r.mainUrl === r.workerUrl,
      mainMs_p50: +mainMed.toFixed(2), workerWallMs_p50: r.workerOk ? +median(r.wall).toFixed(2) : null, workerInnerMs_p50: r.workerOk ? +median(r.worker).toFixed(2) : null, reason: r.reason }));
  } finally { await browser.close(); }
}
for (const [n, t] of [["chromium", chromium], ["firefox", firefox], ["webkit", webkit]]) await run(n, t).catch((e) => console.log(JSON.stringify({ engine: n, error: String(e).slice(0, 200) })));
