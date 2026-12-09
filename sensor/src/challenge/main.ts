import type { Behavior } from "@antibot/contracts";
import { startBehavior } from "../behavior/index.js";
import { solvePow, expectedHashes } from "./pow.js";
import { runPuzzle } from "./puzzle.js";
import type { PowBoot, PuzzleBoot } from "./types.js";

/** Challenge page script (PoW and puzzle pages share it; the boot block decides). Runs under the exact challenge CSP. Never throws to the page. */
(function () {
  const statusEl = (): HTMLElement | null => document.getElementById("ab-status");
  const say = (s: string): void => {
    const el = statusEl();
    if (el) el.textContent = s;
  };
  let boot: PowBoot & PuzzleBoot;
  try {
    boot = JSON.parse((document.getElementById("ab-boot") as HTMLElement).textContent || "") as PowBoot & PuzzleBoot;
  } catch {
    return;
  }
  const behavior = startBehavior();

  async function post(url: string, body: Record<string, unknown>): Promise<string | null> {
    for (let attempt = 0; attempt < 2; attempt++) {
      try {
        const r = await fetch(url, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body), credentials: "same-origin", cache: "no-store" });
        if (!r.ok) throw new Error("http " + r.status);
        const j = (await r.json()) as { u?: unknown };
        if (typeof j.u === "string" && j.u) return j.u;
      } catch {
        /* retry once */
      }
    }
    return null;
  }
  const finish = async (url: string, body: Record<string, unknown>): Promise<void> => {
    const l6: Behavior = behavior.snapshot();
    behavior.stop();
    const u = await post(url, { v: 1, ...body, l6 });
    if (u) location.replace(u);
    else say("Something went wrong. Please reload the page.");
  };

  if (typeof boot.img === "string" && boot.img) {
    void runPuzzle(boot, behavior, say, finish).catch(() => say("Something went wrong. Please reload the page."));
    return;
  }

  const reduced = typeof matchMedia === "function" && matchMedia("(prefers-reduced-motion: reduce)").matches;
  const total = expectedHashes(boot.alg, boot.bits);
  let lastText = "";
  let lastAt = 0;
  const progress = (h: number): void => {
    const pct = Math.min(99, Math.floor((h / total) * 100));
    const shown = reduced ? Math.floor(pct / 25) * 25 : pct;
    const now = performance.now();
    if (now - lastAt < (reduced ? 1000 : 250)) return;
    const text = "Checking your browser… " + shown + "%";
    if (text !== lastText) say(text);
    lastText = text;
    lastAt = now;
  };
  solvePow(boot, progress).then(
    (s) => finish(boot.v, { t: boot.t, n: s.n, ms: s.ms, h: s.h }),
    () => say("This check could not run in your browser. Please reload the page."),
  );
})();
