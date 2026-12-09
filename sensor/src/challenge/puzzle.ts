import type { BehaviorHandle } from "../behavior/index.js";
import type { PuzzleBoot } from "./types.js";

type Finish = (url: string, body: Record<string, unknown>) => Promise<void>;

/**
 * Slider puzzle: the native range input (arrow keys work), the piece follows it; releasing the pointer or pressing Enter submits.
 * The drag trajectory reaches the edge as `l6.drag` through the behaviour module (capture-phase pointer listeners); the honeypot field
 * stays untouched and is posted as `hp`.
 */
export async function runPuzzle(boot: PuzzleBoot, _behavior: BehaviorHandle, say: (s: string) => void, finish: Finish): Promise<void> {
  const slider = document.getElementById("ab-slider") as HTMLInputElement | null;
  const piece = document.getElementById("ab-piece") as HTMLElement | null;
  if (!slider || !piece) throw new Error("puzzle markup");
  // Geometry is applied through CSSOM: the page CSP (style-src nonce) blocks inline style attributes.
  const box = document.getElementById("ab-pz");
  if (box) box.style.width = boot.w + "px";
  piece.style.top = boot.py + "px";
  const t0 = performance.now();
  let sent = false;
  const move = (): void => {
    piece.style.left = slider.value + "px";
  };
  const submit = (): void => {
    if (sent) return;
    sent = true;
    slider.disabled = true;
    say("Checking…");
    const hp = (document.querySelector('input[name="' + boot.hp + '"]') as HTMLInputElement | null)?.value ?? "";
    void finish(boot.v, { t: boot.t, x: Number(slider.value) | 0, ms: Math.round(performance.now() - t0), hp });
  };
  slider.addEventListener("input", move);
  slider.addEventListener("pointerup", submit);
  slider.addEventListener("keydown", (e) => {
    if (e.key === "Enter") submit();
  });
  slider.addEventListener("keyup", (e) => {
    if (e.key.indexOf("Arrow") === 0) say("Press Enter to confirm the position.");
  });
  move();
}
