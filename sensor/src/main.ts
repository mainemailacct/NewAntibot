import { parseBootstrap } from "./envelope.js";
import { buildIdFromDocument, fallback, runSensor } from "./run.js";

// Entry point (IIFE). Never throws to the page.
(function () {
  let boot;
  try {
    const el = document.getElementById("ab-boot");
    boot = parseBootstrap(el ? el.textContent : null);
  } catch {
    return; // no bootstrap block: nothing to do (the <noscript> link / edge timeout handles the visitor)
  }
  const b = boot;
  runSensor(b, buildIdFromDocument()).catch(() => fallback(b.t));
})();
