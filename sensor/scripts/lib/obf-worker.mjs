// worker_threads task: obfuscate one bundle. Message in {code, options}, out {code} | {error}.
import JavaScriptObfuscator from "javascript-obfuscator";
import { parentPort } from "node:worker_threads";

parentPort.on("message", ({ id, code, options }) => {
  try {
    parentPort.postMessage({ id, code: JavaScriptObfuscator.obfuscate(code, options).getObfuscatedCode() });
  } catch (e) {
    parentPort.postMessage({ id, error: String(e && e.stack ? e.stack : e) });
  }
});
