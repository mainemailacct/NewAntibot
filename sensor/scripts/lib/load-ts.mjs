// Bundle a TypeScript module with esbuild and import it (build scripts and generators reuse the browser code, never a copy).
import { build } from "esbuild";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "../..");

/** Import `rel` (relative to sensor/) as an ES module namespace. */
export async function loadTs(rel) {
  const res = await build({ entryPoints: [join(root, rel)], bundle: true, format: "esm", write: false, target: "es2019", logLevel: "silent" });
  return import("data:text/javascript;base64," + Buffer.from(res.outputFiles[0].text).toString("base64"));
}
