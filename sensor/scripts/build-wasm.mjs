// Compiles wasm/pow.ts (AssemblyScript) to a WebAssembly binary. Exports `compileWasm()` -> Uint8Array; fails loudly on any compiler error.
import asc from "assemblyscript/asc";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { readFileSync } from "node:fs";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");

/** Compile the PoW kernels; returns the wasm bytes. */
export async function compileWasm() {
  let binary = null;
  let errText = "";
  const { error, stderr } = await asc.main(
    ["pow.ts", "--outFile", "pow.wasm", "--runtime", "stub", "--optimizeLevel", "3", "--shrinkLevel", "1", "--noAssert", "--initialMemory", "24", "--maximumMemory", "64"],
    {
      readFile: (name, baseDir) => {
        try {
          return readFileSync(join(baseDir === "." ? join(root, "wasm") : baseDir, name), "utf8");
        } catch {
          try {
            return readFileSync(name, "utf8");
          } catch {
            return null;
          }
        }
      },
      writeFile: (name, contents) => {
        if (name.endsWith(".wasm")) binary = contents;
      },
      listFiles: () => [],
    },
  );
  errText = stderr?.toString() ?? "";
  if (error || !binary) throw new Error("wasm build failed: " + (error?.message ?? "no output") + "\n" + errText);
  return new Uint8Array(binary);
}

import { pathToFileURL } from "node:url";
if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) {
  const t0 = Date.now();
  const b = await compileWasm();
  console.log(`pow.wasm: ${b.length} bytes in ${Date.now() - t0} ms`);
}
