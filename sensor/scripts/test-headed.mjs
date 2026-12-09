// Runs the sensor browser suite INCLUDING the headed (visible) browser windows. Opt-in only:
//   npm run test:browser:headed -w sensor        (or scripts/check.sh with AB_CHECK_BROWSER=1)
// The default `npm test` / `test:browser` never open a window (headless only).
import { spawn } from "node:child_process";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const vitest = join(root, "..", "node_modules", "vitest", "vitest.mjs");
const child = spawn(process.execPath, [vitest, "run", "test/browser"], {
  cwd: root,
  stdio: "inherit",
  env: { ...process.env, SENSOR_HEADED: "1" },
});
child.on("exit", (code) => process.exit(code ?? 1));
