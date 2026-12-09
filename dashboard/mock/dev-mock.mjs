// Starts the mock API and Next.js dev server wired to it.
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import { dirname, resolve } from "node:path";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const apiPort = process.env.MOCK_PORT ?? "4100";
const webPort = process.env.PORT ?? "3100";
const children = [];

function run(cmd, args, env) {
  const c = spawn(cmd, args, { cwd: root, stdio: "inherit", env: { ...process.env, ...env }, shell: process.platform === "win32" });
  children.push(c);
  c.on("exit", (code) => {
    if (code) console.error(`[dev:mock] ${cmd} exited with ${code}`);
    shutdown(code ?? 0);
  });
}
function shutdown(code = 0) {
  for (const c of children) if (!c.killed) c.kill();
  process.exit(code);
}
process.on("SIGINT", () => shutdown(0));
process.on("SIGTERM", () => shutdown(0));

run("node", ["mock/server.mjs"], { MOCK_PORT: apiPort });
run("npx", ["next", "dev", "-p", webPort], { AB_API_URL: `http://localhost:${apiPort}`, NEXT_TELEMETRY_DISABLED: "1" });
