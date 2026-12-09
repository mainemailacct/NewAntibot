import { spawn } from "node:child_process";

export interface ExecResult {
  code: number | null;
  stdout: string;
  stderr: string;
  timedOut: boolean;
}

/** Run a command with a hard timeout; never throws (ENOENT is reported in stderr). */
export function exec(cmd: string, args: string[], opts: { timeoutMs?: number; env?: NodeJS.ProcessEnv; cwd?: string } = {}): Promise<ExecResult> {
  return new Promise((resolve) => {
    let stdout = "";
    let stderr = "";
    let timedOut = false;
    let settled = false;
    const done = (code: number | null): void => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve({ code, stdout, stderr, timedOut });
    };
    const child = spawn(cmd, args, { env: opts.env ?? process.env, cwd: opts.cwd, windowsHide: true, stdio: ["ignore", "pipe", "pipe"] });
    const timer = setTimeout(() => {
      timedOut = true;
      child.kill("SIGKILL");
      done(null);
    }, opts.timeoutMs ?? 30000);
    child.stdout.on("data", (d: Buffer) => {
      if (stdout.length < 1 << 20) stdout += d.toString("utf8");
    });
    child.stderr.on("data", (d: Buffer) => {
      if (stderr.length < 1 << 20) stderr += d.toString("utf8");
    });
    child.on("error", (e) => {
      stderr += String(e.message);
      done(null);
    });
    child.on("close", (code) => done(code));
  });
}
