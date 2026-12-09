import { existsSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { parseRawResponse, parseWgetHeaders } from "../http-util.js";
import type { CaseContext, ClientResult, ProfileAvailability } from "../types.js";
import { exec } from "./exec.js";
import { TEST_IP_HEADER, withTestIp } from "./headers.js";

const SCRIPTS = fileURLToPath(new URL("../scripts/", import.meta.url));
const CURL = process.platform === "win32" ? "curl.exe" : "curl";

export const DOCKER_CURL_IMAGE = "curlimages/curl:latest";
export const DOCKER_WGET_IMAGE = "alpine:3.20";

const ok = (): ProfileAvailability => ({ ok: true });
const no = (reason: string): ProfileAvailability => ({ ok: false, reason });

function curlHeaderArgs(ctx: CaseContext, extra: Record<string, string> = {}): string[] {
  const h = withTestIp(extra, ctx.testIp);
  return Object.entries(h).flatMap(([k, v]) => ["-H", `${k}: ${v}`]);
}

export function fromJsonLine(stdout: string, stderr: string, code: number | null, timedOut: boolean): ClientResult {
  const line = stdout.trim().split(/\r?\n/).filter(Boolean).pop();
  if (line) {
    try {
      const j = JSON.parse(line) as ClientResult & { location?: string | null; debug?: string | null };
      const r: ClientResult = {};
      if (j.status) r.status = j.status;
      if (j.location) r.location = j.location;
      if (j.debug) r.debug = j.debug;
      if (j.bodyHead) r.bodyHead = j.bodyHead;
      if (j.error) r.error = j.error;
      return r;
    } catch {
      /* fall through */
    }
  }
  return { error: timedOut ? "timeout" : `exit ${code}: ${stderr.trim().slice(0, 200)}` };
}

export async function probeCommand(cmd: string, args: string[]): Promise<ProfileAvailability> {
  const r = await exec(cmd, args, { timeoutMs: 15000 });
  return r.code === 0 ? ok() : no(`${cmd} not available`);
}

/** curl / curl.exe on the host. */
export const probeHostCurl = (): Promise<ProfileAvailability> => probeCommand(CURL, ["--version"]);
export async function runHostCurl(ctx: CaseContext): Promise<ClientResult> {
  const r = await exec(CURL, ["-sk", "-i", "--max-time", "15", ...(process.platform === "win32" ? ["--ssl-no-revoke"] : []), ...curlHeaderArgs(ctx), ctx.url], { timeoutMs: 20000 });
  if (r.code !== 0 && !r.stdout) return { error: r.timedOut ? "timeout" : `curl exit ${r.code}` };
  return parseRawResponse(r.stdout);
}

/** Rewrite the edge URL for containers: same Host header, connect via the Docker host gateway. */
function connectTo(ctx: CaseContext): { host: string; port: string } {
  const u = new URL(ctx.url);
  return { host: u.hostname, port: u.port || "443" };
}

let dockerChecked: ProfileAvailability | undefined;
export async function probeDocker(image: string): Promise<ProfileAvailability> {
  dockerChecked ??= await (async () => {
    const r = await exec("docker", ["version", "--format", "{{.Server.Version}}"], { timeoutMs: 20000 });
    return r.code === 0 ? ok() : no("docker daemon not reachable");
  })();
  if (!dockerChecked.ok) return dockerChecked;
  const img = await exec("docker", ["image", "inspect", image], { timeoutMs: 20000 });
  return img.code === 0 ? ok() : no(`docker image ${image} not pulled (run npm run setup)`);
}

/** Linux curl in a container reaching the host via host.docker.internal. */
export async function runDockerCurl(ctx: CaseContext): Promise<ClientResult> {
  const { host, port } = connectTo(ctx);
  const args = [
    "run", "--rm", "--add-host", "host.docker.internal:host-gateway", DOCKER_CURL_IMAGE,
    "-sk", "-i", "--max-time", "15", "--connect-to", `${host}:${port}:${ctx.dockerHost}:${port}`,
    ...curlHeaderArgs(ctx), ctx.url,
  ];
  const r = await exec("docker", args, { timeoutMs: 60000 });
  if (!r.stdout) return { error: r.timedOut ? "timeout" : `docker exit ${r.code}: ${r.stderr.trim().slice(0, 160)}` };
  return parseRawResponse(r.stdout);
}

/** busybox wget (alpine) in a container. Follows redirects internally (cannot be disabled); the first response is taken from -S output. */
export async function runDockerWget(ctx: CaseContext): Promise<ClientResult> {
  const u = new URL(ctx.url);
  const target = `${u.protocol}//${ctx.dockerHost}:${u.port}${u.pathname}${u.search}`;
  const hdr = withTestIp({ Host: u.host }, ctx.testIp);
  const args = [
    "run", "--rm", "--add-host", "host.docker.internal:host-gateway", DOCKER_WGET_IMAGE,
    "wget", "-S", "-q", "-T", "15", "--no-check-certificate", "-O", "-",
    ...Object.entries(hdr).flatMap(([k, v]) => ["--header", `${k}: ${v}`]), target,
  ];
  const r = await exec("docker", args, { timeoutMs: 60000 });
  const parsed = parseWgetHeaders(r.stderr);
  if (parsed.status === undefined) return { error: r.timedOut ? "timeout" : `wget exit ${r.code}: ${r.stderr.trim().slice(0, 160)}` };
  if (parsed.status === 200 && r.stdout) parsed.bodyHead = r.stdout.slice(0, 2048);
  return parsed;
}

export function venvPython(root: string): string {
  return process.platform === "win32" ? join(root, ".venv", "Scripts", "python.exe") : join(root, ".venv", "bin", "python");
}

export async function probePython(root: string, lib: "requests" | "httpx"): Promise<ProfileAvailability> {
  const py = venvPython(root);
  if (!existsSync(py)) return no("python venv missing (run npm run setup)");
  const r = await exec(py, ["-c", lib === "httpx" ? "import httpx, h2" : "import requests"], { timeoutMs: 20000 });
  return r.code === 0 ? ok() : no(`python module ${lib} missing in venv (run npm run setup)`);
}

export async function runPython(ctx: CaseContext, lib: "requests" | "httpx", headers: Record<string, string>): Promise<ClientResult> {
  const r = await exec(venvPython(ctx.root), ["-I", join(SCRIPTS, "py_client.py"), lib, ctx.url, JSON.stringify(withTestIp(headers, ctx.testIp))], { timeoutMs: 25000 });
  return fromJsonLine(r.stdout, r.stderr, r.code, r.timedOut);
}

export async function runNode(ctx: CaseContext, lib: "fetch" | "axios", headers: Record<string, string>): Promise<ClientResult> {
  const r = await exec(process.execPath, [join(SCRIPTS, "node-client.mjs"), lib, ctx.url, JSON.stringify(withTestIp(headers, ctx.testIp))], { timeoutMs: 25000 });
  return fromJsonLine(r.stdout, r.stderr, r.code, r.timedOut);
}

export const probeNode = (): Promise<ProfileAvailability> => Promise.resolve(ok());
export const probeAxios = async (): Promise<ProfileAvailability> => {
  try {
    await import("axios");
    return ok();
  } catch {
    return no("axios not installed");
  }
};

let goBin: Promise<string | undefined> | undefined;
/** Build the tiny Go client once into .cache (clients/go has its own go.mod). */
export function buildGoClient(root: string): Promise<string | undefined> {
  goBin ??= (async () => {
    const out = join(root, ".cache", process.platform === "win32" ? "harnessclient.exe" : "harnessclient");
    const r = await exec("go", ["build", "-o", out, "."], { cwd: join(root, "clients", "go"), timeoutMs: 180000 });
    return r.code === 0 && existsSync(out) ? out : undefined;
  })();
  return goBin;
}
export async function probeGo(root: string): Promise<ProfileAvailability> {
  return (await buildGoClient(root)) ? ok() : no("go toolchain missing or build failed");
}
export async function runGo(ctx: CaseContext, headers: Record<string, string>): Promise<ClientResult> {
  const bin = await buildGoClient(ctx.root);
  if (!bin) return { error: "go client not built" };
  const r = await exec(bin, [ctx.url, JSON.stringify(withTestIp(headers, ctx.testIp))], { timeoutMs: 25000 });
  return fromJsonLine(r.stdout, r.stderr, r.code, r.timedOut);
}

export { TEST_IP_HEADER };
