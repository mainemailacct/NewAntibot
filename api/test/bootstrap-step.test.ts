import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";

const root = new URL("../../", import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, "$1");
const step = join(root, "scripts", "lib", "ch-migrate-step.sh").replaceAll("\\", "/");
const bash = "bash";

/** Run ch_migrate_step with a fake `docker` that records its calls. */
function run(env: { ingest: boolean; health: string; runRc: number; build: boolean; upFailures?: number }): { rc: number; calls: string[]; out: string } {
  const dir = mkdtempSync(join(tmpdir(), "ab-step-"));
  const log = join(dir, "calls.log").replaceAll("\\", "/");
  const script = `
docker() {
  echo "$*" >> "${log}"
  case "$*" in
    "compose up -d --no-deps clickhouse") n=$(( $(cat "${log}.up" 2>/dev/null || echo 0) + 1 )); echo $n > "${log}.up"; [ $n -le "$FAKE_UP_FAILURES" ] && return 1 ;;
    "compose ps -a -q ingest") [ "$FAKE_INGEST" = 1 ] && echo abc123 ;;
    "compose ps --format {{.Health}} clickhouse") echo "$FAKE_HEALTH" ;;
    "compose run --rm --no-deps api ch-migrate") return "$FAKE_RUN_RC" ;;
  esac
  return 0
}
sleep() { :; }
BUILD="${env.build ? "--build" : ""}"
. "${step}"
ch_migrate_step
`;
  try {
    const r = spawnSync(bash, ["-c", script], {
      encoding: "utf8",
      env: { ...process.env, FAKE_INGEST: env.ingest ? "1" : "0", FAKE_HEALTH: env.health, FAKE_RUN_RC: String(env.runRc), FAKE_UP_FAILURES: String(env.upFailures ?? 0) },
    });
    let calls: string[] = [];
    try {
      calls = readFileSync(log, "utf8").trim().split("\n").filter(Boolean);
    } catch {
      /* no calls */
    }
    return { rc: r.status ?? -1, calls, out: `${r.stdout}${r.stderr}` };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

describe("scripts/lib/ch-migrate-step.sh (bootstrap upgrade step)", () => {
  it("does nothing on a fresh install (no ingest container)", () => {
    const r = run({ ingest: false, health: "healthy", runRc: 0, build: true });
    expect(r.rc).toBe(0);
    expect(r.calls).toEqual(["compose ps -a -q ingest"]);
  });

  it("on an existing stack: stop ingest, build, ClickHouse up, one-shot migrate - in that order", () => {
    const r = run({ ingest: true, health: "healthy", runRc: 0, build: true });
    expect(r.rc).toBe(0);
    expect(r.calls).toEqual([
      "compose ps -a -q ingest",
      "compose stop ingest",
      "compose build api",
      "compose up -d --no-deps clickhouse",
      "compose ps --format {{.Health}} clickhouse",
      "compose run --rm --no-deps api ch-migrate",
    ]);
    expect(r.calls.indexOf("compose stop ingest")).toBeLessThan(r.calls.indexOf("compose run --rm --no-deps api ch-migrate"));
    expect(r.calls.some((c) => c.startsWith("compose up -d") && !c.includes("--no-deps"))).toBe(false); // ingest is not restarted here
  });

  it("--no-build skips the image build", () => {
    expect(run({ ingest: true, health: "healthy", runRc: 0, build: false }).calls).not.toContain("compose build api");
  });

  it("is never fatal: a failing migration or an unhealthy ClickHouse only warns", () => {
    const failed = run({ ingest: true, health: "healthy", runRc: 3, build: false });
    expect(failed.rc).toBe(0);
    expect(failed.out).toMatch(/retry at start/);
    const sick = run({ ingest: true, health: "starting", runRc: 0, build: false });
    expect(sick.rc).toBe(0);
    expect(sick.calls).not.toContain("compose run --rm --no-deps api ch-migrate");
    expect(sick.out).toMatch(/not healthy/);
  });

  it("retries the ClickHouse recreate on a port-release failure (fix-list 23), then migrates", () => {
    const r = run({ ingest: true, health: "healthy", runRc: 0, build: false, upFailures: 2 });
    expect(r.rc).toBe(0);
    expect(r.calls.filter((c) => c === "compose up -d --no-deps clickhouse")).toHaveLength(3);
    expect(r.calls).toContain("compose run --rm --no-deps api ch-migrate");
    expect(r.out).toMatch(/attempt 1\/3/);
  });

  it("gives up after three failed recreates without being fatal and without migrating", () => {
    const r = run({ ingest: true, health: "healthy", runRc: 0, build: false, upFailures: 9 });
    expect(r.rc).toBe(0);
    expect(r.calls.filter((c) => c === "compose up -d --no-deps clickhouse")).toHaveLength(3);
    expect(r.calls).not.toContain("compose run --rm --no-deps api ch-migrate");
    expect(r.out).toMatch(/could not be recreated/);
  });

  it("bootstrap.sh sources the step before bringing the stack up and parses", () => {
    const sh = readFileSync(join(root, "scripts", "bootstrap.sh"), "utf8");
    expect(sh.indexOf("ch_migrate_step")).toBeGreaterThan(0);
    expect(sh.indexOf("ch_migrate_step")).toBeLessThan(sh.indexOf("docker compose up -d $BUILD"));
    for (const f of ["scripts/bootstrap.sh", "scripts/lib/ch-migrate-step.sh"]) {
      expect(spawnSync(bash, ["-n", join(root, f).replaceAll("\\", "/")], { encoding: "utf8" }).status, f).toBe(0);
    }
  });
});
