/**
 * Pointer trajectories for the behaviour bots (architecture 16.2). Pure and seedable so the shapes can be
 * unit-tested: `linear` is the classic constant-speed straight line, `bezier` a ghost-cursor-style cubic curve
 * with ease-in/out, jitter and an overshoot, `replay` plays back a recorded human trajectory fixture.
 */

export interface Pt {
  x: number;
  y: number;
  /** Milliseconds since the start of the movement. */
  t: number;
}

/** Small deterministic PRNG (mulberry32) so tests and replays are reproducible. */
export function rng(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

/** Straight line at constant speed: `steps` equally spaced points, equal time steps. */
export function linear(from: { x: number; y: number }, to: { x: number; y: number }, durationMs: number, steps = 30): Pt[] {
  const out: Pt[] = [];
  for (let i = 0; i <= steps; i++) {
    const f = i / steps;
    out.push({ x: from.x + (to.x - from.x) * f, y: from.y + (to.y - from.y) * f, t: durationMs * f });
  }
  return out;
}

const ease = (f: number): number => (f < 0.5 ? 2 * f * f : 1 - Math.pow(-2 * f + 2, 2) / 2);

/**
 * Cubic Bezier through two random control points (arc proportional to the distance), eased speed, 1-2 px jitter and a
 * small overshoot-and-correct tail: a "human-like" synthetic path in the style of ghost-cursor.
 */
export function bezier(from: { x: number; y: number }, to: { x: number; y: number }, durationMs: number, seed = 1, steps = 48): Pt[] {
  const r = rng(seed);
  const dx = to.x - from.x;
  const dy = to.y - from.y;
  const dist = Math.hypot(dx, dy) || 1;
  const nx = -dy / dist;
  const ny = dx / dist;
  const bend = (r() - 0.5) * dist * 0.5;
  const c1 = { x: from.x + dx * 0.3 + nx * bend, y: from.y + dy * 0.3 + ny * bend };
  const c2 = { x: from.x + dx * 0.7 - nx * bend * 0.6, y: from.y + dy * 0.7 - ny * bend * 0.6 };
  const over = Math.min(12, dist * 0.04);
  const end = { x: to.x + (dx / dist) * over, y: to.y + (dy / dist) * over };
  const out: Pt[] = [];
  let t = 0;
  for (let i = 0; i <= steps; i++) {
    const f = ease(i / steps);
    const u = 1 - f;
    const x = u * u * u * from.x + 3 * u * u * f * c1.x + 3 * u * f * f * c2.x + f * f * f * end.x + (r() - 0.5) * 2;
    const y = u * u * u * from.y + 3 * u * u * f * c1.y + 3 * u * f * f * c2.y + f * f * f * end.y + (r() - 0.5) * 2;
    // slower at both ends: the time step is long where the eased position changes little
    t += (durationMs / steps) * (0.6 + r() * 0.8);
    out.push({ x, y, t });
  }
  // overshoot correction: 3 small steps back to the target
  for (let i = 1; i <= 3; i++) {
    t += 25 + r() * 30;
    out.push({ x: end.x + (to.x - end.x) * (i / 3), y: end.y + (to.y - end.y) * (i / 3), t });
  }
  return out;
}

/** A recorded trajectory (fixture `testdata/trajectory-human-1.json`: points relative to the start, ms since the first sample). */
export interface RecordedTrajectory {
  note: string;
  points: Pt[];
}

/** Scale a recorded relative trajectory so it starts at `from` and ends at `to`; timing is replayed verbatim. */
export function replay(rec: RecordedTrajectory, from: { x: number; y: number }, to: { x: number; y: number }): Pt[] {
  const first = rec.points[0];
  const last = rec.points[rec.points.length - 1];
  if (!first || !last) return [];
  const sx = last.x - first.x || 1;
  const sy = last.y - first.y || 1;
  const kx = (to.x - from.x) / sx;
  const ky = (to.y - from.y) / sy;
  return rec.points.map((p) => ({ x: from.x + (p.x - first.x) * (Number.isFinite(kx) ? kx : 1), y: from.y + (p.y - first.y) * (Number.isFinite(ky) ? ky : 1), t: p.t - first.t }));
}

/** Path length, straightness (chord / length) and speed CV of a trajectory; mirrors the §16.2 aggregates. */
export function stats(pts: Pt[]): { n: number; pathLen: number; straightness: number; speedCv: number } {
  let len = 0;
  const speeds: number[] = [];
  for (let i = 1; i < pts.length; i++) {
    const a = pts[i - 1] as Pt;
    const b = pts[i] as Pt;
    const d = Math.hypot(b.x - a.x, b.y - a.y);
    len += d;
    const dt = b.t - a.t;
    if (dt > 0) speeds.push(d / dt);
  }
  const first = pts[0];
  const last = pts[pts.length - 1];
  const chord = first && last ? Math.hypot(last.x - first.x, last.y - first.y) : 0;
  const mean = speeds.reduce((s, v) => s + v, 0) / (speeds.length || 1);
  const variance = speeds.reduce((s, v) => s + (v - mean) * (v - mean), 0) / (speeds.length || 1);
  return { n: pts.length, pathLen: len, straightness: len > 0 ? chord / len : 1, speedCv: mean > 0 ? Math.sqrt(variance) / mean : 0 };
}

/**
 * Deterministically generate the "recorded" human trajectory shipped in testdata (a fixed-seed minimum-jerk path with
 * tremor, a pause and a correction; the fixture is committed so replays are byte-identical between runs).
 */
export function synthRecorded(seed = 7): RecordedTrajectory {
  const r = rng(seed);
  const pts: Pt[] = [];
  let t = 0;
  const n = 64;
  for (let i = 0; i <= n; i++) {
    const f = i / n;
    const s = 10 * f ** 3 - 15 * f ** 4 + 6 * f ** 5; // minimum jerk
    const arc = Math.sin(f * Math.PI) * 38;
    pts.push({ x: s * 520 + (r() - 0.5) * 1.6, y: s * 140 + arc + (r() - 0.5) * 1.6, t: Math.round(t) });
    t += 11 + r() * 9 + (i > 30 && i < 36 ? 28 : 0);
  }
  return { note: "synthetic stand-in for a recorded human mouse movement (seed 7, minimum-jerk + tremor + a pause); replayed verbatim by input-replay", points: pts };
}
