# T-062: L6 timing-robust synthetic pointer evidence (architecture 18.4)

## Method (window-free, headless, no Docker stack)
`collect.mts` drives the harness trajectories (`linear`, `bezier`, `replay` from `testing/harness/src/clients/trajectory.ts`, the same
paths as the `mouse-*` profiles, on the PoW wait and the puzzle drag) through real headless Chromium with CDP
`Input.dispatchMouseEvent`, records the pointer events the page really receives (real timestamps, real coalesced length), and feeds them into
the **real sensor recorder** (`sensor/src/behavior/recorder.ts`). 12 runs per profile and scene. The resulting l6 aggregates
(`aggregates.json`) are replayed through the Go collector by `go run ./decision/cmd/l6eval docs/reports/m5/l6/aggregates.json`.
"Before" = the same aggregates with `stepCv` / `turnMax` removed (this is exactly the pre-18.4 rule set, since the new fields are optional);
"after" = with them. A `human-model` row (minimum-jerk bowed path with tremor, also dispatched through CDP) and the committed real-browser
example payload are included as human-shaped references.

## Result (`firing-table.md`)
| profile / scene | runs | linear before | linear after | synthetic after |
|---|---|---|---|---|
| mouse-linear / pow-wait | 12 | 0 | 12 | 12 |
| mouse-linear / puzzle-drag | 12 | 0 | 12 | 12 |
| mouse-bezier / pow-wait | 12 | 0 | 0 | 0 |
| mouse-bezier / puzzle-drag | 12 | 0 | 0 | 0 |
| mouse-replay / pow-wait | 12 | 0 | 0 | 0 |
| mouse-replay / puzzle-drag | 12 | 0 | 0 | 0 |
| human-model (CDP) / both scenes | 24 | 0 | 0 | 0 |
| example-human payload | 1 | 0 | 0 | 0 |

Observed aggregates: `mouse-linear` reaches the server with straightness 1, stepCv 0, turnMax 0, **speedCv 0.19-0.58** (jittered CDP arrival
times, the cause of the old 0 % on this profile), coalesced 1. Bezier / replay / human-model have stepCv 0.53-0.64 and turnMax 0.9-3.1 rad
(jitter and overshoot reverse direction), so they stay silent.

## Reading
- The new rules close the gap for the straight-interpolation bot class (`mouse-linear`: 0 -> 100 % in this replay).
- They do **not** and are not meant to catch `mouse-bezier` / `mouse-replay`: those paths are human-shaped; only `l6.pointer.uncoalesced` (0.8) sees them.
- No false positive on the human-shaped paths or on the real-browser example. Real humans (headed batch, architecture 18.6) are still unmeasured:
  per 18.4 the weights are starting values until that batch has run.
