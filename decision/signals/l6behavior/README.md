# signals/l6behavior

L6 behaviour collector (architecture 16.2, 16.9). Phases: sensor, challenge, beacon. Inline (no I/O, no timeout).
It reads only `rc.Behavior` (set by the edge from the sensor payload `l6`, the PoW/puzzle verify body, or the beacon).
`nil` behaviour or absent objects emit nothing: absence of input is never suspicious.

| Signal | Weight | Fires when |
|---|---|---|
| `l6.events.untrusted` | 3.0 | `events.untrusted > 0` (not in the beacon phase: operator scripts may dispatch events) |
| `l6.seq.impossible` | 2.0 | `seq.ok == false` or `violations > 0` |
| `l6.pointer.linear` | 1.5 | >= 8 pointer samples, path >= 150 px, straightness >= 0.995 and (speed CV <= 0.10 **or** step CV <= 0.05), no touch input (18.4: step CV is spatial, so CDP timestamp jitter does not hide an interpolated path) |
| `l6.pointer.synthetic` | 1.5 (conf 0.6) | >= 15 samples, mean coalesced length in (0, 1.05], step CV <= 0.10 and largest turning angle <= 0.02 rad, no touch input; needs the optional `stepCv` / `turnMax` fields (old clients: silent) |
| `l6.pointer.teleport` | 1.2 | >= 3 teleports (remote desktops also jump: weak, conf 0.6) |
| `l6.pointer.uncoalesced` | 0.8 | >= 15 samples, path >= 150 px, mean coalesced length in (0, 1.05], no touch (conf 0.5) |
| `l6.click.centered` | 1.0 | >= 2 clicks all within 0.02 of the target centre (full strength at >= 3) |
| `l6.keys.uniform` | 1.5 | >= 8 keys with dwell CV and flight CV both < 0.05 |
| `l6.motion.static` | 1.2 | motion available, >= 20 samples, noise <= 1e-4 (conf 0.5) |
| `l6.drag.robotic` | 2.5 | only when `drag.n >= 5`: instantaneous (<= 60 ms over >= 100 px) or straight (>= 0.995) constant-speed (CV <= 0.1) without overshoot |
| `l6.input.natural` | -1.0 | only when nothing above fired: varied pointer (straightness 0.3-0.985, speed CV >= 0.25, accel CV >= 0.3, curvature entropy >= 0.8, no teleports), real touch (radius/force variance), or varied typing (dwell CV >= 0.15, flight CV >= 0.25) |

Thresholds are conservative and chosen from published human-input statistics (mouse paths rarely exceed 0.97
straightness over 150 px; human drag takes >= 150 ms; touch swipes are straight but have speed CV > 0.3) and from
headless measurements. **T-031's CDP table was not merged when this was written**: re-check the numbers against
`sensor/README.md` once it lands (constants are at the top of `l6behavior.go`).

## False-positive notes / guardrail
Test `TestHumanGuardrail` runs mouse, keyboard-only, touch, accessibility-tool (no pointer), very slow, very fast,
remote desktop, fast and slow drags, trackpads and phone-on-table profiles in every phase: none may add more than
1.5 positive points (`weight x score x confidence`). The weakest rules (teleport, uncoalesced, motion) have low
confidence so that an unlucky human stays below that bound.

## Test / benchmark
`go test ./decision/signals/l6behavior -bench .` - about 1.3 us/op with one allocation (the result slice); the
numbers fluctuate on a loaded machine (the benchmark is the human "mouse" profile).
