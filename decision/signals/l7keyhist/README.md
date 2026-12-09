# signals/l7keyhist

Key-history collector (architecture 16.3, 16.9) over `keyhist`. Phases: sensor, challenge. I/O (not inline).
Runs only with attrs `key_status = ok` and a `kid`; otherwise emits nothing.

| Signal | Weight | Fires when |
|---|---|---|
| `l7.key.continuity` | -1.2 | >= 2 human verdicts, >= 2 distinct days, 0 bot verdicts, and no drift |
| `l7.key.bad_history` | 2.0 | >= 3 bot verdicts and bot > 2 x human |
| `l7.key.fp_drift` | 2.0 | >= 3 device hashes **or** >= 2 UA families in 24 h under one kid (anti-detect profiles rotating fingerprints) |

Defaults live in `Config`. A Redis error is returned as a collector error (the engine degrades); it is never a signal.
FP notes: a person using two browsers has two kids (one per profile), so >= 2 UA families under one kid is not
normal browsing; the device hash is only computed when canvas, WebGL and fonts are all present, so a partial probe
run does not create fake "new devices". Test: `go test ./decision/signals/l7keyhist` (miniredis, end-to-end with `keyhist`).
