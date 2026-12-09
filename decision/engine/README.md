# decision/engine

Deterministic, explainable decision engine (architecture §6, §6.1, §6.2).
`types.go` is the contract; `engine.go` implements `New`/`NewWithOptions`,
`explain.go` provides `Explain(Decision) string`, and `enginetest/` holds fakes
(`FakeCollector`, `StaticEnricher`, `StaticWhitelist`).

## Pipeline

1. Enrich (error/panic -> degraded `"enrich"`).
2. Whitelist hit -> `WHITELIST`, `VetoedBy="whitelist"`, no collector runs.
3. All collectors run concurrently under a `CollectorTimeout` deadline. The
   engine stops waiting at the deadline even if a collector ignores its
   context; late results go to a buffered channel and are discarded. Errors,
   panics and timeouts put the collector name into `Degraded`.
4. Per signal: `w = override ?? DefaultWeight`, `pts = w * Score * Confidence`
   (Score/Confidence clamped to [0,1]). Unknown IDs are ignored and counted
   (`Stats.UnknownSignals`, `Observer.UnknownSignal`). Disabled signals add no
   points and carry no veto, but still appear in `Features`.
5. Per layer, positives and negatives are summed separately; if positives
   exceed `LayerCapPos` (4.0) or |negatives| exceed `LayerCapNeg` (2.0) all
   points of that sign in the layer are scaled by `cap/|sum|`. `Points` in
   contributions are the scaled values.
6. `z = Bias + sum(layers) (+ Model.Predict(Features))`, `Risk = 100/(1+e^-z)`.
7. Category = category of the largest positive contribution.

Policy (§6.2): VetoAllow > VetoBot > `Risk >= Bot` > `Risk >= Challenge` > ALLOW.
`ChallengeType=none` turns CHALLENGE into ALLOW; permissive never yields
`interactive`; empty challenge type means `invisible`; empty bot action means
`decoy`. Degraded + would-ALLOW + `Risk >= Challenge-15` -> CHALLENGE. Vetoes
and whitelist are never degraded. A failing model adds `"model"` to `Degraded`.

## Phases (architecture 15.2)

`rc.Phase` empty or `request`: runs collectors without `Phases()` or listing `PhaseRequest`.
`sensor`: runs only collectors listing `PhaseSensor`, then merges `rc.Prior` before layer capping. Each signal
ID is scored once: prior first, then collectors in registration order, first occurrence wins (duplicates are
dropped). Unknown prior IDs are ignored and counted. Whitelist is re-checked; `Decision.Phase` is set
(`request` when empty). Benchmarks: `BenchmarkDecide` (request) and `BenchmarkDecideSensorPhase`
(5 prior + 30 stubbed M2 sensor defs).

## Worked example (balanced, defaults)

Signals: `l1.asn.datacenter` w=2.5, score 1, conf 0.9 -> 2.25;
`l1.ip.open_proxy` w=3, score 1, conf 1 -> 3.0; `l1.asn.residential` (trust)
w=-1.5, score 0.5, conf 1 -> -0.75; `l2.secfetch.missing` w=1.0, score 1,
conf 1 -> 1.0.

- Layer 1 positives: 2.25 + 3.0 = 5.25 > 4.0 -> scale 4/5.25 = 0.7619:
  datacenter 1.714, open_proxy 2.286. Negatives -0.75 (< 2.0, unscaled).
  L1 total = 4.0 - 0.75 = 3.25.
- Layer 2: +1.0.
- `z = -3.0 + 3.25 + 1.0 = 1.25`; `Risk = 100/(1+e^-1.25) = 77.7`.
- Balanced thresholds {45, 80}: 77.7 >= 45 and < 80 -> `CHALLENGE` (invisible).
  Category = `l1.ip.open_proxy`'s category (largest positive).

## Testing

```
go test -race -cover ./decision/engine/...
go test -run xxx -bench Decide -benchmem ./decision/engine/
```
