# ml

Dataset export for model training (Milestone 3 trains on it). Python 3.12.

```
cd ml
python -m venv .venv && .venv/Scripts/pip install -r requirements.txt     # Linux/macOS: .venv/bin/pip
.venv/Scripts/python export_dataset.py --org <orgId> --out dataset.parquet [--from 2026-11-01] [--to 2026-12-01] [--link-id L1] [--labelled-only]
```

Connection: `--host/--port/--secure/--user/--password/--database` or `AB_CLICKHOUSE_URL`, `AB_CLICKHOUSE_USER`, `AB_CLICKHOUSE_PASSWORD` (prefer the env var), `AB_CLICKHOUSE_DB`.
Only the given org is read. The file is streamed in Arrow batches (`--batch-rows`), zstd compressed. An empty range still writes a file with the schema.

## Schema (one row per request)
A row is a request-phase `decision` event joined (ClickHouse `LEFT JOIN`, one sensor event per request) with its sensor-phase event and the **latest** label.
Final verdict = the sensor-phase event if it exists, else the request-phase event (architecture 15.8); M1 `challenge_pass`/`challenge_fail` events with the request's ID count as the final event too.

| column(s) | meaning |
|---|---|
| `ts` (timestamp us UTC), `request_id`, `org_id`, `link_id`, `host`, `slug` | identity of the request |
| `mode`, `challenge_type`, `bot_action`, `engine_version`, `latency_us` | link policy and engine of the request phase |
| `country`, `asn`, `asn_class`, `device_type`, `os`, `browser`, `browser_major`, `in_app`, `tcp_os` | request attributes |
| `ip_hash`, `ja4`, `ja3_hash`, `h2_fp`, `header_fp`, `ua_hash` | fingerprints (hashes only) |
| `request_action`, `request_outcome`, `request_risk`, `request_category`, `request_signals`, `request_features`, `degraded` | request-phase decision; `request_signals` = list<struct{id, layer, score, conf, weight, points}>, `request_features` = map<string, float> |
| `sensor_ran` | a sensor-phase event exists |
| `final_phase`, `final_event_type`, `final_action`, `final_outcome`, `final_risk`, `final_log_odds`, `final_category`, `final_is_human` | final verdict |
| `signals`, `features` | signals and engine features of the final event (sensor phase: prior + new) |
| `device_hash`, `sensor_ms`, `sensor_build` | sensor data ('' / 0 when the sensor did not run) |
| `verified_agent`, `whitelisted` | request-phase flags |
| `verdict` | `human`, `bot`, `verified_agent`, `other`, `unresolved` (sensor page served, no sensor event after 60 s), `pending` (younger than 60 s) |
| `label`, `label_source`, `label_ts`, `label_note` | latest ground-truth label (`human`/`bot`; sources `manual`, `harness`, later `honeypot`/`conversion`); empty string when unlabelled |

`verdict` mirrors the API's definitions (api/README.md, "Metric definitions"). Labels come from `POST /v1/analytics/labels` (manual) and the dev harness (`source: harness`).
Training must use `label`, not `verdict` (the verdict is the engine's own output).

## Test
`npx vitest run test/two-phase.test.ts` (in `api/`) seeds a per-run ClickHouse database `ab_t024b_*`, runs this exporter against it and checks the Parquet content (skipped when `ml/.venv` is missing).

---

# Model training, export and deployment (Milestone 3, T-035)

Pipeline: `export_dataset.py` -> `train.py` (train, calibrate, evaluate, export) -> copy to `AB_MODEL_DIR` -> activate **shadow** -> compare -> activate **active**.

```
cd ml
python -m venv .venv && .venv/Scripts/pip install -r requirements.txt        # Python 3.12; Linux/macOS: .venv/bin/pip
.venv/Scripts/python train.py --data dataset.parquet --out-dir models          # real data
.venv/Scripts/python train.py --synthetic --out-dir models                     # generated demo data (meta.synthetic = true)
.venv/Scripts/python evaluate.py --model-dir models/<version> --data dataset.parquet   # re-evaluate on other data
.venv/Scripts/python -m pytest .                                                # pipeline tests (synthetic, ~1 min)
```
Useful flags: `--seed`, `--weak-weight` (0.5), `--trees` (<= 200), `--depth` (<= 6), `--param key=value`, `--created-at`, `--require-deployable` (exit 3 otherwise).

## Training data and labels
* Features: the frozen list `features.json` (88 signal IDs from `contracts/signal-catalog.json`; regenerate deliberately with `python features.py --freeze`). Value = the signal's `Score*Confidence` in [0,1] from the event `features` map; an absent key is a **missing value** (NaN) that follows the tree's default direction (e.g. rows without a sensor phase have no L3-L7 features).
* Labels: `harness`/`manual` ground truth (weight 1); weak labels `honeypot`/`canary` => bot and `conversion` => human, weight `--weak-weight` (< 1). Unlabelled rows are dropped. Training uses `label`, never the engine `verdict`.
* Split: chronological, 70 % train / 10 % calibration / 20 % test. XGBoost `binary:logistic`, <= 200 trees, depth <= 6, `hist`, single thread, seeded => deterministic. Calibration = Platt scaling on the calibration split, **baked into the model** (leaf values scaled by `a`, base-score logit shifted by `b`), so `model.json`, `model.onnx` and the Go evaluator all output calibrated values.

## Evaluation and the deployability gate
`report.md` / `metrics.json`: ROC-AUC, PR-AUC, human FP rate and bot recall at the strict/balanced/permissive thresholds (challenge and bot level), per-category recall, calibration curve + ECE, comparison with the rule score alone (event `risk`), gain importance. A model is **deployable** only if the human FP rate at the *balanced challenge threshold* (risk >= 45) is <= 1 % on the test split and the test split has >= 50 human labels. Otherwise `meta.json` has `deployable: false` and the report says so; do not activate it.

## Model directory contract
`AB_MODEL_DIR/<version>/` with version `YYYYMMDD-HHMM-<first 7 hex of sha256(model.json)>`:

| file | content |
|---|---|
| `model.json` | XGBoost JSON (gbtree, `binary:logistic`, `learner.feature_names` = the feature list, calibration baked in). Margin = log-odds `logit(p(bot))` |
| `model.onnx` | same model for ONNX Runtime (input `input` float32 [N, F] in `meta.features` order, NaN = missing; output 1 = probabilities) |
| `meta.json` | `{version, sha256 (of model.json), createdAt, features[], trainedOn{from,to,rows,labels{bot,human},split}, metrics{rocAuc,prAuc,ruleRocAuc,humanFpBalancedChallenge,botRecallBalancedChallenge,ece}, thresholds{strict,balanced,permissive: {challenge,bot}}, deployable, synthetic, seed, params, calibration, golden}` |
| `golden.jsonl` | >= 500 lines `{"input": {feature: value \| null}, "onnxProb": p, "margin": z}`; absent key or null = missing |
| `report.md`, `metrics.json` | evaluation |

Only `model.json` is read at runtime (Go package `decision/model`, registry `decision/model/registry`).

## Deployment
1. Copy `models/<version>/` to the `AB_MODEL_DIR` volume (`/app/models` in the edge image, `./ml/models` locally).
2. Activate in **shadow**: set Redis `ab:model:active` = `{"version","sha256","file":"model.json","mode":"shadow"}` (the API's `POST /models/{version}/activate` does this) and publish `{"type":"model.changed"}` on `ab:config:events`. `file` is relative to `AB_MODEL_DIR` (a bare name means `<version>/<file>`). The edge verifies the sha256 before swapping atomically; a refused model leaves the old one active and counts `ab_model_load_errors_total`.
3. Shadow: decisions carry `model_log_odds`/`model_version` with `model_applied=false`; compare model vs rule risk on live traffic (`GET /models/{version}/shadow-metrics`).
4. Active: `mode: "active"`, optionally `activeOrgs: [...]` (orgs not listed keep running shadow; an empty/missing list means every org). The adjustment `clamp(logit(p) - z_rule, -3, +3)` is added to the log-odds and shown as the contribution `ml.model`. A model error degrades the decision (`Degraded: ["model"]`) without adjustment.

## Model card (copy into the version's `report.md` or the release notes)
```
Model <version>         Trained <date>       Owner <team>
Intended use: scoring request-level bot likelihood on <product>; not for individual-level decisions outside the engine.
Data: <from>..<to>, <rows> rows, labels: harness <n>, manual <n>, honeypot/canary <n>, conversion <n>; known gaps: <...>
Metrics (test, chronological): ROC-AUC, PR-AUC, human FP @ balanced, bot recall @ balanced, per-category recall
Limitations: <categories with low recall>, <drift risks>, label noise sources
Fairness/regional checks: human FP by country/ASN class/device: <...>
Rollout: shadow <dates> -> active orgs <...>; rollback = delete ab:model:active / activate previous version
```

## Privacy
Features are derived scores of detection signals (`Score*Confidence`), not raw data: no IPs, user agents, cookies or free text are part of the model input, `model.json`, `golden.jsonl` or reports. The export keeps only hashes (`ip_hash`, `ua_hash`, ...); training reads just `ts`, `features`, `label`, `label_source`, `final_risk`, `final_category`. Synthetic models are generated, contain no user data, and are stamped `synthetic: true`.
