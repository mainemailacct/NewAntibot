#!/usr/bin/env python3
"""Train, calibrate, evaluate and export a bot-scoring model (architecture 16.5).

    python train.py --data dataset.parquet --out-dir models            # real data (export_dataset.py output)
    python train.py --synthetic --out-dir models                        # generated demo/test data (marked synthetic)

Writes ``<out-dir>/<version>/{model.json, model.onnx, meta.json, golden.jsonl, report.md, metrics.json}``.
Deterministic for a fixed seed, data and --created-at. See ml/README.md.
"""
from __future__ import annotations

import argparse
import json
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pandas as pd
import xgboost as xgb
from sklearn.linear_model import LogisticRegression

import dataset
import evaluate
import export
import synthetic
from features import load_features

DEFAULT_PARAMS = {
    "n_estimators": 150, "max_depth": 5, "learning_rate": 0.1, "subsample": 0.8, "colsample_bytree": 0.8,
    "min_child_weight": 2.0, "reg_lambda": 1.0,
}
MAX_TREES, MAX_DEPTH = 200, 6


def fit_platt(margin: np.ndarray, y: np.ndarray, w: np.ndarray) -> tuple[float, float]:
    """Platt scaling on the margin; falls back to identity when the data cannot support it."""
    if len(np.unique(y)) < 2 or len(y) < 50:
        return 1.0, 0.0
    lr = LogisticRegression(C=1e4, max_iter=1000)
    lr.fit(margin.reshape(-1, 1), y, sample_weight=w)
    a, b = float(lr.coef_[0, 0]), float(lr.intercept_[0])
    if not (0.05 <= a <= 20):
        return 1.0, 0.0
    return a, b


def train_model(tr: dataset.Data, ca: dataset.Data, params: dict, seed: int) -> tuple[bytes, dict]:
    """Fit XGBoost on tr, Platt-calibrate on ca; returns (calibrated model.json bytes, info)."""
    if len(np.unique(tr.y)) < 2:
        raise SystemExit("training split needs both bot and human labels")
    p = {**DEFAULT_PARAMS, **params}
    if p["n_estimators"] > MAX_TREES or p["max_depth"] > MAX_DEPTH:
        raise SystemExit(f"n_estimators <= {MAX_TREES} and max_depth <= {MAX_DEPTH} are required")
    clf = xgb.XGBClassifier(objective="binary:logistic", base_score=0.5, tree_method="hist", n_jobs=1, random_state=seed,
                            eval_metric="logloss", **p)
    clf.fit(tr.X, tr.y, sample_weight=tr.w)
    booster = clf.get_booster()
    booster.feature_names = tr.features
    margin = booster.predict(xgb.DMatrix(ca.X, feature_names=tr.features), output_margin=True).astype(np.float64)
    a, b = fit_platt(margin, ca.y, ca.w) if len(ca) else (1.0, 0.0)
    raw = booster.save_raw("json")
    return export.bake_platt(bytes(raw), a, b), {"platt": {"a": a, "b": b}, "params": p}


def run(data: dataset.Data, out_dir: Path, *, seed: int, params: dict, created_at: datetime, synthetic_flag: bool,
        golden_rows: int, train_share: float = 0.7, calib_share: float = 0.1, note: str = "") -> Path:
    features = data.features
    tr, ca, te = dataset.time_split(data, train_share, calib_share)
    model_bytes, info = train_model(tr, ca, params, seed)
    sha = export.sha256_hex(model_bytes)
    version = f"{created_at:%Y%m%d-%H%M}-{sha[:7]}"
    out = Path(out_dir) / version
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True)
    try:
        return _write_model_dir(out, model_bytes, sha, version, data, tr, ca, te, info, seed, created_at,
                                synthetic_flag, golden_rows, note)
    except BaseException:
        shutil.rmtree(out, ignore_errors=True)
        raise


def _write_model_dir(out, model_bytes, sha, version, data, tr, ca, te, info, seed, created_at, synthetic_flag,
                     golden_rows, note) -> Path:
    features = data.features
    (out / "model.json").write_bytes(model_bytes)
    booster = xgb.Booster()
    booster.load_model(str(out / "model.json"))
    importance = booster.get_score(importance_type="total_gain")
    onnx_bytes = export.to_onnx(out / "model.json", len(features))
    (out / "model.onnx").write_bytes(onnx_bytes)
    gX = export.golden_inputs(features, te.X if len(te) else data.X, golden_rows, seed)
    gstats = export.write_golden(out / "golden.jsonl", features, gX, onnx_bytes, booster)
    if gstats["maxAbsProbDiffOnnxVsXgb"] > 1e-5:
        raise SystemExit(f"ONNX vs XGBoost parity failed: {gstats}")
    p_test = booster.predict(xgb.DMatrix(te.X, feature_names=features)).astype(np.float64)
    metrics = evaluate.evaluate(p_test, te, importance)
    ts = lambda a: datetime.fromtimestamp(a / 1e6, tz=timezone.utc).isoformat().replace("+00:00", "Z")  # noqa: E731
    meta = {
        "version": version,
        "sha256": sha,
        "createdAt": created_at.isoformat().replace("+00:00", "Z"),
        "features": features,
        "trainedOn": {
            "from": ts(data.ts[0]) if len(data) else "", "to": ts(data.ts[-1]) if len(data) else "",
            **dataset.describe(data),
            "split": {"train": len(tr), "calibration": len(ca), "test": len(te)},
        },
        "metrics": {
            "rocAuc": metrics["model"]["rocAuc"], "prAuc": metrics["model"]["prAuc"],
            "ruleRocAuc": (metrics["ruleScore"] or {}).get("rocAuc"),
            "humanFpBalancedChallenge": metrics["thresholds"]["balanced"]["model"]["challenge"]["humanFpRate"],
            "botRecallBalancedChallenge": metrics["thresholds"]["balanced"]["model"]["challenge"]["botRecall"],
            "ece": metrics["calibration"]["ece"],
        },
        "thresholds": {k: v for k, v in evaluate.THRESHOLDS.items()},
        "deployable": metrics["deployable"],
        "synthetic": synthetic_flag,
        "seed": seed,
        "params": info["params"],
        "calibration": {"type": "platt", **info["platt"], "baked": True},
        "golden": gstats,
    }
    if note:
        meta["note"] = note
    (out / "meta.json").write_text(json.dumps(meta, indent=1) + "\n", encoding="utf-8", newline="\n")
    (out / "metrics.json").write_text(json.dumps(metrics, indent=1) + "\n", encoding="utf-8", newline="\n")
    (out / "report.md").write_text(evaluate.render_report(meta, metrics), encoding="utf-8", newline="\n")
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--data", help="Parquet from export_dataset.py")
    src.add_argument("--synthetic", action="store_true", help="generate a synthetic labelled dataset (tests/demos)")
    ap.add_argument("--out-dir", default=str(Path(__file__).parent / "models"))
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--rows", type=int, default=20000, help="synthetic rows")
    ap.add_argument("--weak-weight", type=float, default=0.5, help="sample weight of honeypot/canary/conversion labels")
    ap.add_argument("--trees", type=int, default=DEFAULT_PARAMS["n_estimators"])
    ap.add_argument("--depth", type=int, default=DEFAULT_PARAMS["max_depth"])
    ap.add_argument("--learning-rate", type=float, default=DEFAULT_PARAMS["learning_rate"])
    ap.add_argument("--param", action="append", default=[], metavar="KEY=VALUE",
                    help="extra XGBoost parameter (min_child_weight, subsample, colsample_bytree, reg_lambda, ...)")
    ap.add_argument("--train-share", type=float, default=0.7)
    ap.add_argument("--calib-share", type=float, default=0.1)
    ap.add_argument("--golden-rows", type=int, default=600)
    ap.add_argument("--created-at", help="ISO timestamp for the version (default: now UTC)")
    ap.add_argument("--require-deployable", action="store_true", help="exit 3 when the model is not deployable")
    a = ap.parse_args(argv)
    features = load_features()
    if a.synthetic:
        df = synthetic.generate(a.rows, seed=a.seed)
    else:
        df = dataset.read_parquet(a.data)
    data = dataset.build(df, features, a.weak_weight)
    if len(data) < 200:
        print(f"only {len(data)} labelled rows - need at least 200", file=sys.stderr)
        return 2
    created = datetime.fromisoformat(a.created_at.replace("Z", "+00:00")) if a.created_at else datetime.now(timezone.utc)
    extra = {k: float(v) for k, v in (kv.split("=", 1) for kv in a.param)}
    out = run(data, Path(a.out_dir), seed=a.seed,
              params={"n_estimators": a.trees, "max_depth": a.depth, "learning_rate": a.learning_rate, **extra},
              created_at=created.astimezone(timezone.utc), synthetic_flag=a.synthetic, golden_rows=a.golden_rows,
              train_share=a.train_share, calib_share=a.calib_share,
              note="SYNTHETIC data - dev/test only" if a.synthetic else "")
    meta = json.loads((out / "meta.json").read_text(encoding="utf-8"))
    print(f"model {meta['version']} -> {out}  deployable={meta['deployable']}  rocAuc={meta['metrics']['rocAuc'] if meta['metrics']['rocAuc'] is None else format(meta['metrics']['rocAuc'], '.4f')}  "
          f"humanFP@balanced={meta['metrics']['humanFpBalancedChallenge']}")
    return 3 if (a.require_deployable and not meta["deployable"]) else 0


if __name__ == "__main__":
    raise SystemExit(main())
