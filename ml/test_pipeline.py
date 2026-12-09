"""End-to-end pipeline test on synthetic data: train -> evaluate -> export -> golden (+ Parquet round trip)."""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pytest

import dataset
import evaluate
import export
import synthetic
import train
from features import CATALOG_JSON, load_features

CREATED = datetime(2026, 11, 29, 8, 0, tzinfo=timezone.utc)


@pytest.fixture(scope="module")
def synth():
    return dataset.build(synthetic.generate(6000, seed=3), load_features())


@pytest.fixture(scope="module")
def model_dir(synth, tmp_path_factory):
    out = tmp_path_factory.mktemp("models")
    return train.run(synth, out, seed=1, params={"n_estimators": 60, "max_depth": 4}, created_at=CREATED,
                     synthetic_flag=True, golden_rows=520)


def test_features_match_catalogue():
    cat = json.loads(CATALOG_JSON.read_text(encoding="utf-8"))
    assert load_features() == sorted(d["id"] for d in cat)


def test_label_resolution():
    import pandas as pd
    df = pd.DataFrame({
        "ts": pd.to_datetime([1, 2, 3, 4, 5, 6], unit="s", utc=True),
        "features": [{"l3.auto.cdp": 1.0}, None, {}, {}, {}, {}],
        "label": ["bot", "human", "human", "", "human", "bot"],
        "label_source": ["harness", "manual", "honeypot", "", "conversion", "unknown"],
        "final_risk": [1.0] * 6, "final_category": [""] * 6,
    })
    d = dataset.build(df, load_features(), weak_weight=0.3)
    assert d.y.tolist() == [1, 0, 1, 0]          # honeypot => bot whatever the label, conversion => human
    assert d.w.tolist() == [1.0, 1.0, 0.3, 0.3]  # unlabelled / unknown sources dropped
    assert d.X[0, load_features().index("l3.auto.cdp")] == 1.0 and np.isnan(d.X[1]).all()


def test_time_split_is_chronological(synth):
    tr, ca, te = dataset.time_split(synth)
    assert tr.ts.max() <= ca.ts.min() and ca.ts.max() <= te.ts.min()


def test_model_dir_contract(model_dir):
    for f in ("model.json", "model.onnx", "meta.json", "golden.jsonl", "report.md", "metrics.json"):
        assert (model_dir / f).is_file(), f
    meta = json.loads((model_dir / "meta.json").read_text(encoding="utf-8"))
    sha = hashlib.sha256((model_dir / "model.json").read_bytes()).hexdigest()
    assert meta["sha256"] == sha and meta["version"] == f"20261129-0800-{sha[:7]}" == model_dir.name
    assert meta["features"] == load_features() and meta["synthetic"] is True
    assert set(meta["trainedOn"]) >= {"from", "to", "rows", "labels"} and set(meta["trainedOn"]["labels"]) == {"bot", "human"}
    assert {"strict", "balanced", "permissive"} == set(meta["thresholds"])
    assert meta["metrics"]["rocAuc"] > 0.95
    assert "SYNTHETIC" in (model_dir / "report.md").read_text(encoding="utf-8")


def test_golden_and_onnx_parity(model_dir):
    rows = [json.loads(line) for line in (model_dir / "golden.jsonl").read_text(encoding="utf-8").splitlines()]
    assert len(rows) >= 500
    assert any(None in r["input"].values() for r in rows)                      # explicit nulls
    assert any(len(r["input"]) < len(load_features()) for r in rows)            # absent keys
    meta = json.loads((model_dir / "meta.json").read_text(encoding="utf-8"))
    assert meta["golden"]["maxAbsProbDiffOnnxVsXgb"] < 1e-5
    feats = load_features()
    X = np.array([[np.nan if r["input"].get(f) is None else r["input"][f] for f in feats] for r in rows], dtype=np.float32)
    p = export.onnx_prob((model_dir / "model.onnx").read_bytes(), X)
    assert np.max(np.abs(p - np.array([r["onnxProb"] for r in rows]))) < 1e-6


def test_trees_and_depth_limits(synth, tmp_path):
    with pytest.raises(SystemExit):
        train.train_model(synth, synth, {"n_estimators": 201}, 1)
    with pytest.raises(SystemExit):
        train.train_model(synth, synth, {"max_depth": 7}, 1)


def test_deterministic(synth, tmp_path):
    shas = []
    for i in range(2):
        d = train.run(synth, tmp_path / str(i), seed=5, params={"n_estimators": 20, "max_depth": 3}, created_at=CREATED,
                      synthetic_flag=True, golden_rows=500)
        shas.append(json.loads((d / "meta.json").read_text(encoding="utf-8"))["sha256"])
    assert shas[0] == shas[1]


def test_calibration_baked_in(model_dir, synth):
    import xgboost as xgb
    _, _, te = dataset.time_split(synth)
    b = xgb.Booster()
    b.load_model(str(model_dir / "model.json"))
    p = b.predict(xgb.DMatrix(te.X, feature_names=load_features()))
    cal = evaluate.calibration(p, te.y, te.w)
    assert cal["ece"] < 0.05


def test_evaluate_refuses_bad_model(synth):
    _, _, te = dataset.time_split(synth)
    m = evaluate.evaluate(np.where(te.y == 0, 0.9, 0.95), te)   # flags every human
    assert not m["deployable"] and m["notDeployableReasons"]
    m = evaluate.evaluate(te.y.astype(float) * 0.98 + 0.01, te)  # perfect
    assert m["deployable"]
    assert m["perCategoryRecall"] and m["ruleScore"]["rocAuc"] > 0.9


def test_parquet_roundtrip(tmp_path):
    import pyarrow as pa
    import pyarrow.parquet as pq
    df = synthetic.generate(400, seed=2)
    tbl = pa.table({
        "ts": pa.array(df["ts"]), "request_id": df["request_id"], "label": df["label"], "label_source": df["label_source"],
        "final_risk": df["final_risk"], "final_category": df["final_category"],
        "features": pa.array([list(f.items()) for f in df["features"]], type=pa.map_(pa.string(), pa.float64())),
    })
    p = tmp_path / "d.parquet"
    pq.write_table(tbl, p)
    a = dataset.build(dataset.read_parquet(p), load_features())
    b = dataset.build(df, load_features())
    assert np.array_equal(a.X, b.X, equal_nan=True) and np.array_equal(a.y, b.y)


def test_cli_synthetic(tmp_path):
    rc = train.main(["--synthetic", "--rows", "1500", "--trees", "10", "--depth", "3", "--out-dir", str(tmp_path),
                     "--created-at", "2026-11-29T08:00:00Z", "--golden-rows", "500"])
    assert rc == 0 and len(list(tmp_path.iterdir())) == 1
