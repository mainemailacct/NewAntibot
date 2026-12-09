"""Model export: calibrated model.json, model.onnx and golden.jsonl.

Calibration is baked into the XGBoost JSON (Platt scaling on the margin: ``z' = a*z + b`` is exact when every leaf
value is scaled by ``a`` and the base-score logit is shifted by ``b``), so model.json, model.onnx and the Go
evaluator all output the calibrated probability / log-odds without any extra step.
"""
from __future__ import annotations

import hashlib
import json
import math
from pathlib import Path

import numpy as np
import onnxruntime as ort
import xgboost as xgb
from onnxmltools.convert import convert_xgboost
from onnxmltools.convert.common.data_types import FloatTensorType


def bake_platt(raw_json: bytes, a: float, b: float) -> bytes:
    """Return XGBoost JSON whose margin is ``a * margin + b``."""
    doc = json.loads(raw_json)
    learner = doc["learner"]
    for tree in learner["gradient_booster"]["model"]["trees"]:
        left = tree["left_children"]
        cond, weights = tree["split_conditions"], tree["base_weights"]
        for i in range(len(left)):
            if left[i] == -1:  # leaf: value lives in split_conditions
                cond[i] = float(np.float32(cond[i] * a))
        for i in range(len(weights)):
            weights[i] = float(np.float32(weights[i] * a))
    p = learner["learner_model_param"]
    bs = float(str(p["base_score"]).strip("[] "))
    logit = math.log(bs / (1 - bs)) * a + b
    new_bs = np.float32(1 / (1 + math.exp(-logit)))
    p["base_score"] = "[" + format(float(new_bs), ".9E") + "]"
    return json.dumps(doc, separators=(",", ":")).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def to_onnx(model_json_path: Path, n_features: int) -> bytes:
    """ONNX graph of the (already calibrated) model; the input is a float32 [N, F] matrix in feature order.

    onnxmltools only understands anonymous features (f0..fN), so names are stripped from a temporary copy.
    """
    import tempfile
    doc = json.loads(Path(model_json_path).read_bytes())
    doc["learner"].pop("feature_names", None)
    doc["learner"].pop("feature_types", None)
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td) / "anon.json"
        tmp.write_text(json.dumps(doc), encoding="utf-8")
        clf = xgb.XGBClassifier()
        clf.load_model(str(tmp))
        onx = convert_xgboost(clf, initial_types=[("input", FloatTensorType([None, n_features]))], target_opset=15)
    return onx.SerializeToString()


def onnx_prob(onnx_bytes: bytes, X: np.ndarray) -> np.ndarray:
    """P(bot) from the ONNX model for a float32 matrix (NaN = missing)."""
    sess = ort.InferenceSession(onnx_bytes, providers=["CPUExecutionProvider"])
    out = sess.run(None, {"input": np.ascontiguousarray(X, dtype=np.float32)})
    probs = out[1]
    if isinstance(probs, list):  # list of {class: prob} dicts
        return np.array([p[1] for p in probs], dtype=np.float64)
    return np.asarray(probs, dtype=np.float64)[:, 1]


def golden_inputs(features: list[str], X_real: np.ndarray, n: int, seed: int) -> np.ndarray:
    """>= n float32 rows: real rows, rows with random missing values, all-missing, extremes, uniform random."""
    rng = np.random.default_rng(seed)
    F = len(features)
    n_real = min(len(X_real), n // 2)
    real = X_real[rng.choice(len(X_real), n_real, replace=False)] if n_real else np.empty((0, F), np.float32)
    parts = [real]
    base = X_real[rng.choice(len(X_real), max(n // 6, 1))] if len(X_real) else np.zeros((1, F), np.float32)
    masked = base.copy()
    masked[rng.random(masked.shape) < rng.uniform(0.2, 0.7, (len(masked), 1))] = np.nan
    parts.append(masked)
    parts.append(np.full((5, F), np.nan, dtype=np.float32))                      # all missing
    parts.append(np.zeros((3, F), dtype=np.float32))
    parts.append(np.ones((3, F), dtype=np.float32))
    parts.append(rng.integers(0, 2, (n // 12, F)).astype(np.float32))            # extremes
    parts.append(rng.random((n // 6, F)).astype(np.float32))                     # uniform
    sparse = np.zeros((n // 12, F), np.float32)
    sparse[rng.random(sparse.shape) < 0.05] = 1.0
    parts.append(sparse)
    X = np.concatenate(parts).astype(np.float32)
    pad = n - len(X)
    if pad > 0:
        extra = rng.random((pad, F)).astype(np.float32)
        extra[rng.random(extra.shape) < 0.3] = np.nan
        X = np.concatenate([X, extra])
    return X


def _f32(v) -> str:
    """Shortest decimal text that round-trips the float32 value."""
    return np.format_float_positional(np.float32(v), unique=True, trim="0")


def write_golden(path: Path, features: list[str], X: np.ndarray, onnx_bytes: bytes, booster: xgb.Booster) -> dict:
    """golden.jsonl: one row per line {input: {feature: value | null}, onnxProb, margin}; absent key = missing.

    ``margin`` is XGBoost's (float32) output margin = calibrated log-odds; ``onnxProb`` is ONNX Runtime's P(bot).
    Returns parity stats ONNX vs XGBoost measured here.
    """
    p = onnx_prob(onnx_bytes, X)
    margin = booster.predict(xgb.DMatrix(X, feature_names=features), output_margin=True).astype(np.float64)
    ref = 1 / (1 + np.exp(-margin))
    dp = float(np.max(np.abs(p - ref)))
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        for i in range(len(X)):
            parts = []
            for j, name in enumerate(features):
                v = X[i, j]
                if np.isnan(v):
                    if (i + j) % 7 == 0:   # some explicit nulls: both spellings of "missing" are exercised
                        parts.append(f'"{name}":null')
                else:
                    parts.append(f'"{name}":{_f32(v)}')
            f.write('{"input":{' + ",".join(parts) + '},"onnxProb":' + repr(float(p[i])) + ',"margin":' + repr(float(margin[i])) + "}\n")
    return {"rows": int(len(X)), "maxAbsProbDiffOnnxVsXgb": dp}
