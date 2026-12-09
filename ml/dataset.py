"""Dataset loading, label resolution and time-based splitting for training/evaluation."""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import numpy as np
import pandas as pd

GROUND_TRUTH = ("harness", "manual")
WEAK_BOT = ("honeypot", "canary")
WEAK_HUMAN = ("conversion",)
COLUMNS = ["ts", "features", "label", "label_source", "final_risk", "final_category", "request_id"]


@dataclass
class Data:
    """Training matrix: X float32 (NaN = missing), y 1 = bot, w sample weights, plus evaluation extras."""
    X: np.ndarray
    y: np.ndarray
    w: np.ndarray
    ts: np.ndarray            # int64 microseconds UTC
    risk: np.ndarray          # engine rule score (event risk 0..100), NaN when unknown
    category: np.ndarray      # engine category of the final event ("" for none)
    source: np.ndarray
    features: list[str] = field(default_factory=list)

    def __len__(self) -> int:
        return len(self.y)

    def take(self, idx: np.ndarray) -> "Data":
        return Data(self.X[idx], self.y[idx], self.w[idx], self.ts[idx], self.risk[idx], self.category[idx],
                    self.source[idx], self.features)


def read_parquet(path: str | Path) -> pd.DataFrame:
    import pyarrow.parquet as pq
    names = set(pq.ParquetFile(path).schema_arrow.names)
    cols = [c for c in COLUMNS if c in names]
    return pq.read_table(path, columns=cols).to_pandas()


def _feature_row(v) -> dict:
    if v is None:
        return {}
    if isinstance(v, dict):
        return v
    return dict(v)  # pyarrow map -> list of (k, v) tuples


def build(df: pd.DataFrame, features: list[str], weak_weight: float = 0.5) -> Data:
    """Resolve labels and build the matrix. Unlabelled rows and unknown label sources are dropped.

    * ``harness`` / ``manual``: label as given, weight 1.
    * ``honeypot`` / ``canary``: bot (whatever the label says), weight ``weak_weight``.
    * ``conversion``: human, weight ``weak_weight``.
    """
    src = df["label_source"].fillna("").astype(str).to_numpy()
    lab = df["label"].fillna("").astype(str).to_numpy()
    y = np.full(len(df), -1, dtype=np.int8)
    w = np.zeros(len(df), dtype=np.float64)
    gt = np.isin(src, GROUND_TRUTH) & np.isin(lab, ("bot", "human"))
    y[gt] = (lab[gt] == "bot")
    w[gt] = 1.0
    wb = np.isin(src, WEAK_BOT)
    y[wb], w[wb] = 1, weak_weight
    wh = np.isin(src, WEAK_HUMAN)
    y[wh], w[wh] = 0, weak_weight
    keep = np.flatnonzero(y >= 0)
    idx = {f: i for i, f in enumerate(features)}
    X = np.full((len(keep), len(features)), np.nan, dtype=np.float32)
    fcol = df["features"].to_numpy()
    for r, k in enumerate(keep):
        for name, val in _feature_row(fcol[k]).items():
            j = idx.get(name)
            if j is not None and val is not None:
                X[r, j] = val
    ts = pd.to_datetime(df["ts"], utc=True).dt.as_unit("us").astype("int64").to_numpy()[keep]
    risk = df["final_risk"].to_numpy(dtype=np.float64)[keep] if "final_risk" in df else np.full(len(keep), np.nan)
    cat = df["final_category"].fillna("").astype(str).to_numpy()[keep] if "final_category" in df else np.array([""] * len(keep))
    order = np.argsort(ts, kind="stable")
    d = Data(X, y[keep].astype(np.int64), w[keep], ts, risk, cat, src[keep], features)
    return d.take(order)


def time_split(d: Data, train: float = 0.7, calib: float = 0.1) -> tuple[Data, Data, Data]:
    """Chronological split (rows are already time-sorted): train | calibration | test."""
    n = len(d)
    a, b = int(n * train), int(n * (train + calib))
    return d.take(np.arange(0, a)), d.take(np.arange(a, b)), d.take(np.arange(b, n))


def describe(d: Data) -> dict:
    return {"rows": int(len(d)), "labels": {"bot": int((d.y == 1).sum()), "human": int((d.y == 0).sum())}}
