"""Frozen feature list (ml/features.json).

The model input vector is the engine's per-request ``Decision.Features`` / decision-event ``features`` map:
one entry per registered signal ID, value = ``Score * Confidence`` in [0, 1] (0 when the collector was silent,
absent when the collector did not run in that phase / the event predates the signal). Missing entries are fed to
XGBoost as missing values (NaN) and follow each split's default direction.

``features.json`` is derived from ``contracts/signal-catalog.json`` by ``python features.py --freeze`` and is
only ever extended deliberately: a model records the exact list it was trained on in ``meta.json``.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

ML_DIR = Path(__file__).resolve().parent
FEATURES_JSON = ML_DIR / "features.json"
CATALOG_JSON = ML_DIR.parent / "contracts" / "signal-catalog.json"


def load_features(path: Path = FEATURES_JSON) -> list[str]:
    """Return the ordered feature IDs of the frozen list."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    ids = [f["id"] for f in data["features"]]
    if len(set(ids)) != len(ids):
        raise ValueError("duplicate feature id in features.json")
    return ids


def load_feature_defs(path: Path = FEATURES_JSON) -> list[dict]:
    return json.loads(Path(path).read_text(encoding="utf-8"))["features"]


def freeze(catalog: Path = CATALOG_JSON, out: Path = FEATURES_JSON) -> None:
    """(Re)generate features.json from the signal catalogue (sorted by ID, which is layer-ordered)."""
    cat = json.loads(Path(catalog).read_text(encoding="utf-8"))
    feats = [
        {
            "id": d["id"],
            "layer": d["layer"],
            "defaultWeight": d["defaultWeight"],
            "category": d.get("category", ""),
            "veto": d.get("veto", ""),
            "description": d.get("description", ""),
        }
        for d in sorted(cat, key=lambda d: d["id"])
    ]
    doc = {
        "version": 1,
        "note": "value = Score*Confidence of the signal in [0,1] (engine Decision.Features); missing = not emitted / not run",
        "features": feats,
    }
    Path(out).write_text(json.dumps(doc, indent=1, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--freeze", action="store_true", help="regenerate features.json from the signal catalogue")
    a = ap.parse_args()
    if a.freeze:
        freeze()
        print(f"wrote {FEATURES_JSON} ({len(load_features())} features)")
    else:
        print("\n".join(load_features()))
