"""Model evaluation: metrics.json + report.md. Can also be run on an existing model directory.

    python evaluate.py --model-dir models/<version> --data dataset.parquet [--out-dir DIR]

Metrics are computed on the chronologically last split ("test") with sample weights (weak labels count less).
A model is only marked ``deployable`` when the human false-positive rate at the *balanced* challenge threshold
(risk >= 45, i.e. any action against a human) is <= 1 % on the test split and there are enough human labels to
trust that number (>= MIN_HUMANS).
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

import numpy as np
from sklearn.metrics import average_precision_score, roc_auc_score

from dataset import Data

THRESHOLDS = {  # architecture 6.2 default risk thresholds
    "strict": {"challenge": 30.0, "bot": 60.0},
    "balanced": {"challenge": 45.0, "bot": 80.0},
    "permissive": {"challenge": 70.0, "bot": 92.0},
}
MAX_HUMAN_FP_BALANCED = 0.01
MIN_HUMANS = 50


def _rates(score: np.ndarray, y: np.ndarray, w: np.ndarray, thr: float) -> dict:
    flagged = score >= thr
    hum, bot = (y == 0), (y == 1)
    hw, bw = w[hum].sum(), w[bot].sum()
    return {
        "humanFpRate": float(w[hum & flagged].sum() / hw) if hw > 0 else None,
        "botRecall": float(w[bot & flagged].sum() / bw) if bw > 0 else None,
    }


def _curve_summary(score: np.ndarray, y: np.ndarray, w: np.ndarray) -> dict:
    if len(np.unique(y)) < 2:
        return {"rocAuc": None, "prAuc": None, "recallAtHumanFp1pct": None}
    hum = y == 0
    # operating point: lowest threshold whose weighted human FP rate is <= 1 %
    cand = np.unique(score[hum])
    best = None
    for t in np.concatenate([cand, [np.inf]]):
        fp = w[hum & (score >= t)].sum() / w[hum].sum()
        if fp <= 0.01:
            best = t
            break
    rec = float(w[(y == 1) & (score >= best)].sum() / w[y == 1].sum()) if best is not None else None
    return {
        "rocAuc": float(roc_auc_score(y, score, sample_weight=w)),
        "prAuc": float(average_precision_score(y, score, sample_weight=w)),
        "recallAtHumanFp1pct": rec,
    }


def calibration(p: np.ndarray, y: np.ndarray, w: np.ndarray, bins: int = 10) -> dict:
    edges = np.linspace(0, 1, bins + 1)
    which = np.clip(np.digitize(p, edges[1:-1]), 0, bins - 1)
    rows, ece, tot = [], 0.0, w.sum()
    for b in range(bins):
        m = which == b
        if not m.any():
            rows.append({"bin": f"{edges[b]:.1f}-{edges[b + 1]:.1f}", "count": 0, "meanPredicted": None, "observedBotRate": None})
            continue
        wb = w[m]
        mp, ob = float(np.average(p[m], weights=wb)), float(np.average(y[m], weights=wb))
        ece += wb.sum() / tot * abs(mp - ob)
        rows.append({"bin": f"{edges[b]:.1f}-{edges[b + 1]:.1f}", "count": int(m.sum()), "meanPredicted": mp, "observedBotRate": ob})
    return {"bins": rows, "ece": float(ece)}


def evaluate(p: np.ndarray, test: Data, importance: dict[str, float] | None = None) -> dict:
    """p = calibrated P(bot) per test row. Returns the metrics dict."""
    y, w = test.y, test.w
    risk_model = p * 100.0
    has_rule = not np.isnan(test.risk).all()
    rule = np.nan_to_num(test.risk, nan=0.0)
    m: dict = {
        "testRows": int(len(y)),
        "testLabels": {"bot": int((y == 1).sum()), "human": int((y == 0).sum())},
        "model": _curve_summary(p, y, w),
        "ruleScore": _curve_summary(rule, y, w) if has_rule else None,
        "thresholds": {},
        "perCategoryRecall": {},
    }
    for mode, th in THRESHOLDS.items():
        entry = {"thresholds": th}
        for name, score in (("model", risk_model), ("ruleScore", rule if has_rule else None)):
            if score is None:
                continue
            entry[name] = {"challenge": _rates(score, y, w, th["challenge"]), "bot": _rates(score, y, w, th["bot"])}
        m["thresholds"][mode] = entry
    cats = np.where(test.category == "", "none", test.category)
    bal = THRESHOLDS["balanced"]["challenge"]
    for c in sorted(set(cats[y == 1])):
        sel = (y == 1) & (cats == c)
        wb = w[sel].sum()
        row = {"count": int(sel.sum()), "model": float(w[sel & (risk_model >= bal)].sum() / wb)}
        if has_rule:
            row["ruleScore"] = float(w[sel & (rule >= bal)].sum() / wb)
        m["perCategoryRecall"][c] = row
    m["calibration"] = calibration(p, y, w)
    if importance:
        m["featureImportanceGain"] = dict(sorted(importance.items(), key=lambda kv: -kv[1])[:25])
    fp = m["thresholds"]["balanced"]["model"]["challenge"]["humanFpRate"]
    reasons = []
    if m["testLabels"]["human"] < MIN_HUMANS:
        reasons.append(f"only {m['testLabels']['human']} human labels in the test split (< {MIN_HUMANS})")
    if len(np.unique(y)) < 2:
        reasons.append("test split has a single class")
    elif fp is None or fp > MAX_HUMAN_FP_BALANCED:
        reasons.append(f"human FP rate at balanced challenge threshold {fp:.2%} > {MAX_HUMAN_FP_BALANCED:.0%}")
    m["deployable"] = not reasons
    m["notDeployableReasons"] = reasons
    return m


def _pct(v) -> str:
    return "n/a" if v is None else f"{v * 100:.2f}%"


def _num(v) -> str:
    return "n/a" if v is None else f"{v:.4f}"


def render_report(meta: dict, m: dict) -> str:
    """Markdown report (report.md) for a model."""
    t = meta["trainedOn"]
    L = [f"# Model report - {meta['version']}", ""]
    if meta.get("synthetic"):
        L += ["> **SYNTHETIC DATA** - trained on generated data (tests/demos). Never activate outside a dev stack.", ""]
    L += [
        "**Deployable: " + ("YES" if m["deployable"] else "NO") + "**" +
        ("" if m["deployable"] else " - " + "; ".join(m["notDeployableReasons"])), "",
        f"- sha256 (model.json): `{meta['sha256']}`",
        f"- created: {meta['createdAt']}",
        f"- data: {t['from']} .. {t['to']}, {t['rows']} labelled rows (bot {t['labels']['bot']}, human {t['labels']['human']}); "
        f"split train/calibration/test = {t.get('split', {})}",
        f"- test split: {m['testRows']} rows (bot {m['testLabels']['bot']}, human {m['testLabels']['human']})",
        f"- features: {len(meta['features'])}; trees: {meta.get('params', {}).get('n_estimators')}, depth {meta.get('params', {}).get('max_depth')}",
        "", "## Discrimination (test split)", "",
        "| score | ROC-AUC | PR-AUC | bot recall @ 1 % human FP |", "|---|---|---|---|",
        f"| model | {_num(m['model']['rocAuc'])} | {_num(m['model']['prAuc'])} | {_pct(m['model']['recallAtHumanFp1pct'])} |",
    ]
    if m["ruleScore"]:
        r = m["ruleScore"]
        L.append(f"| rule score (event risk) | {_num(r['rocAuc'])} | {_num(r['prAuc'])} | {_pct(r['recallAtHumanFp1pct'])} |")
    L += ["", "## Human false positives and bot recall at the mode thresholds", "",
          "Risk = 100 * P(bot) for the model; `challenge` = risk >= challenge threshold, `bot` = risk >= bot threshold.", "",
          "| mode | thresholds | score | human FP (challenge) | bot recall (challenge) | human FP (bot) | bot recall (bot) |",
          "|---|---|---|---|---|---|---|"]
    for mode, e in m["thresholds"].items():
        th = e["thresholds"]
        for name in ("model", "ruleScore"):
            if name not in e:
                continue
            c, b = e[name]["challenge"], e[name]["bot"]
            L.append(f"| {mode} | {th['challenge']:.0f}/{th['bot']:.0f} | {name} | {_pct(c['humanFpRate'])} | {_pct(c['botRecall'])} | "
                     f"{_pct(b['humanFpRate'])} | {_pct(b['botRecall'])} |")
    L += ["", "## Per-category bot recall (balanced challenge threshold)", "", "| category | bots | model | rule score |", "|---|---|---|---|"]
    for c, r in m["perCategoryRecall"].items():
        L.append(f"| {c} | {r['count']} | {_pct(r['model'])} | {_pct(r.get('ruleScore'))} |")
    L += ["", f"## Calibration (ECE {_num(m['calibration']['ece'])})", "", "| P(bot) bin | rows | mean predicted | observed bot rate |", "|---|---|---|---|"]
    for b in m["calibration"]["bins"]:
        L.append(f"| {b['bin']} | {b['count']} | {_num(b['meanPredicted'])} | {_num(b['observedBotRate'])} |")
    if m.get("featureImportanceGain"):
        L += ["", "## Feature importance (total gain, top 25)", "", "| feature | gain |", "|---|---|"]
        for k, v in m["featureImportanceGain"].items():
            L.append(f"| `{k}` | {v:.2f} |")
    L.append("")
    return "\n".join(L)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--model-dir", required=True)
    ap.add_argument("--data", required=True, help="export Parquet")
    ap.add_argument("--out-dir", help="default: the model dir (rewrites report.md / metrics.json)")
    ap.add_argument("--test-share", type=float, default=0.2)
    a = ap.parse_args(argv)
    import xgboost as xgb

    import dataset
    md = Path(a.model_dir)
    meta = json.loads((md / "meta.json").read_text(encoding="utf-8"))
    d = dataset.build(dataset.read_parquet(a.data), meta["features"])
    test = d.take(np.arange(int(len(d) * (1 - a.test_share)), len(d)))
    b = xgb.Booster()
    b.load_model(str(md / "model.json"))
    p = b.predict(xgb.DMatrix(test.X, feature_names=meta["features"]))
    m = evaluate(p, test, b.get_score(importance_type="total_gain"))
    out = Path(a.out_dir or md)
    out.mkdir(parents=True, exist_ok=True)
    (out / "metrics.json").write_text(json.dumps(m, indent=1), encoding="utf-8", newline="\n")
    (out / "report.md").write_text(render_report(meta, m), encoding="utf-8", newline="\n")
    print(f"deployable={m['deployable']} -> {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
