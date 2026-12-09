"""Synthetic labelled dataset generator (``train.py --synthetic``) - for tests and demos ONLY.

Builds a realistic-looking dataset from the signal catalogue: a human population and several bot archetypes, each
with a probability and a value distribution per signal. The output has the columns of ``export_dataset.py`` that
training/evaluation use. Models trained on it are stamped ``synthetic: true`` in ``meta.json`` and must never be
activated outside a dev stack.
"""
from __future__ import annotations

import numpy as np
import pandas as pd

from features import load_feature_defs

# signal -> probability it fires (value ~ Beta around `level`)  for each archetype. Signals not listed never fire
# except through global noise. (p, level)
HUMAN = {
    "l1.asn.residential": (0.7, 0.9), "l1.asn.mobile": (0.2, 0.9), "l1.tls.browser_match": (0.9, 0.9),
    "l4.device.good_history": (0.35, 0.8), "l6.input.natural": (0.55, 0.8), "l7.key.continuity": (0.3, 0.9),
    "l7.pow.solved": (0.15, 0.9), "l7.puzzle.solved": (0.05, 0.9), "l7.token.clearance": (0.1, 0.9),
    # weak false-positive-like noise on real people (VPNs, travellers, privacy extensions, old stacks)
    "l1.asn.datacenter": (0.04, 0.7), "l1.proxy.fp_diversity": (0.02, 0.4), "l2.secfetch.missing": (0.03, 0.6),
    "l5.lang.geo_mismatch": (0.05, 0.5), "l5.tz.geo_mismatch": (0.04, 0.5), "l4.canvas.noise": (0.03, 0.5),
    "l1.tls.legacy": (0.02, 0.5), "l4.hw.implausible": (0.02, 0.4), "l3.sensor.incomplete": (0.03, 0.5),
    "l5.lang.header_mismatch": (0.03, 0.5), "l1.tcp.uncommon_stack": (0.04, 0.4),
}
BOTS: dict[str, tuple[float, dict[str, tuple[float, float]]]] = {
    # name: (population share, signals)
    "automation_tool": (0.30, {
        "l2.ua.automation_tool": (0.5, 0.95), "l1.tls.automation_lib": (0.8, 0.9), "l2.secfetch.missing": (0.85, 0.9),
        "l3.sensor.no_js": (0.8, 0.9), "l1.asn.datacenter": (0.7, 0.9), "l2.headers.order_mismatch": (0.7, 0.8),
        "l2.headers.accept_anomaly": (0.5, 0.6), "l1.tls.ua_mismatch": (0.4, 0.8), "l2.h2.fingerprint_mismatch": (0.4, 0.7),
        "l2.cookie.not_persisted": (0.6, 0.8), "l2.subres.script_missing": (0.6, 0.8), "l1.tls.plaintext": (0.1, 0.9),
    }),
    "headless": (0.20, {
        "l3.auto.webdriver": (0.5, 0.95), "l3.headless.artifacts": (0.6, 0.8), "l4.gpu.software_renderer": (0.6, 0.8),
        "l3.auto.cdp": (0.6, 0.9), "l3.auto.globals": (0.4, 0.8), "l1.asn.datacenter": (0.55, 0.8),
        "l3.iframe.inconsistent": (0.3, 0.7), "l5.ua.js_mismatch": (0.3, 0.7), "l3.tamper.native": (0.25, 0.7),
        "l6.pointer.uncoalesced": (0.35, 0.7), "l6.events.untrusted": (0.3, 0.8), "l4.fonts.platform_mismatch": (0.3, 0.6),
    }),
    "stealth": (0.18, {  # evasive: few, weak signals - the hard part
        "l3.auto.cdp": (0.5, 0.7), "l6.pointer.linear": (0.4, 0.5), "l6.pointer.teleport": (0.25, 0.5),
        "l6.click.centered": (0.3, 0.5), "l4.canvas.noise": (0.35, 0.5), "l7.key.fp_drift": (0.25, 0.5),
        "l1.asn.datacenter": (0.3, 0.6), "l6.motion.static": (0.3, 0.6), "l3.tamper.native": (0.2, 0.6),
        "l4.device.many_ips": (0.2, 0.5), "l4.hw.implausible": (0.15, 0.5), "l5.rtt.proxy_chain": (0.15, 0.5),
        "l1.tls.browser_match": (0.6, 0.8),
    }),
    "residential_proxy": (0.14, {
        "l1.proxy.fp_diversity": (0.55, 0.7), "l1.proxy.ip_churn": (0.5, 0.7), "l1.proxy.velocity": (0.45, 0.7),
        "l1.proxy.session_burst": (0.35, 0.7), "l5.lang.geo_mismatch": (0.4, 0.7), "l5.tz.geo_mismatch": (0.4, 0.7),
        "l5.ip.changed": (0.3, 0.8), "l4.webrtc.ip_mismatch": (0.3, 0.8), "l1.tcp.tunnel_mss": (0.25, 0.7),
        "l1.tcp.os_mismatch": (0.3, 0.7), "l4.device.ip_crowded": (0.3, 0.7), "l5.rtt.proxy_chain": (0.3, 0.6),
        "l1.asn.residential": (0.8, 0.9), "l1.tls.browser_match": (0.7, 0.8),
    }),
    "click_farm": (0.10, {
        "l6.keys.uniform": (0.4, 0.7), "l6.drag.robotic": (0.3, 0.7), "l6.seq.impossible": (0.3, 0.7),
        "l6.pointer.linear": (0.3, 0.6), "l4.device.many_ips": (0.45, 0.7), "l4.device.bad_history": (0.45, 0.8),
        "l7.key.bad_history": (0.3, 0.8), "l8.nav.uniform_timing": (0.3, 0.7), "l1.asn.mobile": (0.5, 0.9),
        "l1.proxy.session_burst": (0.3, 0.6), "l1.tls.browser_match": (0.7, 0.8),
    }),
    "known_bad": (0.08, {
        "l1.ip.known_bad": (0.6, 0.95), "l1.ip.tor_exit": (0.3, 0.95), "l1.ip.open_proxy": (0.35, 0.9),
        "l1.ip.flagged": (0.5, 0.8), "l8.honeypot.hit": (0.15, 0.95), "l8.nav.enumeration": (0.2, 0.8),
        "l8.nav.link_burst": (0.25, 0.8), "l1.asn.datacenter": (0.5, 0.8), "l2.secfetch.missing": (0.4, 0.8),
    }),
}
CATEGORY = {"automation_tool": "automation_tool", "headless": "headless", "stealth": "unknown_bot",
            "residential_proxy": "residential_proxy", "click_farm": "click_farm", "known_bad": "known_bad"}
LAYER_CAP_POS, LAYER_CAP_NEG, BIAS = 4.0, 2.0, -3.0
DAY_US = 86_400_000_000


def _draw(rng: np.random.Generator, spec: dict[str, tuple[float, float]], idx: dict[str, int], n: int, x: np.ndarray) -> None:
    for sid, (p, level) in spec.items():
        j = idx.get(sid)
        if j is None:
            continue
        fire = rng.random(n) < p
        a = 6.0
        v = rng.beta(a * level + 0.3, a * (1 - level) + 0.3, size=n)
        x[:, j] = np.maximum(x[:, j], np.where(fire, v, 0.0))


def rule_log_odds(x: np.ndarray, defs: list[dict]) -> np.ndarray:
    """Re-implementation of the engine's rule score (weights, per-layer caps) on a feature matrix (NaN = 0)."""
    x = np.nan_to_num(x)
    w = np.array([d["defaultWeight"] for d in defs], dtype=np.float64)
    layers = np.array([d["layer"] for d in defs])
    pts = x * w
    z = np.full(len(x), BIAS)
    for layer in np.unique(layers):
        p = pts[:, layers == layer]
        pos = np.clip(p, 0, None).sum(1)
        neg = np.clip(p, None, 0).sum(1)
        z += np.minimum(pos, LAYER_CAP_POS) + np.maximum(neg, -LAYER_CAP_NEG)
    return z


def generate(rows: int = 20000, seed: int = 7, bot_share: float = 0.35, days: int = 14,
             start_ts: pd.Timestamp | None = None) -> pd.DataFrame:
    """Return a DataFrame with the export columns used by training."""
    rng = np.random.default_rng(seed)
    defs = load_feature_defs()
    ids = [d["id"] for d in defs]
    idx = {s: i for i, s in enumerate(ids)}
    n_bot = int(rows * bot_share)
    n_hum = rows - n_bot
    x = np.zeros((rows, len(ids)))
    is_bot = np.zeros(rows, dtype=bool)
    cat = np.array([""] * rows, dtype=object)
    arche = np.array(["human"] * rows, dtype=object)
    _draw(rng, HUMAN, idx, n_hum, x[:n_hum])
    pos = n_hum
    names = list(BOTS)
    shares = np.array([BOTS[k][0] for k in names])
    counts = np.floor(shares / shares.sum() * n_bot).astype(int)
    counts[0] += n_bot - counts.sum()
    for name, c in zip(names, counts):
        _draw(rng, BOTS[name][1], idx, c, x[pos:pos + c])
        is_bot[pos:pos + c] = True
        arche[pos:pos + c] = name
        cat[pos:pos + c] = CATEGORY[name]
        pos += c
    # engine behaviour: veto-ish signals saturate; silence ~ 0 exact
    x = np.where(x < 0.02, 0.0, np.clip(x, 0, 1))
    # a share of rows lacks the sensor phase: L3-L7 features are absent (missing), not 0
    nosensor = rng.random(rows) < 0.12
    sensor_cols = [i for i, d in enumerate(defs) if d["layer"] >= 3]
    xm = x.copy()
    xm[np.ix_(nosensor, sensor_cols)] = np.nan
    z = rule_log_odds(x, defs)
    perm = rng.permutation(rows)
    xm, is_bot, cat, arche, z, nosensor = xm[perm], is_bot[perm], cat[perm], arche[perm], z[perm], nosensor[perm]
    start = start_ts or pd.Timestamp("2026-11-01", tz="UTC")
    ts = np.sort(rng.integers(0, days * DAY_US, rows)) + int(start.value // 1000)
    r = rng.random(rows)
    source = np.where(r < 0.90, "harness", np.where(r < 0.95, "manual", np.where(r < 0.98, "weak", "x")))
    weak_bot = (source == "weak") & is_bot
    weak_hum = (source == "weak") & ~is_bot
    source = np.where(weak_bot, np.where(rng.random(rows) < 0.5, "honeypot", "canary"), source)
    source = np.where(weak_hum, "conversion", source)
    source = np.where(source == "x", "harness", source)
    # a few percent of labels are noisy manual mislabels
    label = np.where(is_bot, "bot", "human").astype(object)
    flip = (source == "manual") & (rng.random(rows) < 0.02)
    label[flip] = np.where(label[flip] == "bot", "human", "bot")
    risk = 100.0 / (1.0 + np.exp(-z))
    idarr = np.array(ids, dtype=object)
    ok = ~np.isnan(xm)
    feats = [dict(zip(idarr[m], row[m].tolist())) for row, m in zip(xm, ok)]
    return pd.DataFrame({
        "ts": pd.to_datetime(ts, unit="us", utc=True),
        "request_id": [f"syn-{seed}-{i:07d}" for i in range(rows)],
        "org_id": "synthetic",
        "features": feats,
        "final_risk": risk,
        "final_log_odds": z,
        "final_category": np.where(is_bot, cat, ""),
        "label": label,
        "label_source": source,
        "archetype": arche,
    })
