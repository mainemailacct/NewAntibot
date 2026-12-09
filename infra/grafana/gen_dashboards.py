#!/usr/bin/env python3
"""Generates infra/grafana/dashboards/*.json (the six dashboards of architecture 17.4).

Run: python infra/grafana/gen_dashboards.py   (the generated JSON is committed; edit this file, not the JSON)
"""
import json
import pathlib

OUT = pathlib.Path(__file__).parent / "dashboards"
PROM = {"type": "prometheus", "uid": "ab-prometheus"}
CH = {"type": "grafana-clickhouse-datasource", "uid": "ab-clickhouse"}


class Dash:
    def __init__(self, uid, title, tags=()):
        self.uid, self.title, self.panels, self.y, self.n = uid, title, [], 0, 0
        self.tags = ["antibot", *tags]

    def _add(self, p, w, h, x):
        self.n += 1
        p.update({"id": self.n, "gridPos": {"x": x, "y": self.y, "w": w, "h": h}})
        self.panels.append(p)

    def row(self, items, h=8):
        """items: list of (panel, width); widths sum to 24."""
        x = 0
        for p, w in items:
            self._add(p, w, h, x)
            x += w
        self.y += h

    def json(self):
        return {
            "uid": self.uid, "title": self.title, "tags": self.tags, "schemaVersion": 39, "version": 1,
            "editable": False, "refresh": "10s", "time": {"from": "now-30m", "to": "now"},
            "timezone": "utc", "panels": self.panels,
            "templating": {"list": []}, "annotations": {"list": []},
            "links": [{"title": "Dashboards", "type": "dashboards", "tags": ["antibot"], "asDropdown": True}],
        }


def ts(title, targets, unit="short", desc="", stack=False):
    return {
        "type": "timeseries", "title": title, "description": desc, "datasource": PROM,
        "targets": [{"refId": chr(65 + i), "expr": e, "legendFormat": lg, "datasource": PROM} for i, (e, lg) in enumerate(targets)],
        "fieldConfig": {"defaults": {"unit": unit, "custom": {"fillOpacity": 25 if stack else 8, "stacking": {"mode": "normal" if stack else "none"}, "lineWidth": 1}}, "overrides": []},
        "options": {"legend": {"displayMode": "list", "placement": "bottom"}, "tooltip": {"mode": "multi"}},
    }


def stat(title, expr, unit="short", desc="", thresholds=None):
    return {
        "type": "stat", "title": title, "description": desc, "datasource": PROM,
        "targets": [{"refId": "A", "expr": expr, "datasource": PROM, "instant": True}],
        "fieldConfig": {"defaults": {"unit": unit, "thresholds": {"mode": "absolute", "steps": thresholds or [{"color": "green", "value": None}]}}, "overrides": []},
        "options": {"colorMode": "value", "graphMode": "area", "reduceOptions": {"calcs": ["lastNotNull"]}},
    }


def bars(title, expr, legend="{{signal}}", unit="short"):
    return {
        "type": "bargauge", "title": title, "datasource": PROM,
        "targets": [{"refId": "A", "expr": expr, "legendFormat": legend, "datasource": PROM, "instant": True}],
        "fieldConfig": {"defaults": {"unit": unit, "min": 0}, "overrides": []},
        "options": {"orientation": "horizontal", "displayMode": "gradient", "reduceOptions": {"calcs": ["lastNotNull"]}},
    }


def ch_bars(title, sql, fmt=1):
    return {
        "type": "barchart", "title": title, "datasource": CH,
        "targets": [{"refId": "A", "datasource": CH, "format": 1, "queryType": "sql", "rawSql": sql, "editorType": "sql"}],
        "fieldConfig": {"defaults": {}, "overrides": []},
        "options": {"legend": {"displayMode": "hidden"}, "xTickLabelRotation": 0},
    }


def q(metric_range, by=None):
    return f"sum by ({by}) ({metric_range})" if by else f"sum({metric_range})"


def p(quant, hist, by=None, rng="5m"):
    g = f"le, {by}" if by else "le"
    return f"histogram_quantile({quant}, sum by ({g}) (rate({hist}_bucket[{rng}])))"


# ---------------------------------------------------------------- 1. edge overview
d = Dash("ab-edge-overview", "Edge overview", ["edge"])
d.row([
    (stat("Requests / s", "sum(rate(ab_edge_requests_total[1m]))", "reqps"), 4),
    (stat("Decision p99", p(0.99, "ab_edge_decision_seconds"), "s", thresholds=[{"color": "green", "value": None}, {"color": "orange", "value": 0.02}, {"color": "red", "value": 0.05}]), 4),
    (stat("Collector error ratio", "sum(rate(ab_edge_collector_errors_total[5m])) / clamp_min(sum(rate(ab_edge_collector_seconds_count[5m])), 1e-9)", "percentunit", "Degraded decisions: collectors that failed or timed out", [{"color": "green", "value": None}, {"color": "orange", "value": 0.01}, {"color": "red", "value": 0.05}]), 4),
    (stat("Events dropped / min", "sum(increase(ab_events_dropped_total[1m]))", "short", thresholds=[{"color": "green", "value": None}, {"color": "red", "value": 1}]), 4),
    (stat("Tarpitted connections", "sum(ab_tarpit_active)", "short"), 4),
    (stat("Link cache hit ratio", "sum(rate(ab_edge_link_cache_hits_total[5m])) / clamp_min(sum(rate(ab_edge_link_cache_hits_total[5m])) + sum(rate(ab_edge_link_cache_misses_total[5m])), 1e-9)", "percentunit"), 4),
])
d.row([
    (ts("Requests / s by action", [(q("rate(ab_edge_requests_total[1m])", "action"), "{{action}}")], "reqps", stack=True), 12),
    (ts("Requests / s by outcome", [(q("rate(ab_edge_requests_total[1m])", "outcome"), "{{outcome}}")], "reqps", stack=True), 12),
])
d.row([
    (ts("Decision latency p50 per phase", [(p(0.5, "ab_edge_phase_decision_seconds", "phase"), "p50 {{phase}}")], "s"), 12),
    (ts("Decision latency p99 per phase", [(p(0.99, "ab_edge_phase_decision_seconds", "phase"), "p99 {{phase}}")], "s"), 12),
])
d.row([
    (ts("Collector p99 latency", [(p(0.99, "ab_edge_collector_seconds", "collector"), "{{collector}}")], "s"), 12),
    (ts("Degraded collectors (errors / timeouts per s)", [(q("rate(ab_edge_collector_errors_total[1m])", "collector"), "{{collector}}")], "ops", "A collector error or timeout makes the decision degraded (fail-open)"), 12),
])
d.row([
    (ts("Edge CPU and memory", [("rate(process_cpu_seconds_total{job=\"edge\"}[1m])", "cpu cores"), ("process_resident_memory_bytes{job=\"edge\"} / 1e9", "rss GB")]), 12),
    (ts("Challenge verify results / s", [(q("rate(ab_edge_challenge_verify_total[1m])", "result"), "{{result}}")], "ops"), 12),
])
EDGE = d

# ---------------------------------------------------------------- 2. decisions
d = Dash("ab-decisions", "Decisions", ["edge", "decisions"])
d.row([
    (ts("Action mix", [(q("rate(ab_decisions_total[1m])", "action"), "{{action}}")], "ops", stack=True), 12),
    (ts("Decisions per mode", [(q("rate(ab_decisions_total[1m])", "mode"), "{{mode}}")], "ops", stack=True), 12),
])
d.row([
    (ts("Decisions per phase", [(q("rate(ab_decisions_total[1m])", "phase"), "{{phase}}")], "ops", stack=True), 12),
    (ts("Action share per mode", [("sum by (mode, action) (rate(ab_decisions_total[5m])) / on (mode) group_left sum by (mode) (rate(ab_decisions_total[5m]))", "{{mode}} {{action}}")], "percentunit"), 12),
])
d.row([
    (ch_bars("Risk histogram (ClickHouse, selected range)", "SELECT toString(intDiv(toUInt16(risk), 10) * 10) AS bucket, count() AS decisions FROM antibot.decision_events WHERE ts >= $__fromTime AND ts <= $__toTime AND event_type = 'decision' GROUP BY bucket ORDER BY toUInt16(bucket)"), 12),
    (ch_bars("Decisions by category (ClickHouse)", "SELECT category, count() AS decisions FROM antibot.decision_events WHERE ts >= $__fromTime AND ts <= $__toTime AND event_type = 'decision' GROUP BY category ORDER BY decisions DESC"), 12),
])
d.row([
    (ts("ML model decisions / s", [(q("rate(ab_model_decisions_total[1m])", "mode"), "{{mode}}")], "ops"), 8),
    (ts("Escalations (ALLOW to CHALLENGE) / s", [(q("rate(ab_escalated_total[1m])", "signal"), "{{signal}}")], "ops"), 8),
    (ts("Bot actions: decoy pages / s", [(q("rate(ab_decoy_pages_total[1m])", "template"), "{{template}}")], "ops"), 8),
])
DEC = d

# ---------------------------------------------------------------- 3. signals
d = Dash("ab-signals", "Signals", ["edge", "signals"])
d.row([
    (ts("Hit rate per layer", [(q("rate(ab_signal_hits_total[1m])", "layer"), "layer {{layer}}")], "ops", "Decisions in which a signal of the layer contributed points", True), 12),
    (ts("Hit rate per phase", [(q("rate(ab_signal_hits_total[1m])", "phase"), "{{phase}}")], "ops", stack=True), 12),
])
d.row([
    (bars("Top 20 signals (hits / s, 5m)", "topk(20, sum by (signal) (rate(ab_signal_hits_total[5m])))", "{{signal}}", "ops"), 12),
    (ts("Top 10 signals over time", [("topk(10, sum by (signal) (rate(ab_signal_hits_total[1m])))", "{{signal}}")], "ops"), 12),
], 10)
d.row([
    (ts("Layer 1 (network / identity)", [("sum by (signal) (rate(ab_signal_hits_total{layer=\"1\"}[1m]))", "{{signal}}")], "ops"), 8),
    (ts("Layer 2 (protocol / fingerprint)", [("sum by (signal) (rate(ab_signal_hits_total{layer=\"2\"}[1m]))", "{{signal}}")], "ops"), 8),
    (ts("Layers 3+ (sensor, behaviour, reputation)", [("sum by (signal) (rate(ab_signal_hits_total{layer=~\"[3-9]\"}[1m]))", "{{signal}}")], "ops"), 8),
], 10)
SIG = d

# ---------------------------------------------------------------- 4. funnel
d = Dash("ab-funnel", "Sensor and challenge funnel", ["edge", "funnel"])
SERVED = "sum(rate(ab_sensor_pages_total[5m]))"
COLLECTED = "sum(rate(ab_sensor_collect_total[5m]))"
SOLVED = "sum(rate(ab_pow_result_total{result=~\"pass|puzzle\"}[5m])) + sum(rate(ab_puzzle_result_total{result=\"pass\"}[5m]))"
DEST = "sum(rate(ab_edge_requests_total{outcome=\"destination\"}[5m]))"
d.row([
    (stat("1. Sensor pages served / s", SERVED, "ops"), 6),
    (stat("2. Collected / s", COLLECTED, "ops"), 6),
    (stat("3. Challenges solved / s", SOLVED, "ops"), 6),
    (stat("4. Destination redirects / s", DEST, "ops"), 6),
])
d.row([
    (ts("Funnel over time", [(SERVED, "served"), (COLLECTED, "collected"), (SOLVED, "solved"), (DEST, "destination")], "ops"), 16),
    (stat("Unresolved (served, never collected) %", f"clamp_min(1 - ({COLLECTED}) / clamp_min({SERVED}, 1e-9), 0)", "percentunit", "Pages served whose sensor never reported: no-JS, bots, abandons", [{"color": "green", "value": None}, {"color": "orange", "value": 0.3}, {"color": "red", "value": 0.6}]), 8),
])
d.row([
    (ts("Sensor collect results / s", [(q("rate(ab_sensor_collect_total[1m])", "result"), "{{result}}")], "ops", stack=True), 8),
    (ts("PoW results / s", [(q("rate(ab_pow_result_total[1m])", "result"), "{{result}}")], "ops", stack=True), 8),
    (ts("Puzzle results / s", [(q("rate(ab_puzzle_result_total[1m])", "result"), "{{result}}")], "ops", stack=True), 8),
])
d.row([
    (ts("Sensor round trip p50 / p95", [(p(0.5, "ab_sensor_roundtrip_seconds"), "p50"), (p(0.95, "ab_sensor_roundtrip_seconds"), "p95")], "s"), 12),
    (ts("PoW verify p99 / sensor collect p99", [(p(0.99, "ab_pow_verify_seconds"), "pow verify"), (p(0.99, "ab_sensor_collect_seconds"), "sensor collect")], "s"), 12),
])
FUN = d

# ---------------------------------------------------------------- 5. ingest and NATS
d = Dash("ab-ingest", "Ingest and NATS", ["ingest"])
d.row([
    (stat("Consumer lag (pending)", "sum(ab_ingest_lag)", "short", thresholds=[{"color": "green", "value": None}, {"color": "orange", "value": 1000}, {"color": "red", "value": 10000}]), 6),
    (stat("Ingested / s", "sum(rate(ab_ingest_ingested_total[1m]))", "ops"), 6),
    (stat("DLQ total", "sum(ab_ingest_invalid_total)", "short", thresholds=[{"color": "green", "value": None}, {"color": "orange", "value": 1}]), 6),
    (stat("Insert errors (10m)", "sum(increase(ab_ingest_insert_errors_total[10m]))", "short", thresholds=[{"color": "green", "value": None}, {"color": "red", "value": 1}]), 6),
])
d.row([
    (ts("NATS consumer lag", [("sum(ab_ingest_lag)", "pending messages")], "short"), 12),
    (ts("Ingested vs DLQ / s", [("sum(rate(ab_ingest_ingested_total[1m]))", "ingested"), ("sum(rate(ab_ingest_invalid_total[1m]))", "dead-lettered")], "ops"), 12),
])
d.row([
    (ts("ClickHouse batch insert latency", [(p(0.5, "ab_ingest_batch_seconds"), "p50"), (p(0.99, "ab_ingest_batch_seconds"), "p99")], "s"), 12),
    (ts("Batch size (rows)", [(p(0.5, "ab_ingest_batch_size"), "p50"), (p(0.99, "ab_ingest_batch_size"), "p99")], "short"), 12),
])
d.row([
    (ts("DLQ growth (increase / 5m)", [("sum(increase(ab_ingest_invalid_total[5m]))", "dead-lettered")], "short"), 8),
    (ts("Insert errors / s", [("sum(rate(ab_ingest_insert_errors_total[1m]))", "errors")], "ops"), 8),
    (ts("Edge events dropped / s", [("sum(rate(ab_events_dropped_total[1m]))", "dropped at edge")], "ops"), 8),
])
ING = d

# ---------------------------------------------------------------- 6. API
d = Dash("ab-api", "API", ["api"])
d.row([
    (stat("Requests / s", "sum(rate(ab_api_request_duration_seconds_count[1m]))", "reqps"), 6),
    (stat("5xx ratio", "sum(rate(ab_api_request_duration_seconds_count{status=\"5xx\"}[5m])) / clamp_min(sum(rate(ab_api_request_duration_seconds_count[5m])), 1e-9)", "percentunit", thresholds=[{"color": "green", "value": None}, {"color": "orange", "value": 0.005}, {"color": "red", "value": 0.02}]), 6),
    (stat("p95 latency", p(0.95, "ab_api_request_duration_seconds"), "s"), 6),
    (stat("Event loop lag p99", "max(ab_api_nodejs_eventloop_lag_p99_seconds)", "s"), 6),
])
d.row([
    (ts("Requests / s by route", [(q("rate(ab_api_request_duration_seconds_count[1m])", "route"), "{{route}}")], "reqps", stack=True), 12),
    (ts("Requests / s by status class", [(q("rate(ab_api_request_duration_seconds_count[1m])", "status"), "{{status}}")], "reqps", stack=True), 12),
])
d.row([
    (ts("p95 duration by route", [(p(0.95, "ab_api_request_duration_seconds", "route"), "{{route}}")], "s"), 12),
    (bars("Slowest routes (p95, 5m)", f"topk(10, {p(0.95, 'ab_api_request_duration_seconds', 'route')})", "{{route}}", "s"), 12),
])
d.row([
    (ts("API CPU / memory", [("rate(ab_api_process_cpu_seconds_total[1m])", "cpu cores"), ("ab_api_process_resident_memory_bytes / 1e9", "rss GB")]), 12),
    (ts("Heap and GC", [("ab_api_nodejs_heap_size_used_bytes / 1e6", "heap used MB"), ("rate(ab_api_nodejs_gc_duration_seconds_sum[1m])", "gc seconds / s")]), 12),
])
API = d

FILES = {
    "edge-overview.json": EDGE, "decisions.json": DEC, "signals.json": SIG,
    "funnel.json": FUN, "ingest-nats.json": ING, "api.json": API,
}

if __name__ == "__main__":
    OUT.mkdir(parents=True, exist_ok=True)
    for name, dash in FILES.items():
        (OUT / name).write_text(json.dumps(dash.json(), indent=2) + "\n", encoding="utf-8", newline="\n")
        print("wrote", name, len(dash.panels), "panels")
