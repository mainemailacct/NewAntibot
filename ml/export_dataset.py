#!/usr/bin/env python3
"""Export a labelled ML dataset (one row per request) from ClickHouse to Parquet.

Each row is one *request*: its request-phase event joined with its sensor-phase event (if any) and the latest
ground-truth label (``decision_labels``). The final verdict follows the analytics definitions of architecture 15.8:
the sensor-phase event when one exists, else the request-phase event. See ml/README.md for the column list.

    python export_dataset.py --org ORG_ID --out dataset.parquet [--from 2026-11-01] [--to 2026-12-01]
                             [--database antibot] [--labelled-only] [--link-id L1] [--batch-rows 50000]

Connection defaults come from AB_CLICKHOUSE_URL / AB_CLICKHOUSE_USER / AB_CLICKHOUSE_PASSWORD / AB_CLICKHOUSE_DB.
"""
from __future__ import annotations

import argparse
import os
import re
import sys
from datetime import datetime, timedelta, timezone
from urllib.parse import urlparse

IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,62}$")
UNRESOLVED_AFTER_S = 60

# Request-phase columns copied as-is (their final-verdict counterparts are prefixed final_).
REQUEST_COLUMNS = [
    "request_id", "org_id", "link_id", "host", "slug", "mode", "challenge_type", "bot_action",
    "country", "asn", "asn_class", "device_type", "os", "browser", "browser_major", "in_app",
    "ip_hash", "ja4", "ja3_hash", "h2_fp", "header_fp", "tcp_os", "ua_hash", "engine_version", "latency_us",
]


def build_query(database: str, link_filter: bool, labelled_only: bool) -> str:
    """SQL producing the export rows. All user values are bound parameters; only the database name is interpolated."""
    if not IDENT.match(database):
        raise ValueError(f"invalid database name: {database!r}")
    req_cols = ",\n        ".join(f"r.{c} AS {c}" for c in REQUEST_COLUMNS)
    link = " AND link_id = {link_id:String}" if link_filter else ""
    having = "WHERE label != ''" if labelled_only else ""
    return f"""
SELECT * FROM (
    SELECT
        toDateTime64(r.ts, 6, 'UTC') AS ts,
        {req_cols},
        r.action AS request_action,
        r.outcome AS request_outcome,
        r.risk AS request_risk,
        r.category AS request_category,
        r.signals AS request_signals,
        r.features AS request_features,
        r.degraded AS degraded,
        (s_request_id != '') AS sensor_ran,
        if(s_request_id != '', s_phase, 'request') AS final_phase,
        if(s_request_id != '', s_event_type, r.event_type) AS final_event_type,
        if(s_request_id != '', s_action, r.action) AS final_action,
        if(s_request_id != '', s_outcome, r.outcome) AS final_outcome,
        if(s_request_id != '', s_risk, r.risk) AS final_risk,
        if(s_request_id != '', s_log_odds, r.log_odds) AS final_log_odds,
        if(s_request_id != '', s_category, r.category) AS final_category,
        if(s_request_id != '', s_is_human, r.is_human) AS final_is_human,
        r.verified_agent AS verified_agent,
        r.whitelisted AS whitelisted,
        if(s_request_id != '', s_signals, r.signals) AS signals,
        if(s_request_id != '', s_features, r.features) AS features,
        if(s_request_id != '', s_device_hash, '') AS device_hash,
        if(s_request_id != '', s_sensor_ms, toUInt32(0)) AS sensor_ms,
        if(s_request_id != '', s_sensor_build, '') AS sensor_build,
        multiIf(
            r.verified_agent, 'verified_agent',
            s_request_id != '' AND (s_is_human OR s_event_type = 'challenge_pass'), 'human',
            s_request_id != '' AND (s_action IN ('BLOCK', 'DECEIVE') OR s_event_type = 'challenge_fail'), 'bot',
            s_request_id != '', 'other',
            r.outcome = 'sensor' AND r.ts <= {{cut:DateTime64(3, 'UTC')}}, 'unresolved',
            r.outcome = 'sensor', 'pending',
            r.is_human, 'human',
            r.action IN ('BLOCK', 'DECEIVE'), 'bot',
            'other') AS verdict,
        l_label AS label,
        l_source AS label_source,
        l_ts AS label_ts,
        l_note AS label_note
    FROM (
        SELECT * FROM {database}.decision_events
        WHERE org_id = {{org:String}}{link} AND phase = 'request' AND event_type = 'decision'
          AND ts >= {{from:DateTime64(3, 'UTC')}} AND ts < {{to:DateTime64(3, 'UTC')}}
    ) AS r
    LEFT JOIN (
        SELECT request_id AS s_request_id, phase AS s_phase, event_type AS s_event_type, action AS s_action, outcome AS s_outcome,
               risk AS s_risk, log_odds AS s_log_odds, category AS s_category, is_human AS s_is_human, signals AS s_signals,
               features AS s_features, device_hash AS s_device_hash, sensor_ms AS s_sensor_ms, sensor_build AS s_sensor_build
        FROM {database}.decision_events
        WHERE org_id = {{org:String}}{link} AND ts >= {{from:DateTime64(3, 'UTC')}}
          AND (phase = 'sensor' OR (phase = 'request' AND event_type IN ('challenge_pass', 'challenge_fail')))
        ORDER BY (phase = 'sensor') DESC, ts DESC LIMIT 1 BY request_id
    ) AS s ON r.request_id = s.s_request_id
    LEFT JOIN (
        SELECT request_id AS l_request_id, argMax(label, ts) AS l_label, argMax(source, ts) AS l_source,
               max(ts) AS l_ts, argMax(note, ts) AS l_note
        FROM {database}.decision_labels WHERE org_id = {{org:String}} GROUP BY request_id
    ) AS lb ON r.request_id = lb.l_request_id
    ORDER BY r.ts, r.event_id
) {having}
"""


def parse_ts(value: str) -> datetime:
    """Accept YYYY-MM-DD or ISO 8601 (assumed UTC when no offset)."""
    d = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def ch_ts(d: datetime) -> str:
    d = d.astimezone(timezone.utc)
    return d.strftime("%Y-%m-%d %H:%M:%S.") + f"{d.microsecond // 1000:03d}"


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    u = urlparse(os.environ.get("AB_CLICKHOUSE_URL", "http://localhost:8123"))
    p = argparse.ArgumentParser(description="Export features + final verdict + labels to Parquet (one row per request).")
    p.add_argument("--org", required=True, help="organisation ID (rows of other orgs are never exported)")
    p.add_argument("--out", required=True, help="output .parquet path")
    p.add_argument("--from", dest="from_", help="start (inclusive), YYYY-MM-DD or ISO 8601 UTC; default 30 days ago")
    p.add_argument("--to", help="end (exclusive); default now")
    p.add_argument("--link-id", help="only this link")
    p.add_argument("--labelled-only", action="store_true", help="only requests that have a label")
    p.add_argument("--database", default=os.environ.get("AB_CLICKHOUSE_DB", "antibot"))
    p.add_argument("--host", default=u.hostname or "localhost")
    p.add_argument("--port", type=int, default=u.port or 8123)
    p.add_argument("--secure", action="store_true", default=u.scheme == "https")
    p.add_argument("--user", default=os.environ.get("AB_CLICKHOUSE_USER", "antibot"))
    p.add_argument("--password", default=os.environ.get("AB_CLICKHOUSE_PASSWORD", ""))
    p.add_argument("--batch-rows", type=int, default=50_000, help="rows per Parquet row group / Arrow batch")
    p.add_argument("--compression", default="zstd", choices=["zstd", "snappy", "gzip", "none"])
    return p.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    a = parse_args(argv)
    import clickhouse_connect  # imported late so --help works without dependencies
    import pyarrow.parquet as pq

    now = datetime.now(timezone.utc)
    to = parse_ts(a.to) if a.to else now
    frm = parse_ts(a.from_) if a.from_ else to - timedelta(days=30)
    if frm >= to:
        print("error: --from must be before --to", file=sys.stderr)
        return 2
    sql = build_query(a.database, a.link_id is not None, a.labelled_only)
    params = {"org": a.org, "from": ch_ts(frm), "to": ch_ts(to), "cut": ch_ts(now - timedelta(seconds=UNRESOLVED_AFTER_S))}
    if a.link_id is not None:
        params["link_id"] = a.link_id

    client = clickhouse_connect.get_client(
        host=a.host, port=a.port, username=a.user, password=a.password, secure=a.secure, database=a.database,
        settings={"output_format_arrow_string_as_string": 1, "output_format_arrow_low_cardinality_as_dictionary": 0},
    )
    writer = None
    rows = 0
    try:
        with client.query_arrow_stream(sql, parameters=params, settings={"max_block_size": a.batch_rows}) as stream:
            for batch in stream:
                if writer is None:
                    writer = pq.ParquetWriter(a.out, batch.schema, compression=None if a.compression == "none" else a.compression)
                writer.write_batch(batch)
                rows += batch.num_rows
        if writer is None:  # no rows: still write an (empty) file with the right schema
            empty = client.query_arrow(sql + " LIMIT 0", parameters=params)
            pq.write_table(empty, a.out)
    finally:
        if writer is not None:
            writer.close()
        client.close()
    print(f"wrote {rows} rows to {a.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
