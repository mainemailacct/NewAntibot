-- Milestone 2 (architecture 15.8, 15.11): two-phase events, labels and the two-phase rollup. Idempotent.
-- Mirrors contracts/clickhouse/002_m2_sensor.sql for the event columns and the labels table.
ALTER TABLE {{db}}.decision_events ADD COLUMN IF NOT EXISTS phase        LowCardinality(String) DEFAULT 'request';
ALTER TABLE {{db}}.decision_events ADD COLUMN IF NOT EXISTS device_hash  String                 DEFAULT '';
ALTER TABLE {{db}}.decision_events ADD COLUMN IF NOT EXISTS sensor_ms    UInt32                 DEFAULT 0;
ALTER TABLE {{db}}.decision_events ADD COLUMN IF NOT EXISTS sensor_build LowCardinality(String) DEFAULT '';

CREATE TABLE IF NOT EXISTS {{db}}.decision_labels
(
    request_id String,
    org_id     String,
    ts         DateTime64(3, 'UTC'),
    label      LowCardinality(String),
    source     LowCardinality(String),
    note       String
)
ENGINE = MergeTree
ORDER BY (org_id, ts)
TTL toDateTime(ts) + INTERVAL 365 DAY;

-- Rollup of per-event counters (see api/README.md, "Metric definitions"). Every column after asn_class is a counter.
-- Per event: clicks = request-phase decision, finals = request-phase decision without outcome sensor plus every sensor-phase event,
-- human/bots = the final verdict (M1 challenge_pass events add to human only), sensor_checked = request phase with outcome sensor,
-- sensor_resolved = sensor-phase events. Events of Milestone 1 have phase request (column default), so they keep their meaning.
CREATE TABLE IF NOT EXISTS {{db}}.decision_rollup
(
    org_id          String,
    link_id         String,
    hour            DateTime('UTC'),
    action          LowCardinality(String),
    category        LowCardinality(String),
    country         LowCardinality(String),
    device_type     LowCardinality(String),
    os              LowCardinality(String),
    browser         LowCardinality(String),
    asn_class       LowCardinality(String),
    clicks          UInt64,
    finals          UInt64,
    human           UInt64,
    bots            UInt64,
    challenged      UInt64,
    passed          UInt64,
    sensor_checked  UInt64,
    sensor_resolved UInt64,
    whitelisted     UInt64,
    verified_agents UInt64
)
ENGINE = SummingMergeTree
PARTITION BY toYYYYMM(hour)
ORDER BY (org_id, link_id, hour, action, category, country, device_type, os, browser, asn_class)
TTL hour + INTERVAL 400 DAY;

-- Replace the Milestone 1 views (the decision_hourly table is kept, no longer written).
DROP VIEW IF EXISTS {{db}}.decision_hourly_mv;
DROP VIEW IF EXISTS {{db}}.decision_hourly_pass_mv;

-- One-time backfill from the raw events: only while the rollup is empty and before its view exists.
INSERT INTO {{db}}.decision_rollup
SELECT
    org_id, link_id, toStartOfHour(ts) AS hour,
    if(phase = 'request' AND event_type = 'challenge_pass', 'CHALLENGE_PASS', action) AS action,
    category, country, device_type, os, browser, asn_class,
    sum(toUInt64(phase = 'request' AND event_type = 'decision')) AS clicks,
    sum(toUInt64((phase = 'request' AND event_type = 'decision' AND outcome != 'sensor') OR phase = 'sensor')) AS finals,
    sum(toUInt64(((phase = 'request' AND event_type = 'decision' AND outcome != 'sensor') OR phase = 'sensor' OR (phase = 'request' AND event_type = 'challenge_pass')) AND (is_human OR event_type = 'challenge_pass'))) AS human,
    sum(toUInt64(((phase = 'request' AND event_type = 'decision' AND outcome != 'sensor') OR phase = 'sensor') AND NOT verified_agent AND NOT (is_human OR event_type = 'challenge_pass') AND (action IN ('BLOCK', 'DECEIVE') OR (phase = 'sensor' AND event_type = 'challenge_fail')))) AS bots,
    sum(toUInt64(phase = 'request' AND event_type = 'decision' AND action = 'CHALLENGE')) AS challenged,
    sum(toUInt64(phase = 'request' AND event_type = 'challenge_pass')) AS passed,
    sum(toUInt64(phase = 'request' AND event_type = 'decision' AND outcome = 'sensor')) AS sensor_checked,
    sum(toUInt64(phase = 'sensor')) AS sensor_resolved,
    sum(toUInt64(phase = 'request' AND event_type = 'decision' AND whitelisted)) AS whitelisted,
    sum(toUInt64(phase = 'request' AND event_type = 'decision' AND verified_agent)) AS verified_agents
FROM {{db}}.decision_events
WHERE (phase = 'sensor' OR event_type IN ('decision', 'challenge_pass'))
  AND (SELECT count() FROM {{db}}.decision_rollup) = 0
GROUP BY org_id, link_id, hour, action, category, country, device_type, os, browser, asn_class;

CREATE MATERIALIZED VIEW IF NOT EXISTS {{db}}.decision_rollup_mv
TO {{db}}.decision_rollup
AS
SELECT
    org_id, link_id, toStartOfHour(ts) AS hour,
    if(phase = 'request' AND event_type = 'challenge_pass', 'CHALLENGE_PASS', action) AS action,
    category, country, device_type, os, browser, asn_class,
    sum(toUInt64(phase = 'request' AND event_type = 'decision')) AS clicks,
    sum(toUInt64((phase = 'request' AND event_type = 'decision' AND outcome != 'sensor') OR phase = 'sensor')) AS finals,
    sum(toUInt64(((phase = 'request' AND event_type = 'decision' AND outcome != 'sensor') OR phase = 'sensor' OR (phase = 'request' AND event_type = 'challenge_pass')) AND (is_human OR event_type = 'challenge_pass'))) AS human,
    sum(toUInt64(((phase = 'request' AND event_type = 'decision' AND outcome != 'sensor') OR phase = 'sensor') AND NOT verified_agent AND NOT (is_human OR event_type = 'challenge_pass') AND (action IN ('BLOCK', 'DECEIVE') OR (phase = 'sensor' AND event_type = 'challenge_fail')))) AS bots,
    sum(toUInt64(phase = 'request' AND event_type = 'decision' AND action = 'CHALLENGE')) AS challenged,
    sum(toUInt64(phase = 'request' AND event_type = 'challenge_pass')) AS passed,
    sum(toUInt64(phase = 'request' AND event_type = 'decision' AND outcome = 'sensor')) AS sensor_checked,
    sum(toUInt64(phase = 'sensor')) AS sensor_resolved,
    sum(toUInt64(phase = 'request' AND event_type = 'decision' AND whitelisted)) AS whitelisted,
    sum(toUInt64(phase = 'request' AND event_type = 'decision' AND verified_agent)) AS verified_agents
FROM {{db}}.decision_events
WHERE phase = 'sensor' OR event_type IN ('decision', 'challenge_pass')
GROUP BY org_id, link_id, hour, action, category, country, device_type, os, browser, asn_class;

-- Per-signal hits of final-verdict events (request-phase decisions without sensor page + sensor-phase events) for GET /analytics/signals.
CREATE TABLE IF NOT EXISTS {{db}}.decision_signal_rollup
(
    org_id     String,
    link_id    String,
    hour       DateTime('UTC'),
    signal_id  LowCardinality(String),
    layer      UInt8,
    action     LowCardinality(String),
    phase      LowCardinality(String),
    hits       UInt64,
    points_sum Float64
)
ENGINE = SummingMergeTree
PARTITION BY toYYYYMM(hour)
ORDER BY (org_id, link_id, hour, signal_id, layer, action, phase)
TTL hour + INTERVAL 400 DAY;

INSERT INTO {{db}}.decision_signal_rollup
SELECT org_id, link_id, toStartOfHour(ts) AS hour, sid AS signal_id, slayer AS layer, action, phase, count() AS hits, sum(toFloat64(spoints)) AS points_sum
FROM {{db}}.decision_events
ARRAY JOIN signals.id AS sid, signals.layer AS slayer, signals.points AS spoints
WHERE (phase = 'sensor' OR (phase = 'request' AND event_type = 'decision' AND outcome != 'sensor'))
  AND (SELECT count() FROM {{db}}.decision_signal_rollup) = 0
GROUP BY org_id, link_id, hour, signal_id, layer, action, phase;

CREATE MATERIALIZED VIEW IF NOT EXISTS {{db}}.decision_signal_rollup_mv
TO {{db}}.decision_signal_rollup
AS
SELECT org_id, link_id, toStartOfHour(ts) AS hour, sid AS signal_id, slayer AS layer, action, phase, count() AS hits, sum(toFloat64(spoints)) AS points_sum
FROM {{db}}.decision_events
ARRAY JOIN signals.id AS sid, signals.layer AS slayer, signals.points AS spoints
WHERE phase = 'sensor' OR (phase = 'request' AND event_type = 'decision' AND outcome != 'sensor')
GROUP BY org_id, link_id, hour, signal_id, layer, action, phase;
