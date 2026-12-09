-- Milestone 3 (architecture 16.5, 16.6, 16.8). Idempotent; this is what upgrades an existing database (ClickHouse init SQL only runs on a fresh volume).
-- The first block mirrors contracts/clickhouse/003_m3.sql statement for statement (a test compares them); the rest changes the rollups for the M3 semantics.
-- Ingest defaults for absent event fields: kid '', model_log_odds 0, model_version '', model_applied 0, pow_ms 0, variant -1.
ALTER TABLE {{db}}.decision_events ADD COLUMN IF NOT EXISTS kid            String                 DEFAULT '';
ALTER TABLE {{db}}.decision_events ADD COLUMN IF NOT EXISTS model_log_odds Float32                DEFAULT 0;
ALTER TABLE {{db}}.decision_events ADD COLUMN IF NOT EXISTS model_version  LowCardinality(String) DEFAULT '';
ALTER TABLE {{db}}.decision_events ADD COLUMN IF NOT EXISTS model_applied  UInt8                  DEFAULT 0;
ALTER TABLE {{db}}.decision_events ADD COLUMN IF NOT EXISTS pow_ms         UInt32                 DEFAULT 0;
ALTER TABLE {{db}}.decision_events ADD COLUMN IF NOT EXISTS variant        Int16                  DEFAULT -1;

-- Conversions (pixel + server postback). Re-delivered events collapse on the dedupe key; the newest ts wins.
CREATE TABLE IF NOT EXISTS {{db}}.conversions
(
    event_id      String,
    ts            DateTime64(3, 'UTC'),
    org_id        String,
    link_id       String,
    request_id    String,
    conversion_id String,
    value         Float64,
    currency      LowCardinality(String),
    source        LowCardinality(String)   -- pixel | postback
)
ENGINE = ReplacingMergeTree(ts)
ORDER BY (org_id, request_id, conversion_id)
TTL toDateTime(ts) + INTERVAL 365 DAY;

-- Credential-abuse events for operators' own logins (no raw username/IP/password).
CREATE TABLE IF NOT EXISTS {{db}}.login_risk_events
(
    event_id   String,
    ts         DateTime64(3, 'UTC'),
    org_id     String,
    request_id String,
    user_hash  String,
    ip_hash    String,
    device_id  String,
    ua_hash    String,
    outcome    LowCardinality(String),     -- attempt | success | failure
    pw_fp_hash String,
    risk       Float32,
    flags      Array(LowCardinality(String)),
    action     LowCardinality(String)      -- allow | challenge | block
)
ENGINE = MergeTree
ORDER BY (org_id, ts)
TTL toDateTime(ts) + INTERVAL 90 DAY;

-- ---------------------------------------------------------------------------------------------------------------------
-- Rollups for the M3 analytics semantics (api/README.md, "Metric definitions"). Migrations 001-004 are immutable, so the M3 rollups are
-- NEW tables (decision_rollup3, decision_signal_rollup3) fed by new views and backfilled once from the raw events; the M2 rollup
-- tables and views stay untouched (and keep being written, which the M3 queries no longer read).
-- Per event: a page-serving event (outcome sensor | pow | puzzle) is never a final verdict; the final verdict of a request is its
-- latest phase event (challenge > sensor > request); behavior (beacon) and honeypot events never change it.
CREATE TABLE IF NOT EXISTS {{db}}.decision_rollup3
(
    org_id           String,
    link_id          String,
    hour             DateTime('UTC'),
    action           LowCardinality(String),
    category         LowCardinality(String),
    country          LowCardinality(String),
    device_type      LowCardinality(String),
    os               LowCardinality(String),
    browser          LowCardinality(String),
    asn_class        LowCardinality(String),
    clicks           UInt64,
    finals           UInt64,
    human            UInt64,
    bots             UInt64,
    challenged       UInt64,
    passed           UInt64,
    sensor_checked   UInt64,
    sensor_resolved  UInt64,
    whitelisted      UInt64,
    verified_agents  UInt64,
    challenge_passed UInt64,
    challenge_failed UInt64,
    pow_served       UInt64,
    honeypot_hits    UInt64,
    canary_hits      UInt64
)
ENGINE = SummingMergeTree
PARTITION BY toYYYYMM(hour)
ORDER BY (org_id, link_id, hour, action, category, country, device_type, os, browser, asn_class)
TTL hour + INTERVAL 400 DAY;

-- Signal hits: final-verdict events (see above) plus the post-hoc beacon behaviour events (phase beacon).
CREATE TABLE IF NOT EXISTS {{db}}.decision_signal_rollup3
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

-- The backfills and the rollup3 materialized views are applied by runMigrations under a lock: migrations/guarded/005_rollup3_views.sql
