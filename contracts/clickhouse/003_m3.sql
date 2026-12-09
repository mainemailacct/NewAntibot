-- Milestone 3 (architecture 16.8). Idempotent. The API mirrors it as api/src/clickhouse/migrations/005_m3.sql (T-037).
-- Ingest defaults for absent event fields: kid '', model_log_odds 0, model_version '', model_applied 0, pow_ms 0, variant -1.
ALTER TABLE antibot.decision_events ADD COLUMN IF NOT EXISTS kid            String                 DEFAULT '';
ALTER TABLE antibot.decision_events ADD COLUMN IF NOT EXISTS model_log_odds Float32                DEFAULT 0;
ALTER TABLE antibot.decision_events ADD COLUMN IF NOT EXISTS model_version  LowCardinality(String) DEFAULT '';
ALTER TABLE antibot.decision_events ADD COLUMN IF NOT EXISTS model_applied  UInt8                  DEFAULT 0;
ALTER TABLE antibot.decision_events ADD COLUMN IF NOT EXISTS pow_ms         UInt32                 DEFAULT 0;
ALTER TABLE antibot.decision_events ADD COLUMN IF NOT EXISTS variant        Int16                  DEFAULT -1;

-- Conversions (pixel + server postback). Re-delivered events collapse on the dedupe key; the newest ts wins.
CREATE TABLE IF NOT EXISTS antibot.conversions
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
CREATE TABLE IF NOT EXISTS antibot.login_risk_events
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
