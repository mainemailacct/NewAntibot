-- Milestone 2 (architecture 15.8, 15.11). Idempotent. The API applies its own copy from api/src/clickhouse/migrations/.
ALTER TABLE antibot.decision_events ADD COLUMN IF NOT EXISTS phase        LowCardinality(String) DEFAULT 'request';
ALTER TABLE antibot.decision_events ADD COLUMN IF NOT EXISTS device_hash  String                 DEFAULT '';
ALTER TABLE antibot.decision_events ADD COLUMN IF NOT EXISTS sensor_ms    UInt32                 DEFAULT 0;
ALTER TABLE antibot.decision_events ADD COLUMN IF NOT EXISTS sensor_build LowCardinality(String) DEFAULT '';

CREATE TABLE IF NOT EXISTS antibot.decision_labels
(
    request_id String,
    org_id     String,
    ts         DateTime64(3, 'UTC'),
    label      LowCardinality(String),  -- human | bot
    source     LowCardinality(String),  -- manual | harness | honeypot | conversion
    note       String
)
ENGINE = MergeTree
ORDER BY (org_id, ts)
TTL toDateTime(ts) + INTERVAL 365 DAY;
