CREATE DATABASE IF NOT EXISTS antibot;

CREATE TABLE IF NOT EXISTS antibot.decision_events
(
    event_id        UUID,
    event_type      LowCardinality(String),
    ts              DateTime64(9, 'UTC'),
    request_id      String,
    org_id          String,
    link_id         String,
    host            LowCardinality(String),
    slug            String,
    action          LowCardinality(String),
    outcome         LowCardinality(String),
    dest_host       LowCardinality(String),
    risk            Float32,
    log_odds        Float32,
    mode            LowCardinality(String),
    challenge_type  LowCardinality(String),
    bot_action      LowCardinality(String),
    category        LowCardinality(String),
    is_human        Bool,
    verified_agent  Bool,
    whitelisted     Bool,
    country         LowCardinality(String),
    asn             UInt32,
    asn_class       LowCardinality(String),
    device_type     LowCardinality(String),
    os              LowCardinality(String),
    browser         LowCardinality(String),
    browser_major   UInt16,
    in_app          LowCardinality(String),
    ip_hash         String,
    ja4             String,
    ja3_hash        String,
    h2_fp           String,
    header_fp       String,
    tcp_os          LowCardinality(String),
    ua_hash         String,
    signals         Array(Tuple(id String, layer UInt8, score Float32, conf Float32, weight Float32, points Float32)),
    degraded        Array(LowCardinality(String)),
    features        Map(LowCardinality(String), Float32),
    latency_us      UInt32,
    engine_version  LowCardinality(String),
    INDEX idx_ip_hash ip_hash TYPE bloom_filter(0.01) GRANULARITY 4
)
ENGINE = MergeTree
PARTITION BY toYYYYMM(ts)
ORDER BY (org_id, link_id, ts)
TTL toDateTime(ts) + INTERVAL 90 DAY;
