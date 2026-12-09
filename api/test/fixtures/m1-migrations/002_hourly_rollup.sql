CREATE TABLE IF NOT EXISTS {{db}}.decision_hourly
(
    org_id         String,
    link_id        String,
    hour           DateTime('UTC'),
    action         LowCardinality(String),
    category       LowCardinality(String),
    country        LowCardinality(String),
    device_type    LowCardinality(String),
    os             LowCardinality(String),
    browser        LowCardinality(String),
    asn_class      LowCardinality(String),
    is_human       Bool,
    verified_agent Bool,
    whitelisted    Bool,
    cnt            UInt64
)
ENGINE = SummingMergeTree
PARTITION BY toYYYYMM(hour)
ORDER BY (org_id, link_id, hour, action, category, country, device_type, os, browser, asn_class, is_human, verified_agent, whitelisted)
TTL hour + INTERVAL 400 DAY;

CREATE MATERIALIZED VIEW IF NOT EXISTS {{db}}.decision_hourly_mv
TO {{db}}.decision_hourly
AS
SELECT
    org_id,
    link_id,
    toStartOfHour(ts) AS hour,
    action,
    category,
    country,
    device_type,
    os,
    browser,
    asn_class,
    is_human,
    verified_agent,
    whitelisted,
    count() AS cnt
FROM {{db}}.decision_events
WHERE event_type = 'decision'
GROUP BY org_id, link_id, hour, action, category, country, device_type, os, browser, asn_class, is_human, verified_agent, whitelisted;
