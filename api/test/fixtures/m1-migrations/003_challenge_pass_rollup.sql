-- challenge_pass events are rolled up into decision_hourly under the pseudo action 'CHALLENGE_PASS'
-- (is_human forced true). The decision MV (002) is untouched, so this file is purely additive and idempotent.
-- One-time backfill: runs only while the rollup holds no CHALLENGE_PASS rows, and before the MV exists.
INSERT INTO {{db}}.decision_hourly
SELECT org_id, link_id, toStartOfHour(ts) AS hour, 'CHALLENGE_PASS' AS action, category, country, device_type, os, browser,
       asn_class, true AS is_human, verified_agent, whitelisted, count() AS cnt
FROM {{db}}.decision_events
WHERE event_type = 'challenge_pass'
  AND (SELECT count() FROM {{db}}.decision_hourly WHERE action = 'CHALLENGE_PASS') = 0
GROUP BY org_id, link_id, hour, category, country, device_type, os, browser, asn_class, verified_agent, whitelisted;

CREATE MATERIALIZED VIEW IF NOT EXISTS {{db}}.decision_hourly_pass_mv
TO {{db}}.decision_hourly
AS
SELECT
    org_id,
    link_id,
    toStartOfHour(ts) AS hour,
    'CHALLENGE_PASS' AS action,
    category,
    country,
    device_type,
    os,
    browser,
    asn_class,
    true AS is_human,
    verified_agent,
    whitelisted,
    count() AS cnt
FROM {{db}}.decision_events
WHERE event_type = 'challenge_pass'
GROUP BY org_id, link_id, hour, category, country, device_type, os, browser, asn_class, verified_agent, whitelisted;
