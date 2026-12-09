-- Guarded rollup3 steps (applied by runMigrations under a cross-process lock, see migrate.ts): per rollup the backfill INSERT then the
-- materialized view, in this order. Not executed by the plain statement loader (this file lives in a sub-directory).
-- One-time backfill (M1 + M2 + M3 events) while the table is empty and before its view exists.
INSERT INTO {{db}}.decision_rollup3 (org_id, link_id, hour, action, category, country, device_type, os, browser, asn_class, clicks, finals, human, bots, challenged, passed, sensor_checked, sensor_resolved, whitelisted, verified_agents, challenge_passed, challenge_failed, pow_served, honeypot_hits, canary_hits)
SELECT
    org_id, link_id, toStartOfHour(ts) AS hour,
    if(phase = 'request' AND event_type = 'challenge_pass', 'CHALLENGE_PASS', action) AS action,
    category, country, device_type, os, browser, asn_class,
    sum(toUInt64(phase = 'request' AND event_type = 'decision')) AS clicks,
    sum(toUInt64((((phase = 'request' AND event_type = 'decision') OR (phase IN ('sensor', 'challenge') AND event_type IN ('decision', 'challenge_pass', 'challenge_fail'))) AND outcome NOT IN ('sensor', 'pow', 'puzzle')))) AS finals,
    sum(toUInt64(((((phase = 'request' AND event_type = 'decision') OR (phase IN ('sensor', 'challenge') AND event_type IN ('decision', 'challenge_pass', 'challenge_fail'))) AND outcome NOT IN ('sensor', 'pow', 'puzzle')) OR (phase = 'request' AND event_type = 'challenge_pass')) AND (is_human OR event_type = 'challenge_pass'))) AS human,
    sum(toUInt64((((phase = 'request' AND event_type = 'decision') OR (phase IN ('sensor', 'challenge') AND event_type IN ('decision', 'challenge_pass', 'challenge_fail'))) AND outcome NOT IN ('sensor', 'pow', 'puzzle')) AND NOT verified_agent AND NOT (is_human OR event_type = 'challenge_pass') AND (action IN ('BLOCK', 'DECEIVE') OR (phase IN ('sensor', 'challenge') AND event_type = 'challenge_fail')))) AS bots,
    sum(toUInt64(phase = 'request' AND event_type = 'decision' AND action = 'CHALLENGE')) AS challenged,
    sum(toUInt64(phase = 'request' AND event_type = 'challenge_pass')) AS passed,
    sum(toUInt64(phase = 'request' AND event_type = 'decision' AND outcome = 'sensor')) AS sensor_checked,
    sum(toUInt64(phase = 'sensor' AND event_type IN ('decision', 'challenge_pass', 'challenge_fail'))) AS sensor_resolved,
    sum(toUInt64(phase = 'request' AND event_type = 'decision' AND whitelisted)) AS whitelisted,
    sum(toUInt64(phase = 'request' AND event_type = 'decision' AND verified_agent)) AS verified_agents,
    sum(toUInt64(phase = 'challenge' AND event_type = 'challenge_pass')) AS challenge_passed,
    sum(toUInt64(phase = 'challenge' AND event_type = 'challenge_fail')) AS challenge_failed,
    sum(toUInt64(((phase = 'request' AND event_type = 'decision') OR (phase = 'sensor' AND event_type IN ('decision', 'challenge_pass', 'challenge_fail'))) AND outcome = 'pow')) AS pow_served,
    sum(toUInt64(event_type = 'honeypot')) AS honeypot_hits,
    sum(toUInt64(phase = 'request' AND event_type = 'decision' AND arrayExists(x -> x.id = 'l8.canary.hit', signals))) AS canary_hits
FROM {{db}}.decision_events
WHERE (phase IN ('sensor', 'challenge') OR event_type IN ('decision', 'challenge_pass', 'honeypot'))
GROUP BY org_id, link_id, hour, action, category, country, device_type, os, browser, asn_class;

CREATE MATERIALIZED VIEW IF NOT EXISTS {{db}}.decision_rollup3_mv
TO {{db}}.decision_rollup3
AS
SELECT
    org_id, link_id, toStartOfHour(ts) AS hour,
    if(phase = 'request' AND event_type = 'challenge_pass', 'CHALLENGE_PASS', action) AS action,
    category, country, device_type, os, browser, asn_class,
    sum(toUInt64(phase = 'request' AND event_type = 'decision')) AS clicks,
    sum(toUInt64((((phase = 'request' AND event_type = 'decision') OR (phase IN ('sensor', 'challenge') AND event_type IN ('decision', 'challenge_pass', 'challenge_fail'))) AND outcome NOT IN ('sensor', 'pow', 'puzzle')))) AS finals,
    sum(toUInt64(((((phase = 'request' AND event_type = 'decision') OR (phase IN ('sensor', 'challenge') AND event_type IN ('decision', 'challenge_pass', 'challenge_fail'))) AND outcome NOT IN ('sensor', 'pow', 'puzzle')) OR (phase = 'request' AND event_type = 'challenge_pass')) AND (is_human OR event_type = 'challenge_pass'))) AS human,
    sum(toUInt64((((phase = 'request' AND event_type = 'decision') OR (phase IN ('sensor', 'challenge') AND event_type IN ('decision', 'challenge_pass', 'challenge_fail'))) AND outcome NOT IN ('sensor', 'pow', 'puzzle')) AND NOT verified_agent AND NOT (is_human OR event_type = 'challenge_pass') AND (action IN ('BLOCK', 'DECEIVE') OR (phase IN ('sensor', 'challenge') AND event_type = 'challenge_fail')))) AS bots,
    sum(toUInt64(phase = 'request' AND event_type = 'decision' AND action = 'CHALLENGE')) AS challenged,
    sum(toUInt64(phase = 'request' AND event_type = 'challenge_pass')) AS passed,
    sum(toUInt64(phase = 'request' AND event_type = 'decision' AND outcome = 'sensor')) AS sensor_checked,
    sum(toUInt64(phase = 'sensor' AND event_type IN ('decision', 'challenge_pass', 'challenge_fail'))) AS sensor_resolved,
    sum(toUInt64(phase = 'request' AND event_type = 'decision' AND whitelisted)) AS whitelisted,
    sum(toUInt64(phase = 'request' AND event_type = 'decision' AND verified_agent)) AS verified_agents,
    sum(toUInt64(phase = 'challenge' AND event_type = 'challenge_pass')) AS challenge_passed,
    sum(toUInt64(phase = 'challenge' AND event_type = 'challenge_fail')) AS challenge_failed,
    sum(toUInt64(((phase = 'request' AND event_type = 'decision') OR (phase = 'sensor' AND event_type IN ('decision', 'challenge_pass', 'challenge_fail'))) AND outcome = 'pow')) AS pow_served,
    sum(toUInt64(event_type = 'honeypot')) AS honeypot_hits,
    sum(toUInt64(phase = 'request' AND event_type = 'decision' AND arrayExists(x -> x.id = 'l8.canary.hit', signals))) AS canary_hits
FROM {{db}}.decision_events
WHERE phase IN ('sensor', 'challenge') OR event_type IN ('decision', 'challenge_pass', 'honeypot')
GROUP BY org_id, link_id, hour, action, category, country, device_type, os, browser, asn_class;

INSERT INTO {{db}}.decision_signal_rollup3 (org_id, link_id, hour, signal_id, layer, action, phase, hits, points_sum)
SELECT org_id, link_id, toStartOfHour(ts) AS hour, sid AS signal_id, slayer AS layer, action, phase, count() AS hits, sum(toFloat64(spoints)) AS points_sum
FROM {{db}}.decision_events
ARRAY JOIN signals.id AS sid, signals.layer AS slayer, signals.points AS spoints
WHERE ((((phase = 'request' AND event_type = 'decision') OR (phase IN ('sensor', 'challenge') AND event_type IN ('decision', 'challenge_pass', 'challenge_fail'))) AND outcome NOT IN ('sensor', 'pow', 'puzzle')) OR (phase = 'beacon' AND event_type = 'behavior'))
GROUP BY org_id, link_id, hour, signal_id, layer, action, phase;

CREATE MATERIALIZED VIEW IF NOT EXISTS {{db}}.decision_signal_rollup3_mv
TO {{db}}.decision_signal_rollup3
AS
SELECT org_id, link_id, toStartOfHour(ts) AS hour, sid AS signal_id, slayer AS layer, action, phase, count() AS hits, sum(toFloat64(spoints)) AS points_sum
FROM {{db}}.decision_events
ARRAY JOIN signals.id AS sid, signals.layer AS slayer, signals.points AS spoints
WHERE (((phase = 'request' AND event_type = 'decision') OR (phase IN ('sensor', 'challenge') AND event_type IN ('decision', 'challenge_pass', 'challenge_fail'))) AND outcome NOT IN ('sensor', 'pow', 'puzzle'))
   OR (phase = 'beacon' AND event_type = 'behavior')
GROUP BY org_id, link_id, hour, signal_id, layer, action, phase;
