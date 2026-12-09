-- Milestone 5 (architecture 18.2, 18.3). Idempotent and additive; defaults apply to events of older edges.
-- Ingest defaults for absent event fields: captcha_provider '', captcha_status '', interactive_reason ''.
ALTER TABLE antibot.decision_events ADD COLUMN IF NOT EXISTS captcha_provider   LowCardinality(String) DEFAULT '';
ALTER TABLE antibot.decision_events ADD COLUMN IF NOT EXISTS captcha_status     LowCardinality(String) DEFAULT '';
ALTER TABLE antibot.decision_events ADD COLUMN IF NOT EXISTS interactive_reason LowCardinality(String) DEFAULT '';
