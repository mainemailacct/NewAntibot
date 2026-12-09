-- T-055 (M2 fix 16, architecture 17.6): decision-log page speed. The raw table is ordered (org_id, link_id, ts); a page across all links of
-- an org (no link filter) must merge every link's range. This projection keeps a copy ordered (org_id, ts, event_id), so the page query
-- `WHERE org_id = ? [AND ts range] ORDER BY ts DESC, event_id DESC LIMIT n` reads in order and stops after n matching rows.
-- Idempotent: ADD PROJECTION IF NOT EXISTS. New parts get the projection on insert and merge; parts written before the upgrade are
-- materialized by runMigrations (migrate.ts, ensureLogProjection) as a background mutation, only while some active part still lacks it.
ALTER TABLE {{db}}.decision_events ADD PROJECTION IF NOT EXISTS p_log (SELECT * ORDER BY org_id, ts, event_id);
