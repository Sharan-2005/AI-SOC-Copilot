-- =============================================================================
-- Migration 001: Phase 4 AI Analysis Enrichment & MITRE T1548 Sync
-- Non-destructive, idempotent migration preserving all existing data.
-- =============================================================================

ALTER TABLE ai_analyses ADD COLUMN IF NOT EXISTS analysis_type VARCHAR(64);
ALTER TABLE ai_analyses ADD COLUMN IF NOT EXISTS model_name VARCHAR(128);
ALTER TABLE ai_analyses ADD COLUMN IF NOT EXISTS summary TEXT;
ALTER TABLE ai_analyses ADD COLUMN IF NOT EXISTS impact TEXT;
ALTER TABLE ai_analyses ADD COLUMN IF NOT EXISTS next_steps JSONB;

INSERT INTO mitre_techniques (technique_id, name, tactic, description)
VALUES (
    'T1548',
    'Abuse Elevation Control Mechanism',
    'Privilege Escalation',
    'Adversaries may circumvent mechanisms designed to control elevate privileges (such as sudo, su, or UAC) to gain higher-level permissions.'
)
ON CONFLICT (technique_id) DO UPDATE
SET name = EXCLUDED.name,
    tactic = EXCLUDED.tactic,
    description = EXCLUDED.description;
