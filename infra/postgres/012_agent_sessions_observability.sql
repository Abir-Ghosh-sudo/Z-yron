-- Persist stable agent sessions and bounded execution telemetry across bridge restarts.
ALTER TABLE agent_tasks
    ADD COLUMN IF NOT EXISTS session_id UUID NOT NULL DEFAULT gen_random_uuid(),
    ADD COLUMN IF NOT EXISTS provider_session_id TEXT,
    ADD COLUMN IF NOT EXISTS execution_metadata JSONB NOT NULL DEFAULT '{}'::jsonb;

ALTER TABLE agent_tasks
    ADD CONSTRAINT agent_tasks_execution_metadata_object
    CHECK (jsonb_typeof(execution_metadata) = 'object');
