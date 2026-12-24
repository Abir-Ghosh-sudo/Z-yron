-- Bind optional Agent Hub executions to an owner-owned assessment scan.
ALTER TABLE agent_tasks
    ADD COLUMN IF NOT EXISTS scan_id UUID REFERENCES scans(scan_id) ON DELETE SET NULL;
CREATE INDEX IF NOT EXISTS idx_agent_tasks_scan
    ON agent_tasks(scan_id, created_at DESC) WHERE scan_id IS NOT NULL;

-- Append-only, owner-scoped execution timeline for Agent Hub tasks.
CREATE TABLE IF NOT EXISTS agent_task_events (
    event_id BIGSERIAL PRIMARY KEY,
    task_id UUID NOT NULL REFERENCES agent_tasks(task_id) ON DELETE CASCADE,
    owner_id TEXT NOT NULL,
    actor_type TEXT NOT NULL CHECK (actor_type IN ('owner', 'agent', 'system')),
    event_type TEXT NOT NULL CHECK (event_type IN (
        'dispatched', 'claimed', 'started', 'heartbeat', 'progress',
        'retry_scheduled', 'completed', 'failed', 'cancelled',
        'provider_auth_failed', 'provider_unavailable', 'output_rejected'
    )),
    message TEXT NOT NULL DEFAULT '' CHECK (length(message) <= 240),
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb
        CHECK (jsonb_typeof(metadata) = 'object' AND pg_column_size(metadata) <= 4096),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_agent_task_events_owner_task
    ON agent_task_events(owner_id, task_id, event_id DESC);
CREATE INDEX IF NOT EXISTS idx_agent_task_events_retention
    ON agent_task_events(created_at);
