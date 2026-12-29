-- Durable multi-agent workflow checkpoints and append-only coordination messages.
CREATE TABLE IF NOT EXISTS agent_workflows (
    workflow_id UUID PRIMARY KEY,
    owner_id TEXT NOT NULL,
    scope_snapshot_id TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('pending','running','waiting_approval','completed','partial','failed','cancelled')),
    plan_json JSONB NOT NULL CHECK (jsonb_typeof(plan_json) = 'object'),
    state_json JSONB NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(state_json) = 'object'),
    version BIGINT NOT NULL DEFAULT 0 CHECK (version >= 0),
    lease_until TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    completed_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_agent_workflows_owner
    ON agent_workflows(owner_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_agent_workflows_recovery
    ON agent_workflows(lease_until, updated_at)
    WHERE status IN ('pending','running','waiting_approval');

CREATE TABLE IF NOT EXISTS agent_workflow_events (
    event_id BIGSERIAL PRIMARY KEY,
    workflow_id UUID NOT NULL REFERENCES agent_workflows(workflow_id) ON DELETE CASCADE,
    owner_id TEXT NOT NULL,
    event_type TEXT NOT NULL CHECK (length(event_type) BETWEEN 1 AND 80),
    payload JSONB NOT NULL DEFAULT '{}'::jsonb
        CHECK (jsonb_typeof(payload) = 'object' AND pg_column_size(payload) <= 16384),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_agent_workflow_events_owner
    ON agent_workflow_events(owner_id, workflow_id, event_id);

CREATE TABLE IF NOT EXISTS agent_messages (
    message_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    workflow_id UUID NOT NULL REFERENCES agent_workflows(workflow_id) ON DELETE CASCADE,
    owner_id TEXT NOT NULL,
    sender_task_id TEXT NOT NULL,
    recipient_task_id TEXT,
    message_type TEXT NOT NULL CHECK (message_type IN ('finding','evidence','dependency','status','question','answer')),
    payload JSONB NOT NULL CHECK (jsonb_typeof(payload) = 'object' AND pg_column_size(payload) <= 16384),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_agent_messages_workflow
    ON agent_messages(owner_id, workflow_id, created_at);
