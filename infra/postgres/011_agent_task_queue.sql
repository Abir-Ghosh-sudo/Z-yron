-- Durable task queue for user-owned MCP and CLI agent connections.
CREATE TABLE IF NOT EXISTS agent_tasks (
    task_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    owner_id TEXT NOT NULL,
    agent_connection_id UUID NOT NULL REFERENCES agent_connections(agent_connection_id),
    scope_snapshot_id TEXT NOT NULL,
    objective TEXT NOT NULL CHECK (length(objective) BETWEEN 1 AND 4000),
    required_capabilities JSONB NOT NULL DEFAULT '[]'::jsonb,
    status TEXT NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending', 'running', 'succeeded', 'failed', 'cancelled')),
    attempt INTEGER NOT NULL DEFAULT 0 CHECK (attempt >= 0 AND attempt <= 5),
    max_attempts INTEGER NOT NULL DEFAULT 2 CHECK (max_attempts BETWEEN 1 AND 5),
    lease_until TIMESTAMPTZ,
    output_json JSONB,
    error_code TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    completed_at TIMESTAMPTZ,
    CHECK (jsonb_typeof(required_capabilities) = 'array'),
    CHECK (output_json IS NULL OR jsonb_typeof(output_json) = 'object')
);
CREATE INDEX IF NOT EXISTS idx_agent_tasks_owner ON agent_tasks(owner_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_agent_tasks_claim ON agent_tasks(agent_connection_id, status, created_at) WHERE status IN ('pending', 'running');
CREATE INDEX IF NOT EXISTS idx_agent_tasks_lease ON agent_tasks(lease_until) WHERE status = 'running';
