-- Persistent BYOAI agent connections. Credentials are stored only as SHA-256 hashes.
CREATE TABLE IF NOT EXISTS agent_connections (
    agent_connection_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    owner_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    display_name TEXT NOT NULL,
    protocol TEXT NOT NULL CHECK (protocol IN ('mcp', 'cli', 'bridge')),
    capabilities JSONB NOT NULL DEFAULT '[]'::jsonb,
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    token_hash CHAR(64) NOT NULL UNIQUE,
    status TEXT NOT NULL DEFAULT 'active'
        CHECK (status IN ('active', 'offline', 'revoked')),
    connected_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    revoked_at TIMESTAMPTZ,
    CHECK (jsonb_typeof(capabilities) = 'array'),
    CHECK (jsonb_typeof(metadata) = 'object'),
    CHECK ((status = 'revoked') = (revoked_at IS NOT NULL))
);
CREATE INDEX IF NOT EXISTS idx_agent_connections_owner
    ON agent_connections (owner_id, connected_at DESC);
CREATE INDEX IF NOT EXISTS idx_agent_connections_status
    ON agent_connections (status, last_seen_at DESC);
