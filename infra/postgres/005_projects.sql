-- Developer-owned project registry. Authorization attestations are declarations, not proof.
CREATE TABLE IF NOT EXISTS projects (
    project_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    owner_id TEXT NOT NULL,
    name TEXT NOT NULL CHECK (length(name) BETWEEN 2 AND 100),
    kind TEXT NOT NULL CHECK (kind IN ('local', 'github', 'web', 'api')),
    description TEXT NOT NULL DEFAULT '' CHECK (length(description) <= 1000),
    repository_url TEXT,
    targets JSONB NOT NULL DEFAULT '[]'::jsonb,
    authorization_status TEXT NOT NULL DEFAULT 'unverified'
        CHECK (authorization_status IN ('unverified', 'attested', 'expired')),
    authorization_ref TEXT,
    authorized_by TEXT,
    authorization_valid_until TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CHECK (jsonb_typeof(targets) = 'array'),
    CHECK ((authorization_status = 'unverified' AND authorization_ref IS NULL
        AND authorized_by IS NULL AND authorization_valid_until IS NULL)
        OR (authorization_status IN ('attested', 'expired') AND authorization_ref IS NOT NULL
        AND authorized_by IS NOT NULL AND authorization_valid_until IS NOT NULL))
);
CREATE INDEX IF NOT EXISTS idx_projects_owner_created ON projects (owner_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_projects_authorization_expiry ON projects (authorization_status, authorization_valid_until);
