-- Independent, expiring proof-of-control challenges for registered projects.
ALTER TABLE projects
    ADD COLUMN IF NOT EXISTS ownership_status TEXT NOT NULL DEFAULT 'unverified'
        CHECK (ownership_status IN ('unverified', 'verified')),
    ADD COLUMN IF NOT EXISTS ownership_verified_at TIMESTAMPTZ;

ALTER TABLE projects DROP CONSTRAINT IF EXISTS projects_ownership_state_consistency;
ALTER TABLE projects ADD CONSTRAINT projects_ownership_state_consistency CHECK (
    (ownership_status = 'unverified' AND ownership_verified_at IS NULL)
    OR (ownership_status = 'verified' AND ownership_verified_at IS NOT NULL)
);

CREATE TABLE IF NOT EXISTS project_ownership_challenges (
    challenge_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id UUID NOT NULL REFERENCES projects(project_id) ON DELETE CASCADE,
    owner_id TEXT NOT NULL,
    method TEXT NOT NULL CHECK (method IN ('github_file', 'dns_txt')),
    resource TEXT NOT NULL CHECK (length(resource) BETWEEN 1 AND 500),
    token_sha256 CHAR(64) NOT NULL CHECK (token_sha256 ~ '^[0-9a-f]{64}$'),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL,
    verified_at TIMESTAMPTZ,
    CHECK (expires_at > created_at)
);
CREATE INDEX IF NOT EXISTS idx_project_ownership_pending
    ON project_ownership_challenges (project_id, owner_id, expires_at DESC)
    WHERE verified_at IS NULL;
CREATE UNIQUE INDEX IF NOT EXISTS idx_project_ownership_one_pending
    ON project_ownership_challenges (project_id, method, resource)
    WHERE verified_at IS NULL;
