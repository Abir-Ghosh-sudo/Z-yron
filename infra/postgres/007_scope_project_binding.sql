-- Bind immutable scope snapshots to the authenticated project owner and project.
ALTER TABLE scope_snapshots
    ADD COLUMN IF NOT EXISTS owner_id TEXT,
    ADD COLUMN IF NOT EXISTS project_id UUID REFERENCES projects(project_id) ON DELETE CASCADE;

CREATE INDEX IF NOT EXISTS idx_scope_snapshots_owner_created
    ON scope_snapshots (owner_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_scope_snapshots_project
    ON scope_snapshots (project_id, created_at DESC);

ALTER TABLE scope_snapshots DROP CONSTRAINT IF EXISTS scope_snapshots_owner_project_pair;
ALTER TABLE scope_snapshots ADD CONSTRAINT scope_snapshots_owner_project_pair CHECK (
    (owner_id IS NULL AND project_id IS NULL)
    OR (owner_id IS NOT NULL AND project_id IS NOT NULL)
);
