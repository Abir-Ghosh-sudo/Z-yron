-- Bind newly created scope snapshots to a verified, owner-owned project.
-- Existing snapshots remain unbound and are intentionally rejected by current scan paths.
ALTER TABLE scope_snapshots
    ADD COLUMN IF NOT EXISTS project_id UUID
        REFERENCES projects(project_id) ON DELETE RESTRICT;

CREATE INDEX IF NOT EXISTS idx_scope_snapshots_project_created
    ON scope_snapshots (project_id, created_at DESC)
    WHERE project_id IS NOT NULL;
