-- Bind every immutable scope snapshot to the authenticated principal that created it.
-- Existing rows are retained and backfilled from their original authorization declaration.
ALTER TABLE scope_snapshots ADD COLUMN IF NOT EXISTS owner_id TEXT;
UPDATE scope_snapshots SET owner_id = authorized_by WHERE owner_id IS NULL;
ALTER TABLE scope_snapshots ALTER COLUMN owner_id SET NOT NULL;

CREATE INDEX IF NOT EXISTS idx_scope_snapshots_owner_created
    ON scope_snapshots (owner_id, created_at DESC);

-- Ensure scan list/detail queries remain efficient within a principal boundary.
CREATE INDEX IF NOT EXISTS idx_scans_requester_created
    ON scans (requested_by, created_at DESC);
