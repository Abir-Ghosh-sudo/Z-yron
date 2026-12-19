-- Bind immutable scope snapshots to the authenticated principal that created them.
-- Existing records are matched to accounts by user ID or normalized email when possible.
ALTER TABLE scope_snapshots ADD COLUMN IF NOT EXISTS owner_id TEXT;

UPDATE scope_snapshots AS snapshots
SET owner_id = users.user_id::TEXT
FROM users
WHERE snapshots.owner_id IS NULL
  AND (
    snapshots.authorized_by = users.user_id::TEXT
    OR LOWER(snapshots.authorized_by) = LOWER(users.email_normalized)
  );

-- Legacy rows without a matching account are deliberately quarantined rather than
-- silently attributed to an unrelated principal.
UPDATE scope_snapshots
SET owner_id = 'legacy-unassigned'
WHERE owner_id IS NULL;

ALTER TABLE scope_snapshots ALTER COLUMN owner_id SET NOT NULL;

CREATE INDEX IF NOT EXISTS idx_scope_snapshots_owner_created
    ON scope_snapshots (owner_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_scans_requester_created
    ON scans (requested_by, created_at DESC);
