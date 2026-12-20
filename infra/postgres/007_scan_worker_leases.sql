-- Durable PostgreSQL scan leases. Workers claim with SKIP LOCKED and must
-- renew their lease; expired leases can be reclaimed after a worker crash.
ALTER TABLE scans
    ADD COLUMN IF NOT EXISTS attempt_count INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS max_attempts INTEGER NOT NULL DEFAULT 3,
    ADD COLUMN IF NOT EXISTS available_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    ADD COLUMN IF NOT EXISTS lease_owner TEXT,
    ADD COLUMN IF NOT EXISTS lease_expires_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS heartbeat_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS last_error TEXT;

ALTER TABLE scans
    ADD CONSTRAINT scans_attempt_count_nonnegative CHECK (attempt_count >= 0),
    ADD CONSTRAINT scans_max_attempts_positive CHECK (max_attempts BETWEEN 1 AND 10);

CREATE INDEX IF NOT EXISTS idx_scans_claimable
    ON scans (available_at, created_at)
    WHERE status = 'queued';

CREATE INDEX IF NOT EXISTS idx_scans_expired_leases
    ON scans (lease_expires_at)
    WHERE status IN ('planning', 'running', 'validating');
