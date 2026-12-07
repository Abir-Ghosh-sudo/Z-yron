-- Z-yron initial persistence schema.
-- Apply with: psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f infra/postgres/001_initial_schema.sql
-- All timestamps are stored with timezone. Secrets and provider credentials must never
-- be stored in these tables.

CREATE TABLE IF NOT EXISTS authorization_records (
    authorization_ref TEXT PRIMARY KEY,
    authorized_by TEXT NOT NULL,
    confirmed BOOLEAN NOT NULL CHECK (confirmed = TRUE),
    valid_until TIMESTAMPTZ NOT NULL,
    evidence_reference TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS scope_snapshots (
    snapshot_id TEXT PRIMARY KEY,
    authorization_ref TEXT NOT NULL REFERENCES authorization_records(authorization_ref),
    authorized_by TEXT NOT NULL,
    valid_until TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    snapshot_json JSONB NOT NULL,
    CHECK (jsonb_typeof(snapshot_json) = 'object')
);

CREATE INDEX IF NOT EXISTS idx_scope_snapshots_authorization_ref
    ON scope_snapshots (authorization_ref);
CREATE INDEX IF NOT EXISTS idx_scope_snapshots_created_at
    ON scope_snapshots (created_at DESC);

CREATE TABLE IF NOT EXISTS scans (
    scan_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    scope_snapshot_id TEXT NOT NULL REFERENCES scope_snapshots(snapshot_id),
    status TEXT NOT NULL CHECK (status IN (
        'queued', 'planning', 'running', 'validating',
        'completed', 'failed', 'cancelled'
    )),
    requested_by TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    started_at TIMESTAMPTZ,
    finished_at TIMESTAMPTZ,
    error_code TEXT,
    CHECK (finished_at IS NULL OR started_at IS NOT NULL)
);

CREATE INDEX IF NOT EXISTS idx_scans_status_created_at
    ON scans (status, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_scans_scope_snapshot_id
    ON scans (scope_snapshot_id);

CREATE TABLE IF NOT EXISTS audit_events (
    event_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    actor_id TEXT NOT NULL,
    action TEXT NOT NULL,
    resource_type TEXT NOT NULL,
    resource_id TEXT NOT NULL,
    outcome TEXT NOT NULL CHECK (outcome IN ('allowed', 'denied', 'completed', 'failed')),
    details JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CHECK (jsonb_typeof(details) = 'object')
);

CREATE INDEX IF NOT EXISTS idx_audit_events_resource
    ON audit_events (resource_type, resource_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_events_actor
    ON audit_events (actor_id, created_at DESC);

CREATE TABLE IF NOT EXISTS findings (
    finding_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    scan_id UUID NOT NULL REFERENCES scans(scan_id) ON DELETE CASCADE,
    agent_id TEXT NOT NULL,
    category TEXT NOT NULL,
    severity TEXT NOT NULL CHECK (severity IN ('info', 'low', 'medium', 'high', 'critical')),
    confidence NUMERIC(5,4) NOT NULL CHECK (confidence >= 0 AND confidence <= 1),
    status TEXT NOT NULL CHECK (status IN ('potential', 'confirmed', 'false_positive', 'accepted_risk')),
    title TEXT NOT NULL,
    target TEXT NOT NULL,
    evidence JSONB NOT NULL DEFAULT '{}'::jsonb,
    remediation TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CHECK (jsonb_typeof(evidence) = 'object')
);

CREATE INDEX IF NOT EXISTS idx_findings_scan_severity
    ON findings (scan_id, severity);
CREATE INDEX IF NOT EXISTS idx_findings_status
    ON findings (status);
