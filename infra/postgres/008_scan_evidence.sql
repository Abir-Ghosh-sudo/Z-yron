-- Bounded, structured evidence captured by policy-enforcing scan workers.
CREATE TABLE scan_evidence (
    evidence_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    scan_id UUID NOT NULL REFERENCES scans(scan_id) ON DELETE CASCADE,
    target_origin TEXT NOT NULL,
    check_id TEXT NOT NULL,
    outcome TEXT NOT NULL CHECK (outcome IN ('observed', 'blocked', 'error')),
    details JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CHECK (jsonb_typeof(details) = 'object'),
    UNIQUE (scan_id, target_origin, check_id)
);
CREATE INDEX idx_scan_evidence_scan_created
    ON scan_evidence (scan_id, created_at);
