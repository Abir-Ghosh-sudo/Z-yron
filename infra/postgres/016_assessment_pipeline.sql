-- Durable scanner task lifecycle and normalized evidence idempotency.
ALTER TABLE scan_evidence
    ADD COLUMN IF NOT EXISTS evidence_hash CHAR(64),
    ADD COLUMN IF NOT EXISTS technique_id INTEGER,
    ADD COLUMN IF NOT EXISTS confidence NUMERIC(5,4),
    ADD COLUMN IF NOT EXISTS validation_status TEXT NOT NULL DEFAULT 'potential',
    ADD COLUMN IF NOT EXISTS independent_verification TEXT NOT NULL DEFAULT 'not_verified',
    ADD COLUMN IF NOT EXISTS provenance TEXT;

ALTER TABLE scan_evidence
    ADD CONSTRAINT scan_evidence_confidence_range
        CHECK (confidence IS NULL OR (confidence >= 0 AND confidence <= 1)),
    ADD CONSTRAINT scan_evidence_validation_status
        CHECK (validation_status IN ('potential', 'confirmed', 'inconclusive')),
    ADD CONSTRAINT scan_evidence_verification_state
        CHECK (independent_verification IN ('not_verified', 'verified', 'failed'));

CREATE UNIQUE INDEX IF NOT EXISTS idx_scan_evidence_hash
    ON scan_evidence (evidence_hash)
    WHERE evidence_hash IS NOT NULL;

CREATE TABLE IF NOT EXISTS scan_task_runs (
    task_run_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    scan_id UUID NOT NULL REFERENCES scans(scan_id) ON DELETE CASCADE,
    task_id TEXT NOT NULL,
    task_kind TEXT NOT NULL CHECK (task_kind IN ('scanner', 'agent')),
    tool_id TEXT NOT NULL,
    target_origin TEXT NOT NULL,
    technique_ids INTEGER[] NOT NULL DEFAULT '{}',
    status TEXT NOT NULL CHECK (status IN (
        'planned', 'running', 'completed', 'unsupported', 'approval_required', 'failed'
    )),
    result JSONB NOT NULL DEFAULT '{}'::jsonb,
    idempotency_key CHAR(64) NOT NULL,
    started_at TIMESTAMPTZ,
    finished_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CHECK (jsonb_typeof(result) = 'object'),
    UNIQUE (scan_id, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_scan_task_runs_scan_status
    ON scan_task_runs (scan_id, status, created_at);
