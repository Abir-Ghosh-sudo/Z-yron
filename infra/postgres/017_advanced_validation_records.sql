-- Durable advanced-technique observations and independent verification lineage.
CREATE TABLE IF NOT EXISTS advanced_validation_records (
    validation_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    scan_id UUID NOT NULL REFERENCES scans(scan_id) ON DELETE CASCADE,
    owner_id TEXT NOT NULL,
    scope_snapshot_id TEXT NOT NULL REFERENCES scope_snapshots(snapshot_id),
    target_origin TEXT NOT NULL,
    technique_id INTEGER NOT NULL CHECK (technique_id BETWEEN 1 AND 41),
    technique TEXT NOT NULL,
    primary_adapter TEXT NOT NULL,
    verifier_adapter TEXT,
    outcome TEXT NOT NULL,
    confidence NUMERIC(5,4) NOT NULL CHECK (confidence >= 0 AND confidence <= 1),
    validation_status TEXT NOT NULL CHECK (validation_status IN ('potential', 'confirmed', 'inconclusive')),
    primary_fingerprint CHAR(64) NOT NULL,
    verification_fingerprint CHAR(64),
    combined_fingerprint CHAR(64) NOT NULL,
    evidence JSONB NOT NULL CHECK (jsonb_typeof(evidence) = 'object'),
    provenance TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (scan_id, combined_fingerprint),
    CHECK ((validation_status <> 'confirmed') OR
           (verifier_adapter IS NOT NULL AND verification_fingerprint IS NOT NULL AND confidence >= 0.8))
);

CREATE INDEX IF NOT EXISTS idx_advanced_validation_scan
    ON advanced_validation_records (scan_id, technique_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_advanced_validation_owner
    ON advanced_validation_records (owner_id, created_at DESC);
