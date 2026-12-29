-- Durable cross-agent evidence observations and stable finding identity.
CREATE TABLE IF NOT EXISTS finding_evidence_observations (
    observation_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    scan_id UUID NOT NULL REFERENCES scans(scan_id) ON DELETE CASCADE,
    finding_key CHAR(64) NOT NULL,
    evidence_hash CHAR(64) NOT NULL,
    category TEXT NOT NULL,
    target TEXT NOT NULL,
    title TEXT NOT NULL,
    source_id TEXT NOT NULL,
    check_id TEXT NOT NULL,
    outcome TEXT NOT NULL CHECK (outcome IN ('supports', 'refutes', 'inconclusive')),
    confidence NUMERIC(5,4) NOT NULL CHECK (confidence >= 0 AND confidence <= 1),
    independently_verified BOOLEAN NOT NULL DEFAULT FALSE,
    evidence JSONB NOT NULL CHECK (jsonb_typeof(evidence) = 'object'),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (scan_id, evidence_hash)
);
CREATE INDEX IF NOT EXISTS idx_finding_evidence_identity
    ON finding_evidence_observations (scan_id, finding_key, source_id);
CREATE INDEX IF NOT EXISTS idx_finding_evidence_source
    ON finding_evidence_observations (scan_id, source_id, created_at DESC);
