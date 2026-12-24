-- Official CWE definitions are stored separately from advisory CVE records.
CREATE TABLE IF NOT EXISTS cwe_weakness_catalog (
    cwe_id TEXT PRIMARY KEY CHECK (cwe_id ~ '^CWE-[0-9]{1,6}$'),
    name TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 300),
    description TEXT NOT NULL DEFAULT '' CHECK (length(description) <= 12000),
    extended_description TEXT NOT NULL DEFAULT '' CHECK (length(extended_description) <= 20000),
    likelihood TEXT NOT NULL DEFAULT '' CHECK (length(likelihood) <= 120),
    mitigations JSONB NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(mitigations) = 'array'),
    source_url TEXT NOT NULL,
    catalog_version TEXT,
    content_digest CHAR(64) NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_cwe_catalog_name ON cwe_weakness_catalog USING GIN(to_tsvector('simple', cwe_id || ' ' || name || ' ' || description));
CREATE TABLE IF NOT EXISTS cwe_catalog_state (
    source TEXT PRIMARY KEY CHECK (source = 'mitre_cwe'),
    last_attempt TIMESTAMPTZ,
    last_success TIMESTAMPTZ,
    last_error_code TEXT CHECK (last_error_code IS NULL OR last_error_code ~ '^[A-Z0-9_]{1,80}$'),
    weakness_count INTEGER NOT NULL DEFAULT 0,
    catalog_version TEXT
);
