-- Durable per-scan asset graph observations and cross-scan history.
CREATE TABLE IF NOT EXISTS scan_asset_observations (
    observation_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    scan_id UUID NOT NULL REFERENCES scans(scan_id) ON DELETE CASCADE,
    scope_snapshot_id TEXT NOT NULL REFERENCES scope_snapshots(snapshot_id),
    asset_key CHAR(64) NOT NULL,
    asset_type TEXT NOT NULL CHECK (asset_type IN ('hostname', 'subdomain', 'ip', 'service', 'endpoint', 'technology')),
    asset_value TEXT NOT NULL CHECK (length(asset_value) BETWEEN 1 AND 2048),
    attributes JSONB NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(attributes) = 'object'),
    first_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (scan_id, asset_key)
);

CREATE TABLE IF NOT EXISTS scan_asset_relationships (
    relationship_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    scan_id UUID NOT NULL REFERENCES scans(scan_id) ON DELETE CASCADE,
    source_key CHAR(64) NOT NULL,
    relation TEXT NOT NULL CHECK (length(relation) BETWEEN 1 AND 64),
    target_key CHAR(64) NOT NULL,
    attributes JSONB NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(attributes) = 'object'),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (scan_id, source_key, relation, target_key),
    FOREIGN KEY (scan_id, source_key)
        REFERENCES scan_asset_observations(scan_id, asset_key) ON DELETE CASCADE,
    FOREIGN KEY (scan_id, target_key)
        REFERENCES scan_asset_observations(scan_id, asset_key) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_scan_asset_history
    ON scan_asset_observations (asset_key, last_seen_at DESC);
CREATE INDEX IF NOT EXISTS idx_scan_asset_scan_type
    ON scan_asset_observations (scan_id, asset_type, asset_value);
CREATE INDEX IF NOT EXISTS idx_scan_asset_relationship_target
    ON scan_asset_relationships (scan_id, target_key);
