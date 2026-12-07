-- Persistent Z-yron accounts. Apply after 001_initial_schema.sql.
-- Password hashes only; never store plaintext passwords or provider API keys.

CREATE TABLE IF NOT EXISTS users (
    user_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    email TEXT NOT NULL,
    email_normalized TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'viewer'
        CHECK (role IN ('owner', 'admin', 'analyst', 'viewer')),
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    email_verified_at TIMESTAMPTZ,
    password_changed_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_login_at TIMESTAMPTZ,
    failed_login_count INTEGER NOT NULL DEFAULT 0 CHECK (failed_login_count >= 0),
    locked_until TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CHECK (length(email_normalized) BETWEEN 3 AND 320),
    CHECK (length(display_name) BETWEEN 1 AND 120)
);

CREATE INDEX IF NOT EXISTS idx_users_role_active
    ON users (role, is_active);
CREATE INDEX IF NOT EXISTS idx_users_created_at
    ON users (created_at DESC);
