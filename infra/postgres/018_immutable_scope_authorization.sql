-- Phase 2: make scope snapshots append-only and enforce their authorization binding.
-- This migration is forward-only; existing legacy rows remain readable only when their
-- owner and authorization records are internally consistent and still valid.

CREATE OR REPLACE FUNCTION zyron_guard_scope_snapshot_mutation()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    IF TG_OP = 'UPDATE' OR TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'scope snapshots are immutable and cannot be updated or deleted'
            USING ERRCODE = '55000';
    END IF;

    IF NEW.owner_id IS NULL OR NEW.owner_id = '' OR NEW.owner_id = 'legacy-unassigned' THEN
        RAISE EXCEPTION 'new scope snapshots require an authenticated owner'
            USING ERRCODE = '23514';
    END IF;

    IF NEW.snapshot_json ->> 'owner_id' IS DISTINCT FROM NEW.owner_id THEN
        RAISE EXCEPTION 'scope snapshot owner does not match its indexed owner'
            USING ERRCODE = '23514';
    END IF;

    IF NEW.snapshot_json -> 'authorization' ->> 'authorization_ref'
        IS DISTINCT FROM NEW.authorization_ref
       OR NEW.snapshot_json -> 'authorization' ->> 'authorized_by'
        IS DISTINCT FROM NEW.authorized_by
       OR NULLIF(NEW.snapshot_json -> 'authorization' ->> 'valid_until', '')::timestamptz
        IS DISTINCT FROM NEW.valid_until THEN
        RAISE EXCEPTION 'scope snapshot authorization payload does not match indexed fields'
            USING ERRCODE = '23514';
    END IF;

    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_scope_snapshots_immutable ON scope_snapshots;
CREATE TRIGGER trg_scope_snapshots_immutable
BEFORE INSERT OR UPDATE OR DELETE ON scope_snapshots
FOR EACH ROW EXECUTE FUNCTION zyron_guard_scope_snapshot_mutation();

-- A snapshot's owner is part of its immutable identity.
CREATE INDEX IF NOT EXISTS idx_scope_snapshots_owner_validity
    ON scope_snapshots (owner_id, valid_until DESC);

-- Existing rows are intentionally not rewritten. Any legacy/unassigned row fails closed
-- at read/scan time and must be recreated by an authenticated owner.
