-- Scope snapshots are append-only and must bind one owner, project and authorization.
CREATE OR REPLACE FUNCTION zyron_guard_scope_snapshot_mutation()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    project_owner TEXT;
    project_ownership_status TEXT;
    project_authorization_status TEXT;
    project_authorization_ref TEXT;
    project_authorized_by TEXT;
    project_authorization_record_valid_until TIMESTAMPTZ;
    project_targets JSONB;
    authorization_owner TEXT;
    authorization_confirmed BOOLEAN;
    authorization_record_valid_until TIMESTAMPTZ;
BEGIN
    IF TG_OP IN ('UPDATE', 'DELETE') THEN
        RAISE EXCEPTION 'scope snapshots are immutable and cannot be updated or deleted'
            USING ERRCODE = '55000';
    END IF;

    IF NEW.owner_id IS NULL OR NEW.owner_id = '' OR NEW.owner_id = 'legacy-unassigned' THEN
        RAISE EXCEPTION 'new scope snapshots require an authenticated owner'
            USING ERRCODE = '23514';
    END IF;

    IF NEW.project_id IS NULL
       OR NEW.snapshot_json ->> 'project_id' IS DISTINCT FROM NEW.project_id::TEXT
       OR NEW.snapshot_json ->> 'owner_id' IS DISTINCT FROM NEW.owner_id THEN
        RAISE EXCEPTION 'scope snapshot must bind its indexed owner and project'
            USING ERRCODE = '23514';
    END IF;

    IF NEW.snapshot_json -> 'authorization' ->> 'authorization_ref'
        IS DISTINCT FROM NEW.authorization_ref
       OR NEW.snapshot_json -> 'authorization' ->> 'authorized_by'
        IS DISTINCT FROM NEW.authorized_by
       OR COALESCE((NEW.snapshot_json -> 'authorization' ->> 'confirmed')::BOOLEAN, FALSE) IS NOT TRUE
       OR NULLIF(NEW.snapshot_json -> 'authorization' ->> 'valid_until', '')::timestamptz
        IS DISTINCT FROM NEW.valid_until THEN
        RAISE EXCEPTION 'scope snapshot authorization payload does not match indexed fields'
            USING ERRCODE = '23514';
    END IF;

    SELECT owner_id, ownership_status, authorization_status, authorization_ref,
           authorized_by, authorization_valid_until, targets
      INTO project_owner, project_ownership_status, project_authorization_status,
           project_authorization_ref, project_authorized_by, project_authorization_valid_until,
           project_targets
      FROM projects
     WHERE project_id = NEW.project_id
     FOR SHARE;

    IF NOT FOUND
       OR project_owner IS DISTINCT FROM NEW.owner_id
       OR project_ownership_status IS DISTINCT FROM 'verified'
       OR project_authorization_status IS DISTINCT FROM 'attested'
       OR project_authorization_ref IS DISTINCT FROM NEW.authorization_ref
       OR project_authorized_by IS DISTINCT FROM NEW.authorized_by
       OR project_authorization_valid_until IS DISTINCT FROM NEW.valid_until THEN
        RAISE EXCEPTION 'scope snapshot project ownership or authorization is not verified and consistent'
            USING ERRCODE = '23514';
    END IF;

    IF EXISTS (
        SELECT 1
          FROM jsonb_array_elements(NEW.snapshot_json -> 'targets') AS requested(target)
         WHERE NOT EXISTS (
            SELECT 1
              FROM jsonb_array_elements(project_targets) AS registered(target)
             WHERE registered.target ->> 'origin' = requested.target ->> 'origin'
               AND (
                    COALESCE((requested.target ->> 'allow_subdomains')::BOOLEAN, FALSE) IS FALSE
                    OR COALESCE((registered.target ->> 'allow_subdomains')::BOOLEAN, FALSE) IS TRUE
               )
         )
    ) THEN
        RAISE EXCEPTION 'scope targets or subdomain permissions exceed the verified project registration'
            USING ERRCODE = '23514';
    END IF;

    SELECT authorized_by, confirmed, valid_until
      INTO authorization_owner, authorization_confirmed, authorization_record_valid_until
      FROM authorization_records
     WHERE authorization_ref = NEW.authorization_ref
     FOR SHARE;

    IF NOT FOUND
       OR authorization_owner IS DISTINCT FROM NEW.authorized_by
       OR authorization_confirmed IS NOT TRUE
       OR authorization_record_valid_until IS DISTINCT FROM NEW.valid_until THEN
        RAISE EXCEPTION 'scope snapshot authorization record is missing or inconsistent'
            USING ERRCODE = '23514';
    END IF;

    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_scope_snapshots_immutable ON scope_snapshots;
CREATE TRIGGER trg_scope_snapshots_immutable
BEFORE INSERT OR UPDATE OR DELETE ON scope_snapshots
FOR EACH ROW EXECUTE FUNCTION zyron_guard_scope_snapshot_mutation();

CREATE INDEX IF NOT EXISTS idx_scope_snapshots_owner_validity
    ON scope_snapshots (owner_id, valid_until DESC);
