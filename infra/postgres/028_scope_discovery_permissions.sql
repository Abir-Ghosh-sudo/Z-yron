-- Enforce that every enhanced recon capability was pre-authorized on the project target.
CREATE OR REPLACE FUNCTION zyron_guard_discovery_scope_permissions()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    registered_targets JSONB;
    requested_target JSONB;
    registered_target JSONB;
BEGIN
    SELECT targets INTO registered_targets
      FROM projects
     WHERE project_id = NEW.project_id
       AND owner_id = NEW.owner_id
     FOR SHARE;

    IF registered_targets IS NULL THEN
        RAISE EXCEPTION 'project target permissions are unavailable'
            USING ERRCODE = '23514';
    END IF;

    FOR requested_target IN
        SELECT value FROM jsonb_array_elements(NEW.snapshot_json -> 'targets')
    LOOP
        SELECT value INTO registered_target
          FROM jsonb_array_elements(registered_targets)
         WHERE value ->> 'origin' = requested_target ->> 'origin'
         LIMIT 1;

        IF registered_target IS NULL THEN
            RAISE EXCEPTION 'requested discovery target is not registered'
                USING ERRCODE = '23514';
        END IF;

        IF COALESCE((requested_target ->> 'allow_certificate_transparency')::BOOLEAN, FALSE)
             AND NOT COALESCE((registered_target ->> 'allow_certificate_transparency')::BOOLEAN, FALSE)
           OR COALESCE((requested_target ->> 'allow_recursive_crawl')::BOOLEAN, FALSE)
             AND NOT COALESCE((registered_target ->> 'allow_recursive_crawl')::BOOLEAN, FALSE)
           OR COALESCE((requested_target ->> 'allow_javascript_discovery')::BOOLEAN, FALSE)
             AND NOT COALESCE((registered_target ->> 'allow_javascript_discovery')::BOOLEAN, FALSE) THEN
            RAISE EXCEPTION 'discovery privileges exceed registered project permissions'
                USING ERRCODE = '23514';
        END IF;

        IF EXISTS (
            SELECT 1
              FROM jsonb_array_elements_text(
                  COALESCE(requested_target -> 'allowed_service_ports', '[]'::jsonb)
              ) AS requested(port)
             WHERE NOT EXISTS (
                SELECT 1
                  FROM jsonb_array_elements_text(
                      COALESCE(registered_target -> 'allowed_service_ports', '[]'::jsonb)
                  ) AS registered(port)
                 WHERE registered.port = requested.port
             )
        ) THEN
            RAISE EXCEPTION 'requested service ports exceed registered project permissions'
                USING ERRCODE = '23514';
        END IF;

        IF COALESCE((requested_target ->> 'max_crawl_pages')::INTEGER, 25)
             > COALESCE((registered_target ->> 'max_crawl_pages')::INTEGER, 25)
           OR COALESCE((requested_target ->> 'max_crawl_depth')::INTEGER, 2)
             > COALESCE((registered_target ->> 'max_crawl_depth')::INTEGER, 2) THEN
            RAISE EXCEPTION 'crawl limits exceed registered project permissions'
                USING ERRCODE = '23514';
        END IF;
    END LOOP;

    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_scope_discovery_permissions ON scope_snapshots;
CREATE TRIGGER trg_scope_discovery_permissions
BEFORE INSERT OR UPDATE ON scope_snapshots
FOR EACH ROW EXECUTE FUNCTION zyron_guard_discovery_scope_permissions();
