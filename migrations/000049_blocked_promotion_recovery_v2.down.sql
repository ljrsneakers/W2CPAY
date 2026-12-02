DO $$BEGIN RAISE EXCEPTION 'migration 49 is intentionally irreversible: restoring the unsafe V39 BLOCKED-to-LEASED path is forbidden';END$$;
