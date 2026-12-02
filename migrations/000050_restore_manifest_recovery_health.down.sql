DO $$BEGIN RAISE EXCEPTION 'migration 50 is intentionally irreversible: manifest evidence-domain coverage and release-health gates cannot be downgraded safely';END$$;
