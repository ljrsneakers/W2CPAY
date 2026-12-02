DO $$BEGIN
    RAISE EXCEPTION 'migration 51 is intentionally irreversible: signed restore manifests may depend on V29 evidence-domain coverage';
END$$;
