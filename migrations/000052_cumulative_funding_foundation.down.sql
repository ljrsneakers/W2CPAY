DO $$
BEGIN
    RAISE EXCEPTION USING ERRCODE='55000',
        MESSAGE='migration 52 is intentionally irreversible: restore manifests may bind M52 evidence';
END
$$;
