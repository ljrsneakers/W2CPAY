DO $$BEGIN RAISE EXCEPTION USING ERRCODE='55000',
 MESSAGE='migration 53 is intentionally irreversible: signed schema-53 restore manifests may exist';END$$;
