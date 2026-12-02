DO $$BEGIN RAISE EXCEPTION USING ERRCODE='55000',
 MESSAGE='migration 54 is intentionally irreversible: signed schema-54 manifests may bind V3 funding evidence';END$$;
