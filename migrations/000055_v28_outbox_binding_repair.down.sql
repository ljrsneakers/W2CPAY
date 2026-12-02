DO $irreversible$
BEGIN
    RAISE EXCEPTION USING
        ERRCODE = '55000',
        MESSAGE =
            'migration 55 is intentionally irreversible: reverting the V28 outbox binding repair would restore a known non-committable settlement path';
END
$irreversible$;
