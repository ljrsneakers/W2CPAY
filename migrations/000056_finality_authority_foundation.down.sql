DO $irreversible$
BEGIN
  RAISE EXCEPTION USING
    ERRCODE = '55000',
    MESSAGE = 'migration 56 is intentionally irreversible: authority facts and runtime bindings must be retired through the reviewed operational protocol';
END
$irreversible$;