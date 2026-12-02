DO $irreversible$
BEGIN
  RAISE EXCEPTION USING
    ERRCODE = '55000',
    MESSAGE = 'migration 57 is intentionally irreversible: re-enabling a legacy money writer after exact-paid receipts exist requires the reviewed retirement protocol';
END
$irreversible$;