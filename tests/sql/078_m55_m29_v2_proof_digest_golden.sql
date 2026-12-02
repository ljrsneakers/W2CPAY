\set ON_ERROR_STOP on
-- Schema-independent, read-only golden vector for the frozen M29 V2 proof ABI.
BEGIN READ ONLY;
DO $golden$
DECLARE
  encoded bytea;
  actual bytea;
  expected constant bytea := decode(
    '94d73e38039906eb8f3464c6d9a2a04baee2434729511cb012f04f99d5948523',
    'hex'
  );
BEGIN
  WITH fields(ord,payload) AS (VALUES
    (1, convert_to('W2CPAY_M29_V2_PROOF','UTF8') || decode('00','hex')),
    (2, pg_catalog.uuid_send('018f1234-5678-7abc-8def-0123456789ab'::uuid)),
    (3, pg_catalog.int4send(100)),
    (4, pg_catalog.int8send(7)),  -- examined
    (5, pg_catalog.int8send(4)),  -- reconciled
    (6, pg_catalog.int8send(1)),  -- escalated
    (7, pg_catalog.int8send(3)),  -- appended
    (8, pg_catalog.int8send(2)),  -- incidents
    (9, pg_catalog.int8send(1)),  -- skipped
    (10,pg_catalog.int4send(2)),  -- ABI version
    (11,pg_catalog.int4send(1)),  -- evidence version
    (12,decode(
      '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f',
      'hex'))
  )
  SELECT string_agg(
    pg_catalog.int4send(octet_length(payload)) || payload,
    ''::bytea ORDER BY ord
  ) INTO STRICT encoded
  FROM fields;

  actual := public.digest(encoded,'sha256');
  IF actual IS DISTINCT FROM expected THEN
    RAISE EXCEPTION 'M29 V2 proof digest golden mismatch: got %, expected %',
      encode(actual,'hex'), encode(expected,'hex');
  END IF;

  IF octet_length(encoded) <> 176 THEN
    RAISE EXCEPTION 'M29 V2 proof encoding length changed: %',
      octet_length(encoded);
  END IF;
END $golden$;
ROLLBACK;
\echo 'SQL078 M29 V2 client-verifiable proof digest golden vector: PASS'
