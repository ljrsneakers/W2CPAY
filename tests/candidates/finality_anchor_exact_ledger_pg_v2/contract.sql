\set ON_ERROR_STOP on

SET ROLE w2cpay_fa_exact_pg_v2_owner;
SET search_path = w2cpay_finality_anchor_exact_ledger_pg_v2, pg_catalog;

INSERT INTO state_namespaces(state_namespace) VALUES ('floor.candidate'), ('floor.foreign');
INSERT INTO principal_authorizations(
  principal_id, state_namespace, principal_binding_sha256, authorization_generation
) VALUES (
  'principal.candidate', 'floor.candidate', repeat('b', 64), 3
);
INSERT INTO trust_policies(
  principal_id, policy_generation, minimum_anchor_trust_sequence,
  minimum_state_sequence, trust_raw, trust_pin
) VALUES (
  'principal.candidate', 1, 1, 1,
  convert_to('{"candidate":"not-cryptographic-authority"}', 'UTF8'),
  encode(sha256(convert_to('{"candidate":"not-cryptographic-authority"}', 'UTF8')), 'hex')
);

WITH document(raw) AS (
  VALUES (convert_to(
    '{"schema":"w2cpay.finality-anchor-exact-ledger-state.v2","state_namespace":"floor.candidate","sequence":1,"current_checkpoint_sha256":"' ||
    repeat('a', 64) || '","pending_prepare_sha256":"' || repeat('0', 64) ||
    '","pending_state_sha256":"' || repeat('0', 64) || '","pending_transition_operation":""}',
    'UTF8'
  ))
)
INSERT INTO state_versions(
  state_namespace, state_sequence, state_sha256, state_raw,
  previous_sequence, previous_state_sha256, result_principal_id, result_idempotency_key
)
SELECT 'floor.candidate', 1, encode(sha256(raw), 'hex'), raw, NULL, NULL, NULL, NULL
FROM document;

RESET ROLE;
RESET search_path;

DO $catalog_contract$
DECLARE bad_count bigint;
DECLARE public_count bigint;
BEGIN
  SELECT count(*) INTO bad_count
  FROM pg_catalog.pg_class AS c
  JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace
  WHERE n.nspname = 'w2cpay_finality_anchor_exact_ledger_pg_v2'
    AND c.relkind IN ('r', 'S')
    AND (
      has_table_privilege('w2cpay_fa_exact_pg_v2_mutator', c.oid, 'SELECT') OR
      has_table_privilege('w2cpay_fa_exact_pg_v2_mutator', c.oid, 'INSERT') OR
      has_table_privilege('w2cpay_fa_exact_pg_v2_mutator', c.oid, 'UPDATE') OR
      has_table_privilege('w2cpay_fa_exact_pg_v2_mutator', c.oid, 'DELETE') OR
      has_table_privilege('w2cpay_fa_exact_pg_v2_mutator', c.oid, 'TRUNCATE') OR
      has_table_privilege('w2cpay_fa_exact_pg_v2_resolver', c.oid, 'SELECT') OR
      has_table_privilege('w2cpay_fa_exact_pg_v2_resolver', c.oid, 'INSERT') OR
      has_table_privilege('w2cpay_fa_exact_pg_v2_resolver', c.oid, 'UPDATE') OR
      has_table_privilege('w2cpay_fa_exact_pg_v2_resolver', c.oid, 'DELETE') OR
      has_table_privilege('w2cpay_fa_exact_pg_v2_resolver', c.oid, 'TRUNCATE')
    );
  IF bad_count <> 0 THEN
    RAISE EXCEPTION 'runtime relation DML privilege leaked: %', bad_count;
  END IF;

  SELECT count(*) INTO public_count
  FROM pg_catalog.pg_proc AS p
  JOIN pg_catalog.pg_namespace AS n ON n.oid = p.pronamespace
  WHERE n.nspname = 'w2cpay_finality_anchor_exact_ledger_pg_v2'
    AND EXISTS (
      SELECT 1
      FROM pg_catalog.aclexplode(COALESCE(p.proacl, pg_catalog.acldefault('f', p.proowner))) AS acl
      WHERE acl.grantee = 0 AND acl.privilege_type = 'EXECUTE'
    );
  IF public_count <> 0 THEN
    RAISE EXCEPTION 'PUBLIC function execution leaked: %', public_count;
  END IF;

  IF has_database_privilege('w2cpay_fa_exact_pg_v2_mutator', current_database(), 'TEMPORARY') OR
     has_database_privilege('w2cpay_fa_exact_pg_v2_resolver', current_database(), 'TEMPORARY') THEN
    RAISE EXCEPTION 'runtime TEMPORARY database authority leaked';
  END IF;

  SELECT count(*) INTO bad_count
  FROM pg_catalog.pg_proc AS p
  JOIN pg_catalog.pg_namespace AS n ON n.oid = p.pronamespace
  WHERE n.nspname = 'w2cpay_finality_anchor_exact_ledger_pg_v2'
    AND p.proowner IS DISTINCT FROM 'w2cpay_fa_exact_pg_v2_owner'::regrole;
  IF bad_count <> 0 THEN
    RAISE EXCEPTION 'candidate function owner drifted: %', bad_count;
  END IF;

  SELECT count(*) INTO bad_count
  FROM pg_catalog.pg_proc AS p
  JOIN pg_catalog.pg_namespace AS n ON n.oid = p.pronamespace
  WHERE n.nspname = 'w2cpay_finality_anchor_exact_ledger_pg_v2'
    AND p.proname IN (
      'begin_key_v2', 'load_policy_for_share_v2', 'protected_now_v2',
      'lookup_slot_v2', 'reserve_missing_key_v2', 'load_state_for_update_v2',
      'assert_state_ancestor_v2', 'publish_v2', 'publish_transition_v2'
    )
    AND (
      NOT p.prosecdef OR
      NOT ('search_path=pg_catalog, w2cpay_finality_anchor_exact_ledger_pg_v2' = ANY(p.proconfig))
    );
  IF bad_count <> 0 THEN
    RAISE EXCEPTION 'public primitive lost SECURITY DEFINER/fixed search_path: %', bad_count;
  END IF;

  IF has_function_privilege('w2cpay_fa_exact_pg_v2_resolver',
       'w2cpay_finality_anchor_exact_ledger_pg_v2.reserve_missing_key_v2(text,text)', 'EXECUTE') OR
     has_function_privilege('w2cpay_fa_exact_pg_v2_resolver',
       'w2cpay_finality_anchor_exact_ledger_pg_v2.publish_v2(text,text,text,text,text,bigint,text,bytea,bigint,text,bytea,text,bytea)', 'EXECUTE') OR
     has_function_privilege('w2cpay_fa_exact_pg_v2_resolver',
       'w2cpay_finality_anchor_exact_ledger_pg_v2.publish_transition_v2(text,text,text,bytea)', 'EXECUTE') THEN
    RAISE EXCEPTION 'resolver received mutation primitive';
  END IF;
  IF has_function_privilege('public',
       'w2cpay_finality_anchor_exact_ledger_pg_v2._publish_core_v2(text,text,text,text,text,bigint,text,bytea,bigint,text,bytea,text,bytea)', 'EXECUTE') OR
     has_function_privilege('w2cpay_fa_exact_pg_v2_mutator',
       'w2cpay_finality_anchor_exact_ledger_pg_v2._publish_core_v2(text,text,text,text,text,bigint,text,bytea,bigint,text,bytea,text,bytea)', 'EXECUTE') OR
     has_function_privilege('w2cpay_fa_exact_pg_v2_resolver',
       'w2cpay_finality_anchor_exact_ledger_pg_v2._publish_core_v2(text,text,text,text,text,bigint,text,bytea,bigint,text,bytea,text,bytea)', 'EXECUTE') OR
     has_function_privilege('public',
       'w2cpay_finality_anchor_exact_ledger_pg_v2._publish_transition_core_v2(text,text,text,bytea)', 'EXECUTE') OR
     has_function_privilege('w2cpay_fa_exact_pg_v2_mutator',
       'w2cpay_finality_anchor_exact_ledger_pg_v2._publish_transition_core_v2(text,text,text,bytea)', 'EXECUTE') OR
     has_function_privilege('w2cpay_fa_exact_pg_v2_resolver',
       'w2cpay_finality_anchor_exact_ledger_pg_v2._publish_transition_core_v2(text,text,text,bytea)', 'EXECUTE') THEN
    RAISE EXCEPTION 'owner-only publish core leaked to runtime';
  END IF;
END
$catalog_contract$;

SET SESSION AUTHORIZATION w2cpay_fa_exact_pg_v2_mutator;
BEGIN ISOLATION LEVEL READ COMMITTED READ WRITE;
SET LOCAL synchronous_commit = off;
SELECT w2cpay_finality_anchor_exact_ledger_pg_v2.begin_key_v2(
  'principal.candidate', 'idem.contract', 'MUTATOR'
);
SELECT current_setting('synchronous_commit') = 'on' AS synchronous_commit_forced;
SELECT principal_id, state_namespace, authorization_generation,
       minimum_anchor_trust_sequence, minimum_state_sequence
FROM w2cpay_finality_anchor_exact_ledger_pg_v2.load_policy_for_share_v2(
  'principal.candidate', 'MUTATOR'
);
SELECT slot_kind, canonical_raw IS NULL AS raw_is_null
FROM w2cpay_finality_anchor_exact_ledger_pg_v2.lookup_slot_v2(
  'principal.candidate', 'idem.contract', 'MUTATOR'
);
SELECT octet_length(state_raw) > 0 AS state_present
FROM w2cpay_finality_anchor_exact_ledger_pg_v2.load_state_for_update_v2(
  'principal.candidate', 'MUTATOR', 'floor.candidate'
);
SELECT w2cpay_finality_anchor_exact_ledger_pg_v2.reserve_missing_key_v2(
  'principal.candidate', 'idem.contract'
);
DO $runtime_no_dml$
BEGIN
  BEGIN
    INSERT INTO w2cpay_finality_anchor_exact_ledger_pg_v2.ledger_slots(
      principal_id, idempotency_key, slot_kind, state_namespace, operation,
      mutation_request_sha256, canonical_sha256, canonical_raw,
      before_state_sha256, after_state_sha256, transition_sha256,
      authorization_generation, completed_at
    ) VALUES (
      'principal.candidate', 'idem.forbidden', 'RECORD', 'floor.candidate', 'prepare',
      repeat('1',64), repeat('2',64), '\x7b7d'::bytea,
      repeat('3',64), repeat('4',64), repeat('5',64), 3, clock_timestamp()
    );
    RAISE EXCEPTION 'runtime direct DML unexpectedly succeeded';
  EXCEPTION WHEN insufficient_privilege THEN
    NULL;
  END;
END
$runtime_no_dml$;
ROLLBACK;
RESET SESSION AUTHORIZATION;

SET SESSION AUTHORIZATION w2cpay_fa_exact_pg_v2_resolver;
BEGIN ISOLATION LEVEL READ COMMITTED READ WRITE;
DO $resolver_wrong_namespace$
DECLARE diagnostic_message text;
DECLARE requested_namespace text;
BEGIN
  FOREACH requested_namespace IN ARRAY ARRAY['floor.foreign', 'floor.missing'] LOOP
    BEGIN
      PERFORM w2cpay_finality_anchor_exact_ledger_pg_v2.assert_state_ancestor_v2(
        'principal.candidate', 'RESOLVER', requested_namespace,
        1, repeat('1', 64), repeat('2', 64)
      );
      RAISE EXCEPTION 'resolver wrong namespace unexpectedly accepted: %', requested_namespace;
    EXCEPTION WHEN insufficient_privilege THEN
      GET STACKED DIAGNOSTICS diagnostic_message = MESSAGE_TEXT;
      IF diagnostic_message IS DISTINCT FROM 'state namespace is not authorized' THEN
        RAISE EXCEPTION 'resolver wrong namespace error leaked a data oracle: %', diagnostic_message;
      END IF;
    END;
  END LOOP;
END
$resolver_wrong_namespace$;
ROLLBACK;
RESET SESSION AUTHORIZATION;

BEGIN ISOLATION LEVEL REPEATABLE READ READ WRITE;
DO $isolation_rejected$
BEGIN
  BEGIN
    PERFORM w2cpay_finality_anchor_exact_ledger_pg_v2.begin_key_v2(
      'principal.candidate', 'idem.bad-isolation', 'MUTATOR'
    );
    RAISE EXCEPTION 'REPEATABLE READ unexpectedly accepted';
  EXCEPTION WHEN SQLSTATE '25001' THEN
    NULL;
  END;
END
$isolation_rejected$;
ROLLBACK;

SELECT 'FINALITY_ANCHOR_EXACT_LEDGER_PG_V2_CONTRACT_OK' AS marker, 1 AS passed;
