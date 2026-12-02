\set ON_ERROR_STOP on

DO $catalog_contract$
DECLARE bad_count bigint;
DECLARE public_count bigint;
DECLARE runtime_role name;
BEGIN
  SELECT count(*) INTO public_count
  FROM pg_catalog.pg_proc AS p
  JOIN pg_catalog.pg_namespace AS n ON n.oid = p.pronamespace
  WHERE n.nspname = 'w2cpay_finality_anchor_witness_intent_pg_v2'
    AND EXISTS (
      SELECT 1
      FROM pg_catalog.aclexplode(COALESCE(p.proacl, pg_catalog.acldefault('f', p.proowner))) AS acl
      WHERE acl.grantee = 0 AND acl.privilege_type = 'EXECUTE'
    );
  IF public_count <> 0 THEN
    RAISE EXCEPTION 'PUBLIC function execution leaked: %', public_count;
  END IF;

  FOREACH runtime_role IN ARRAY ARRAY[
    'w2cpay_fa_witness_intent_pg_v2_creator_a'::name,
    'w2cpay_fa_witness_intent_pg_v2_creator_b'::name
  ] LOOP
    SELECT count(*) INTO bad_count
    FROM pg_catalog.pg_class AS c
    JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace
    WHERE n.nspname = 'w2cpay_finality_anchor_witness_intent_pg_v2'
      AND c.relkind IN ('r', 'S')
      AND (
        has_table_privilege(runtime_role, c.oid, 'SELECT') OR
        has_table_privilege(runtime_role, c.oid, 'INSERT') OR
        has_table_privilege(runtime_role, c.oid, 'UPDATE') OR
        has_table_privilege(runtime_role, c.oid, 'DELETE') OR
        has_table_privilege(runtime_role, c.oid, 'TRUNCATE')
      );
    IF bad_count <> 0 THEN
      RAISE EXCEPTION 'runtime relation privilege leaked to %: %', runtime_role, bad_count;
    END IF;
    IF has_database_privilege(runtime_role, current_database(), 'TEMPORARY') THEN
      RAISE EXCEPTION 'runtime TEMPORARY authority leaked to %', runtime_role;
    END IF;
  END LOOP;

  SELECT count(*) INTO bad_count
  FROM pg_catalog.pg_proc AS p
  JOIN pg_catalog.pg_namespace AS n ON n.oid = p.pronamespace
  WHERE n.nspname = 'w2cpay_finality_anchor_witness_intent_pg_v2'
    AND p.proowner IS DISTINCT FROM 'w2cpay_fa_witness_intent_pg_v2_owner'::regrole;
  IF bad_count <> 0 THEN
    RAISE EXCEPTION 'candidate function owner drifted: %', bad_count;
  END IF;

  SELECT count(*) INTO bad_count
  FROM pg_catalog.pg_proc AS p
  JOIN pg_catalog.pg_namespace AS n ON n.oid = p.pronamespace
  WHERE n.nspname = 'w2cpay_finality_anchor_witness_intent_pg_v2'
    AND p.proname IN ('begin_creation_v2', 'load_current_authority_v2', 'insert_or_load_resolve_only_v2')
    AND (
      NOT p.prosecdef OR
      NOT ('search_path=pg_catalog, w2cpay_finality_anchor_witness_intent_pg_v2, pg_temp' = ANY(p.proconfig))
    );
  IF bad_count <> 0 THEN
    RAISE EXCEPTION 'runtime primitive lost SECURITY DEFINER/fixed search_path: %', bad_count;
  END IF;

  FOREACH runtime_role IN ARRAY ARRAY[
    'w2cpay_fa_witness_intent_pg_v2_creator_a'::name,
    'w2cpay_fa_witness_intent_pg_v2_creator_b'::name
  ] LOOP
    IF NOT has_function_privilege(runtime_role,
         'w2cpay_finality_anchor_witness_intent_pg_v2.begin_creation_v2(text,text,text,text,text)', 'EXECUTE') OR
       NOT has_function_privilege(runtime_role,
         'w2cpay_finality_anchor_witness_intent_pg_v2.load_current_authority_v2(text,text,text,text,text,text,text,text,text,bytea)', 'EXECUTE') OR
       NOT has_function_privilege(runtime_role,
         'w2cpay_finality_anchor_witness_intent_pg_v2.insert_or_load_resolve_only_v2(text,text,text,text,text,text,text,text,text,bytea,text,bigint,text,text,bytea)', 'EXECUTE') THEN
      RAISE EXCEPTION 'runtime primitive EXECUTE missing for %', runtime_role;
    END IF;
    IF has_function_privilege(runtime_role,
         'w2cpay_finality_anchor_witness_intent_pg_v2._lock_creation_v2(text,text,text,text)', 'EXECUTE') OR
       has_function_privilege(runtime_role,
         'w2cpay_finality_anchor_witness_intent_pg_v2._assert_runtime_v2(text,text)', 'EXECUTE') OR
       has_function_privilege(runtime_role,
         'w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(bytea)', 'EXECUTE') OR
       has_function_privilege(runtime_role,
         'w2cpay_finality_anchor_witness_intent_pg_v2.revoke_effect_authorization_v2(text,text,bigint)', 'EXECUTE') THEN
      RAISE EXCEPTION 'runtime internal helper EXECUTE leaked to %', runtime_role;
    END IF;
  END LOOP;

  SELECT count(*) INTO bad_count
  FROM pg_catalog.pg_constraint AS c
  JOIN pg_catalog.pg_class AS r ON r.oid = c.conrelid
  JOIN pg_catalog.pg_namespace AS n ON n.oid = r.relnamespace
  WHERE n.nspname = 'w2cpay_finality_anchor_witness_intent_pg_v2'
    AND r.relname = 'durable_intents'
    AND c.contype IN ('p', 'u');
  IF bad_count <> 3 THEN
    RAISE EXCEPTION 'durable intent three-key uniqueness drifted: %', bad_count;
  END IF;

  SELECT count(*) INTO bad_count
  FROM (VALUES
    (11, 'effect_payload_operation_id', 'w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2'::regtype::oid),
    (12, 'effect_payload_target_aggregate_id', 'w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2'::regtype::oid),
    (13, 'effect_payload_expected_aggregate_version', 'pg_catalog.int8'::regtype::oid),
    (14, 'effect_payload_expected_aggregate_state_sha256', 'w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2'::regtype::oid),
    (15, 'effect_payload_next_aggregate_version', 'pg_catalog.int8'::regtype::oid),
    (16, 'effect_payload_next_aggregate_state_sha256', 'w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2'::regtype::oid)
  ) AS expected(attnum, attname, atttypid)
  LEFT JOIN pg_catalog.pg_attribute AS a
    ON a.attrelid = 'w2cpay_finality_anchor_witness_intent_pg_v2.effect_authorizations'::regclass
   AND a.attnum = expected.attnum AND NOT a.attisdropped
  LEFT JOIN pg_catalog.pg_attrdef AS d
    ON d.adrelid = a.attrelid AND d.adnum = a.attnum
  WHERE a.attname IS DISTINCT FROM expected.attname OR
        a.atttypid IS DISTINCT FROM expected.atttypid OR
        a.attnotnull IS DISTINCT FROM true OR a.attgenerated <> '' OR
        a.attidentity <> '' OR d.oid IS NOT NULL;
  IF bad_count <> 0 THEN
    RAISE EXCEPTION 'A1 mechanics column ABI drifted: %', bad_count;
  END IF;
  SELECT count(*) INTO bad_count
  FROM pg_catalog.pg_attribute AS a
  WHERE a.attrelid = 'w2cpay_finality_anchor_witness_intent_pg_v2.effect_authorizations'::regclass
    AND a.attnum = 17 AND NOT a.attisdropped AND a.attname = 'active';
  IF bad_count <> 1 THEN
    RAISE EXCEPTION 'effect authorization active attnum drifted: %', bad_count;
  END IF;

  SELECT count(*) INTO bad_count
  FROM pg_catalog.pg_constraint AS c
  WHERE c.conrelid = 'w2cpay_finality_anchor_witness_intent_pg_v2.effect_authorizations'::regclass
    AND c.contype = 'c'
    AND c.conname IN (
      'effect_payload_expected_version_range',
      'effect_payload_next_version_range',
      'effect_payload_version_step',
      'effect_payload_state_change'
    );
  IF bad_count <> 4 THEN
    RAISE EXCEPTION 'A1 mechanics CHECK inventory drifted: %', bad_count;
  END IF;
  IF (SELECT c.relowner FROM pg_catalog.pg_class AS c
      WHERE c.oid = 'w2cpay_finality_anchor_witness_intent_pg_v2.effect_authorizations'::regclass)
     IS DISTINCT FROM 'w2cpay_fa_witness_intent_pg_v2_owner'::regrole THEN
    RAISE EXCEPTION 'A1 mechanics relation owner drifted';
  END IF;
  SELECT count(*) INTO bad_count
  FROM pg_catalog.aclexplode(COALESCE(
    (SELECT c.relacl FROM pg_catalog.pg_class AS c
     WHERE c.oid='w2cpay_finality_anchor_witness_intent_pg_v2.effect_authorizations'::regclass),
    pg_catalog.acldefault('r','w2cpay_fa_witness_intent_pg_v2_owner'::regrole)
  )) AS acl
  WHERE acl.grantee=0;
  IF bad_count <> 0 THEN
    RAISE EXCEPTION 'PUBLIC A1 relation ACL leaked: %', bad_count;
  END IF;
  SELECT count(*) INTO bad_count
  FROM pg_catalog.pg_attribute AS a
  WHERE a.attrelid='w2cpay_finality_anchor_witness_intent_pg_v2.effect_authorizations'::regclass
    AND a.attnum BETWEEN 11 AND 16
    AND a.attacl IS NOT NULL
    AND EXISTS (
      SELECT 1 FROM pg_catalog.aclexplode(a.attacl) AS acl
      WHERE acl.grantee=0
    );
  IF bad_count <> 0 THEN
    RAISE EXCEPTION 'PUBLIC A1 column ACL leaked: %', bad_count;
  END IF;

  FOREACH runtime_role IN ARRAY ARRAY[
    'w2cpay_fa_witness_intent_pg_v2_creator_a'::name,
    'w2cpay_fa_witness_intent_pg_v2_creator_b'::name
  ] LOOP
    SELECT count(*) INTO bad_count
    FROM unnest(ARRAY[
      'effect_payload_operation_id',
      'effect_payload_target_aggregate_id',
      'effect_payload_expected_aggregate_version',
      'effect_payload_expected_aggregate_state_sha256',
      'effect_payload_next_aggregate_version',
      'effect_payload_next_aggregate_state_sha256'
    ]) AS column_name
    WHERE has_column_privilege(runtime_role,
      'w2cpay_finality_anchor_witness_intent_pg_v2.effect_authorizations',
      column_name, 'SELECT') OR
      has_column_privilege(runtime_role,
      'w2cpay_finality_anchor_witness_intent_pg_v2.effect_authorizations',
      column_name, 'INSERT') OR
      has_column_privilege(runtime_role,
      'w2cpay_finality_anchor_witness_intent_pg_v2.effect_authorizations',
      column_name, 'UPDATE') OR
      has_column_privilege(runtime_role,
      'w2cpay_finality_anchor_witness_intent_pg_v2.effect_authorizations',
      column_name, 'REFERENCES');
    IF bad_count <> 0 THEN
      RAISE EXCEPTION 'A1 mechanics column privilege leaked to %: %', runtime_role, bad_count;
    END IF;
  END LOOP;

  SELECT count(*) INTO bad_count
  FROM pg_catalog.pg_proc AS p
  JOIN pg_catalog.pg_namespace AS n ON n.oid = p.pronamespace
  WHERE n.nspname = 'w2cpay_finality_anchor_witness_intent_pg_v2'
    AND p.proname = 'load_current_authority_v2'
    AND pg_catalog.pg_get_function_result(p.oid) LIKE '%effect_payload_%';
  IF bad_count <> 0 THEN
    RAISE EXCEPTION 'existing runtime loader exposed A1 mechanics fields';
  END IF;
END
$catalog_contract$;

SET SESSION AUTHORIZATION w2cpay_fa_witness_intent_pg_v2_creator_a;
BEGIN ISOLATION LEVEL READ COMMITTED READ WRITE;
SET LOCAL synchronous_commit = off;
SELECT w2cpay_finality_anchor_witness_intent_pg_v2.begin_creation_v2(
  'principal.candidate', 'CREATOR', 'intent.contract', repeat('e', 64), 'idem.contract'
);
DO $runtime_no_dml$
BEGIN
  IF current_setting('synchronous_commit') IS DISTINCT FROM 'on' THEN
    RAISE EXCEPTION 'begin_creation_v2 did not force synchronous_commit=on';
  END IF;
  BEGIN
    INSERT INTO w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents(
      intent_id, effect_id, principal_id, state_namespace, operation, idempotency_key,
      mutation_request_sha256, canonical_request_raw, endpoint_manifest_sha256,
      policy_revision, phase, canonical_intent_sha256, canonical_intent_raw
    ) VALUES (
      'intent.forbidden', repeat('e', 64), 'principal.candidate', 'namespace.candidate',
      'prepare', 'idem.forbidden', repeat('1', 64), '\x7b7d'::bytea, repeat('2', 64),
      19, 'RESOLVE_ONLY', repeat('3', 64), '\x7b7d'::bytea
    );
    RAISE EXCEPTION 'runtime direct DML unexpectedly succeeded';
  EXCEPTION WHEN insufficient_privilege THEN
    NULL;
  END;
  BEGIN
    PERFORM effect_payload_operation_id
    FROM w2cpay_finality_anchor_witness_intent_pg_v2.effect_authorizations
    LIMIT 1;
    RAISE EXCEPTION 'runtime direct A1 mechanics SELECT unexpectedly succeeded';
  EXCEPTION WHEN insufficient_privilege THEN
    NULL;
  END;
END
$runtime_no_dml$;
ROLLBACK;

BEGIN ISOLATION LEVEL READ COMMITTED READ WRITE;
DO $wrong_principal$
BEGIN
  BEGIN
    PERFORM w2cpay_finality_anchor_witness_intent_pg_v2.begin_creation_v2(
      'principal.other', 'CREATOR', 'intent.wrong', repeat('d', 64), 'idem.wrong'
    );
    RAISE EXCEPTION 'runtime principal drift unexpectedly accepted';
  EXCEPTION WHEN insufficient_privilege THEN
    NULL;
  END;
END
$wrong_principal$;
ROLLBACK;
RESET SESSION AUTHORIZATION;

SET ROLE w2cpay_fa_witness_intent_pg_v2_owner;
BEGIN;
DO $a1_immutability$
DECLARE revision_before bigint;
DECLARE operation_before text := 'operation.fixture.effect-authority';
DECLARE target_before text := 'journal.fixture.effect-authority';
DECLARE expected_state_before text := repeat('1', 64);
DECLARE next_state_before text := repeat('2', 64);
DECLARE actual record;
DECLARE invalid record;
BEGIN
  SELECT current_policy_revision INTO STRICT revision_before
  FROM w2cpay_finality_anchor_witness_intent_pg_v2.policy_roots
  WHERE principal_id = 'principal.candidate';
  FOR invalid IN
    SELECT * FROM (VALUES
      ('a',0::bigint,1::bigint,repeat('1',64),repeat('2',64)),
      ('b',7::bigint,9::bigint,repeat('1',64),repeat('2',64)),
      ('c',7::bigint,8::bigint,repeat('1',64),repeat('1',64)),
      ('d',NULL::bigint,8::bigint,repeat('1',64),repeat('2',64)),
      ('f',9223372036854775807::bigint,9223372036854775807::bigint,repeat('1',64),repeat('2',64))
    ) AS cases(suffix,expected_version,next_version,expected_state,next_state)
  LOOP
    BEGIN
      INSERT INTO w2cpay_finality_anchor_witness_intent_pg_v2.effect_authorizations(
        effect_id,intent_id,principal_id,idempotency_key,state_namespace,operation,
        mutation_request_sha256,canonical_request_raw,policy_revision,endpoint_manifest_sha256,
        effect_payload_operation_id,effect_payload_target_aggregate_id,
        effect_payload_expected_aggregate_version,effect_payload_expected_aggregate_state_sha256,
        effect_payload_next_aggregate_version,effect_payload_next_aggregate_state_sha256,active
      )
      SELECT repeat(invalid.suffix,64),'intent.a1.invalid.'||invalid.suffix,principal_id,
        'idem.a1.invalid.'||invalid.suffix,state_namespace,'prepare',
        w2cpay_finality_anchor_witness_intent_pg_v2._mutation_request_sha256_v2('prepare',convert_to('{}','UTF8')),
        convert_to('{}','UTF8'),current_policy_revision,endpoint_manifest_sha256,
        operation_before,target_before,invalid.expected_version,invalid.expected_state,
        invalid.next_version,invalid.next_state,true
      FROM w2cpay_finality_anchor_witness_intent_pg_v2.policy_roots
      WHERE principal_id='principal.candidate';
      RAISE EXCEPTION 'invalid A1 mechanics case unexpectedly succeeded: %', invalid.suffix;
    EXCEPTION WHEN check_violation OR not_null_violation OR numeric_value_out_of_range THEN
      NULL;
    END;
  END LOOP;
  INSERT INTO w2cpay_finality_anchor_witness_intent_pg_v2.effect_authorizations(
    effect_id,intent_id,principal_id,idempotency_key,state_namespace,operation,
    mutation_request_sha256,canonical_request_raw,policy_revision,endpoint_manifest_sha256,
    effect_payload_operation_id,effect_payload_target_aggregate_id,
    effect_payload_expected_aggregate_version,effect_payload_expected_aggregate_state_sha256,
    effect_payload_next_aggregate_version,effect_payload_next_aggregate_state_sha256,active
  )
  SELECT repeat('e',64),'intent.a1.contract',principal_id,'idem.a1.contract',state_namespace,'prepare',
    w2cpay_finality_anchor_witness_intent_pg_v2._mutation_request_sha256_v2('prepare',convert_to('{}','UTF8')),
    convert_to('{}','UTF8'),current_policy_revision,endpoint_manifest_sha256,
    operation_before,target_before,7,expected_state_before,8,next_state_before,true
  FROM w2cpay_finality_anchor_witness_intent_pg_v2.policy_roots
  WHERE principal_id = 'principal.candidate';

  UPDATE w2cpay_finality_anchor_witness_intent_pg_v2.policy_roots
  SET current_policy_revision = revision_before + 1
  WHERE principal_id = 'principal.candidate';
  PERFORM set_config('w2cpay.witness_intent_pg_v2_effect_update', 'on', true);
  BEGIN
    UPDATE w2cpay_finality_anchor_witness_intent_pg_v2.effect_authorizations
    SET active=false, policy_revision=revision_before+1,
        effect_payload_operation_id='operation.fixture.changed'
    WHERE effect_id=repeat('e',64);
    RAISE EXCEPTION 'A1 mechanics mutation during legal revocation unexpectedly succeeded';
  EXCEPTION WHEN SQLSTATE 'P2002' THEN
    NULL;
  END;
  PERFORM set_config('w2cpay.witness_intent_pg_v2_effect_update', 'off', true);

  PERFORM w2cpay_finality_anchor_witness_intent_pg_v2.revoke_effect_authorization_v2(
    'principal.candidate',repeat('e',64),revision_before+1
  );
  SELECT active, effect_payload_operation_id, effect_payload_target_aggregate_id,
         effect_payload_expected_aggregate_version, effect_payload_expected_aggregate_state_sha256,
         effect_payload_next_aggregate_version, effect_payload_next_aggregate_state_sha256
  INTO STRICT actual
  FROM w2cpay_finality_anchor_witness_intent_pg_v2.effect_authorizations
  WHERE effect_id=repeat('e',64);
  IF actual.active OR actual.effect_payload_operation_id IS DISTINCT FROM operation_before OR
     actual.effect_payload_target_aggregate_id IS DISTINCT FROM target_before OR
     actual.effect_payload_expected_aggregate_version IS DISTINCT FROM 7 OR
     actual.effect_payload_expected_aggregate_state_sha256 IS DISTINCT FROM expected_state_before OR
     actual.effect_payload_next_aggregate_version IS DISTINCT FROM 8 OR
     actual.effect_payload_next_aggregate_state_sha256 IS DISTINCT FROM next_state_before THEN
    RAISE EXCEPTION 'legal revocation changed A1 mechanics facts';
  END IF;
  BEGIN
    DELETE FROM w2cpay_finality_anchor_witness_intent_pg_v2.effect_authorizations
    WHERE effect_id=repeat('e',64);
    RAISE EXCEPTION 'A1 effect authorization delete unexpectedly succeeded';
  EXCEPTION WHEN SQLSTATE 'P2002' THEN
    NULL;
  END;
END
$a1_immutability$;
ROLLBACK;
RESET ROLE;

BEGIN ISOLATION LEVEL REPEATABLE READ READ WRITE;
DO $isolation_rejected$
BEGIN
  BEGIN
    PERFORM w2cpay_finality_anchor_witness_intent_pg_v2.begin_creation_v2(
      'principal.candidate', 'CREATOR', 'intent.isolation', repeat('a', 64), 'idem.isolation'
    );
    RAISE EXCEPTION 'REPEATABLE READ unexpectedly accepted';
  EXCEPTION WHEN SQLSTATE '25001' THEN
    NULL;
  END;
END
$isolation_rejected$;
ROLLBACK;

SELECT 'FINALITY_ANCHOR_WITNESS_INTENT_PG_V2_CONTRACT_OK' AS marker, 1 AS passed;
SELECT 'FINALITY_ANCHOR_WITNESS_INTENT_PG_V2_EXACT_PAID_MECHANICS_SOURCE_A1_SQL_CONTRACT_OK' AS marker, 1 AS passed;
