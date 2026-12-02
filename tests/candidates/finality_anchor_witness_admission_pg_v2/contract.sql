\set ON_ERROR_STOP on

DO $contract$
DECLARE relation_count integer;
DECLARE public_execute integer;
DECLARE owner_login boolean;
DECLARE runtime_grants integer;
DECLARE admission_runtime_grants integer;
DECLARE fence_runtime_grants integer;
DECLARE fence_runtime_role text;
DECLARE fence_runtime_is_consumer boolean;
BEGIN
  SELECT rolcanlogin INTO STRICT owner_login FROM pg_catalog.pg_roles
    WHERE rolname = 'w2cpay_fa_witness_admission_pg_v2_owner';
  IF owner_login THEN
    RAISE EXCEPTION 'admission owner must remain NOLOGIN';
  END IF;

  SELECT count(*) INTO relation_count
  FROM pg_catalog.pg_class relation
  JOIN pg_catalog.pg_namespace namespace ON namespace.oid = relation.relnamespace
  WHERE namespace.nspname = 'w2cpay_finality_anchor_witness_admission_pg_v2'
    AND relation.relkind = 'r'
    AND relation.relname IN (
      'consumption_journals', 'effect_consumption_tombstones',
      'state_transition_associations', 'consumer_outbox', 'effect_consumer_authorities',
      'runtime_bindings'
    );
  IF relation_count <> 6 THEN
    RAISE EXCEPTION 'authoritative consumption relation set drifted';
  END IF;

  SELECT count(*) INTO public_execute
  FROM pg_catalog.pg_proc procedure
  JOIN pg_catalog.pg_namespace namespace ON namespace.oid = procedure.pronamespace
  WHERE namespace.nspname = 'w2cpay_finality_anchor_witness_admission_pg_v2'
    AND has_function_privilege('public', procedure.oid, 'EXECUTE');
  IF public_execute <> 0 THEN
    RAISE EXCEPTION 'PUBLIC can execute admission helper';
  END IF;

  SELECT count(*) INTO runtime_grants
  FROM pg_catalog.pg_proc procedure
  JOIN pg_catalog.pg_namespace namespace ON namespace.oid = procedure.pronamespace
  WHERE namespace.nspname = 'w2cpay_finality_anchor_witness_admission_pg_v2'
    AND (
      has_function_privilege('w2cpay_fa_witness_dispatch_fence_pg_v2_dispatcher_a', procedure.oid, 'EXECUTE') OR
      has_function_privilege('w2cpay_fa_witness_dispatch_fence_pg_v2_dispatcher_b', procedure.oid, 'EXECUTE') OR
      has_function_privilege('w2cpay_fa_witness_dispatch_fence_pg_v2_consumer_a', procedure.oid, 'EXECUTE') OR
      has_function_privilege('w2cpay_fa_witness_dispatch_fence_pg_v2_consumer_b', procedure.oid, 'EXECUTE')
    );
  IF runtime_grants <> 0 THEN
    RAISE EXCEPTION 'dispatch runtime can execute admission authority';
  END IF;

  SELECT count(*) INTO admission_runtime_grants
  FROM pg_catalog.pg_proc procedure
  JOIN pg_catalog.pg_namespace namespace ON namespace.oid=procedure.pronamespace
  WHERE namespace.nspname='w2cpay_finality_anchor_witness_admission_pg_v2'
    AND has_function_privilege('w2cpay_fa_witness_admission_pg_v2_runtime_a',procedure.oid,'EXECUTE');
  IF admission_runtime_grants <> 6 OR
     has_table_privilege('w2cpay_fa_witness_admission_pg_v2_runtime_a',
       'w2cpay_finality_anchor_witness_admission_pg_v2.runtime_bindings','SELECT,INSERT,UPDATE,DELETE') OR
     has_database_privilege('w2cpay_fa_witness_admission_pg_v2_runtime_a',current_database(),'TEMPORARY') THEN
    RAISE EXCEPTION 'admission runtime least-authority contract drifted';
  END IF;

  FOREACH fence_runtime_role IN ARRAY ARRAY[
    'w2cpay_fa_witness_dispatch_fence_pg_v2_dispatcher_a',
    'w2cpay_fa_witness_dispatch_fence_pg_v2_dispatcher_b',
    'w2cpay_fa_witness_dispatch_fence_pg_v2_consumer_a',
    'w2cpay_fa_witness_dispatch_fence_pg_v2_consumer_b'
  ] LOOP
    fence_runtime_is_consumer := fence_runtime_role LIKE '%_consumer_%';
    SELECT count(*) INTO fence_runtime_grants
    FROM pg_catalog.pg_proc procedure
    JOIN pg_catalog.pg_namespace namespace ON namespace.oid = procedure.pronamespace
    WHERE namespace.nspname = 'w2cpay_finality_anchor_witness_dispatch_fence_pg_v2' AND
      pg_catalog.has_function_privilege(fence_runtime_role, procedure.oid, 'EXECUTE');
    IF fence_runtime_grants <> 3 OR
       NOT pg_catalog.has_schema_privilege(
         fence_runtime_role, 'w2cpay_finality_anchor_witness_dispatch_fence_pg_v2', 'USAGE'
       ) OR pg_catalog.has_schema_privilege(
         fence_runtime_role, 'w2cpay_finality_anchor_witness_admission_pg_v2', 'USAGE'
       ) OR pg_catalog.has_schema_privilege(
         fence_runtime_role, 'w2cpay_finality_anchor_witness_intent_pg_v2', 'USAGE'
       ) OR pg_catalog.has_schema_privilege(
         fence_runtime_role, 'w2cpay_finality_anchor_witness_dispatch_pg_v2', 'USAGE'
       ) THEN
      RAISE EXCEPTION 'fence split runtime schema/function ACL drifted for %', fence_runtime_role;
    END IF;
    IF fence_runtime_is_consumer IS DISTINCT FROM EXISTS (
      SELECT 1 FROM w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.fence_runtime_bindings binding
      WHERE binding.database_role = fence_runtime_role::name AND
        binding.runtime_mode = 'FENCE_CONSUMPTION' AND binding.active
    ) THEN
      RAISE EXCEPTION 'fence split runtime binding drifted for %', fence_runtime_role;
    END IF;
  END LOOP;
  IF (SELECT count(*) FROM w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.fence_runtime_bindings
      WHERE runtime_mode = 'FENCED_DISPATCHER' AND active) <> 2 OR
     (SELECT count(*) FROM w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.fence_runtime_bindings
      WHERE runtime_mode = 'FENCE_CONSUMPTION' AND active) <> 2 THEN
    RAISE EXCEPTION 'fence split runtime activation cardinality drifted';
  END IF;

  IF NOT has_function_privilege(
    'w2cpay_fa_witness_dispatch_fence_pg_v2_owner',
    'w2cpay_finality_anchor_witness_intent_pg_v2._lock_creation_v2(text,text,text,text)',
    'EXECUTE'
  ) OR has_function_privilege(
    'w2cpay_fa_witness_dispatch_fence_pg_v2_dispatcher_a',
    'w2cpay_finality_anchor_witness_intent_pg_v2._lock_creation_v2(text,text,text,text)',
    'EXECUTE'
  ) OR has_function_privilege(
    'w2cpay_fa_witness_dispatch_fence_pg_v2_dispatcher_b',
    'w2cpay_finality_anchor_witness_intent_pg_v2._lock_creation_v2(text,text,text,text)',
    'EXECUTE'
  ) OR has_function_privilege(
    'w2cpay_fa_witness_dispatch_fence_pg_v2_consumer_a',
    'w2cpay_finality_anchor_witness_intent_pg_v2._lock_creation_v2(text,text,text,text)',
    'EXECUTE'
  ) OR has_function_privilege(
    'w2cpay_fa_witness_dispatch_fence_pg_v2_consumer_b',
    'w2cpay_finality_anchor_witness_intent_pg_v2._lock_creation_v2(text,text,text,text)',
    'EXECUTE'
  ) THEN
    RAISE EXCEPTION 'fence owner lock helper authority drifted';
  END IF;

  IF NOT has_function_privilege(
    'w2cpay_fa_witness_dispatch_fence_pg_v2_owner',
    'w2cpay_finality_anchor_witness_intent_pg_v2._lock_dispatch_durable_rows_v2(text,text,text,text)',
    'EXECUTE'
  ) OR has_function_privilege(
    'w2cpay_fa_witness_dispatch_fence_pg_v2_dispatcher_a',
    'w2cpay_finality_anchor_witness_intent_pg_v2._lock_dispatch_durable_rows_v2(text,text,text,text)',
    'EXECUTE'
  ) OR has_function_privilege(
    'w2cpay_fa_witness_dispatch_fence_pg_v2_dispatcher_b',
    'w2cpay_finality_anchor_witness_intent_pg_v2._lock_dispatch_durable_rows_v2(text,text,text,text)',
    'EXECUTE'
  ) OR has_function_privilege(
    'w2cpay_fa_witness_dispatch_fence_pg_v2_consumer_a',
    'w2cpay_finality_anchor_witness_intent_pg_v2._lock_dispatch_durable_rows_v2(text,text,text,text)',
    'EXECUTE'
  ) OR has_function_privilege(
    'w2cpay_fa_witness_dispatch_fence_pg_v2_consumer_b',
    'w2cpay_finality_anchor_witness_intent_pg_v2._lock_dispatch_durable_rows_v2(text,text,text,text)',
    'EXECUTE'
  ) THEN
    RAISE EXCEPTION 'fence owner durable lock helper authority drifted';
  END IF;

  IF NOT EXISTS (
    SELECT 1 FROM pg_catalog.pg_proc procedure
    JOIN pg_catalog.pg_namespace namespace ON namespace.oid = procedure.pronamespace
    WHERE namespace.nspname = 'w2cpay_finality_anchor_witness_admission_pg_v2'
      AND procedure.proname = '_load_exact_stored_consumption_v2'
      AND procedure.prosecdef
  ) OR NOT EXISTS (
    SELECT 1 FROM pg_catalog.pg_proc procedure
    JOIN pg_catalog.pg_namespace namespace ON namespace.oid = procedure.pronamespace
    WHERE namespace.nspname = 'w2cpay_finality_anchor_witness_admission_pg_v2'
      AND procedure.proname = '_consume_verified_v2'
      AND procedure.prosecdef
  ) THEN
    RAISE EXCEPTION 'owner-only admission primitives missing';
  END IF;

  IF NOT has_function_privilege(
    'w2cpay_fa_witness_admission_pg_v2_owner',
    'w2cpay_finality_anchor_witness_intent_pg_v2._pin_observed_record_v2(text,text,text,text,bytea,text)',
    'EXECUTE'
  ) OR has_function_privilege(
    'public',
    'w2cpay_finality_anchor_witness_intent_pg_v2._pin_observed_record_v2(text,text,text,text,bytea,text)',
    'EXECUTE'
  ) THEN
    RAISE EXCEPTION 'set-once observed Record pin ACL drifted';
  END IF;
  IF has_function_privilege(
    'public',
    'w2cpay_finality_anchor_witness_intent_pg_v2._durable_intent_pin_guard_v2()',
    'EXECUTE'
  ) THEN
    RAISE EXCEPTION 'PUBLIC can execute durable intent pin trigger';
  END IF;

  RAISE NOTICE 'FINALITY_ANCHOR_WITNESS_DISPATCH_FENCE_PG_V2_CONSUMPTION_ONLY_ACL_OK|1';
  RAISE NOTICE 'FINALITY_ANCHOR_WITNESS_ADMISSION_PG_V2_SQL_CONTRACT_OK|1';
END
$contract$;
