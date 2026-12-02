\set ON_ERROR_STOP on

DO $contract$
DECLARE old_raw regprocedure :=
  'w2cpay_finality_anchor_witness_dispatch_pg_v2.begin_current_endpoint_dispatch_v2(text,text,text,text,text,text,text,text,text,text,text,bigint)'::regprocedure;
DECLARE internal_load regprocedure :=
  'w2cpay_finality_anchor_witness_dispatch_fence_pg_v2._load_endpoint_snapshot_v2(text,text,text,text,text,text,text,text,text,text,text,bigint)'::regprocedure;
DECLARE arm_load regprocedure :=
  'w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.load_arm_authority_v2(text,text,text,text,text,text,text,text,text,text,text,bigint)'::regprocedure;
DECLARE arm_insert regprocedure :=
  'w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.insert_or_load_armed_fence_v2(text,text,text,text,text,text,text,text,text,text,text,bigint,text,bytea,text,bytea,text)'::regprocedure;
DECLARE armed_load regprocedure :=
  'w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.begin_armed_current_endpoint_dispatch_v2(text,text,text,text,text,text,text,text,text,text,text,bigint,text,bytea,text)'::regprocedure;
DECLARE row_assert regprocedure :=
  'w2cpay_finality_anchor_witness_dispatch_fence_pg_v2._assert_armed_fence_row_v2(w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.dispatch_fences)'::regprocedure;
DECLARE principal_guard regprocedure :=
  'w2cpay_finality_anchor_witness_dispatch_fence_pg_v2._assert_no_armed_for_principal_v2(text)'::regprocedure;
DECLARE ca_guard regprocedure :=
  'w2cpay_finality_anchor_witness_dispatch_fence_pg_v2._assert_no_armed_for_ca_v2(bigint,text)'::regprocedure;
DECLARE runtime_assert regprocedure :=
  'w2cpay_finality_anchor_witness_dispatch_fence_pg_v2._assert_fence_runtime_v2(text,text)'::regprocedure;
DECLARE revoker regprocedure :=
  'w2cpay_finality_anchor_witness_intent_pg_v2.revoke_effect_authorization_v2(text,text,bigint)'::regprocedure;
DECLARE arm_insert_definition text;
DECLARE armed_definition text;
DECLARE revoker_definition text;
DECLARE runtime_definition text;
DECLARE runtime_role text;
DECLARE runtime_is_consumer boolean;
DECLARE candidate record;
DECLARE role_state record;
BEGIN
  SELECT pg_get_functiondef(arm_insert) INTO arm_insert_definition;
  SELECT pg_get_functiondef(armed_load) INTO armed_definition;
  SELECT pg_get_functiondef(revoker) INTO revoker_definition;
  SELECT pg_get_functiondef(runtime_assert) INTO runtime_definition;

  FOR candidate IN
    SELECT procedure.oid, procedure.prosecdef, procedure.provolatile,
           procedure.proconfig, owner_role.rolname AS owner_name
    FROM pg_catalog.pg_proc procedure
    JOIN pg_catalog.pg_roles owner_role ON owner_role.oid = procedure.proowner
    WHERE procedure.oid IN (
      internal_load::oid, arm_load::oid, arm_insert::oid, armed_load::oid,
      row_assert::oid, principal_guard::oid, ca_guard::oid, runtime_assert::oid
    )
  LOOP
    IF NOT candidate.prosecdef OR candidate.provolatile <> 'v' OR
       candidate.owner_name <> 'w2cpay_fa_witness_dispatch_fence_pg_v2_owner' OR
       NOT coalesce(candidate.proconfig @> ARRAY['search_path=pg_catalog']::text[], false) THEN
      RAISE EXCEPTION 'fence function owner/security/search_path drift on %', candidate.oid;
    END IF;
  END LOOP;

  SELECT rolcanlogin, rolsuper, rolcreatedb, rolcreaterole, rolreplication, rolbypassrls
  INTO role_state
  FROM pg_catalog.pg_roles
  WHERE rolname = 'w2cpay_fa_witness_dispatch_fence_pg_v2_owner';
  IF NOT FOUND OR role_state.rolcanlogin OR role_state.rolsuper OR role_state.rolcreatedb OR
     role_state.rolcreaterole OR role_state.rolreplication OR role_state.rolbypassrls THEN
    RAISE EXCEPTION 'fence owner role attributes drifted';
  END IF;
  IF EXISTS (
    SELECT 1 FROM pg_catalog.pg_auth_members membership
    JOIN pg_catalog.pg_roles member_role ON member_role.oid = membership.member
    JOIN pg_catalog.pg_roles granted_role ON granted_role.oid = membership.roleid
    WHERE member_role.rolname LIKE 'w2cpay_fa_witness_dispatch_fence_pg_v2_%' OR
          granted_role.rolname LIKE 'w2cpay_fa_witness_dispatch_fence_pg_v2_%'
  ) THEN
    RAISE EXCEPTION 'fence role membership drifted';
  END IF;

  FOREACH runtime_role IN ARRAY ARRAY[
    'w2cpay_fa_witness_dispatch_fence_pg_v2_dispatcher_a',
    'w2cpay_fa_witness_dispatch_fence_pg_v2_dispatcher_b',
    'w2cpay_fa_witness_dispatch_fence_pg_v2_consumer_a',
    'w2cpay_fa_witness_dispatch_fence_pg_v2_consumer_b'
  ] LOOP
    runtime_is_consumer := runtime_role LIKE '%_consumer_%';
    SELECT rolcanlogin, rolsuper, rolcreatedb, rolcreaterole, rolreplication, rolbypassrls
    INTO role_state FROM pg_catalog.pg_roles WHERE rolname = runtime_role;
    IF NOT FOUND OR NOT role_state.rolcanlogin OR role_state.rolsuper OR role_state.rolcreatedb OR
       role_state.rolcreaterole OR role_state.rolreplication OR role_state.rolbypassrls OR
       pg_catalog.has_database_privilege(runtime_role, current_database(), 'TEMP') OR
       pg_catalog.has_schema_privilege(
         runtime_role, 'w2cpay_finality_anchor_witness_intent_pg_v2', 'USAGE'
       ) OR pg_catalog.has_schema_privilege(
         runtime_role, 'w2cpay_finality_anchor_witness_dispatch_pg_v2', 'USAGE'
       ) OR NOT pg_catalog.has_schema_privilege(
         runtime_role, 'w2cpay_finality_anchor_witness_dispatch_fence_pg_v2', 'USAGE'
       ) OR pg_catalog.has_function_privilege(runtime_role, old_raw, 'EXECUTE') OR
       pg_catalog.has_function_privilege(runtime_role, internal_load, 'EXECUTE') THEN
      RAISE EXCEPTION 'runtime role/ACL drifted for %', runtime_role;
    END IF;
    IF runtime_is_consumer AND (
         pg_catalog.has_function_privilege(runtime_role, arm_load, 'EXECUTE') OR
         pg_catalog.has_function_privilege(runtime_role, arm_insert, 'EXECUTE') OR
         pg_catalog.has_function_privilege(runtime_role, armed_load, 'EXECUTE')
       ) THEN
      RAISE EXCEPTION 'consumer acquired Arm/dispatch capability for %', runtime_role;
    ELSIF NOT runtime_is_consumer AND (
         NOT pg_catalog.has_function_privilege(runtime_role, arm_load, 'EXECUTE') OR
         NOT pg_catalog.has_function_privilege(runtime_role, arm_insert, 'EXECUTE') OR
         NOT pg_catalog.has_function_privilege(runtime_role, armed_load, 'EXECUTE')
       ) THEN
      RAISE EXCEPTION 'dispatcher lost Arm/dispatch capability for %', runtime_role;
    END IF;
    FOR candidate IN
      SELECT relation.oid
      FROM pg_catalog.pg_class relation
      JOIN pg_catalog.pg_namespace namespace ON namespace.oid = relation.relnamespace
      WHERE namespace.nspname IN (
        'w2cpay_finality_anchor_witness_dispatch_fence_pg_v2',
        'w2cpay_finality_anchor_witness_dispatch_pg_v2',
        'w2cpay_finality_anchor_witness_intent_pg_v2'
      ) AND relation.relkind IN ('r','p','v','m','S')
    LOOP
      IF pg_catalog.has_table_privilege(runtime_role, candidate.oid, 'SELECT') OR
         pg_catalog.has_table_privilege(runtime_role, candidate.oid, 'INSERT') OR
         pg_catalog.has_table_privilege(runtime_role, candidate.oid, 'UPDATE') OR
         pg_catalog.has_table_privilege(runtime_role, candidate.oid, 'DELETE') OR
         pg_catalog.has_table_privilege(runtime_role, candidate.oid, 'TRUNCATE') OR
         pg_catalog.has_table_privilege(runtime_role, candidate.oid, 'REFERENCES') OR
         pg_catalog.has_table_privilege(runtime_role, candidate.oid, 'TRIGGER') THEN
        RAISE EXCEPTION 'runtime relation privilege leaked on % to %', candidate.oid, runtime_role;
      END IF;
    END LOOP;
    FOR candidate IN
      SELECT procedure.oid
      FROM pg_catalog.pg_proc procedure
      JOIN pg_catalog.pg_namespace namespace ON namespace.oid = procedure.pronamespace
      WHERE namespace.nspname = 'w2cpay_finality_anchor_witness_dispatch_fence_pg_v2'
    LOOP
      IF pg_catalog.has_function_privilege(runtime_role, candidate.oid, 'EXECUTE') AND
         (runtime_is_consumer OR candidate.oid NOT IN (arm_load::oid, arm_insert::oid, armed_load::oid)) THEN
        RAISE EXCEPTION 'runtime helper EXECUTE leaked on % to %', candidate.oid, runtime_role;
      END IF;
    END LOOP;
  END LOOP;

  IF (SELECT count(*) FROM w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.fence_runtime_bindings
      WHERE runtime_mode = 'FENCED_DISPATCHER' AND active) <> 2 OR
     (SELECT count(*) FROM w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.fence_runtime_bindings
      WHERE runtime_mode = 'FENCE_CONSUMPTION' AND NOT active) <> 2 OR
     EXISTS (
       SELECT 1 FROM w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.fence_runtime_bindings
       WHERE runtime_mode = 'FENCE_CONSUMPTION' AND active
     ) THEN
    RAISE EXCEPTION 'consumer binding activated before consumption entry installation';
  END IF;

  IF NOT pg_catalog.has_function_privilege(
       'w2cpay_fa_witness_dispatch_fence_pg_v2_owner', old_raw, 'EXECUTE'
     ) OR pg_catalog.has_function_privilege(
       'w2cpay_fa_witness_dispatch_pg_v2_dispatcher_a', old_raw, 'EXECUTE'
     ) OR pg_catalog.has_function_privilege(
       'w2cpay_fa_witness_dispatch_pg_v2_dispatcher_b', old_raw, 'EXECUTE'
     ) THEN
    RAISE EXCEPTION 'legacy raw endpoint ACL was not retired';
  END IF;
  IF NOT pg_catalog.has_function_privilege(
       'w2cpay_fa_witness_intent_pg_v2_owner', principal_guard, 'EXECUTE'
     ) OR NOT pg_catalog.has_function_privilege(
       'w2cpay_fa_witness_intent_pg_v2_owner', ca_guard, 'EXECUTE'
     ) THEN
    RAISE EXCEPTION 'protected writer guard grant missing';
  END IF;
  IF runtime_definition !~ 'lock_timeout.*interval ''0''' OR
     runtime_definition !~ 'statement_timeout.*interval ''0''' OR
     runtime_definition !~ 'lock_timeout.*interval ''3 seconds''' OR
     runtime_definition !~ 'statement_timeout.*interval ''4 seconds''' OR
     runtime_definition !~ 'idle_in_transaction_session_timeout.*interval ''60 seconds''' THEN
    RAISE EXCEPTION 'runtime transaction timeout bounds drifted';
  END IF;
  IF position('FROM pg_catalog.pg_namespace namespace' IN runtime_definition) = 0 OR
     position('FROM pg_catalog.pg_class relation' IN runtime_definition) = 0 OR
     position('has_any_column_privilege' IN runtime_definition) = 0 OR
     position('has_sequence_privilege' IN runtime_definition) = 0 OR
     position('FROM pg_catalog.pg_proc procedure' IN runtime_definition) = 0 OR
     position('to_regprocedure' IN runtime_definition) = 0 OR
     position('FROM pg_catalog.pg_default_acl defaults' IN runtime_definition) = 0 OR
     position('aclexplode' IN runtime_definition) = 0 OR
     position('has_database_privilege' IN runtime_definition) = 0 OR
     position('has_schema_privilege' IN runtime_definition) = 0 OR
     position('has_function_privilege' IN runtime_definition) = 0 THEN
    RAISE EXCEPTION 'runtime catalog-wide ACL enumeration drifted';
  END IF;
  IF position('restore_schema := pg_catalog.to_regnamespace' IN runtime_definition) = 0 OR
     position('w2cpay_finality_anchor_witness_restore_v2.assert_enabled_current_v2(text)' IN runtime_definition) = 0 OR
     position('w2cpay_finality_anchor_witness_restore_v2.is_enabled_current_v2(text)' IN runtime_definition) = 0 THEN
    RAISE EXCEPTION 'optional restore owner ACL allowlist drifted';
  END IF;
  IF position(
       'FROM w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.fence_runtime_bindings'
       IN runtime_definition
     ) <= position('FROM pg_catalog.pg_namespace namespace' IN runtime_definition) OR
     position(
       'FROM w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.fence_runtime_bindings'
       IN runtime_definition
     ) <= position('FROM pg_catalog.pg_class relation' IN runtime_definition) OR
     position(
       'FROM w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.fence_runtime_bindings'
       IN runtime_definition
     ) <= position('FROM pg_catalog.pg_proc procedure' IN runtime_definition) OR
     position(
       'FROM w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.fence_runtime_bindings'
       IN runtime_definition
     ) <= position('FROM pg_catalog.pg_default_acl defaults' IN runtime_definition) THEN
    RAISE EXCEPTION 'runtime binding is not after catalog-wide ACL checks';
  END IF;
  IF NOT EXISTS (
    SELECT 1
    FROM pg_catalog.pg_default_acl defaults
    WHERE defaults.defaclrole =
      'w2cpay_fa_witness_dispatch_fence_pg_v2_owner'::regrole AND
      defaults.defaclnamespace = 0 AND defaults.defaclobjtype = 'f' AND
      NOT EXISTS (
        SELECT 1 FROM pg_catalog.aclexplode(defaults.defaclacl) acl
        WHERE acl.grantee = 0 AND acl.privilege_type = 'EXECUTE'
      )
  ) THEN
    RAISE EXCEPTION 'fence owner global default function ACL is not fail closed';
  END IF;

  IF position('_load_endpoint_snapshot_v2' IN arm_insert_definition) = 0 OR
     position('INSERT INTO' IN arm_insert_definition) <=
       position('_load_endpoint_snapshot_v2' IN arm_insert_definition) OR
     position('SELECT * INTO by_intent' IN arm_insert_definition) <=
       position('INSERT INTO' IN arm_insert_definition) OR
     position('SELECT * INTO by_effect' IN arm_insert_definition) <=
       position('SELECT * INTO by_intent' IN arm_insert_definition) OR
     position('SELECT * INTO by_request' IN arm_insert_definition) <=
       position('SELECT * INTO by_effect' IN arm_insert_definition) OR
     (length(arm_insert_definition) - length(replace(
       arm_insert_definition, '_assert_armed_fence_row_v2', ''
     ))) / length('_assert_armed_fence_row_v2') <> 3 THEN
    RAISE EXCEPTION 'Arm insert/existing exact-row order drifted';
  END IF;
  IF position('_load_endpoint_snapshot_v2' IN armed_definition) = 0 OR
     position('SELECT * INTO fence' IN armed_definition) <=
       position('_load_endpoint_snapshot_v2' IN armed_definition) OR
     position('FOR SHARE' IN substring(
       armed_definition FROM position('SELECT * INTO fence' IN armed_definition)
     )) = 0 OR
     (length(armed_definition) - length(replace(
       armed_definition, '_assert_armed_fence_row_v2', ''
     ))) / length('_assert_armed_fence_row_v2') <> 1 THEN
    RAISE EXCEPTION 'armed endpoint fence-last/exact-row contract drifted';
  END IF;
  IF position('SELECT intent_id, idempotency_key' IN revoker_definition) = 0 OR
     position('_lock_creation_v2' IN revoker_definition) <=
       position('SELECT intent_id, idempotency_key' IN revoker_definition) OR
     position('SELECT * INTO root' IN revoker_definition) <=
       position('_lock_creation_v2' IN revoker_definition) OR
     position('SELECT * INTO effect' IN revoker_definition) <=
       position('SELECT * INTO root' IN revoker_definition) OR
     position('_assert_no_armed_for_principal_v2' IN revoker_definition) <=
       position('SELECT * INTO effect' IN revoker_definition) OR
     position('UPDATE w2cpay_finality_anchor_witness_intent_pg_v2.policy_roots' IN
       revoker_definition) <= position('_assert_no_armed_for_principal_v2' IN revoker_definition) THEN
    RAISE EXCEPTION 'revoker barrier/root/effect/ACTIVE order drifted';
  END IF;

  IF NOT EXISTS (
    SELECT 1 FROM pg_catalog.pg_trigger trigger
    WHERE trigger.tgrelid =
      'w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.dispatch_fences'::regclass AND
      trigger.tgname = 'immutable_dispatch_fences' AND NOT trigger.tgisinternal
  ) OR EXISTS (
    SELECT 1 FROM pg_catalog.pg_proc procedure
    JOIN pg_catalog.pg_namespace namespace ON namespace.oid = procedure.pronamespace
    WHERE namespace.nspname = 'w2cpay_finality_anchor_witness_dispatch_fence_pg_v2' AND
      (procedure.proname ILIKE '%consum%' OR procedure.proname ILIKE '%terminal%')
  ) OR to_regclass(
    'w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.stored_consumption_shadow'
  ) IS NOT NULL OR to_regclass(
    'w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.stored_consumption_copy'
  ) IS NOT NULL THEN
    RAISE EXCEPTION 'immutable ARMED-only/no-terminal contract drifted';
  END IF;

  IF EXISTS (
    SELECT 1 FROM pg_catalog.pg_proc procedure
    CROSS JOIN LATERAL pg_catalog.aclexplode(
      coalesce(procedure.proacl, pg_catalog.acldefault('f', procedure.proowner))
    ) privilege
    WHERE procedure.oid IN (
      internal_load::oid, arm_load::oid, arm_insert::oid, armed_load::oid,
      row_assert::oid, principal_guard::oid, ca_guard::oid, runtime_assert::oid
    ) AND privilege.grantee = 0 AND privilege.privilege_type = 'EXECUTE'
  ) THEN
    RAISE EXCEPTION 'PUBLIC EXECUTE leaked on fence functions';
  END IF;

  RAISE NOTICE 'FINALITY_ANCHOR_WITNESS_DISPATCH_FENCE_PG_V2_SQL_CONTRACT_OK|1';
END
$contract$;
