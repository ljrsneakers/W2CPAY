\set ON_ERROR_STOP on

DO $contract$
DECLARE runtime_role pg_catalog.pg_roles%ROWTYPE;
DECLARE owner_role pg_catalog.pg_roles%ROWTYPE;
DECLARE candidate_schema_oid oid;
DECLARE allowed_functions oid[];
BEGIN
  SELECT * INTO STRICT runtime_role FROM pg_catalog.pg_roles
    WHERE rolname='w2cpay_fa_exact_pg_v2_mutator';
  SELECT * INTO STRICT owner_role FROM pg_catalog.pg_roles
    WHERE rolname='w2cpay_fa_exact_pg_v2_owner';
  SELECT oid INTO STRICT candidate_schema_oid FROM pg_catalog.pg_namespace
    WHERE nspname='w2cpay_finality_anchor_exact_ledger_pg_v2';

  IF runtime_role.rolname IS DISTINCT FROM 'w2cpay_fa_exact_pg_v2_mutator' OR
     NOT runtime_role.rolcanlogin OR runtime_role.rolsuper OR
     runtime_role.rolcreatedb OR runtime_role.rolcreaterole OR
     runtime_role.rolreplication OR runtime_role.rolbypassrls OR
     owner_role.rolcanlogin OR owner_role.rolsuper OR
     owner_role.rolcreatedb OR owner_role.rolcreaterole OR
     owner_role.rolreplication OR owner_role.rolbypassrls OR
     EXISTS (
       SELECT 1 FROM pg_catalog.pg_auth_members
       WHERE member IN (runtime_role.oid,owner_role.oid)
          OR roleid IN (runtime_role.oid,owner_role.oid)
     ) THEN
    RAISE EXCEPTION 'HA fence role authority mismatch';
  END IF;
  IF pg_catalog.has_database_privilege(runtime_role.rolname,current_database(),'TEMPORARY') OR
     pg_catalog.has_database_privilege(runtime_role.rolname,current_database(),'CREATE') OR
     NOT pg_catalog.has_schema_privilege(runtime_role.rolname,candidate_schema_oid,'USAGE') OR
     pg_catalog.has_schema_privilege(runtime_role.rolname,candidate_schema_oid,'CREATE') OR
     pg_catalog.has_schema_privilege('public',candidate_schema_oid,'USAGE') OR
     pg_catalog.has_schema_privilege('public',candidate_schema_oid,'CREATE') THEN
    RAISE EXCEPTION 'HA fence database or schema ACL mismatch';
  END IF;
  IF EXISTS (
    SELECT 1 FROM pg_catalog.pg_namespace AS n
    WHERE n.nspname !~ '^pg_' AND n.nspname <> 'information_schema'
      AND pg_catalog.has_schema_privilege(runtime_role.rolname,n.oid,'CREATE')
  ) OR EXISTS (
    SELECT 1 FROM pg_catalog.pg_namespace AS n
    WHERE n.nspname LIKE 'w2cpay\_%' ESCAPE '\'
      AND n.oid <> candidate_schema_oid
      AND (
        pg_catalog.has_schema_privilege(runtime_role.rolname,n.oid,'USAGE') OR
        pg_catalog.has_schema_privilege(runtime_role.rolname,n.oid,'CREATE')
      )
  ) THEN
    RAISE EXCEPTION 'HA fence cross-schema ACL mismatch';
  END IF;
  IF EXISTS (
    SELECT 1 FROM pg_catalog.pg_class AS c
    JOIN pg_catalog.pg_namespace AS n ON n.oid=c.relnamespace
    WHERE n.nspname LIKE 'w2cpay\_%' ESCAPE '\'
      AND CASE
        WHEN c.relkind IN ('r','p','v','m','f') THEN
          pg_catalog.has_table_privilege(
            runtime_role.rolname,c.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER') OR
          pg_catalog.has_any_column_privilege(
            runtime_role.rolname,c.oid,'SELECT,INSERT,UPDATE,REFERENCES')
        WHEN c.relkind='S' THEN
          pg_catalog.has_sequence_privilege(runtime_role.rolname,c.oid,'USAGE,SELECT,UPDATE')
        ELSE false
      END
  ) THEN
    RAISE EXCEPTION 'HA fence runtime relation ACL mismatch';
  END IF;

  allowed_functions := ARRAY[
    pg_catalog.to_regprocedure(
      'w2cpay_finality_anchor_exact_ledger_pg_v2.load_policy_for_share_v2(text,text)')::oid,
    pg_catalog.to_regprocedure(
      'w2cpay_finality_anchor_exact_ledger_pg_v2.protected_now_v2(text,text)')::oid,
    pg_catalog.to_regprocedure(
      'w2cpay_finality_anchor_exact_ledger_pg_v2.lookup_slot_v2(text,text,text)')::oid,
    pg_catalog.to_regprocedure(
      'w2cpay_finality_anchor_exact_ledger_pg_v2.load_state_for_update_v2(text,text,text)')::oid,
    pg_catalog.to_regprocedure(
      'w2cpay_finality_anchor_exact_ledger_pg_v2.assert_state_ancestor_v2(text,text,text,bigint,text,text)')::oid,
    pg_catalog.to_regprocedure(
      'w2cpay_finality_anchor_exact_ledger_pg_v2.reserve_missing_key_v2(text,text)')::oid,
    pg_catalog.to_regprocedure(
      'w2cpay_finality_anchor_exact_ledger_pg_v2.publish_v2(text,text,text,text,text,bigint,text,bytea,bigint,text,bytea,text,bytea)')::oid,
    pg_catalog.to_regprocedure(
      'w2cpay_finality_anchor_exact_ledger_pg_v2.publish_transition_v2(text,text,text,bytea)')::oid,
    pg_catalog.to_regprocedure(
      'w2cpay_finality_anchor_exact_ledger_pg_v2.begin_fenced_key_v3(text,text,text,text,bigint,bigint,text,text)')::oid
  ];
  IF EXISTS (
    SELECT 1 FROM pg_catalog.unnest(allowed_functions) AS allowed(function_oid)
    WHERE function_oid IS NULL OR
      NOT pg_catalog.has_function_privilege(runtime_role.rolname,function_oid,'EXECUTE')
  ) OR EXISTS (
    SELECT 1 FROM pg_catalog.pg_proc AS p
    JOIN pg_catalog.pg_namespace AS n ON n.oid=p.pronamespace
    WHERE n.nspname LIKE 'w2cpay\_%' ESCAPE '\'
      AND pg_catalog.has_function_privilege(runtime_role.rolname,p.oid,'EXECUTE')
      AND NOT p.oid=ANY(allowed_functions)
  ) OR EXISTS (
    SELECT 1 FROM pg_catalog.pg_proc AS p
    JOIN pg_catalog.pg_namespace AS n ON n.oid=p.pronamespace
    CROSS JOIN LATERAL pg_catalog.aclexplode(
      COALESCE(p.proacl,pg_catalog.acldefault('f',p.proowner))) AS acl
    WHERE n.nspname LIKE 'w2cpay\_%' ESCAPE '\'
      AND acl.grantee=0 AND acl.privilege_type='EXECUTE'
  ) THEN
    RAISE EXCEPTION 'HA fence runtime function ACL mismatch';
  END IF;
  IF EXISTS (
    SELECT 1 FROM pg_catalog.pg_proc AS p
    WHERE p.pronamespace=candidate_schema_oid
      AND p.proname IN (
        '_assert_ha_fence_runtime_acl_v3','begin_fenced_key_v3','advance_ha_fence_v3')
      AND (
        p.proowner IS DISTINCT FROM owner_role.oid OR NOT p.prosecdef OR
        NOT ('search_path=pg_catalog'=ANY(p.proconfig))
      )
  ) OR pg_catalog.has_function_privilege(
    runtime_role.rolname,
    'w2cpay_finality_anchor_exact_ledger_pg_v2._assert_ha_fence_runtime_acl_v3()',
    'EXECUTE') OR pg_catalog.has_function_privilege(
    runtime_role.rolname,
    'w2cpay_finality_anchor_exact_ledger_pg_v2.advance_ha_fence_v3(text,bigint,bigint,text,bigint,bigint,text)',
    'EXECUTE') THEN
    RAISE EXCEPTION 'HA fence protected function contract mismatch';
  END IF;
  IF NOT EXISTS (
    SELECT 1 FROM pg_catalog.pg_default_acl AS defaults
    WHERE defaults.defaclrole=owner_role.oid
      AND defaults.defaclnamespace=0
      AND defaults.defaclobjtype='f'
      AND NOT EXISTS (
        SELECT 1 FROM pg_catalog.aclexplode(COALESCE(
          defaults.defaclacl,pg_catalog.acldefault('f',owner_role.oid))) AS acl
        WHERE acl.grantee=0 AND acl.privilege_type='EXECUTE'
      )
  ) OR EXISTS (
    SELECT 1 FROM pg_catalog.pg_default_acl AS defaults,
      LATERAL pg_catalog.aclexplode(COALESCE(
        defaults.defaclacl,
        pg_catalog.acldefault(defaults.defaclobjtype,defaults.defaclrole))) AS acl
    WHERE defaults.defaclrole=owner_role.oid
      AND acl.grantee <> owner_role.oid
  ) THEN
    RAISE EXCEPTION 'HA fence default ACL mismatch';
  END IF;
END
$contract$;

SET SESSION AUTHORIZATION w2cpay_fa_exact_pg_v2_mutator;
BEGIN;
SELECT w2cpay_finality_anchor_exact_ledger_pg_v2.begin_fenced_key_v3(
  'principal.candidate','idem.ha.fence.contract','MUTATOR',
  'deployment.witness.primary',1,3,'prepare',repeat('a',64));
DO $stale$
BEGIN
  BEGIN
    PERFORM w2cpay_finality_anchor_exact_ledger_pg_v2.begin_fenced_key_v3(
      'principal.candidate','idem.ha.fence.stale','MUTATOR',
      'deployment.witness.primary',1,2,'prepare',repeat('a',64));
    RAISE EXCEPTION 'stale fence was accepted';
  EXCEPTION WHEN SQLSTATE 'P3001' THEN NULL;
  END;
END
$stale$;
ROLLBACK;
RESET SESSION AUTHORIZATION;

BEGIN;
GRANT SELECT ON w2cpay_finality_anchor_exact_ledger_pg_v2.ha_fence_state_v3
  TO w2cpay_fa_exact_pg_v2_mutator;
SET SESSION AUTHORIZATION w2cpay_fa_exact_pg_v2_mutator;
SET LOCAL synchronous_commit=off;
DO $relation_drift$
BEGIN
  BEGIN
    PERFORM w2cpay_finality_anchor_exact_ledger_pg_v2.begin_fenced_key_v3(
      'principal.candidate','idem.ha.fence.relation-drift','INVALID',
      'deployment.witness.primary',1,3,'resolve','bad');
    RAISE EXCEPTION 'HA fence accepted relation ACL drift';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  IF current_setting('synchronous_commit') IS DISTINCT FROM 'off' THEN
    RAISE EXCEPTION 'relation ACL drift reached ledger prelude';
  END IF;
END
$relation_drift$;
RESET SESSION AUTHORIZATION;
ROLLBACK;

BEGIN;
GRANT SELECT(principal_id) ON
  w2cpay_finality_anchor_exact_ledger_pg_v2.principal_authorizations
  TO w2cpay_fa_exact_pg_v2_mutator;
SET SESSION AUTHORIZATION w2cpay_fa_exact_pg_v2_mutator;
SET LOCAL synchronous_commit=off;
DO $column_drift$
BEGIN
  BEGIN
    PERFORM w2cpay_finality_anchor_exact_ledger_pg_v2.begin_fenced_key_v3(
      'principal.candidate','idem.ha.fence.column-drift','MUTATOR',
      'deployment.witness.primary',1,3,'prepare',repeat('a',64));
    RAISE EXCEPTION 'HA fence accepted column ACL drift';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  IF current_setting('synchronous_commit') IS DISTINCT FROM 'off' THEN
    RAISE EXCEPTION 'column ACL drift reached ledger prelude';
  END IF;
END
$column_drift$;
RESET SESSION AUTHORIZATION;
ROLLBACK;

BEGIN;
GRANT EXECUTE ON FUNCTION
  w2cpay_finality_anchor_exact_ledger_pg_v2._deny_ha_fence_dml_v3()
  TO w2cpay_fa_exact_pg_v2_mutator;
SET SESSION AUTHORIZATION w2cpay_fa_exact_pg_v2_mutator;
SET LOCAL synchronous_commit=off;
DO $function_drift$
BEGIN
  BEGIN
    PERFORM w2cpay_finality_anchor_exact_ledger_pg_v2.begin_fenced_key_v3(
      'principal.candidate','idem.ha.fence.function-drift','MUTATOR',
      'deployment.witness.primary',1,3,'prepare',repeat('a',64));
    RAISE EXCEPTION 'HA fence accepted function ACL drift';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  IF current_setting('synchronous_commit') IS DISTINCT FROM 'off' THEN
    RAISE EXCEPTION 'function ACL drift reached ledger prelude';
  END IF;
END
$function_drift$;
RESET SESSION AUTHORIZATION;
ROLLBACK;

BEGIN;
CREATE SCHEMA w2cpay_ha_acl_drift_test;
REVOKE ALL ON SCHEMA w2cpay_ha_acl_drift_test FROM PUBLIC;
GRANT USAGE ON SCHEMA w2cpay_ha_acl_drift_test
  TO w2cpay_fa_exact_pg_v2_mutator;
SET SESSION AUTHORIZATION w2cpay_fa_exact_pg_v2_mutator;
SET LOCAL synchronous_commit=off;
DO $schema_drift$
BEGIN
  BEGIN
    PERFORM w2cpay_finality_anchor_exact_ledger_pg_v2.begin_fenced_key_v3(
      'principal.candidate','idem.ha.fence.schema-drift','MUTATOR',
      'deployment.witness.primary',1,3,'prepare',repeat('a',64));
    RAISE EXCEPTION 'HA fence accepted cross-schema ACL drift';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  IF current_setting('synchronous_commit') IS DISTINCT FROM 'off' THEN
    RAISE EXCEPTION 'cross-schema ACL drift reached ledger prelude';
  END IF;
END
$schema_drift$;
RESET SESSION AUTHORIZATION;
ROLLBACK;

BEGIN;
GRANT w2cpay_fa_exact_pg_v2_resolver TO w2cpay_fa_exact_pg_v2_mutator;
SET SESSION AUTHORIZATION w2cpay_fa_exact_pg_v2_mutator;
SET LOCAL synchronous_commit=off;
DO $membership_drift$
BEGIN
  BEGIN
    PERFORM w2cpay_finality_anchor_exact_ledger_pg_v2.begin_fenced_key_v3(
      'principal.candidate','idem.ha.fence.membership-drift','MUTATOR',
      'deployment.witness.primary',1,3,'prepare',repeat('a',64));
    RAISE EXCEPTION 'HA fence accepted role membership drift';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  IF current_setting('synchronous_commit') IS DISTINCT FROM 'off' THEN
    RAISE EXCEPTION 'membership drift reached ledger prelude';
  END IF;
END
$membership_drift$;
RESET SESSION AUTHORIZATION;
ROLLBACK;

BEGIN;
ALTER ROLE w2cpay_fa_exact_pg_v2_mutator CREATEROLE;
SET SESSION AUTHORIZATION w2cpay_fa_exact_pg_v2_mutator;
SET LOCAL synchronous_commit=off;
DO $role_attribute_drift$
BEGIN
  BEGIN
    PERFORM w2cpay_finality_anchor_exact_ledger_pg_v2.begin_fenced_key_v3(
      'principal.candidate','idem.ha.fence.role-attribute-drift','MUTATOR',
      'deployment.witness.primary',1,3,'prepare',repeat('a',64));
    RAISE EXCEPTION 'HA fence accepted role attribute drift';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  IF current_setting('synchronous_commit') IS DISTINCT FROM 'off' THEN
    RAISE EXCEPTION 'role attribute drift reached ledger prelude';
  END IF;
END
$role_attribute_drift$;
RESET SESSION AUTHORIZATION;
ROLLBACK;

BEGIN;
DO $grant_temp$
BEGIN
  EXECUTE pg_catalog.format(
    'GRANT TEMPORARY ON DATABASE %I TO w2cpay_fa_exact_pg_v2_mutator',
    current_database());
END
$grant_temp$;
SET SESSION AUTHORIZATION w2cpay_fa_exact_pg_v2_mutator;
SET LOCAL synchronous_commit=off;
DO $temp_drift$
BEGIN
  BEGIN
    PERFORM w2cpay_finality_anchor_exact_ledger_pg_v2.begin_fenced_key_v3(
      'principal.candidate','idem.ha.fence.temp-drift','MUTATOR',
      'deployment.witness.primary',1,3,'prepare',repeat('a',64));
    RAISE EXCEPTION 'HA fence accepted TEMPORARY drift';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  IF current_setting('synchronous_commit') IS DISTINCT FROM 'off' THEN
    RAISE EXCEPTION 'TEMPORARY drift reached ledger prelude';
  END IF;
END
$temp_drift$;
RESET SESSION AUTHORIZATION;
ROLLBACK;

BEGIN;
ALTER DEFAULT PRIVILEGES FOR ROLE w2cpay_fa_exact_pg_v2_owner
  IN SCHEMA w2cpay_finality_anchor_exact_ledger_pg_v2
  GRANT EXECUTE ON FUNCTIONS TO w2cpay_fa_exact_pg_v2_mutator;
SET SESSION AUTHORIZATION w2cpay_fa_exact_pg_v2_mutator;
SET LOCAL synchronous_commit=off;
DO $default_acl_drift$
BEGIN
  BEGIN
    PERFORM w2cpay_finality_anchor_exact_ledger_pg_v2.begin_fenced_key_v3(
      'principal.candidate','idem.ha.fence.default-acl-drift','MUTATOR',
      'deployment.witness.primary',1,3,'prepare',repeat('a',64));
    RAISE EXCEPTION 'HA fence accepted default ACL drift';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  IF current_setting('synchronous_commit') IS DISTINCT FROM 'off' THEN
    RAISE EXCEPTION 'default ACL drift reached ledger prelude';
  END IF;
END
$default_acl_drift$;
RESET SESSION AUTHORIZATION;
ROLLBACK;

SELECT 'FINALITY_ANCHOR_WITNESS_HA_FENCE_PG_V3_DYNAMIC_ACL_DRIFT_OK|1';
SELECT 'FINALITY_ANCHOR_WITNESS_HA_FENCE_PG_V3_SQL_CONTRACT_OK|1';
