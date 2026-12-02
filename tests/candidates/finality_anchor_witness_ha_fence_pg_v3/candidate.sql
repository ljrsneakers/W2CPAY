\set ON_ERROR_STOP on

-- ISOLATED CANDIDATE ONLY. Not a production migration and not ReleaseSchemaMax.

SET ROLE w2cpay_fa_exact_pg_v2_owner;
SET search_path = pg_catalog;

-- PostgreSQL's built-in PUBLIC EXECUTE default for functions is global.
-- A per-schema default REVOKE cannot remove it, so freeze the owner-wide
-- default before creating any HA-fence function.
ALTER DEFAULT PRIVILEGES FOR ROLE w2cpay_fa_exact_pg_v2_owner
  REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;

CREATE TABLE w2cpay_finality_anchor_exact_ledger_pg_v2.ha_fence_state_v3 (
  singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
  deployment_root_id text NOT NULL
    CHECK (deployment_root_id ~ '^[a-z0-9][a-z0-9._:-]{2,127}$'),
  cluster_epoch bigint NOT NULL CHECK (cluster_epoch BETWEEN 1 AND 9223372036854775807),
  authorization_generation bigint NOT NULL
    CHECK (authorization_generation BETWEEN 1 AND 9223372036854775807),
  changed_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

INSERT INTO w2cpay_finality_anchor_exact_ledger_pg_v2.ha_fence_state_v3(
  deployment_root_id,cluster_epoch,authorization_generation
) VALUES ('deployment.witness.primary',1,3);

CREATE FUNCTION w2cpay_finality_anchor_exact_ledger_pg_v2._deny_ha_fence_dml_v3()
RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $fn$
BEGIN
  IF current_setting('w2cpay.ha_fence_advance_v3',true) IS DISTINCT FROM 'on' THEN
    RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='HA fence state is protected';
  END IF;
  RETURN NEW;
END
$fn$;

CREATE TRIGGER protect_ha_fence_v3
BEFORE UPDATE OR DELETE ON w2cpay_finality_anchor_exact_ledger_pg_v2.ha_fence_state_v3
FOR EACH ROW EXECUTE FUNCTION
  w2cpay_finality_anchor_exact_ledger_pg_v2._deny_ha_fence_dml_v3();

CREATE FUNCTION w2cpay_finality_anchor_exact_ledger_pg_v2._assert_ha_fence_runtime_acl_v3()
RETURNS void LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path=pg_catalog AS $fn$
DECLARE runtime_role pg_catalog.pg_roles%ROWTYPE;
DECLARE owner_role pg_catalog.pg_roles%ROWTYPE;
DECLARE candidate_schema_oid oid;
DECLARE allowed_functions oid[];
BEGIN
  SELECT * INTO STRICT runtime_role
    FROM pg_catalog.pg_roles WHERE rolname=session_user;
  SELECT * INTO STRICT owner_role
    FROM pg_catalog.pg_roles WHERE rolname='w2cpay_fa_exact_pg_v2_owner';
  SELECT oid INTO STRICT candidate_schema_oid
    FROM pg_catalog.pg_namespace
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
    RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='HA fence role authority drifted';
  END IF;

  IF pg_catalog.has_database_privilege(session_user,current_database(),'TEMPORARY') OR
     pg_catalog.has_database_privilege(session_user,current_database(),'CREATE') OR
     NOT pg_catalog.has_schema_privilege(session_user,candidate_schema_oid,'USAGE') OR
     pg_catalog.has_schema_privilege(session_user,candidate_schema_oid,'CREATE') OR
     pg_catalog.has_schema_privilege('public',candidate_schema_oid,'USAGE') OR
     pg_catalog.has_schema_privilege('public',candidate_schema_oid,'CREATE') THEN
    RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='HA fence database or schema authority drifted';
  END IF;
  IF EXISTS (
    SELECT 1
    FROM pg_catalog.pg_namespace AS n
    WHERE n.nspname !~ '^pg_' AND n.nspname <> 'information_schema'
      AND pg_catalog.has_schema_privilege(session_user,n.oid,'CREATE')
  ) OR EXISTS (
    SELECT 1
    FROM pg_catalog.pg_namespace AS n
    WHERE n.nspname LIKE 'w2cpay\_%' ESCAPE '\'
      AND n.oid <> candidate_schema_oid
      AND (
        pg_catalog.has_schema_privilege(session_user,n.oid,'USAGE') OR
        pg_catalog.has_schema_privilege(session_user,n.oid,'CREATE')
      )
  ) THEN
    RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='HA fence cross-schema authority drifted';
  END IF;

  IF EXISTS (
    SELECT 1
    FROM pg_catalog.pg_class AS c
    JOIN pg_catalog.pg_namespace AS n ON n.oid=c.relnamespace
    WHERE n.nspname LIKE 'w2cpay\_%' ESCAPE '\'
      AND CASE
        WHEN c.relkind IN ('r','p','v','m','f') THEN
          pg_catalog.has_table_privilege(
            session_user,c.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER') OR
          pg_catalog.has_any_column_privilege(
            session_user,c.oid,'SELECT,INSERT,UPDATE,REFERENCES')
        WHEN c.relkind='S' THEN
          pg_catalog.has_sequence_privilege(session_user,c.oid,'USAGE,SELECT,UPDATE')
        ELSE false
      END
  ) THEN
    RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='HA fence relation authority drifted';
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
      NOT pg_catalog.has_function_privilege(session_user,function_oid,'EXECUTE')
  ) OR EXISTS (
    SELECT 1
    FROM pg_catalog.pg_proc AS p
    JOIN pg_catalog.pg_namespace AS n ON n.oid=p.pronamespace
    WHERE n.nspname LIKE 'w2cpay\_%' ESCAPE '\'
      AND pg_catalog.has_function_privilege(session_user,p.oid,'EXECUTE')
      AND NOT p.oid=ANY(allowed_functions)
  ) OR EXISTS (
    SELECT 1
    FROM pg_catalog.pg_proc AS p
    JOIN pg_catalog.pg_namespace AS n ON n.oid=p.pronamespace
    CROSS JOIN LATERAL pg_catalog.aclexplode(
      COALESCE(p.proacl,pg_catalog.acldefault('f',p.proowner))) AS acl
    WHERE n.nspname LIKE 'w2cpay\_%' ESCAPE '\'
      AND acl.grantee=0 AND acl.privilege_type='EXECUTE'
  ) THEN
    RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='HA fence function authority drifted';
  END IF;

  IF NOT EXISTS (
    SELECT 1
    FROM pg_catalog.pg_default_acl AS defaults
    WHERE defaults.defaclrole=owner_role.oid
      AND defaults.defaclnamespace=0
      AND defaults.defaclobjtype='f'
      AND NOT EXISTS (
        SELECT 1
        FROM pg_catalog.aclexplode(COALESCE(
          defaults.defaclacl,pg_catalog.acldefault('f',owner_role.oid))) AS acl
        WHERE acl.grantee=0 AND acl.privilege_type='EXECUTE'
      )
  ) OR EXISTS (
    SELECT 1
    FROM pg_catalog.pg_default_acl AS defaults,
      LATERAL pg_catalog.aclexplode(COALESCE(
        defaults.defaclacl,
        pg_catalog.acldefault(defaults.defaclobjtype,defaults.defaclrole))) AS acl
    WHERE defaults.defaclrole=owner_role.oid
      AND acl.grantee <> owner_role.oid
  ) THEN
    RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='HA fence default ACL drifted';
  END IF;
EXCEPTION WHEN NO_DATA_FOUND THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='HA fence ACL authority missing';
END
$fn$;

CREATE FUNCTION w2cpay_finality_anchor_exact_ledger_pg_v2.begin_fenced_key_v3(
  expected_principal text,expected_idempotency_key text,expected_mode text,
  expected_deployment_root_id text,expected_cluster_epoch bigint,
  expected_authorization_generation bigint,expected_operation text,
  expected_mutation_request_sha256 text
) RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path=pg_catalog AS $fn$
DECLARE fence w2cpay_finality_anchor_exact_ledger_pg_v2.ha_fence_state_v3%ROWTYPE;
DECLARE authority w2cpay_finality_anchor_exact_ledger_pg_v2.principal_authorizations%ROWTYPE;
BEGIN
  PERFORM w2cpay_finality_anchor_exact_ledger_pg_v2._assert_ha_fence_runtime_acl_v3();
  IF expected_mode IS DISTINCT FROM 'MUTATOR' OR
     expected_operation NOT IN ('prepare','finalize') OR
     expected_mutation_request_sha256 !~ '^[0-9a-f]{64}$' THEN
    RAISE EXCEPTION USING ERRCODE='25001',MESSAGE='fenced mutation input invalid';
  END IF;
  PERFORM w2cpay_finality_anchor_exact_ledger_pg_v2.begin_key_v2(
    expected_principal,expected_idempotency_key,expected_mode);
  SELECT * INTO STRICT fence
    FROM w2cpay_finality_anchor_exact_ledger_pg_v2.ha_fence_state_v3
    WHERE singleton FOR SHARE;
  SELECT * INTO STRICT authority
    FROM w2cpay_finality_anchor_exact_ledger_pg_v2.principal_authorizations
    WHERE principal_id=expected_principal FOR SHARE;
  IF fence.deployment_root_id IS DISTINCT FROM expected_deployment_root_id OR
     fence.cluster_epoch IS DISTINCT FROM expected_cluster_epoch OR
     fence.authorization_generation IS DISTINCT FROM expected_authorization_generation OR
     authority.authorization_generation IS DISTINCT FROM expected_authorization_generation OR
     NOT authority.active THEN
    RAISE EXCEPTION USING ERRCODE='P3001',MESSAGE='fenced mutation generation is stale';
  END IF;
  RETURN true;
EXCEPTION WHEN NO_DATA_FOUND THEN
  RAISE EXCEPTION USING ERRCODE='P3001',MESSAGE='fenced mutation authority missing';
END
$fn$;

-- Candidate control primitive. Production promotion/restore requires a
-- stronger Witness-acknowledged controller and old-primary/application fence.
CREATE FUNCTION w2cpay_finality_anchor_exact_ledger_pg_v2.advance_ha_fence_v3(
  expected_root text,expected_epoch bigint,expected_generation bigint,
  next_root text,next_epoch bigint,next_generation bigint,expected_principal text
) RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path=pg_catalog AS $fn$
DECLARE fence w2cpay_finality_anchor_exact_ledger_pg_v2.ha_fence_state_v3%ROWTYPE;
DECLARE authority w2cpay_finality_anchor_exact_ledger_pg_v2.principal_authorizations%ROWTYPE;
BEGIN
  SELECT * INTO STRICT fence
    FROM w2cpay_finality_anchor_exact_ledger_pg_v2.ha_fence_state_v3
    WHERE singleton FOR UPDATE;
  SELECT * INTO STRICT authority
    FROM w2cpay_finality_anchor_exact_ledger_pg_v2.principal_authorizations
    WHERE principal_id=expected_principal FOR UPDATE;
  IF fence.deployment_root_id IS DISTINCT FROM expected_root OR
     fence.cluster_epoch IS DISTINCT FROM expected_epoch OR
     fence.authorization_generation IS DISTINCT FROM expected_generation OR
     authority.authorization_generation IS DISTINCT FROM expected_generation OR
     next_root !~ '^[a-z0-9][a-z0-9._:-]{2,127}$' OR
     next_epoch <= expected_epoch OR next_generation <= expected_generation THEN
    RAISE EXCEPTION USING ERRCODE='P3001',MESSAGE='HA fence advance conflict';
  END IF;
  PERFORM set_config('w2cpay.ha_fence_advance_v3','on',true);
  UPDATE w2cpay_finality_anchor_exact_ledger_pg_v2.ha_fence_state_v3
    SET deployment_root_id=next_root,cluster_epoch=next_epoch,
        authorization_generation=next_generation,changed_at=clock_timestamp()
    WHERE singleton;
  UPDATE w2cpay_finality_anchor_exact_ledger_pg_v2.principal_authorizations
    SET authorization_generation=next_generation WHERE principal_id=expected_principal;
  RETURN true;
END
$fn$;

REVOKE ALL ON TABLE w2cpay_finality_anchor_exact_ledger_pg_v2.ha_fence_state_v3 FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA w2cpay_finality_anchor_exact_ledger_pg_v2 FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION
  w2cpay_finality_anchor_exact_ledger_pg_v2.begin_key_v2(text,text,text)
  FROM w2cpay_fa_exact_pg_v2_mutator;
GRANT EXECUTE ON FUNCTION
  w2cpay_finality_anchor_exact_ledger_pg_v2.begin_fenced_key_v3(
    text,text,text,text,bigint,bigint,text,text)
  TO w2cpay_fa_exact_pg_v2_mutator;

RESET ROLE;
RESET search_path;
