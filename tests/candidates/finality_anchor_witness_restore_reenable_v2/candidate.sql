\set ON_ERROR_STOP on

DO $roles$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='w2cpay_witness_restore_v2_owner') THEN
    CREATE ROLE w2cpay_witness_restore_v2_owner NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='w2cpay_witness_restore_v2_controller') THEN
    CREATE ROLE w2cpay_witness_restore_v2_controller LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
  END IF;
END
$roles$;

ALTER ROLE w2cpay_witness_restore_v2_controller SET default_transaction_read_only='on';
ALTER ROLE w2cpay_witness_restore_v2_controller SET statement_timeout='8s';
ALTER ROLE w2cpay_witness_restore_v2_controller SET lock_timeout='4s';
DO $acl$
BEGIN
  EXECUTE format('REVOKE TEMPORARY ON DATABASE %I FROM w2cpay_witness_restore_v2_controller',current_database());
END
$acl$;

DROP SCHEMA IF EXISTS w2cpay_finality_anchor_witness_restore_v2 CASCADE;
CREATE SCHEMA w2cpay_finality_anchor_witness_restore_v2 AUTHORIZATION w2cpay_witness_restore_v2_owner;
REVOKE ALL ON SCHEMA w2cpay_finality_anchor_witness_restore_v2 FROM PUBLIC;
GRANT USAGE ON SCHEMA w2cpay_finality_anchor_witness_restore_v2 TO w2cpay_witness_restore_v2_controller;

SET ROLE w2cpay_fa_witness_dispatch_pg_v2_owner;
GRANT USAGE ON SCHEMA w2cpay_finality_anchor_witness_dispatch_pg_v2 TO w2cpay_witness_restore_v2_owner;
GRANT SELECT(principal_id,active),UPDATE(active) ON w2cpay_finality_anchor_witness_dispatch_pg_v2.dispatch_runtime_bindings TO w2cpay_witness_restore_v2_owner;
CREATE OR REPLACE FUNCTION w2cpay_finality_anchor_witness_dispatch_pg_v2._set_restore_binding_active_v2(p_principal text,p_active boolean)
RETURNS void LANGUAGE sql SECURITY DEFINER
SET search_path=pg_catalog,w2cpay_finality_anchor_witness_dispatch_pg_v2 AS $fn$
  UPDATE w2cpay_finality_anchor_witness_dispatch_pg_v2.dispatch_runtime_bindings SET active=p_active WHERE principal_id=p_principal
$fn$;
REVOKE ALL ON FUNCTION w2cpay_finality_anchor_witness_dispatch_pg_v2._set_restore_binding_active_v2(text,boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION w2cpay_finality_anchor_witness_dispatch_pg_v2._set_restore_binding_active_v2(text,boolean) TO w2cpay_witness_restore_v2_owner;
RESET ROLE;

SET ROLE w2cpay_fa_witness_dispatch_fence_pg_v2_owner;
GRANT USAGE ON SCHEMA w2cpay_finality_anchor_witness_dispatch_fence_pg_v2 TO w2cpay_witness_restore_v2_owner;
GRANT SELECT(principal_id,active),UPDATE(active) ON w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.fence_runtime_bindings TO w2cpay_witness_restore_v2_owner;
CREATE OR REPLACE FUNCTION w2cpay_finality_anchor_witness_dispatch_fence_pg_v2._set_restore_binding_active_v2(p_principal text,p_active boolean)
RETURNS void LANGUAGE sql SECURITY DEFINER
SET search_path=pg_catalog,w2cpay_finality_anchor_witness_dispatch_fence_pg_v2 AS $fn$
  UPDATE w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.fence_runtime_bindings SET active=p_active WHERE principal_id=p_principal
$fn$;
REVOKE ALL ON FUNCTION w2cpay_finality_anchor_witness_dispatch_fence_pg_v2._set_restore_binding_active_v2(text,boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION w2cpay_finality_anchor_witness_dispatch_fence_pg_v2._set_restore_binding_active_v2(text,boolean) TO w2cpay_witness_restore_v2_owner;
CREATE OR REPLACE FUNCTION w2cpay_finality_anchor_witness_dispatch_fence_pg_v2._has_armed_restore_fence_v2(p_principal text)
RETURNS boolean LANGUAGE sql SECURITY DEFINER STABLE
SET search_path=pg_catalog,w2cpay_finality_anchor_witness_dispatch_fence_pg_v2 AS $fn$
  SELECT EXISTS(SELECT 1 FROM w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.dispatch_fences WHERE principal_id=p_principal AND phase='ARMED')
$fn$;
REVOKE ALL ON FUNCTION w2cpay_finality_anchor_witness_dispatch_fence_pg_v2._has_armed_restore_fence_v2(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION w2cpay_finality_anchor_witness_dispatch_fence_pg_v2._has_armed_restore_fence_v2(text) TO w2cpay_witness_restore_v2_owner;
RESET ROLE;

SET ROLE w2cpay_fa_witness_intent_pg_v2_owner;
GRANT USAGE ON SCHEMA w2cpay_finality_anchor_witness_intent_pg_v2 TO w2cpay_witness_restore_v2_owner;
GRANT SELECT(principal_id,principal_authorization_generation,current_policy_revision,current_witness_policy_sha256,endpoint_manifest_sha256,active)
  ON w2cpay_finality_anchor_witness_intent_pg_v2.policy_roots TO w2cpay_witness_restore_v2_owner;
GRANT UPDATE(principal_id) ON w2cpay_finality_anchor_witness_intent_pg_v2.policy_roots TO w2cpay_witness_restore_v2_owner;
RESET ROLE;

SET ROLE w2cpay_fa_witness_workflow_authority_pg_v2_owner;
GRANT USAGE ON SCHEMA w2cpay_finality_anchor_witness_workflow_authority_pg_v2 TO w2cpay_witness_restore_v2_owner;
GRANT SELECT(business_root_id,active),UPDATE(active) ON w2cpay_finality_anchor_witness_workflow_authority_pg_v2.runtime_bindings TO w2cpay_witness_restore_v2_owner;
CREATE OR REPLACE FUNCTION w2cpay_finality_anchor_witness_workflow_authority_pg_v2._set_restore_binding_active_v2(p_business_root text,p_active boolean)
RETURNS void LANGUAGE sql SECURITY DEFINER
SET search_path=pg_catalog,w2cpay_finality_anchor_witness_workflow_authority_pg_v2 AS $fn$
  UPDATE w2cpay_finality_anchor_witness_workflow_authority_pg_v2.runtime_bindings SET active=p_active WHERE business_root_id=p_business_root
$fn$;
REVOKE ALL ON FUNCTION w2cpay_finality_anchor_witness_workflow_authority_pg_v2._set_restore_binding_active_v2(text,boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION w2cpay_finality_anchor_witness_workflow_authority_pg_v2._set_restore_binding_active_v2(text,boolean) TO w2cpay_witness_restore_v2_owner;
RESET ROLE;

SET ROLE w2cpay_witness_restore_v2_owner;
SET search_path=w2cpay_finality_anchor_witness_restore_v2,pg_catalog;
ALTER DEFAULT PRIVILEGES REVOKE ALL ON TABLES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES REVOKE ALL ON SEQUENCES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;

CREATE TABLE restore_runtime_bindings (
  database_role name PRIMARY KEY,
  deployment_root_id text NOT NULL CHECK (deployment_root_id ~ '^[a-z0-9][a-z0-9._:-]{2,127}$'),
  principal_id text NOT NULL CHECK (principal_id ~ '^[a-z0-9][a-z0-9._:-]{2,127}$'),
  active boolean NOT NULL DEFAULT true,
  UNIQUE (deployment_root_id,principal_id)
);

CREATE TABLE restore_roots (
  deployment_root_id text NOT NULL,
  principal_id text NOT NULL,
  external_incarnation bigint NOT NULL CHECK (external_incarnation>0),
  phase text NOT NULL CHECK (phase IN ('DISABLED','RECONCILING','RECONCILED','ENABLED')),
  backup_identity_sha256 text NOT NULL CHECK (backup_identity_sha256 ~ '^[0-9a-f]{64}$'),
  database_cluster_identity_sha256 text NOT NULL CHECK (database_cluster_identity_sha256 ~ '^[0-9a-f]{64}$'),
  reconciliation_manifest_sha256 text CHECK (reconciliation_manifest_sha256 ~ '^[0-9a-f]{64}$'),
  reconciliation_manifest_raw bytea,
  evidence_valid_through_unix_micros bigint,
  disabled_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  reconciled_at timestamptz,
  enabled_at timestamptz,
  PRIMARY KEY (deployment_root_id,principal_id),
  CHECK ((phase IN ('DISABLED','RECONCILING') AND reconciliation_manifest_sha256 IS NULL AND reconciliation_manifest_raw IS NULL AND reconciled_at IS NULL AND enabled_at IS NULL) OR
         (phase='RECONCILED' AND reconciliation_manifest_sha256 IS NOT NULL AND reconciliation_manifest_raw IS NOT NULL AND reconciled_at IS NOT NULL AND enabled_at IS NULL) OR
         (phase='ENABLED' AND reconciliation_manifest_sha256 IS NOT NULL AND reconciliation_manifest_raw IS NOT NULL AND reconciled_at IS NOT NULL AND enabled_at IS NOT NULL)),
  CHECK (reconciliation_manifest_raw IS NULL OR reconciliation_manifest_sha256=encode(sha256(reconciliation_manifest_raw),'hex'))
);

CREATE TABLE restore_workflow_bindings (
  deployment_root_id text NOT NULL,
  principal_id text NOT NULL,
  business_root_id text NOT NULL UNIQUE CHECK (business_root_id ~ '^[a-z0-9][a-z0-9._:-]{2,127}$'),
  PRIMARY KEY (deployment_root_id,principal_id)
);

CREATE FUNCTION _assert_controller_v2(p_deployment text,p_principal text,p_lock_binding boolean DEFAULT true)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER
SET search_path=pg_catalog,w2cpay_finality_anchor_witness_restore_v2 AS $fn$
DECLARE b restore_runtime_bindings%ROWTYPE;
DECLARE controller_ok boolean;
DECLARE owner_ok boolean;
BEGIN
  IF p_lock_binding THEN
    SELECT * INTO STRICT b FROM restore_runtime_bindings WHERE database_role=session_user FOR SHARE;
  ELSE
    SELECT * INTO STRICT b FROM restore_runtime_bindings WHERE database_role=session_user;
  END IF;
  IF NOT b.active OR b.deployment_root_id<>p_deployment OR b.principal_id<>p_principal THEN
    RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='restore controller binding mismatch';
  END IF;
  SELECT rolcanlogin AND NOT rolsuper AND NOT rolcreaterole AND NOT rolcreatedb AND
         NOT rolreplication AND NOT rolbypassrls
    INTO controller_ok FROM pg_roles WHERE rolname=session_user;
  SELECT NOT rolcanlogin AND NOT rolsuper AND NOT rolcreaterole AND NOT rolcreatedb AND
         NOT rolreplication AND NOT rolbypassrls
    INTO owner_ok FROM pg_roles WHERE rolname='w2cpay_witness_restore_v2_owner';
  IF controller_ok IS DISTINCT FROM true OR owner_ok IS DISTINCT FROM true OR
     has_database_privilege(session_user,current_database(),'TEMP') OR
     (session_user='w2cpay_witness_restore_v2_controller' AND EXISTS (
       SELECT 1 FROM pg_class c
       JOIN pg_namespace n ON n.oid=c.relnamespace
       WHERE n.nspname LIKE 'w2cpay\_%' ESCAPE '\' AND
             (has_table_privilege(session_user,c.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER') OR
              has_any_column_privilege(session_user,c.oid,'SELECT,INSERT,UPDATE,REFERENCES'))
     )) OR
     (session_user='w2cpay_witness_restore_v2_controller' AND EXISTS (
       SELECT 1 FROM pg_namespace n
       WHERE n.nspname LIKE 'w2cpay\_%' ESCAPE '\' AND
             n.nspname<>'w2cpay_finality_anchor_witness_restore_v2' AND
             has_schema_privilege(session_user,n.oid,'USAGE')
     )) OR
     (session_user='w2cpay_witness_restore_v2_controller' AND EXISTS (
       SELECT 1 FROM pg_proc p
       JOIN pg_namespace n ON n.oid=p.pronamespace
       WHERE n.nspname='w2cpay_finality_anchor_witness_restore_v2' AND
             p.oid NOT IN (
               'w2cpay_finality_anchor_witness_restore_v2.disable_restored_runtime_v2(text,text,bigint,text,text)'::regprocedure,
               'w2cpay_finality_anchor_witness_restore_v2.record_reconciliation_v2(text,text,bigint,bytea)'::regprocedure,
               'w2cpay_finality_anchor_witness_restore_v2.enable_reconciled_runtime_v2(text,text,bigint,text)'::regprocedure,
               'w2cpay_finality_anchor_witness_restore_v2.resolve_disabled_runtime_v2(text,text,bigint,text,text)'::regprocedure
             ) AND has_function_privilege(session_user,p.oid,'EXECUTE')
     )) OR
     EXISTS (
       SELECT 1 FROM pg_auth_members m
       JOIN pg_roles granted ON granted.oid=m.roleid
       JOIN pg_roles member_role ON member_role.oid=m.member
       WHERE granted.rolname IN (session_user,'w2cpay_witness_restore_v2_owner') OR
             member_role.rolname IN (session_user,'w2cpay_witness_restore_v2_owner')
     ) THEN
    RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='restore controller or owner ACL drift';
  END IF;
END
$fn$;

CREATE FUNCTION resolve_disabled_runtime_v2(p_deployment text,p_principal text,p_incarnation bigint,p_backup_sha text,p_cluster_sha text)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER
SET search_path=pg_catalog,w2cpay_finality_anchor_witness_restore_v2 AS $fn$
DECLARE r restore_roots%ROWTYPE; workflow_root text;
DECLARE dispatch_active boolean; fence_active boolean; workflow_active boolean;
BEGIN
  PERFORM _assert_controller_v2(p_deployment,p_principal,false);
  SELECT * INTO r FROM restore_roots WHERE deployment_root_id=p_deployment AND principal_id=p_principal;
  IF NOT FOUND THEN RETURN 'MISSING'; END IF;
  SELECT active INTO STRICT dispatch_active FROM w2cpay_finality_anchor_witness_dispatch_pg_v2.dispatch_runtime_bindings WHERE principal_id=p_principal;
  SELECT active INTO STRICT fence_active FROM w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.fence_runtime_bindings WHERE principal_id=p_principal;
  SELECT business_root_id INTO STRICT workflow_root FROM restore_workflow_bindings WHERE deployment_root_id=p_deployment AND principal_id=p_principal;
  SELECT active INTO STRICT workflow_active FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2.runtime_bindings WHERE business_root_id=workflow_root;
  IF r.external_incarnation=p_incarnation AND r.phase='DISABLED' AND r.backup_identity_sha256=p_backup_sha AND r.database_cluster_identity_sha256=p_cluster_sha AND NOT dispatch_active AND NOT fence_active AND NOT workflow_active THEN RETURN 'EXACT_DISABLED'; END IF;
  RETURN 'CONFLICT';
END
$fn$;

CREATE FUNCTION disable_restored_runtime_v2(p_deployment text,p_principal text,p_incarnation bigint,p_backup_sha text,p_cluster_sha text)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER
SET search_path=pg_catalog,w2cpay_finality_anchor_witness_restore_v2 AS $fn$
DECLARE prior restore_roots%ROWTYPE;
DECLARE workflow_root text;
BEGIN
  PERFORM _assert_controller_v2(p_deployment,p_principal);
  IF p_incarnation<1 OR p_backup_sha !~ '^[0-9a-f]{64}$' OR p_cluster_sha !~ '^[0-9a-f]{64}$' THEN
    RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid restore disable comparator';
  END IF;
  SELECT * INTO prior FROM restore_roots WHERE deployment_root_id=p_deployment AND principal_id=p_principal FOR UPDATE;
  IF FOUND AND p_incarnation<=prior.external_incarnation THEN
    RAISE EXCEPTION USING ERRCODE='P2201',MESSAGE='restore incarnation did not advance';
  END IF;
  INSERT INTO restore_roots(deployment_root_id,principal_id,external_incarnation,phase,backup_identity_sha256,database_cluster_identity_sha256)
  VALUES(p_deployment,p_principal,p_incarnation,'DISABLED',p_backup_sha,p_cluster_sha)
  ON CONFLICT(deployment_root_id,principal_id) DO UPDATE SET external_incarnation=excluded.external_incarnation,phase='DISABLED',backup_identity_sha256=excluded.backup_identity_sha256,database_cluster_identity_sha256=excluded.database_cluster_identity_sha256,reconciliation_manifest_sha256=NULL,reconciliation_manifest_raw=NULL,evidence_valid_through_unix_micros=NULL,disabled_at=clock_timestamp(),reconciled_at=NULL,enabled_at=NULL;
  UPDATE w2cpay_finality_anchor_witness_dispatch_pg_v2.dispatch_runtime_bindings SET active=false WHERE principal_id=p_principal;
  UPDATE w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.fence_runtime_bindings SET active=false WHERE principal_id=p_principal;
  SELECT business_root_id INTO STRICT workflow_root FROM restore_workflow_bindings WHERE deployment_root_id=p_deployment AND principal_id=p_principal FOR SHARE;
  UPDATE w2cpay_finality_anchor_witness_workflow_authority_pg_v2.runtime_bindings SET active=false WHERE business_root_id=workflow_root;
END
$fn$;

CREATE FUNCTION record_reconciliation_v2(p_deployment text,p_principal text,p_incarnation bigint,p_manifest_raw bytea)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER
SET search_path=pg_catalog,w2cpay_finality_anchor_witness_restore_v2 AS $fn$
DECLARE r restore_roots%ROWTYPE; j jsonb; digest text; valid_through bigint;
DECLARE policy_generation bigint; DECLARE policy_revision bigint; DECLARE policy_sha text; DECLARE manifest_sha text; DECLARE policy_active boolean;
BEGIN
  PERFORM _assert_controller_v2(p_deployment,p_principal);
  SELECT * INTO STRICT r FROM restore_roots WHERE deployment_root_id=p_deployment AND principal_id=p_principal FOR UPDATE;
  IF r.phase<>'DISABLED' OR r.external_incarnation<>p_incarnation THEN RAISE EXCEPTION USING ERRCODE='P2201',MESSAGE='restore root is not exact disabled incarnation'; END IF;
  IF w2cpay_finality_anchor_witness_dispatch_fence_pg_v2._has_armed_restore_fence_v2(p_principal) THEN RAISE EXCEPTION USING ERRCODE='P2103',MESSAGE='armed fence requires reconciliation'; END IF;
  IF octet_length(p_manifest_raw) NOT BETWEEN 2 AND 65536 THEN RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='manifest size invalid'; END IF;
  BEGIN j:=convert_from(p_manifest_raw,'UTF8')::jsonb; EXCEPTION WHEN OTHERS THEN RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='manifest JSON invalid'; END;
  IF j->>'schema'<>'w2cpay.finality-anchor-witness-restore-reconciliation.v2' OR j->>'deployment_root_id'<>p_deployment OR j->>'principal_id'<>p_principal OR (j->>'external_incarnation')::bigint<>p_incarnation OR j->>'backup_identity_sha256'<>r.backup_identity_sha256 OR j->>'database_cluster_identity_sha256'<>r.database_cluster_identity_sha256 THEN RAISE EXCEPTION USING ERRCODE='P2201',MESSAGE='manifest identity mismatch'; END IF;
  SELECT principal_authorization_generation,current_policy_revision,current_witness_policy_sha256,endpoint_manifest_sha256,active
  INTO STRICT policy_generation,policy_revision,policy_sha,manifest_sha,policy_active
  FROM w2cpay_finality_anchor_witness_intent_pg_v2.policy_roots WHERE principal_id=p_principal FOR SHARE;
  IF NOT policy_active OR (j->>'witness_authorization_generation')::bigint<>policy_generation OR
     (j->>'witness_policy_revision')::bigint<>policy_revision OR
     j->>'witness_policy_sha256'<>policy_sha OR j->>'endpoint_manifest_sha256'<>manifest_sha THEN
    RAISE EXCEPTION USING ERRCODE='P2201',MESSAGE='manifest policy high-water mismatch';
  END IF;
  valid_through:=(j->>'evidence_valid_through_unix_micros')::bigint;
  digest:=encode(sha256(p_manifest_raw),'hex');
  UPDATE restore_roots SET phase='RECONCILED',reconciliation_manifest_sha256=digest,reconciliation_manifest_raw=p_manifest_raw,evidence_valid_through_unix_micros=valid_through,reconciled_at=clock_timestamp() WHERE deployment_root_id=p_deployment AND principal_id=p_principal;
  RETURN digest;
END
$fn$;

CREATE FUNCTION enable_reconciled_runtime_v2(p_deployment text,p_principal text,p_incarnation bigint,p_manifest_sha text)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER
SET search_path=pg_catalog,w2cpay_finality_anchor_witness_restore_v2 AS $fn$
DECLARE r restore_roots%ROWTYPE; now_micros bigint; workflow_root text;
BEGIN
  PERFORM _assert_controller_v2(p_deployment,p_principal);
  SELECT * INTO STRICT r FROM restore_roots WHERE deployment_root_id=p_deployment AND principal_id=p_principal FOR UPDATE;
  now_micros:=floor(extract(epoch FROM clock_timestamp())*1000000)::bigint;
  IF r.phase<>'RECONCILED' OR r.external_incarnation<>p_incarnation OR r.reconciliation_manifest_sha256<>p_manifest_sha OR now_micros>=r.evidence_valid_through_unix_micros THEN RAISE EXCEPTION USING ERRCODE='P2201',MESSAGE='reconciled restore authority is not current'; END IF;
  UPDATE restore_roots SET phase='ENABLED',enabled_at=clock_timestamp() WHERE deployment_root_id=p_deployment AND principal_id=p_principal;
  UPDATE w2cpay_finality_anchor_witness_dispatch_pg_v2.dispatch_runtime_bindings SET active=true WHERE principal_id=p_principal;
  UPDATE w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.fence_runtime_bindings SET active=true WHERE principal_id=p_principal;
  SELECT business_root_id INTO STRICT workflow_root FROM restore_workflow_bindings WHERE deployment_root_id=p_deployment AND principal_id=p_principal FOR SHARE;
  UPDATE w2cpay_finality_anchor_witness_workflow_authority_pg_v2.runtime_bindings SET active=true WHERE business_root_id=workflow_root;
END
$fn$;

CREATE FUNCTION assert_enabled_incarnation_v2(p_deployment text,p_principal text,p_incarnation bigint,p_manifest_sha text)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER
SET search_path=pg_catalog,w2cpay_finality_anchor_witness_restore_v2 AS $fn$
DECLARE r restore_roots%ROWTYPE;
BEGIN
  SELECT * INTO STRICT r FROM restore_roots WHERE deployment_root_id=p_deployment AND principal_id=p_principal FOR SHARE;
  IF r.phase<>'ENABLED' OR r.external_incarnation<>p_incarnation OR r.reconciliation_manifest_sha256<>p_manifest_sha THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='restore incarnation is not enabled'; END IF;
END
$fn$;

CREATE FUNCTION assert_enabled_current_v2(p_principal text)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER
SET search_path=pg_catalog,w2cpay_finality_anchor_witness_restore_v2 AS $fn$
DECLARE r restore_roots%ROWTYPE; now_micros bigint;
BEGIN
  SELECT * INTO STRICT r FROM restore_roots WHERE principal_id=p_principal FOR SHARE;
  now_micros:=floor(extract(epoch FROM clock_timestamp())*1000000)::bigint;
  IF r.phase<>'ENABLED' OR r.evidence_valid_through_unix_micros IS NULL OR now_micros>=r.evidence_valid_through_unix_micros THEN
    RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='current restore incarnation is not enabled';
  END IF;
END
$fn$;

CREATE FUNCTION is_enabled_current_v2(p_principal text)
RETURNS boolean LANGUAGE sql SECURITY DEFINER VOLATILE
SET search_path=pg_catalog,w2cpay_finality_anchor_witness_restore_v2 AS $fn$
  SELECT EXISTS(
    SELECT 1 FROM restore_roots r
    WHERE r.principal_id=p_principal AND r.phase='ENABLED' AND
      r.evidence_valid_through_unix_micros>
        floor(extract(epoch FROM clock_timestamp())*1000000)::bigint
  )
$fn$;

CREATE FUNCTION is_workflow_enabled_current_v2(p_business_root text)
RETURNS boolean LANGUAGE sql SECURITY DEFINER VOLATILE
SET search_path=pg_catalog,w2cpay_finality_anchor_witness_restore_v2 AS $fn$
  SELECT EXISTS(
    SELECT 1
    FROM restore_workflow_bindings b
    JOIN restore_roots r USING (deployment_root_id,principal_id)
    WHERE b.business_root_id=p_business_root AND r.phase='ENABLED' AND
      r.evidence_valid_through_unix_micros>
        floor(extract(epoch FROM clock_timestamp())*1000000)::bigint
  )
$fn$;

REVOKE ALL ON ALL TABLES IN SCHEMA w2cpay_finality_anchor_witness_restore_v2 FROM PUBLIC,w2cpay_witness_restore_v2_controller;
REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA w2cpay_finality_anchor_witness_restore_v2 FROM PUBLIC;
GRANT EXECUTE ON FUNCTION disable_restored_runtime_v2(text,text,bigint,text,text),record_reconciliation_v2(text,text,bigint,bytea),enable_reconciled_runtime_v2(text,text,bigint,text),resolve_disabled_runtime_v2(text,text,bigint,text,text) TO w2cpay_witness_restore_v2_controller;
GRANT EXECUTE ON FUNCTION assert_enabled_current_v2(text),is_enabled_current_v2(text) TO w2cpay_fa_witness_dispatch_pg_v2_owner,w2cpay_fa_witness_dispatch_fence_pg_v2_owner;
GRANT USAGE ON SCHEMA w2cpay_finality_anchor_witness_restore_v2 TO w2cpay_fa_witness_intent_pg_v2_owner;
GRANT EXECUTE ON FUNCTION is_enabled_current_v2(text) TO w2cpay_fa_witness_intent_pg_v2_owner;
GRANT USAGE ON SCHEMA w2cpay_finality_anchor_witness_restore_v2 TO w2cpay_fa_witness_workflow_authority_pg_v2_owner;
GRANT EXECUTE ON FUNCTION is_workflow_enabled_current_v2(text) TO w2cpay_fa_witness_workflow_authority_pg_v2_owner;
RESET ROLE;

GRANT USAGE ON SCHEMA w2cpay_finality_anchor_witness_restore_v2 TO w2cpay_fa_witness_dispatch_pg_v2_owner,w2cpay_fa_witness_dispatch_fence_pg_v2_owner;

SET ROLE w2cpay_fa_witness_dispatch_pg_v2_owner;
CREATE OR REPLACE FUNCTION w2cpay_finality_anchor_witness_dispatch_pg_v2._restore_activation_guard_v2()
RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
SET search_path=pg_catalog AS $fn$
BEGIN
  IF NEW.active THEN PERFORM w2cpay_finality_anchor_witness_restore_v2.assert_enabled_current_v2(NEW.principal_id); END IF;
  RETURN NEW;
END
$fn$;
REVOKE EXECUTE ON FUNCTION w2cpay_finality_anchor_witness_dispatch_pg_v2._restore_activation_guard_v2() FROM PUBLIC;
DROP TRIGGER IF EXISTS restore_activation_guard_v2 ON w2cpay_finality_anchor_witness_dispatch_pg_v2.dispatch_runtime_bindings;
CREATE TRIGGER restore_activation_guard_v2 BEFORE INSERT OR UPDATE OF active ON w2cpay_finality_anchor_witness_dispatch_pg_v2.dispatch_runtime_bindings FOR EACH ROW EXECUTE FUNCTION w2cpay_finality_anchor_witness_dispatch_pg_v2._restore_activation_guard_v2();
ALTER TABLE w2cpay_finality_anchor_witness_dispatch_pg_v2.dispatch_runtime_bindings ENABLE ROW LEVEL SECURITY;
ALTER TABLE w2cpay_finality_anchor_witness_dispatch_pg_v2.dispatch_runtime_bindings FORCE ROW LEVEL SECURITY;
CREATE POLICY restore_binding_select_v2 ON w2cpay_finality_anchor_witness_dispatch_pg_v2.dispatch_runtime_bindings FOR SELECT USING (NOT active OR w2cpay_finality_anchor_witness_restore_v2.is_enabled_current_v2(principal_id));
CREATE POLICY restore_binding_insert_v2 ON w2cpay_finality_anchor_witness_dispatch_pg_v2.dispatch_runtime_bindings FOR INSERT WITH CHECK (NOT active OR w2cpay_finality_anchor_witness_restore_v2.is_enabled_current_v2(principal_id));
CREATE POLICY restore_binding_update_v2 ON w2cpay_finality_anchor_witness_dispatch_pg_v2.dispatch_runtime_bindings FOR UPDATE USING (true) WITH CHECK (NOT active OR w2cpay_finality_anchor_witness_restore_v2.is_enabled_current_v2(principal_id));
CREATE POLICY restore_owner_control_v2 ON w2cpay_finality_anchor_witness_dispatch_pg_v2.dispatch_runtime_bindings FOR ALL TO w2cpay_witness_restore_v2_owner USING (true) WITH CHECK (true);
RESET ROLE;

SET ROLE w2cpay_fa_witness_workflow_authority_pg_v2_owner;
CREATE OR REPLACE FUNCTION w2cpay_finality_anchor_witness_workflow_authority_pg_v2._restore_activation_guard_v2()
RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
SET search_path=pg_catalog AS $fn$
BEGIN
  IF NEW.active AND NOT w2cpay_finality_anchor_witness_restore_v2.is_workflow_enabled_current_v2(NEW.business_root_id) THEN
    RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='workflow restore incarnation is not enabled';
  END IF;
  RETURN NEW;
END
$fn$;
REVOKE EXECUTE ON FUNCTION w2cpay_finality_anchor_witness_workflow_authority_pg_v2._restore_activation_guard_v2() FROM PUBLIC;
DROP TRIGGER IF EXISTS restore_activation_guard_v2 ON w2cpay_finality_anchor_witness_workflow_authority_pg_v2.runtime_bindings;
CREATE TRIGGER restore_activation_guard_v2 BEFORE INSERT OR UPDATE OF active ON w2cpay_finality_anchor_witness_workflow_authority_pg_v2.runtime_bindings FOR EACH ROW EXECUTE FUNCTION w2cpay_finality_anchor_witness_workflow_authority_pg_v2._restore_activation_guard_v2();
ALTER TABLE w2cpay_finality_anchor_witness_workflow_authority_pg_v2.runtime_bindings ENABLE ROW LEVEL SECURITY;
ALTER TABLE w2cpay_finality_anchor_witness_workflow_authority_pg_v2.runtime_bindings FORCE ROW LEVEL SECURITY;
CREATE POLICY restore_binding_select_v2 ON w2cpay_finality_anchor_witness_workflow_authority_pg_v2.runtime_bindings FOR SELECT USING (NOT active OR w2cpay_finality_anchor_witness_restore_v2.is_workflow_enabled_current_v2(business_root_id));
CREATE POLICY restore_binding_insert_v2 ON w2cpay_finality_anchor_witness_workflow_authority_pg_v2.runtime_bindings FOR INSERT WITH CHECK (NOT active OR w2cpay_finality_anchor_witness_restore_v2.is_workflow_enabled_current_v2(business_root_id));
CREATE POLICY restore_binding_update_v2 ON w2cpay_finality_anchor_witness_workflow_authority_pg_v2.runtime_bindings FOR UPDATE USING (true) WITH CHECK (NOT active OR w2cpay_finality_anchor_witness_restore_v2.is_workflow_enabled_current_v2(business_root_id));
CREATE POLICY restore_owner_control_v2 ON w2cpay_finality_anchor_witness_workflow_authority_pg_v2.runtime_bindings FOR ALL TO w2cpay_witness_restore_v2_owner USING (true) WITH CHECK (true);
RESET ROLE;

SET ROLE w2cpay_fa_witness_dispatch_fence_pg_v2_owner;
CREATE OR REPLACE FUNCTION w2cpay_finality_anchor_witness_dispatch_fence_pg_v2._restore_activation_guard_v2()
RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
SET search_path=pg_catalog AS $fn$
BEGIN
  IF NEW.active THEN PERFORM w2cpay_finality_anchor_witness_restore_v2.assert_enabled_current_v2(NEW.principal_id); END IF;
  RETURN NEW;
END
$fn$;
REVOKE EXECUTE ON FUNCTION w2cpay_finality_anchor_witness_dispatch_fence_pg_v2._restore_activation_guard_v2() FROM PUBLIC;
DROP TRIGGER IF EXISTS restore_activation_guard_v2 ON w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.fence_runtime_bindings;
CREATE TRIGGER restore_activation_guard_v2 BEFORE INSERT OR UPDATE OF active ON w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.fence_runtime_bindings FOR EACH ROW EXECUTE FUNCTION w2cpay_finality_anchor_witness_dispatch_fence_pg_v2._restore_activation_guard_v2();
ALTER TABLE w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.fence_runtime_bindings ENABLE ROW LEVEL SECURITY;
ALTER TABLE w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.fence_runtime_bindings FORCE ROW LEVEL SECURITY;
CREATE POLICY restore_binding_select_v2 ON w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.fence_runtime_bindings FOR SELECT USING (NOT active OR w2cpay_finality_anchor_witness_restore_v2.is_enabled_current_v2(principal_id));
CREATE POLICY restore_binding_insert_v2 ON w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.fence_runtime_bindings FOR INSERT WITH CHECK (NOT active OR w2cpay_finality_anchor_witness_restore_v2.is_enabled_current_v2(principal_id));
CREATE POLICY restore_binding_update_v2 ON w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.fence_runtime_bindings FOR UPDATE USING (true) WITH CHECK (NOT active OR w2cpay_finality_anchor_witness_restore_v2.is_enabled_current_v2(principal_id));
CREATE POLICY restore_owner_control_v2 ON w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.fence_runtime_bindings FOR ALL TO w2cpay_witness_restore_v2_owner USING (true) WITH CHECK (true);
RESET ROLE;

SET ROLE w2cpay_fa_witness_intent_pg_v2_owner;
ALTER TABLE w2cpay_finality_anchor_witness_intent_pg_v2.policy_roots ENABLE ROW LEVEL SECURITY;
ALTER TABLE w2cpay_finality_anchor_witness_intent_pg_v2.policy_roots FORCE ROW LEVEL SECURITY;
CREATE POLICY restore_policy_select_v2 ON w2cpay_finality_anchor_witness_intent_pg_v2.policy_roots FOR SELECT USING (w2cpay_finality_anchor_witness_restore_v2.is_enabled_current_v2(principal_id));
CREATE POLICY restore_policy_update_v2 ON w2cpay_finality_anchor_witness_intent_pg_v2.policy_roots FOR UPDATE USING (w2cpay_finality_anchor_witness_restore_v2.is_enabled_current_v2(principal_id)) WITH CHECK (w2cpay_finality_anchor_witness_restore_v2.is_enabled_current_v2(principal_id));
CREATE POLICY restore_owner_policy_read_v2 ON w2cpay_finality_anchor_witness_intent_pg_v2.policy_roots FOR SELECT TO w2cpay_witness_restore_v2_owner USING (true);
CREATE POLICY restore_owner_policy_lock_v2 ON w2cpay_finality_anchor_witness_intent_pg_v2.policy_roots FOR UPDATE TO w2cpay_witness_restore_v2_owner USING (true) WITH CHECK (false);
RESET ROLE;

INSERT INTO w2cpay_finality_anchor_witness_restore_v2.restore_runtime_bindings(database_role,deployment_root_id,principal_id)
VALUES('w2cpay_witness_restore_v2_controller','deployment.candidate','principal.candidate');
INSERT INTO w2cpay_finality_anchor_witness_restore_v2.restore_workflow_bindings(deployment_root_id,principal_id,business_root_id)
VALUES('deployment.candidate','principal.candidate','root.finality.primary');
