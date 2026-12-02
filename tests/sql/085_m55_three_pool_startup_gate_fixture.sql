\set ON_ERROR_STOP on
-- MODEL ONLY. Creates exact candidate role names only in a dedicated disposable
-- PG16 cluster/database. LOGIN passwords remain NULL; the external test harness
-- must generate ephemeral credentials and ALTER the three LOGINs after install.
DO $guard$ BEGIN
 IF pg_catalog.current_setting('server_version_num')::integer NOT BETWEEN 160000 AND 169999 THEN RAISE EXCEPTION 'PG16 required';END IF;
 IF pg_catalog.current_database()<>'w2cpay_m55_three_pool_startup_fixture' THEN RAISE EXCEPTION 'wrong disposable DB';END IF;
 IF pg_catalog.current_setting('w2cpay.fixture_mode',true) IS DISTINCT FROM 'three_pool_startup' THEN RAISE EXCEPTION 'fixture GUC missing';END IF;
 IF pg_catalog.pg_is_in_recovery() THEN RAISE EXCEPTION 'primary fixture required';END IF;
END $guard$;

BEGIN;
DO $absence$ DECLARE role_name text;BEGIN
 IF pg_catalog.to_regnamespace('infra') IS NOT NULL OR pg_catalog.to_regnamespace('payments') IS NOT NULL THEN RAISE EXCEPTION 'fixture schemas already exist';END IF;
 FOREACH role_name IN ARRAY ARRAY['w2cpay_m55_dispatcher_login','w2cpay_m55_reconciler_login','w2cpay_m55_primary_promoter_login',
  'w2cpay_m55_request_dispatcher','w2cpay_m55_reconciler','w2cpay_m55_primary_promoter','w2cpay_table_owner','w2cpay_state_owner'] LOOP
  IF EXISTS(SELECT 1 FROM pg_catalog.pg_roles r WHERE r.rolname=role_name) THEN RAISE EXCEPTION 'candidate role already exists: %',role_name;END IF;
 END LOOP;
END $absence$;

CREATE ROLE w2cpay_table_owner NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE w2cpay_state_owner NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE w2cpay_m55_request_dispatcher NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE w2cpay_m55_reconciler NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE w2cpay_m55_primary_promoter NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE w2cpay_m55_dispatcher_login LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS CONNECTION LIMIT 5 PASSWORD NULL;
CREATE ROLE w2cpay_m55_reconciler_login LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS CONNECTION LIMIT 5 PASSWORD NULL;
CREATE ROLE w2cpay_m55_primary_promoter_login LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS CONNECTION LIMIT 2 PASSWORD NULL;
ALTER ROLE w2cpay_table_owner SET search_path=pg_catalog;
ALTER ROLE w2cpay_state_owner SET search_path=pg_catalog;
ALTER ROLE w2cpay_m55_request_dispatcher SET search_path=pg_catalog;
ALTER ROLE w2cpay_m55_reconciler SET search_path=pg_catalog;
ALTER ROLE w2cpay_m55_primary_promoter SET search_path=pg_catalog;
ALTER ROLE w2cpay_m55_dispatcher_login SET search_path=pg_catalog;
ALTER ROLE w2cpay_m55_reconciler_login SET search_path=pg_catalog;
ALTER ROLE w2cpay_m55_primary_promoter_login SET search_path=pg_catalog;
GRANT w2cpay_m55_request_dispatcher TO w2cpay_m55_dispatcher_login WITH ADMIN FALSE,INHERIT TRUE,SET FALSE;
GRANT w2cpay_m55_reconciler TO w2cpay_m55_reconciler_login WITH ADMIN FALSE,INHERIT TRUE,SET FALSE;
GRANT w2cpay_m55_primary_promoter TO w2cpay_m55_primary_promoter_login WITH ADMIN FALSE,INHERIT TRUE,SET FALSE;

CREATE SCHEMA infra AUTHORIZATION w2cpay_table_owner;
CREATE SCHEMA payments AUTHORIZATION w2cpay_table_owner;
REVOKE ALL ON SCHEMA infra,payments FROM PUBLIC;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
REVOKE ALL ON DATABASE w2cpay_m55_three_pool_startup_fixture FROM PUBLIC;
GRANT CONNECT ON DATABASE w2cpay_m55_three_pool_startup_fixture TO w2cpay_m55_request_dispatcher,w2cpay_m55_reconciler,w2cpay_m55_primary_promoter;
GRANT USAGE ON SCHEMA infra TO w2cpay_m55_request_dispatcher,w2cpay_m55_reconciler,w2cpay_m55_primary_promoter,w2cpay_state_owner;
GRANT USAGE ON SCHEMA payments TO w2cpay_m55_reconciler,w2cpay_state_owner;
-- PostgreSQL hardwired function defaults include PUBLIC EXECUTE. Freeze future
-- objects for both reviewed owner roles instead of trusting absent ACL rows.
ALTER DEFAULT PRIVILEGES FOR ROLE w2cpay_state_owner REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE w2cpay_table_owner REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE w2cpay_state_owner IN SCHEMA infra REVOKE ALL ON TABLES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE w2cpay_state_owner IN SCHEMA payments REVOKE ALL ON TABLES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE w2cpay_table_owner IN SCHEMA infra REVOKE ALL ON TABLES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE w2cpay_table_owner IN SCHEMA payments REVOKE ALL ON TABLES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE w2cpay_state_owner IN SCHEMA infra REVOKE ALL ON SEQUENCES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE w2cpay_state_owner IN SCHEMA payments REVOKE ALL ON SEQUENCES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE w2cpay_table_owner IN SCHEMA infra REVOKE ALL ON SEQUENCES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE w2cpay_table_owner IN SCHEMA payments REVOKE ALL ON SEQUENCES FROM PUBLIC;

CREATE TABLE infra.paid_reconciliation_primary_epoch_v2(singleton boolean PRIMARY KEY CHECK(singleton),cluster_identity uuid NOT NULL,
 cluster_epoch bigint NOT NULL CHECK(cluster_epoch>0),catalog_version integer NOT NULL CHECK(catalog_version>0),advanced_at timestamptz NOT NULL);
CREATE TABLE infra.paid_reconciliation_request_journal_v2(request_id uuid PRIMARY KEY,request_limit integer NOT NULL,state text NOT NULL);
CREATE TABLE infra.paid_reconciliation_request_journal_audit_v2(audit_id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,event_type text NOT NULL);
CREATE TABLE payments.paid_reconciliation_invocations_v2(request_id uuid PRIMARY KEY,proof_digest bytea NOT NULL);
CREATE TABLE infra.runtime_identity_fault_model(singleton boolean PRIMARY KEY CHECK(singleton),mode text NOT NULL CHECK(mode IN('NONE','ZERO_ID','ZERO_EPOCH','BAD_VERSION','DUPLICATE_ROW')));
INSERT INTO infra.paid_reconciliation_primary_epoch_v2 VALUES(true,'85000000-0000-7000-8000-000000000001',7,55,pg_catalog.clock_timestamp());
INSERT INTO infra.runtime_identity_fault_model VALUES(true,'NONE');
ALTER TABLE infra.paid_reconciliation_primary_epoch_v2 OWNER TO w2cpay_table_owner;
ALTER TABLE infra.paid_reconciliation_request_journal_v2 OWNER TO w2cpay_table_owner;
ALTER TABLE infra.paid_reconciliation_request_journal_audit_v2 OWNER TO w2cpay_table_owner;
ALTER TABLE infra.runtime_identity_fault_model OWNER TO w2cpay_table_owner;
ALTER TABLE payments.paid_reconciliation_invocations_v2 OWNER TO w2cpay_table_owner;
REVOKE ALL ON ALL TABLES IN SCHEMA infra,payments FROM PUBLIC;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA infra,payments FROM PUBLIC;
GRANT SELECT ON infra.paid_reconciliation_primary_epoch_v2,infra.runtime_identity_fault_model TO w2cpay_state_owner;
GRANT UPDATE ON infra.runtime_identity_fault_model TO w2cpay_state_owner;

CREATE FUNCTION infra.read_paid_reconciliation_runtime_identity_v2()
RETURNS TABLE(cluster_identity uuid,cluster_epoch bigint,catalog_version integer,observed_at timestamptz)
LANGUAGE plpgsql STABLE SECURITY DEFINER PARALLEL UNSAFE
SET search_path=pg_catalog,infra SET TimeZone='UTC' SET DateStyle='ISO, YMD' SET row_security=on AS $$
DECLARE fault text;identity_row infra.paid_reconciliation_primary_epoch_v2%ROWTYPE;membership_count integer;expected_membership_count integer;BEGIN
 SELECT f.mode INTO STRICT fault FROM infra.runtime_identity_fault_model f WHERE f.singleton;
 SELECT * INTO STRICT identity_row FROM infra.paid_reconciliation_primary_epoch_v2 e WHERE e.singleton;
 SELECT pg_catalog.count(*) INTO membership_count FROM pg_catalog.pg_auth_members m
 JOIN pg_catalog.pg_roles capability ON capability.oid=m.roleid JOIN pg_catalog.pg_roles login_role ON login_role.oid=m.member
 WHERE login_role.rolname=session_user AND capability.rolname IN('w2cpay_m55_request_dispatcher','w2cpay_m55_reconciler','w2cpay_m55_primary_promoter')
  AND NOT m.admin_option AND m.inherit_option AND NOT m.set_option;
 SELECT pg_catalog.count(*) INTO expected_membership_count FROM pg_catalog.pg_auth_members m
 JOIN pg_catalog.pg_roles capability ON capability.oid=m.roleid JOIN pg_catalog.pg_roles login_role ON login_role.oid=m.member
 WHERE login_role.rolname=session_user AND capability.rolname=CASE session_user
  WHEN 'w2cpay_m55_dispatcher_login' THEN 'w2cpay_m55_request_dispatcher' WHEN 'w2cpay_m55_reconciler_login' THEN 'w2cpay_m55_reconciler'
  WHEN 'w2cpay_m55_primary_promoter_login' THEN 'w2cpay_m55_primary_promoter' ELSE '' END
  AND NOT m.admin_option AND m.inherit_option AND NOT m.set_option;
 IF session_user NOT IN('w2cpay_m55_dispatcher_login','w2cpay_m55_reconciler_login','w2cpay_m55_primary_promoter_login') OR membership_count<>1 OR expected_membership_count<>1 THEN
  RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='runtime identity capability boundary failed';END IF;
 RETURN QUERY SELECT CASE WHEN fault='ZERO_ID' THEN '00000000-0000-0000-0000-000000000000'::uuid ELSE identity_row.cluster_identity END,
  CASE WHEN fault='ZERO_EPOCH' THEN 0 ELSE identity_row.cluster_epoch END,
  CASE WHEN fault='BAD_VERSION' THEN identity_row.catalog_version+1 ELSE identity_row.catalog_version END,pg_catalog.statement_timestamp();
 IF fault='DUPLICATE_ROW' THEN RETURN QUERY SELECT identity_row.cluster_identity,identity_row.cluster_epoch,identity_row.catalog_version,pg_catalog.statement_timestamp();END IF;
END$$;

CREATE FUNCTION infra.set_runtime_identity_fault_v1(text) RETURNS void LANGUAGE sql VOLATILE SECURITY DEFINER PARALLEL UNSAFE
SET search_path=pg_catalog,infra AS $$UPDATE infra.runtime_identity_fault_model SET mode=$1 WHERE singleton$$;
CREATE FUNCTION infra.enqueue_paid_reconciliation_request_v2(uuid,integer) RETURNS text LANGUAGE sql VOLATILE SECURITY DEFINER PARALLEL UNSAFE SET search_path=pg_catalog,infra AS $$SELECT 'ENQUEUED'::text$$;
CREATE FUNCTION infra.claim_paid_reconciliation_requests_v2(integer,uuid,interval) RETURNS text LANGUAGE sql VOLATILE SECURITY DEFINER PARALLEL UNSAFE SET search_path=pg_catalog,infra AS $$SELECT 'CLAIMED'::text$$;
CREATE FUNCTION infra.heartbeat_paid_reconciliation_request_v2(uuid,bigint,bytea,bigint,interval) RETURNS text LANGUAGE sql VOLATILE SECURITY DEFINER PARALLEL UNSAFE SET search_path=pg_catalog,infra AS $$SELECT 'EXTENDED'::text$$;
CREATE FUNCTION infra.mark_paid_reconciliation_resolving_v2(uuid,bigint,bytea,bigint) RETURNS text LANGUAGE sql VOLATILE SECURITY DEFINER PARALLEL UNSAFE SET search_path=pg_catalog,infra AS $$SELECT 'MARKED'::text$$;
CREATE FUNCTION infra.requeue_paid_reconciliation_request_v2(uuid,bigint,bytea,bigint) RETURNS text LANGUAGE sql VOLATILE SECURITY DEFINER PARALLEL UNSAFE SET search_path=pg_catalog,infra AS $$SELECT 'REQUEUED'::text$$;
CREATE FUNCTION infra.complete_paid_reconciliation_request_v2(uuid,bigint,bytea,bigint) RETURNS text LANGUAGE sql VOLATILE SECURITY DEFINER PARALLEL UNSAFE SET search_path=pg_catalog,infra AS $$SELECT 'COMPLETED'::text$$;
CREATE FUNCTION infra.terminalize_paid_reconciliation_request_v2(uuid,bigint,bytea,bigint,text) RETURNS text LANGUAGE sql VOLATILE SECURITY DEFINER PARALLEL UNSAFE SET search_path=pg_catalog,infra AS $$SELECT 'TERMINALIZED'::text$$;
CREATE FUNCTION infra.advance_paid_reconciliation_primary_epoch_v2(bigint,text) RETURNS TABLE(previous_epoch bigint,cluster_epoch bigint,advanced_at timestamptz)
LANGUAGE sql VOLATILE SECURITY DEFINER PARALLEL UNSAFE SET search_path=pg_catalog,infra AS $$
 UPDATE infra.paid_reconciliation_primary_epoch_v2 SET cluster_epoch=cluster_epoch+1,advanced_at=pg_catalog.clock_timestamp()
 WHERE singleton AND cluster_epoch=$1 RETURNING cluster_epoch-1,cluster_epoch,advanced_at$$;
CREATE FUNCTION payments.process_paid_reconciliation_v2(uuid,integer)
RETURNS TABLE(examined bigint,reconciled bigint,escalated bigint,appended bigint,incidents bigint,skipped bigint)
LANGUAGE sql VOLATILE SECURITY DEFINER PARALLEL UNSAFE SET search_path=pg_catalog,payments AS $$SELECT 0::bigint,0::bigint,0::bigint,0::bigint,0::bigint,0::bigint$$;
CREATE FUNCTION payments.lock_paid_reconciliation_request_v2(uuid) RETURNS void LANGUAGE sql VOLATILE SECURITY DEFINER PARALLEL UNSAFE SET search_path=pg_catalog,payments AS $$SELECT NULL::void$$;
CREATE FUNCTION payments.resolve_paid_reconciliation_v2(uuid)
RETURNS TABLE(resolution_status text,request_id uuid,request_limit integer,examined bigint,reconciled bigint,escalated bigint,appended bigint,incidents bigint,skipped bigint,abi_version integer,evidence_version integer,effects_digest bytea,proof_digest bytea,committed_at timestamptz)
LANGUAGE sql VOLATILE SECURITY DEFINER PARALLEL UNSAFE SET search_path=pg_catalog,payments AS $$
 SELECT 'ABSENT'::text,$1,NULL::integer,NULL::bigint,NULL::bigint,NULL::bigint,NULL::bigint,NULL::bigint,NULL::bigint,NULL::integer,NULL::integer,NULL::bytea,NULL::bytea,NULL::timestamptz$$;

ALTER FUNCTION infra.read_paid_reconciliation_runtime_identity_v2() OWNER TO w2cpay_state_owner;
ALTER FUNCTION infra.set_runtime_identity_fault_v1(text) OWNER TO w2cpay_state_owner;
ALTER FUNCTION infra.enqueue_paid_reconciliation_request_v2(uuid,integer) OWNER TO w2cpay_state_owner;
ALTER FUNCTION infra.claim_paid_reconciliation_requests_v2(integer,uuid,interval) OWNER TO w2cpay_state_owner;
ALTER FUNCTION infra.heartbeat_paid_reconciliation_request_v2(uuid,bigint,bytea,bigint,interval) OWNER TO w2cpay_state_owner;
ALTER FUNCTION infra.mark_paid_reconciliation_resolving_v2(uuid,bigint,bytea,bigint) OWNER TO w2cpay_state_owner;
ALTER FUNCTION infra.requeue_paid_reconciliation_request_v2(uuid,bigint,bytea,bigint) OWNER TO w2cpay_state_owner;
ALTER FUNCTION infra.complete_paid_reconciliation_request_v2(uuid,bigint,bytea,bigint) OWNER TO w2cpay_state_owner;
ALTER FUNCTION infra.terminalize_paid_reconciliation_request_v2(uuid,bigint,bytea,bigint,text) OWNER TO w2cpay_state_owner;
ALTER FUNCTION infra.advance_paid_reconciliation_primary_epoch_v2(bigint,text) OWNER TO w2cpay_state_owner;
ALTER FUNCTION payments.process_paid_reconciliation_v2(uuid,integer) OWNER TO w2cpay_state_owner;
ALTER FUNCTION payments.lock_paid_reconciliation_request_v2(uuid) OWNER TO w2cpay_state_owner;
ALTER FUNCTION payments.resolve_paid_reconciliation_v2(uuid) OWNER TO w2cpay_state_owner;
DO $function_config$ DECLARE proc regprocedure;BEGIN
 FOR proc IN SELECT p.oid::regprocedure FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname IN('infra','payments') LOOP
  EXECUTE pg_catalog.format('ALTER FUNCTION %s SET TimeZone=%L',proc,'UTC');
  EXECUTE pg_catalog.format('ALTER FUNCTION %s SET DateStyle=%L',proc,'ISO, YMD');
  EXECUTE pg_catalog.format('ALTER FUNCTION %s SET row_security=%L',proc,'on');
 END LOOP;
END $function_config$;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA infra,payments FROM PUBLIC;
GRANT EXECUTE ON FUNCTION infra.read_paid_reconciliation_runtime_identity_v2() TO w2cpay_m55_request_dispatcher,w2cpay_m55_reconciler,w2cpay_m55_primary_promoter;
GRANT EXECUTE ON FUNCTION infra.enqueue_paid_reconciliation_request_v2(uuid,integer),infra.claim_paid_reconciliation_requests_v2(integer,uuid,interval),infra.heartbeat_paid_reconciliation_request_v2(uuid,bigint,bytea,bigint,interval),infra.mark_paid_reconciliation_resolving_v2(uuid,bigint,bytea,bigint),infra.requeue_paid_reconciliation_request_v2(uuid,bigint,bytea,bigint),infra.complete_paid_reconciliation_request_v2(uuid,bigint,bytea,bigint),infra.terminalize_paid_reconciliation_request_v2(uuid,bigint,bytea,bigint,text) TO w2cpay_m55_request_dispatcher;
GRANT EXECUTE ON FUNCTION payments.process_paid_reconciliation_v2(uuid,integer),payments.lock_paid_reconciliation_request_v2(uuid),payments.resolve_paid_reconciliation_v2(uuid) TO w2cpay_m55_reconciler;
GRANT EXECUTE ON FUNCTION infra.advance_paid_reconciliation_primary_epoch_v2(bigint,text) TO w2cpay_m55_primary_promoter;
REVOKE ALL ON FUNCTION infra.set_runtime_identity_fault_v1(text) FROM PUBLIC,w2cpay_m55_request_dispatcher,w2cpay_m55_reconciler,w2cpay_m55_primary_promoter;

DO $catalog$ DECLARE p record;bad integer;BEGIN
 SELECT pronargs,proargtypes,proallargtypes,proargmodes,proargnames INTO STRICT p FROM pg_catalog.pg_proc
 WHERE oid='infra.read_paid_reconciliation_runtime_identity_v2()'::regprocedure;
 IF p.pronargs<>0 OR p.proargtypes<>''::pg_catalog.oidvector
  OR p.proallargtypes IS DISTINCT FROM ARRAY[2950,20,23,1184]::oid[]
  OR p.proargmodes IS DISTINCT FROM ARRAY['t','t','t','t']::pg_catalog."char"[]
  OR p.proargnames IS DISTINCT FROM ARRAY['cluster_identity','cluster_epoch','catalog_version','observed_at']::text[] THEN RAISE EXCEPTION 'identity exact ABI changed';END IF;
 IF pg_catalog.pg_get_function_result('infra.read_paid_reconciliation_runtime_identity_v2()'::regprocedure)<>
  'TABLE(cluster_identity uuid, cluster_epoch bigint, catalog_version integer, observed_at timestamp with time zone)' THEN RAISE EXCEPTION 'identity result ABI changed';END IF;
 -- Clean-room fixture inventory only: 12 production-shaped M55 functions plus
 -- one admin-only fault helper. This is not a Schema54 whole-schema invariant.
 IF (SELECT pg_catalog.count(*) FROM pg_catalog.pg_proc x JOIN pg_catalog.pg_namespace n ON n.oid=x.pronamespace WHERE n.nspname IN('infra','payments'))<>13 THEN RAISE EXCEPTION 'clean-room scoped fixture function inventory changed';END IF;
 IF EXISTS(SELECT 1 FROM pg_catalog.pg_proc x JOIN pg_catalog.pg_namespace n ON n.oid=x.pronamespace JOIN pg_catalog.pg_roles owner_role ON owner_role.oid=x.proowner
  WHERE n.nspname IN('infra','payments') AND (owner_role.rolname<>'w2cpay_state_owner' OR NOT x.prosecdef OR x.proleakproof OR x.proisstrict OR x.provolatile NOT IN('s','v')
   OR x.proparallel<>'u' OR x.pronargdefaults<>0 OR x.provariadic<>0 OR x.proconfig IS DISTINCT FROM
    ARRAY[CASE WHEN n.nspname='infra' THEN 'search_path=pg_catalog, infra' ELSE 'search_path=pg_catalog, payments' END,'TimeZone=UTC','DateStyle=ISO, YMD','row_security=on']::text[])) THEN
  RAISE EXCEPTION 'function owner/security/config drift';END IF;
 IF EXISTS(SELECT 1 FROM pg_catalog.pg_proc x JOIN pg_catalog.pg_namespace n ON n.oid=x.pronamespace WHERE n.nspname IN('infra','payments') GROUP BY n.nspname,x.proname HAVING pg_catalog.count(*)<>1) THEN RAISE EXCEPTION 'function overload exists';END IF;
 IF NOT pg_catalog.has_function_privilege('w2cpay_m55_dispatcher_login','infra.read_paid_reconciliation_runtime_identity_v2()','EXECUTE')
  OR NOT pg_catalog.has_function_privilege('w2cpay_m55_reconciler_login','infra.read_paid_reconciliation_runtime_identity_v2()','EXECUTE')
  OR NOT pg_catalog.has_function_privilege('w2cpay_m55_primary_promoter_login','infra.read_paid_reconciliation_runtime_identity_v2()','EXECUTE') THEN RAISE EXCEPTION 'identity capability ACL missing';END IF;
 SELECT pg_catalog.count(*) INTO bad FROM pg_catalog.pg_proc x JOIN pg_catalog.pg_namespace n ON n.oid=x.pronamespace
 CROSS JOIN LATERAL pg_catalog.aclexplode(COALESCE(x.proacl,pg_catalog.acldefault('f',x.proowner))) acl
 LEFT JOIN pg_catalog.pg_roles grantee ON grantee.oid=acl.grantee WHERE n.nspname IN('infra','payments') AND acl.privilege_type='EXECUTE'
 AND (acl.grantee=0 OR grantee.rolname NOT IN('w2cpay_state_owner','w2cpay_m55_request_dispatcher','w2cpay_m55_reconciler','w2cpay_m55_primary_promoter'));
 IF bad<>0 THEN RAISE EXCEPTION 'function ACL widened';END IF;
 IF EXISTS(WITH expected(proc,role_name) AS (VALUES
   ('infra.read_paid_reconciliation_runtime_identity_v2()'::regprocedure,'w2cpay_m55_request_dispatcher'),
   ('infra.read_paid_reconciliation_runtime_identity_v2()'::regprocedure,'w2cpay_m55_reconciler'),
   ('infra.read_paid_reconciliation_runtime_identity_v2()'::regprocedure,'w2cpay_m55_primary_promoter'),
   ('infra.enqueue_paid_reconciliation_request_v2(uuid,integer)'::regprocedure,'w2cpay_m55_request_dispatcher'),
   ('infra.claim_paid_reconciliation_requests_v2(integer,uuid,interval)'::regprocedure,'w2cpay_m55_request_dispatcher'),
   ('infra.heartbeat_paid_reconciliation_request_v2(uuid,bigint,bytea,bigint,interval)'::regprocedure,'w2cpay_m55_request_dispatcher'),
   ('infra.mark_paid_reconciliation_resolving_v2(uuid,bigint,bytea,bigint)'::regprocedure,'w2cpay_m55_request_dispatcher'),
   ('infra.requeue_paid_reconciliation_request_v2(uuid,bigint,bytea,bigint)'::regprocedure,'w2cpay_m55_request_dispatcher'),
   ('infra.complete_paid_reconciliation_request_v2(uuid,bigint,bytea,bigint)'::regprocedure,'w2cpay_m55_request_dispatcher'),
   ('infra.terminalize_paid_reconciliation_request_v2(uuid,bigint,bytea,bigint,text)'::regprocedure,'w2cpay_m55_request_dispatcher'),
   ('payments.process_paid_reconciliation_v2(uuid,integer)'::regprocedure,'w2cpay_m55_reconciler'),
   ('payments.lock_paid_reconciliation_request_v2(uuid)'::regprocedure,'w2cpay_m55_reconciler'),
   ('payments.resolve_paid_reconciliation_v2(uuid)'::regprocedure,'w2cpay_m55_reconciler'),
   ('infra.advance_paid_reconciliation_primary_epoch_v2(bigint,text)'::regprocedure,'w2cpay_m55_primary_promoter')),
 actual AS (SELECT x.oid::regprocedure proc,grantee.rolname role_name FROM pg_catalog.pg_proc x JOIN pg_catalog.pg_namespace n ON n.oid=x.pronamespace
  CROSS JOIN LATERAL pg_catalog.aclexplode(COALESCE(x.proacl,pg_catalog.acldefault('f',x.proowner))) acl JOIN pg_catalog.pg_roles grantee ON grantee.oid=acl.grantee
  WHERE n.nspname IN('infra','payments') AND acl.privilege_type='EXECUTE' AND grantee.rolname<>'w2cpay_state_owner')
 (SELECT proc,role_name FROM expected EXCEPT SELECT proc,role_name FROM actual)) THEN RAISE EXCEPTION 'missing capability function EXECUTE';END IF;
 IF EXISTS(WITH expected(proc,role_name) AS (VALUES
   ('infra.read_paid_reconciliation_runtime_identity_v2()'::regprocedure,'w2cpay_m55_request_dispatcher'),
   ('infra.read_paid_reconciliation_runtime_identity_v2()'::regprocedure,'w2cpay_m55_reconciler'),
   ('infra.read_paid_reconciliation_runtime_identity_v2()'::regprocedure,'w2cpay_m55_primary_promoter'),
   ('infra.enqueue_paid_reconciliation_request_v2(uuid,integer)'::regprocedure,'w2cpay_m55_request_dispatcher'),
   ('infra.claim_paid_reconciliation_requests_v2(integer,uuid,interval)'::regprocedure,'w2cpay_m55_request_dispatcher'),
   ('infra.heartbeat_paid_reconciliation_request_v2(uuid,bigint,bytea,bigint,interval)'::regprocedure,'w2cpay_m55_request_dispatcher'),
   ('infra.mark_paid_reconciliation_resolving_v2(uuid,bigint,bytea,bigint)'::regprocedure,'w2cpay_m55_request_dispatcher'),
   ('infra.requeue_paid_reconciliation_request_v2(uuid,bigint,bytea,bigint)'::regprocedure,'w2cpay_m55_request_dispatcher'),
   ('infra.complete_paid_reconciliation_request_v2(uuid,bigint,bytea,bigint)'::regprocedure,'w2cpay_m55_request_dispatcher'),
   ('infra.terminalize_paid_reconciliation_request_v2(uuid,bigint,bytea,bigint,text)'::regprocedure,'w2cpay_m55_request_dispatcher'),
   ('payments.process_paid_reconciliation_v2(uuid,integer)'::regprocedure,'w2cpay_m55_reconciler'),
   ('payments.lock_paid_reconciliation_request_v2(uuid)'::regprocedure,'w2cpay_m55_reconciler'),
   ('payments.resolve_paid_reconciliation_v2(uuid)'::regprocedure,'w2cpay_m55_reconciler'),
   ('infra.advance_paid_reconciliation_primary_epoch_v2(bigint,text)'::regprocedure,'w2cpay_m55_primary_promoter')),
 actual AS (SELECT x.oid::regprocedure proc,grantee.rolname role_name FROM pg_catalog.pg_proc x JOIN pg_catalog.pg_namespace n ON n.oid=x.pronamespace
  CROSS JOIN LATERAL pg_catalog.aclexplode(COALESCE(x.proacl,pg_catalog.acldefault('f',x.proowner))) acl JOIN pg_catalog.pg_roles grantee ON grantee.oid=acl.grantee
  WHERE n.nspname IN('infra','payments') AND acl.privilege_type='EXECUTE' AND grantee.rolname<>'w2cpay_state_owner')
 (SELECT proc,role_name FROM actual EXCEPT SELECT proc,role_name FROM expected)) THEN RAISE EXCEPTION 'unexpected capability function EXECUTE';END IF;
 IF EXISTS(SELECT 1 FROM pg_catalog.pg_roles r WHERE r.rolname IN('w2cpay_table_owner','w2cpay_state_owner','w2cpay_m55_request_dispatcher','w2cpay_m55_reconciler','w2cpay_m55_primary_promoter')
  AND (r.rolcanlogin OR r.rolinherit OR r.rolsuper OR r.rolcreatedb OR r.rolcreaterole OR r.rolreplication OR r.rolbypassrls OR r.rolconnlimit<>-1 OR r.rolconfig IS DISTINCT FROM ARRAY['search_path=pg_catalog']::text[])) THEN RAISE EXCEPTION 'NOLOGIN role graph attributes drift';END IF;
 IF EXISTS(SELECT 1 FROM pg_catalog.pg_roles r WHERE r.rolname IN('w2cpay_m55_dispatcher_login','w2cpay_m55_reconciler_login','w2cpay_m55_primary_promoter_login')
  AND (NOT r.rolcanlogin OR NOT r.rolinherit OR r.rolsuper OR r.rolcreatedb OR r.rolcreaterole OR r.rolreplication OR r.rolbypassrls OR r.rolconfig IS DISTINCT FROM ARRAY['search_path=pg_catalog']::text[])) THEN RAISE EXCEPTION 'LOGIN role attributes drift';END IF;
 IF (SELECT pg_catalog.count(*) FROM pg_catalog.pg_auth_members m JOIN pg_catalog.pg_roles member_role ON member_role.oid=m.member JOIN pg_catalog.pg_roles capability ON capability.oid=m.roleid
  WHERE member_role.rolname IN('w2cpay_table_owner','w2cpay_state_owner','w2cpay_m55_request_dispatcher','w2cpay_m55_reconciler','w2cpay_m55_primary_promoter','w2cpay_m55_dispatcher_login','w2cpay_m55_reconciler_login','w2cpay_m55_primary_promoter_login')
   OR capability.rolname IN('w2cpay_table_owner','w2cpay_state_owner','w2cpay_m55_request_dispatcher','w2cpay_m55_reconciler','w2cpay_m55_primary_promoter','w2cpay_m55_dispatcher_login','w2cpay_m55_reconciler_login','w2cpay_m55_primary_promoter_login'))<>3
  OR EXISTS(SELECT 1 FROM pg_catalog.pg_auth_members m JOIN pg_catalog.pg_roles member_role ON member_role.oid=m.member
   JOIN pg_catalog.pg_roles capability ON capability.oid=m.roleid WHERE member_role.rolname IN('w2cpay_m55_dispatcher_login','w2cpay_m55_reconciler_login','w2cpay_m55_primary_promoter_login')
   AND (m.admin_option OR NOT m.inherit_option OR m.set_option OR capability.rolname<>CASE member_role.rolname
    WHEN 'w2cpay_m55_dispatcher_login' THEN 'w2cpay_m55_request_dispatcher' WHEN 'w2cpay_m55_reconciler_login' THEN 'w2cpay_m55_reconciler' ELSE 'w2cpay_m55_primary_promoter' END))
  OR NOT EXISTS(SELECT 1 FROM pg_catalog.pg_auth_members m JOIN pg_catalog.pg_roles member_role ON member_role.oid=m.member JOIN pg_catalog.pg_roles capability ON capability.oid=m.roleid
   WHERE member_role.rolname='w2cpay_m55_dispatcher_login' AND capability.rolname='w2cpay_m55_request_dispatcher' AND NOT m.admin_option AND m.inherit_option AND NOT m.set_option)
  OR NOT EXISTS(SELECT 1 FROM pg_catalog.pg_auth_members m JOIN pg_catalog.pg_roles member_role ON member_role.oid=m.member JOIN pg_catalog.pg_roles capability ON capability.oid=m.roleid
   WHERE member_role.rolname='w2cpay_m55_reconciler_login' AND capability.rolname='w2cpay_m55_reconciler' AND NOT m.admin_option AND m.inherit_option AND NOT m.set_option)
  OR NOT EXISTS(SELECT 1 FROM pg_catalog.pg_auth_members m JOIN pg_catalog.pg_roles member_role ON member_role.oid=m.member JOIN pg_catalog.pg_roles capability ON capability.oid=m.roleid
   WHERE member_role.rolname='w2cpay_m55_primary_promoter_login' AND capability.rolname='w2cpay_m55_primary_promoter' AND NOT m.admin_option AND m.inherit_option AND NOT m.set_option) THEN RAISE EXCEPTION 'exact protected membership graph drift';END IF;
 IF EXISTS(SELECT 1 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname IN('infra','payments') AND c.relkind='r' AND
  (pg_catalog.has_table_privilege('w2cpay_m55_dispatcher_login',c.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER') OR
   pg_catalog.has_table_privilege('w2cpay_m55_reconciler_login',c.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER') OR
   pg_catalog.has_table_privilege('w2cpay_m55_primary_promoter_login',c.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER'))) THEN RAISE EXCEPTION 'runtime relation privilege widened';END IF;
 IF EXISTS(SELECT 1 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname IN('infra','payments') AND c.relkind='r' AND
  (pg_catalog.has_any_column_privilege('w2cpay_m55_dispatcher_login',c.oid,'SELECT,INSERT,UPDATE,REFERENCES') OR
   pg_catalog.has_any_column_privilege('w2cpay_m55_reconciler_login',c.oid,'SELECT,INSERT,UPDATE,REFERENCES') OR
   pg_catalog.has_any_column_privilege('w2cpay_m55_primary_promoter_login',c.oid,'SELECT,INSERT,UPDATE,REFERENCES'))) THEN RAISE EXCEPTION 'runtime column privilege widened';END IF;
 IF EXISTS(SELECT 1 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname IN('infra','payments') AND c.relkind='S' AND
  (pg_catalog.has_sequence_privilege('w2cpay_m55_dispatcher_login',c.oid,'USAGE,SELECT,UPDATE') OR
   pg_catalog.has_sequence_privilege('w2cpay_m55_reconciler_login',c.oid,'USAGE,SELECT,UPDATE') OR
   pg_catalog.has_sequence_privilege('w2cpay_m55_primary_promoter_login',c.oid,'USAGE,SELECT,UPDATE'))) THEN RAISE EXCEPTION 'runtime sequence privilege widened';END IF;
 IF EXISTS(SELECT 1 FROM pg_catalog.pg_namespace n JOIN pg_catalog.pg_roles owner_role ON owner_role.oid=n.nspowner
  WHERE n.nspname IN('infra','payments') AND owner_role.rolname<>'w2cpay_table_owner')
  OR pg_catalog.has_schema_privilege('public','infra','USAGE') OR pg_catalog.has_schema_privilege('public','payments','USAGE')
  OR pg_catalog.has_schema_privilege('w2cpay_m55_dispatcher_login','infra','CREATE') OR pg_catalog.has_schema_privilege('w2cpay_m55_dispatcher_login','payments','CREATE')
  OR pg_catalog.has_schema_privilege('w2cpay_m55_reconciler_login','infra','CREATE') OR pg_catalog.has_schema_privilege('w2cpay_m55_reconciler_login','payments','CREATE')
  OR pg_catalog.has_schema_privilege('w2cpay_m55_primary_promoter_login','infra','CREATE') OR pg_catalog.has_schema_privilege('w2cpay_m55_primary_promoter_login','payments','CREATE') THEN
  RAISE EXCEPTION 'schema owner/ACL boundary drift';END IF;
 IF NOT pg_catalog.has_database_privilege('w2cpay_m55_dispatcher_login','w2cpay_m55_three_pool_startup_fixture','CONNECT')
  OR NOT pg_catalog.has_database_privilege('w2cpay_m55_reconciler_login','w2cpay_m55_three_pool_startup_fixture','CONNECT')
  OR NOT pg_catalog.has_database_privilege('w2cpay_m55_primary_promoter_login','w2cpay_m55_three_pool_startup_fixture','CONNECT')
  OR pg_catalog.has_database_privilege('public','w2cpay_m55_three_pool_startup_fixture','CONNECT,CREATE,TEMP')
  OR pg_catalog.has_database_privilege('w2cpay_m55_dispatcher_login','w2cpay_m55_three_pool_startup_fixture','CREATE,TEMP')
  OR pg_catalog.has_database_privilege('w2cpay_m55_reconciler_login','w2cpay_m55_three_pool_startup_fixture','CREATE,TEMP')
  OR pg_catalog.has_database_privilege('w2cpay_m55_primary_promoter_login','w2cpay_m55_three_pool_startup_fixture','CREATE,TEMP') THEN RAISE EXCEPTION 'database ACL policy drift';END IF;
 IF (SELECT pg_catalog.count(*) FROM pg_catalog.pg_default_acl d JOIN pg_catalog.pg_roles owner_role ON owner_role.oid=d.defaclrole
  WHERE owner_role.rolname IN('w2cpay_table_owner','w2cpay_state_owner'))<>2
  OR EXISTS(SELECT 1 FROM pg_catalog.pg_default_acl d LEFT JOIN pg_catalog.pg_namespace n ON n.oid=d.defaclnamespace JOIN pg_catalog.pg_roles owner_role ON owner_role.oid=d.defaclrole
   WHERE (n.nspname IN('infra','payments') OR owner_role.rolname IN('w2cpay_table_owner','w2cpay_state_owner','w2cpay_m55_request_dispatcher','w2cpay_m55_reconciler','w2cpay_m55_primary_promoter',
    'w2cpay_m55_dispatcher_login','w2cpay_m55_reconciler_login','w2cpay_m55_primary_promoter_login'))
    AND (d.defaclnamespace<>0 OR owner_role.rolname NOT IN('w2cpay_table_owner','w2cpay_state_owner') OR d.defaclobjtype<>'f'))
  OR EXISTS(SELECT 1 FROM pg_catalog.pg_default_acl d LEFT JOIN pg_catalog.pg_namespace n ON n.oid=d.defaclnamespace JOIN pg_catalog.pg_roles owner_role ON owner_role.oid=d.defaclrole
   CROSS JOIN LATERAL pg_catalog.aclexplode(d.defaclacl) acl LEFT JOIN pg_catalog.pg_roles grantee ON grantee.oid=acl.grantee
   WHERE (n.nspname IN('infra','payments') OR owner_role.rolname IN('w2cpay_table_owner','w2cpay_state_owner','w2cpay_m55_request_dispatcher','w2cpay_m55_reconciler','w2cpay_m55_primary_promoter',
    'w2cpay_m55_dispatcher_login','w2cpay_m55_reconciler_login','w2cpay_m55_primary_promoter_login'))
    AND (d.defaclobjtype<>'f' OR grantee.rolname IS DISTINCT FROM owner_role.rolname OR acl.privilege_type<>'EXECUTE')) THEN
  RAISE EXCEPTION 'protected default ACL policy drift: %',(SELECT pg_catalog.jsonb_agg(pg_catalog.jsonb_build_array(owner_role.rolname,n.nspname,d.defaclobjtype,d.defaclacl))
   FROM pg_catalog.pg_default_acl d LEFT JOIN pg_catalog.pg_namespace n ON n.oid=d.defaclnamespace JOIN pg_catalog.pg_roles owner_role ON owner_role.oid=d.defaclrole);END IF;
 IF (SELECT pg_catalog.count(*) FROM pg_catalog.pg_db_role_setting s LEFT JOIN pg_catalog.pg_roles role_name ON role_name.oid=s.setrole
  WHERE role_name.rolname IN('w2cpay_table_owner','w2cpay_state_owner','w2cpay_m55_request_dispatcher','w2cpay_m55_reconciler','w2cpay_m55_primary_promoter',
   'w2cpay_m55_dispatcher_login','w2cpay_m55_reconciler_login','w2cpay_m55_primary_promoter_login') OR s.setdatabase=(SELECT d.oid FROM pg_catalog.pg_database d WHERE d.datname=pg_catalog.current_database()))<>8
  OR EXISTS(SELECT 1 FROM pg_catalog.pg_db_role_setting s JOIN pg_catalog.pg_roles role_name ON role_name.oid=s.setrole
   WHERE role_name.rolname IN('w2cpay_table_owner','w2cpay_state_owner','w2cpay_m55_request_dispatcher','w2cpay_m55_reconciler','w2cpay_m55_primary_promoter',
    'w2cpay_m55_dispatcher_login','w2cpay_m55_reconciler_login','w2cpay_m55_primary_promoter_login')
    AND (s.setdatabase<>0 OR s.setconfig IS DISTINCT FROM ARRAY['search_path=pg_catalog']::text[])) THEN RAISE EXCEPTION 'role/database setting drift';END IF;
 IF EXISTS(SELECT 1 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname IN('infra','payments') AND c.relkind='r'
  AND (c.relrowsecurity OR c.relforcerowsecurity OR c.relowner::regrole::text<>'w2cpay_table_owner')) THEN RAISE EXCEPTION 'table owner/RLS attributes drift';END IF;
END $catalog$;
COMMIT;

-- Canonical outer-probe digest model. Go embeds the same ordered catalog/ACL
-- projections and compares both SHA-256 values with externally frozen values;
-- equality among the three pools alone is insufficient.
-- The manifest below scopes exactly 12 production-shaped M55 regprocedures and
-- four M55 relations; the admin fault helper/table are deliberately excluded.
-- A Schema54 upgrade gate must separately pin the reviewed M29 V1 and M52
-- legacy definition/ACL hashes. It must never impose this clean-room schema's
-- total function count on a populated infra/payments deployment.
DO $canonical_digest$ DECLARE catalog_document text;acl_document text;catalog_digest bytea;acl_digest bytea;BEGIN
 SELECT pg_catalog.jsonb_agg(pg_catalog.jsonb_build_array(n.nspname,p.proname,language_name.lanname,p.prokind,p.proretset,
  p.pronargs,p.pronargdefaults,p.prorettype,p.proargtypes,p.proallargtypes,p.proargmodes,p.proargnames,p.provariadic,
  pg_catalog.pg_get_function_identity_arguments(p.oid),pg_catalog.pg_get_function_result(p.oid),owner_role.rolname,
  p.prosecdef,p.proleakproof,p.proisstrict,p.provolatile,p.proparallel,p.procost,p.prorows,p.proconfig,pg_catalog.pg_get_functiondef(p.oid))
  ORDER BY n.nspname,p.proname,pg_catalog.pg_get_function_identity_arguments(p.oid))::text INTO STRICT catalog_document
 FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace JOIN pg_catalog.pg_roles owner_role ON owner_role.oid=p.proowner
 JOIN pg_catalog.pg_language language_name ON language_name.oid=p.prolang
 WHERE p.oid=ANY(ARRAY[
  'infra.read_paid_reconciliation_runtime_identity_v2()'::regprocedure,
  'infra.enqueue_paid_reconciliation_request_v2(uuid,integer)'::regprocedure,
  'infra.claim_paid_reconciliation_requests_v2(integer,uuid,interval)'::regprocedure,
  'infra.heartbeat_paid_reconciliation_request_v2(uuid,bigint,bytea,bigint,interval)'::regprocedure,
  'infra.mark_paid_reconciliation_resolving_v2(uuid,bigint,bytea,bigint)'::regprocedure,
  'infra.requeue_paid_reconciliation_request_v2(uuid,bigint,bytea,bigint)'::regprocedure,
  'infra.complete_paid_reconciliation_request_v2(uuid,bigint,bytea,bigint)'::regprocedure,
  'infra.terminalize_paid_reconciliation_request_v2(uuid,bigint,bytea,bigint,text)'::regprocedure,
  'infra.advance_paid_reconciliation_primary_epoch_v2(bigint,text)'::regprocedure,
  'payments.process_paid_reconciliation_v2(uuid,integer)'::regprocedure,
  'payments.lock_paid_reconciliation_request_v2(uuid)'::regprocedure,
  'payments.resolve_paid_reconciliation_v2(uuid)'::regprocedure]::oid[]);
 SELECT pg_catalog.jsonb_build_object(
  'function_acl',(SELECT pg_catalog.jsonb_agg(pg_catalog.jsonb_build_array(n.nspname,p.proname,
    pg_catalog.pg_get_function_identity_arguments(p.oid),grantor_role.rolname,COALESCE(grantee.rolname,'PUBLIC'),acl.privilege_type,acl.is_grantable)
    ORDER BY n.nspname,p.proname,pg_catalog.pg_get_function_identity_arguments(p.oid),grantor_role.rolname,COALESCE(grantee.rolname,'PUBLIC'),acl.privilege_type)
   FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace
   CROSS JOIN LATERAL pg_catalog.aclexplode(COALESCE(p.proacl,pg_catalog.acldefault('f',p.proowner))) acl
   JOIN pg_catalog.pg_roles grantor_role ON grantor_role.oid=acl.grantor LEFT JOIN pg_catalog.pg_roles grantee ON grantee.oid=acl.grantee
   WHERE p.oid=ANY(ARRAY['infra.read_paid_reconciliation_runtime_identity_v2()'::regprocedure,'infra.enqueue_paid_reconciliation_request_v2(uuid,integer)'::regprocedure,
    'infra.claim_paid_reconciliation_requests_v2(integer,uuid,interval)'::regprocedure,'infra.heartbeat_paid_reconciliation_request_v2(uuid,bigint,bytea,bigint,interval)'::regprocedure,
    'infra.mark_paid_reconciliation_resolving_v2(uuid,bigint,bytea,bigint)'::regprocedure,'infra.requeue_paid_reconciliation_request_v2(uuid,bigint,bytea,bigint)'::regprocedure,
    'infra.complete_paid_reconciliation_request_v2(uuid,bigint,bytea,bigint)'::regprocedure,'infra.terminalize_paid_reconciliation_request_v2(uuid,bigint,bytea,bigint,text)'::regprocedure,
    'infra.advance_paid_reconciliation_primary_epoch_v2(bigint,text)'::regprocedure,'payments.process_paid_reconciliation_v2(uuid,integer)'::regprocedure,
    'payments.lock_paid_reconciliation_request_v2(uuid)'::regprocedure,'payments.resolve_paid_reconciliation_v2(uuid)'::regprocedure]::oid[])),
  'relation_acl',(SELECT pg_catalog.jsonb_agg(pg_catalog.jsonb_build_array(n.nspname,c.relname,c.relkind,owner_role.rolname,
    grantor_role.rolname,COALESCE(grantee.rolname,'PUBLIC'),acl.privilege_type,acl.is_grantable)
    ORDER BY n.nspname,c.relname,grantor_role.rolname,COALESCE(grantee.rolname,'PUBLIC'),acl.privilege_type)
   FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace JOIN pg_catalog.pg_roles owner_role ON owner_role.oid=c.relowner
   CROSS JOIN LATERAL pg_catalog.aclexplode(COALESCE(c.relacl,pg_catalog.acldefault(CASE WHEN c.relkind='S' THEN 'S'::pg_catalog."char" ELSE 'r'::pg_catalog."char" END,c.relowner))) acl
   JOIN pg_catalog.pg_roles grantor_role ON grantor_role.oid=acl.grantor LEFT JOIN pg_catalog.pg_roles grantee ON grantee.oid=acl.grantee
   WHERE c.oid=ANY(ARRAY['infra.paid_reconciliation_primary_epoch_v2'::regclass,'infra.paid_reconciliation_request_journal_v2'::regclass,
    'infra.paid_reconciliation_request_journal_audit_v2'::regclass,'payments.paid_reconciliation_invocations_v2'::regclass]::oid[])),
  'schema_acl',(SELECT pg_catalog.jsonb_agg(pg_catalog.jsonb_build_array(n.nspname,owner_role.rolname,grantor_role.rolname,COALESCE(grantee.rolname,'PUBLIC'),acl.privilege_type,acl.is_grantable)
    ORDER BY n.nspname,grantor_role.rolname,COALESCE(grantee.rolname,'PUBLIC'),acl.privilege_type) FROM pg_catalog.pg_namespace n JOIN pg_catalog.pg_roles owner_role ON owner_role.oid=n.nspowner
   CROSS JOIN LATERAL pg_catalog.aclexplode(COALESCE(n.nspacl,pg_catalog.acldefault('n',n.nspowner))) acl JOIN pg_catalog.pg_roles grantor_role ON grantor_role.oid=acl.grantor LEFT JOIN pg_catalog.pg_roles grantee ON grantee.oid=acl.grantee
   WHERE n.nspname IN('infra','payments')),
  'column_acl',(SELECT pg_catalog.jsonb_agg(pg_catalog.jsonb_build_array(n.nspname,c.relname,a.attnum,a.attname,a.atttypid,a.attnotnull,a.attisdropped,a.attacl)
    ORDER BY n.nspname,c.relname,a.attnum) FROM pg_catalog.pg_attribute a JOIN pg_catalog.pg_class c ON c.oid=a.attrelid
   JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE c.oid=ANY(ARRAY['infra.paid_reconciliation_primary_epoch_v2'::regclass,
    'infra.paid_reconciliation_request_journal_v2'::regclass,'infra.paid_reconciliation_request_journal_audit_v2'::regclass,
    'payments.paid_reconciliation_invocations_v2'::regclass]::oid[]) AND a.attnum>0),
  'table_security',(SELECT pg_catalog.jsonb_agg(pg_catalog.jsonb_build_array(n.nspname,c.relname,owner_role.rolname,c.relrowsecurity,c.relforcerowsecurity,c.relreplident)
    ORDER BY n.nspname,c.relname) FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
   JOIN pg_catalog.pg_roles owner_role ON owner_role.oid=c.relowner WHERE c.oid=ANY(ARRAY['infra.paid_reconciliation_primary_epoch_v2'::regclass,
    'infra.paid_reconciliation_request_journal_v2'::regclass,'infra.paid_reconciliation_request_journal_audit_v2'::regclass,
    'payments.paid_reconciliation_invocations_v2'::regclass]::oid[])),
  'database_acl',(SELECT pg_catalog.jsonb_agg(pg_catalog.jsonb_build_array(d.datname,owner_role.rolname,d.datallowconn,d.datconnlimit,
    grantor_role.rolname,COALESCE(grantee.rolname,'PUBLIC'),acl.privilege_type,acl.is_grantable) ORDER BY grantor_role.rolname,COALESCE(grantee.rolname,'PUBLIC'),acl.privilege_type)
   FROM pg_catalog.pg_database d JOIN pg_catalog.pg_roles owner_role ON owner_role.oid=d.datdba
   CROSS JOIN LATERAL pg_catalog.aclexplode(COALESCE(d.datacl,pg_catalog.acldefault('d',d.datdba))) acl JOIN pg_catalog.pg_roles grantor_role ON grantor_role.oid=acl.grantor LEFT JOIN pg_catalog.pg_roles grantee ON grantee.oid=acl.grantee
   WHERE d.datname=pg_catalog.current_database()),
  'default_acl',(SELECT COALESCE(pg_catalog.jsonb_agg(pg_catalog.jsonb_build_array(owner_role.rolname,COALESCE(n.nspname,''),d.defaclobjtype,
    grantor_role.rolname,COALESCE(grantee.rolname,'PUBLIC'),acl.privilege_type,acl.is_grantable) ORDER BY owner_role.rolname,COALESCE(n.nspname,''),d.defaclobjtype,
    grantor_role.rolname,COALESCE(grantee.rolname,'PUBLIC'),acl.privilege_type),'[]'::jsonb) FROM pg_catalog.pg_default_acl d JOIN pg_catalog.pg_roles owner_role ON owner_role.oid=d.defaclrole
   LEFT JOIN pg_catalog.pg_namespace n ON n.oid=d.defaclnamespace CROSS JOIN LATERAL pg_catalog.aclexplode(d.defaclacl) acl JOIN pg_catalog.pg_roles grantor_role ON grantor_role.oid=acl.grantor LEFT JOIN pg_catalog.pg_roles grantee ON grantee.oid=acl.grantee
   WHERE n.nspname IN('infra','payments') OR owner_role.rolname IN('w2cpay_table_owner','w2cpay_state_owner','w2cpay_m55_request_dispatcher','w2cpay_m55_reconciler','w2cpay_m55_primary_promoter',
    'w2cpay_m55_dispatcher_login','w2cpay_m55_reconciler_login','w2cpay_m55_primary_promoter_login')),
  'roles',(SELECT pg_catalog.jsonb_agg(pg_catalog.jsonb_build_array(r.rolname,r.rolcanlogin,r.rolinherit,r.rolsuper,r.rolcreatedb,r.rolcreaterole,
    r.rolreplication,r.rolbypassrls,r.rolconnlimit,r.rolvaliduntil,r.rolconfig) ORDER BY r.rolname) FROM pg_catalog.pg_roles r
   WHERE r.rolname IN('w2cpay_table_owner','w2cpay_state_owner','w2cpay_m55_request_dispatcher','w2cpay_m55_reconciler','w2cpay_m55_primary_promoter',
    'w2cpay_m55_dispatcher_login','w2cpay_m55_reconciler_login','w2cpay_m55_primary_promoter_login')),
  'db_role_settings',(SELECT pg_catalog.jsonb_agg(pg_catalog.jsonb_build_array(COALESCE(database_name.datname,''),COALESCE(role_name.rolname,''),s.setconfig)
    ORDER BY COALESCE(database_name.datname,''),COALESCE(role_name.rolname,'')) FROM pg_catalog.pg_db_role_setting s
   LEFT JOIN pg_catalog.pg_database database_name ON database_name.oid=s.setdatabase LEFT JOIN pg_catalog.pg_roles role_name ON role_name.oid=s.setrole
   WHERE role_name.rolname IN('w2cpay_table_owner','w2cpay_state_owner','w2cpay_m55_request_dispatcher','w2cpay_m55_reconciler','w2cpay_m55_primary_promoter',
    'w2cpay_m55_dispatcher_login','w2cpay_m55_reconciler_login','w2cpay_m55_primary_promoter_login') OR s.setdatabase=(SELECT d.oid FROM pg_catalog.pg_database d WHERE d.datname=pg_catalog.current_database())),
  'memberships',(SELECT pg_catalog.jsonb_agg(pg_catalog.jsonb_build_array(member_role.rolname,capability.rolname,grantor_role.rolname,m.admin_option,m.inherit_option,m.set_option)
    ORDER BY member_role.rolname,capability.rolname,grantor_role.rolname) FROM pg_catalog.pg_auth_members m JOIN pg_catalog.pg_roles member_role ON member_role.oid=m.member
    JOIN pg_catalog.pg_roles capability ON capability.oid=m.roleid JOIN pg_catalog.pg_roles grantor_role ON grantor_role.oid=m.grantor WHERE member_role.rolname IN('w2cpay_table_owner','w2cpay_state_owner','w2cpay_m55_request_dispatcher','w2cpay_m55_reconciler','w2cpay_m55_primary_promoter','w2cpay_m55_dispatcher_login','w2cpay_m55_reconciler_login','w2cpay_m55_primary_promoter_login')
     OR capability.rolname IN('w2cpay_table_owner','w2cpay_state_owner','w2cpay_m55_request_dispatcher','w2cpay_m55_reconciler','w2cpay_m55_primary_promoter','w2cpay_m55_dispatcher_login','w2cpay_m55_reconciler_login','w2cpay_m55_primary_promoter_login'))
 )::text INTO STRICT acl_document;
 catalog_digest:=pg_catalog.sha256(pg_catalog.convert_to(catalog_document,'UTF8'));
 acl_digest:=pg_catalog.sha256(pg_catalog.convert_to(acl_document,'UTF8'));
 IF pg_catalog.octet_length(catalog_digest)<>32 OR pg_catalog.octet_length(acl_digest)<>32 THEN RAISE EXCEPTION 'canonical digest length';END IF;
 RAISE NOTICE 'SQL085 catalog_digest=% acl_digest=%',pg_catalog.encode(catalog_digest,'hex'),pg_catalog.encode(acl_digest,'hex');
END $canonical_digest$;

-- PG16 default narrow control/TLS evidence; a revoked builtin must fail here.
DO $builtin$ DECLARE system_id bigint;timeline integer;previous_timeline integer;ssl_rows integer;BEGIN
 SELECT c.system_identifier INTO STRICT system_id FROM pg_catalog.pg_control_system() c;
 SELECT c.timeline_id,c.prev_timeline_id INTO STRICT timeline,previous_timeline FROM pg_catalog.pg_control_checkpoint() c;
 SELECT pg_catalog.count(*) INTO ssl_rows FROM pg_catalog.pg_stat_ssl s WHERE s.pid=pg_catalog.pg_backend_pid();
 IF system_id<=0 OR timeline<=0 OR previous_timeline<0 OR ssl_rows<>1 THEN RAISE EXCEPTION 'control/TLS builtin evidence invalid';END IF;
END $builtin$;
\echo 'SQL085 disposable M55 three-pool startup gate fixture: COMPILE/CATALOG PASS'
