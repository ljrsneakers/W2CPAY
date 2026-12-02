\set ON_ERROR_STOP on
-- MODEL ONLY: real cluster roles, but fixture-suffixed to avoid production-name
-- collisions. Run only in the guarded disposable PG16 database/cluster.
DO $guard$ BEGIN
 IF current_setting('server_version_num')::int NOT BETWEEN 160000 AND 169999 THEN RAISE EXCEPTION 'PG16 required';END IF;
 IF current_database()<>'w2cpay_m55_journal_acl_fixture' THEN RAISE EXCEPTION 'wrong disposable DB';END IF;
 IF current_setting('w2cpay.fixture_mode',true) IS DISTINCT FROM 'role_acl' THEN RAISE EXCEPTION 'fixture GUC missing';END IF;
END $guard$;

BEGIN;
DO $absence$ DECLARE r text;BEGIN
 IF to_regnamespace('m55_journal_acl_fixture') IS NOT NULL THEN RAISE EXCEPTION 'fixture schema already exists';END IF;
 FOREACH r IN ARRAY ARRAY[
  'w2cpay_m55_acl_dispatcher_login','w2cpay_m55_acl_reconciler_login',
  'w2cpay_m55_acl_promoter_login','w2cpay_m55_acl_outsider_login',
  'w2cpay_m55_request_dispatcher__acl_fixture','w2cpay_m55_reconciler__acl_fixture',
  'w2cpay_m55_primary_promoter__acl_fixture','w2cpay_m55_journal_owner__acl_fixture',
  'w2cpay_m55_payment_owner__acl_fixture','w2cpay_m55_epoch_owner__acl_fixture'] LOOP
  IF EXISTS(SELECT 1 FROM pg_roles WHERE rolname=r) THEN RAISE EXCEPTION 'fixture role already exists: %',r;END IF;
 END LOOP;
END $absence$;

DO $roles$ DECLARE p text;BEGIN
 CREATE ROLE w2cpay_m55_request_dispatcher__acl_fixture NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
 CREATE ROLE w2cpay_m55_reconciler__acl_fixture NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
 CREATE ROLE w2cpay_m55_primary_promoter__acl_fixture NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
 CREATE ROLE w2cpay_m55_journal_owner__acl_fixture NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
 CREATE ROLE w2cpay_m55_payment_owner__acl_fixture NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
 CREATE ROLE w2cpay_m55_epoch_owner__acl_fixture NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
 p:=encode(public.gen_random_bytes(24),'hex');EXECUTE format('CREATE ROLE w2cpay_m55_acl_dispatcher_login LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS CONNECTION LIMIT 5 VALID UNTIL %L PASSWORD %L',clock_timestamp()+interval '1 day',p);
 p:=encode(public.gen_random_bytes(24),'hex');EXECUTE format('CREATE ROLE w2cpay_m55_acl_reconciler_login LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS CONNECTION LIMIT 5 VALID UNTIL %L PASSWORD %L',clock_timestamp()+interval '1 day',p);
 p:=encode(public.gen_random_bytes(24),'hex');EXECUTE format('CREATE ROLE w2cpay_m55_acl_promoter_login LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS CONNECTION LIMIT 5 VALID UNTIL %L PASSWORD %L',clock_timestamp()+interval '1 day',p);
 p:=encode(public.gen_random_bytes(24),'hex');EXECUTE format('CREATE ROLE w2cpay_m55_acl_outsider_login LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS CONNECTION LIMIT 5 VALID UNTIL %L PASSWORD %L',clock_timestamp()+interval '1 day',p);
END $roles$;
ALTER ROLE w2cpay_m55_request_dispatcher__acl_fixture SET search_path=pg_catalog;
ALTER ROLE w2cpay_m55_reconciler__acl_fixture SET search_path=pg_catalog;
ALTER ROLE w2cpay_m55_primary_promoter__acl_fixture SET search_path=pg_catalog;
ALTER ROLE w2cpay_m55_journal_owner__acl_fixture SET search_path=pg_catalog;
ALTER ROLE w2cpay_m55_payment_owner__acl_fixture SET search_path=pg_catalog;
ALTER ROLE w2cpay_m55_epoch_owner__acl_fixture SET search_path=pg_catalog;
ALTER ROLE w2cpay_m55_acl_dispatcher_login SET search_path=pg_catalog;
ALTER ROLE w2cpay_m55_acl_reconciler_login SET search_path=pg_catalog;
ALTER ROLE w2cpay_m55_acl_promoter_login SET search_path=pg_catalog;
ALTER ROLE w2cpay_m55_acl_outsider_login SET search_path=pg_catalog;
GRANT w2cpay_m55_request_dispatcher__acl_fixture TO w2cpay_m55_acl_dispatcher_login WITH ADMIN FALSE, INHERIT TRUE, SET FALSE;
GRANT w2cpay_m55_reconciler__acl_fixture TO w2cpay_m55_acl_reconciler_login WITH ADMIN FALSE, INHERIT TRUE, SET FALSE;
GRANT w2cpay_m55_primary_promoter__acl_fixture TO w2cpay_m55_acl_promoter_login WITH ADMIN FALSE, INHERIT TRUE, SET FALSE;

CREATE SCHEMA m55_journal_acl_fixture;
REVOKE ALL ON SCHEMA m55_journal_acl_fixture FROM PUBLIC;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
CREATE TABLE m55_journal_acl_fixture.journal_model(id uuid PRIMARY KEY,state text NOT NULL);
CREATE TABLE m55_journal_acl_fixture.invocation_ledger_model(id uuid PRIMARY KEY,result_digest bytea NOT NULL);
CREATE TABLE m55_journal_acl_fixture.primary_epoch_model(singleton boolean PRIMARY KEY,epoch bigint NOT NULL);
CREATE TABLE m55_journal_acl_fixture.audit_model(id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,event text NOT NULL);
INSERT INTO m55_journal_acl_fixture.primary_epoch_model VALUES(true,1);
ALTER TABLE m55_journal_acl_fixture.journal_model OWNER TO w2cpay_m55_journal_owner__acl_fixture;
ALTER TABLE m55_journal_acl_fixture.audit_model OWNER TO w2cpay_m55_journal_owner__acl_fixture;
ALTER TABLE m55_journal_acl_fixture.invocation_ledger_model OWNER TO w2cpay_m55_payment_owner__acl_fixture;
ALTER TABLE m55_journal_acl_fixture.primary_epoch_model OWNER TO w2cpay_m55_epoch_owner__acl_fixture;

CREATE FUNCTION m55_journal_acl_fixture.enqueue_paid_reconciliation_request_v2(uuid,integer) RETURNS text LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,m55_journal_acl_fixture AS $$SELECT 'ENQUEUED'::text$$;
CREATE FUNCTION m55_journal_acl_fixture.claim_paid_reconciliation_requests_v2(integer,uuid,interval) RETURNS text LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,m55_journal_acl_fixture AS $$SELECT 'CLAIMED'::text$$;
CREATE FUNCTION m55_journal_acl_fixture.heartbeat_paid_reconciliation_request_v2(uuid,bigint,bytea,bigint,interval) RETURNS text LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,m55_journal_acl_fixture AS $$SELECT 'EXTENDED'::text$$;
CREATE FUNCTION m55_journal_acl_fixture.mark_paid_reconciliation_resolving_v2(uuid,bigint,bytea,bigint) RETURNS text LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,m55_journal_acl_fixture AS $$SELECT 'MARKED'::text$$;
CREATE FUNCTION m55_journal_acl_fixture.requeue_paid_reconciliation_request_v2(uuid,bigint,bytea,bigint) RETURNS text LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,m55_journal_acl_fixture AS $$SELECT 'REQUEUED'::text$$;
CREATE FUNCTION m55_journal_acl_fixture.complete_paid_reconciliation_request_v2(uuid,bigint,bytea,bigint) RETURNS text LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,m55_journal_acl_fixture AS $$SELECT 'COMPLETED'::text$$;
CREATE FUNCTION m55_journal_acl_fixture.terminalize_paid_reconciliation_request_v2(uuid,bigint,bytea,bigint,text) RETURNS text LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,m55_journal_acl_fixture AS $$SELECT 'TERMINALIZED'::text$$;
CREATE FUNCTION m55_journal_acl_fixture.process_paid_reconciliation_v2(uuid,integer) RETURNS text LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,m55_journal_acl_fixture AS $$SELECT 'PROCESSED'::text$$;
CREATE FUNCTION m55_journal_acl_fixture.resolve_paid_reconciliation_v2(uuid) RETURNS text LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,m55_journal_acl_fixture AS $$SELECT 'ABSENT'::text$$;
CREATE FUNCTION m55_journal_acl_fixture.advance_paid_reconciliation_primary_epoch_v2(bigint,text) RETURNS bigint LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,m55_journal_acl_fixture AS $$UPDATE m55_journal_acl_fixture.primary_epoch_model SET epoch=epoch+1 WHERE singleton RETURNING epoch$$;
DO $owners$ DECLARE p regprocedure;BEGIN
 FOR p IN SELECT oid::regprocedure FROM pg_proc WHERE pronamespace='m55_journal_acl_fixture'::regnamespace LOOP
  IF p::text LIKE '%process_paid_reconciliation_v2%' OR p::text LIKE '%resolve_paid_reconciliation_v2%' THEN EXECUTE format('ALTER FUNCTION %s OWNER TO w2cpay_m55_payment_owner__acl_fixture',p);
  ELSIF p::text LIKE '%advance_paid_reconciliation_primary_epoch_v2%' THEN EXECUTE format('ALTER FUNCTION %s OWNER TO w2cpay_m55_epoch_owner__acl_fixture',p);
  ELSE EXECUTE format('ALTER FUNCTION %s OWNER TO w2cpay_m55_journal_owner__acl_fixture',p);END IF;
 END LOOP;
END $owners$;

REVOKE ALL ON ALL TABLES IN SCHEMA m55_journal_acl_fixture FROM PUBLIC;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA m55_journal_acl_fixture FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA m55_journal_acl_fixture FROM PUBLIC;
GRANT USAGE ON SCHEMA m55_journal_acl_fixture TO
 w2cpay_m55_request_dispatcher__acl_fixture,w2cpay_m55_reconciler__acl_fixture,
 w2cpay_m55_primary_promoter__acl_fixture,w2cpay_m55_journal_owner__acl_fixture,
 w2cpay_m55_payment_owner__acl_fixture,w2cpay_m55_epoch_owner__acl_fixture;
GRANT EXECUTE ON FUNCTION m55_journal_acl_fixture.enqueue_paid_reconciliation_request_v2(uuid,integer),m55_journal_acl_fixture.claim_paid_reconciliation_requests_v2(integer,uuid,interval),m55_journal_acl_fixture.heartbeat_paid_reconciliation_request_v2(uuid,bigint,bytea,bigint,interval),m55_journal_acl_fixture.mark_paid_reconciliation_resolving_v2(uuid,bigint,bytea,bigint),m55_journal_acl_fixture.requeue_paid_reconciliation_request_v2(uuid,bigint,bytea,bigint),m55_journal_acl_fixture.complete_paid_reconciliation_request_v2(uuid,bigint,bytea,bigint),m55_journal_acl_fixture.terminalize_paid_reconciliation_request_v2(uuid,bigint,bytea,bigint,text)
 TO w2cpay_m55_request_dispatcher__acl_fixture;
GRANT EXECUTE ON FUNCTION m55_journal_acl_fixture.process_paid_reconciliation_v2(uuid,integer),m55_journal_acl_fixture.resolve_paid_reconciliation_v2(uuid)
 TO w2cpay_m55_reconciler__acl_fixture;
GRANT EXECUTE ON FUNCTION m55_journal_acl_fixture.advance_paid_reconciliation_primary_epoch_v2(bigint,text)
 TO w2cpay_m55_primary_promoter__acl_fixture;

DO $audit$
DECLARE r record;bad int;BEGIN
 FOR r IN SELECT * FROM pg_roles WHERE rolname LIKE 'w2cpay_m55%__acl_fixture' LOOP
  IF r.rolcanlogin OR r.rolinherit OR r.rolsuper OR r.rolcreatedb OR r.rolcreaterole OR r.rolreplication OR r.rolbypassrls OR r.rolconnlimit<>-1 THEN RAISE EXCEPTION 'capability/owner attrs widened: %',r.rolname;END IF;
 END LOOP;
 FOR r IN SELECT * FROM pg_roles WHERE rolname LIKE 'w2cpay_m55_acl_%_login' LOOP
  IF NOT r.rolcanlogin OR NOT r.rolinherit OR r.rolsuper OR r.rolcreatedb OR r.rolcreaterole OR r.rolreplication OR r.rolbypassrls OR r.rolconnlimit<>5 OR r.rolvaliduntil IS NULL OR r.rolvaliduntil<=clock_timestamp() OR r.rolvaliduntil>clock_timestamp()+interval '2 days' THEN RAISE EXCEPTION 'login attrs invalid: %',r.rolname;END IF;
 END LOOP;
 SELECT count(*) INTO bad FROM pg_auth_members m JOIN pg_roles member ON member.oid=m.member
  WHERE member.rolname LIKE 'w2cpay_m55_acl_%_login' AND (m.admin_option OR NOT m.inherit_option OR m.set_option);
 IF bad<>0 THEN RAISE EXCEPTION 'membership options widened';END IF;
 IF (SELECT count(*) FROM pg_auth_members m JOIN pg_roles member ON member.oid=m.member WHERE member.rolname LIKE 'w2cpay_m55_acl_%_login')<>3 THEN RAISE EXCEPTION 'unexpected role graph';END IF;
 IF EXISTS(SELECT 1 FROM pg_authid a WHERE a.rolname LIKE 'w2cpay_m55%__acl_fixture' AND a.rolpassword IS NOT NULL) OR
  (SELECT count(*) FROM pg_authid a WHERE a.rolname LIKE 'w2cpay_m55_acl_%_login' AND a.rolpassword LIKE 'SCRAM-SHA-256$%')<>4 THEN RAISE EXCEPTION 'password contract mismatch';END IF;
 IF (SELECT count(*) FROM pg_db_role_setting s JOIN pg_roles rr ON rr.oid=s.setrole
  WHERE s.setdatabase=0 AND rr.rolname LIKE 'w2cpay_m55%' AND s.setconfig=ARRAY['search_path=pg_catalog']::text[])<>10 THEN RAISE EXCEPTION 'role config mismatch';END IF;
 IF EXISTS(SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='m55_journal_acl_fixture'
  AND (NOT p.prosecdef OR p.proconfig IS DISTINCT FROM ARRAY['search_path=pg_catalog, m55_journal_acl_fixture']::text[] OR
   p.pronargdefaults<>0 OR p.provariadic<>0 OR p.proowner::regrole::text<>
    CASE WHEN p.proname IN('process_paid_reconciliation_v2','resolve_paid_reconciliation_v2') THEN 'w2cpay_m55_payment_owner__acl_fixture'
         WHEN p.proname='advance_paid_reconciliation_primary_epoch_v2' THEN 'w2cpay_m55_epoch_owner__acl_fixture'
         ELSE 'w2cpay_m55_journal_owner__acl_fixture' END)) THEN RAISE EXCEPTION 'function security/owner config mismatch';END IF;
 IF EXISTS(SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='m55_journal_acl_fixture'
  GROUP BY p.proname HAVING count(*)<>1) THEN RAISE EXCEPTION 'function overload exists';END IF;
 IF has_schema_privilege('public','m55_journal_acl_fixture','USAGE') THEN RAISE EXCEPTION 'PUBLIC schema usage';END IF;
 IF has_schema_privilege('public','public','CREATE') OR EXISTS(SELECT 1 FROM pg_roles rr WHERE
  (rr.rolname LIKE 'w2cpay_m55_acl_%_login' OR rr.rolname LIKE 'w2cpay_m55%__acl_fixture') AND
  (has_schema_privilege(rr.rolname,'public','CREATE') OR has_schema_privilege(rr.rolname,'m55_journal_acl_fixture','CREATE'))) THEN RAISE EXCEPTION 'schema CREATE widened';END IF;
 IF EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace CROSS JOIN LATERAL aclexplode(c.relacl) a
  WHERE n.nspname='m55_journal_acl_fixture' AND a.grantee=0) THEN RAISE EXCEPTION 'PUBLIC relation/sequence ACL';END IF;
 IF EXISTS(SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace CROSS JOIN LATERAL aclexplode(p.proacl) a
  WHERE n.nspname='m55_journal_acl_fixture' AND a.grantee=0) THEN RAISE EXCEPTION 'PUBLIC function ACL';END IF;
 IF (SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace CROSS JOIN LATERAL aclexplode(p.proacl) a
  WHERE n.nspname='m55_journal_acl_fixture' AND a.privilege_type='EXECUTE')<>20 OR
  EXISTS(SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace CROSS JOIN LATERAL aclexplode(p.proacl) a
   JOIN pg_roles g ON g.oid=a.grantee WHERE n.nspname='m55_journal_acl_fixture' AND g.rolname<>
    CASE WHEN p.proname IN('process_paid_reconciliation_v2','resolve_paid_reconciliation_v2') THEN 'w2cpay_m55_reconciler__acl_fixture'
         WHEN p.proname='advance_paid_reconciliation_primary_epoch_v2' THEN 'w2cpay_m55_primary_promoter__acl_fixture'
         ELSE 'w2cpay_m55_request_dispatcher__acl_fixture' END
    AND g.rolname<>CASE WHEN p.proname IN('process_paid_reconciliation_v2','resolve_paid_reconciliation_v2') THEN 'w2cpay_m55_payment_owner__acl_fixture'
         WHEN p.proname='advance_paid_reconciliation_primary_epoch_v2' THEN 'w2cpay_m55_epoch_owner__acl_fixture'
         ELSE 'w2cpay_m55_journal_owner__acl_fixture' END) THEN RAISE EXCEPTION 'function allowlist not exact';END IF;
 -- Exact separation, including transitive LOGIN privileges.
 IF NOT has_function_privilege('w2cpay_m55_acl_dispatcher_login','m55_journal_acl_fixture.claim_paid_reconciliation_requests_v2(integer,uuid,interval)','EXECUTE') OR
  has_function_privilege('w2cpay_m55_acl_dispatcher_login','m55_journal_acl_fixture.process_paid_reconciliation_v2(uuid,integer)','EXECUTE') OR
  has_function_privilege('w2cpay_m55_acl_dispatcher_login','m55_journal_acl_fixture.advance_paid_reconciliation_primary_epoch_v2(bigint,text)','EXECUTE') THEN RAISE EXCEPTION 'dispatcher separation failed';END IF;
 IF NOT has_function_privilege('w2cpay_m55_acl_reconciler_login','m55_journal_acl_fixture.process_paid_reconciliation_v2(uuid,integer)','EXECUTE') OR
  has_function_privilege('w2cpay_m55_acl_reconciler_login','m55_journal_acl_fixture.claim_paid_reconciliation_requests_v2(integer,uuid,interval)','EXECUTE') OR
  has_function_privilege('w2cpay_m55_acl_reconciler_login','m55_journal_acl_fixture.advance_paid_reconciliation_primary_epoch_v2(bigint,text)','EXECUTE') THEN RAISE EXCEPTION 'reconciler separation failed';END IF;
 IF NOT has_function_privilege('w2cpay_m55_acl_promoter_login','m55_journal_acl_fixture.advance_paid_reconciliation_primary_epoch_v2(bigint,text)','EXECUTE') OR
  has_function_privilege('w2cpay_m55_acl_promoter_login','m55_journal_acl_fixture.claim_paid_reconciliation_requests_v2(integer,uuid,interval)','EXECUTE') OR
  has_function_privilege('w2cpay_m55_acl_promoter_login','m55_journal_acl_fixture.process_paid_reconciliation_v2(uuid,integer)','EXECUTE') THEN RAISE EXCEPTION 'promotion separation failed';END IF;
 IF EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='m55_journal_acl_fixture'
  AND c.relkind='r' AND (has_table_privilege('w2cpay_m55_acl_dispatcher_login',c.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER') OR
   has_table_privilege('w2cpay_m55_acl_reconciler_login',c.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER') OR
   has_table_privilege('w2cpay_m55_acl_promoter_login',c.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER') OR
   has_any_column_privilege('w2cpay_m55_acl_dispatcher_login',c.oid,'SELECT,INSERT,UPDATE,REFERENCES') OR
   has_any_column_privilege('w2cpay_m55_acl_reconciler_login',c.oid,'SELECT,INSERT,UPDATE,REFERENCES') OR
   has_any_column_privilege('w2cpay_m55_acl_promoter_login',c.oid,'SELECT,INSERT,UPDATE,REFERENCES'))) THEN RAISE EXCEPTION 'runtime relation/column privilege';END IF;
 IF EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='m55_journal_acl_fixture' AND c.relkind='S' AND
  (has_sequence_privilege('w2cpay_m55_acl_dispatcher_login',c.oid,'USAGE,SELECT,UPDATE') OR
   has_sequence_privilege('w2cpay_m55_acl_reconciler_login',c.oid,'USAGE,SELECT,UPDATE') OR
   has_sequence_privilege('w2cpay_m55_acl_promoter_login',c.oid,'USAGE,SELECT,UPDATE'))) THEN RAISE EXCEPTION 'runtime sequence privilege';END IF;
 IF has_schema_privilege('w2cpay_m55_acl_outsider_login','m55_journal_acl_fixture','USAGE') OR
  has_function_privilege('w2cpay_m55_acl_outsider_login','m55_journal_acl_fixture.process_paid_reconciliation_v2(uuid,integer)','EXECUTE') THEN RAISE EXCEPTION 'outsider privilege';END IF;
END $audit$;

COMMIT;

SET SESSION AUTHORIZATION w2cpay_m55_acl_dispatcher_login;
SELECT m55_journal_acl_fixture.enqueue_paid_reconciliation_request_v2('83000000-0000-7000-8000-000000000001',10);
DO $set_denied$ DECLARE target text;denied boolean;BEGIN FOREACH target IN ARRAY ARRAY[
 'w2cpay_m55_request_dispatcher__acl_fixture','w2cpay_m55_reconciler__acl_fixture','w2cpay_m55_primary_promoter__acl_fixture',
 'w2cpay_m55_journal_owner__acl_fixture','w2cpay_m55_payment_owner__acl_fixture','w2cpay_m55_epoch_owner__acl_fixture'] LOOP
 denied:=false;BEGIN EXECUTE format('SET ROLE %I',target);EXECUTE 'RESET ROLE';EXCEPTION WHEN insufficient_privilege THEN denied:=true;END;
 IF NOT denied THEN RAISE EXCEPTION 'dispatcher LOGIN SET ROLE unexpectedly succeeded: %',target;END IF;END LOOP;END $set_denied$;
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION w2cpay_m55_acl_reconciler_login;
SELECT m55_journal_acl_fixture.process_paid_reconciliation_v2('83000000-0000-7000-8000-000000000001',10);
DO $set_denied$ DECLARE target text;denied boolean;BEGIN FOREACH target IN ARRAY ARRAY[
 'w2cpay_m55_request_dispatcher__acl_fixture','w2cpay_m55_reconciler__acl_fixture','w2cpay_m55_primary_promoter__acl_fixture',
 'w2cpay_m55_journal_owner__acl_fixture','w2cpay_m55_payment_owner__acl_fixture','w2cpay_m55_epoch_owner__acl_fixture'] LOOP
 denied:=false;BEGIN EXECUTE format('SET ROLE %I',target);EXECUTE 'RESET ROLE';EXCEPTION WHEN insufficient_privilege THEN denied:=true;END;
 IF NOT denied THEN RAISE EXCEPTION 'reconciler LOGIN SET ROLE unexpectedly succeeded: %',target;END IF;END LOOP;END $set_denied$;
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION w2cpay_m55_acl_promoter_login;
SELECT m55_journal_acl_fixture.advance_paid_reconciliation_primary_epoch_v2(1,'fixture promotion');
DO $set_denied$ DECLARE target text;denied boolean;BEGIN FOREACH target IN ARRAY ARRAY[
 'w2cpay_m55_request_dispatcher__acl_fixture','w2cpay_m55_reconciler__acl_fixture','w2cpay_m55_primary_promoter__acl_fixture',
 'w2cpay_m55_journal_owner__acl_fixture','w2cpay_m55_payment_owner__acl_fixture','w2cpay_m55_epoch_owner__acl_fixture'] LOOP
 denied:=false;BEGIN EXECUTE format('SET ROLE %I',target);EXECUTE 'RESET ROLE';EXCEPTION WHEN insufficient_privilege THEN denied:=true;END;
 IF NOT denied THEN RAISE EXCEPTION 'promoter LOGIN SET ROLE unexpectedly succeeded: %',target;END IF;END LOOP;END $set_denied$;
RESET SESSION AUTHORIZATION;
\echo 'SQL083 disposable non-superuser role and ACL fixture: PASS'
