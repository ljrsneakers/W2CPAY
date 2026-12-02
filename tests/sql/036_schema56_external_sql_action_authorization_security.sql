\set ON_ERROR_STOP on
\set QUIET on
\set VERBOSITY terse
\set ECHO none

SET statement_timeout = '15s';
SET lock_timeout = '5s';
SET search_path = pg_catalog;

DO $security$
DECLARE
    unsafe integer;
BEGIN
    SELECT count(*)::integer
    INTO unsafe
    FROM pg_catalog.pg_roles
    WHERE rolname IN (
        'w2cpay_schema56_control_owner',
        'w2cpay_schema56_authorization_issuer',
        'w2cpay_schema56_authorization_consumer',
        'w2cpay_schema56_authorization_auditor'
    )
      AND (rolcanlogin OR rolsuper OR rolinherit OR rolcreatedb OR rolcreaterole
           OR rolreplication OR rolbypassrls);
    IF unsafe <> 0 THEN
        RAISE EXCEPTION USING ERRCODE='55000',
          MESSAGE='SQL action authorization role attributes are unsafe';
    END IF;
    IF pg_catalog.has_table_privilege(
         'public',
         'w2cpay_schema56_control.process_death_sql_action_authorizations_v1',
         'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER'
       ) THEN
        RAISE EXCEPTION USING ERRCODE='55000',
          MESSAGE='PUBLIC reached SQL action authorization rows';
    END IF;
    IF pg_catalog.has_table_privilege(
         'w2cpay_schema56_authorization_issuer',
         'w2cpay_schema56_control.process_death_sql_action_authorizations_v1',
         'SELECT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER'
       ) OR NOT pg_catalog.has_column_privilege(
         'w2cpay_schema56_authorization_issuer',
         'w2cpay_schema56_control.process_death_sql_action_authorizations_v1',
         'observation_sha256', 'INSERT'
       ) OR pg_catalog.has_function_privilege(
         'w2cpay_schema56_authorization_issuer',
         'w2cpay_schema56_control.consume_process_death_sql_action_authorization_v1(bytea,bytea,bigint,bytea)',
         'EXECUTE'
       ) THEN
        RAISE EXCEPTION USING ERRCODE='55000',
          MESSAGE='SQL action authorization issuer boundary is unsafe';
    END IF;
    IF NOT pg_catalog.has_table_privilege(
         'w2cpay_schema56_authorization_consumer',
         'w2cpay_schema56_control.process_death_sql_action_authorizations_v1',
         'SELECT'
       ) OR pg_catalog.has_table_privilege(
         'w2cpay_schema56_authorization_consumer',
         'w2cpay_schema56_control.process_death_sql_action_authorizations_v1',
         'INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER'
       ) OR NOT pg_catalog.has_function_privilege(
         'w2cpay_schema56_authorization_consumer',
         'w2cpay_schema56_control.consume_process_death_sql_action_authorization_v1(bytea,bytea,bigint,bytea)',
         'EXECUTE'
       ) THEN
        RAISE EXCEPTION USING ERRCODE='55000',
          MESSAGE='SQL action authorization consumer boundary is unsafe';
    END IF;
    IF NOT pg_catalog.has_table_privilege(
         'w2cpay_schema56_authorization_auditor',
         'w2cpay_schema56_control.process_death_sql_action_authorizations_v1',
         'SELECT'
       ) OR pg_catalog.has_table_privilege(
         'w2cpay_schema56_authorization_auditor',
         'w2cpay_schema56_control.process_death_sql_action_authorizations_v1',
         'INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER'
       ) OR pg_catalog.has_function_privilege(
         'w2cpay_schema56_authorization_auditor',
         'w2cpay_schema56_control.consume_process_death_sql_action_authorization_v1(bytea,bytea,bigint,bytea)',
         'EXECUTE'
       ) THEN
        RAISE EXCEPTION USING ERRCODE='55000',
          MESSAGE='SQL action authorization auditor boundary is unsafe';
    END IF;
END
$security$;

SET ROLE w2cpay_schema56_authorization_consumer;
DO $consumer$
BEGIN
    IF w2cpay_schema56_control.consume_process_death_sql_action_authorization_v1(
         decode(repeat('00', 32), 'hex'),
         decode(repeat('00', 32), 'hex'),
         1,
         decode(repeat('00', 32), 'hex')
       ) THEN
        RAISE EXCEPTION USING ERRCODE='55000',
          MESSAGE='SQL action authorization invalid consume unexpectedly succeeded';
    END IF;
END
$consumer$;
RESET ROLE;

\echo 'SCHEMA56_EXTERNAL_SQL_ACTION_AUTHORIZATION_SECURITY_OK|1'
