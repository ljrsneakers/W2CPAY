\set ON_ERROR_STOP on
\set QUIET on
\set VERBOSITY terse
\set ECHO none

-- Add-on for the already-provisioned dedicated Schema56 external
-- authorization control database. It reuses the four fixed NOLOGIN roles but
-- keeps SQL-action requests in a separate table and consume function.
SET statement_timeout = '30s';
SET lock_timeout = '5s';
SET idle_in_transaction_session_timeout = '20s';
SET application_name = 'w2cpay/schema56-external-sql-action-authorization-provision';
SET search_path = pg_catalog;

BEGIN;

DO $assert_existing_external_authorization$
DECLARE
    direct_superuser boolean;
    safe_roles integer;
BEGIN
    SELECT role_state.rolsuper
    INTO direct_superuser
    FROM pg_catalog.pg_roles AS role_state
    WHERE role_state.rolname = session_user
      AND current_user = session_user;
    IF direct_superuser IS DISTINCT FROM true THEN
        RAISE EXCEPTION USING ERRCODE='42501',
          MESSAGE='Schema56 SQL action authorization provisioning requires a direct superuser session';
    END IF;
    IF pg_catalog.current_setting('max_prepared_transactions')::integer <> 0 THEN
        RAISE EXCEPTION USING ERRCODE='55000',
          MESSAGE='Schema56 SQL action authorization provisioning requires max_prepared_transactions=0';
    END IF;
    IF pg_catalog.to_regclass('public.schema_migrations') IS NOT NULL THEN
        RAISE EXCEPTION USING ERRCODE='55000',
          MESSAGE='Schema56 SQL action authorization control must not share the W2CPAY application database';
    END IF;
    IF pg_catalog.to_regnamespace('w2cpay_schema56_control') IS NULL
       OR pg_catalog.to_regclass('w2cpay_schema56_control.process_death_authorizations_v1') IS NULL
       OR pg_catalog.to_regprocedure(
            'w2cpay_schema56_control.consume_process_death_authorization_v1(bytea,bytea,bigint,bytea)'
          ) IS NULL THEN
        RAISE EXCEPTION USING ERRCODE='55000',
          MESSAGE='Schema56 SQL action authorization requires the external authorization base';
    END IF;
    IF pg_catalog.to_regclass(
         'w2cpay_schema56_control.process_death_sql_action_authorizations_v1'
       ) IS NOT NULL
       OR pg_catalog.to_regprocedure(
            'w2cpay_schema56_control.consume_process_death_sql_action_authorization_v1(bytea,bytea,bigint,bytea)'
          ) IS NOT NULL THEN
        RAISE EXCEPTION USING ERRCODE='55000',
          MESSAGE='Schema56 SQL action authorization objects already exist';
    END IF;
    SELECT count(*)::integer
    INTO safe_roles
    FROM pg_catalog.pg_roles
    WHERE rolname IN (
        'w2cpay_schema56_control_owner',
        'w2cpay_schema56_authorization_issuer',
        'w2cpay_schema56_authorization_consumer',
        'w2cpay_schema56_authorization_auditor'
    )
      AND NOT rolcanlogin AND NOT rolsuper AND NOT rolinherit
      AND NOT rolcreatedb AND NOT rolcreaterole
      AND NOT rolreplication AND NOT rolbypassrls;
    IF safe_roles <> 4 THEN
        RAISE EXCEPTION USING ERRCODE='55000',
          MESSAGE='Schema56 SQL action authorization role boundary is unsafe';
    END IF;
END
$assert_existing_external_authorization$;

SET LOCAL ROLE w2cpay_schema56_control_owner;

CREATE TABLE w2cpay_schema56_control.process_death_sql_action_authorizations_v1 (
    request_facts_sha256 bytea PRIMARY KEY,
    selector_sha256 bytea NOT NULL,
    stopped_receipt_sha256 bytea NOT NULL,
    manifest_sha256 bytea NOT NULL,
    observation_sha256 bytea NOT NULL,
    action smallint NOT NULL,
    request_id bytea NOT NULL UNIQUE,
    nonce bytea NOT NULL,
    requester_principal_sha256 bytea NOT NULL,
    requested_at_unix bigint NOT NULL,
    expires_at_unix bigint NOT NULL,
    authorization_id bytea NOT NULL UNIQUE,
    security_approver_principal_sha256 bytea NOT NULL,
    security_approval_evidence_sha256 bytea NOT NULL,
    security_approved_at_unix bigint NOT NULL,
    security_expires_at_unix bigint NOT NULL,
    security_approval_facts_sha256 bytea NOT NULL,
    operations_approver_principal_sha256 bytea NOT NULL,
    operations_approval_evidence_sha256 bytea NOT NULL,
    operations_approved_at_unix bigint NOT NULL,
    operations_expires_at_unix bigint NOT NULL,
    operations_approval_facts_sha256 bytea NOT NULL,
    consumer_principal_sha256 bytea NOT NULL,
    external_authority_sha256 bytea NOT NULL,
    admission_closed boolean NOT NULL,
    consumed_at_unix bigint NULL,
    consumed_facts_sha256 bytea NULL,
    CONSTRAINT process_death_sql_action_authorization_digests_32 CHECK (
        octet_length(request_facts_sha256) = 32
        AND octet_length(selector_sha256) = 32
        AND octet_length(stopped_receipt_sha256) = 32
        AND octet_length(manifest_sha256) = 32
        AND octet_length(observation_sha256) = 32
        AND octet_length(request_id) = 32
        AND octet_length(nonce) = 32
        AND octet_length(requester_principal_sha256) = 32
        AND octet_length(authorization_id) = 32
        AND octet_length(security_approver_principal_sha256) = 32
        AND octet_length(security_approval_evidence_sha256) = 32
        AND octet_length(security_approval_facts_sha256) = 32
        AND octet_length(operations_approver_principal_sha256) = 32
        AND octet_length(operations_approval_evidence_sha256) = 32
        AND octet_length(operations_approval_facts_sha256) = 32
        AND octet_length(consumer_principal_sha256) = 32
        AND octet_length(external_authority_sha256) = 32
        AND (consumed_facts_sha256 IS NULL OR octet_length(consumed_facts_sha256) = 32)
    ),
    CONSTRAINT process_death_sql_action_authorization_action CHECK (action IN (1, 2, 3)),
    CONSTRAINT process_death_sql_action_authorization_window CHECK (
        requested_at_unix > 0
        AND expires_at_unix > requested_at_unix
        AND expires_at_unix - requested_at_unix <= 120
        AND security_approved_at_unix >= requested_at_unix
        AND security_expires_at_unix > security_approved_at_unix
        AND security_expires_at_unix <= expires_at_unix
        AND operations_approved_at_unix >= requested_at_unix
        AND operations_expires_at_unix > operations_approved_at_unix
        AND operations_expires_at_unix <= expires_at_unix
    ),
    CONSTRAINT process_death_sql_action_authorization_four_party_separation CHECK (
        requester_principal_sha256 <> security_approver_principal_sha256
        AND requester_principal_sha256 <> operations_approver_principal_sha256
        AND requester_principal_sha256 <> consumer_principal_sha256
        AND security_approver_principal_sha256 <> operations_approver_principal_sha256
        AND security_approver_principal_sha256 <> consumer_principal_sha256
        AND operations_approver_principal_sha256 <> consumer_principal_sha256
        AND security_approval_evidence_sha256 <> operations_approval_evidence_sha256
    ),
    CONSTRAINT process_death_sql_action_authorization_admission_closed CHECK (admission_closed),
    CONSTRAINT process_death_sql_action_authorization_consumption_pair CHECK (
        (consumed_at_unix IS NULL AND consumed_facts_sha256 IS NULL)
        OR (
            consumed_at_unix >= requested_at_unix
            AND consumed_at_unix < expires_at_unix
            AND consumed_facts_sha256 IS NOT NULL
        )
    )
);

CREATE FUNCTION w2cpay_schema56_control.consume_process_death_sql_action_authorization_v1(
    expected_request_id bytea,
    expected_request_facts_sha256 bytea,
    new_consumed_at_unix bigint,
    new_consumed_facts_sha256 bytea
) RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE
    affected bigint;
BEGIN
    IF octet_length(expected_request_id) <> 32
       OR octet_length(expected_request_facts_sha256) <> 32
       OR octet_length(new_consumed_facts_sha256) <> 32
       OR new_consumed_at_unix <= 0 THEN
        RETURN false;
    END IF;
    WITH candidate AS MATERIALIZED (
        SELECT ctid
        FROM w2cpay_schema56_control.process_death_sql_action_authorizations_v1
        WHERE request_id = expected_request_id
          AND request_facts_sha256 = expected_request_facts_sha256
          AND consumed_at_unix IS NULL
          AND consumed_facts_sha256 IS NULL
          AND requested_at_unix <= new_consumed_at_unix
          AND expires_at_unix > new_consumed_at_unix
        FOR UPDATE
    ), updated AS (
        UPDATE w2cpay_schema56_control.process_death_sql_action_authorizations_v1 AS target_row
        SET consumed_at_unix = new_consumed_at_unix,
            consumed_facts_sha256 = new_consumed_facts_sha256
        WHERE target_row.ctid IN (SELECT candidate.ctid FROM candidate)
          AND (SELECT count(*) FROM candidate) = 1
        RETURNING 1
    )
    SELECT count(*) INTO affected FROM updated;
    RETURN affected = 1;
END
$function$;

RESET ROLE;

REVOKE ALL ON TABLE
    w2cpay_schema56_control.process_death_sql_action_authorizations_v1
FROM PUBLIC;
REVOKE ALL ON FUNCTION
    w2cpay_schema56_control.consume_process_death_sql_action_authorization_v1(
        bytea, bytea, bigint, bytea
    )
FROM PUBLIC;

GRANT INSERT (
    request_facts_sha256, selector_sha256, stopped_receipt_sha256,
    manifest_sha256, observation_sha256, action, request_id, nonce,
    requester_principal_sha256, requested_at_unix, expires_at_unix,
    authorization_id, security_approver_principal_sha256,
    security_approval_evidence_sha256, security_approved_at_unix,
    security_expires_at_unix, security_approval_facts_sha256,
    operations_approver_principal_sha256,
    operations_approval_evidence_sha256, operations_approved_at_unix,
    operations_expires_at_unix, operations_approval_facts_sha256,
    consumer_principal_sha256, external_authority_sha256, admission_closed
) ON TABLE w2cpay_schema56_control.process_death_sql_action_authorizations_v1
TO w2cpay_schema56_authorization_issuer;

GRANT SELECT ON TABLE
    w2cpay_schema56_control.process_death_sql_action_authorizations_v1
TO w2cpay_schema56_authorization_consumer,
   w2cpay_schema56_authorization_auditor;
GRANT EXECUTE ON FUNCTION
    w2cpay_schema56_control.consume_process_death_sql_action_authorization_v1(
        bytea, bytea, bigint, bytea
    )
TO w2cpay_schema56_authorization_consumer;

COMMIT;

\echo 'SCHEMA56_EXTERNAL_SQL_ACTION_AUTHORIZATION_PROVISIONED|ROLES_CREATED=0|TABLES=1|FUNCTIONS=1'
