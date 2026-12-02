\set ON_ERROR_STOP on
\set QUIET on
\set VERBOSITY terse
\set ECHO none

-- One-shot bootstrap for a dedicated external Schema56 authorization control
-- database. This must never be run in the W2CPAY application database. It
-- creates no LOGIN and grants no role membership; credential issuance and
-- membership remain an external operator responsibility.
SET statement_timeout = '30s';
SET lock_timeout = '5s';
SET idle_in_transaction_session_timeout = '20s';
SET application_name = 'w2cpay/schema56-external-authorization-provision';
SET search_path = pg_catalog;

BEGIN;

DO $assert_fresh_external_database$
DECLARE
    direct_superuser boolean;
    managed_role_count integer;
BEGIN
    SELECT role_state.rolsuper
    INTO direct_superuser
    FROM pg_catalog.pg_roles AS role_state
    WHERE role_state.rolname = session_user
      AND current_user = session_user;
    IF direct_superuser IS DISTINCT FROM true THEN
        RAISE EXCEPTION USING ERRCODE='42501',
          MESSAGE='Schema56 external authorization provisioning requires a direct superuser session';
    END IF;
    IF pg_catalog.current_setting('max_prepared_transactions')::integer <> 0 THEN
        RAISE EXCEPTION USING ERRCODE='55000',
          MESSAGE='Schema56 external authorization provisioning requires max_prepared_transactions=0';
    END IF;
    IF pg_catalog.to_regclass('public.schema_migrations') IS NOT NULL THEN
        RAISE EXCEPTION USING ERRCODE='55000',
          MESSAGE='Schema56 external authorization control must not share the W2CPAY application database';
    END IF;
    IF pg_catalog.to_regnamespace('w2cpay_schema56_control') IS NOT NULL THEN
        RAISE EXCEPTION USING ERRCODE='55000',
          MESSAGE='Schema56 external authorization namespace already exists';
    END IF;
    SELECT count(*)::integer
    INTO managed_role_count
    FROM pg_catalog.pg_roles
    WHERE rolname IN (
        'w2cpay_schema56_control_owner',
        'w2cpay_schema56_authorization_issuer',
        'w2cpay_schema56_authorization_consumer',
        'w2cpay_schema56_authorization_auditor'
    );
    IF managed_role_count <> 0 THEN
        RAISE EXCEPTION USING ERRCODE='55000',
          MESSAGE='Schema56 external authorization managed roles already exist';
    END IF;
END
$assert_fresh_external_database$;

CREATE ROLE w2cpay_schema56_control_owner
    NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE w2cpay_schema56_authorization_issuer
    NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE w2cpay_schema56_authorization_consumer
    NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE w2cpay_schema56_authorization_auditor
    NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;

DO $database_acl$
BEGIN
    EXECUTE pg_catalog.format(
        'REVOKE CONNECT, TEMPORARY ON DATABASE %I FROM PUBLIC', current_database()
    );
    EXECUTE pg_catalog.format(
        'REVOKE CREATE ON DATABASE %I FROM PUBLIC', current_database()
    );
    EXECUTE pg_catalog.format(
        'GRANT CONNECT ON DATABASE %I TO %I, %I, %I',
        current_database(),
        'w2cpay_schema56_authorization_issuer',
        'w2cpay_schema56_authorization_consumer',
        'w2cpay_schema56_authorization_auditor'
    );
END
$database_acl$;

REVOKE CREATE ON SCHEMA public FROM PUBLIC;

CREATE SCHEMA w2cpay_schema56_control AUTHORIZATION w2cpay_schema56_control_owner;
REVOKE ALL ON SCHEMA w2cpay_schema56_control FROM PUBLIC;

SET LOCAL ROLE w2cpay_schema56_control_owner;

CREATE TABLE w2cpay_schema56_control.process_death_authorizations_v1 (
    request_facts_sha256 bytea PRIMARY KEY,
    selector_sha256 bytea NOT NULL,
    stopped_receipt_sha256 bytea NOT NULL,
    manifest_sha256 bytea NOT NULL,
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
    CONSTRAINT process_death_authorization_digests_32 CHECK (
        octet_length(request_facts_sha256) = 32
        AND octet_length(selector_sha256) = 32
        AND octet_length(stopped_receipt_sha256) = 32
        AND octet_length(manifest_sha256) = 32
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
    CONSTRAINT process_death_authorization_window CHECK (
        requested_at_unix > 0
        AND expires_at_unix > requested_at_unix
        AND expires_at_unix - requested_at_unix <= 300
        AND security_approved_at_unix >= requested_at_unix
        AND security_expires_at_unix > security_approved_at_unix
        AND security_expires_at_unix <= expires_at_unix
        AND operations_approved_at_unix >= requested_at_unix
        AND operations_expires_at_unix > operations_approved_at_unix
        AND operations_expires_at_unix <= expires_at_unix
    ),
    CONSTRAINT process_death_authorization_four_party_separation CHECK (
        requester_principal_sha256 <> security_approver_principal_sha256
        AND requester_principal_sha256 <> operations_approver_principal_sha256
        AND requester_principal_sha256 <> consumer_principal_sha256
        AND security_approver_principal_sha256 <> operations_approver_principal_sha256
        AND security_approver_principal_sha256 <> consumer_principal_sha256
        AND operations_approver_principal_sha256 <> consumer_principal_sha256
        AND security_approval_evidence_sha256 <> operations_approval_evidence_sha256
    ),
    CONSTRAINT process_death_authorization_admission_closed CHECK (admission_closed),
    CONSTRAINT process_death_authorization_consumption_pair CHECK (
        (consumed_at_unix IS NULL AND consumed_facts_sha256 IS NULL)
        OR (
            consumed_at_unix >= requested_at_unix
            AND consumed_at_unix < expires_at_unix
            AND consumed_facts_sha256 IS NOT NULL
        )
    )
);

CREATE FUNCTION w2cpay_schema56_control.consume_process_death_authorization_v1(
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
        FROM w2cpay_schema56_control.process_death_authorizations_v1
        WHERE request_id = expected_request_id
          AND request_facts_sha256 = expected_request_facts_sha256
          AND consumed_at_unix IS NULL
          AND consumed_facts_sha256 IS NULL
          AND requested_at_unix <= new_consumed_at_unix
          AND expires_at_unix > new_consumed_at_unix
        FOR UPDATE
    ), updated AS (
        UPDATE w2cpay_schema56_control.process_death_authorizations_v1 AS target_row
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

REVOKE ALL ON TABLE w2cpay_schema56_control.process_death_authorizations_v1 FROM PUBLIC;
REVOKE ALL ON FUNCTION w2cpay_schema56_control.consume_process_death_authorization_v1(
    bytea, bytea, bigint, bytea
) FROM PUBLIC;

GRANT USAGE ON SCHEMA w2cpay_schema56_control TO
    w2cpay_schema56_authorization_issuer,
    w2cpay_schema56_authorization_consumer,
    w2cpay_schema56_authorization_auditor;

GRANT INSERT (
    request_facts_sha256, selector_sha256, stopped_receipt_sha256,
    manifest_sha256, request_id, nonce, requester_principal_sha256,
    requested_at_unix, expires_at_unix, authorization_id,
    security_approver_principal_sha256, security_approval_evidence_sha256,
    security_approved_at_unix, security_expires_at_unix,
    security_approval_facts_sha256, operations_approver_principal_sha256,
    operations_approval_evidence_sha256, operations_approved_at_unix,
    operations_expires_at_unix, operations_approval_facts_sha256,
    consumer_principal_sha256, external_authority_sha256, admission_closed
) ON TABLE w2cpay_schema56_control.process_death_authorizations_v1
TO w2cpay_schema56_authorization_issuer;

GRANT SELECT ON TABLE w2cpay_schema56_control.process_death_authorizations_v1
TO w2cpay_schema56_authorization_consumer,
   w2cpay_schema56_authorization_auditor;
GRANT EXECUTE ON FUNCTION w2cpay_schema56_control.consume_process_death_authorization_v1(
    bytea, bytea, bigint, bytea
) TO w2cpay_schema56_authorization_consumer;

ALTER DEFAULT PRIVILEGES FOR ROLE w2cpay_schema56_control_owner
IN SCHEMA w2cpay_schema56_control REVOKE ALL ON TABLES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE w2cpay_schema56_control_owner
IN SCHEMA w2cpay_schema56_control REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;

COMMIT;

\echo 'SCHEMA56_EXTERNAL_AUTHORIZATION_PROVISIONED|ROLES=4|TABLES=1|FUNCTIONS=1|LOGIN_CREATED=0'
