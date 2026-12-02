\set ON_ERROR_STOP on
\set QUIET on
\set VERBOSITY terse
\set ECHO none

-- One-shot bootstrap for a dedicated external Schema56 controller database.
-- It must not share the W2CPAY application or authorization-control database.
-- LOGIN creation, TLS certificates and runtime membership are separate
-- operator actions.
SET statement_timeout = '30s';
SET lock_timeout = '5s';
SET idle_in_transaction_session_timeout = '20s';
SET application_name = 'w2cpay/schema56-controller-journal-provision';
SET search_path = pg_catalog;

BEGIN;

DO $assert_fresh_controller_database$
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
          MESSAGE='Schema56 controller journal provisioning requires a direct superuser session';
    END IF;
    IF pg_catalog.current_setting('max_prepared_transactions')::integer <> 0 THEN
        RAISE EXCEPTION USING ERRCODE='55000',
          MESSAGE='Schema56 controller journal requires max_prepared_transactions=0';
    END IF;
    IF pg_catalog.to_regclass('public.schema_migrations') IS NOT NULL
       OR pg_catalog.to_regnamespace('w2cpay_schema56_control') IS NOT NULL THEN
        RAISE EXCEPTION USING ERRCODE='55000',
          MESSAGE='Schema56 controller journal requires a fresh dedicated database';
    END IF;
    IF pg_catalog.to_regnamespace('w2cpay_schema56_controller') IS NOT NULL THEN
        RAISE EXCEPTION USING ERRCODE='55000',
          MESSAGE='Schema56 controller journal namespace already exists';
    END IF;
    SELECT count(*)::integer
    INTO managed_role_count
    FROM pg_catalog.pg_roles
    WHERE rolname IN (
        'w2cpay_schema56_controller_owner',
        'w2cpay_schema56_controller_runtime',
        'w2cpay_schema56_controller_auditor'
    );
    IF managed_role_count <> 0 THEN
        RAISE EXCEPTION USING ERRCODE='55000',
          MESSAGE='Schema56 controller journal managed roles already exist';
    END IF;
END
$assert_fresh_controller_database$;

CREATE ROLE w2cpay_schema56_controller_owner
    NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE w2cpay_schema56_controller_runtime
    NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE w2cpay_schema56_controller_auditor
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
        'GRANT CONNECT ON DATABASE %I TO %I, %I',
        current_database(),
        'w2cpay_schema56_controller_runtime',
        'w2cpay_schema56_controller_auditor'
    );
END
$database_acl$;

REVOKE CREATE ON SCHEMA public FROM PUBLIC;
CREATE SCHEMA w2cpay_schema56_controller AUTHORIZATION w2cpay_schema56_controller_owner;
REVOKE ALL ON SCHEMA w2cpay_schema56_controller FROM PUBLIC;

SET LOCAL ROLE w2cpay_schema56_controller_owner;

CREATE TABLE w2cpay_schema56_controller.operation_journal_v1 (
    request_id bytea PRIMARY KEY,
    operation text NOT NULL,
    request_sha256 bytea NOT NULL,
    request_raw bytea NOT NULL,
    external_authority_sha256 bytea NOT NULL,
    state text NOT NULL,
    claimed_at_unix bigint NOT NULL,
    committed_at_unix bigint NULL,
    response_sha256 bytea NULL,
    response_raw bytea NULL,
    CONSTRAINT operation_journal_digests_32 CHECK (
        octet_length(request_id) = 32
        AND octet_length(request_sha256) = 32
        AND octet_length(external_authority_sha256) = 32
        AND (response_sha256 IS NULL OR octet_length(response_sha256) = 32)
    ),
    CONSTRAINT operation_journal_operation CHECK (operation IN (
        'ACQUIRE_CHANGE', 'FENCE_CREDENTIALS', 'CLOSE_ADMISSION', 'ATTEST_PINNED_ADMIN_SESSION', 'TERMINATE_CONTROL_SESSIONS', 'ATTEST_PASSWORD_NULL',
        'RELEASE_CHANGE', 'FAIL_STOP_CHANGE', 'ACQUIRE_CRASH', 'TERMINATE_CRASH_CONTROL_SESSIONS', 'RELEASE_CRASH'
    )),
    CONSTRAINT operation_journal_request_size CHECK (
        octet_length(request_raw) BETWEEN 1 AND 65536
    ),
    CONSTRAINT operation_journal_state CHECK (state IN ('PENDING', 'COMMITTED')),
    CONSTRAINT operation_journal_commit_pair CHECK (
        (
            state = 'PENDING'
            AND committed_at_unix IS NULL
            AND response_sha256 IS NULL
            AND response_raw IS NULL
        ) OR (
            state = 'COMMITTED'
            AND committed_at_unix >= claimed_at_unix
            AND response_sha256 IS NOT NULL
            AND octet_length(response_raw) BETWEEN 1 AND 65536
        )
    )
);

CREATE FUNCTION w2cpay_schema56_controller.claim_operation_v1(
    expected_request_id bytea,
    expected_operation text,
    expected_request_sha256 bytea,
    expected_request_raw bytea,
    expected_external_authority_sha256 bytea,
    new_claimed_at_unix bigint
) RETURNS TABLE(result_kind text, stored_response_raw bytea)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE
    inserted_request_id bytea;
    observed w2cpay_schema56_controller.operation_journal_v1%ROWTYPE;
BEGIN
    IF octet_length(expected_request_id) <> 32
       OR expected_operation NOT IN (
           'ACQUIRE_CHANGE', 'FENCE_CREDENTIALS', 'CLOSE_ADMISSION', 'ATTEST_PINNED_ADMIN_SESSION', 'TERMINATE_CONTROL_SESSIONS', 'ATTEST_PASSWORD_NULL',
           'RELEASE_CHANGE', 'FAIL_STOP_CHANGE', 'ACQUIRE_CRASH', 'TERMINATE_CRASH_CONTROL_SESSIONS', 'RELEASE_CRASH'
       )
       OR octet_length(expected_request_sha256) <> 32
       OR octet_length(expected_request_raw) NOT BETWEEN 1 AND 65536
       OR octet_length(expected_external_authority_sha256) <> 32
       OR new_claimed_at_unix <= 0 THEN
        RETURN QUERY SELECT 'CONFLICT'::text, NULL::bytea;
        RETURN;
    END IF;

    INSERT INTO w2cpay_schema56_controller.operation_journal_v1 (
        request_id, operation, request_sha256, request_raw,
        external_authority_sha256, state, claimed_at_unix
    ) VALUES (
        expected_request_id, expected_operation, expected_request_sha256,
        expected_request_raw, expected_external_authority_sha256,
        'PENDING', new_claimed_at_unix
    ) ON CONFLICT (request_id) DO NOTHING
    RETURNING request_id INTO inserted_request_id;

    SELECT * INTO STRICT observed
    FROM w2cpay_schema56_controller.operation_journal_v1
    WHERE request_id = expected_request_id
    FOR UPDATE;

    IF observed.operation <> expected_operation
       OR observed.request_sha256 <> expected_request_sha256
       OR observed.request_raw <> expected_request_raw
       OR observed.external_authority_sha256 <> expected_external_authority_sha256 THEN
        RETURN QUERY SELECT 'CONFLICT'::text, NULL::bytea;
    ELSIF inserted_request_id IS NOT NULL THEN
        RETURN QUERY SELECT 'CLAIMED'::text, NULL::bytea;
    ELSIF observed.state = 'PENDING' THEN
        RETURN QUERY SELECT 'PENDING'::text, NULL::bytea;
    ELSIF observed.state = 'COMMITTED' THEN
        RETURN QUERY SELECT 'COMMITTED'::text, observed.response_raw;
    ELSE
        RETURN QUERY SELECT 'CONFLICT'::text, NULL::bytea;
    END IF;
END
$function$;

CREATE FUNCTION w2cpay_schema56_controller.commit_operation_v1(
    expected_request_id bytea,
    expected_operation text,
    expected_request_sha256 bytea,
    expected_external_authority_sha256 bytea,
    new_committed_at_unix bigint,
    new_response_sha256 bytea,
    new_response_raw bytea
) RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE
    affected bigint;
BEGIN
    IF octet_length(expected_request_id) <> 32
       OR octet_length(expected_request_sha256) <> 32
       OR octet_length(expected_external_authority_sha256) <> 32
       OR new_committed_at_unix <= 0
       OR octet_length(new_response_sha256) <> 32
       OR octet_length(new_response_raw) NOT BETWEEN 1 AND 65536 THEN
        RETURN false;
    END IF;
    UPDATE w2cpay_schema56_controller.operation_journal_v1
    SET state = 'COMMITTED',
        committed_at_unix = new_committed_at_unix,
        response_sha256 = new_response_sha256,
        response_raw = new_response_raw
    WHERE request_id = expected_request_id
      AND operation = expected_operation
      AND request_sha256 = expected_request_sha256
      AND external_authority_sha256 = expected_external_authority_sha256
      AND state = 'PENDING'
      AND committed_at_unix IS NULL
      AND response_sha256 IS NULL
      AND response_raw IS NULL;
    GET DIAGNOSTICS affected = ROW_COUNT;
    RETURN affected = 1;
END
$function$;

CREATE FUNCTION w2cpay_schema56_controller.resolve_operation_v1(
    expected_request_id bytea,
    expected_operation text,
    expected_request_sha256 bytea,
    expected_external_authority_sha256 bytea
) RETURNS TABLE(result_kind text, stored_response_raw bytea)
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE
    observed w2cpay_schema56_controller.operation_journal_v1%ROWTYPE;
BEGIN
    SELECT * INTO observed
    FROM w2cpay_schema56_controller.operation_journal_v1
    WHERE request_id = expected_request_id;
    IF NOT FOUND THEN
        RETURN QUERY SELECT 'NOT_COMMITTED'::text, NULL::bytea;
    ELSIF observed.operation <> expected_operation
       OR observed.request_sha256 <> expected_request_sha256
       OR observed.external_authority_sha256 <> expected_external_authority_sha256 THEN
        RETURN QUERY SELECT 'CONFLICT'::text, NULL::bytea;
    ELSIF observed.state = 'PENDING' THEN
        RETURN QUERY SELECT 'PENDING'::text, NULL::bytea;
    ELSIF observed.state = 'COMMITTED' THEN
        RETURN QUERY SELECT 'COMMITTED'::text, observed.response_raw;
    ELSE
        RETURN QUERY SELECT 'CONFLICT'::text, NULL::bytea;
    END IF;
END
$function$;

RESET ROLE;

REVOKE ALL ON TABLE w2cpay_schema56_controller.operation_journal_v1 FROM PUBLIC;
REVOKE ALL ON FUNCTION w2cpay_schema56_controller.claim_operation_v1(
    bytea, text, bytea, bytea, bytea, bigint
) FROM PUBLIC;
REVOKE ALL ON FUNCTION w2cpay_schema56_controller.commit_operation_v1(
    bytea, text, bytea, bytea, bigint, bytea, bytea
) FROM PUBLIC;
REVOKE ALL ON FUNCTION w2cpay_schema56_controller.resolve_operation_v1(
    bytea, text, bytea, bytea
) FROM PUBLIC;

GRANT USAGE ON SCHEMA w2cpay_schema56_controller TO
    w2cpay_schema56_controller_runtime,
    w2cpay_schema56_controller_auditor;
GRANT EXECUTE ON FUNCTION w2cpay_schema56_controller.claim_operation_v1(
    bytea, text, bytea, bytea, bytea, bigint
) TO w2cpay_schema56_controller_runtime;
GRANT EXECUTE ON FUNCTION w2cpay_schema56_controller.commit_operation_v1(
    bytea, text, bytea, bytea, bigint, bytea, bytea
) TO w2cpay_schema56_controller_runtime;
GRANT EXECUTE ON FUNCTION w2cpay_schema56_controller.resolve_operation_v1(
    bytea, text, bytea, bytea
) TO w2cpay_schema56_controller_runtime,
     w2cpay_schema56_controller_auditor;

ALTER DEFAULT PRIVILEGES FOR ROLE w2cpay_schema56_controller_owner
IN SCHEMA w2cpay_schema56_controller REVOKE ALL ON TABLES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE w2cpay_schema56_controller_owner
IN SCHEMA w2cpay_schema56_controller REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;

COMMIT;

\echo 'SCHEMA56_CONTROLLER_JOURNAL_PROVISIONED|ROLES=3|TABLES=1|FUNCTIONS=3|LOGIN_CREATED=0'
