\set ON_ERROR_STOP on
\set QUIET on
\set VERBOSITY terse
\set ECHO none

-- Durable host-authority extension for the independently operated Schema56
-- controller database. It is a fencing state machine, not an advisory or
-- session lock. Host mutations remain the responsibility of the host actuator
-- and must validate the active token before every irreversible effect.
SET statement_timeout = '30s';
SET lock_timeout = '5s';
SET idle_in_transaction_session_timeout = '20s';
SET application_name = 'w2cpay/schema56-controller-host-coordinator-provision';
SET search_path = pg_catalog;

BEGIN;

DO $assert_host_coordinator_foundation$
DECLARE
    direct_superuser boolean;
    owner_oid oid;
BEGIN
    SELECT role_state.rolsuper, owner_state.oid
    INTO direct_superuser, owner_oid
    FROM pg_catalog.pg_roles AS role_state
    CROSS JOIN pg_catalog.pg_roles AS owner_state
    WHERE role_state.rolname = session_user
      AND current_user = session_user
      AND owner_state.rolname = 'w2cpay_schema56_controller_owner';
    IF direct_superuser IS DISTINCT FROM true OR owner_oid IS NULL THEN
        RAISE EXCEPTION USING ERRCODE='42501',
          MESSAGE='Schema56 host coordinator provisioning requires the exact direct-superuser controller foundation';
    END IF;
    IF pg_catalog.current_setting('server_version_num')::integer NOT BETWEEN 160000 AND 169999
       OR pg_catalog.current_setting('max_prepared_transactions')::integer <> 0
       OR pg_catalog.pg_is_in_recovery()
       OR pg_catalog.to_regclass('public.schema_migrations') IS NOT NULL
       OR pg_catalog.to_regclass('w2cpay_schema56_controller.operation_journal_v1') IS NULL
       OR pg_catalog.to_regclass('w2cpay_schema56_controller.session_authority_v1') IS NULL
       OR pg_catalog.to_regclass('w2cpay_schema56_controller.session_ledger_v1') IS NULL THEN
        RAISE EXCEPTION USING ERRCODE='55000',
          MESSAGE='Schema56 host coordinator requires the writable dedicated PG16 controller database';
    END IF;
    IF pg_catalog.to_regclass('w2cpay_schema56_controller.host_authority_v1') IS NOT NULL THEN
        RAISE EXCEPTION USING ERRCODE='55000',
          MESSAGE='Schema56 host coordinator is already provisioned';
    END IF;
END
$assert_host_coordinator_foundation$;

SET LOCAL ROLE w2cpay_schema56_controller_owner;

CREATE TABLE w2cpay_schema56_controller.host_authority_v1 (
    external_authority_sha256 bytea PRIMARY KEY,
    selector_sha256 bytea NOT NULL,
    selector_raw bytea NOT NULL,
    selector_generation bigint NOT NULL,
    authority_state text NOT NULL,
    active_token_sha256 bytea NULL,
    active_lease_id bytea NULL,
    active_owner_id bytea NULL,
    active_stopped_sha256 bytea NULL,
    last_crash_epoch bigint NOT NULL DEFAULT 0,
    credential_fence_sha256 bytea NULL,
    hba_fence_sha256 bytea NULL,
    admission_closed boolean NOT NULL DEFAULT true,
    updated_at_unix bigint NOT NULL,
    CONSTRAINT host_authority_digest_lengths CHECK (
        octet_length(external_authority_sha256) = 32
        AND octet_length(selector_sha256) = 32
        AND (active_token_sha256 IS NULL OR octet_length(active_token_sha256) = 32)
        AND (active_lease_id IS NULL OR octet_length(active_lease_id) = 32)
        AND (active_owner_id IS NULL OR octet_length(active_owner_id) = 32)
        AND (active_stopped_sha256 IS NULL OR octet_length(active_stopped_sha256) = 32)
        AND (credential_fence_sha256 IS NULL OR octet_length(credential_fence_sha256) = 32)
        AND (hba_fence_sha256 IS NULL OR octet_length(hba_fence_sha256) = 32)
    ),
    CONSTRAINT host_authority_selector_raw CHECK (octet_length(selector_raw) BETWEEN 1 AND 4096),
    CONSTRAINT host_authority_numbers CHECK (
        selector_generation > 0 AND last_crash_epoch >= 0 AND updated_at_unix > 0
    ),
    CONSTRAINT host_authority_closed CHECK (admission_closed),
    CONSTRAINT host_authority_state CHECK (
        (authority_state = 'IDLE_CLOSED'
         AND active_token_sha256 IS NULL AND active_lease_id IS NULL
         AND active_owner_id IS NULL AND active_stopped_sha256 IS NULL
         AND credential_fence_sha256 IS NULL AND hba_fence_sha256 IS NULL)
        OR
        (authority_state = 'CHANGE_HELD'
         AND active_token_sha256 IS NOT NULL AND active_lease_id IS NOT NULL
         AND active_owner_id IS NULL AND active_stopped_sha256 IS NULL
         AND (hba_fence_sha256 IS NULL OR credential_fence_sha256 IS NOT NULL))
        OR
        (authority_state = 'CRASH_HELD'
         AND active_token_sha256 IS NOT NULL AND active_lease_id IS NULL
         AND active_owner_id IS NOT NULL AND active_stopped_sha256 IS NOT NULL
         AND credential_fence_sha256 IS NULL AND hba_fence_sha256 IS NULL)
    )
);

CREATE FUNCTION w2cpay_schema56_controller.host_acquire_change_v1(
    expected_authority_sha256 bytea,
    new_selector_sha256 bytea,
    new_selector_raw bytea,
    new_selector_generation bigint,
    new_token_sha256 bytea,
    new_lease_id bytea,
    now_unix bigint
) RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog
AS $host_acquire_change$
DECLARE
    current_row w2cpay_schema56_controller.host_authority_v1%ROWTYPE;
BEGIN
    IF octet_length(expected_authority_sha256) <> 32
       OR octet_length(new_selector_sha256) <> 32
       OR octet_length(new_selector_raw) NOT BETWEEN 1 AND 4096
       OR new_selector_generation <= 0
       OR octet_length(new_token_sha256) <> 32
       OR octet_length(new_lease_id) <> 32
       OR now_unix <= 0 THEN
        RETURN false;
    END IF;
    INSERT INTO w2cpay_schema56_controller.host_authority_v1 (
        external_authority_sha256, selector_sha256, selector_raw,
        selector_generation, authority_state, updated_at_unix
    ) VALUES (
        expected_authority_sha256, new_selector_sha256, new_selector_raw,
        new_selector_generation, 'IDLE_CLOSED', now_unix
    ) ON CONFLICT (external_authority_sha256) DO NOTHING;

    SELECT * INTO STRICT current_row
    FROM w2cpay_schema56_controller.host_authority_v1
    WHERE external_authority_sha256 = expected_authority_sha256
    FOR UPDATE;
    IF current_row.authority_state <> 'IDLE_CLOSED'
       OR new_selector_generation < current_row.selector_generation
       OR (new_selector_generation = current_row.selector_generation
           AND (new_selector_sha256 <> current_row.selector_sha256
                OR new_selector_raw <> current_row.selector_raw)) THEN
        RETURN false;
    END IF;
    UPDATE w2cpay_schema56_controller.host_authority_v1
    SET selector_sha256 = new_selector_sha256,
        selector_raw = new_selector_raw,
        selector_generation = new_selector_generation,
        authority_state = 'CHANGE_HELD',
        active_token_sha256 = new_token_sha256,
        active_lease_id = new_lease_id,
        active_owner_id = NULL,
        active_stopped_sha256 = NULL,
        credential_fence_sha256 = NULL,
        hba_fence_sha256 = NULL,
        updated_at_unix = now_unix
    WHERE external_authority_sha256 = expected_authority_sha256;
    RETURN FOUND;
EXCEPTION WHEN no_data_found THEN
    RETURN false;
END
$host_acquire_change$;

CREATE FUNCTION w2cpay_schema56_controller.host_record_credential_v1(
    expected_authority_sha256 bytea,
    expected_token_sha256 bytea,
    expected_lease_id bytea,
    new_credential_fence_sha256 bytea,
    now_unix bigint
) RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog
AS $host_record_credential$
BEGIN
    IF octet_length(new_credential_fence_sha256) <> 32 OR now_unix <= 0 THEN
        RETURN false;
    END IF;
    UPDATE w2cpay_schema56_controller.host_authority_v1
    SET credential_fence_sha256 = new_credential_fence_sha256,
        updated_at_unix = now_unix
    WHERE external_authority_sha256 = expected_authority_sha256
      AND authority_state = 'CHANGE_HELD'
      AND active_token_sha256 = expected_token_sha256
      AND active_lease_id = expected_lease_id
      AND credential_fence_sha256 IS NULL
      AND hba_fence_sha256 IS NULL;
    RETURN FOUND;
END
$host_record_credential$;

CREATE FUNCTION w2cpay_schema56_controller.host_record_admission_v1(
    expected_authority_sha256 bytea,
    expected_token_sha256 bytea,
    expected_lease_id bytea,
    expected_credential_fence_sha256 bytea,
    new_hba_fence_sha256 bytea,
    now_unix bigint
) RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog
AS $host_record_admission$
BEGIN
    IF octet_length(new_hba_fence_sha256) <> 32 OR now_unix <= 0 THEN
        RETURN false;
    END IF;
    UPDATE w2cpay_schema56_controller.host_authority_v1
    SET hba_fence_sha256 = new_hba_fence_sha256,
        updated_at_unix = now_unix
    WHERE external_authority_sha256 = expected_authority_sha256
      AND authority_state = 'CHANGE_HELD'
      AND active_token_sha256 = expected_token_sha256
      AND active_lease_id = expected_lease_id
      AND credential_fence_sha256 = expected_credential_fence_sha256
      AND hba_fence_sha256 IS NULL;
    RETURN FOUND;
END
$host_record_admission$;

CREATE FUNCTION w2cpay_schema56_controller.host_release_change_v1(
    expected_authority_sha256 bytea,
    expected_token_sha256 bytea,
    expected_lease_id bytea,
    require_complete boolean,
    now_unix bigint
) RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog
AS $host_release_change$
BEGIN
    IF now_unix <= 0 THEN
        RETURN false;
    END IF;
    UPDATE w2cpay_schema56_controller.host_authority_v1
    SET authority_state = 'IDLE_CLOSED',
        active_token_sha256 = NULL,
        active_lease_id = NULL,
        credential_fence_sha256 = NULL,
        hba_fence_sha256 = NULL,
        updated_at_unix = now_unix
    WHERE external_authority_sha256 = expected_authority_sha256
      AND authority_state = 'CHANGE_HELD'
      AND active_token_sha256 = expected_token_sha256
      AND active_lease_id = expected_lease_id
      AND (NOT require_complete OR
           (credential_fence_sha256 IS NOT NULL AND hba_fence_sha256 IS NOT NULL));
    RETURN FOUND;
END
$host_release_change$;

-- This function must be called inside the same transaction that performs the
-- bounded host effect. Its row lock prevents crash takeover or release from
-- crossing the token check/effect boundary.
CREATE FUNCTION w2cpay_schema56_controller.host_lock_change_v1(
    expected_authority_sha256 bytea,
    expected_token_sha256 bytea,
    expected_lease_id bytea
) RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog
AS $host_lock_change$
DECLARE
    locked boolean;
BEGIN
    SELECT true INTO locked
    FROM w2cpay_schema56_controller.host_authority_v1
    WHERE external_authority_sha256 = expected_authority_sha256
      AND authority_state = 'CHANGE_HELD'
      AND active_token_sha256 = expected_token_sha256
      AND active_lease_id = expected_lease_id
    FOR UPDATE;
    RETURN COALESCE(locked, false);
END
$host_lock_change$;

CREATE FUNCTION w2cpay_schema56_controller.host_acquire_crash_v1(
    expected_authority_sha256 bytea,
    new_selector_sha256 bytea,
    new_selector_raw bytea,
    new_selector_generation bigint,
    new_token_sha256 bytea,
    new_owner_id bytea,
    new_stopped_sha256 bytea,
    now_unix bigint
) RETURNS bigint
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog
AS $host_acquire_crash$
DECLARE
    current_row w2cpay_schema56_controller.host_authority_v1%ROWTYPE;
    next_epoch bigint;
BEGIN
    IF octet_length(expected_authority_sha256) <> 32
       OR octet_length(new_selector_sha256) <> 32
       OR octet_length(new_selector_raw) NOT BETWEEN 1 AND 4096
       OR new_selector_generation <= 0
       OR octet_length(new_token_sha256) <> 32
       OR octet_length(new_owner_id) <> 32
       OR octet_length(new_stopped_sha256) <> 32
       OR now_unix <= 0 THEN
        RETURN 0;
    END IF;
    INSERT INTO w2cpay_schema56_controller.host_authority_v1 (
        external_authority_sha256, selector_sha256, selector_raw,
        selector_generation, authority_state, updated_at_unix
    ) VALUES (
        expected_authority_sha256, new_selector_sha256, new_selector_raw,
        new_selector_generation, 'IDLE_CLOSED', now_unix
    ) ON CONFLICT (external_authority_sha256) DO NOTHING;

    SELECT * INTO STRICT current_row
    FROM w2cpay_schema56_controller.host_authority_v1
    WHERE external_authority_sha256 = expected_authority_sha256
    FOR UPDATE;
    IF new_selector_generation < current_row.selector_generation
       OR (new_selector_generation = current_row.selector_generation
           AND (new_selector_sha256 <> current_row.selector_sha256
                OR new_selector_raw <> current_row.selector_raw))
       OR (current_row.authority_state = 'CRASH_HELD'
           AND current_row.active_stopped_sha256 = new_stopped_sha256) THEN
        RETURN 0;
    END IF;
    next_epoch := current_row.last_crash_epoch + 1;
    UPDATE w2cpay_schema56_controller.host_authority_v1
    SET selector_sha256 = new_selector_sha256,
        selector_raw = new_selector_raw,
        selector_generation = new_selector_generation,
        authority_state = 'CRASH_HELD',
        active_token_sha256 = new_token_sha256,
        active_lease_id = NULL,
        active_owner_id = new_owner_id,
        active_stopped_sha256 = new_stopped_sha256,
        last_crash_epoch = next_epoch,
        credential_fence_sha256 = NULL,
        hba_fence_sha256 = NULL,
        updated_at_unix = now_unix
    WHERE external_authority_sha256 = expected_authority_sha256;
    RETURN next_epoch;
EXCEPTION WHEN no_data_found THEN
    RETURN 0;
END
$host_acquire_crash$;

CREATE FUNCTION w2cpay_schema56_controller.host_release_crash_v1(
    expected_authority_sha256 bytea,
    expected_token_sha256 bytea,
    expected_owner_id bytea,
    now_unix bigint
) RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog
AS $host_release_crash$
BEGIN
    IF now_unix <= 0 THEN
        RETURN false;
    END IF;
    UPDATE w2cpay_schema56_controller.host_authority_v1
    SET authority_state = 'IDLE_CLOSED',
        active_token_sha256 = NULL,
        active_owner_id = NULL,
        active_stopped_sha256 = NULL,
        updated_at_unix = now_unix
    WHERE external_authority_sha256 = expected_authority_sha256
      AND authority_state = 'CRASH_HELD'
      AND active_token_sha256 = expected_token_sha256
      AND active_owner_id = expected_owner_id;
    RETURN FOUND;
END
$host_release_crash$;

CREATE FUNCTION w2cpay_schema56_controller.host_inspect_v1(
    expected_authority_sha256 bytea
) RETURNS TABLE (
    selector_raw bytea,
    authority_state text,
    active_lease_id bytea,
    active_owner_id bytea,
    active_stopped_sha256 bytea,
    last_crash_epoch bigint,
    credential_fence_sha256 bytea,
    hba_fence_sha256 bytea
)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog
AS $host_inspect$
    SELECT authority.selector_raw,
           authority.authority_state,
           authority.active_lease_id,
           authority.active_owner_id,
           authority.active_stopped_sha256,
           authority.last_crash_epoch,
           authority.credential_fence_sha256,
           authority.hba_fence_sha256
    FROM w2cpay_schema56_controller.host_authority_v1 AS authority
    WHERE authority.external_authority_sha256 = expected_authority_sha256
$host_inspect$;

REVOKE ALL ON TABLE w2cpay_schema56_controller.host_authority_v1 FROM PUBLIC;
REVOKE ALL ON FUNCTION w2cpay_schema56_controller.host_acquire_change_v1(
    bytea, bytea, bytea, bigint, bytea, bytea, bigint
) FROM PUBLIC;
REVOKE ALL ON FUNCTION w2cpay_schema56_controller.host_record_credential_v1(
    bytea, bytea, bytea, bytea, bigint
) FROM PUBLIC;
REVOKE ALL ON FUNCTION w2cpay_schema56_controller.host_record_admission_v1(
    bytea, bytea, bytea, bytea, bytea, bigint
) FROM PUBLIC;
REVOKE ALL ON FUNCTION w2cpay_schema56_controller.host_release_change_v1(
    bytea, bytea, bytea, boolean, bigint
) FROM PUBLIC;
REVOKE ALL ON FUNCTION w2cpay_schema56_controller.host_lock_change_v1(
    bytea, bytea, bytea
) FROM PUBLIC;
REVOKE ALL ON FUNCTION w2cpay_schema56_controller.host_acquire_crash_v1(
    bytea, bytea, bytea, bigint, bytea, bytea, bytea, bigint
) FROM PUBLIC;
REVOKE ALL ON FUNCTION w2cpay_schema56_controller.host_release_crash_v1(
    bytea, bytea, bytea, bigint
) FROM PUBLIC;
REVOKE ALL ON FUNCTION w2cpay_schema56_controller.host_inspect_v1(bytea) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION w2cpay_schema56_controller.host_acquire_change_v1(
    bytea, bytea, bytea, bigint, bytea, bytea, bigint
) TO w2cpay_schema56_controller_runtime;
GRANT EXECUTE ON FUNCTION w2cpay_schema56_controller.host_record_credential_v1(
    bytea, bytea, bytea, bytea, bigint
) TO w2cpay_schema56_controller_runtime;
GRANT EXECUTE ON FUNCTION w2cpay_schema56_controller.host_record_admission_v1(
    bytea, bytea, bytea, bytea, bytea, bigint
) TO w2cpay_schema56_controller_runtime;
GRANT EXECUTE ON FUNCTION w2cpay_schema56_controller.host_release_change_v1(
    bytea, bytea, bytea, boolean, bigint
) TO w2cpay_schema56_controller_runtime;
GRANT EXECUTE ON FUNCTION w2cpay_schema56_controller.host_lock_change_v1(
    bytea, bytea, bytea
) TO w2cpay_schema56_controller_runtime;
GRANT EXECUTE ON FUNCTION w2cpay_schema56_controller.host_acquire_crash_v1(
    bytea, bytea, bytea, bigint, bytea, bytea, bytea, bigint
) TO w2cpay_schema56_controller_runtime;
GRANT EXECUTE ON FUNCTION w2cpay_schema56_controller.host_release_crash_v1(
    bytea, bytea, bytea, bigint
) TO w2cpay_schema56_controller_runtime;
GRANT EXECUTE ON FUNCTION w2cpay_schema56_controller.host_inspect_v1(bytea)
TO w2cpay_schema56_controller_runtime, w2cpay_schema56_controller_auditor;

COMMIT;

\echo 'SCHEMA56_CONTROLLER_HOST_COORDINATOR_PROVISIONED|TABLES=1|FUNCTIONS=8|LOGIN_CREATED=0'
