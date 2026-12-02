-- Narrow database boundary for administrator password login bookkeeping.
--
-- The API role cannot read auth.users.password_hash or update login-security
-- columns directly. It may obtain one credential candidate and record a
-- failure/success only through the SECURITY DEFINER functions below.

BEGIN;

SET ROLE w2cpay_table_owner;

ALTER TABLE auth.users
    ADD COLUMN credential_version bigint NOT NULL DEFAULT 1,
    ADD CONSTRAINT ck_users_credential_version
        CHECK (credential_version >= 1);

-- Reassert the direct-table boundary in case an operator accidentally granted
-- a column privilege after the RBAC migration.
REVOKE SELECT (password_hash, credential_version)
    ON auth.users FROM w2cpay_api;
REVOKE UPDATE (
    password_hash,
    credential_version,
    status,
    two_factor_enabled,
    failed_login_count,
    locked_until,
    last_login_ip,
    last_login_at,
    updated_at
) ON auth.users FROM w2cpay_api;

-- The state owner already has SELECT on auth.users and INSERT on
-- auth.auth_security_events from migration 000008. Add only the columns that
-- the login bookkeeping functions mutate. updated_at remains separately
-- granted by 000008.
GRANT UPDATE (
    failed_login_count,
    locked_until,
    last_login_ip,
    last_login_at
) ON auth.users TO w2cpay_state_owner;

GRANT CREATE ON SCHEMA auth TO w2cpay_state_owner;

RESET ROLE;
SET ROLE w2cpay_state_owner;

CREATE FUNCTION auth.lookup_admin_login_credential(
    p_identifier text
)
RETURNS TABLE (
    result_status text,
    result_user_id uuid,
    result_password_hash text,
    result_two_factor_enabled boolean,
    result_credential_version bigint
)
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, auth, pg_temp
AS $function$
DECLARE
    v_now timestamptz := statement_timestamp();
    v_identifier text := lower(btrim(p_identifier));
    v_user_ids uuid[];
    v_user_id uuid;
    v_password_hash text;
    v_status varchar(20);
    v_two_factor_enabled boolean;
    v_locked_until timestamptz;
    v_credential_version bigint;
BEGIN
    -- A stable single row is returned for every input. The HTTP layer must map
    -- every status except FOUND to the same external authentication failure.
    IF v_identifier IS NULL
       OR char_length(v_identifier) NOT BETWEEN 3 AND 254
       OR v_identifier ~ '[[:cntrl:][:space:]]' THEN
        RETURN QUERY
            SELECT
                'INVALID_INPUT'::text,
                NULL::uuid,
                NULL::text,
                NULL::boolean,
                NULL::bigint;
        RETURN;
    END IF;

    SELECT array_agg(u.id ORDER BY u.id::text)
    INTO v_user_ids
    FROM auth.users AS u
    WHERE u.username = v_identifier::public.citext
       OR u.email = v_identifier::public.citext;

    -- A cross-column collision (one user's username equals another user's
    -- email) is deliberately indistinguishable from an unknown identifier.
    IF COALESCE(cardinality(v_user_ids), 0) <> 1 THEN
        RETURN QUERY
            SELECT
                'NOT_FOUND'::text,
                NULL::uuid,
                NULL::text,
                NULL::boolean,
                NULL::bigint;
        RETURN;
    END IF;

    v_user_id := v_user_ids[1];

    SELECT
        u.password_hash,
        u.status,
        u.two_factor_enabled,
        u.locked_until,
        u.credential_version
    INTO
        v_password_hash,
        v_status,
        v_two_factor_enabled,
        v_locked_until,
        v_credential_version
    FROM auth.users AS u
    WHERE u.id = v_user_id;

    IF NOT FOUND OR v_status <> 'ACTIVE' THEN
        RETURN QUERY
            SELECT
                'INACTIVE'::text,
                NULL::uuid,
                NULL::text,
                NULL::boolean,
                NULL::bigint;
        RETURN;
    END IF;

    IF v_locked_until IS NOT NULL AND v_locked_until > v_now THEN
        RETURN QUERY
            SELECT
                'LOCKED'::text,
                NULL::uuid,
                NULL::text,
                NULL::boolean,
                NULL::bigint;
        RETURN;
    END IF;

    -- Fail closed if a row bypassed table constraints or the credential is not
    -- an Argon2id hash accepted by the application password verifier.
    IF v_password_hash IS NULL
       OR char_length(v_password_hash) NOT BETWEEN 64 AND 512
       OR v_password_hash NOT LIKE '$argon2id$v=19$%'
       OR v_credential_version IS NULL
       OR v_credential_version < 1 THEN
        RETURN QUERY
            SELECT
                'INACTIVE'::text,
                NULL::uuid,
                NULL::text,
                NULL::boolean,
                NULL::bigint;
        RETURN;
    END IF;

    RETURN QUERY
        SELECT
            'FOUND'::text,
            v_user_id,
            v_password_hash,
            v_two_factor_enabled,
            v_credential_version;
END
$function$;

CREATE FUNCTION auth.record_admin_login_failure(
    p_identifier text,
    p_request_ip inet
)
RETURNS TABLE (
    result_status text,
    result_failed_login_count integer,
    result_locked_until timestamptz
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, auth, pg_temp
AS $function$
DECLARE
    v_now timestamptz := statement_timestamp();
    v_identifier text := lower(btrim(p_identifier));
    v_user_ids uuid[];
    v_user_id uuid;
    v_status varchar(20);
    v_failed_login_count integer;
    v_locked_until timestamptz;
    v_new_failed_login_count integer;
    v_new_locked_until timestamptz;
    v_lock_threshold constant integer := 5;
    v_lock_duration constant interval := interval '15 minutes';
BEGIN
    IF v_identifier IS NULL
       OR char_length(v_identifier) NOT BETWEEN 3 AND 254
       OR v_identifier ~ '[[:cntrl:][:space:]]'
       OR p_request_ip IS NULL
       OR family(p_request_ip) NOT IN (4, 6)
       OR (
           family(p_request_ip) = 4
           AND masklen(p_request_ip) <> 32
       )
       OR (
           family(p_request_ip) = 6
           AND masklen(p_request_ip) <> 128
       ) THEN
        RETURN QUERY
            SELECT 'INVALID_INPUT'::text, NULL::integer, NULL::timestamptz;
        RETURN;
    END IF;

    -- Lock every matching row before deciding whether the identifier is
    -- unambiguous. Concurrent failures for one account therefore serialize
    -- and cannot overwrite each other's increment.
    SELECT array_agg(candidate.id ORDER BY candidate.id::text)
    INTO v_user_ids
    FROM (
        SELECT u.id
        FROM auth.users AS u
        WHERE u.username = v_identifier::public.citext
           OR u.email = v_identifier::public.citext
        ORDER BY u.id::text
        FOR UPDATE
    ) AS candidate;

    IF COALESCE(cardinality(v_user_ids), 0) <> 1 THEN
        RETURN QUERY
            SELECT 'NOT_FOUND'::text, NULL::integer, NULL::timestamptz;
        RETURN;
    END IF;

    v_user_id := v_user_ids[1];

    SELECT u.status, u.failed_login_count, u.locked_until
    INTO v_status, v_failed_login_count, v_locked_until
    FROM auth.users AS u
    WHERE u.id = v_user_id;

    IF NOT FOUND OR v_status <> 'ACTIVE' THEN
        INSERT INTO auth.auth_security_events (
            user_id,
            event_type,
            ip_address,
            details,
            created_at
        )
        VALUES (
            v_user_id,
            'auth.login.rejected',
            p_request_ip,
            jsonb_build_object('reason', 'INACTIVE'),
            v_now
        );

        RETURN QUERY
            SELECT 'INACTIVE'::text, NULL::integer, NULL::timestamptz;
        RETURN;
    END IF;

    -- Do not let repeated traffic extend a live lock indefinitely. The
    -- application still performs its independent Redis/IP rate limit.
    IF v_locked_until IS NOT NULL AND v_locked_until > v_now THEN
        INSERT INTO auth.auth_security_events (
            user_id,
            event_type,
            ip_address,
            details,
            created_at
        )
        VALUES (
            v_user_id,
            'auth.login.rejected',
            p_request_ip,
            jsonb_build_object(
                'reason', 'LOCKED',
                'locked_until', v_locked_until
            ),
            v_now
        );

        RETURN QUERY
            SELECT 'LOCKED'::text, v_failed_login_count, v_locked_until;
        RETURN;
    END IF;

    -- Once a temporary lock has elapsed, begin a fresh consecutive-failure
    -- window. The counter is capped defensively even though a live lock stops
    -- further increments at the threshold.
    v_new_failed_login_count :=
        LEAST(
            CASE
                WHEN v_locked_until IS NOT NULL AND v_locked_until <= v_now
                    THEN 0
                ELSE v_failed_login_count
            END + 1,
            1000000
        );

    IF v_new_failed_login_count >= v_lock_threshold THEN
        v_new_locked_until := v_now + v_lock_duration;
    ELSE
        v_new_locked_until := NULL;
    END IF;

    UPDATE auth.users
    SET
        failed_login_count = v_new_failed_login_count,
        locked_until = v_new_locked_until,
        updated_at = v_now
    WHERE id = v_user_id;

    INSERT INTO auth.auth_security_events (
        user_id,
        event_type,
        ip_address,
        details,
        created_at
    )
    VALUES (
        v_user_id,
        'auth.login.failed',
        p_request_ip,
        jsonb_build_object(
            'failed_login_count', v_new_failed_login_count,
            'lockout_started', v_new_locked_until IS NOT NULL,
            'lockout_seconds',
                CASE WHEN v_new_locked_until IS NULL THEN 0 ELSE 900 END
        ),
        v_now
    );

    RETURN QUERY
        SELECT
            'RECORDED'::text,
            v_new_failed_login_count,
            v_new_locked_until;
END
$function$;

CREATE FUNCTION auth.record_admin_login_success(
    p_user_id uuid,
    p_credential_version bigint,
    p_request_ip inet
)
RETURNS TABLE (
    result_status text,
    result_user_id uuid
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, auth, pg_temp
AS $function$
DECLARE
    v_now timestamptz := statement_timestamp();
    v_status varchar(20);
    v_locked_until timestamptz;
    v_previous_failed_login_count integer;
    v_credential_version bigint;
BEGIN
    IF p_user_id IS NULL
       OR p_credential_version IS NULL
       OR p_credential_version < 1
       OR p_request_ip IS NULL
       OR family(p_request_ip) NOT IN (4, 6)
       OR (
           family(p_request_ip) = 4
           AND masklen(p_request_ip) <> 32
       )
       OR (
           family(p_request_ip) = 6
           AND masklen(p_request_ip) <> 128
       ) THEN
        RETURN QUERY SELECT 'INVALID_INPUT'::text, NULL::uuid;
        RETURN;
    END IF;

    SELECT
        u.status,
        u.locked_until,
        u.failed_login_count,
        u.credential_version
    INTO
        v_status,
        v_locked_until,
        v_previous_failed_login_count,
        v_credential_version
    FROM auth.users AS u
    WHERE u.id = p_user_id
    FOR UPDATE;

    IF NOT FOUND THEN
        RETURN QUERY SELECT 'NOT_FOUND'::text, NULL::uuid;
        RETURN;
    END IF;

    IF v_status <> 'ACTIVE' THEN
        INSERT INTO auth.auth_security_events (
            user_id,
            event_type,
            ip_address,
            details,
            created_at
        )
        VALUES (
            p_user_id,
            'auth.login.completion_rejected',
            p_request_ip,
            jsonb_build_object('reason', 'INACTIVE'),
            v_now
        );

        RETURN QUERY SELECT 'INACTIVE'::text, NULL::uuid;
        RETURN;
    END IF;

    IF v_locked_until IS NOT NULL AND v_locked_until > v_now THEN
        INSERT INTO auth.auth_security_events (
            user_id,
            event_type,
            ip_address,
            details,
            created_at
        )
        VALUES (
            p_user_id,
            'auth.login.completion_rejected',
            p_request_ip,
            jsonb_build_object(
                'reason', 'LOCKED',
                'locked_until', v_locked_until
            ),
            v_now
        );

        RETURN QUERY SELECT 'LOCKED'::text, NULL::uuid;
        RETURN;
    END IF;

    IF v_credential_version <> p_credential_version THEN
        INSERT INTO auth.auth_security_events (
            user_id,
            event_type,
            ip_address,
            details,
            created_at
        )
        VALUES (
            p_user_id,
            'auth.login.completion_rejected',
            p_request_ip,
            jsonb_build_object('reason', 'STALE_CREDENTIAL'),
            v_now
        );

        RETURN QUERY SELECT 'STALE_CREDENTIAL'::text, NULL::uuid;
        RETURN;
    END IF;

    UPDATE auth.users
    SET
        failed_login_count = 0,
        locked_until = NULL,
        last_login_ip = p_request_ip,
        last_login_at = v_now,
        updated_at = v_now
    WHERE id = p_user_id;

    INSERT INTO auth.auth_security_events (
        user_id,
        event_type,
        ip_address,
        details,
        created_at
    )
    VALUES (
        p_user_id,
        'auth.login.succeeded',
        p_request_ip,
        jsonb_build_object(
            'previous_failed_login_count', v_previous_failed_login_count
        ),
        v_now
    );

    RETURN QUERY SELECT 'RECORDED'::text, p_user_id;
END
$function$;

REVOKE ALL ON FUNCTION auth.lookup_admin_login_credential(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION auth.record_admin_login_failure(text, inet) FROM PUBLIC;
REVOKE ALL ON FUNCTION auth.record_admin_login_success(uuid, bigint, inet)
    FROM PUBLIC;

GRANT EXECUTE ON FUNCTION auth.lookup_admin_login_credential(text)
    TO w2cpay_api;
GRANT EXECUTE ON FUNCTION auth.record_admin_login_failure(text, inet)
    TO w2cpay_api;
GRANT EXECUTE ON FUNCTION auth.record_admin_login_success(uuid, bigint, inet)
    TO w2cpay_api;

RESET ROLE;
SET ROLE w2cpay_table_owner;

REVOKE CREATE ON SCHEMA auth FROM w2cpay_state_owner;

RESET ROLE;

COMMIT;
