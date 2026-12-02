-- Database-enforced administrator LOGIN TOTP challenge boundary.
--
-- The application may decrypt and verify a TOTP secret, but it cannot mutate
-- challenge state or replay fences directly.  Every state transition is made
-- by a narrow SECURITY DEFINER function which rechecks the user, method,
-- challenge purpose, explicit bindings, expiry, and attempt budget.

BEGIN;

SET ROLE w2cpay_table_owner;

ALTER TABLE auth.mfa_challenges
    ADD COLUMN mfa_method_id uuid
        REFERENCES auth.user_mfa_methods(id) ON DELETE RESTRICT,
    ADD COLUMN credential_version bigint,
    ADD COLUMN created_ip inet;

ALTER TABLE auth.mfa_challenges
    ADD CONSTRAINT ck_mfa_challenges_credential_version CHECK (
        credential_version IS NULL OR credential_version >= 1
    ),
    ADD CONSTRAINT ck_mfa_challenges_created_ip_host CHECK (
        created_ip IS NULL
        OR (
            family(created_ip) = 4
            AND masklen(created_ip) = 32
        )
        OR (
            family(created_ip) = 6
            AND masklen(created_ip) = 128
        )
    );

CREATE INDEX ix_mfa_challenges_login_lookup
    ON auth.mfa_challenges (
        user_id,
        purpose,
        status,
        created_at DESC
    )
    WHERE purpose = 'LOGIN';

-- TOTP seeds are 20..64 bytes and AES-GCM appends a 16-byte tag. Enforce the
-- exact 96-bit GCM nonce size and the only valid ciphertext length range.
ALTER TABLE auth.user_mfa_methods
    ADD CONSTRAINT ck_user_mfa_methods_secret_nonce_length
        CHECK (octet_length(secret_nonce) = 12),
    ADD CONSTRAINT ck_user_mfa_methods_secret_ciphertext_length
        CHECK (octet_length(secret_ciphertext) BETWEEN 36 AND 80);

-- AES-GCM (and every nonce-based AEAD) requires nonce uniqueness for a key.
-- Refuse to migrate an installation containing any historical reuse: revoking
-- a method does not undo the confidentiality/integrity failure caused by
-- encrypting two plaintexts under one key/nonce pair.
CREATE UNIQUE INDEX uq_user_mfa_secret_key_nonce
    ON auth.user_mfa_methods (secret_key_version, secret_nonce);

-- Remove the broad runtime grants inherited from migration 000004.  Metadata
-- required by future MFA-management endpoints remains readable, but encrypted
-- method material is available only for a valid, bound LOGIN challenge.
REVOKE ALL PRIVILEGES ON
    auth.user_mfa_methods,
    auth.mfa_challenges,
    auth.mfa_used_timesteps
FROM w2cpay_api;

REVOKE SELECT (
    id,
    user_id,
    method_type,
    secret_ciphertext,
    secret_nonce,
    secret_key_version,
    status,
    verified_at,
    created_at,
    updated_at
) ON auth.user_mfa_methods FROM w2cpay_api;
REVOKE INSERT (
    id,
    user_id,
    method_type,
    secret_ciphertext,
    secret_nonce,
    secret_key_version,
    status,
    verified_at,
    created_at,
    updated_at
) ON auth.user_mfa_methods FROM w2cpay_api;
REVOKE UPDATE (
    id,
    user_id,
    method_type,
    secret_ciphertext,
    secret_nonce,
    secret_key_version,
    status,
    verified_at,
    created_at,
    updated_at
) ON auth.user_mfa_methods FROM w2cpay_api;

REVOKE SELECT (
    id,
    user_id,
    session_id,
    purpose,
    action_code,
    resource_type,
    resource_id,
    request_hash,
    status,
    attempt_count,
    max_attempts,
    expires_at,
    consumed_at,
    created_at,
    mfa_method_id,
    credential_version,
    created_ip
) ON auth.mfa_challenges FROM w2cpay_api;
REVOKE INSERT (
    id,
    user_id,
    session_id,
    purpose,
    action_code,
    resource_type,
    resource_id,
    request_hash,
    status,
    attempt_count,
    max_attempts,
    expires_at,
    consumed_at,
    created_at,
    mfa_method_id,
    credential_version,
    created_ip
) ON auth.mfa_challenges FROM w2cpay_api;
REVOKE UPDATE (
    id,
    user_id,
    session_id,
    purpose,
    action_code,
    resource_type,
    resource_id,
    request_hash,
    status,
    attempt_count,
    max_attempts,
    expires_at,
    consumed_at,
    created_at,
    mfa_method_id,
    credential_version,
    created_ip
) ON auth.mfa_challenges FROM w2cpay_api;

REVOKE SELECT (
    user_id,
    mfa_method_id,
    totp_time_step,
    challenge_id,
    used_at
) ON auth.mfa_used_timesteps FROM w2cpay_api;
REVOKE INSERT (
    user_id,
    mfa_method_id,
    totp_time_step,
    challenge_id,
    used_at
) ON auth.mfa_used_timesteps FROM w2cpay_api;
REVOKE UPDATE (
    user_id,
    mfa_method_id,
    totp_time_step,
    challenge_id,
    used_at
) ON auth.mfa_used_timesteps FROM w2cpay_api;

-- Migration 000008 already removed these writes. Reassert them because MFA
-- verification must never be able to forge or edit its own security trail.
REVOKE INSERT, UPDATE, DELETE, TRUNCATE
    ON auth.auth_security_events FROM w2cpay_api;
REVOKE INSERT (
    id,
    user_id,
    session_id,
    event_type,
    ip_address,
    details,
    created_at
) ON auth.auth_security_events FROM w2cpay_api;
REVOKE UPDATE (
    id,
    user_id,
    session_id,
    event_type,
    ip_address,
    details,
    created_at
) ON auth.auth_security_events FROM w2cpay_api;

-- The state owner gets only the privileges needed by the functions below.
-- UPDATE(updated_at) on methods exists solely to permit SELECT ... FOR SHARE;
-- no function in this migration writes that column.
GRANT SELECT ON auth.user_mfa_methods TO w2cpay_state_owner;
GRANT UPDATE (updated_at)
    ON auth.user_mfa_methods TO w2cpay_state_owner;
GRANT SELECT, INSERT ON auth.mfa_challenges TO w2cpay_state_owner;
GRANT UPDATE (status, attempt_count, consumed_at, session_id)
    ON auth.mfa_challenges TO w2cpay_state_owner;
GRANT INSERT ON auth.mfa_used_timesteps TO w2cpay_state_owner;

GRANT CREATE ON SCHEMA auth TO w2cpay_state_owner;

RESET ROLE;
SET ROLE w2cpay_state_owner;

-- Session creation must recheck the password credential snapshot while the
-- user row remains locked. The wrapper below is the only API entry point.
REVOKE EXECUTE ON FUNCTION auth.create_auth_session(
    uuid, uuid, uuid, uuid, bytea, inet, bytea, bytea,
    timestamptz, timestamptz, timestamptz
) FROM w2cpay_api;
REVOKE EXECUTE ON FUNCTION auth.record_admin_login_success(
    uuid, bigint, inet
) FROM w2cpay_api;

CREATE FUNCTION auth.create_admin_login_mfa_challenge(
    p_user_id uuid,
    p_credential_version bigint,
    p_request_ip inet,
    p_ttl_seconds integer,
    p_max_attempts integer
)
RETURNS TABLE (
    result_status text,
    result_challenge_id uuid,
    result_mfa_method_id uuid,
    result_expires_at timestamptz
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, auth, pg_temp
AS $function$
DECLARE
    v_now timestamptz := statement_timestamp();
    v_uuid_pattern constant text :=
        '^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$';
    v_user_status varchar(20);
    v_locked_until timestamptz;
    v_two_factor_enabled boolean;
    v_credential_version bigint;
    v_method_ids uuid[];
    v_method_id uuid;
    v_secret_ciphertext bytea;
    v_secret_nonce bytea;
    v_secret_key_version integer;
    v_challenge_id uuid;
    v_expires_at timestamptz;
    v_superseded_count integer;
BEGIN
    IF p_user_id IS NULL
       OR p_user_id::text !~ v_uuid_pattern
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
       )
       OR p_ttl_seconds IS NULL
       OR p_ttl_seconds NOT BETWEEN 60 AND 600
       OR p_max_attempts IS NULL
       OR p_max_attempts NOT BETWEEN 1 AND 10 THEN
        RETURN QUERY
            SELECT
                'INVALID_INPUT'::text,
                NULL::uuid,
                NULL::uuid,
                NULL::timestamptz;
        RETURN;
    END IF;

    -- All mutating MFA functions use one deadlock-resistant lock order:
    -- user -> method -> challenge. Creation has no new challenge row to lock.
    SELECT
        u.status,
        u.locked_until,
        u.two_factor_enabled,
        u.credential_version
    INTO
        v_user_status,
        v_locked_until,
        v_two_factor_enabled,
        v_credential_version
    FROM auth.users AS u
    WHERE u.id = p_user_id
    FOR UPDATE;

    IF NOT FOUND
       OR v_user_status <> 'ACTIVE'
       OR (v_locked_until IS NOT NULL AND v_locked_until > v_now) THEN
        RETURN QUERY
            SELECT
                'USER_NOT_ACTIVE'::text,
                NULL::uuid,
                NULL::uuid,
                NULL::timestamptz;
        RETURN;
    END IF;

    IF v_credential_version <> p_credential_version THEN
        INSERT INTO auth.auth_security_events (
            user_id, event_type, ip_address, details, created_at
        )
        VALUES (
            p_user_id,
            'auth.mfa.login.challenge_rejected',
            p_request_ip,
            jsonb_build_object('reason', 'STALE_CREDENTIAL'),
            v_now
        );

        RETURN QUERY
            SELECT
                'STALE_CREDENTIAL'::text,
                NULL::uuid,
                NULL::uuid,
                NULL::timestamptz;
        RETURN;
    END IF;

    IF NOT v_two_factor_enabled THEN
        RETURN QUERY
            SELECT
                'MFA_NOT_ENABLED'::text,
                NULL::uuid,
                NULL::uuid,
                NULL::timestamptz;
        RETURN;
    END IF;

    SELECT array_agg(candidate.id ORDER BY candidate.id::text)
    INTO v_method_ids
    FROM (
        SELECT m.id
        FROM auth.user_mfa_methods AS m
        WHERE m.user_id = p_user_id
          AND m.method_type = 'TOTP'
          AND m.status = 'ACTIVE'
        ORDER BY m.id::text
        FOR SHARE
    ) AS candidate;

    IF COALESCE(cardinality(v_method_ids), 0) <> 1 THEN
        RETURN QUERY
            SELECT
                'MFA_METHOD_UNAVAILABLE'::text,
                NULL::uuid,
                NULL::uuid,
                NULL::timestamptz;
        RETURN;
    END IF;

    v_method_id := v_method_ids[1];

    SELECT
        m.secret_ciphertext,
        m.secret_nonce,
        m.secret_key_version
    INTO
        v_secret_ciphertext,
        v_secret_nonce,
        v_secret_key_version
    FROM auth.user_mfa_methods AS m
    WHERE m.id = v_method_id;

    IF v_secret_ciphertext IS NULL
       OR octet_length(v_secret_ciphertext) NOT BETWEEN 36 AND 80
       OR v_secret_nonce IS NULL
       OR octet_length(v_secret_nonce) <> 12
       OR v_secret_key_version IS NULL
       OR v_secret_key_version < 1 THEN
        RETURN QUERY
            SELECT
                'MFA_METHOD_UNAVAILABLE'::text,
                NULL::uuid,
                NULL::uuid,
                NULL::timestamptz;
        RETURN;
    END IF;

    v_expires_at := v_now + make_interval(secs => p_ttl_seconds);

    -- Issuing a new LOGIN challenge invalidates every older pending LOGIN
    -- challenge for the account. The user row lock serializes concurrent
    -- issuance, so two requests cannot both remain usable.
    UPDATE auth.mfa_challenges AS c
    SET status = CASE
        WHEN c.expires_at <= v_now THEN 'EXPIRED'
        ELSE 'FAILED'
    END
    WHERE c.user_id = p_user_id
      AND c.purpose = 'LOGIN'
      AND c.status = 'PENDING';
    GET DIAGNOSTICS v_superseded_count = ROW_COUNT;

    BEGIN
        INSERT INTO auth.mfa_challenges (
            user_id,
            session_id,
            purpose,
            action_code,
            resource_type,
            resource_id,
            request_hash,
            status,
            attempt_count,
            max_attempts,
            expires_at,
            consumed_at,
            created_at,
            mfa_method_id,
            credential_version,
            created_ip
        )
        VALUES (
            p_user_id,
            NULL,
            'LOGIN',
            'ADMIN_LOGIN',
            NULL,
            NULL,
            NULL,
            'PENDING',
            0,
            p_max_attempts,
            v_expires_at,
            NULL,
            v_now,
            v_method_id,
            v_credential_version,
            p_request_ip
        )
        RETURNING id INTO v_challenge_id;
    EXCEPTION
        WHEN unique_violation THEN
            RETURN QUERY
                SELECT
                    'CONFLICT'::text,
                    NULL::uuid,
                    NULL::uuid,
                    NULL::timestamptz;
            RETURN;
    END;

    INSERT INTO auth.auth_security_events (
        user_id,
        event_type,
        ip_address,
        details,
        created_at
    )
    VALUES (
        p_user_id,
        'auth.mfa.login.challenge_created',
        p_request_ip,
        jsonb_build_object(
            'challenge_id', v_challenge_id,
            'mfa_method_id', v_method_id,
            'ttl_seconds', p_ttl_seconds,
            'max_attempts', p_max_attempts,
            'superseded_challenges', v_superseded_count
        ),
        v_now
    );

    RETURN QUERY
        SELECT
            'CREATED'::text,
            v_challenge_id,
            v_method_id,
            v_expires_at;
END
$function$;

CREATE FUNCTION auth.load_admin_login_mfa_challenge(
    p_challenge_id uuid,
    p_request_ip inet
)
RETURNS TABLE (
    result_status text,
    result_user_id uuid,
    result_mfa_method_id uuid,
    result_secret_ciphertext bytea,
    result_secret_nonce bytea,
    result_secret_key_version integer,
    result_expires_at timestamptz,
    result_attempt_count integer,
    result_max_attempts integer,
    result_credential_version bigint
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, auth, pg_temp
AS $function$
DECLARE
    v_now timestamptz := statement_timestamp();
    v_uuid_pattern constant text :=
        '^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$';
    v_user_status varchar(20);
    v_locked_until timestamptz;
    v_two_factor_enabled boolean;
    v_user_credential_version bigint;
    v_candidate_user_id uuid;
    v_candidate_method_id uuid;
    v_candidate_credential_version bigint;
    v_method_user_id uuid;
    v_method_type varchar(16);
    v_method_status varchar(20);
    v_secret_ciphertext bytea;
    v_secret_nonce bytea;
    v_secret_key_version integer;
    v_challenge_user_id uuid;
    v_session_id uuid;
    v_purpose varchar(32);
    v_action_code varchar(96);
    v_method_id uuid;
    v_challenge_credential_version bigint;
    v_created_ip inet;
    v_status varchar(20);
    v_attempt_count integer;
    v_max_attempts integer;
    v_expires_at timestamptz;
    v_consumed_at timestamptz;
BEGIN
    IF p_challenge_id IS NULL
       OR p_challenge_id::text !~ v_uuid_pattern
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
            SELECT
                'INVALID_INPUT'::text,
                NULL::uuid,
                NULL::uuid,
                NULL::bytea,
                NULL::bytea,
                NULL::integer,
                NULL::timestamptz,
                NULL::integer,
                NULL::integer,
                NULL::bigint;
        RETURN;
    END IF;

    -- Lock order: user -> method -> challenge. The unlocked challenge lookup
    -- only discovers the candidate method; every field is re-read after the
    -- challenge row is locked.
    SELECT c.user_id, c.mfa_method_id, c.credential_version
    INTO
        v_candidate_user_id,
        v_candidate_method_id,
        v_candidate_credential_version
    FROM auth.mfa_challenges AS c
    WHERE c.id = p_challenge_id;

    IF NOT FOUND
       OR v_candidate_user_id IS NULL
       OR v_candidate_method_id IS NULL
       OR v_candidate_credential_version IS NULL THEN
        RETURN QUERY
            SELECT
                'CHALLENGE_NOT_FOUND'::text,
                NULL::uuid,
                NULL::uuid,
                NULL::bytea,
                NULL::bytea,
                NULL::integer,
                NULL::timestamptz,
                NULL::integer,
                NULL::integer,
                NULL::bigint;
        RETURN;
    END IF;

    SELECT
        u.status,
        u.locked_until,
        u.two_factor_enabled,
        u.credential_version
    INTO
        v_user_status,
        v_locked_until,
        v_two_factor_enabled,
        v_user_credential_version
    FROM auth.users AS u
    WHERE u.id = v_candidate_user_id
    FOR SHARE;

    IF NOT FOUND THEN
        RETURN QUERY
            SELECT
                'CHALLENGE_NOT_FOUND'::text,
                NULL::uuid,
                NULL::uuid,
                NULL::bytea,
                NULL::bytea,
                NULL::integer,
                NULL::timestamptz,
                NULL::integer,
                NULL::integer,
                NULL::bigint;
        RETURN;
    END IF;

    SELECT
        m.user_id,
        m.method_type,
        m.status,
        m.secret_ciphertext,
        m.secret_nonce,
        m.secret_key_version
    INTO
        v_method_user_id,
        v_method_type,
        v_method_status,
        v_secret_ciphertext,
        v_secret_nonce,
        v_secret_key_version
    FROM auth.user_mfa_methods AS m
    WHERE m.id = v_candidate_method_id
    FOR SHARE;

    SELECT
        c.user_id,
        c.session_id,
        c.purpose,
        c.action_code,
        c.mfa_method_id,
        c.credential_version,
        c.created_ip,
        c.status,
        c.attempt_count,
        c.max_attempts,
        c.expires_at,
        c.consumed_at
    INTO
        v_challenge_user_id,
        v_session_id,
        v_purpose,
        v_action_code,
        v_method_id,
        v_challenge_credential_version,
        v_created_ip,
        v_status,
        v_attempt_count,
        v_max_attempts,
        v_expires_at,
        v_consumed_at
    FROM auth.mfa_challenges AS c
    WHERE c.id = p_challenge_id
    FOR UPDATE;

    IF NOT FOUND
       OR v_challenge_user_id <> v_candidate_user_id
       OR v_method_id IS NULL
       OR v_method_id <> v_candidate_method_id
       OR v_challenge_credential_version IS DISTINCT FROM
          v_candidate_credential_version
       OR v_method_user_id <> v_candidate_user_id
       OR v_purpose <> 'LOGIN'
       OR v_action_code <> 'ADMIN_LOGIN'
       OR v_session_id IS NOT NULL
       OR v_created_ip IS DISTINCT FROM p_request_ip THEN
        RETURN QUERY
            SELECT
                'BINDING_MISMATCH'::text,
                NULL::uuid,
                NULL::uuid,
                NULL::bytea,
                NULL::bytea,
                NULL::integer,
                NULL::timestamptz,
                NULL::integer,
                NULL::integer,
                NULL::bigint;
        RETURN;
    END IF;

    IF v_user_credential_version IS DISTINCT FROM
       v_challenge_credential_version THEN
        UPDATE auth.mfa_challenges
        SET status = 'FAILED'
        WHERE id = p_challenge_id
          AND status = 'PENDING';

        INSERT INTO auth.auth_security_events (
            user_id, event_type, ip_address, details, created_at
        )
        VALUES (
            v_candidate_user_id,
            'auth.mfa.login.rejected',
            p_request_ip,
            jsonb_build_object(
                'challenge_id', p_challenge_id,
                'reason', 'STALE_CREDENTIAL'
            ),
            v_now
        );

        RETURN QUERY
            SELECT
                'STALE_CREDENTIAL'::text,
                NULL::uuid,
                NULL::uuid,
                NULL::bytea,
                NULL::bytea,
                NULL::integer,
                NULL::timestamptz,
                NULL::integer,
                NULL::integer,
                NULL::bigint;
        RETURN;
    END IF;

    IF v_user_status <> 'ACTIVE'
       OR NOT v_two_factor_enabled
       OR (v_locked_until IS NOT NULL AND v_locked_until > v_now) THEN
        UPDATE auth.mfa_challenges
        SET status = 'FAILED'
        WHERE id = p_challenge_id
          AND status = 'PENDING';

        INSERT INTO auth.auth_security_events (
            user_id, event_type, ip_address, details, created_at
        )
        VALUES (
            v_candidate_user_id,
            'auth.mfa.login.rejected',
            p_request_ip,
            jsonb_build_object(
                'challenge_id', p_challenge_id,
                'reason', 'USER_NOT_ACTIVE'
            ),
            v_now
        );

        RETURN QUERY
            SELECT
                'USER_NOT_ACTIVE'::text,
                NULL::uuid,
                NULL::uuid,
                NULL::bytea,
                NULL::bytea,
                NULL::integer,
                NULL::timestamptz,
                NULL::integer,
                NULL::integer,
                NULL::bigint;
        RETURN;
    END IF;

    IF v_method_type <> 'TOTP'
       OR v_method_status <> 'ACTIVE'
       OR v_secret_ciphertext IS NULL
       OR octet_length(v_secret_ciphertext) NOT BETWEEN 36 AND 80
       OR v_secret_nonce IS NULL
       OR octet_length(v_secret_nonce) <> 12
       OR v_secret_key_version IS NULL
       OR v_secret_key_version < 1 THEN
        UPDATE auth.mfa_challenges
        SET status = 'FAILED'
        WHERE id = p_challenge_id
          AND status = 'PENDING';

        INSERT INTO auth.auth_security_events (
            user_id, event_type, ip_address, details, created_at
        )
        VALUES (
            v_candidate_user_id,
            'auth.mfa.login.rejected',
            p_request_ip,
            jsonb_build_object(
                'challenge_id', p_challenge_id,
                'reason', 'METHOD_NOT_ACTIVE'
            ),
            v_now
        );

        RETURN QUERY
            SELECT
                'METHOD_NOT_ACTIVE'::text,
                NULL::uuid,
                NULL::uuid,
                NULL::bytea,
                NULL::bytea,
                NULL::integer,
                NULL::timestamptz,
                NULL::integer,
                NULL::integer,
                NULL::bigint;
        RETURN;
    END IF;

    IF v_status = 'PENDING' AND v_expires_at <= v_now THEN
        UPDATE auth.mfa_challenges
        SET status = 'EXPIRED'
        WHERE id = p_challenge_id;

        INSERT INTO auth.auth_security_events (
            user_id, event_type, ip_address, details, created_at
        )
        VALUES (
            v_candidate_user_id,
            'auth.mfa.login.challenge_expired',
            p_request_ip,
            jsonb_build_object('challenge_id', p_challenge_id),
            v_now
        );

        RETURN QUERY
            SELECT
                'CHALLENGE_EXPIRED'::text,
                NULL::uuid,
                NULL::uuid,
                NULL::bytea,
                NULL::bytea,
                NULL::integer,
                NULL::timestamptz,
                NULL::integer,
                NULL::integer,
                NULL::bigint;
        RETURN;
    ELSIF v_status = 'EXPIRED' THEN
        RETURN QUERY
            SELECT
                'CHALLENGE_EXPIRED'::text,
                NULL::uuid,
                NULL::uuid,
                NULL::bytea,
                NULL::bytea,
                NULL::integer,
                NULL::timestamptz,
                NULL::integer,
                NULL::integer,
                NULL::bigint;
        RETURN;
    ELSIF v_status = 'FAILED'
          OR v_attempt_count >= v_max_attempts THEN
        RETURN QUERY
            SELECT
                'CHALLENGE_FAILED'::text,
                NULL::uuid,
                NULL::uuid,
                NULL::bytea,
                NULL::bytea,
                NULL::integer,
                NULL::timestamptz,
                NULL::integer,
                NULL::integer,
                NULL::bigint;
        RETURN;
    ELSIF v_status = 'CONSUMED' OR v_consumed_at IS NOT NULL THEN
        RETURN QUERY
            SELECT
                'CHALLENGE_CONSUMED'::text,
                NULL::uuid,
                NULL::uuid,
                NULL::bytea,
                NULL::bytea,
                NULL::integer,
                NULL::timestamptz,
                NULL::integer,
                NULL::integer,
                NULL::bigint;
        RETURN;
    ELSIF v_status <> 'PENDING' THEN
        RETURN QUERY
            SELECT
                'CHALLENGE_INVALID_STATE'::text,
                NULL::uuid,
                NULL::uuid,
                NULL::bytea,
                NULL::bytea,
                NULL::integer,
                NULL::timestamptz,
                NULL::integer,
                NULL::integer,
                NULL::bigint;
        RETURN;
    END IF;

    RETURN QUERY
        SELECT
            'READY'::text,
            v_candidate_user_id,
            v_method_id,
            v_secret_ciphertext,
            v_secret_nonce,
            v_secret_key_version,
            v_expires_at,
            v_attempt_count,
            v_max_attempts,
            v_challenge_credential_version;
END
$function$;

CREATE FUNCTION auth.record_admin_login_mfa_failure(
    p_challenge_id uuid,
    p_request_ip inet
)
RETURNS TABLE (
    result_status text,
    result_attempt_count integer
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, auth, pg_temp
AS $function$
DECLARE
    v_now timestamptz := statement_timestamp();
    v_uuid_pattern constant text :=
        '^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$';
    v_user_status varchar(20);
    v_locked_until timestamptz;
    v_two_factor_enabled boolean;
    v_user_credential_version bigint;
    v_candidate_user_id uuid;
    v_candidate_method_id uuid;
    v_candidate_credential_version bigint;
    v_method_user_id uuid;
    v_method_type varchar(16);
    v_method_status varchar(20);
    v_challenge_user_id uuid;
    v_session_id uuid;
    v_purpose varchar(32);
    v_action_code varchar(96);
    v_bound_method_id uuid;
    v_challenge_credential_version bigint;
    v_created_ip inet;
    v_status varchar(20);
    v_attempt_count integer;
    v_max_attempts integer;
    v_expires_at timestamptz;
    v_consumed_at timestamptz;
    v_new_attempt_count integer;
BEGIN
    IF p_challenge_id IS NULL
       OR p_challenge_id::text !~ v_uuid_pattern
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
        RETURN QUERY SELECT 'INVALID_INPUT'::text, NULL::integer;
        RETURN;
    END IF;

    -- Discover candidate bindings without a row lock, then lock in the fixed
    -- user -> method -> challenge order and re-read every challenge field.
    SELECT c.user_id, c.mfa_method_id, c.credential_version
    INTO
        v_candidate_user_id,
        v_candidate_method_id,
        v_candidate_credential_version
    FROM auth.mfa_challenges AS c
    WHERE c.id = p_challenge_id;

    IF NOT FOUND
       OR v_candidate_user_id IS NULL
       OR v_candidate_method_id IS NULL
       OR v_candidate_credential_version IS NULL THEN
        RETURN QUERY SELECT 'CHALLENGE_NOT_FOUND'::text, NULL::integer;
        RETURN;
    END IF;

    SELECT
        u.status,
        u.locked_until,
        u.two_factor_enabled,
        u.credential_version
    INTO
        v_user_status,
        v_locked_until,
        v_two_factor_enabled,
        v_user_credential_version
    FROM auth.users AS u
    WHERE u.id = v_candidate_user_id
    FOR SHARE;

    SELECT m.user_id, m.method_type, m.status
    INTO v_method_user_id, v_method_type, v_method_status
    FROM auth.user_mfa_methods AS m
    WHERE m.id = v_candidate_method_id
    FOR SHARE;

    SELECT
        c.user_id,
        c.session_id,
        c.purpose,
        c.action_code,
        c.mfa_method_id,
        c.credential_version,
        c.created_ip,
        c.status,
        c.attempt_count,
        c.max_attempts,
        c.expires_at,
        c.consumed_at
    INTO
        v_challenge_user_id,
        v_session_id,
        v_purpose,
        v_action_code,
        v_bound_method_id,
        v_challenge_credential_version,
        v_created_ip,
        v_status,
        v_attempt_count,
        v_max_attempts,
        v_expires_at,
        v_consumed_at
    FROM auth.mfa_challenges AS c
    WHERE c.id = p_challenge_id
    FOR UPDATE;

    IF v_challenge_user_id IS NULL THEN
        RETURN QUERY SELECT 'CHALLENGE_NOT_FOUND'::text, NULL::integer;
        RETURN;
    END IF;

    IF v_challenge_user_id IS DISTINCT FROM v_candidate_user_id
       OR v_bound_method_id IS DISTINCT FROM v_candidate_method_id
       OR v_challenge_credential_version IS DISTINCT FROM
          v_candidate_credential_version
       OR v_method_user_id IS DISTINCT FROM v_candidate_user_id
       OR v_purpose <> 'LOGIN'
       OR v_action_code <> 'ADMIN_LOGIN'
       OR v_session_id IS NOT NULL
       OR v_created_ip IS DISTINCT FROM p_request_ip THEN
        RETURN QUERY SELECT 'BINDING_MISMATCH'::text, NULL::integer;
        RETURN;
    END IF;

    IF v_user_credential_version IS DISTINCT FROM
       v_challenge_credential_version THEN
        UPDATE auth.mfa_challenges
        SET status = 'FAILED'
        WHERE id = p_challenge_id
          AND status = 'PENDING';

        INSERT INTO auth.auth_security_events (
            user_id, event_type, ip_address, details, created_at
        )
        VALUES (
            v_candidate_user_id,
            'auth.mfa.login.rejected',
            p_request_ip,
            jsonb_build_object(
                'challenge_id', p_challenge_id,
                'reason', 'STALE_CREDENTIAL'
            ),
            v_now
        );

        RETURN QUERY SELECT 'STALE_CREDENTIAL'::text, NULL::integer;
        RETURN;
    END IF;

    IF v_user_status IS DISTINCT FROM 'ACTIVE'
       OR v_two_factor_enabled IS DISTINCT FROM true
       OR (v_locked_until IS NOT NULL AND v_locked_until > v_now) THEN
        UPDATE auth.mfa_challenges
        SET status = 'FAILED'
        WHERE id = p_challenge_id
          AND status = 'PENDING';

        INSERT INTO auth.auth_security_events (
            user_id, event_type, ip_address, details, created_at
        )
        VALUES (
            v_candidate_user_id,
            'auth.mfa.login.rejected',
            p_request_ip,
            jsonb_build_object(
                'challenge_id', p_challenge_id,
                'reason', 'USER_NOT_ACTIVE'
            ),
            v_now
        );

        RETURN QUERY SELECT 'USER_NOT_ACTIVE'::text, NULL::integer;
        RETURN;
    END IF;

    IF v_method_type IS DISTINCT FROM 'TOTP'
       OR v_method_status IS DISTINCT FROM 'ACTIVE' THEN
        UPDATE auth.mfa_challenges
        SET status = 'FAILED'
        WHERE id = p_challenge_id
          AND status = 'PENDING';

        INSERT INTO auth.auth_security_events (
            user_id, event_type, ip_address, details, created_at
        )
        VALUES (
            v_candidate_user_id,
            'auth.mfa.login.rejected',
            p_request_ip,
            jsonb_build_object(
                'challenge_id', p_challenge_id,
                'reason', 'METHOD_NOT_ACTIVE'
            ),
            v_now
        );

        RETURN QUERY SELECT 'METHOD_NOT_ACTIVE'::text, NULL::integer;
        RETURN;
    END IF;

    IF v_status = 'PENDING' AND v_expires_at <= v_now THEN
        UPDATE auth.mfa_challenges
        SET status = 'EXPIRED'
        WHERE id = p_challenge_id;

        INSERT INTO auth.auth_security_events (
            user_id, event_type, ip_address, details, created_at
        )
        VALUES (
            v_candidate_user_id,
            'auth.mfa.login.challenge_expired',
            p_request_ip,
            jsonb_build_object('challenge_id', p_challenge_id),
            v_now
        );

        RETURN QUERY SELECT 'CHALLENGE_EXPIRED'::text, NULL::integer;
        RETURN;
    ELSIF v_status = 'EXPIRED' THEN
        RETURN QUERY SELECT 'CHALLENGE_EXPIRED'::text, NULL::integer;
        RETURN;
    ELSIF v_status = 'FAILED'
          OR v_attempt_count >= v_max_attempts THEN
        RETURN QUERY SELECT 'CHALLENGE_FAILED'::text, v_attempt_count;
        RETURN;
    ELSIF v_status = 'CONSUMED' OR v_consumed_at IS NOT NULL THEN
        RETURN QUERY SELECT 'CHALLENGE_CONSUMED'::text, v_attempt_count;
        RETURN;
    ELSIF v_status <> 'PENDING' THEN
        RETURN QUERY
            SELECT 'CHALLENGE_INVALID_STATE'::text, NULL::integer;
        RETURN;
    END IF;

    v_new_attempt_count := LEAST(v_attempt_count + 1, v_max_attempts);

    UPDATE auth.mfa_challenges
    SET
        attempt_count = v_new_attempt_count,
        status = CASE
            WHEN v_new_attempt_count >= v_max_attempts THEN 'FAILED'
            ELSE 'PENDING'
        END
    WHERE id = p_challenge_id;

    INSERT INTO auth.auth_security_events (
        user_id,
        event_type,
        ip_address,
        details,
        created_at
    )
    VALUES (
        v_candidate_user_id,
        'auth.mfa.login.verification_failed',
        p_request_ip,
        jsonb_build_object(
            'challenge_id', p_challenge_id,
            'mfa_method_id', v_candidate_method_id,
            'attempt_count', v_new_attempt_count,
            'max_attempts', v_max_attempts,
            'terminal', v_new_attempt_count >= v_max_attempts
        ),
        v_now
    );

    IF v_new_attempt_count >= v_max_attempts THEN
        RETURN QUERY
            SELECT 'ATTEMPTS_EXHAUSTED'::text, v_new_attempt_count;
        RETURN;
    END IF;

    RETURN QUERY SELECT 'ATTEMPT_RECORDED'::text, v_new_attempt_count;
END
$function$;

CREATE FUNCTION auth.consume_admin_login_mfa_challenge(
    p_challenge_id uuid,
    p_totp_time_step bigint,
    p_request_ip inet
)
RETURNS TABLE (
    result_status text,
    result_user_id uuid,
    result_mfa_method_id uuid,
    result_consumed_at timestamptz,
    result_credential_version bigint
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, auth, pg_temp
AS $function$
DECLARE
    v_now timestamptz := statement_timestamp();
    v_uuid_pattern constant text :=
        '^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$';
    v_current_time_step bigint :=
        floor(extract(epoch FROM statement_timestamp()) / 30)::bigint;
    v_user_status varchar(20);
    v_locked_until timestamptz;
    v_two_factor_enabled boolean;
    v_user_credential_version bigint;
    v_candidate_user_id uuid;
    v_candidate_method_id uuid;
    v_candidate_credential_version bigint;
    v_method_user_id uuid;
    v_method_type varchar(16);
    v_method_status varchar(20);
    v_challenge_user_id uuid;
    v_session_id uuid;
    v_purpose varchar(32);
    v_action_code varchar(96);
    v_bound_method_id uuid;
    v_challenge_credential_version bigint;
    v_created_ip inet;
    v_status varchar(20);
    v_attempt_count integer;
    v_max_attempts integer;
    v_expires_at timestamptz;
    v_consumed_at timestamptz;
BEGIN
    IF p_challenge_id IS NULL
       OR p_challenge_id::text !~ v_uuid_pattern
       OR p_totp_time_step IS NULL
       OR p_totp_time_step < greatest(v_current_time_step - 1, 0)
       OR p_totp_time_step > v_current_time_step + 1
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
            SELECT
                'INVALID_INPUT'::text,
                NULL::uuid,
                NULL::uuid,
                NULL::timestamptz,
                NULL::bigint;
        RETURN;
    END IF;

    -- Discover candidate bindings without a row lock, then lock in the fixed
    -- user -> method -> challenge order and re-read every challenge field. A
    -- concurrent double consume serializes; only the first can reach INSERT.
    SELECT c.user_id, c.mfa_method_id, c.credential_version
    INTO
        v_candidate_user_id,
        v_candidate_method_id,
        v_candidate_credential_version
    FROM auth.mfa_challenges AS c
    WHERE c.id = p_challenge_id;

    IF NOT FOUND
       OR v_candidate_user_id IS NULL
       OR v_candidate_method_id IS NULL
       OR v_candidate_credential_version IS NULL THEN
        RETURN QUERY
            SELECT
                'CHALLENGE_NOT_FOUND'::text,
                NULL::uuid,
                NULL::uuid,
                NULL::timestamptz,
                NULL::bigint;
        RETURN;
    END IF;

    SELECT
        u.status,
        u.locked_until,
        u.two_factor_enabled,
        u.credential_version
    INTO
        v_user_status,
        v_locked_until,
        v_two_factor_enabled,
        v_user_credential_version
    FROM auth.users AS u
    WHERE u.id = v_candidate_user_id
    FOR SHARE;

    SELECT m.user_id, m.method_type, m.status
    INTO v_method_user_id, v_method_type, v_method_status
    FROM auth.user_mfa_methods AS m
    WHERE m.id = v_candidate_method_id
    FOR SHARE;

    SELECT
        c.user_id,
        c.session_id,
        c.purpose,
        c.action_code,
        c.mfa_method_id,
        c.credential_version,
        c.created_ip,
        c.status,
        c.attempt_count,
        c.max_attempts,
        c.expires_at,
        c.consumed_at
    INTO
        v_challenge_user_id,
        v_session_id,
        v_purpose,
        v_action_code,
        v_bound_method_id,
        v_challenge_credential_version,
        v_created_ip,
        v_status,
        v_attempt_count,
        v_max_attempts,
        v_expires_at,
        v_consumed_at
    FROM auth.mfa_challenges AS c
    WHERE c.id = p_challenge_id
    FOR UPDATE;

    IF v_challenge_user_id IS NULL THEN
        RETURN QUERY
            SELECT
                'CHALLENGE_NOT_FOUND'::text,
                NULL::uuid,
                NULL::uuid,
                NULL::timestamptz,
                NULL::bigint;
        RETURN;
    END IF;

    IF v_challenge_user_id IS DISTINCT FROM v_candidate_user_id
       OR v_bound_method_id IS DISTINCT FROM v_candidate_method_id
       OR v_challenge_credential_version IS DISTINCT FROM
          v_candidate_credential_version
       OR v_method_user_id IS DISTINCT FROM v_candidate_user_id
       OR v_purpose <> 'LOGIN'
       OR v_action_code <> 'ADMIN_LOGIN'
       OR v_session_id IS NOT NULL
       OR v_created_ip IS DISTINCT FROM p_request_ip THEN
        RETURN QUERY
            SELECT
                'BINDING_MISMATCH'::text,
                NULL::uuid,
                NULL::uuid,
                NULL::timestamptz,
                NULL::bigint;
        RETURN;
    END IF;

    IF v_user_credential_version IS DISTINCT FROM
       v_challenge_credential_version THEN
        UPDATE auth.mfa_challenges
        SET status = 'FAILED'
        WHERE id = p_challenge_id
          AND status = 'PENDING';

        INSERT INTO auth.auth_security_events (
            user_id, event_type, ip_address, details, created_at
        )
        VALUES (
            v_candidate_user_id,
            'auth.mfa.login.rejected',
            p_request_ip,
            jsonb_build_object(
                'challenge_id', p_challenge_id,
                'reason', 'STALE_CREDENTIAL'
            ),
            v_now
        );

        RETURN QUERY
            SELECT
                'STALE_CREDENTIAL'::text,
                NULL::uuid,
                NULL::uuid,
                NULL::timestamptz,
                NULL::bigint;
        RETURN;
    END IF;

    IF v_user_status IS DISTINCT FROM 'ACTIVE'
       OR v_two_factor_enabled IS DISTINCT FROM true
       OR (v_locked_until IS NOT NULL AND v_locked_until > v_now) THEN
        UPDATE auth.mfa_challenges
        SET status = 'FAILED'
        WHERE id = p_challenge_id
          AND status = 'PENDING';

        INSERT INTO auth.auth_security_events (
            user_id, event_type, ip_address, details, created_at
        )
        VALUES (
            v_candidate_user_id,
            'auth.mfa.login.rejected',
            p_request_ip,
            jsonb_build_object(
                'challenge_id', p_challenge_id,
                'reason', 'USER_NOT_ACTIVE'
            ),
            v_now
        );

        RETURN QUERY
            SELECT
                'USER_NOT_ACTIVE'::text,
                NULL::uuid,
                NULL::uuid,
                NULL::timestamptz,
                NULL::bigint;
        RETURN;
    END IF;

    IF v_method_type IS DISTINCT FROM 'TOTP'
       OR v_method_status IS DISTINCT FROM 'ACTIVE' THEN
        UPDATE auth.mfa_challenges
        SET status = 'FAILED'
        WHERE id = p_challenge_id
          AND status = 'PENDING';

        INSERT INTO auth.auth_security_events (
            user_id, event_type, ip_address, details, created_at
        )
        VALUES (
            v_candidate_user_id,
            'auth.mfa.login.rejected',
            p_request_ip,
            jsonb_build_object(
                'challenge_id', p_challenge_id,
                'reason', 'METHOD_NOT_ACTIVE'
            ),
            v_now
        );

        RETURN QUERY
            SELECT
                'METHOD_NOT_ACTIVE'::text,
                NULL::uuid,
                NULL::uuid,
                NULL::timestamptz,
                NULL::bigint;
        RETURN;
    END IF;

    IF v_status = 'PENDING' AND v_expires_at <= v_now THEN
        UPDATE auth.mfa_challenges
        SET status = 'EXPIRED'
        WHERE id = p_challenge_id;

        INSERT INTO auth.auth_security_events (
            user_id, event_type, ip_address, details, created_at
        )
        VALUES (
            v_candidate_user_id,
            'auth.mfa.login.challenge_expired',
            p_request_ip,
            jsonb_build_object('challenge_id', p_challenge_id),
            v_now
        );

        RETURN QUERY
            SELECT
                'CHALLENGE_EXPIRED'::text,
                NULL::uuid,
                NULL::uuid,
                NULL::timestamptz,
                NULL::bigint;
        RETURN;
    ELSIF v_status = 'EXPIRED' THEN
        RETURN QUERY
            SELECT
                'CHALLENGE_EXPIRED'::text,
                NULL::uuid,
                NULL::uuid,
                NULL::timestamptz,
                NULL::bigint;
        RETURN;
    ELSIF v_status = 'FAILED'
          OR v_attempt_count >= v_max_attempts THEN
        RETURN QUERY
            SELECT
                'CHALLENGE_FAILED'::text,
                NULL::uuid,
                NULL::uuid,
                NULL::timestamptz,
                NULL::bigint;
        RETURN;
    ELSIF v_status = 'CONSUMED' OR v_consumed_at IS NOT NULL THEN
        RETURN QUERY
            SELECT
                'CHALLENGE_CONSUMED'::text,
                NULL::uuid,
                NULL::uuid,
                NULL::timestamptz,
                NULL::bigint;
        RETURN;
    ELSIF v_status <> 'PENDING' THEN
        RETURN QUERY
            SELECT
                'CHALLENGE_INVALID_STATE'::text,
                NULL::uuid,
                NULL::uuid,
                NULL::timestamptz,
                NULL::bigint;
        RETURN;
    END IF;

    BEGIN
        INSERT INTO auth.mfa_used_timesteps (
            user_id,
            mfa_method_id,
            totp_time_step,
            challenge_id,
            used_at
        )
        VALUES (
            v_candidate_user_id,
            v_candidate_method_id,
            p_totp_time_step,
            p_challenge_id,
            v_now
        );
    EXCEPTION
        WHEN unique_violation THEN
            -- The subtransaction rolls back the failed INSERT. Persist a
            -- terminal challenge state and return REPLAY instead of raising,
            -- because raising would undo the security response.
            UPDATE auth.mfa_challenges
            SET status = 'FAILED'
            WHERE id = p_challenge_id
              AND status = 'PENDING';

            INSERT INTO auth.auth_security_events (
                user_id,
                event_type,
                ip_address,
                details,
                created_at
            )
            VALUES (
                v_candidate_user_id,
                'auth.mfa.login.replay_detected',
                p_request_ip,
                jsonb_build_object(
                    'challenge_id', p_challenge_id,
                    'mfa_method_id', v_candidate_method_id
                ),
                v_now
            );

            RETURN QUERY
                SELECT
                    'REPLAY'::text,
                    NULL::uuid,
                    NULL::uuid,
                    NULL::timestamptz,
                    NULL::bigint;
            RETURN;
    END;

    UPDATE auth.mfa_challenges
    SET
        status = 'CONSUMED',
        consumed_at = v_now
    WHERE id = p_challenge_id;

    INSERT INTO auth.auth_security_events (
        user_id,
        event_type,
        ip_address,
        details,
        created_at
    )
    VALUES (
        v_candidate_user_id,
        'auth.mfa.login.verified',
        p_request_ip,
        jsonb_build_object(
            'challenge_id', p_challenge_id,
            'mfa_method_id', v_candidate_method_id
        ),
        v_now
    );

    RETURN QUERY
        SELECT
            'VERIFIED'::text,
            v_candidate_user_id,
            v_candidate_method_id,
            v_now,
            v_challenge_credential_version;
END
$function$;

CREATE FUNCTION auth.create_admin_auth_session(
    p_user_id uuid,
    p_credential_version bigint,
    p_challenge_id uuid,
    p_session_id uuid,
    p_family_id uuid,
    p_refresh_token_id uuid,
    p_refresh_token_hash bytea,
    p_created_ip inet,
    p_device_fingerprint_hash bytea,
    p_user_agent_hash bytea,
    p_mfa_satisfied_at timestamptz,
    p_session_expires_at timestamptz,
    p_refresh_expires_at timestamptz
)
RETURNS TABLE (
    result_status text,
    result_session_id uuid,
    result_refresh_token_id uuid
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, auth, pg_temp
AS $function$
DECLARE
    v_now timestamptz := statement_timestamp();
    v_uuid_pattern constant text :=
        '^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$';
    v_credential_version bigint;
    v_user_status varchar(20);
    v_locked_until timestamptz;
    v_two_factor_enabled boolean;
    v_previous_failed_login_count integer;
    v_candidate_user_id uuid;
    v_candidate_method_id uuid;
    v_candidate_credential_version bigint;
    v_method_user_id uuid;
    v_method_type varchar(16);
    v_method_status varchar(20);
    v_challenge_user_id uuid;
    v_challenge_method_id uuid;
    v_challenge_credential_version bigint;
    v_challenge_ip inet;
    v_challenge_session_id uuid;
    v_challenge_purpose varchar(32);
    v_challenge_action_code varchar(96);
    v_challenge_status varchar(20);
    v_challenge_consumed_at timestamptz;
    v_session_status text;
    v_created_session_id uuid;
    v_created_refresh_token_id uuid;
BEGIN
    IF p_user_id IS NULL
       OR p_challenge_id IS NULL
       OR p_user_id::text !~ v_uuid_pattern
       OR p_challenge_id::text !~ v_uuid_pattern
       OR p_credential_version IS NULL
       OR p_credential_version < 1
       OR p_created_ip IS NULL
       OR family(p_created_ip) NOT IN (4, 6)
       OR (
           family(p_created_ip) = 4
           AND masklen(p_created_ip) <> 32
       )
       OR (
           family(p_created_ip) = 6
           AND masklen(p_created_ip) <> 128
       ) THEN
        RETURN QUERY
            SELECT 'INVALID_INPUT'::text, NULL::uuid, NULL::uuid;
        RETURN;
    END IF;

    -- Lock order is user -> method -> challenge, matching every MFA mutation.
    -- The user UPDATE lock is held across session creation and login-success
    -- bookkeeping, so password/status/lock changes cannot slip between them.
    SELECT
        u.credential_version,
        u.status,
        u.locked_until,
        u.two_factor_enabled,
        u.failed_login_count
    INTO
        v_credential_version,
        v_user_status,
        v_locked_until,
        v_two_factor_enabled,
        v_previous_failed_login_count
    FROM auth.users AS u
    WHERE u.id = p_user_id
    FOR UPDATE;

    IF NOT FOUND
       OR v_user_status <> 'ACTIVE'
       OR NOT v_two_factor_enabled
       OR (v_locked_until IS NOT NULL AND v_locked_until > v_now) THEN
        RETURN QUERY
            SELECT 'USER_NOT_ACTIVE'::text, NULL::uuid, NULL::uuid;
        RETURN;
    END IF;

    IF v_credential_version <> p_credential_version THEN
        INSERT INTO auth.auth_security_events (
            user_id, event_type, ip_address, details, created_at
        )
        VALUES (
            p_user_id,
            'auth.session.creation_rejected',
            p_created_ip,
            jsonb_build_object('reason', 'STALE_CREDENTIAL'),
            v_now
        );

        RETURN QUERY
            SELECT 'STALE_CREDENTIAL'::text, NULL::uuid, NULL::uuid;
        RETURN;
    END IF;

    -- This lookup does not lock the challenge. It only discovers the method
    -- required to preserve the global lock order; all values are re-read and
    -- compared after the challenge row is locked.
    SELECT c.user_id, c.mfa_method_id, c.credential_version
    INTO
        v_candidate_user_id,
        v_candidate_method_id,
        v_candidate_credential_version
    FROM auth.mfa_challenges AS c
    WHERE c.id = p_challenge_id;

    IF NOT FOUND
       OR v_candidate_user_id <> p_user_id
       OR v_candidate_method_id IS NULL
       OR v_candidate_credential_version <> p_credential_version THEN
        RETURN QUERY
            SELECT 'CHALLENGE_NOT_FOUND'::text, NULL::uuid, NULL::uuid;
        RETURN;
    END IF;

    SELECT m.user_id, m.method_type, m.status
    INTO v_method_user_id, v_method_type, v_method_status
    FROM auth.user_mfa_methods AS m
    WHERE m.id = v_candidate_method_id
    FOR SHARE;

    SELECT
        c.user_id,
        c.mfa_method_id,
        c.credential_version,
        c.created_ip,
        c.session_id,
        c.purpose,
        c.action_code,
        c.status,
        c.consumed_at
    INTO
        v_challenge_user_id,
        v_challenge_method_id,
        v_challenge_credential_version,
        v_challenge_ip,
        v_challenge_session_id,
        v_challenge_purpose,
        v_challenge_action_code,
        v_challenge_status,
        v_challenge_consumed_at
    FROM auth.mfa_challenges AS c
    WHERE c.id = p_challenge_id
    FOR UPDATE;

    IF NOT FOUND
       OR v_challenge_user_id <> p_user_id
       OR v_challenge_user_id <> v_candidate_user_id
       OR v_challenge_method_id IS DISTINCT FROM v_candidate_method_id
       OR v_challenge_credential_version IS DISTINCT FROM
          v_candidate_credential_version
       OR v_challenge_credential_version <> p_credential_version
       OR v_challenge_ip IS DISTINCT FROM p_created_ip
       OR v_challenge_purpose <> 'LOGIN'
       OR v_challenge_action_code <> 'ADMIN_LOGIN'
       OR v_method_user_id IS DISTINCT FROM p_user_id
       OR v_method_type IS DISTINCT FROM 'TOTP'
       OR v_method_status IS DISTINCT FROM 'ACTIVE' THEN
        RETURN QUERY
            SELECT 'BINDING_MISMATCH'::text, NULL::uuid, NULL::uuid;
        RETURN;
    END IF;

    IF v_challenge_status <> 'CONSUMED'
       OR v_challenge_consumed_at IS NULL
       OR v_challenge_session_id IS NOT NULL THEN
        RETURN QUERY
            SELECT 'CHALLENGE_NOT_CONSUMED'::text, NULL::uuid, NULL::uuid;
        RETURN;
    END IF;

    IF v_challenge_consumed_at < v_now - interval '5 minutes'
       OR v_challenge_consumed_at > v_now + interval '30 seconds'
       OR p_mfa_satisfied_at IS DISTINCT FROM v_challenge_consumed_at THEN
        RETURN QUERY
            SELECT 'CHALLENGE_TOO_OLD'::text, NULL::uuid, NULL::uuid;
        RETURN;
    END IF;

    SELECT
        s.result_status,
        s.result_session_id,
        s.result_refresh_token_id
    INTO
        v_session_status,
        v_created_session_id,
        v_created_refresh_token_id
    FROM auth.create_auth_session(
        p_user_id,
        p_session_id,
        p_family_id,
        p_refresh_token_id,
        p_refresh_token_hash,
        p_created_ip,
        p_device_fingerprint_hash,
        p_user_agent_hash,
        v_challenge_consumed_at,
        p_session_expires_at,
        p_refresh_expires_at
    ) AS s;

    IF v_session_status <> 'CREATED' THEN
        RETURN QUERY
            SELECT
                v_session_status,
                v_created_session_id,
                v_created_refresh_token_id;
        RETURN;
    END IF;

    UPDATE auth.mfa_challenges
    SET session_id = v_created_session_id
    WHERE id = p_challenge_id;

    UPDATE auth.users
    SET
        failed_login_count = 0,
        locked_until = NULL,
        last_login_ip = p_created_ip,
        last_login_at = v_now,
        updated_at = v_now
    WHERE id = p_user_id;

    INSERT INTO auth.auth_security_events (
        user_id,
        session_id,
        event_type,
        ip_address,
        details,
        created_at
    )
    VALUES (
        p_user_id,
        v_created_session_id,
        'auth.login.succeeded',
        p_created_ip,
        jsonb_build_object(
            'challenge_id', p_challenge_id,
            'previous_failed_login_count', v_previous_failed_login_count
        ),
        v_now
    );

    RETURN QUERY
        SELECT
            'CREATED'::text,
            v_created_session_id,
            v_created_refresh_token_id;
END
$function$;

REVOKE ALL ON FUNCTION auth.create_admin_login_mfa_challenge(
    uuid, bigint, inet, integer, integer
) FROM PUBLIC;
REVOKE ALL ON FUNCTION auth.load_admin_login_mfa_challenge(
    uuid, inet
) FROM PUBLIC;
REVOKE ALL ON FUNCTION auth.record_admin_login_mfa_failure(
    uuid, inet
) FROM PUBLIC;
REVOKE ALL ON FUNCTION auth.consume_admin_login_mfa_challenge(
    uuid, bigint, inet
) FROM PUBLIC;
REVOKE ALL ON FUNCTION auth.create_admin_auth_session(
    uuid, bigint, uuid, uuid, uuid, uuid, bytea, inet, bytea, bytea,
    timestamptz, timestamptz, timestamptz
) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION auth.create_admin_login_mfa_challenge(
    uuid, bigint, inet, integer, integer
) TO w2cpay_api;
GRANT EXECUTE ON FUNCTION auth.load_admin_login_mfa_challenge(
    uuid, inet
) TO w2cpay_api;
GRANT EXECUTE ON FUNCTION auth.record_admin_login_mfa_failure(
    uuid, inet
) TO w2cpay_api;
GRANT EXECUTE ON FUNCTION auth.consume_admin_login_mfa_challenge(
    uuid, bigint, inet
) TO w2cpay_api;
GRANT EXECUTE ON FUNCTION auth.create_admin_auth_session(
    uuid, bigint, uuid, uuid, uuid, uuid, bytea, inet, bytea, bytea,
    timestamptz, timestamptz, timestamptz
) TO w2cpay_api;

RESET ROLE;
SET ROLE w2cpay_table_owner;

REVOKE CREATE ON SCHEMA auth FROM w2cpay_state_owner;

RESET ROLE;

COMMIT;
