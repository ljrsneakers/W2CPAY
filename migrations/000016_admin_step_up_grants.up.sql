-- Database-enforced administrator STEP_UP boundary.
--
-- A TOTP challenge proves possession of the configured second factor.  A
-- separate, hash-only grant authorizes exactly one bound high-risk request.
-- The owner-only grant consumer is intended to be composed inside a business
-- SECURITY DEFINER transaction so grant consumption rolls back when the
-- protected business mutation fails.

BEGIN;

-- The v2/v15 manual-review function accepted any recent synthetic CONSUMED
-- STEP_UP challenge. Disable it before publishing the replacement boundary.
SET ROLE w2cpay_state_owner;

REVOKE ALL PRIVILEGES ON FUNCTION
    payments.resolve_manual_review_no_valid_payment(
        uuid, bigint, uuid, uuid, varchar, text
    )
FROM PUBLIC, w2cpay_api, w2cpay_auth, w2cpay_bootstrap,
     w2cpay_watcher, w2cpay_worker, w2cpay_readonly, w2cpay_backup
CASCADE;

RESET ROLE;
SET ROLE w2cpay_table_owner;

-- No pre-v16 pending STEP_UP challenge has passed this migration's Session,
-- credential, request-hash and carrier checks. It must never become usable.
WITH invalidated AS (
    UPDATE auth.mfa_challenges AS challenge
    SET status = CASE
        WHEN challenge.expires_at <= statement_timestamp() THEN 'EXPIRED'
        ELSE 'FAILED'
    END
    WHERE challenge.purpose = 'STEP_UP'
      AND challenge.status = 'PENDING'
    RETURNING
        challenge.id,
        challenge.user_id,
        challenge.session_id,
        challenge.action_code,
        challenge.resource_type,
        challenge.resource_id,
        challenge.created_ip,
        challenge.status
)
INSERT INTO auth.auth_security_events (
    user_id,
    session_id,
    event_type,
    ip_address,
    details,
    created_at
)
SELECT
    invalidated.user_id,
    invalidated.session_id,
    'auth.mfa.step_up.migration_invalidated',
    invalidated.created_ip,
    jsonb_build_object(
        'challenge_id', invalidated.id,
        'action_code', invalidated.action_code,
        'resource_type', invalidated.resource_type,
        'resource_id', invalidated.resource_id,
        'terminal_status', invalidated.status,
        'migration', '000016'
    ),
    statement_timestamp()
FROM invalidated;

CREATE TABLE auth.admin_step_up_grants (
    id uuid PRIMARY KEY DEFAULT infra.uuid_v7(),
    challenge_id uuid NOT NULL,
    user_id uuid NOT NULL,
    session_id uuid NOT NULL,
    mfa_method_id uuid NOT NULL,
    credential_version bigint NOT NULL,
    action_code varchar(96) NOT NULL,
    resource_type varchar(64) NOT NULL,
    resource_id uuid NOT NULL,
    request_hash bytea NOT NULL,
    grant_token_hash bytea NOT NULL,
    client_binding_hash bytea NOT NULL,
    created_ip inet NOT NULL,
    status varchar(16) NOT NULL DEFAULT 'ACTIVE',
    issued_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    expires_at timestamptz NOT NULL,
    consumed_at timestamptz,
    CONSTRAINT uq_admin_step_up_grants_challenge UNIQUE (challenge_id),
    CONSTRAINT uq_admin_step_up_grants_token_hash UNIQUE (grant_token_hash),
    CONSTRAINT fk_admin_step_up_grants_challenge
        FOREIGN KEY (challenge_id)
        REFERENCES auth.mfa_challenges(id) ON DELETE RESTRICT,
    CONSTRAINT fk_admin_step_up_grants_user
        FOREIGN KEY (user_id)
        REFERENCES auth.users(id) ON DELETE RESTRICT,
    CONSTRAINT fk_admin_step_up_grants_session
        FOREIGN KEY (session_id)
        REFERENCES auth.auth_sessions(id) ON DELETE RESTRICT,
    CONSTRAINT fk_admin_step_up_grants_method
        FOREIGN KEY (mfa_method_id)
        REFERENCES auth.user_mfa_methods(id) ON DELETE RESTRICT,
    CONSTRAINT ck_admin_step_up_grants_credential_version
        CHECK (credential_version >= 1),
    CONSTRAINT ck_admin_step_up_grants_registry CHECK (
        action_code = 'invoice.resolve_no_valid_payment'
        AND resource_type = 'INVOICE'
    ),
    CONSTRAINT ck_admin_step_up_grants_hashes CHECK (
        octet_length(request_hash) = 32
        AND request_hash <> decode(repeat('00', 32), 'hex')
        AND octet_length(grant_token_hash) = 32
        AND grant_token_hash <> decode(repeat('00', 32), 'hex')
        AND octet_length(client_binding_hash) = 32
        AND client_binding_hash <> decode(repeat('00', 32), 'hex')
        AND grant_token_hash <> client_binding_hash
        AND grant_token_hash <> request_hash
    ),
    CONSTRAINT ck_admin_step_up_grants_created_ip_host CHECK (
        (
            family(created_ip) = 4
            AND masklen(created_ip) = 32
        )
        OR (
            family(created_ip) = 6
            AND masklen(created_ip) = 128
        )
    ),
    CONSTRAINT ck_admin_step_up_grants_status CHECK (
        status IN ('ACTIVE', 'CONSUMED', 'EXPIRED', 'REVOKED')
    ),
    CONSTRAINT ck_admin_step_up_grants_lifetime CHECK (
        expires_at > issued_at
        AND expires_at <= issued_at + interval '2 minutes'
    ),
    CONSTRAINT ck_admin_step_up_grants_state CHECK (
        (
            status = 'CONSUMED'
            AND consumed_at IS NOT NULL
            AND consumed_at >= issued_at
            AND consumed_at <= expires_at
        )
        OR (
            status <> 'CONSUMED'
            AND consumed_at IS NULL
        )
    )
);

CREATE INDEX ix_admin_step_up_grants_session_active
    ON auth.admin_step_up_grants (session_id, expires_at)
    WHERE status = 'ACTIVE';

COMMENT ON TABLE auth.admin_step_up_grants IS
    'Hash-only, single-use authorization grants issued after a bound administrator TOTP STEP_UP';
COMMENT ON COLUMN auth.admin_step_up_grants.grant_token_hash IS
    'SHA-256 digest of an independent 256-bit one-time grant carrier; plaintext is never stored';

-- Normalize the new relation from a complete deny state. The owner receives
-- privileges implicitly; the state owner receives only what its functions
-- need, while backup retains read-only encrypted evidence.
REVOKE ALL PRIVILEGES ON TABLE auth.admin_step_up_grants
FROM PUBLIC, w2cpay_state_owner, w2cpay_api, w2cpay_auth,
     w2cpay_bootstrap, w2cpay_watcher, w2cpay_worker,
     w2cpay_readonly, w2cpay_backup
CASCADE;

GRANT SELECT, INSERT ON TABLE auth.admin_step_up_grants
    TO w2cpay_state_owner;
GRANT UPDATE (status, consumed_at)
    ON TABLE auth.admin_step_up_grants TO w2cpay_state_owner;
GRANT SELECT ON TABLE auth.admin_step_up_grants TO w2cpay_backup;

GRANT CREATE ON SCHEMA auth TO w2cpay_state_owner;

RESET ROLE;
SET ROLE w2cpay_state_owner;

CREATE FUNCTION auth.create_admin_step_up_challenge(
    p_user_id uuid,
    p_session_id uuid,
    p_action_code varchar,
    p_resource_type varchar,
    p_resource_id uuid,
    p_request_hash bytea,
    p_challenge_token_hash bytea,
    p_client_binding_hash bytea,
    p_request_ip inet,
    p_ttl_seconds integer,
    p_max_attempts integer
)
RETURNS TABLE (
    result_status text,
    result_expires_at timestamptz
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, auth, pg_temp
SET row_security = on
AS $function$
DECLARE
    v_now timestamptz := statement_timestamp();
    v_zero_hash constant bytea := decode(repeat('00', 32), 'hex');
    v_session_user_id uuid;
    v_session_status varchar(20);
    v_session_credential_version bigint;
    v_session_expires_at timestamptz;
    v_session_revoked_at timestamptz;
    v_session_compromised_at timestamptz;
    v_session_mfa_at timestamptz;
    v_user_status varchar(20);
    v_user_locked_until timestamptz;
    v_user_two_factor boolean;
    v_user_credential_version bigint;
    v_method_ids uuid[];
    v_method_id uuid;
    v_expires_at timestamptz;
    v_challenge_id uuid;
    v_superseded_count integer;
BEGIN
    IF p_user_id IS NULL
       OR p_session_id IS NULL
       OR p_resource_id IS NULL
       OR p_action_code IS DISTINCT FROM
          'invoice.resolve_no_valid_payment'::varchar
       OR p_resource_type IS DISTINCT FROM 'INVOICE'::varchar
       OR p_request_hash IS NULL
       OR octet_length(p_request_hash) <> 32
       OR p_request_hash = v_zero_hash
       OR p_challenge_token_hash IS NULL
       OR octet_length(p_challenge_token_hash) <> 32
       OR p_challenge_token_hash = v_zero_hash
       OR p_client_binding_hash IS NULL
       OR octet_length(p_client_binding_hash) <> 32
       OR p_client_binding_hash = v_zero_hash
       OR p_challenge_token_hash = p_client_binding_hash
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
       OR p_ttl_seconds NOT BETWEEN 30 AND 300
       OR p_max_attempts IS NULL
       OR p_max_attempts NOT BETWEEN 1 AND 5 THEN
        RETURN QUERY SELECT 'INVALID_INPUT'::text, NULL::timestamptz;
        RETURN;
    END IF;

    -- Shared runtime lock order: Session -> User -> MFA method -> Challenge.
    SELECT
        session.user_id,
        session.status,
        session.credential_version,
        session.expires_at,
        session.revoked_at,
        session.compromised_at,
        session.mfa_satisfied_at
    INTO
        v_session_user_id,
        v_session_status,
        v_session_credential_version,
        v_session_expires_at,
        v_session_revoked_at,
        v_session_compromised_at,
        v_session_mfa_at
    FROM auth.auth_sessions AS session
    WHERE session.id = p_session_id
    FOR UPDATE;

    IF NOT FOUND
       OR v_session_user_id IS DISTINCT FROM p_user_id
       OR v_session_status IS DISTINCT FROM 'ACTIVE'
       OR v_session_revoked_at IS NOT NULL
       OR v_session_compromised_at IS NOT NULL
       OR v_session_mfa_at IS NULL
       OR v_session_mfa_at > v_now + interval '30 seconds'
       OR v_session_expires_at IS NULL
       OR v_session_expires_at <= v_now THEN
        RETURN QUERY SELECT 'REJECTED'::text, NULL::timestamptz;
        RETURN;
    END IF;

    SELECT
        users.status,
        users.locked_until,
        users.two_factor_enabled,
        users.credential_version
    INTO
        v_user_status,
        v_user_locked_until,
        v_user_two_factor,
        v_user_credential_version
    FROM auth.users AS users
    WHERE users.id = p_user_id
    FOR SHARE;

    IF NOT FOUND
       OR v_user_status IS DISTINCT FROM 'ACTIVE'
       OR v_user_two_factor IS DISTINCT FROM true
       OR (
           v_user_locked_until IS NOT NULL
           AND v_user_locked_until > v_now
       )
       OR v_session_credential_version IS NULL
       OR v_user_credential_version IS NULL
       OR v_session_credential_version <> v_user_credential_version THEN
        RETURN QUERY SELECT 'REJECTED'::text, NULL::timestamptz;
        RETURN;
    END IF;

    SELECT array_agg(candidate.id ORDER BY candidate.id::text)
    INTO v_method_ids
    FROM (
        SELECT method.id
        FROM auth.user_mfa_methods AS method
        WHERE method.user_id = p_user_id
          AND method.method_type = 'TOTP'
          AND method.status = 'ACTIVE'
          AND method.verified_at IS NOT NULL
        ORDER BY method.id::text
        FOR SHARE
    ) AS candidate;

    IF COALESCE(cardinality(v_method_ids), 0) <> 1 THEN
        RETURN QUERY SELECT 'REJECTED'::text, NULL::timestamptz;
        RETURN;
    END IF;

    v_method_id := v_method_ids[1];
    v_expires_at := date_trunc(
        'second',
        v_now + make_interval(secs => p_ttl_seconds)
    );

    BEGIN
        UPDATE auth.mfa_challenges AS challenge
        SET status = CASE
            WHEN challenge.expires_at <= v_now THEN 'EXPIRED'
            ELSE 'FAILED'
        END
        WHERE challenge.user_id = p_user_id
          AND challenge.session_id = p_session_id
          AND challenge.purpose = 'STEP_UP'
          AND challenge.action_code = p_action_code
          AND challenge.resource_type = p_resource_type
          AND challenge.resource_id = p_resource_id
          AND challenge.status = 'PENDING';
        GET DIAGNOSTICS v_superseded_count = ROW_COUNT;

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
            created_ip,
            preauth_token_hash,
            client_binding_hash
        )
        VALUES (
            p_user_id,
            p_session_id,
            'STEP_UP',
            p_action_code,
            p_resource_type,
            p_resource_id,
            p_request_hash,
            'PENDING',
            0,
            p_max_attempts,
            v_expires_at,
            NULL,
            v_now,
            v_method_id,
            v_user_credential_version,
            p_request_ip,
            p_challenge_token_hash,
            p_client_binding_hash
        )
        RETURNING id INTO v_challenge_id;
    EXCEPTION
        WHEN unique_violation THEN
            RETURN QUERY SELECT 'CONFLICT'::text, NULL::timestamptz;
            RETURN;
    END;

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
        p_session_id,
        'auth.mfa.step_up.challenge_created',
        p_request_ip,
        jsonb_build_object(
            'challenge_id', v_challenge_id,
            'action_code', p_action_code,
            'resource_type', p_resource_type,
            'resource_id', p_resource_id,
            'ttl_seconds', p_ttl_seconds,
            'max_attempts', p_max_attempts,
            'superseded_challenges', v_superseded_count
        ),
        v_now
    );

    RETURN QUERY SELECT 'CREATED'::text, v_expires_at;
END
$function$;

CREATE FUNCTION auth.load_admin_step_up_challenge(
    p_challenge_token_hash bytea,
    p_client_binding_hash bytea,
    p_user_id uuid,
    p_session_id uuid,
    p_request_ip inet
)
RETURNS TABLE (
    result_status text,
    result_user_id uuid,
    result_session_id uuid,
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
SET row_security = on
AS $function$
DECLARE
    v_now timestamptz := statement_timestamp();
    v_zero_hash constant bytea := decode(repeat('00', 32), 'hex');
    v_candidate_id uuid;
    v_candidate_user_id uuid;
    v_candidate_session_id uuid;
    v_candidate_method_id uuid;
    v_candidate_credential_version bigint;
    v_candidate_binding_hash bytea;
    v_candidate_ip inet;
    v_session_user_id uuid;
    v_session_status varchar(20);
    v_session_credential_version bigint;
    v_session_expires_at timestamptz;
    v_session_revoked_at timestamptz;
    v_session_compromised_at timestamptz;
    v_session_mfa_at timestamptz;
    v_user_status varchar(20);
    v_user_locked_until timestamptz;
    v_user_two_factor boolean;
    v_user_credential_version bigint;
    v_method_user_id uuid;
    v_method_type varchar(16);
    v_method_status varchar(20);
    v_method_verified_at timestamptz;
    v_secret_ciphertext bytea;
    v_secret_nonce bytea;
    v_secret_key_version integer;
    v_challenge_user_id uuid;
    v_challenge_session_id uuid;
    v_challenge_method_id uuid;
    v_challenge_credential_version bigint;
    v_purpose varchar(32);
    v_action_code varchar(96);
    v_resource_type varchar(64);
    v_resource_id uuid;
    v_request_hash bytea;
    v_challenge_hash bytea;
    v_binding_hash bytea;
    v_created_ip inet;
    v_status varchar(20);
    v_attempt_count integer;
    v_max_attempts integer;
    v_expires_at timestamptz;
    v_consumed_at timestamptz;
BEGIN
    IF p_challenge_token_hash IS NULL
       OR octet_length(p_challenge_token_hash) <> 32
       OR p_challenge_token_hash = v_zero_hash
       OR p_client_binding_hash IS NULL
       OR octet_length(p_client_binding_hash) <> 32
       OR p_client_binding_hash = v_zero_hash
       OR p_user_id IS NULL
       OR p_session_id IS NULL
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
        RETURN QUERY SELECT
            'INVALID_INPUT'::text,
            NULL::uuid,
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

    -- The first lookup discovers lock scope only. Every value is re-read after
    -- locks are acquired in the shared Session -> User -> Method -> Challenge
    -- order.
    SELECT
        challenge.id,
        challenge.user_id,
        challenge.session_id,
        challenge.mfa_method_id,
        challenge.credential_version,
        challenge.client_binding_hash,
        challenge.created_ip
    INTO
        v_candidate_id,
        v_candidate_user_id,
        v_candidate_session_id,
        v_candidate_method_id,
        v_candidate_credential_version,
        v_candidate_binding_hash,
        v_candidate_ip
    FROM auth.mfa_challenges AS challenge
    WHERE challenge.preauth_token_hash = p_challenge_token_hash;

    IF NOT FOUND
       OR v_candidate_user_id IS DISTINCT FROM p_user_id
       OR v_candidate_session_id IS DISTINCT FROM p_session_id
       OR v_candidate_method_id IS NULL
       OR v_candidate_credential_version IS NULL
       OR v_candidate_binding_hash IS DISTINCT FROM p_client_binding_hash
       OR v_candidate_ip IS DISTINCT FROM p_request_ip THEN
        RETURN QUERY SELECT
            'REJECTED'::text,
            NULL::uuid,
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
        session.user_id,
        session.status,
        session.credential_version,
        session.expires_at,
        session.revoked_at,
        session.compromised_at,
        session.mfa_satisfied_at
    INTO
        v_session_user_id,
        v_session_status,
        v_session_credential_version,
        v_session_expires_at,
        v_session_revoked_at,
        v_session_compromised_at,
        v_session_mfa_at
    FROM auth.auth_sessions AS session
    WHERE session.id = v_candidate_session_id
    FOR SHARE;

    SELECT
        users.status,
        users.locked_until,
        users.two_factor_enabled,
        users.credential_version
    INTO
        v_user_status,
        v_user_locked_until,
        v_user_two_factor,
        v_user_credential_version
    FROM auth.users AS users
    WHERE users.id = v_candidate_user_id
    FOR SHARE;

    SELECT
        method.user_id,
        method.method_type,
        method.status,
        method.verified_at,
        method.secret_ciphertext,
        method.secret_nonce,
        method.secret_key_version
    INTO
        v_method_user_id,
        v_method_type,
        v_method_status,
        v_method_verified_at,
        v_secret_ciphertext,
        v_secret_nonce,
        v_secret_key_version
    FROM auth.user_mfa_methods AS method
    WHERE method.id = v_candidate_method_id
    FOR SHARE;

    SELECT
        challenge.user_id,
        challenge.session_id,
        challenge.mfa_method_id,
        challenge.credential_version,
        challenge.purpose,
        challenge.action_code,
        challenge.resource_type,
        challenge.resource_id,
        challenge.request_hash,
        challenge.preauth_token_hash,
        challenge.client_binding_hash,
        challenge.created_ip,
        challenge.status,
        challenge.attempt_count,
        challenge.max_attempts,
        challenge.expires_at,
        challenge.consumed_at
    INTO
        v_challenge_user_id,
        v_challenge_session_id,
        v_challenge_method_id,
        v_challenge_credential_version,
        v_purpose,
        v_action_code,
        v_resource_type,
        v_resource_id,
        v_request_hash,
        v_challenge_hash,
        v_binding_hash,
        v_created_ip,
        v_status,
        v_attempt_count,
        v_max_attempts,
        v_expires_at,
        v_consumed_at
    FROM auth.mfa_challenges AS challenge
    WHERE challenge.id = v_candidate_id
    FOR UPDATE;

    IF NOT FOUND
       OR v_challenge_user_id IS DISTINCT FROM v_candidate_user_id
       OR v_challenge_session_id IS DISTINCT FROM v_candidate_session_id
       OR v_challenge_method_id IS DISTINCT FROM v_candidate_method_id
       OR v_challenge_credential_version IS DISTINCT FROM
          v_candidate_credential_version
       OR v_challenge_hash IS DISTINCT FROM p_challenge_token_hash
       OR v_binding_hash IS DISTINCT FROM p_client_binding_hash
       OR v_created_ip IS DISTINCT FROM p_request_ip THEN
        RETURN QUERY SELECT
            'REJECTED'::text,
            NULL::uuid,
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

    IF v_purpose IS DISTINCT FROM 'STEP_UP'
       OR v_action_code IS DISTINCT FROM
          'invoice.resolve_no_valid_payment'
       OR v_resource_type IS DISTINCT FROM 'INVOICE'
       OR v_resource_id IS NULL
       OR v_request_hash IS NULL
       OR octet_length(v_request_hash) <> 32
       OR v_request_hash = v_zero_hash
       OR v_session_user_id IS DISTINCT FROM v_candidate_user_id
       OR v_method_user_id IS DISTINCT FROM v_candidate_user_id
       OR v_method_type IS DISTINCT FROM 'TOTP'
       OR v_method_status IS DISTINCT FROM 'ACTIVE'
       OR v_method_verified_at IS NULL
       OR v_secret_ciphertext IS NULL
       OR octet_length(v_secret_ciphertext) NOT BETWEEN 36 AND 80
       OR v_secret_nonce IS NULL
       OR octet_length(v_secret_nonce) <> 12
       OR v_secret_key_version IS NULL
       OR v_secret_key_version < 1
       OR v_session_status IS DISTINCT FROM 'ACTIVE'
       OR v_session_revoked_at IS NOT NULL
       OR v_session_compromised_at IS NOT NULL
       OR v_session_mfa_at IS NULL
       OR v_session_mfa_at > v_now + interval '30 seconds'
       OR v_session_expires_at IS NULL
       OR v_session_expires_at <= v_now
       OR v_user_status IS DISTINCT FROM 'ACTIVE'
       OR v_user_two_factor IS DISTINCT FROM true
       OR (
           v_user_locked_until IS NOT NULL
           AND v_user_locked_until > v_now
       )
       OR v_session_credential_version IS NULL
       OR v_user_credential_version IS NULL
       OR v_challenge_credential_version IS NULL
       OR v_session_credential_version <> v_user_credential_version
       OR v_challenge_credential_version <> v_user_credential_version THEN
        UPDATE auth.mfa_challenges
        SET status = 'FAILED'
        WHERE id = v_candidate_id
          AND status = 'PENDING';

        RETURN QUERY SELECT
            'REJECTED'::text,
            NULL::uuid,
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
        WHERE id = v_candidate_id
          AND status = 'PENDING';

        RETURN QUERY SELECT
            'REJECTED'::text,
            NULL::uuid,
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

    IF v_status IS DISTINCT FROM 'PENDING'
       OR v_consumed_at IS NOT NULL
       OR v_attempt_count IS NULL
       OR v_max_attempts IS NULL
       OR v_attempt_count < 0
       OR v_attempt_count >= v_max_attempts
       OR v_max_attempts NOT BETWEEN 1 AND 5 THEN
        RETURN QUERY SELECT
            'REJECTED'::text,
            NULL::uuid,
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

    RETURN QUERY SELECT
        'READY'::text,
        v_challenge_user_id,
        v_challenge_session_id,
        v_challenge_method_id,
        v_secret_ciphertext,
        v_secret_nonce,
        v_secret_key_version,
        v_expires_at,
        v_attempt_count,
        v_max_attempts,
        v_challenge_credential_version;
END
$function$;

CREATE FUNCTION auth.record_admin_step_up_failure(
    p_challenge_token_hash bytea,
    p_client_binding_hash bytea,
    p_user_id uuid,
    p_session_id uuid,
    p_request_ip inet
)
RETURNS TABLE (
    result_status text,
    result_attempt_count integer
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, auth, pg_temp
SET row_security = on
AS $function$
DECLARE
    v_status text;
    v_attempt_count integer;
    v_max_attempts integer;
    v_challenge_id uuid;
BEGIN
    SELECT
        loaded.result_status,
        loaded.result_attempt_count,
        loaded.result_max_attempts
    INTO
        v_status,
        v_attempt_count,
        v_max_attempts
    FROM auth.load_admin_step_up_challenge(
        p_challenge_token_hash,
        p_client_binding_hash,
        p_user_id,
        p_session_id,
        p_request_ip
    ) AS loaded;

    IF v_status IS DISTINCT FROM 'READY' THEN
        RETURN QUERY SELECT
            CASE
                WHEN v_status = 'INVALID_INPUT' THEN 'INVALID_INPUT'::text
                ELSE 'REJECTED'::text
            END,
            NULL::integer;
        RETURN;
    END IF;

    UPDATE auth.mfa_challenges AS challenge
    SET
        attempt_count = challenge.attempt_count + 1,
        status = CASE
            WHEN challenge.attempt_count + 1 >= challenge.max_attempts
                THEN 'FAILED'
            ELSE 'PENDING'
        END
    WHERE challenge.preauth_token_hash = p_challenge_token_hash
      AND challenge.client_binding_hash = p_client_binding_hash
      AND challenge.user_id = p_user_id
      AND challenge.session_id = p_session_id
      AND challenge.created_ip = p_request_ip
      AND challenge.purpose = 'STEP_UP'
      AND challenge.status = 'PENDING'
      AND challenge.attempt_count = v_attempt_count
      AND challenge.max_attempts = v_max_attempts
    RETURNING
        challenge.id,
        challenge.attempt_count
    INTO
        v_challenge_id,
        v_attempt_count;

    IF NOT FOUND THEN
        RETURN QUERY SELECT 'REJECTED'::text, NULL::integer;
        RETURN;
    END IF;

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
        p_session_id,
        CASE
            WHEN v_attempt_count >= v_max_attempts
                THEN 'auth.mfa.step_up.attempts_exhausted'
            ELSE 'auth.mfa.step_up.failure_recorded'
        END,
        p_request_ip,
        jsonb_build_object(
            'challenge_id', v_challenge_id,
            'attempt_count', v_attempt_count,
            'max_attempts', v_max_attempts
        ),
        statement_timestamp()
    );

    RETURN QUERY SELECT
        CASE
            WHEN v_attempt_count >= v_max_attempts
                THEN 'ATTEMPTS_EXHAUSTED'::text
            ELSE 'ATTEMPT_RECORDED'::text
        END,
        v_attempt_count;
END
$function$;

CREATE FUNCTION auth.complete_admin_step_up_challenge(
    p_challenge_token_hash bytea,
    p_client_binding_hash bytea,
    p_user_id uuid,
    p_session_id uuid,
    p_request_ip inet,
    p_totp_time_step bigint,
    p_grant_token_hash bytea,
    p_grant_ttl_seconds integer
)
RETURNS TABLE (
    result_status text,
    result_grant_expires_at timestamptz
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, auth, pg_temp
SET row_security = on
AS $function$
DECLARE
    v_now timestamptz := statement_timestamp();
    v_zero_hash constant bytea := decode(repeat('00', 32), 'hex');
    v_current_time_step bigint :=
        floor(extract(epoch FROM statement_timestamp()) / 30)::bigint;
    v_status text;
    v_challenge_id uuid;
    v_mfa_method_id uuid;
    v_credential_version bigint;
    v_action_code varchar(96);
    v_resource_type varchar(64);
    v_resource_id uuid;
    v_request_hash bytea;
    v_bound_binding_hash bytea;
    v_challenge_expires_at timestamptz;
    v_grant_expires_at timestamptz;
    v_constraint_name text;
BEGIN
    IF p_challenge_token_hash IS NULL
       OR octet_length(p_challenge_token_hash) <> 32
       OR p_challenge_token_hash = v_zero_hash
       OR p_client_binding_hash IS NULL
       OR octet_length(p_client_binding_hash) <> 32
       OR p_client_binding_hash = v_zero_hash
       OR p_user_id IS NULL
       OR p_session_id IS NULL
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
       OR p_totp_time_step IS NULL
       OR p_totp_time_step < greatest(v_current_time_step - 1, 0)
       OR p_totp_time_step > v_current_time_step + 1
       OR p_grant_token_hash IS NULL
       OR octet_length(p_grant_token_hash) <> 32
       OR p_grant_token_hash = v_zero_hash
       OR p_grant_token_hash = p_challenge_token_hash
       OR p_grant_token_hash = p_client_binding_hash
       OR p_grant_ttl_seconds IS NULL
       OR p_grant_ttl_seconds NOT BETWEEN 30 AND 120 THEN
        RETURN QUERY SELECT 'INVALID_INPUT'::text, NULL::timestamptz;
        RETURN;
    END IF;

    SELECT loaded.result_status
    INTO v_status
    FROM auth.load_admin_step_up_challenge(
        p_challenge_token_hash,
        p_client_binding_hash,
        p_user_id,
        p_session_id,
        p_request_ip
    ) AS loaded;

    IF v_status IS DISTINCT FROM 'READY' THEN
        RETURN QUERY SELECT
            CASE
                WHEN v_status = 'INVALID_INPUT' THEN 'INVALID_INPUT'::text
                ELSE 'REJECTED'::text
            END,
            NULL::timestamptz;
        RETURN;
    END IF;

    SELECT
        challenge.id,
        challenge.mfa_method_id,
        challenge.credential_version,
        challenge.action_code,
        challenge.resource_type,
        challenge.resource_id,
        challenge.request_hash,
        challenge.client_binding_hash,
        challenge.expires_at
    INTO
        v_challenge_id,
        v_mfa_method_id,
        v_credential_version,
        v_action_code,
        v_resource_type,
        v_resource_id,
        v_request_hash,
        v_bound_binding_hash,
        v_challenge_expires_at
    FROM auth.mfa_challenges AS challenge
    WHERE challenge.preauth_token_hash = p_challenge_token_hash
      AND challenge.client_binding_hash = p_client_binding_hash
      AND challenge.user_id = p_user_id
      AND challenge.session_id = p_session_id
      AND challenge.created_ip = p_request_ip
      AND challenge.purpose = 'STEP_UP'
      AND challenge.status = 'PENDING';

    IF NOT FOUND
       OR v_action_code IS DISTINCT FROM
          'invoice.resolve_no_valid_payment'
       OR v_resource_type IS DISTINCT FROM 'INVOICE'
       OR v_resource_id IS NULL
       OR v_request_hash IS NULL
       OR octet_length(v_request_hash) <> 32
       OR v_request_hash = v_zero_hash
       OR v_bound_binding_hash IS DISTINCT FROM p_client_binding_hash
       OR v_challenge_expires_at <= v_now THEN
        RETURN QUERY SELECT 'REJECTED'::text, NULL::timestamptz;
        RETURN;
    END IF;

    v_grant_expires_at := least(
        date_trunc(
            'second',
            v_now + make_interval(secs => p_grant_ttl_seconds)
        ),
        v_challenge_expires_at
    );

    IF v_grant_expires_at <= v_now THEN
        RETURN QUERY SELECT 'REJECTED'::text, NULL::timestamptz;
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
            p_user_id,
            v_mfa_method_id,
            p_totp_time_step,
            v_challenge_id,
            v_now
        );

        UPDATE auth.mfa_challenges AS challenge
        SET
            status = 'CONSUMED',
            consumed_at = v_now
        WHERE challenge.id = v_challenge_id
          AND challenge.status = 'PENDING'
          AND challenge.expires_at > v_now;

        IF NOT FOUND THEN
            RAISE EXCEPTION USING
                ERRCODE = 'W2C16',
                MESSAGE = 'administrator STEP_UP challenge changed state';
        END IF;

        INSERT INTO auth.admin_step_up_grants (
            challenge_id,
            user_id,
            session_id,
            mfa_method_id,
            credential_version,
            action_code,
            resource_type,
            resource_id,
            request_hash,
            grant_token_hash,
            client_binding_hash,
            created_ip,
            status,
            issued_at,
            expires_at,
            consumed_at
        )
        VALUES (
            v_challenge_id,
            p_user_id,
            p_session_id,
            v_mfa_method_id,
            v_credential_version,
            v_action_code,
            v_resource_type,
            v_resource_id,
            v_request_hash,
            p_grant_token_hash,
            p_client_binding_hash,
            p_request_ip,
            'ACTIVE',
            v_now,
            v_grant_expires_at,
            NULL
        );
    EXCEPTION
        WHEN unique_violation THEN
            GET STACKED DIAGNOSTICS
                v_constraint_name = CONSTRAINT_NAME;

            IF v_constraint_name = 'mfa_used_timesteps_pkey' THEN
                UPDATE auth.mfa_challenges
                SET status = 'FAILED'
                WHERE id = v_challenge_id
                  AND status = 'PENDING';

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
                    p_session_id,
                    'auth.mfa.step_up.totp_replay',
                    p_request_ip,
                    jsonb_build_object(
                        'challenge_id', v_challenge_id,
                        'mfa_method_id', v_mfa_method_id
                    ),
                    v_now
                );

                RETURN QUERY
                    SELECT 'TOTP_REPLAY'::text, NULL::timestamptz;
                RETURN;
            END IF;

            RETURN QUERY SELECT 'CONFLICT'::text, NULL::timestamptz;
            RETURN;
        WHEN SQLSTATE 'W2C16' THEN
            RETURN QUERY SELECT 'REJECTED'::text, NULL::timestamptz;
            RETURN;
    END;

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
        p_session_id,
        'auth.mfa.step_up.grant_issued',
        p_request_ip,
        jsonb_build_object(
            'challenge_id', v_challenge_id,
            'action_code', v_action_code,
            'resource_type', v_resource_type,
            'resource_id', v_resource_id,
            'grant_expires_at', v_grant_expires_at
        ),
        v_now
    );

    RETURN QUERY SELECT 'COMPLETED'::text, v_grant_expires_at;
END
$function$;

-- This primitive is deliberately owner-only. A protected business
-- SECURITY DEFINER function calls it before locking its business aggregate.
-- Both the grant claim and the business mutation then commit or roll back
-- together.
CREATE FUNCTION auth.consume_admin_step_up_grant(
    p_grant_token_hash bytea,
    p_client_binding_hash bytea,
    p_user_id uuid,
    p_session_id uuid,
    p_action_code varchar,
    p_resource_type varchar,
    p_resource_id uuid,
    p_request_hash bytea,
    p_request_ip inet
)
RETURNS TABLE (
    result_status text,
    result_challenge_id uuid,
    result_grant_id uuid,
    result_consumed_at timestamptz
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, auth, pg_temp
SET row_security = on
AS $function$
DECLARE
    v_now timestamptz := statement_timestamp();
    v_zero_hash constant bytea := decode(repeat('00', 32), 'hex');
    v_candidate_grant_id uuid;
    v_candidate_challenge_id uuid;
    v_candidate_user_id uuid;
    v_candidate_session_id uuid;
    v_candidate_method_id uuid;
    v_candidate_credential_version bigint;
    v_candidate_binding_hash bytea;
    v_session_user_id uuid;
    v_session_status varchar(20);
    v_session_credential_version bigint;
    v_session_expires_at timestamptz;
    v_session_revoked_at timestamptz;
    v_session_compromised_at timestamptz;
    v_session_mfa_at timestamptz;
    v_user_status varchar(20);
    v_user_locked_until timestamptz;
    v_user_two_factor boolean;
    v_user_credential_version bigint;
    v_method_user_id uuid;
    v_method_type varchar(16);
    v_method_status varchar(20);
    v_method_verified_at timestamptz;
    v_challenge_user_id uuid;
    v_challenge_session_id uuid;
    v_challenge_method_id uuid;
    v_challenge_credential_version bigint;
    v_challenge_purpose varchar(32);
    v_challenge_action varchar(96);
    v_challenge_resource_type varchar(64);
    v_challenge_resource_id uuid;
    v_challenge_request_hash bytea;
    v_challenge_binding_hash bytea;
    v_challenge_ip inet;
    v_challenge_status varchar(20);
    v_challenge_consumed_at timestamptz;
    v_grant_id uuid;
    v_grant_challenge_id uuid;
    v_grant_user_id uuid;
    v_grant_session_id uuid;
    v_grant_method_id uuid;
    v_grant_credential_version bigint;
    v_grant_action varchar(96);
    v_grant_resource_type varchar(64);
    v_grant_resource_id uuid;
    v_grant_request_hash bytea;
    v_grant_hash bytea;
    v_grant_binding_hash bytea;
    v_grant_ip inet;
    v_grant_status varchar(16);
    v_grant_issued_at timestamptz;
    v_grant_expires_at timestamptz;
    v_grant_consumed_at timestamptz;
BEGIN
    IF p_grant_token_hash IS NULL
       OR octet_length(p_grant_token_hash) <> 32
       OR p_grant_token_hash = v_zero_hash
       OR p_client_binding_hash IS NULL
       OR octet_length(p_client_binding_hash) <> 32
       OR p_client_binding_hash = v_zero_hash
       OR p_user_id IS NULL
       OR p_session_id IS NULL
       OR p_action_code IS DISTINCT FROM
          'invoice.resolve_no_valid_payment'::varchar
       OR p_resource_type IS DISTINCT FROM 'INVOICE'::varchar
       OR p_resource_id IS NULL
       OR p_request_hash IS NULL
       OR octet_length(p_request_hash) <> 32
       OR p_request_hash = v_zero_hash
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
        RETURN QUERY SELECT
            'INVALID_INPUT'::text,
            NULL::uuid,
            NULL::uuid,
            NULL::timestamptz;
        RETURN;
    END IF;

    SELECT
        grant_row.id,
        grant_row.challenge_id,
        grant_row.user_id,
        grant_row.session_id,
        grant_row.mfa_method_id,
        grant_row.credential_version,
        grant_row.client_binding_hash
    INTO
        v_candidate_grant_id,
        v_candidate_challenge_id,
        v_candidate_user_id,
        v_candidate_session_id,
        v_candidate_method_id,
        v_candidate_credential_version,
        v_candidate_binding_hash
    FROM auth.admin_step_up_grants AS grant_row
    WHERE grant_row.grant_token_hash = p_grant_token_hash;

    IF NOT FOUND
       OR v_candidate_user_id IS DISTINCT FROM p_user_id
       OR v_candidate_session_id IS DISTINCT FROM p_session_id
       OR v_candidate_method_id IS NULL
       OR v_candidate_credential_version IS NULL
       OR v_candidate_binding_hash IS DISTINCT FROM p_client_binding_hash THEN
        RETURN QUERY SELECT
            'REJECTED'::text,
            NULL::uuid,
            NULL::uuid,
            NULL::timestamptz;
        RETURN;
    END IF;

    -- Lock order extends the challenge order with Grant last.
    SELECT
        session.user_id,
        session.status,
        session.credential_version,
        session.expires_at,
        session.revoked_at,
        session.compromised_at,
        session.mfa_satisfied_at
    INTO
        v_session_user_id,
        v_session_status,
        v_session_credential_version,
        v_session_expires_at,
        v_session_revoked_at,
        v_session_compromised_at,
        v_session_mfa_at
    FROM auth.auth_sessions AS session
    WHERE session.id = v_candidate_session_id
    FOR UPDATE;

    SELECT
        users.status,
        users.locked_until,
        users.two_factor_enabled,
        users.credential_version
    INTO
        v_user_status,
        v_user_locked_until,
        v_user_two_factor,
        v_user_credential_version
    FROM auth.users AS users
    WHERE users.id = v_candidate_user_id
    FOR SHARE;

    SELECT
        method.user_id,
        method.method_type,
        method.status,
        method.verified_at
    INTO
        v_method_user_id,
        v_method_type,
        v_method_status,
        v_method_verified_at
    FROM auth.user_mfa_methods AS method
    WHERE method.id = v_candidate_method_id
    FOR SHARE;

    SELECT
        challenge.user_id,
        challenge.session_id,
        challenge.mfa_method_id,
        challenge.credential_version,
        challenge.purpose,
        challenge.action_code,
        challenge.resource_type,
        challenge.resource_id,
        challenge.request_hash,
        challenge.client_binding_hash,
        challenge.created_ip,
        challenge.status,
        challenge.consumed_at
    INTO
        v_challenge_user_id,
        v_challenge_session_id,
        v_challenge_method_id,
        v_challenge_credential_version,
        v_challenge_purpose,
        v_challenge_action,
        v_challenge_resource_type,
        v_challenge_resource_id,
        v_challenge_request_hash,
        v_challenge_binding_hash,
        v_challenge_ip,
        v_challenge_status,
        v_challenge_consumed_at
    FROM auth.mfa_challenges AS challenge
    WHERE challenge.id = v_candidate_challenge_id
    FOR SHARE;

    SELECT
        grant_row.id,
        grant_row.challenge_id,
        grant_row.user_id,
        grant_row.session_id,
        grant_row.mfa_method_id,
        grant_row.credential_version,
        grant_row.action_code,
        grant_row.resource_type,
        grant_row.resource_id,
        grant_row.request_hash,
        grant_row.grant_token_hash,
        grant_row.client_binding_hash,
        grant_row.created_ip,
        grant_row.status,
        grant_row.issued_at,
        grant_row.expires_at,
        grant_row.consumed_at
    INTO
        v_grant_id,
        v_grant_challenge_id,
        v_grant_user_id,
        v_grant_session_id,
        v_grant_method_id,
        v_grant_credential_version,
        v_grant_action,
        v_grant_resource_type,
        v_grant_resource_id,
        v_grant_request_hash,
        v_grant_hash,
        v_grant_binding_hash,
        v_grant_ip,
        v_grant_status,
        v_grant_issued_at,
        v_grant_expires_at,
        v_grant_consumed_at
    FROM auth.admin_step_up_grants AS grant_row
    WHERE grant_row.id = v_candidate_grant_id
    FOR UPDATE;

    IF v_session_user_id IS DISTINCT FROM p_user_id
       OR v_session_status IS DISTINCT FROM 'ACTIVE'
       OR v_session_revoked_at IS NOT NULL
       OR v_session_compromised_at IS NOT NULL
       OR v_session_mfa_at IS NULL
       OR v_session_mfa_at > v_now + interval '30 seconds'
       OR v_session_expires_at IS NULL
       OR v_session_expires_at <= v_now
       OR v_user_status IS DISTINCT FROM 'ACTIVE'
       OR v_user_two_factor IS DISTINCT FROM true
       OR (
           v_user_locked_until IS NOT NULL
           AND v_user_locked_until > v_now
       )
       OR v_method_user_id IS DISTINCT FROM p_user_id
       OR v_method_type IS DISTINCT FROM 'TOTP'
       OR v_method_status IS DISTINCT FROM 'ACTIVE'
       OR v_method_verified_at IS NULL
       OR v_session_credential_version IS DISTINCT FROM
          v_user_credential_version
       OR v_candidate_credential_version IS DISTINCT FROM
          v_user_credential_version
       OR v_challenge_user_id IS DISTINCT FROM p_user_id
       OR v_challenge_session_id IS DISTINCT FROM p_session_id
       OR v_challenge_method_id IS DISTINCT FROM v_candidate_method_id
       OR v_challenge_credential_version IS DISTINCT FROM
          v_user_credential_version
       OR v_challenge_purpose IS DISTINCT FROM 'STEP_UP'
       OR v_challenge_action IS DISTINCT FROM p_action_code
       OR v_challenge_resource_type IS DISTINCT FROM p_resource_type
       OR v_challenge_resource_id IS DISTINCT FROM p_resource_id
       OR v_challenge_request_hash IS DISTINCT FROM p_request_hash
       OR v_challenge_binding_hash IS DISTINCT FROM p_client_binding_hash
       OR v_challenge_ip IS DISTINCT FROM p_request_ip
       OR v_challenge_status IS DISTINCT FROM 'CONSUMED'
       OR v_challenge_consumed_at IS NULL
       OR v_grant_id IS DISTINCT FROM v_candidate_grant_id
       OR v_grant_challenge_id IS DISTINCT FROM v_candidate_challenge_id
       OR v_grant_user_id IS DISTINCT FROM p_user_id
       OR v_grant_session_id IS DISTINCT FROM p_session_id
       OR v_grant_method_id IS DISTINCT FROM v_candidate_method_id
       OR v_grant_credential_version IS DISTINCT FROM
          v_user_credential_version
       OR v_grant_action IS DISTINCT FROM p_action_code
       OR v_grant_resource_type IS DISTINCT FROM p_resource_type
       OR v_grant_resource_id IS DISTINCT FROM p_resource_id
       OR v_grant_request_hash IS DISTINCT FROM p_request_hash
       OR v_grant_hash IS DISTINCT FROM p_grant_token_hash
       OR v_grant_binding_hash IS DISTINCT FROM p_client_binding_hash
       OR v_grant_ip IS DISTINCT FROM p_request_ip
       OR v_grant_issued_at IS DISTINCT FROM v_challenge_consumed_at THEN
        RETURN QUERY SELECT
            'REJECTED'::text,
            NULL::uuid,
            NULL::uuid,
            NULL::timestamptz;
        RETURN;
    END IF;

    IF v_grant_status IS DISTINCT FROM 'ACTIVE'
       OR v_grant_consumed_at IS NOT NULL THEN
        RETURN QUERY SELECT
            'REJECTED'::text,
            NULL::uuid,
            NULL::uuid,
            NULL::timestamptz;
        RETURN;
    END IF;

    IF v_grant_expires_at IS NULL OR v_grant_expires_at <= v_now THEN
        UPDATE auth.admin_step_up_grants
        SET status = 'EXPIRED'
        WHERE id = v_grant_id
          AND status = 'ACTIVE'
          AND consumed_at IS NULL;

        RETURN QUERY SELECT
            'REJECTED'::text,
            NULL::uuid,
            NULL::uuid,
            NULL::timestamptz;
        RETURN;
    END IF;

    UPDATE auth.admin_step_up_grants
    SET
        status = 'CONSUMED',
        consumed_at = v_now
    WHERE id = v_grant_id
      AND status = 'ACTIVE'
      AND consumed_at IS NULL
      AND expires_at > v_now;

    IF NOT FOUND THEN
        RETURN QUERY SELECT
            'REJECTED'::text,
            NULL::uuid,
            NULL::uuid,
            NULL::timestamptz;
        RETURN;
    END IF;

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
        p_session_id,
        'auth.mfa.step_up.grant_consumed',
        p_request_ip,
        jsonb_build_object(
            'challenge_id', v_candidate_challenge_id,
            'grant_id', v_grant_id,
            'action_code', p_action_code,
            'resource_type', p_resource_type,
            'resource_id', p_resource_id
        ),
        v_now
    );

    RETURN QUERY SELECT
        'AUTHORIZED'::text,
        v_candidate_challenge_id,
        v_grant_id,
        v_now;
END
$function$;

-- Normalize every new function from its complete catalog ACL. The four HTTP
-- Auth entry points receive EXECUTE; the grant consumer remains owner-only.
DO $normalize_admin_step_up_function_acls$
DECLARE
    v_function regprocedure;
    v_grantee_sql text;
BEGIN
    FOREACH v_function IN ARRAY ARRAY[
        'auth.create_admin_step_up_challenge(uuid,uuid,character varying,character varying,uuid,bytea,bytea,bytea,inet,integer,integer)'::regprocedure,
        'auth.load_admin_step_up_challenge(bytea,bytea,uuid,uuid,inet)'::regprocedure,
        'auth.record_admin_step_up_failure(bytea,bytea,uuid,uuid,inet)'::regprocedure,
        'auth.complete_admin_step_up_challenge(bytea,bytea,uuid,uuid,inet,bigint,bytea,integer)'::regprocedure,
        'auth.consume_admin_step_up_grant(bytea,bytea,uuid,uuid,character varying,character varying,uuid,bytea,inet)'::regprocedure
    ]
    LOOP
        FOR v_grantee_sql IN
            SELECT DISTINCT
                CASE
                    WHEN privilege.grantee = 0 THEN 'PUBLIC'
                    ELSE quote_ident(grantee.rolname)
                END
            FROM pg_catalog.pg_proc AS procedure
            CROSS JOIN LATERAL pg_catalog.aclexplode(
                COALESCE(
                    procedure.proacl,
                    pg_catalog.acldefault('f', procedure.proowner)
                )
            ) AS privilege
            LEFT JOIN pg_catalog.pg_roles AS grantee
              ON grantee.oid = privilege.grantee
            WHERE procedure.oid = v_function
              AND privilege.grantee <> procedure.proowner
        LOOP
            IF v_grantee_sql IS NULL THEN
                RAISE EXCEPTION USING
                    ERRCODE = '42704',
                    MESSAGE = 'cannot resolve STEP_UP function ACL grantee';
            END IF;

            EXECUTE format(
                'REVOKE ALL PRIVILEGES ON FUNCTION %s FROM %s CASCADE',
                v_function,
                v_grantee_sql
            );
        END LOOP;
    END LOOP;
END
$normalize_admin_step_up_function_acls$;

GRANT EXECUTE ON FUNCTION auth.create_admin_step_up_challenge(
    uuid, uuid, varchar, varchar, uuid, bytea, bytea, bytea,
    inet, integer, integer
) TO w2cpay_auth;
GRANT EXECUTE ON FUNCTION auth.load_admin_step_up_challenge(
    bytea, bytea, uuid, uuid, inet
) TO w2cpay_auth;
GRANT EXECUTE ON FUNCTION auth.record_admin_step_up_failure(
    bytea, bytea, uuid, uuid, inet
) TO w2cpay_auth;
GRANT EXECUTE ON FUNCTION auth.complete_admin_step_up_challenge(
    bytea, bytea, uuid, uuid, inet, bigint, bytea, integer
) TO w2cpay_auth;

RESET ROLE;
SET ROLE w2cpay_table_owner;

REVOKE CREATE ON SCHEMA auth FROM w2cpay_state_owner;

RESET ROLE;

COMMIT;
