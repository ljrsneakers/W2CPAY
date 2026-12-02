-- Database-enforced authentication session boundary.
--
-- The API role may inspect session state, but it cannot directly create or
-- mutate sessions, refresh tokens, or security events.  Those writes are
-- exposed only through the narrow SECURITY DEFINER functions below.

BEGIN;

SET ROLE w2cpay_table_owner;

REVOKE INSERT, UPDATE ON
    auth.auth_sessions,
    auth.auth_refresh_tokens,
    auth.auth_security_events
FROM w2cpay_api;

-- Clear any column-level write grants as defense in depth.  PostgreSQL table
-- and column ACLs are independent, so revoking only the table-level grant is
-- not sufficient on a database that was previously modified by an operator.
REVOKE INSERT (
    id, user_id, family_id, status, device_fingerprint_hash, created_ip,
    last_seen_ip, user_agent_hash, mfa_satisfied_at, expires_at,
    compromised_at, revoked_at, created_at, updated_at
) ON auth.auth_sessions FROM w2cpay_api;
REVOKE UPDATE (
    id, user_id, family_id, status, device_fingerprint_hash, created_ip,
    last_seen_ip, user_agent_hash, mfa_satisfied_at, expires_at,
    compromised_at, revoked_at, created_at, updated_at
) ON auth.auth_sessions FROM w2cpay_api;

REVOKE INSERT (
    id, session_id, family_id, parent_token_id, replacement_token_id,
    token_hash, status, issued_at, expires_at, used_at, revoked_at,
    reuse_detected_at
) ON auth.auth_refresh_tokens FROM w2cpay_api;
REVOKE UPDATE (
    id, session_id, family_id, parent_token_id, replacement_token_id,
    token_hash, status, issued_at, expires_at, used_at, revoked_at,
    reuse_detected_at
) ON auth.auth_refresh_tokens FROM w2cpay_api;

REVOKE INSERT (
    id, user_id, session_id, event_type, ip_address, details, created_at
) ON auth.auth_security_events FROM w2cpay_api;
REVOKE UPDATE (
    id, user_id, session_id, event_type, ip_address, details, created_at
) ON auth.auth_security_events FROM w2cpay_api;

GRANT SELECT ON auth.users TO w2cpay_state_owner;
-- PostgreSQL requires an UPDATE privilege for SELECT ... FOR SHARE.  Grant
-- only the non-security updated_at column to enable the row lock; no function
-- below writes any auth.users column.
GRANT UPDATE (updated_at) ON auth.users TO w2cpay_state_owner;
GRANT SELECT, INSERT, UPDATE ON
    auth.auth_sessions,
    auth.auth_refresh_tokens
TO w2cpay_state_owner;
GRANT INSERT ON auth.auth_security_events TO w2cpay_state_owner;

GRANT CREATE ON SCHEMA auth TO w2cpay_state_owner;

RESET ROLE;
SET ROLE w2cpay_state_owner;

CREATE FUNCTION auth.create_auth_session(
    p_user_id uuid,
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
    v_user_status varchar(20);
    v_locked_until timestamptz;
    v_two_factor_enabled boolean;
    v_uuid_pattern constant text :=
        '^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$';
BEGIN
    IF p_user_id IS NULL
       OR p_session_id IS NULL
       OR p_family_id IS NULL
       OR p_refresh_token_id IS NULL
       OR p_user_id::text !~ v_uuid_pattern
       OR p_session_id::text !~ v_uuid_pattern
       OR p_family_id::text !~ v_uuid_pattern
       OR p_refresh_token_id::text !~ v_uuid_pattern
       OR p_refresh_token_hash IS NULL
       OR octet_length(p_refresh_token_hash) <> 32
       OR p_created_ip IS NULL
       OR (
           family(p_created_ip) = 4
           AND masklen(p_created_ip) <> 32
       )
       OR (
           family(p_created_ip) = 6
           AND masklen(p_created_ip) <> 128
       )
       OR family(p_created_ip) NOT IN (4, 6)
       OR (
           p_device_fingerprint_hash IS NOT NULL
           AND octet_length(p_device_fingerprint_hash) <> 32
       )
       OR p_user_agent_hash IS NULL
       OR octet_length(p_user_agent_hash) <> 32
       OR p_session_expires_at IS NULL
       OR p_session_expires_at < v_now + interval '5 minutes'
       OR p_session_expires_at > v_now + interval '31 days'
       OR p_refresh_expires_at IS NULL
       OR p_refresh_expires_at < v_now + interval '5 minutes'
       OR p_refresh_expires_at > p_session_expires_at
       OR (
           p_mfa_satisfied_at IS NOT NULL
           AND (
               p_mfa_satisfied_at < v_now - interval '15 minutes'
               OR p_mfa_satisfied_at > v_now + interval '30 seconds'
           )
       ) THEN
        RETURN QUERY
            SELECT 'INVALID_INPUT'::text, NULL::uuid, NULL::uuid;
        RETURN;
    END IF;

    -- FOR SHARE prevents a concurrent status/lock update from racing a new
    -- session into existence after the account has been disabled.
    SELECT u.status, u.locked_until, u.two_factor_enabled
    INTO v_user_status, v_locked_until, v_two_factor_enabled
    FROM auth.users AS u
    WHERE u.id = p_user_id
    FOR SHARE;

    IF NOT FOUND
       OR v_user_status <> 'ACTIVE'
       OR (v_locked_until IS NOT NULL AND v_locked_until > v_now) THEN
        RETURN QUERY
            SELECT 'USER_NOT_ACTIVE'::text, NULL::uuid, NULL::uuid;
        RETURN;
    END IF;

    IF v_two_factor_enabled AND p_mfa_satisfied_at IS NULL THEN
        RETURN QUERY
            SELECT 'MFA_REQUIRED'::text, NULL::uuid, NULL::uuid;
        RETURN;
    ELSIF NOT v_two_factor_enabled AND p_mfa_satisfied_at IS NOT NULL THEN
        RETURN QUERY
            SELECT 'INVALID_INPUT'::text, NULL::uuid, NULL::uuid;
        RETURN;
    END IF;

    BEGIN
        INSERT INTO auth.auth_sessions (
            id,
            user_id,
            family_id,
            status,
            device_fingerprint_hash,
            created_ip,
            last_seen_ip,
            user_agent_hash,
            mfa_satisfied_at,
            expires_at,
            created_at,
            updated_at
        )
        VALUES (
            p_session_id,
            p_user_id,
            p_family_id,
            'ACTIVE',
            p_device_fingerprint_hash,
            p_created_ip,
            p_created_ip,
            p_user_agent_hash,
            p_mfa_satisfied_at,
            p_session_expires_at,
            v_now,
            v_now
        );

        INSERT INTO auth.auth_refresh_tokens (
            id,
            session_id,
            family_id,
            token_hash,
            status,
            issued_at,
            expires_at
        )
        VALUES (
            p_refresh_token_id,
            p_session_id,
            p_family_id,
            p_refresh_token_hash,
            'ACTIVE',
            v_now,
            p_refresh_expires_at
        );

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
            'auth.session.created',
            p_created_ip,
            jsonb_build_object(
                'family_id', p_family_id,
                'mfa_satisfied', p_mfa_satisfied_at IS NOT NULL
            ),
            v_now
        );
    EXCEPTION
        WHEN unique_violation THEN
            -- The inner block is a subtransaction, so a collision cannot leave
            -- a session without its initial refresh token or audit event.
            RETURN QUERY
                SELECT 'CONFLICT'::text, NULL::uuid, NULL::uuid;
            RETURN;
    END;

    RETURN QUERY
        SELECT 'CREATED'::text, p_session_id, p_refresh_token_id;
END
$function$;

CREATE FUNCTION auth.rotate_auth_refresh_token(
    p_session_id uuid,
    p_family_id uuid,
    p_presented_token_hash bytea,
    p_new_refresh_token_id uuid,
    p_new_refresh_token_hash bytea,
    p_new_refresh_expires_at timestamptz,
    p_request_ip inet,
    p_user_agent_hash bytea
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
    v_lookup_session_id uuid;
    v_lookup_family_id uuid;
    v_token_id uuid;
    v_token_session_id uuid;
    v_token_family_id uuid;
    v_token_status varchar(20);
    v_token_expires_at timestamptz;
    v_token_used_at timestamptz;
    v_token_replacement_id uuid;
    v_session_user_id uuid;
    v_session_family_id uuid;
    v_session_status varchar(20);
    v_session_expires_at timestamptz;
    v_user_status varchar(20);
    v_user_locked_until timestamptz;
BEGIN
    IF p_session_id IS NULL
       OR p_family_id IS NULL
       OR p_new_refresh_token_id IS NULL
       OR p_session_id::text !~ v_uuid_pattern
       OR p_family_id::text !~ v_uuid_pattern
       OR p_new_refresh_token_id::text !~ v_uuid_pattern
       OR p_presented_token_hash IS NULL
       OR octet_length(p_presented_token_hash) <> 32
       OR p_new_refresh_token_hash IS NULL
       OR octet_length(p_new_refresh_token_hash) <> 32
       OR p_new_refresh_token_hash = p_presented_token_hash
       OR p_new_refresh_expires_at IS NULL
       OR p_new_refresh_expires_at < v_now + interval '1 minute'
       OR p_new_refresh_expires_at > v_now + interval '31 days'
       OR p_request_ip IS NULL
       OR (
           family(p_request_ip) = 4
           AND masklen(p_request_ip) <> 32
       )
       OR (
           family(p_request_ip) = 6
           AND masklen(p_request_ip) <> 128
       )
       OR family(p_request_ip) NOT IN (4, 6)
       OR p_user_agent_hash IS NULL
       OR octet_length(p_user_agent_hash) <> 32 THEN
        RETURN QUERY
            SELECT 'INVALID_INPUT'::text, NULL::uuid, NULL::uuid;
        RETURN;
    END IF;

    -- The first lookup identifies the session without taking locks.  Every
    -- mutating path then locks session first and token second, which gives
    -- refresh, replay handling, and logout one deadlock-resistant lock order.
    SELECT t.session_id, t.family_id
    INTO v_lookup_session_id, v_lookup_family_id
    FROM auth.auth_refresh_tokens AS t
    WHERE t.token_hash = p_presented_token_hash;

    IF NOT FOUND THEN
        RETURN QUERY
            SELECT 'TOKEN_NOT_FOUND'::text, NULL::uuid, NULL::uuid;
        RETURN;
    END IF;

    IF v_lookup_session_id <> p_session_id
       OR v_lookup_family_id <> p_family_id THEN
        RETURN QUERY
            SELECT 'SCOPE_MISMATCH'::text, NULL::uuid, NULL::uuid;
        RETURN;
    END IF;

    SELECT
        s.user_id,
        s.family_id,
        s.status,
        s.expires_at
    INTO
        v_session_user_id,
        v_session_family_id,
        v_session_status,
        v_session_expires_at
    FROM auth.auth_sessions AS s
    WHERE s.id = p_session_id
    FOR UPDATE;

    IF NOT FOUND
       OR v_session_family_id <> p_family_id THEN
        RETURN QUERY
            SELECT 'SCOPE_MISMATCH'::text, NULL::uuid, NULL::uuid;
        RETURN;
    END IF;

    SELECT
        t.id,
        t.session_id,
        t.family_id,
        t.status,
        t.expires_at,
        t.used_at,
        t.replacement_token_id
    INTO
        v_token_id,
        v_token_session_id,
        v_token_family_id,
        v_token_status,
        v_token_expires_at,
        v_token_used_at,
        v_token_replacement_id
    FROM auth.auth_refresh_tokens AS t
    WHERE t.token_hash = p_presented_token_hash
    FOR UPDATE;

    IF NOT FOUND
       OR v_token_session_id <> p_session_id
       OR v_token_family_id <> p_family_id THEN
        RETURN QUERY
            SELECT 'SCOPE_MISMATCH'::text, NULL::uuid, NULL::uuid;
        RETURN;
    END IF;

    IF v_session_status = 'COMPROMISED' THEN
        RETURN QUERY
            SELECT 'SESSION_COMPROMISED'::text, p_session_id, NULL::uuid;
        RETURN;
    ELSIF v_session_status = 'REVOKED' THEN
        RETURN QUERY
            SELECT 'SESSION_REVOKED'::text, p_session_id, NULL::uuid;
        RETURN;
    ELSIF v_session_status = 'EXPIRED' THEN
        RETURN QUERY
            SELECT 'SESSION_EXPIRED'::text, p_session_id, NULL::uuid;
        RETURN;
    ELSIF v_session_expires_at <= v_now THEN
        UPDATE auth.auth_sessions
        SET
            status = 'EXPIRED',
            updated_at = v_now
        WHERE id = p_session_id;

        UPDATE auth.auth_refresh_tokens
        SET status = 'EXPIRED'
        WHERE session_id = p_session_id
          AND family_id = p_family_id
          AND status = 'ACTIVE';

        INSERT INTO auth.auth_security_events (
            user_id, session_id, event_type, ip_address, details, created_at
        )
        VALUES (
            v_session_user_id,
            p_session_id,
            'auth.session.expired',
            p_request_ip,
            jsonb_build_object('family_id', p_family_id),
            v_now
        );

        RETURN QUERY
            SELECT 'SESSION_EXPIRED'::text, p_session_id, NULL::uuid;
        RETURN;
    END IF;

    -- A USED token (or an internally inconsistent token carrying use or
    -- replacement evidence) is a replay.  Persist the compromise and return a
    -- status instead of raising: raising would roll back the security state.
    IF v_token_status = 'USED'
       OR v_token_used_at IS NOT NULL
       OR v_token_replacement_id IS NOT NULL THEN
        UPDATE auth.auth_refresh_tokens
        SET reuse_detected_at = COALESCE(reuse_detected_at, v_now)
        WHERE id = v_token_id;

        UPDATE auth.auth_sessions
        SET
            status = 'COMPROMISED',
            compromised_at = COALESCE(compromised_at, v_now),
            updated_at = v_now
        WHERE id = p_session_id;

        UPDATE auth.auth_refresh_tokens
        SET
            status = 'REVOKED',
            revoked_at = COALESCE(revoked_at, v_now)
        WHERE session_id = p_session_id
          AND family_id = p_family_id
          AND status = 'ACTIVE';

        INSERT INTO auth.auth_security_events (
            user_id, session_id, event_type, ip_address, details, created_at
        )
        VALUES (
            v_session_user_id,
            p_session_id,
            'auth.refresh_token.reuse_detected',
            p_request_ip,
            jsonb_build_object(
                'family_id', p_family_id,
                'refresh_token_id', v_token_id
            ),
            v_now
        );

        RETURN QUERY
            SELECT 'REUSE_DETECTED'::text, p_session_id, NULL::uuid;
        RETURN;
    END IF;

    SELECT u.status, u.locked_until
    INTO v_user_status, v_user_locked_until
    FROM auth.users AS u
    WHERE u.id = v_session_user_id
    FOR SHARE;

    IF NOT FOUND
       OR v_user_status <> 'ACTIVE'
       OR (
           v_user_locked_until IS NOT NULL
           AND v_user_locked_until > v_now
       ) THEN
        UPDATE auth.auth_sessions
        SET
            status = 'REVOKED',
            revoked_at = COALESCE(revoked_at, v_now),
            updated_at = v_now
        WHERE id = p_session_id;

        UPDATE auth.auth_refresh_tokens
        SET
            status = 'REVOKED',
            revoked_at = COALESCE(revoked_at, v_now)
        WHERE session_id = p_session_id
          AND family_id = p_family_id
          AND status = 'ACTIVE';

        INSERT INTO auth.auth_security_events (
            user_id, session_id, event_type, ip_address, details, created_at
        )
        VALUES (
            v_session_user_id,
            p_session_id,
            'auth.session.user_inactive',
            p_request_ip,
            jsonb_build_object('family_id', p_family_id),
            v_now
        );

        RETURN QUERY
            SELECT 'USER_NOT_ACTIVE'::text, p_session_id, NULL::uuid;
        RETURN;
    END IF;

    IF v_token_status = 'REVOKED' THEN
        RETURN QUERY
            SELECT 'TOKEN_REVOKED'::text, p_session_id, NULL::uuid;
        RETURN;
    ELSIF v_token_status = 'EXPIRED'
          OR v_token_expires_at <= v_now THEN
        UPDATE auth.auth_refresh_tokens
        SET status = 'EXPIRED'
        WHERE id = v_token_id
          AND status = 'ACTIVE';

        INSERT INTO auth.auth_security_events (
            user_id, session_id, event_type, ip_address, details, created_at
        )
        VALUES (
            v_session_user_id,
            p_session_id,
            'auth.refresh_token.expired',
            p_request_ip,
            jsonb_build_object(
                'family_id', p_family_id,
                'refresh_token_id', v_token_id
            ),
            v_now
        );

        RETURN QUERY
            SELECT 'TOKEN_EXPIRED'::text, p_session_id, NULL::uuid;
        RETURN;
    ELSIF v_token_status <> 'ACTIVE' THEN
        RETURN QUERY
            SELECT 'TOKEN_INVALID_STATE'::text, p_session_id, NULL::uuid;
        RETURN;
    END IF;

    IF p_new_refresh_expires_at > v_session_expires_at THEN
        RETURN QUERY
            SELECT 'INVALID_INPUT'::text, NULL::uuid, NULL::uuid;
        RETURN;
    END IF;

    BEGIN
        INSERT INTO auth.auth_refresh_tokens (
            id,
            session_id,
            family_id,
            parent_token_id,
            token_hash,
            status,
            issued_at,
            expires_at
        )
        VALUES (
            p_new_refresh_token_id,
            p_session_id,
            p_family_id,
            v_token_id,
            p_new_refresh_token_hash,
            'ACTIVE',
            v_now,
            p_new_refresh_expires_at
        );

        UPDATE auth.auth_refresh_tokens
        SET
            status = 'USED',
            used_at = v_now,
            replacement_token_id = p_new_refresh_token_id
        WHERE id = v_token_id;

        UPDATE auth.auth_sessions
        SET
            last_seen_ip = p_request_ip,
            user_agent_hash = p_user_agent_hash,
            updated_at = v_now
        WHERE id = p_session_id;

        INSERT INTO auth.auth_security_events (
            user_id, session_id, event_type, ip_address, details, created_at
        )
        VALUES (
            v_session_user_id,
            p_session_id,
            'auth.refresh_token.rotated',
            p_request_ip,
            jsonb_build_object(
                'family_id', p_family_id,
                'previous_refresh_token_id', v_token_id,
                'new_refresh_token_id', p_new_refresh_token_id
            ),
            v_now
        );
    EXCEPTION
        WHEN unique_violation THEN
            -- Preserve the old token as ACTIVE when the caller supplied a
            -- colliding token ID/hash.
            RETURN QUERY
                SELECT 'CONFLICT'::text, p_session_id, NULL::uuid;
            RETURN;
    END;

    RETURN QUERY
        SELECT 'ROTATED'::text, p_session_id, p_new_refresh_token_id;
END
$function$;

CREATE FUNCTION auth.revoke_auth_session(
    p_user_id uuid,
    p_session_id uuid,
    p_family_id uuid,
    p_reason text,
    p_request_ip inet,
    p_user_agent_hash bytea
)
RETURNS TABLE (
    result_status text,
    result_session_id uuid
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, auth, pg_temp
AS $function$
DECLARE
    v_now timestamptz := statement_timestamp();
    v_uuid_pattern constant text :=
        '^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$';
    v_reason text := upper(btrim(p_reason));
    v_session_user_id uuid;
    v_session_family_id uuid;
    v_session_status varchar(20);
    v_session_expires_at timestamptz;
    v_user_status varchar(20);
    v_user_locked_until timestamptz;
    v_user_found boolean := false;
    v_user_active boolean := false;
BEGIN
    IF p_user_id IS NULL
       OR p_session_id IS NULL
       OR p_family_id IS NULL
       OR p_user_id::text !~ v_uuid_pattern
       OR p_session_id::text !~ v_uuid_pattern
       OR p_family_id::text !~ v_uuid_pattern
       OR v_reason IS NULL
       OR v_reason NOT IN (
           'LOGOUT',
           'ADMIN_REVOKE',
           'SECURITY_RESPONSE',
           'PASSWORD_CHANGED',
           'USER_DISABLED'
       )
       OR p_request_ip IS NULL
       OR (
           family(p_request_ip) = 4
           AND masklen(p_request_ip) <> 32
       )
       OR (
           family(p_request_ip) = 6
           AND masklen(p_request_ip) <> 128
       )
       OR family(p_request_ip) NOT IN (4, 6)
       OR p_user_agent_hash IS NULL
       OR octet_length(p_user_agent_hash) <> 32 THEN
        RETURN QUERY SELECT 'INVALID_INPUT'::text, NULL::uuid;
        RETURN;
    END IF;

    SELECT
        s.user_id,
        s.family_id,
        s.status,
        s.expires_at
    INTO
        v_session_user_id,
        v_session_family_id,
        v_session_status,
        v_session_expires_at
    FROM auth.auth_sessions AS s
    WHERE s.id = p_session_id
    FOR UPDATE;

    IF NOT FOUND THEN
        RETURN QUERY SELECT 'SESSION_NOT_FOUND'::text, NULL::uuid;
        RETURN;
    END IF;

    IF v_session_user_id <> p_user_id
       OR v_session_family_id <> p_family_id THEN
        RETURN QUERY SELECT 'SCOPE_MISMATCH'::text, NULL::uuid;
        RETURN;
    END IF;

    SELECT u.status, u.locked_until
    INTO v_user_status, v_user_locked_until
    FROM auth.users AS u
    WHERE u.id = p_user_id
    FOR SHARE;

    v_user_found := FOUND;
    v_user_active :=
        v_user_found
        AND v_user_status = 'ACTIVE'
        AND (
            v_user_locked_until IS NULL
            OR v_user_locked_until <= v_now
        );

    IF v_session_status = 'COMPROMISED' THEN
        RETURN QUERY SELECT 'ALREADY_COMPROMISED'::text, p_session_id;
        RETURN;
    ELSIF v_session_status = 'REVOKED' THEN
        RETURN QUERY SELECT 'ALREADY_REVOKED'::text, p_session_id;
        RETURN;
    ELSIF v_session_status = 'EXPIRED'
          OR v_session_expires_at <= v_now THEN
        UPDATE auth.auth_sessions
        SET status = 'EXPIRED', updated_at = v_now
        WHERE id = p_session_id
          AND status = 'ACTIVE';

        UPDATE auth.auth_refresh_tokens
        SET status = 'EXPIRED'
        WHERE session_id = p_session_id
          AND family_id = p_family_id
          AND status = 'ACTIVE';

        INSERT INTO auth.auth_security_events (
            user_id, session_id, event_type, ip_address, details, created_at
        )
        VALUES (
            p_user_id,
            p_session_id,
            'auth.session.expired',
            p_request_ip,
            jsonb_build_object(
                'family_id', p_family_id,
                'source', 'revocation_request',
                'user_active', v_user_active
            ),
            v_now
        );

        RETURN QUERY SELECT 'SESSION_EXPIRED'::text, p_session_id;
        RETURN;
    END IF;

    UPDATE auth.auth_sessions
    SET
        status = 'REVOKED',
        revoked_at = COALESCE(revoked_at, v_now),
        last_seen_ip = p_request_ip,
        user_agent_hash = p_user_agent_hash,
        updated_at = v_now
    WHERE id = p_session_id;

    UPDATE auth.auth_refresh_tokens
    SET
        status = 'REVOKED',
        revoked_at = COALESCE(revoked_at, v_now)
    WHERE session_id = p_session_id
      AND family_id = p_family_id
      AND status = 'ACTIVE';

    INSERT INTO auth.auth_security_events (
        user_id, session_id, event_type, ip_address, details, created_at
    )
    VALUES (
        p_user_id,
        p_session_id,
        'auth.session.revoked',
        p_request_ip,
        jsonb_build_object(
            'family_id', p_family_id,
            'reason', v_reason,
            'user_active', v_user_active
        ),
        v_now
    );

    IF NOT v_user_active THEN
        RETURN QUERY
            SELECT 'USER_NOT_ACTIVE_REVOKED'::text, p_session_id;
        RETURN;
    END IF;

    RETURN QUERY SELECT 'REVOKED'::text, p_session_id;
END
$function$;

REVOKE ALL ON FUNCTION auth.create_auth_session(
    uuid, uuid, uuid, uuid, bytea, inet, bytea, bytea,
    timestamptz, timestamptz, timestamptz
) FROM PUBLIC;
REVOKE ALL ON FUNCTION auth.rotate_auth_refresh_token(
    uuid, uuid, bytea, uuid, bytea, timestamptz, inet, bytea
) FROM PUBLIC;
REVOKE ALL ON FUNCTION auth.revoke_auth_session(
    uuid, uuid, uuid, text, inet, bytea
) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION auth.create_auth_session(
    uuid, uuid, uuid, uuid, bytea, inet, bytea, bytea,
    timestamptz, timestamptz, timestamptz
) TO w2cpay_api;
GRANT EXECUTE ON FUNCTION auth.rotate_auth_refresh_token(
    uuid, uuid, bytea, uuid, bytea, timestamptz, inet, bytea
) TO w2cpay_api;
GRANT EXECUTE ON FUNCTION auth.revoke_auth_session(
    uuid, uuid, uuid, text, inet, bytea
) TO w2cpay_api;

RESET ROLE;
SET ROLE w2cpay_table_owner;

REVOKE CREATE ON SCHEMA auth FROM w2cpay_state_owner;

RESET ROLE;

COMMIT;
