-- Hash-only administrator refresh boundary for the HTTP API.
--
-- A browser presents only the opaque refresh carrier. The trusted HTTP
-- boundary hashes it and submits that digest; session_id and family_id are
-- resolved and locked inside PostgreSQL. This prevents caller-controlled
-- scope identifiers from becoming part of refresh authorization.

BEGIN;

SET ROLE w2cpay_table_owner;

-- Authentication deployments on either side of this boundary are not wire
-- compatible. Fail closed across a mixed-version rollout: pending login
-- continuations restart and every existing browser session must authenticate
-- again. The migration transaction makes challenge, session, token, and event
-- changes indivisible.
UPDATE auth.mfa_challenges
SET status = 'FAILED'
WHERE purpose = 'LOGIN'
  AND action_code = 'ADMIN_LOGIN'
  AND status = 'PENDING';

WITH invalidated_sessions AS (
    UPDATE auth.auth_sessions
    SET
        status = 'REVOKED',
        revoked_at = COALESCE(revoked_at, statement_timestamp()),
        updated_at = statement_timestamp()
    WHERE status = 'ACTIVE'
    RETURNING id, user_id, family_id
)
INSERT INTO auth.auth_security_events (
    user_id,
    session_id,
    event_type,
    details,
    created_at
)
SELECT
    invalidated.user_id,
    invalidated.id,
    'auth.session.revoked',
    jsonb_build_object(
        'family_id', invalidated.family_id,
        'reason', 'AUTH_BOUNDARY_MIGRATION',
        'migration', '000012',
        'direction', 'up'
    ),
    statement_timestamp()
FROM invalidated_sessions AS invalidated;

UPDATE auth.auth_refresh_tokens
SET
    status = 'REVOKED',
    revoked_at = COALESCE(revoked_at, statement_timestamp())
WHERE status = 'ACTIVE';

GRANT UPDATE (expires_at)
    ON auth.mfa_challenges TO w2cpay_state_owner;
GRANT CREATE ON SCHEMA auth TO w2cpay_state_owner;

RESET ROLE;
SET ROLE w2cpay_state_owner;

-- Browser cookie handling uses an absolute UTC whole-second expiry. Normalize
-- the authoritative database row and returned value together; truncating by
-- less than one second cannot violate the 60-second minimum challenge TTL.
CREATE OR REPLACE FUNCTION auth.create_admin_login_mfa_preauth(
    p_user_id uuid,
    p_credential_version bigint,
    p_request_ip inet,
    p_preauth_token_hash bytea,
    p_client_binding_hash bytea,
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
AS $function$
DECLARE
    v_status text;
    v_challenge_id uuid;
    v_mfa_method_id uuid;
    v_expires_at timestamptz;
BEGIN
    IF p_preauth_token_hash IS NULL
       OR octet_length(p_preauth_token_hash) <> 32
       OR p_preauth_token_hash =
          decode(repeat('00', 32), 'hex')
       OR p_client_binding_hash IS NULL
       OR octet_length(p_client_binding_hash) <> 32
       OR p_client_binding_hash =
          decode(repeat('00', 32), 'hex') THEN
        RETURN QUERY
            SELECT 'INVALID_INPUT'::text, NULL::timestamptz;
        RETURN;
    END IF;

    BEGIN
        SELECT
            challenge.result_status,
            challenge.result_challenge_id,
            challenge.result_mfa_method_id,
            challenge.result_expires_at
        INTO
            v_status,
            v_challenge_id,
            v_mfa_method_id,
            v_expires_at
        FROM auth.create_admin_login_mfa_challenge(
            p_user_id,
            p_credential_version,
            p_request_ip,
            p_ttl_seconds,
            p_max_attempts
        ) AS challenge;

        IF v_status <> 'CREATED' THEN
            RETURN QUERY SELECT v_status, NULL::timestamptz;
            RETURN;
        END IF;

        IF v_challenge_id IS NULL
           OR v_mfa_method_id IS NULL
           OR v_expires_at IS NULL THEN
            RAISE EXCEPTION USING
                ERRCODE = '23514',
                MESSAGE = 'invalid nested MFA challenge result';
        END IF;

        v_expires_at := date_trunc('second', v_expires_at);

        UPDATE auth.mfa_challenges
        SET
            preauth_token_hash = p_preauth_token_hash,
            client_binding_hash = p_client_binding_hash,
            expires_at = v_expires_at
        WHERE id = v_challenge_id
          AND mfa_method_id = v_mfa_method_id
          AND preauth_token_hash IS NULL
          AND client_binding_hash IS NULL;

        IF NOT FOUND THEN
            RAISE EXCEPTION USING
                ERRCODE = '23514',
                MESSAGE = 'MFA pre-auth binding update failed';
        END IF;
    EXCEPTION
        WHEN unique_violation THEN
            RETURN QUERY SELECT 'CONFLICT'::text, NULL::timestamptz;
            RETURN;
    END;

    RETURN QUERY SELECT 'CREATED'::text, v_expires_at;
END
$function$;

-- CREATE OR REPLACE preserves an existing ACL. Enumerate the catalog ACL
-- instead of assuming a fixed role set so stale grantees and delegated grant
-- options are removed as part of the security-boundary migration.
DO $normalize_preauth_acl$
DECLARE
    v_function pg_catalog.regprocedure :=
        'auth.create_admin_login_mfa_preauth(uuid,bigint,inet,bytea,bytea,integer,integer)'::pg_catalog.regprocedure;
    v_grantee_sql text;
BEGIN
    FOR v_grantee_sql IN
        SELECT DISTINCT
            CASE
                WHEN privilege.grantee = 0 THEN 'PUBLIC'
                ELSE pg_catalog.quote_ident(grantee.rolname)
            END
        FROM pg_catalog.pg_proc AS proc
        CROSS JOIN LATERAL pg_catalog.aclexplode(
            COALESCE(
                proc.proacl,
                pg_catalog.acldefault('f', proc.proowner)
            )
        ) AS privilege
        LEFT JOIN pg_catalog.pg_roles AS grantee
          ON grantee.oid = privilege.grantee
        WHERE proc.oid = v_function
          AND privilege.grantee <> proc.proowner
    LOOP
        IF v_grantee_sql IS NULL THEN
            RAISE EXCEPTION USING
                ERRCODE = '42704',
                MESSAGE = 'cannot resolve pre-auth function ACL grantee';
        END IF;

        EXECUTE pg_catalog.format(
            'REVOKE ALL PRIVILEGES ON FUNCTION %s FROM %s CASCADE',
            v_function,
            v_grantee_sql
        );
    END LOOP;
END
$normalize_preauth_acl$;

GRANT EXECUTE ON FUNCTION auth.create_admin_login_mfa_preauth(
    uuid, bigint, inet, bytea, bytea, integer, integer
) TO w2cpay_auth;

CREATE FUNCTION auth.rotate_admin_refresh_token(
    p_presented_token_hash bytea,
    p_new_refresh_token_id uuid,
    p_new_refresh_token_hash bytea,
    p_new_refresh_expires_at timestamptz,
    p_request_ip inet,
    p_user_agent_hash bytea
)
RETURNS TABLE (
    result_status text,
    result_user_id uuid,
    result_session_id uuid,
    result_family_id uuid,
    result_refresh_token_id uuid,
    result_refresh_expires_at timestamptz
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, auth, pg_temp
AS $function$
DECLARE
    v_now timestamptz := statement_timestamp();
    v_uuid_pattern constant text :=
        '^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$';
    v_zero_hash constant bytea := decode(repeat('00', 32), 'hex');
    v_lookup_session_id uuid;
    v_lookup_family_id uuid;
    v_session_user_id uuid;
    v_session_family_id uuid;
    v_session_status varchar(20);
    v_session_expires_at timestamptz;
    v_token_id uuid;
    v_token_session_id uuid;
    v_token_family_id uuid;
    v_token_status varchar(20);
    v_token_expires_at timestamptz;
    v_token_used_at timestamptz;
    v_token_replacement_id uuid;
    v_token_revoked_at timestamptz;
    v_token_reuse_detected_at timestamptz;
    v_rotate_status text;
    v_rotated_session_id uuid;
    v_rotated_refresh_token_id uuid;
    v_effective_refresh_expires_at timestamptz;
BEGIN
    IF p_presented_token_hash IS NULL
       OR octet_length(p_presented_token_hash) <> 32
       OR p_presented_token_hash = v_zero_hash
       OR p_new_refresh_token_id IS NULL
       OR p_new_refresh_token_id::text !~ v_uuid_pattern
       OR p_new_refresh_token_hash IS NULL
       OR octet_length(p_new_refresh_token_hash) <> 32
       OR p_new_refresh_token_hash = v_zero_hash
       OR p_new_refresh_token_hash = p_presented_token_hash
       OR p_new_refresh_expires_at IS NULL
       OR p_new_refresh_expires_at < v_now + interval '1 minute'
       OR p_new_refresh_expires_at > v_now + interval '31 days'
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
       OR p_user_agent_hash IS NULL
       OR octet_length(p_user_agent_hash) <> 32
       OR p_user_agent_hash = v_zero_hash THEN
        RETURN QUERY
            SELECT
                'INVALID_INPUT'::text,
                NULL::uuid,
                NULL::uuid,
                NULL::uuid,
                NULL::uuid,
                NULL::timestamptz;
        RETURN;
    END IF;

    -- This first indexed lookup discovers the internal lock scope. It neither
    -- trusts nor receives a scope from the caller. Every field is re-read
    -- after locks are acquired in the shared session -> token order.
    SELECT token.session_id, token.family_id
    INTO v_lookup_session_id, v_lookup_family_id
    FROM auth.auth_refresh_tokens AS token
    WHERE token.token_hash = p_presented_token_hash;

    IF NOT FOUND THEN
        RETURN QUERY
            SELECT
                'TOKEN_NOT_FOUND'::text,
                NULL::uuid,
                NULL::uuid,
                NULL::uuid,
                NULL::uuid,
                NULL::timestamptz;
        RETURN;
    END IF;

    SELECT
        session.user_id,
        session.family_id,
        session.status,
        session.expires_at
    INTO
        v_session_user_id,
        v_session_family_id,
        v_session_status,
        v_session_expires_at
    FROM auth.auth_sessions AS session
    WHERE session.id = v_lookup_session_id
    FOR UPDATE;

    IF NOT FOUND
       OR v_session_family_id IS DISTINCT FROM v_lookup_family_id THEN
        RETURN QUERY
            SELECT
                'TOKEN_INVALID_STATE'::text,
                NULL::uuid,
                NULL::uuid,
                NULL::uuid,
                NULL::uuid,
                NULL::timestamptz;
        RETURN;
    END IF;

    SELECT
        token.id,
        token.session_id,
        token.family_id,
        token.status,
        token.expires_at,
        token.used_at,
        token.replacement_token_id,
        token.revoked_at,
        token.reuse_detected_at
    INTO
        v_token_id,
        v_token_session_id,
        v_token_family_id,
        v_token_status,
        v_token_expires_at,
        v_token_used_at,
        v_token_replacement_id,
        v_token_revoked_at,
        v_token_reuse_detected_at
    FROM auth.auth_refresh_tokens AS token
    WHERE token.token_hash = p_presented_token_hash
    FOR UPDATE;

    IF NOT FOUND
       OR v_token_session_id IS DISTINCT FROM v_lookup_session_id
       OR v_token_family_id IS DISTINCT FROM v_lookup_family_id THEN
        RETURN QUERY
            SELECT
                'TOKEN_INVALID_STATE'::text,
                NULL::uuid,
                NULL::uuid,
                NULL::uuid,
                NULL::uuid,
                NULL::timestamptz;
        RETURN;
    END IF;

    -- USED, replaced, or REVOKED carrier presentation is replay evidence.
    -- Persist the compromise before returning; raising would roll it back.
    -- The strongest interpretation is intentional: even a revoked session is
    -- moved to COMPROMISED when one of its revoked carriers is presented.
    IF v_token_status IN ('USED', 'REVOKED')
       OR v_token_used_at IS NOT NULL
       OR v_token_replacement_id IS NOT NULL
       OR v_token_revoked_at IS NOT NULL THEN
        UPDATE auth.auth_refresh_tokens
        SET reuse_detected_at =
            COALESCE(reuse_detected_at, v_now)
        WHERE id = v_token_id;

        UPDATE auth.auth_sessions
        SET
            status = 'COMPROMISED',
            compromised_at = COALESCE(compromised_at, v_now),
            last_seen_ip = p_request_ip,
            user_agent_hash = p_user_agent_hash,
            updated_at = v_now
        WHERE id = v_lookup_session_id;

        UPDATE auth.auth_refresh_tokens
        SET
            status = 'REVOKED',
            revoked_at = COALESCE(revoked_at, v_now)
        WHERE session_id = v_lookup_session_id
          AND family_id = v_lookup_family_id
          AND status = 'ACTIVE';

        -- One durable event per replayed carrier is enough. Repeated attacker
        -- traffic still receives REUSE_DETECTED without growing the audit
        -- table without bound.
        IF v_token_reuse_detected_at IS NULL THEN
            INSERT INTO auth.auth_security_events (
                user_id,
                session_id,
                event_type,
                ip_address,
                details,
                created_at
            )
            VALUES (
                v_session_user_id,
                v_lookup_session_id,
                'auth.refresh_token.reuse_detected',
                p_request_ip,
                jsonb_build_object(
                    'family_id', v_lookup_family_id,
                    'refresh_token_id', v_token_id,
                    'presented_token_status', v_token_status
                ),
                v_now
            );
        END IF;

        RETURN QUERY
            SELECT
                'REUSE_DETECTED'::text,
                NULL::uuid,
                NULL::uuid,
                NULL::uuid,
                NULL::uuid,
                NULL::timestamptz;
        RETURN;
    END IF;

    IF v_session_status = 'COMPROMISED' THEN
        RETURN QUERY
            SELECT
                'SESSION_COMPROMISED'::text,
                NULL::uuid,
                NULL::uuid,
                NULL::uuid,
                NULL::uuid,
                NULL::timestamptz;
        RETURN;
    ELSIF v_session_status = 'REVOKED' THEN
        RETURN QUERY
            SELECT
                'SESSION_REVOKED'::text,
                NULL::uuid,
                NULL::uuid,
                NULL::uuid,
                NULL::uuid,
                NULL::timestamptz;
        RETURN;
    ELSIF v_session_status = 'EXPIRED' THEN
        RETURN QUERY
            SELECT
                'SESSION_EXPIRED'::text,
                NULL::uuid,
                NULL::uuid,
                NULL::uuid,
                NULL::uuid,
                NULL::timestamptz;
        RETURN;
    ELSIF v_session_status <> 'ACTIVE' THEN
        RETURN QUERY
            SELECT
                'TOKEN_INVALID_STATE'::text,
                NULL::uuid,
                NULL::uuid,
                NULL::uuid,
                NULL::uuid,
                NULL::timestamptz;
        RETURN;
    END IF;

    -- The outer boundary owns the HTTP-visible expiry transition. The locked
    -- ACTIVE -> EXPIRED update and its event commit atomically, while every
    -- later presentation of the already-EXPIRED carrier is read-only.
    IF v_token_status = 'EXPIRED' THEN
        RETURN QUERY
            SELECT
                'TOKEN_EXPIRED'::text,
                NULL::uuid,
                NULL::uuid,
                NULL::uuid,
                NULL::uuid,
                NULL::timestamptz;
        RETURN;
    ELSIF v_token_status = 'ACTIVE'
          AND v_token_expires_at <= v_now THEN
        UPDATE auth.auth_refresh_tokens
        SET status = 'EXPIRED'
        WHERE id = v_token_id
          AND status = 'ACTIVE';

        IF FOUND THEN
            INSERT INTO auth.auth_security_events (
                user_id,
                session_id,
                event_type,
                ip_address,
                details,
                created_at
            )
            VALUES (
                v_session_user_id,
                v_lookup_session_id,
                'auth.refresh_token.expired',
                p_request_ip,
                jsonb_build_object(
                    'family_id', v_lookup_family_id,
                    'refresh_token_id', v_token_id
                ),
                v_now
            );
        END IF;

        RETURN QUERY
            SELECT
                'TOKEN_EXPIRED'::text,
                NULL::uuid,
                NULL::uuid,
                NULL::uuid,
                NULL::uuid,
                NULL::timestamptz;
        RETURN;
    ELSIF v_token_status <> 'ACTIVE' THEN
        RETURN QUERY
            SELECT
                'TOKEN_INVALID_STATE'::text,
                NULL::uuid,
                NULL::uuid,
                NULL::uuid,
                NULL::uuid,
                NULL::timestamptz;
        RETURN;
    END IF;

    -- The browser does not know the absolute Session expiry. Clamp its normal
    -- configured refresh TTL to that database-owned boundary and normalize
    -- the authoritative cookie expiry to a UTC whole second.
    v_effective_refresh_expires_at := date_trunc(
        'second',
        LEAST(p_new_refresh_expires_at, v_session_expires_at)
    );

    -- Recheck the minimum after truncation. A raw Session expiry just over the
    -- boundary can lose its fractional second and become too short for the
    -- primitive. Expire the aggregate slightly early and force a fresh login
    -- instead of returning a misleading INVALID_INPUT.
    IF v_session_status = 'ACTIVE'
       AND v_effective_refresh_expires_at <
           v_now + interval '1 minute' THEN
        UPDATE auth.auth_sessions
        SET
            status = 'EXPIRED',
            updated_at = v_now
        WHERE id = v_lookup_session_id;

        UPDATE auth.auth_refresh_tokens
        SET status = 'EXPIRED'
        WHERE session_id = v_lookup_session_id
          AND family_id = v_lookup_family_id
          AND status = 'ACTIVE';

        INSERT INTO auth.auth_security_events (
            user_id,
            session_id,
            event_type,
            ip_address,
            details,
            created_at
        )
        VALUES (
            v_session_user_id,
            v_lookup_session_id,
            'auth.session.expired',
            p_request_ip,
            jsonb_build_object(
                'family_id', v_lookup_family_id,
                'source', 'refresh_minimum_window'
            ),
            v_now
        );

        RETURN QUERY
            SELECT
                'SESSION_EXPIRED'::text,
                NULL::uuid,
                NULL::uuid,
                NULL::uuid,
                NULL::uuid,
                NULL::timestamptz;
        RETURN;
    END IF;

    SELECT
        rotated.result_status,
        rotated.result_session_id,
        rotated.result_refresh_token_id
    INTO
        v_rotate_status,
        v_rotated_session_id,
        v_rotated_refresh_token_id
    FROM auth.rotate_auth_refresh_token(
        v_lookup_session_id,
        v_lookup_family_id,
        p_presented_token_hash,
        p_new_refresh_token_id,
        p_new_refresh_token_hash,
        v_effective_refresh_expires_at,
        p_request_ip,
        p_user_agent_hash
    ) AS rotated;

    IF v_rotate_status = 'ROTATED' THEN
        IF v_rotated_session_id IS DISTINCT FROM v_lookup_session_id
           OR v_rotated_refresh_token_id IS DISTINCT FROM
              p_new_refresh_token_id THEN
            RAISE EXCEPTION USING
                ERRCODE = '23514',
                MESSAGE =
                    'refresh primitive returned an inconsistent identity';
        END IF;

        RETURN QUERY
            SELECT
                'ROTATED'::text,
                v_session_user_id,
                v_lookup_session_id,
                v_lookup_family_id,
                v_rotated_refresh_token_id,
                v_effective_refresh_expires_at;
        RETURN;
    END IF;

    -- Scope mismatch is an internal integrity error now that the caller does
    -- not supply scope identifiers.
    IF v_rotate_status = 'SCOPE_MISMATCH'
       OR v_rotate_status IS NULL THEN
        v_rotate_status := 'TOKEN_INVALID_STATE';
    END IF;

    RETURN QUERY
        SELECT
            v_rotate_status,
            NULL::uuid,
            NULL::uuid,
            NULL::uuid,
            NULL::uuid,
            NULL::timestamptz;
END
$function$;

-- Normalize both refresh ACLs from their actual catalog state. CASCADE removes
-- privileges delegated by any stale WITH GRANT OPTION carrier. The scoped
-- primitive remains owner-callable for composition only.
DO $normalize_refresh_acls$
DECLARE
    v_function pg_catalog.regprocedure;
    v_grantee_sql text;
BEGIN
    FOREACH v_function IN ARRAY ARRAY[
        'auth.rotate_admin_refresh_token(bytea,uuid,bytea,timestamp with time zone,inet,bytea)'::pg_catalog.regprocedure,
        'auth.rotate_auth_refresh_token(uuid,uuid,bytea,uuid,bytea,timestamp with time zone,inet,bytea)'::pg_catalog.regprocedure
    ]
    LOOP
        FOR v_grantee_sql IN
            SELECT DISTINCT
                CASE
                    WHEN privilege.grantee = 0 THEN 'PUBLIC'
                    ELSE pg_catalog.quote_ident(grantee.rolname)
                END
            FROM pg_catalog.pg_proc AS proc
            CROSS JOIN LATERAL pg_catalog.aclexplode(
                COALESCE(
                    proc.proacl,
                    pg_catalog.acldefault('f', proc.proowner)
                )
            ) AS privilege
            LEFT JOIN pg_catalog.pg_roles AS grantee
              ON grantee.oid = privilege.grantee
            WHERE proc.oid = v_function
              AND privilege.grantee <> proc.proowner
        LOOP
            IF v_grantee_sql IS NULL THEN
                RAISE EXCEPTION USING
                    ERRCODE = '42704',
                    MESSAGE = 'cannot resolve refresh function ACL grantee';
            END IF;

            EXECUTE pg_catalog.format(
                'REVOKE ALL PRIVILEGES ON FUNCTION %s FROM %s CASCADE',
                v_function,
                v_grantee_sql
            );
        END LOOP;
    END LOOP;
END
$normalize_refresh_acls$;

GRANT EXECUTE ON FUNCTION auth.rotate_admin_refresh_token(
    bytea, uuid, bytea, timestamptz, inet, bytea
) TO w2cpay_auth;

COMMENT ON FUNCTION auth.rotate_admin_refresh_token(
    bytea, uuid, bytea, timestamptz, inet, bytea
) IS
    'Atomically resolves and rotates an administrator refresh token by SHA-256 digest only';

RESET ROLE;
SET ROLE w2cpay_table_owner;

REVOKE CREATE ON SCHEMA auth FROM w2cpay_state_owner;

RESET ROLE;

COMMIT;
