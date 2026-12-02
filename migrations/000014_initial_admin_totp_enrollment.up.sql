-- Offline, one-time TOTP activation for the bootstrap-created super admin.
--
-- This boundary deliberately has no HTTP/API caller.  The dedicated bootstrap
-- capability can discover only the immutable initial administrator and can
-- activate exactly one verified TOTP method.  A permanent singleton prevents
-- the bootstrap credential from reopening enrollment after later revocation.

BEGIN;

SET ROLE w2cpay_table_owner;

CREATE TABLE auth.initial_admin_mfa_enrollments (
    singleton boolean NOT NULL DEFAULT true,
    initial_user_id uuid NOT NULL
        REFERENCES auth.users(id) ON DELETE RESTRICT,
    mfa_method_id uuid NOT NULL
        REFERENCES auth.user_mfa_methods(id) ON DELETE RESTRICT,
    enrollment_method varchar(16) NOT NULL DEFAULT 'TOTP',
    activated_at timestamptz,
    evidence_source varchar(48) NOT NULL,
    evidence jsonb NOT NULL DEFAULT '{}'::jsonb,
    recorded_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CONSTRAINT pk_initial_admin_mfa_enrollments PRIMARY KEY (singleton),
    CONSTRAINT ck_initial_admin_mfa_enrollments_singleton CHECK (singleton),
    CONSTRAINT ck_initial_admin_mfa_enrollments_method CHECK (
        enrollment_method = 'TOTP'
    ),
    CONSTRAINT ck_initial_admin_mfa_enrollments_evidence_source CHECK (
        evidence_source IN (
            'OFFLINE_BOOTSTRAP',
            'MIGRATION_ACTIVE_TOTP',
            'MIGRATION_HISTORY_MFA_DISABLED'
        )
    ),
    CONSTRAINT ck_initial_admin_mfa_enrollments_activation CHECK (
        (
            evidence_source = 'MIGRATION_HISTORY_MFA_DISABLED'
            AND activated_at IS NULL
        )
        OR (
            evidence_source IN (
                'OFFLINE_BOOTSTRAP',
                'MIGRATION_ACTIVE_TOTP'
            )
            AND activated_at IS NOT NULL
        )
    ),
    CONSTRAINT ck_initial_admin_mfa_enrollments_evidence CHECK (
        jsonb_typeof(evidence) = 'object'
        AND pg_column_size(evidence) <= 4096
    )
);

CREATE FUNCTION auth.guard_initial_admin_mfa_enrollment_immutable()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog
AS $function$
BEGIN
    RAISE EXCEPTION USING
        ERRCODE = '55000',
        MESSAGE = 'initial administrator MFA enrollment marker is immutable',
        CONSTRAINT = 'ck_initial_admin_mfa_enrollment_immutable';
END
$function$;

-- A previously compromised owner default ACL can name an arbitrary role, so
-- normalize from the complete catalog ACL rather than only known capabilities.
DO $normalize_initial_admin_mfa_guard_acl$
DECLARE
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
        WHERE proc.oid =
              'auth.guard_initial_admin_mfa_enrollment_immutable()'::pg_catalog.regprocedure
          AND privilege.grantee <> proc.proowner
    LOOP
        IF v_grantee_sql IS NULL THEN
            RAISE EXCEPTION USING
                ERRCODE = '42704',
                MESSAGE =
                    'cannot resolve initial admin MFA guard ACL grantee';
        END IF;

        EXECUTE pg_catalog.format(
            'REVOKE ALL PRIVILEGES ON FUNCTION %s FROM %s CASCADE',
            'auth.guard_initial_admin_mfa_enrollment_immutable()'::pg_catalog.regprocedure,
            v_grantee_sql
        );
    END LOOP;
END
$normalize_initial_admin_mfa_guard_acl$;

CREATE TRIGGER trg_initial_admin_mfa_enrollment_immutable
BEFORE UPDATE OR DELETE ON auth.initial_admin_mfa_enrollments
FOR EACH ROW
EXECUTE FUNCTION auth.guard_initial_admin_mfa_enrollment_immutable();

ALTER TABLE auth.initial_admin_mfa_enrollments
    ENABLE ALWAYS TRIGGER trg_initial_admin_mfa_enrollment_immutable;

DO $normalize_initial_admin_mfa_marker_acl$
DECLARE
    v_grantee_sql text;
BEGIN
    FOR v_grantee_sql IN
        SELECT DISTINCT
            CASE
                WHEN privilege.grantee = 0 THEN 'PUBLIC'
                ELSE pg_catalog.quote_ident(grantee.rolname)
            END
        FROM pg_catalog.pg_class AS relation
        CROSS JOIN LATERAL pg_catalog.aclexplode(
            COALESCE(
                relation.relacl,
                pg_catalog.acldefault('r', relation.relowner)
            )
        ) AS privilege
        LEFT JOIN pg_catalog.pg_roles AS grantee
          ON grantee.oid = privilege.grantee
        WHERE relation.oid =
              'auth.initial_admin_mfa_enrollments'::pg_catalog.regclass
          AND privilege.grantee <> relation.relowner
    LOOP
        IF v_grantee_sql IS NULL THEN
            RAISE EXCEPTION USING
                ERRCODE = '42704',
                MESSAGE =
                    'cannot resolve initial admin MFA marker ACL grantee';
        END IF;

        EXECUTE pg_catalog.format(
            'REVOKE ALL PRIVILEGES ON TABLE %s FROM %s CASCADE',
            'auth.initial_admin_mfa_enrollments'::pg_catalog.regclass,
            v_grantee_sql
        );
    END LOOP;
END
$normalize_initial_admin_mfa_marker_acl$;

GRANT SELECT, INSERT ON TABLE auth.initial_admin_mfa_enrollments
    TO w2cpay_state_owner;
-- UPDATE is needed only for SELECT ... FOR UPDATE.  The ALWAYS trigger rejects
-- every attempted UPDATE, including one issued under replica role settings.
GRANT UPDATE (recorded_at)
    ON auth.initial_admin_mfa_enrollments TO w2cpay_state_owner;
GRANT SELECT ON TABLE auth.initial_admin_mfa_enrollments TO w2cpay_backup;

-- Refuse to reinterpret an already-enabled but incomplete MFA state.  Existing
-- valid activation and disabled accounts with any historical method are both
-- materialized as permanent evidence before the bootstrap functions exist.
DO $backfill_initial_admin_mfa$
DECLARE
    v_now timestamptz := statement_timestamp();
    v_client_ip inet := inet_client_addr();
    v_application_name text := left(
        COALESCE(
            NULLIF(current_setting('application_name', true), ''),
            'unknown'
        ),
        128
    );
    v_initial_user_id uuid;
    v_two_factor_enabled boolean;
    v_credential_version bigint;
    v_method_count integer;
    v_valid_active_count integer;
    v_method_id uuid;
    v_verified_at timestamptz;
    v_evidence_source varchar(48);
    v_failed_challenge_count integer := 0;
    v_revoked_session_count integer := 0;
    v_revoked_token_count integer := 0;
    v_current_token_count integer := 0;
    v_session record;
BEGIN
    SELECT initialization.initial_user_id
    INTO v_initial_user_id
    FROM auth.bootstrap_initialization AS initialization
    WHERE initialization.singleton
    FOR UPDATE;

    IF NOT FOUND OR v_initial_user_id IS NULL THEN
        RETURN;
    END IF;

    SELECT u.two_factor_enabled, u.credential_version
    INTO v_two_factor_enabled, v_credential_version
    FROM auth.users AS u
    WHERE u.id = v_initial_user_id
    FOR UPDATE;

    IF NOT FOUND THEN
        RETURN;
    END IF;

    -- Preserve the user -> method -> challenge lock order used by the runtime
    -- MFA state machine while taking a stable inventory of legacy methods.
    PERFORM method.id
    FROM auth.user_mfa_methods AS method
    WHERE method.user_id = v_initial_user_id
    ORDER BY method.id::text
    FOR UPDATE;

    SELECT
        count(*)::integer,
        count(*) FILTER (
            WHERE method.method_type = 'TOTP'
              AND method.status = 'ACTIVE'
              AND method.verified_at IS NOT NULL
        )::integer
    INTO v_method_count, v_valid_active_count
    FROM auth.user_mfa_methods AS method
    WHERE method.user_id = v_initial_user_id;

    IF v_two_factor_enabled THEN
        IF v_valid_active_count <> 1 THEN
            RAISE EXCEPTION USING
                ERRCODE = '55000',
                MESSAGE =
                    'initial administrator has an inconsistent enabled MFA state',
                CONSTRAINT =
                    'ck_initial_admin_enabled_mfa_requires_one_verified_totp';
        END IF;

        SELECT method.id, method.verified_at
        INTO v_method_id, v_verified_at
        FROM auth.user_mfa_methods AS method
        WHERE method.user_id = v_initial_user_id
          AND method.method_type = 'TOTP'
          AND method.status = 'ACTIVE'
          AND method.verified_at IS NOT NULL;
        v_evidence_source := 'MIGRATION_ACTIVE_TOTP';
    ELSIF v_method_count > 0 THEN
        SELECT method.id
        INTO v_method_id
        FROM auth.user_mfa_methods AS method
        WHERE method.user_id = v_initial_user_id
        ORDER BY method.created_at, method.id::text
        LIMIT 1;
        v_evidence_source := 'MIGRATION_HISTORY_MFA_DISABLED';
        v_verified_at := NULL;
    ELSE
        RETURN;
    END IF;

    -- Importing any pre-v14 MFA evidence changes the authentication boundary.
    -- Invalidate every pre-existing login continuation and bearer aggregate
    -- before publishing the permanent marker.
    UPDATE auth.mfa_challenges AS challenge
    SET status = 'FAILED'
    WHERE challenge.user_id = v_initial_user_id
      AND challenge.purpose = 'LOGIN'
      AND challenge.status = 'PENDING';
    GET DIAGNOSTICS v_failed_challenge_count = ROW_COUNT;

    FOR v_session IN
        SELECT session.id, session.family_id, session.status
        FROM auth.auth_sessions AS session
        WHERE session.user_id = v_initial_user_id
        ORDER BY session.id::text
        FOR UPDATE
    LOOP
        IF v_session.status = 'ACTIVE' THEN
            UPDATE auth.auth_sessions AS session
            SET
                status = 'REVOKED',
                revoked_at = COALESCE(session.revoked_at, v_now),
                updated_at = v_now
            WHERE session.id = v_session.id;

            v_revoked_session_count := v_revoked_session_count + 1;

            INSERT INTO auth.auth_security_events (
                user_id,
                session_id,
                event_type,
                ip_address,
                details,
                created_at
            )
            VALUES (
                v_initial_user_id,
                v_session.id,
                'auth.session.revoked',
                v_client_ip,
                jsonb_build_object(
                    'family_id', v_session.family_id,
                    'reason', 'INITIAL_ADMIN_MFA_BOUNDARY_IMPORT',
                    'migration', '000014',
                    'evidence_source', v_evidence_source,
                    'client_application', v_application_name
                ),
                v_now
            );
        END IF;

        UPDATE auth.auth_refresh_tokens AS token
        SET
            status = 'REVOKED',
            revoked_at = COALESCE(token.revoked_at, v_now)
        WHERE token.session_id = v_session.id
          AND token.status = 'ACTIVE';
        GET DIAGNOSTICS v_current_token_count = ROW_COUNT;
        v_revoked_token_count :=
            v_revoked_token_count + v_current_token_count;
    END LOOP;

    UPDATE auth.users AS u
    SET
        credential_version = u.credential_version + 1,
        updated_at = v_now
    WHERE u.id = v_initial_user_id;

    INSERT INTO auth.auth_security_events (
        user_id,
        event_type,
        ip_address,
        details,
        created_at
    )
    VALUES (
        v_initial_user_id,
        'auth.initial_admin.mfa_boundary_imported',
        v_client_ip,
        jsonb_build_object(
            'migration', '000014',
            'evidence_source', v_evidence_source,
            'method_id', v_method_id,
            'mfa_enabled_before', v_two_factor_enabled,
            'mfa_enabled_after', v_two_factor_enabled,
            'previous_credential_version', v_credential_version,
            'new_credential_version', v_credential_version + 1,
            'failed_login_challenge_count', v_failed_challenge_count,
            'revoked_session_count', v_revoked_session_count,
            'revoked_refresh_token_count', v_revoked_token_count,
            'migration_principal', session_user,
            'client_application', v_application_name
        ),
        v_now
    );

    INSERT INTO audit.audit_logs (
        user_id,
        action,
        resource_type,
        resource_id,
        old_data,
        new_data,
        reason,
        ip_address,
        user_agent,
        created_at
    )
    VALUES (
        v_initial_user_id,
        'auth.initial_admin.mfa_boundary_imported',
        'user',
        v_initial_user_id,
        jsonb_build_object(
            'mfa_enabled', v_two_factor_enabled,
            'credential_version', v_credential_version
        ),
        jsonb_build_object(
            'mfa_enabled', v_two_factor_enabled,
            'credential_version', v_credential_version + 1,
            'migration', '000014',
            'evidence_source', v_evidence_source,
            'method_id', v_method_id,
            'failed_login_challenge_count', v_failed_challenge_count,
            'revoked_session_count', v_revoked_session_count,
            'revoked_refresh_token_count', v_revoked_token_count,
            'client_application', v_application_name
        ),
        'Imported pre-v14 initial administrator MFA boundary',
        v_client_ip,
        v_application_name,
        v_now
    );

    INSERT INTO auth.initial_admin_mfa_enrollments (
        singleton,
        initial_user_id,
        mfa_method_id,
        enrollment_method,
        activated_at,
        evidence_source,
        evidence,
        recorded_at
    )
    VALUES (
        true,
        v_initial_user_id,
        v_method_id,
        'TOTP',
        v_verified_at,
        v_evidence_source,
        jsonb_build_object(
            'migration', '000014',
            'historical_method_count', v_method_count,
            'method_status',
                CASE
                    WHEN v_evidence_source = 'MIGRATION_ACTIVE_TOTP'
                        THEN 'ACTIVE'
                    ELSE 'HISTORICAL'
                END,
            'verified',
                v_evidence_source = 'MIGRATION_ACTIVE_TOTP',
            'manual_review_required',
                v_evidence_source =
                    'MIGRATION_HISTORY_MFA_DISABLED',
            'previous_credential_version', v_credential_version,
            'new_credential_version', v_credential_version + 1,
            'failed_login_challenge_count', v_failed_challenge_count,
            'revoked_session_count', v_revoked_session_count,
            'revoked_refresh_token_count', v_revoked_token_count
        ),
        v_now
    );
END
$backfill_initial_admin_mfa$;

-- Narrow privileges used by the two state-owner functions below.
GRANT UPDATE (initialized_at)
    ON auth.bootstrap_initialization TO w2cpay_state_owner;
GRANT INSERT ON auth.user_mfa_methods TO w2cpay_state_owner;
GRANT UPDATE (two_factor_enabled, credential_version)
    ON auth.users TO w2cpay_state_owner;
GRANT CREATE ON SCHEMA auth TO w2cpay_state_owner;

RESET ROLE;
SET ROLE w2cpay_state_owner;

CREATE FUNCTION auth.load_initial_super_admin_totp_enrollment()
RETURNS TABLE (
    result_status text,
    result_user_id uuid,
    result_email text,
    result_credential_version bigint
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, auth, pg_temp
AS $function$
DECLARE
    v_user_id uuid;
    v_email text;
    v_status varchar(20);
    v_two_factor_enabled boolean;
    v_credential_version bigint;
    v_evidence_source varchar(48);
BEGIN
    SELECT initialization.initial_user_id
    INTO v_user_id
    FROM auth.bootstrap_initialization AS initialization
    WHERE initialization.singleton;

    IF NOT FOUND OR v_user_id IS NULL THEN
        RETURN QUERY
            SELECT 'INITIAL_ADMIN_UNAVAILABLE'::text, NULL::uuid,
                   NULL::text, NULL::bigint;
        RETURN;
    END IF;

    SELECT marker.evidence_source
    INTO v_evidence_source
    FROM auth.initial_admin_mfa_enrollments AS marker
    WHERE marker.singleton
      AND marker.initial_user_id = v_user_id;

    SELECT
        u.email::text,
        u.status,
        u.two_factor_enabled,
        u.credential_version
    INTO
        v_email,
        v_status,
        v_two_factor_enabled,
        v_credential_version
    FROM auth.users AS u
    WHERE u.id = v_user_id;

    IF NOT FOUND THEN
        RETURN QUERY
            SELECT 'INITIAL_ADMIN_UNAVAILABLE'::text, NULL::uuid,
                   NULL::text, NULL::bigint;
        RETURN;
    END IF;

    IF v_evidence_source IS NOT NULL THEN
        RETURN QUERY
            SELECT
                CASE
                    WHEN v_evidence_source =
                         'MIGRATION_HISTORY_MFA_DISABLED'
                        THEN 'ALREADY_ENROLLED'::text
                    ELSE 'ALREADY_ACTIVATED'::text
                END,
                v_user_id,
                v_email,
                v_credential_version;
        RETURN;
    END IF;

    IF v_status <> 'ACTIVE' THEN
        RETURN QUERY
            SELECT 'USER_NOT_ACTIVE'::text, v_user_id, v_email,
                   v_credential_version;
        RETURN;
    END IF;

    IF NOT EXISTS (
        SELECT 1
        FROM auth.user_role_bindings AS binding
        JOIN auth.roles AS role ON role.id = binding.role_id
        WHERE binding.user_id = v_user_id
          AND binding.merchant_id IS NULL
          AND role.code = 'SUPER_ADMIN'
          AND role.scope_type = 'PLATFORM'
          AND role.is_system
    ) THEN
        RETURN QUERY
            SELECT 'BINDING_INVALID'::text, v_user_id, v_email,
                   v_credential_version;
        RETURN;
    END IF;

    IF v_two_factor_enabled
       OR EXISTS (
           SELECT 1
           FROM auth.user_mfa_methods AS method
           WHERE method.user_id = v_user_id
       ) THEN
        RETURN QUERY
            SELECT 'ALREADY_ENROLLED'::text, v_user_id, v_email,
                   v_credential_version;
        RETURN;
    END IF;

    RETURN QUERY
        SELECT 'READY'::text, v_user_id, v_email, v_credential_version;
END
$function$;

CREATE FUNCTION auth.activate_initial_super_admin_totp(
    p_method_id uuid,
    p_expected_credential_version bigint,
    p_secret_ciphertext bytea,
    p_secret_nonce bytea,
    p_secret_key_version integer,
    p_verified_timestep bigint
)
RETURNS TABLE (
    result_status text,
    result_user_id uuid,
    result_method_id uuid,
    result_credential_version bigint,
    result_activated_at timestamptz
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, auth, audit, pg_temp
AS $function$
DECLARE
    v_now timestamptz := statement_timestamp();
    v_client_ip inet := inet_client_addr();
    v_application_name text := left(
        COALESCE(
            NULLIF(current_setting('application_name', true), ''),
            'unknown'
        ),
        128
    );
    v_current_timestep bigint :=
        floor(extract(epoch FROM statement_timestamp()) / 30)::bigint;
    v_uuid_pattern constant text :=
        '^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$';
    v_user_id uuid;
    v_user_status varchar(20);
    v_two_factor_enabled boolean;
    v_credential_version bigint;
    v_marker_method_id uuid;
    v_marker_evidence_source varchar(48);
    v_marker_activated_at timestamptz;
    v_persisted_ciphertext bytea;
    v_persisted_nonce bytea;
    v_persisted_key_version integer;
    v_failed_challenge_count integer := 0;
    v_revoked_session_count integer := 0;
    v_session record;
BEGIN
    IF p_method_id IS NULL
       OR p_method_id::text !~ v_uuid_pattern THEN
        RETURN QUERY
            SELECT 'INVALID_INPUT'::text, NULL::uuid, NULL::uuid,
                   NULL::bigint, NULL::timestamptz;
        RETURN;
    END IF;

    PERFORM pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtextextended(
            'w2cpay:initial-admin-totp-enrollment',
            0
        )
    );

    SELECT initialization.initial_user_id
    INTO v_user_id
    FROM auth.bootstrap_initialization AS initialization
    WHERE initialization.singleton
    FOR UPDATE;

    IF NOT FOUND OR v_user_id IS NULL THEN
        RETURN QUERY
            SELECT 'INITIAL_ADMIN_UNAVAILABLE'::text, NULL::uuid, NULL::uuid,
                   NULL::bigint, NULL::timestamptz;
        RETURN;
    END IF;

    SELECT
        marker.mfa_method_id,
        marker.evidence_source,
        marker.activated_at
    INTO
        v_marker_method_id,
        v_marker_evidence_source,
        v_marker_activated_at
    FROM auth.initial_admin_mfa_enrollments AS marker
    WHERE marker.singleton
    FOR UPDATE;

    IF FOUND THEN
        SELECT u.credential_version
        INTO v_credential_version
        FROM auth.users AS u
        WHERE u.id = v_user_id;

        IF v_marker_method_id = p_method_id
           AND v_marker_evidence_source = 'OFFLINE_BOOTSTRAP' THEN
            SELECT
                method.secret_ciphertext,
                method.secret_nonce,
                method.secret_key_version
            INTO
                v_persisted_ciphertext,
                v_persisted_nonce,
                v_persisted_key_version
            FROM auth.user_mfa_methods AS method
            WHERE method.id = v_marker_method_id
              AND method.user_id = v_user_id
              AND method.method_type = 'TOTP';

            -- pgcrypto is intentionally not a schema dependency.  The only
            -- caller is the offline, locally trusted bootstrap capability, and
            -- both values are already encrypted envelopes, so compare their
            -- exact lengths and bytes. Every mismatch has the same external
            -- status and never confirms an uncertain activation.
            IF NOT FOUND
               OR p_secret_ciphertext IS NULL
               OR octet_length(p_secret_ciphertext) IS DISTINCT FROM
                  octet_length(v_persisted_ciphertext)
               OR p_secret_ciphertext IS DISTINCT FROM
                  v_persisted_ciphertext
               OR p_secret_nonce IS NULL
               OR octet_length(p_secret_nonce) IS DISTINCT FROM
                  octet_length(v_persisted_nonce)
               OR p_secret_nonce IS DISTINCT FROM v_persisted_nonce
               OR p_secret_key_version IS DISTINCT FROM
                  v_persisted_key_version THEN
                RETURN QUERY
                    SELECT 'IDEMPOTENCY_CONFLICT'::text, v_user_id,
                           v_marker_method_id, v_credential_version,
                           v_marker_activated_at;
            ELSE
                RETURN QUERY
                    SELECT 'ALREADY_ACTIVATED'::text, v_user_id,
                           v_marker_method_id, v_credential_version,
                           v_marker_activated_at;
            END IF;
        ELSE
            RETURN QUERY
                SELECT 'ALREADY_ENROLLED'::text, v_user_id,
                       v_marker_method_id, v_credential_version,
                       v_marker_activated_at;
        END IF;
        RETURN;
    END IF;

    IF p_expected_credential_version IS NULL
       OR p_expected_credential_version < 1
       OR p_secret_ciphertext IS NULL
       OR octet_length(p_secret_ciphertext) NOT BETWEEN 36 AND 80
       OR p_secret_nonce IS NULL
       OR octet_length(p_secret_nonce) <> 12
       OR p_secret_key_version IS NULL
       OR p_secret_key_version < 1
       OR p_verified_timestep IS NULL
       OR p_verified_timestep < 0
       OR p_verified_timestep NOT BETWEEN
          v_current_timestep - 1 AND v_current_timestep + 1 THEN
        RETURN QUERY
            SELECT 'INVALID_INPUT'::text, v_user_id, NULL::uuid,
                   NULL::bigint, NULL::timestamptz;
        RETURN;
    END IF;

    SELECT
        u.status,
        u.two_factor_enabled,
        u.credential_version
    INTO
        v_user_status,
        v_two_factor_enabled,
        v_credential_version
    FROM auth.users AS u
    WHERE u.id = v_user_id
    FOR UPDATE;

    IF NOT FOUND THEN
        RETURN QUERY
            SELECT 'INITIAL_ADMIN_UNAVAILABLE'::text, NULL::uuid, NULL::uuid,
                   NULL::bigint, NULL::timestamptz;
        RETURN;
    END IF;

    IF v_user_status <> 'ACTIVE' THEN
        RETURN QUERY
            SELECT 'USER_NOT_ACTIVE'::text, v_user_id, NULL::uuid,
                   v_credential_version, NULL::timestamptz;
        RETURN;
    END IF;

    IF NOT EXISTS (
        SELECT 1
        FROM auth.user_role_bindings AS binding
        JOIN auth.roles AS role ON role.id = binding.role_id
        WHERE binding.user_id = v_user_id
          AND binding.merchant_id IS NULL
          AND role.code = 'SUPER_ADMIN'
          AND role.scope_type = 'PLATFORM'
          AND role.is_system
    ) THEN
        RETURN QUERY
            SELECT 'BINDING_INVALID'::text, v_user_id, NULL::uuid,
                   v_credential_version, NULL::timestamptz;
        RETURN;
    END IF;

    IF v_credential_version <> p_expected_credential_version THEN
        RETURN QUERY
            SELECT 'STALE_CREDENTIAL_VERSION'::text, v_user_id, NULL::uuid,
                   v_credential_version, NULL::timestamptz;
        RETURN;
    END IF;

    IF v_two_factor_enabled
       OR EXISTS (
           SELECT 1
           FROM auth.user_mfa_methods AS method
           WHERE method.user_id = v_user_id
       ) THEN
        RETURN QUERY
            SELECT 'ALREADY_ENROLLED'::text, v_user_id, NULL::uuid,
                   v_credential_version, NULL::timestamptz;
        RETURN;
    END IF;

    -- Every mutation is contained in a subtransaction.  Expected uniqueness
    -- conflicts return a stable status with none of the activation writes
    -- retained; unexpected errors escape and abort the caller transaction.
    BEGIN
        INSERT INTO auth.user_mfa_methods (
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
        )
        VALUES (
            p_method_id,
            v_user_id,
            'TOTP',
            p_secret_ciphertext,
            p_secret_nonce,
            p_secret_key_version,
            'ACTIVE',
            v_now,
            v_now,
            v_now
        );

        INSERT INTO auth.mfa_used_timesteps (
            user_id,
            mfa_method_id,
            totp_time_step,
            challenge_id,
            used_at
        )
        VALUES (
            v_user_id,
            p_method_id,
            p_verified_timestep,
            NULL,
            v_now
        );

        UPDATE auth.mfa_challenges AS challenge
        SET status = 'FAILED'
        WHERE challenge.user_id = v_user_id
          AND challenge.purpose = 'LOGIN'
          AND challenge.status = 'PENDING';
        GET DIAGNOSTICS v_failed_challenge_count = ROW_COUNT;

        -- Preserve the global lock order used by authentication primitives:
        -- each session is locked before any of its refresh tokens are updated.
        FOR v_session IN
            SELECT session.id, session.family_id, session.status
            FROM auth.auth_sessions AS session
            WHERE session.user_id = v_user_id
            ORDER BY session.id::text
            FOR UPDATE
        LOOP
            IF v_session.status = 'ACTIVE' THEN
                UPDATE auth.auth_sessions AS session
                SET
                    status = 'REVOKED',
                    revoked_at = COALESCE(session.revoked_at, v_now),
                    updated_at = v_now
                WHERE session.id = v_session.id;

                v_revoked_session_count := v_revoked_session_count + 1;

                INSERT INTO auth.auth_security_events (
                    user_id,
                    session_id,
                    event_type,
                    ip_address,
                    details,
                    created_at
                )
                VALUES (
                    v_user_id,
                    v_session.id,
                    'auth.session.revoked',
                    v_client_ip,
                    jsonb_build_object(
                        'family_id', v_session.family_id,
                        'reason', 'INITIAL_ADMIN_MFA_ACTIVATION',
                        'client_application', v_application_name
                    ),
                    v_now
                );
            END IF;

            UPDATE auth.auth_refresh_tokens AS token
            SET
                status = 'REVOKED',
                revoked_at = COALESCE(token.revoked_at, v_now)
            WHERE token.session_id = v_session.id
              AND token.status = 'ACTIVE';
        END LOOP;

        UPDATE auth.users AS u
        SET
            two_factor_enabled = true,
            credential_version = u.credential_version + 1,
            updated_at = v_now
        WHERE u.id = v_user_id;

        INSERT INTO auth.auth_security_events (
            user_id,
            event_type,
            ip_address,
            details,
            created_at
        )
        VALUES (
            v_user_id,
            'auth.initial_admin.mfa_activated',
            v_client_ip,
            jsonb_build_object(
                'method_id', p_method_id,
                'method_type', 'TOTP',
                'key_version', p_secret_key_version,
                'previous_credential_version', v_credential_version,
                'new_credential_version', v_credential_version + 1,
                'failed_login_challenge_count',
                    v_failed_challenge_count,
                'revoked_session_count', v_revoked_session_count,
                'bootstrap_principal', session_user,
                'client_application', v_application_name
            ),
            v_now
        );

        INSERT INTO audit.audit_logs (
            user_id,
            action,
            resource_type,
            resource_id,
            old_data,
            new_data,
            reason,
            ip_address,
            user_agent,
            created_at
        )
        VALUES (
            v_user_id,
            'auth.initial_admin.mfa_activated',
            'user',
            v_user_id,
            jsonb_build_object(
                'mfa_enabled', false,
                'credential_version', v_credential_version
            ),
            jsonb_build_object(
                'mfa_enabled', true,
                'credential_version', v_credential_version + 1,
                'method_id', p_method_id,
                'method_type', 'TOTP',
                'key_version', p_secret_key_version,
                'failed_login_challenge_count',
                    v_failed_challenge_count,
                'revoked_session_count', v_revoked_session_count,
                'client_application', v_application_name
            ),
            'Offline bootstrap TOTP activation',
            v_client_ip,
            v_application_name,
            v_now
        );

        INSERT INTO auth.initial_admin_mfa_enrollments (
            singleton,
            initial_user_id,
            mfa_method_id,
            enrollment_method,
            activated_at,
            evidence_source,
            evidence,
            recorded_at
        )
        VALUES (
            true,
            v_user_id,
            p_method_id,
            'TOTP',
            v_now,
            'OFFLINE_BOOTSTRAP',
            jsonb_build_object(
                'bootstrap_principal', session_user,
                'previous_credential_version', v_credential_version,
                'new_credential_version', v_credential_version + 1,
                'client_application', v_application_name
            ),
            v_now
        );
    EXCEPTION
        WHEN unique_violation
          OR foreign_key_violation
          OR check_violation
          OR not_null_violation THEN
            RETURN QUERY
                SELECT 'CONFLICT'::text, v_user_id, NULL::uuid,
                       v_credential_version, NULL::timestamptz;
            RETURN;
    END;

    RETURN QUERY
        SELECT 'ACTIVATED'::text, v_user_id, p_method_id,
               v_credential_version + 1, v_now;
END
$function$;

-- Normalize the complete catalog ACL, including stale delegated grants.
DO $normalize_initial_admin_totp_acls$
DECLARE
    v_function pg_catalog.regprocedure;
    v_grantee_sql text;
BEGIN
    FOREACH v_function IN ARRAY ARRAY[
        'auth.load_initial_super_admin_totp_enrollment()'::pg_catalog.regprocedure,
        'auth.activate_initial_super_admin_totp(uuid,bigint,bytea,bytea,integer,bigint)'::pg_catalog.regprocedure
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
                    MESSAGE =
                        'cannot resolve initial admin TOTP function ACL grantee';
            END IF;

            EXECUTE pg_catalog.format(
                'REVOKE ALL PRIVILEGES ON FUNCTION %s FROM %s CASCADE',
                v_function,
                v_grantee_sql
            );
        END LOOP;
    END LOOP;
END
$normalize_initial_admin_totp_acls$;

GRANT EXECUTE ON FUNCTION
    auth.load_initial_super_admin_totp_enrollment()
TO w2cpay_bootstrap;

GRANT EXECUTE ON FUNCTION auth.activate_initial_super_admin_totp(
    uuid, bigint, bytea, bytea, integer, bigint
) TO w2cpay_bootstrap;

COMMENT ON FUNCTION auth.load_initial_super_admin_totp_enrollment() IS
    'Loads the immutable initial administrator target for offline TOTP enrollment';
COMMENT ON FUNCTION auth.activate_initial_super_admin_totp(
    uuid, bigint, bytea, bytea, integer, bigint
) IS
    'Atomically activates the initial administrator TOTP through the bootstrap capability';

RESET ROLE;
SET ROLE w2cpay_table_owner;

COMMENT ON TABLE auth.initial_admin_mfa_enrollments IS
    'Permanent singleton proving that bootstrap TOTP enrollment is closed';

REVOKE CREATE ON SCHEMA auth FROM w2cpay_state_owner;

RESET ROLE;

COMMIT;
