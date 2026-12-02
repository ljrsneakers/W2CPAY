-- Bind every administrator Session to the credential version that was current
-- when PostgreSQL created it. Access checks compare this immutable snapshot to
-- auth.users.credential_version, and refresh-token issuance is rejected by a
-- table trigger if the credential has since changed.
--
-- Existing active Sessions are revoked during the migration instead of being
-- silently blessed with the current version. This is a deliberate one-time
-- reauthentication boundary.

BEGIN;

SET ROLE w2cpay_table_owner;

ALTER TABLE auth.auth_sessions
    ADD COLUMN credential_version bigint;

UPDATE auth.auth_sessions AS session
SET credential_version = users.credential_version
FROM auth.users AS users
WHERE users.id = session.user_id;

INSERT INTO auth.auth_security_events (
    user_id,
    session_id,
    event_type,
    ip_address,
    details,
    created_at
)
SELECT
    session.user_id,
    session.id,
    'auth.session.credential_version_migration_revoked',
    session.last_seen_ip,
    jsonb_build_object(
        'family_id', session.family_id,
        'credential_version', session.credential_version,
        'migration', '000015'
    ),
    statement_timestamp()
FROM auth.auth_sessions AS session
WHERE session.status = 'ACTIVE';

UPDATE auth.auth_refresh_tokens AS token
SET
    status = 'REVOKED',
    revoked_at = COALESCE(token.revoked_at, statement_timestamp())
FROM auth.auth_sessions AS session
WHERE session.id = token.session_id
  AND session.status = 'ACTIVE'
  AND token.status = 'ACTIVE';

UPDATE auth.auth_sessions
SET
    status = 'REVOKED',
    revoked_at = COALESCE(revoked_at, statement_timestamp()),
    updated_at = statement_timestamp()
WHERE status = 'ACTIVE';

ALTER TABLE auth.auth_sessions
    ALTER COLUMN credential_version SET NOT NULL,
    ADD CONSTRAINT ck_auth_sessions_credential_version
        CHECK (credential_version >= 1);

-- The API pool validates browser Sessions only through the narrow
-- SECURITY DEFINER function below. It must not enumerate Session metadata,
-- refresh-token digests, client IPs, or security-event payloads. Revoke both
-- relation-wide and any residual column-level SELECT ACLs so an unexpected
-- historical grant cannot survive this boundary migration.
REVOKE SELECT ON TABLE
    auth.auth_sessions,
    auth.auth_refresh_tokens,
    auth.auth_security_events
FROM w2cpay_api;

DO $normalize_admin_session_read_acl$
DECLARE
    v_relation regclass;
    v_columns text;
BEGIN
    FOREACH v_relation IN ARRAY ARRAY[
        'auth.auth_sessions'::regclass,
        'auth.auth_refresh_tokens'::regclass,
        'auth.auth_security_events'::regclass
    ]
    LOOP
        SELECT string_agg(
            pg_catalog.quote_ident(attribute.attname),
            ', ' ORDER BY attribute.attnum
        )
        INTO v_columns
        FROM pg_catalog.pg_attribute AS attribute
        WHERE attribute.attrelid = v_relation
          AND attribute.attnum > 0
          AND NOT attribute.attisdropped;

        IF v_columns IS NULL THEN
            RAISE EXCEPTION USING
                ERRCODE = '42704',
                MESSAGE = 'administrator Session ACL relation has no columns';
        END IF;

        EXECUTE pg_catalog.format(
            'REVOKE SELECT (%s) ON TABLE %s FROM w2cpay_api',
            v_columns,
            v_relation
        );
    END LOOP;
END
$normalize_admin_session_read_acl$;

GRANT CREATE ON SCHEMA auth TO w2cpay_state_owner;

RESET ROLE;
SET ROLE w2cpay_state_owner;

CREATE FUNCTION auth.stamp_admin_session_credential_version()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, auth, pg_temp
SET row_security = on
AS $function$
DECLARE
    v_credential_version bigint;
BEGIN
    SELECT users.credential_version
    INTO v_credential_version
    FROM auth.users AS users
    WHERE users.id = NEW.user_id
    FOR SHARE;

    IF NOT FOUND OR v_credential_version IS NULL OR v_credential_version < 1 THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            CONSTRAINT = 'ck_auth_sessions_credential_version',
            MESSAGE = 'administrator Session credential version is unavailable';
    END IF;

    NEW.credential_version := v_credential_version;
    RETURN NEW;
END
$function$;

CREATE FUNCTION auth.guard_admin_session_credential_version_immutable()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, auth, pg_temp
SET row_security = on
AS $function$
BEGIN
    IF NEW.credential_version IS DISTINCT FROM OLD.credential_version THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            CONSTRAINT =
                'ck_auth_sessions_credential_version_immutable',
            MESSAGE =
                'administrator Session credential version is immutable';
    END IF;

    RETURN NEW;
END
$function$;

CREATE FUNCTION auth.guard_admin_refresh_credential_version()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, auth, pg_temp
SET row_security = on
AS $function$
DECLARE
    v_session_credential_version bigint;
    v_user_credential_version bigint;
BEGIN
    SELECT
        session.credential_version,
        users.credential_version
    INTO
        v_session_credential_version,
        v_user_credential_version
    FROM auth.auth_sessions AS session
    JOIN auth.users AS users
      ON users.id = session.user_id
    WHERE session.id = NEW.session_id;

    IF NOT FOUND
       OR v_session_credential_version IS NULL
       OR v_user_credential_version IS NULL
       OR v_session_credential_version <> v_user_credential_version THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            CONSTRAINT = 'ck_auth_refresh_session_credential_current',
            MESSAGE = 'administrator refresh Session credential is stale';
    END IF;

    RETURN NEW;
END
$function$;

CREATE FUNCTION auth.validate_admin_access_session(
    p_user_id uuid,
    p_session_id uuid
)
RETURNS TABLE (
    result_user_id uuid,
    result_session_id uuid,
    result_family_id uuid,
    result_mfa_satisfied_at timestamptz,
    result_expires_at timestamptz,
    result_credential_version bigint
)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, auth, pg_temp
SET row_security = on
AS $function$
    SELECT
        session.user_id,
        session.id,
        session.family_id,
        session.mfa_satisfied_at,
        session.expires_at,
        session.credential_version
    FROM auth.auth_sessions AS session
    JOIN auth.users AS users
      ON users.id = session.user_id
    WHERE session.id = p_session_id
      AND session.user_id = p_user_id
      AND session.status = 'ACTIVE'
      AND session.revoked_at IS NULL
      AND session.compromised_at IS NULL
      AND session.mfa_satisfied_at IS NOT NULL
      AND session.mfa_satisfied_at <= statement_timestamp() + interval '30 seconds'
      AND session.expires_at > statement_timestamp()
      AND session.credential_version = users.credential_version
      AND users.status = 'ACTIVE'
      AND users.two_factor_enabled
      AND (
          users.locked_until IS NULL
          OR users.locked_until <= statement_timestamp()
      )
      AND EXISTS (
          SELECT 1
          FROM auth.user_mfa_methods AS method
          WHERE method.user_id = users.id
            AND method.method_type = 'TOTP'
            AND method.status = 'ACTIVE'
            AND method.verified_at IS NOT NULL
      )
$function$;

REVOKE ALL ON FUNCTION auth.stamp_admin_session_credential_version()
    FROM PUBLIC;
REVOKE ALL ON FUNCTION
    auth.guard_admin_session_credential_version_immutable()
    FROM PUBLIC;
REVOKE ALL ON FUNCTION auth.guard_admin_refresh_credential_version()
    FROM PUBLIC;
REVOKE ALL ON FUNCTION auth.validate_admin_access_session(uuid, uuid)
    FROM PUBLIC;
GRANT EXECUTE ON FUNCTION auth.stamp_admin_session_credential_version()
    TO w2cpay_table_owner;
GRANT EXECUTE ON FUNCTION
    auth.guard_admin_session_credential_version_immutable()
    TO w2cpay_table_owner;
GRANT EXECUTE ON FUNCTION auth.guard_admin_refresh_credential_version()
    TO w2cpay_table_owner;
GRANT EXECUTE ON FUNCTION auth.validate_admin_access_session(uuid, uuid)
    TO w2cpay_api;

RESET ROLE;
SET ROLE w2cpay_table_owner;

CREATE TRIGGER trg_auth_sessions_stamp_credential_version
BEFORE INSERT ON auth.auth_sessions
FOR EACH ROW
EXECUTE FUNCTION auth.stamp_admin_session_credential_version();

CREATE TRIGGER trg_auth_sessions_guard_credential_version_immutable
BEFORE UPDATE OF credential_version ON auth.auth_sessions
FOR EACH ROW
EXECUTE FUNCTION
    auth.guard_admin_session_credential_version_immutable();

CREATE TRIGGER trg_auth_refresh_tokens_guard_credential_version
BEFORE INSERT ON auth.auth_refresh_tokens
FOR EACH ROW
EXECUTE FUNCTION auth.guard_admin_refresh_credential_version();

REVOKE EXECUTE ON FUNCTION auth.stamp_admin_session_credential_version()
    FROM w2cpay_table_owner;
REVOKE EXECUTE ON FUNCTION
    auth.guard_admin_session_credential_version_immutable()
    FROM w2cpay_table_owner;
REVOKE EXECUTE ON FUNCTION auth.guard_admin_refresh_credential_version()
    FROM w2cpay_table_owner;
REVOKE CREATE ON SCHEMA auth FROM w2cpay_state_owner;

RESET ROLE;

COMMIT;
