-- Security-sensitive compatibility downgrade.
--
-- Stop Auth/API traffic before running it. Removing the credential-version
-- fence would otherwise make a still-ACTIVE Session that was invalidated only
-- by a users.credential_version change valid again under the v14 runtime.
-- Revoke every active browser Session and refresh carrier before dropping the
-- v15 column, triggers, and validation function.

BEGIN;

SET ROLE w2cpay_table_owner;

WITH invalidated_sessions AS (
    UPDATE auth.auth_sessions
    SET
        status = 'REVOKED',
        revoked_at = COALESCE(revoked_at, statement_timestamp()),
        updated_at = statement_timestamp()
    WHERE status = 'ACTIVE'
    RETURNING id, user_id, family_id, credential_version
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
        'credential_version', invalidated.credential_version,
        'reason', 'AUTH_CREDENTIAL_VERSION_MIGRATION',
        'migration', '000015',
        'direction', 'down'
    ),
    statement_timestamp()
FROM invalidated_sessions AS invalidated;

UPDATE auth.auth_refresh_tokens
SET
    status = 'REVOKED',
    revoked_at = COALESCE(revoked_at, statement_timestamp())
WHERE status = 'ACTIVE';

DROP TRIGGER IF EXISTS trg_auth_refresh_tokens_guard_credential_version
    ON auth.auth_refresh_tokens;
DROP TRIGGER IF EXISTS
    trg_auth_sessions_guard_credential_version_immutable
    ON auth.auth_sessions;
DROP TRIGGER IF EXISTS trg_auth_sessions_stamp_credential_version
    ON auth.auth_sessions;

GRANT CREATE ON SCHEMA auth TO w2cpay_state_owner;

RESET ROLE;
SET ROLE w2cpay_state_owner;

DROP FUNCTION IF EXISTS auth.guard_admin_refresh_credential_version();
DROP FUNCTION IF EXISTS
    auth.guard_admin_session_credential_version_immutable();
DROP FUNCTION IF EXISTS auth.stamp_admin_session_credential_version();
DROP FUNCTION IF EXISTS auth.validate_admin_access_session(uuid, uuid);

RESET ROLE;
SET ROLE w2cpay_table_owner;

ALTER TABLE auth.auth_sessions
    DROP CONSTRAINT IF EXISTS ck_auth_sessions_credential_version,
    DROP COLUMN IF EXISTS credential_version;

-- Restore the exact v14 relation-level API capability. Every active carrier
-- was revoked above before this older, broader read boundary is reinstated.
GRANT SELECT ON TABLE
    auth.auth_sessions,
    auth.auth_refresh_tokens,
    auth.auth_security_events
TO w2cpay_api;

REVOKE CREATE ON SCHEMA auth FROM w2cpay_state_owner;

RESET ROLE;

COMMIT;
