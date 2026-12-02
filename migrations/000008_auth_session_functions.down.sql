-- Restore the direct authentication table write grants from migration 000004.

BEGIN;

SET ROLE w2cpay_table_owner;

GRANT CREATE ON SCHEMA auth TO w2cpay_state_owner;

RESET ROLE;
SET ROLE w2cpay_state_owner;

DROP FUNCTION auth.revoke_auth_session(
    uuid, uuid, uuid, text, inet, bytea
);
DROP FUNCTION auth.rotate_auth_refresh_token(
    uuid, uuid, bytea, uuid, bytea, timestamptz, inet, bytea
);
DROP FUNCTION auth.create_auth_session(
    uuid, uuid, uuid, uuid, bytea, inet, bytea, bytea,
    timestamptz, timestamptz, timestamptz
);

RESET ROLE;
SET ROLE w2cpay_table_owner;

REVOKE SELECT, INSERT, UPDATE ON
    auth.auth_sessions,
    auth.auth_refresh_tokens
FROM w2cpay_state_owner;
REVOKE INSERT ON auth.auth_security_events FROM w2cpay_state_owner;
REVOKE UPDATE (updated_at) ON auth.users FROM w2cpay_state_owner;

GRANT SELECT, INSERT, UPDATE ON
    auth.auth_sessions,
    auth.auth_refresh_tokens,
    auth.auth_security_events
TO w2cpay_api;

REVOKE CREATE ON SCHEMA auth FROM w2cpay_state_owner;

RESET ROLE;

COMMIT;
