-- Remove the narrow administrator-login functions and their additional
-- state-owner column grants. Migration 000008's updated_at grant is retained.

BEGIN;

SET ROLE w2cpay_table_owner;

GRANT CREATE ON SCHEMA auth TO w2cpay_state_owner;

RESET ROLE;
SET ROLE w2cpay_state_owner;

DROP FUNCTION auth.record_admin_login_success(uuid, bigint, inet);
DROP FUNCTION auth.record_admin_login_failure(text, inet);
DROP FUNCTION auth.lookup_admin_login_credential(text);

RESET ROLE;
SET ROLE w2cpay_table_owner;

REVOKE UPDATE (
    failed_login_count,
    locked_until,
    last_login_ip,
    last_login_at
) ON auth.users FROM w2cpay_state_owner;

ALTER TABLE auth.users
    DROP CONSTRAINT ck_users_credential_version,
    DROP COLUMN credential_version;

REVOKE CREATE ON SCHEMA auth FROM w2cpay_state_owner;

RESET ROLE;

COMMIT;
