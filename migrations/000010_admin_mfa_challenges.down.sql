-- Restore the authentication-table grants that existed after migration
-- 000009 and remove the administrator LOGIN TOTP challenge functions.

BEGIN;

SET ROLE w2cpay_table_owner;

GRANT CREATE ON SCHEMA auth TO w2cpay_state_owner;

RESET ROLE;
SET ROLE w2cpay_state_owner;

DROP FUNCTION auth.create_admin_auth_session(
    uuid, bigint, uuid, uuid, uuid, uuid, bytea, inet, bytea, bytea,
    timestamptz, timestamptz, timestamptz
);
DROP FUNCTION auth.consume_admin_login_mfa_challenge(
    uuid, bigint, inet
);
DROP FUNCTION auth.record_admin_login_mfa_failure(
    uuid, inet
);
DROP FUNCTION auth.load_admin_login_mfa_challenge(
    uuid, inet
);
DROP FUNCTION auth.create_admin_login_mfa_challenge(
    uuid, bigint, inet, integer, integer
);

GRANT EXECUTE ON FUNCTION auth.create_auth_session(
    uuid, uuid, uuid, uuid, bytea, inet, bytea, bytea,
    timestamptz, timestamptz, timestamptz
) TO w2cpay_api;
GRANT EXECUTE ON FUNCTION auth.record_admin_login_success(
    uuid, bigint, inet
) TO w2cpay_api;

RESET ROLE;
SET ROLE w2cpay_table_owner;

REVOKE SELECT ON auth.user_mfa_methods FROM w2cpay_state_owner;
REVOKE UPDATE (updated_at)
    ON auth.user_mfa_methods FROM w2cpay_state_owner;
REVOKE SELECT, INSERT ON auth.mfa_challenges FROM w2cpay_state_owner;
REVOKE UPDATE (status, attempt_count, consumed_at, session_id)
    ON auth.mfa_challenges FROM w2cpay_state_owner;
REVOKE INSERT ON auth.mfa_used_timesteps FROM w2cpay_state_owner;

GRANT SELECT, INSERT, UPDATE
    ON auth.user_mfa_methods, auth.mfa_challenges TO w2cpay_api;
GRANT SELECT, INSERT ON auth.mfa_used_timesteps TO w2cpay_api;

DROP INDEX auth.uq_user_mfa_secret_key_nonce;
DROP INDEX auth.ix_mfa_challenges_login_lookup;

ALTER TABLE auth.user_mfa_methods
    DROP CONSTRAINT ck_user_mfa_methods_secret_ciphertext_length,
    DROP CONSTRAINT ck_user_mfa_methods_secret_nonce_length;

ALTER TABLE auth.mfa_challenges
    DROP CONSTRAINT ck_mfa_challenges_credential_version,
    DROP CONSTRAINT ck_mfa_challenges_created_ip_host,
    DROP COLUMN created_ip,
    DROP COLUMN credential_version,
    DROP COLUMN mfa_method_id;

REVOKE CREATE ON SCHEMA auth FROM w2cpay_state_owner;

RESET ROLE;

COMMIT;
