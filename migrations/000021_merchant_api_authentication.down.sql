-- Security-monotonic downgrade for Merchant HMAC authentication.
--
-- Quiesce Merchant API traffic before applying. The v21 executable
-- capabilities are removed, while hardened Nonce constraints, replay evidence
-- and the denial of direct API Nonce DML remain in place.

BEGIN;

SET ROLE w2cpay_state_owner;

REVOKE ALL PRIVILEGES ON FUNCTION
    merchant.load_api_hmac_credential(varchar, inet, bigint)
FROM PUBLIC, w2cpay_state_owner, w2cpay_api, w2cpay_auth,
     w2cpay_bootstrap, w2cpay_watcher, w2cpay_worker,
     w2cpay_readonly, w2cpay_backup
CASCADE;

REVOKE ALL PRIVILEGES ON FUNCTION
    auth.consume_api_hmac_nonce(
        uuid, uuid, uuid, bigint, bigint, bigint,
        varchar, inet, bigint, varchar, bytea
    )
FROM PUBLIC, w2cpay_state_owner, w2cpay_api, w2cpay_auth,
     w2cpay_bootstrap, w2cpay_watcher, w2cpay_worker,
     w2cpay_readonly, w2cpay_backup
CASCADE;

REVOKE ALL PRIVILEGES ON FUNCTION
    auth.purge_expired_api_nonces(integer)
FROM PUBLIC, w2cpay_state_owner, w2cpay_api, w2cpay_auth,
     w2cpay_bootstrap, w2cpay_watcher, w2cpay_worker,
     w2cpay_readonly, w2cpay_backup
CASCADE;

DROP FUNCTION merchant.load_api_hmac_credential(varchar, inet, bigint);
DROP FUNCTION auth.consume_api_hmac_nonce(
    uuid, uuid, uuid, bigint, bigint, bigint,
    varchar, inet, bigint, varchar, bytea
);
DROP FUNCTION auth.purge_expired_api_nonces(integer);

RESET ROLE;
SET ROLE w2cpay_table_owner;

REVOKE SELECT (
    secret_envelope_version,
    secret_ciphertext,
    secret_nonce
) ON TABLE merchant.api_keys FROM w2cpay_state_owner;

REVOKE SELECT (
    store_id,
    cidr,
    action
) ON TABLE merchant.store_ip_rules FROM w2cpay_state_owner;

REVOKE SELECT (
    id,
    api_key_id,
    nonce_hash,
    created_at,
    expires_at
) ON TABLE auth.api_nonces FROM w2cpay_state_owner;

REVOKE INSERT (
    id,
    api_key_id,
    nonce_hash,
    request_timestamp,
    expires_at,
    created_at
) ON TABLE auth.api_nonces FROM w2cpay_state_owner;

REVOKE DELETE ON TABLE auth.api_nonces FROM w2cpay_state_owner;
REVOKE UPDATE (created_at)
ON TABLE auth.api_nonces FROM w2cpay_state_owner;
REVOKE USAGE ON SCHEMA auth FROM w2cpay_worker;
REVOKE CREATE ON SCHEMA merchant, auth FROM w2cpay_state_owner;

-- Never restore the original v4 direct DML. Remove both relation and any stale
-- column ACLs so a downgrade fails closed instead of weakening replay safety.
REVOKE SELECT, INSERT, UPDATE, DELETE ON TABLE auth.api_nonces
FROM w2cpay_api;

DO $reassert_api_nonce_column_denials$
DECLARE
    v_columns text;
BEGIN
    SELECT string_agg(
        pg_catalog.quote_ident(attribute.attname),
        ', ' ORDER BY attribute.attnum
    )
    INTO v_columns
    FROM pg_catalog.pg_attribute AS attribute
    WHERE attribute.attrelid = 'auth.api_nonces'::regclass
      AND attribute.attnum > 0
      AND NOT attribute.attisdropped;

    EXECUTE pg_catalog.format(
        'REVOKE SELECT (%1$s), INSERT (%1$s), UPDATE (%1$s) ' ||
        'ON TABLE auth.api_nonces FROM w2cpay_api',
        v_columns
    );
END
$reassert_api_nonce_column_denials$;

-- Retain the v20 API Key metadata read boundary and explicitly deny every
-- recoverable Secret field.
REVOKE SELECT (
    issuance_id,
    secret_envelope_version,
    secret_ciphertext,
    secret_nonce,
    secret_key_version,
    secret_hash
) ON TABLE merchant.api_keys FROM w2cpay_api;

GRANT SELECT (
    id, merchant_id, store_id, key_id, secret_fingerprint,
    permissions, allowed_ips, status, expires_at, last_used_at,
    revoked_at, version, created_at, updated_at
) ON TABLE merchant.api_keys TO w2cpay_api;

RESET ROLE;

COMMIT;
