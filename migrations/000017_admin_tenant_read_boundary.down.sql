-- Security-monotonic compatibility downgrade.
--
-- The v16 schema originally granted broad Tenant DML and API Key table reads.
-- Those unsafe capabilities are deliberately NOT restored. The metadata-only
-- read remains available so the current Admin Tenant reader keeps working.

BEGIN;

SET ROLE w2cpay_table_owner;

ALTER TABLE merchant.api_keys
    DROP CONSTRAINT IF EXISTS ck_api_keys_lifecycle,
    DROP CONSTRAINT IF EXISTS ck_api_keys_allowed_ips,
    DROP CONSTRAINT IF EXISTS ck_api_keys_permissions,
    DROP CONSTRAINT IF EXISTS ck_api_keys_secret_fingerprint,
    DROP CONSTRAINT IF EXISTS ck_api_keys_secret_material,
    ADD CONSTRAINT ck_api_keys_secret_material CHECK (
        octet_length(secret_ciphertext) >= 16
        AND octet_length(secret_nonce) >= 12
        AND octet_length(secret_hash) >= 32
    );

-- Reassert the narrow ACL instead of reintroducing the unsafe v16 grants.
REVOKE INSERT, UPDATE, DELETE ON TABLE
    merchant.merchants,
    merchant.stores,
    merchant.store_allowed_origins,
    merchant.store_ip_rules,
    merchant.api_keys
FROM w2cpay_api;

REVOKE SELECT ON TABLE merchant.api_keys FROM w2cpay_api;
REVOKE INSERT ON TABLE audit.audit_logs FROM w2cpay_api;

DO $normalize_admin_tenant_column_acls$
DECLARE
    v_relation regclass;
    v_columns text;
BEGIN
    FOREACH v_relation IN ARRAY ARRAY[
        'merchant.merchants'::regclass,
        'merchant.stores'::regclass,
        'merchant.store_allowed_origins'::regclass,
        'merchant.store_ip_rules'::regclass,
        'merchant.api_keys'::regclass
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

        EXECUTE pg_catalog.format(
            'REVOKE INSERT (%1$s), UPDATE (%1$s) ON TABLE %2$s FROM w2cpay_api',
            v_columns,
            v_relation
        );
    END LOOP;

    SELECT string_agg(
        pg_catalog.quote_ident(attribute.attname),
        ', ' ORDER BY attribute.attnum
    )
    INTO v_columns
    FROM pg_catalog.pg_attribute AS attribute
    WHERE attribute.attrelid = 'merchant.api_keys'::regclass
      AND attribute.attnum > 0
      AND NOT attribute.attisdropped;

    EXECUTE pg_catalog.format(
        'REVOKE SELECT (%s) ON TABLE merchant.api_keys FROM w2cpay_api',
        v_columns
    );

    SELECT string_agg(
        pg_catalog.quote_ident(attribute.attname),
        ', ' ORDER BY attribute.attnum
    )
    INTO v_columns
    FROM pg_catalog.pg_attribute AS attribute
    WHERE attribute.attrelid = 'audit.audit_logs'::regclass
      AND attribute.attnum > 0
      AND NOT attribute.attisdropped;

    EXECUTE pg_catalog.format(
        'REVOKE INSERT (%s) ON TABLE audit.audit_logs FROM w2cpay_api',
        v_columns
    );
END
$normalize_admin_tenant_column_acls$;

GRANT SELECT (
    id,
    key_id,
    merchant_id,
    store_id,
    secret_fingerprint,
    permissions,
    allowed_ips,
    status,
    expires_at,
    last_used_at,
    revoked_at,
    created_at
) ON TABLE merchant.api_keys TO w2cpay_api;

RESET ROLE;

COMMIT;
