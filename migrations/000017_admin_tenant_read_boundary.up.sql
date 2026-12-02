-- Administrator Tenant metadata read boundary.
--
-- The API process may read Merchant/Store metadata, but it must not mutate
-- Tenant configuration with arbitrary SQL or enumerate recoverable API Secret
-- material. Future writes must arrive through separately reviewed,
-- Step-up-bound SECURITY DEFINER functions.

BEGIN;

SET ROLE w2cpay_table_owner;

-- Fail closed before replacing the original, weaker API Key checks. No row is
-- rewritten or silently normalized by this migration.
DO $preflight_api_key_security$
BEGIN
    IF EXISTS (
        SELECT 1
        FROM merchant.api_keys AS api_key
        WHERE octet_length(api_key.secret_ciphertext) < 16
           OR octet_length(api_key.secret_nonce) <> 12
           OR api_key.secret_nonce = decode(repeat('00', 12), 'hex')
           OR octet_length(api_key.secret_hash) <> 32
           OR api_key.secret_hash = decode(repeat('00', 32), 'hex')
    ) THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            CONSTRAINT = 'ck_api_keys_secret_material',
            MESSAGE = 'existing API Key secret material is unsafe';
    END IF;

    IF EXISTS (
        SELECT 1
        FROM merchant.api_keys AS api_key
        WHERE api_key.secret_fingerprint !~ '^[0-9a-f]{16}$'
    ) THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            CONSTRAINT = 'ck_api_keys_secret_fingerprint',
            MESSAGE = 'existing API Key fingerprint is not canonical';
    END IF;

    IF EXISTS (
        SELECT 1
        FROM merchant.api_keys AS api_key
        WHERE array_position(api_key.permissions, NULL) IS NOT NULL
           OR COALESCE(array_ndims(api_key.permissions), 1) <> 1
    ) THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            CONSTRAINT = 'ck_api_keys_permissions',
            MESSAGE = 'existing API Key permission array is unsafe';
    END IF;

    IF EXISTS (
        SELECT 1
        FROM merchant.api_keys AS api_key
        WHERE array_position(api_key.allowed_ips, NULL) IS NOT NULL
           OR COALESCE(array_ndims(api_key.allowed_ips), 1) <> 1
    ) THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            CONSTRAINT = 'ck_api_keys_allowed_ips',
            MESSAGE = 'existing API Key IP array is unsafe';
    END IF;

    IF EXISTS (
        SELECT 1
        FROM merchant.api_keys AS api_key
        WHERE (
                api_key.expires_at IS NOT NULL
                AND api_key.expires_at <= api_key.created_at
            )
           OR (
                api_key.last_used_at IS NOT NULL
                AND api_key.last_used_at < api_key.created_at
            )
           OR (
                api_key.revoked_at IS NOT NULL
                AND api_key.revoked_at < api_key.created_at
            )
           OR (
                api_key.status = 'REVOKED'
                AND api_key.revoked_at IS NULL
            )
           OR (
                api_key.status <> 'REVOKED'
                AND api_key.revoked_at IS NOT NULL
            )
           OR (
                api_key.status = 'EXPIRED'
                AND api_key.expires_at IS NULL
            )
    ) THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            CONSTRAINT = 'ck_api_keys_lifecycle',
            MESSAGE = 'existing API Key lifecycle is inconsistent';
    END IF;
END
$preflight_api_key_security$;

ALTER TABLE merchant.api_keys
    DROP CONSTRAINT ck_api_keys_secret_material,
    ADD CONSTRAINT ck_api_keys_secret_material CHECK (
        octet_length(secret_ciphertext) >= 16
        AND octet_length(secret_nonce) = 12
        AND secret_nonce <> decode(repeat('00', 12), 'hex')
        AND octet_length(secret_hash) = 32
        AND secret_hash <> decode(repeat('00', 32), 'hex')
    ),
    ADD CONSTRAINT ck_api_keys_secret_fingerprint CHECK (
        secret_fingerprint ~ '^[0-9a-f]{16}$'
    ),
    ADD CONSTRAINT ck_api_keys_permissions CHECK (
        array_position(permissions, NULL) IS NULL
        AND COALESCE(array_ndims(permissions), 1) = 1
    ),
    ADD CONSTRAINT ck_api_keys_allowed_ips CHECK (
        array_position(allowed_ips, NULL) IS NULL
        AND COALESCE(array_ndims(allowed_ips), 1) = 1
    ),
    ADD CONSTRAINT ck_api_keys_lifecycle CHECK (
        (expires_at IS NULL OR expires_at > created_at)
        AND (last_used_at IS NULL OR last_used_at >= created_at)
        AND (revoked_at IS NULL OR revoked_at >= created_at)
        AND (
            (status = 'REVOKED' AND revoked_at IS NOT NULL)
            OR (status <> 'REVOKED' AND revoked_at IS NULL)
        )
        AND (status <> 'EXPIRED' OR expires_at IS NOT NULL)
    );

-- Relation-level grants are not enough to normalize a database that may have
-- accumulated column-level grants. Remove both forms before granting the exact
-- metadata projection required by internal/tenant.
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

        IF v_columns IS NULL THEN
            RAISE EXCEPTION USING
                ERRCODE = '42704',
                MESSAGE = 'Tenant ACL relation has no columns';
        END IF;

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
