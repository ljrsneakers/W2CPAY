\set ON_ERROR_STOP on

-- Administrator Tenant metadata read-boundary tests.
-- Run against an isolated database migrated through 000017.

BEGIN;

DO $catalog_security$
DECLARE
    v_relation regclass;
    v_role name;
    v_constraint record;
    v_definition text;
BEGIN
    FOREACH v_relation IN ARRAY ARRAY[
        'merchant.merchants'::regclass,
        'merchant.stores'::regclass,
        'merchant.store_allowed_origins'::regclass,
        'merchant.store_ip_rules'::regclass,
        'merchant.api_keys'::regclass
    ]
    LOOP
        IF has_table_privilege(
            'w2cpay_api',
            v_relation,
            'INSERT'
        ) OR has_table_privilege(
            'w2cpay_api',
            v_relation,
            'UPDATE'
        ) OR has_table_privilege(
            'w2cpay_api',
            v_relation,
            'DELETE'
        ) OR has_any_column_privilege(
            'w2cpay_api',
            v_relation,
            'INSERT'
        ) OR has_any_column_privilege(
            'w2cpay_api',
            v_relation,
            'UPDATE'
        ) THEN
            RAISE EXCEPTION
                'API retains direct Tenant DML on %',
                v_relation;
        END IF;
    END LOOP;

    IF has_table_privilege(
        'w2cpay_api',
        'merchant.api_keys',
        'SELECT'
    ) THEN
        RAISE EXCEPTION 'API retains relation-wide API Key SELECT';
    END IF;

    FOREACH v_role IN ARRAY ARRAY[
        'w2cpay_api'::name,
        'w2cpay_readonly'::name
    ]
    LOOP
        IF NOT has_column_privilege(
            v_role,
            'merchant.api_keys',
            'key_id',
            'SELECT'
        ) OR NOT has_column_privilege(
            v_role,
            'merchant.api_keys',
            'secret_fingerprint',
            'SELECT'
        ) OR NOT has_column_privilege(
            v_role,
            'merchant.api_keys',
            'permissions',
            'SELECT'
        ) OR NOT has_column_privilege(
            v_role,
            'merchant.api_keys',
            'allowed_ips',
            'SELECT'
        ) THEN
            RAISE EXCEPTION '% lost API Key metadata read', v_role;
        END IF;

        IF has_column_privilege(
            v_role,
            'merchant.api_keys',
            'secret_ciphertext',
            'SELECT'
        ) OR has_column_privilege(
            v_role,
            'merchant.api_keys',
            'secret_nonce',
            'SELECT'
        ) OR has_column_privilege(
            v_role,
            'merchant.api_keys',
            'secret_key_version',
            'SELECT'
        ) OR has_column_privilege(
            v_role,
            'merchant.api_keys',
            'secret_hash',
            'SELECT'
        ) THEN
            RAISE EXCEPTION '% can enumerate API Key Secret material', v_role;
        END IF;
    END LOOP;

    IF NOT has_table_privilege(
        'w2cpay_backup',
        'merchant.api_keys',
        'SELECT'
    ) THEN
        RAISE EXCEPTION 'backup lost its expected API Key evidence read';
    END IF;

    IF has_table_privilege(
        'w2cpay_api',
        'audit.audit_logs',
        'INSERT'
    ) OR has_any_column_privilege(
        'w2cpay_api',
        'audit.audit_logs',
        'INSERT'
    ) THEN
        RAISE EXCEPTION 'API retains direct Audit INSERT';
    END IF;

    FOREACH v_role IN ARRAY ARRAY[
        'w2cpay_auth'::name,
        'w2cpay_bootstrap'::name,
        'w2cpay_watcher'::name,
        'w2cpay_worker'::name,
        'w2cpay_readonly'::name
    ]
    LOOP
        IF has_column_privilege(
            v_role,
            'merchant.api_keys',
            'secret_ciphertext',
            'SELECT'
        ) OR has_column_privilege(
            v_role,
            'merchant.api_keys',
            'secret_nonce',
            'SELECT'
        ) OR has_column_privilege(
            v_role,
            'merchant.api_keys',
            'secret_key_version',
            'SELECT'
        ) OR has_column_privilege(
            v_role,
            'merchant.api_keys',
            'secret_hash',
            'SELECT'
        ) THEN
            RAISE EXCEPTION '% unexpectedly received API Secret read', v_role;
        END IF;
    END LOOP;

    IF EXISTS (
        SELECT 1
        FROM pg_catalog.pg_class AS relation
        CROSS JOIN LATERAL pg_catalog.aclexplode(
            COALESCE(
                relation.relacl,
                pg_catalog.acldefault('r', relation.relowner)
            )
        ) AS privilege
        WHERE relation.oid IN (
            'merchant.merchants'::regclass,
            'merchant.stores'::regclass,
            'merchant.store_allowed_origins'::regclass,
            'merchant.store_ip_rules'::regclass,
            'merchant.api_keys'::regclass,
            'audit.audit_logs'::regclass
        )
          AND privilege.grantee = 0
          AND privilege.privilege_type IN (
              'SELECT', 'INSERT', 'UPDATE', 'DELETE',
              'TRUNCATE', 'REFERENCES', 'TRIGGER'
          )
    ) OR EXISTS (
        SELECT 1
        FROM pg_catalog.pg_attribute AS attribute
        CROSS JOIN LATERAL pg_catalog.aclexplode(
            attribute.attacl
        ) AS privilege
        WHERE attribute.attrelid IN (
            'merchant.merchants'::regclass,
            'merchant.stores'::regclass,
            'merchant.store_allowed_origins'::regclass,
            'merchant.store_ip_rules'::regclass,
            'merchant.api_keys'::regclass,
            'audit.audit_logs'::regclass
        )
          AND attribute.attacl IS NOT NULL
          AND privilege.grantee = 0
    ) THEN
        RAISE EXCEPTION 'PUBLIC received a Tenant or Audit privilege';
    END IF;

    FOR v_constraint IN
        SELECT
            constraint_state.conname,
            constraint_state.convalidated,
            pg_catalog.pg_get_constraintdef(
                constraint_state.oid,
                true
            ) AS definition
        FROM pg_catalog.pg_constraint AS constraint_state
        WHERE constraint_state.conrelid = 'merchant.api_keys'::regclass
          AND constraint_state.conname IN (
              'ck_api_keys_secret_material',
              'ck_api_keys_secret_fingerprint',
              'ck_api_keys_permissions',
              'ck_api_keys_allowed_ips',
              'ck_api_keys_lifecycle'
          )
    LOOP
        IF NOT v_constraint.convalidated THEN
            RAISE EXCEPTION
                'API Key constraint % is not validated',
                v_constraint.conname;
        END IF;
    END LOOP;

    IF (
        SELECT count(*)
        FROM pg_catalog.pg_constraint AS constraint_state
        WHERE constraint_state.conrelid = 'merchant.api_keys'::regclass
          AND constraint_state.conname IN (
              'ck_api_keys_secret_material',
              'ck_api_keys_secret_fingerprint',
              'ck_api_keys_permissions',
              'ck_api_keys_allowed_ips',
              'ck_api_keys_lifecycle'
          )
          AND constraint_state.convalidated
    ) <> 5 THEN
        RAISE EXCEPTION 'validated API Key security constraints are incomplete';
    END IF;

    SELECT pg_catalog.pg_get_constraintdef(
        constraint_state.oid,
        true
    )
    INTO v_definition
    FROM pg_catalog.pg_constraint AS constraint_state
    WHERE constraint_state.conrelid =
          'auth.admin_step_up_grants'::regclass
      AND constraint_state.conname =
          'ck_admin_step_up_grants_registry';

    IF v_definition IS NULL
       OR position(
           'invoice.resolve_no_valid_payment' IN v_definition
       ) = 0
       OR position('INVOICE' IN v_definition) = 0 THEN
        RAISE EXCEPTION 'STEP_UP action registry changed in read-only migration';
    END IF;
END
$catalog_security$;

SET ROLE w2cpay_api;

-- The exact metadata projection used by internal/tenant remains readable.
SELECT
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
FROM merchant.api_keys
WHERE false;

DO $runtime_denials$
DECLARE
    denied boolean;
BEGIN
    denied := false;
    BEGIN
        PERFORM secret_ciphertext, secret_nonce, secret_hash
        FROM merchant.api_keys
        WHERE false;
    EXCEPTION
        WHEN insufficient_privilege THEN
            denied := true;
    END;
    IF NOT denied THEN
        RAISE EXCEPTION 'API Secret SELECT unexpectedly succeeded';
    END IF;

    denied := false;
    BEGIN
        INSERT INTO merchant.merchants (
            merchant_no,
            name,
            default_pricing_currency_id
        )
        VALUES (
            'm_forbidden_tenant_insert',
            'Forbidden',
            '00000000-0000-7000-8000-000000000001'::uuid
        );
    EXCEPTION
        WHEN insufficient_privilege THEN
            denied := true;
    END;
    IF NOT denied THEN
        RAISE EXCEPTION 'direct API Merchant INSERT unexpectedly succeeded';
    END IF;

    denied := false;
    BEGIN
        UPDATE merchant.stores
        SET name = name
        WHERE false;
    EXCEPTION
        WHEN insufficient_privilege THEN
            denied := true;
    END;
    IF NOT denied THEN
        RAISE EXCEPTION 'direct API Store UPDATE unexpectedly succeeded';
    END IF;

    denied := false;
    BEGIN
        DELETE FROM merchant.store_allowed_origins WHERE false;
    EXCEPTION
        WHEN insufficient_privilege THEN
            denied := true;
    END;
    IF NOT denied THEN
        RAISE EXCEPTION 'direct API Origin DELETE unexpectedly succeeded';
    END IF;

    denied := false;
    BEGIN
        INSERT INTO audit.audit_logs (
            action,
            resource_type
        )
        VALUES ('forbidden.audit', 'TENANT');
    EXCEPTION
        WHEN insufficient_privilege THEN
            denied := true;
    END;
    IF NOT denied THEN
        RAISE EXCEPTION 'direct API Audit INSERT unexpectedly succeeded';
    END IF;
END
$runtime_denials$;

RESET ROLE;
SET ROLE w2cpay_table_owner;

INSERT INTO pricing.currencies (
    id,
    code,
    kind,
    name,
    display_decimals,
    calculation_decimals
)
VALUES (
    '00000000-0000-7000-8000-000000001751'::uuid,
    'T15',
    'CRYPTO',
    'Tenant Boundary Test Currency',
    6,
    18
);

INSERT INTO merchant.merchants (
    id,
    merchant_no,
    name,
    default_pricing_currency_id
)
VALUES (
    '00000000-0000-7000-8000-000000001752'::uuid,
    'm_tenant_boundary_15',
    'Tenant Boundary Merchant',
    '00000000-0000-7000-8000-000000001751'::uuid
);

INSERT INTO merchant.stores (
    id,
    merchant_id,
    store_no,
    name,
    domain,
    default_pricing_currency_id
)
VALUES (
    '00000000-0000-7000-8000-000000001753'::uuid,
    '00000000-0000-7000-8000-000000001752'::uuid,
    's_tenant_boundary_15',
    'Tenant Boundary Store',
    'tenant-boundary-15.example.invalid',
    '00000000-0000-7000-8000-000000001751'::uuid
);

INSERT INTO merchant.api_keys (
    id,
    merchant_id,
    store_id,
    key_id,
    secret_ciphertext,
    secret_nonce,
    secret_key_version,
    secret_hash,
    secret_fingerprint,
    permissions,
    allowed_ips
)
VALUES (
    '00000000-0000-7000-8000-000000001754'::uuid,
    '00000000-0000-7000-8000-000000001752'::uuid,
    '00000000-0000-7000-8000-000000001753'::uuid,
    'key_tenant_boundary_15',
    decode(repeat('a1', 32), 'hex'),
    decode(repeat('b2', 12), 'hex'),
    1,
    decode(repeat('c3', 32), 'hex'),
    '0123456789abcdef',
    ARRAY['payment_intent.create'],
    ARRAY['203.0.113.0/24'::cidr]
);

DO $constraint_denials$
DECLARE
    rejected boolean;
    rejected_constraint text;
BEGIN
    rejected := false;
    BEGIN
        INSERT INTO merchant.api_keys (
            id, merchant_id, store_id, key_id,
            secret_ciphertext, secret_nonce, secret_key_version,
            secret_hash, secret_fingerprint
        )
        VALUES (
            '00000000-0000-7000-8000-000000001755'::uuid,
            '00000000-0000-7000-8000-000000001752'::uuid,
            '00000000-0000-7000-8000-000000001753'::uuid,
            'key_invalid_nonce_15',
            decode(repeat('a1', 32), 'hex'),
            decode(repeat('b2', 13), 'hex'),
            1,
            decode(repeat('c3', 32), 'hex'),
            '0123456789abcdef'
        );
    EXCEPTION
        WHEN check_violation THEN
            GET STACKED DIAGNOSTICS
                rejected_constraint = CONSTRAINT_NAME;
            rejected :=
                rejected_constraint = 'ck_api_keys_secret_material';
    END;
    IF NOT rejected THEN
        RAISE EXCEPTION 'noncanonical API Key nonce was accepted';
    END IF;

    rejected := false;
    BEGIN
        INSERT INTO merchant.api_keys (
            id, merchant_id, store_id, key_id,
            secret_ciphertext, secret_nonce, secret_key_version,
            secret_hash, secret_fingerprint
        )
        VALUES (
            '00000000-0000-7000-8000-000000001756'::uuid,
            '00000000-0000-7000-8000-000000001752'::uuid,
            '00000000-0000-7000-8000-000000001753'::uuid,
            'key_invalid_fingerprint_15',
            decode(repeat('a1', 32), 'hex'),
            decode(repeat('b2', 12), 'hex'),
            1,
            decode(repeat('c3', 32), 'hex'),
            'ABCDEF0123456789'
        );
    EXCEPTION
        WHEN check_violation THEN
            GET STACKED DIAGNOSTICS
                rejected_constraint = CONSTRAINT_NAME;
            rejected :=
                rejected_constraint = 'ck_api_keys_secret_fingerprint';
    END;
    IF NOT rejected THEN
        RAISE EXCEPTION 'noncanonical API Key fingerprint was accepted';
    END IF;

    rejected := false;
    BEGIN
        INSERT INTO merchant.api_keys (
            id, merchant_id, store_id, key_id,
            secret_ciphertext, secret_nonce, secret_key_version,
            secret_hash, secret_fingerprint, permissions
        )
        VALUES (
            '00000000-0000-7000-8000-000000001757'::uuid,
            '00000000-0000-7000-8000-000000001752'::uuid,
            '00000000-0000-7000-8000-000000001753'::uuid,
            'key_invalid_permission_15',
            decode(repeat('a1', 32), 'hex'),
            decode(repeat('b2', 12), 'hex'),
            1,
            decode(repeat('c3', 32), 'hex'),
            '0123456789abcdef',
            ARRAY['payment_intent.create', NULL]::text[]
        );
    EXCEPTION
        WHEN check_violation THEN
            GET STACKED DIAGNOSTICS
                rejected_constraint = CONSTRAINT_NAME;
            rejected =
                rejected_constraint = 'ck_api_keys_permissions';
    END;
    IF NOT rejected THEN
        RAISE EXCEPTION 'NULL API Key permission was accepted';
    END IF;

    rejected := false;
    BEGIN
        INSERT INTO merchant.api_keys (
            id, merchant_id, store_id, key_id,
            secret_ciphertext, secret_nonce, secret_key_version,
            secret_hash, secret_fingerprint, status
        )
        VALUES (
            '00000000-0000-7000-8000-000000001758'::uuid,
            '00000000-0000-7000-8000-000000001752'::uuid,
            '00000000-0000-7000-8000-000000001753'::uuid,
            'key_invalid_lifecycle_15',
            decode(repeat('a1', 32), 'hex'),
            decode(repeat('b2', 12), 'hex'),
            1,
            decode(repeat('c3', 32), 'hex'),
            '0123456789abcdef',
            'REVOKED'
        );
    EXCEPTION
        WHEN check_violation THEN
            GET STACKED DIAGNOSTICS
                rejected_constraint = CONSTRAINT_NAME;
            rejected =
                rejected_constraint = 'ck_api_keys_lifecycle';
    END;
    IF NOT rejected THEN
        RAISE EXCEPTION 'inconsistent API Key lifecycle was accepted';
    END IF;
END
$constraint_denials$;

RESET ROLE;

ROLLBACK;
