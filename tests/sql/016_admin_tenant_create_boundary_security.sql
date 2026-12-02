\set ON_ERROR_STOP on

-- Administrator Tenant create-boundary tests.
-- Run against an isolated PostgreSQL 16 database migrated through 000018.

BEGIN;

DO $catalog_boundary$
DECLARE
    v_function regprocedure;
    v_role name;
    v_owner name;
    v_config text[];
    v_source text;
BEGIN
    IF (
        SELECT count(*)
        FROM auth.admin_step_up_actions AS action
        WHERE (
                action.action_code = 'merchant.create'
                AND action.resource_type = 'MERCHANT_COLLECTION'
                AND action.permission_code = 'merchant.write'
                AND action.scope_policy = 'PLATFORM_ONLY'
                AND action.http_method = 'POST'
                AND action.route_template = '/api/admin/v1/merchants'
                AND action.collection_resource_id =
                    'bb05e80a-6b7e-4bda-967e-176c350c3046'::uuid
                AND action.status = 'ACTIVE'
              )
           OR (
                action.action_code = 'store.create'
                AND action.resource_type = 'MERCHANT'
                AND action.permission_code = 'store.write'
                AND action.scope_policy =
                    'PLATFORM_OR_RESOURCE_MERCHANT'
                AND action.http_method = 'POST'
                AND action.route_template =
                    '/api/admin/v1/merchants/{merchant_no}/stores'
                AND action.collection_resource_id IS NULL
                AND action.status = 'ACTIVE'
              )
    ) <> 2 THEN
        RAISE EXCEPTION 'Tenant create STEP_UP registry is incomplete';
    END IF;
    IF (
        SELECT count(*)
        FROM pg_catalog.pg_attribute AS attribute
        WHERE attribute.attrelid =
              'auth.admin_step_up_actions'::regclass
          AND attribute.attnum > 0
          AND NOT attribute.attisdropped
    ) <> 10 OR (
        SELECT count(*)
        FROM pg_catalog.pg_constraint AS constraint_row
        WHERE constraint_row.conrelid =
              'auth.admin_step_up_actions'::regclass
          AND constraint_row.convalidated
          AND constraint_row.conname IN (
              'admin_step_up_actions_pkey',
              'admin_step_up_actions_permission_code_fkey',
              'ck_admin_step_up_actions_scope',
              'ck_admin_step_up_actions_method',
              'ck_admin_step_up_actions_route',
              'ck_admin_step_up_actions_status',
              'ck_admin_step_up_actions_collection'
          )
    ) <> 7 THEN
        RAISE EXCEPTION 'STEP_UP action registry shape drifted';
    END IF;

    IF NOT EXISTS (
        SELECT 1
        FROM pg_catalog.pg_constraint AS constraint_row
        WHERE constraint_row.conrelid =
              'auth.admin_step_up_grants'::regclass
          AND constraint_row.conname =
              'fk_admin_step_up_grants_action_registry'
          AND constraint_row.contype = 'f'
          AND constraint_row.convalidated
    ) THEN
        RAISE EXCEPTION 'STEP_UP grant registry FK is absent';
    END IF;

    IF NOT EXISTS (
        SELECT 1
        FROM pg_catalog.pg_constraint AS constraint_row
        WHERE constraint_row.conrelid = 'audit.audit_logs'::regclass
          AND constraint_row.conname =
              'fk_audit_logs_admin_step_up_grant'
          AND constraint_row.contype = 'f'
          AND constraint_row.convalidated
    ) THEN
        RAISE EXCEPTION 'Audit does not bind the exact STEP_UP grant';
    END IF;

    IF EXISTS (
        SELECT 1
        FROM pg_catalog.pg_attribute AS attribute
        WHERE attribute.attrelid =
              'infra.admin_command_idempotency'::regclass
          AND NOT attribute.attisdropped
          AND attribute.attname ~ '(raw|plain).*key|key.*(raw|plain)'
    ) THEN
        RAISE EXCEPTION 'idempotency relation exposes a raw key column';
    END IF;

    IF NOT EXISTS (
        SELECT 1
        FROM pg_catalog.pg_constraint AS constraint_row
        WHERE constraint_row.conrelid =
              'infra.admin_command_idempotency'::regclass
          AND constraint_row.conname = 'uq_admin_command_idempotency'
          AND constraint_row.contype = 'u'
    ) THEN
        RAISE EXCEPTION 'idempotency concurrency unique key is absent';
    END IF;
    IF NOT EXISTS (
        SELECT 1
        FROM pg_catalog.pg_constraint AS constraint_row
        WHERE constraint_row.conrelid =
              'infra.admin_command_idempotency'::regclass
          AND constraint_row.conname =
              'admin_command_idempotency_admin_step_up_grant_id_fkey'
          AND constraint_row.contype = 'f'
          AND constraint_row.convalidated
    ) THEN
        RAISE EXCEPTION 'idempotency receipt is not grant-bound';
    END IF;
    IF (
        SELECT count(*)
        FROM pg_catalog.pg_attribute AS attribute
        WHERE attribute.attrelid =
              'infra.admin_command_idempotency'::regclass
          AND attribute.attnum > 0
          AND NOT attribute.attisdropped
    ) <> 15 OR (
        SELECT count(*)
        FROM pg_catalog.pg_constraint AS constraint_row
        WHERE constraint_row.conrelid =
              'infra.admin_command_idempotency'::regclass
          AND constraint_row.convalidated
          AND constraint_row.conname IN (
              'admin_command_idempotency_pkey',
              'admin_command_idempotency_actor_user_id_fkey',
              'admin_command_idempotency_admin_step_up_grant_id_fkey',
              'uq_admin_command_idempotency',
              'ck_admin_command_idempotency_scope',
              'ck_admin_command_idempotency_route',
              'ck_admin_command_idempotency_hashes',
              'ck_admin_command_idempotency_resource',
              'ck_admin_command_idempotency_state',
              'ck_admin_command_idempotency_completion',
              'ck_admin_command_idempotency_expiry'
          )
    ) <> 11 OR NOT EXISTS (
        SELECT 1
        FROM pg_catalog.pg_indexes AS index_row
        WHERE index_row.schemaname = 'infra'
          AND index_row.tablename = 'admin_command_idempotency'
          AND index_row.indexname =
              'ix_admin_command_idempotency_expiry'
          AND index_row.indexdef =
              'CREATE INDEX ix_admin_command_idempotency_expiry ON infra.admin_command_idempotency USING btree (expires_at)'
    ) THEN
        RAISE EXCEPTION 'administrator idempotency evidence shape drifted';
    END IF;

    FOREACH v_function IN ARRAY ARRAY[
        'merchant.create_admin_merchant(uuid,uuid,bytea,bytea,bytea,bytea,character varying,character varying,character varying,integer,text,inet,character varying,character varying)'::regprocedure,
        'merchant.create_admin_store(uuid,uuid,bytea,bytea,bytea,bytea,character varying,character varying,character varying,character varying,character varying,integer,integer,integer,text,inet,character varying,character varying)'::regprocedure
    ]
    LOOP
        SELECT
            owner.rolname,
            procedure.proconfig,
            procedure.prosrc
        INTO v_owner, v_config, v_source
        FROM pg_catalog.pg_proc AS procedure
        JOIN pg_catalog.pg_roles AS owner
          ON owner.oid = procedure.proowner
        WHERE procedure.oid = v_function
          AND procedure.prosecdef;

        IF NOT FOUND OR v_owner <> 'w2cpay_state_owner' THEN
            RAISE EXCEPTION
                '% is not state-owner SECURITY DEFINER', v_function;
        END IF;
        IF NOT v_config @> ARRAY['row_security=on']
           OR NOT EXISTS (
               SELECT 1 FROM unnest(v_config) AS setting
               WHERE setting LIKE 'search_path=%pg_catalog%'
                 AND setting LIKE '%pg_temp%'
           ) THEN
            RAISE EXCEPTION '% lacks fixed security settings', v_function;
        END IF;
        IF position('consume_admin_step_up_grant' IN v_source) = 0
           OR position('authorize_admin_tenant_command' IN v_source) = 0
           OR position('admin_command_idempotency' IN v_source) = 0
           OR position('admin_step_up_grant_id' IN v_source) = 0
           OR position('pg_advisory_xact_lock' IN v_source) = 0
           OR position(
               'validate_admin_tenant_replay_grant' IN v_source
           ) = 0
           OR position('unique_violation' IN v_source) = 0 THEN
            RAISE EXCEPTION '% omits an atomic security control', v_function;
        END IF;

        IF NOT has_function_privilege(
            'w2cpay_api', v_function, 'EXECUTE'
        ) THEN
            RAISE EXCEPTION 'API cannot execute %', v_function;
        END IF;
        FOREACH v_role IN ARRAY ARRAY[
            'w2cpay_auth'::name,
            'w2cpay_bootstrap'::name,
            'w2cpay_watcher'::name,
            'w2cpay_worker'::name,
            'w2cpay_readonly'::name,
            'w2cpay_backup'::name
        ]
        LOOP
            IF has_function_privilege(v_role, v_function, 'EXECUTE') THEN
                RAISE EXCEPTION '% can execute %', v_role, v_function;
            END IF;
        END LOOP;
    END LOOP;

    FOREACH v_function IN ARRAY ARRAY[
        'auth.is_admin_step_up_action_active(character varying,character varying)'::regprocedure,
        'auth.build_admin_step_up_request_hash(character varying,character varying,uuid,bytea)'::regprocedure,
        'auth.authorize_admin_tenant_command(uuid,uuid,character varying,uuid,boolean)'::regprocedure,
        'auth.validate_admin_tenant_replay_grant(uuid,bytea,bytea,uuid,uuid,character varying,character varying,uuid,bytea,inet)'::regprocedure,
        'auth.consume_admin_step_up_grant(bytea,bytea,uuid,uuid,character varying,character varying,uuid,bytea,inet)'::regprocedure
    ]
    LOOP
        SELECT owner.rolname, procedure.proconfig
        INTO v_owner, v_config
        FROM pg_catalog.pg_proc AS procedure
        JOIN pg_catalog.pg_roles AS owner
          ON owner.oid = procedure.proowner
        WHERE procedure.oid = v_function
          AND procedure.prosecdef;
        IF NOT FOUND
           OR v_owner <> 'w2cpay_state_owner'
           OR NOT v_config @> ARRAY['row_security=on']
           OR NOT EXISTS (
               SELECT 1 FROM unnest(v_config) AS setting
               WHERE setting LIKE 'search_path=%pg_catalog%'
                 AND setting LIKE '%pg_temp%'
           ) THEN
            RAISE EXCEPTION
                'internal helper % has unsafe owner/config', v_function;
        END IF;

        FOREACH v_role IN ARRAY ARRAY[
            'w2cpay_api'::name,
            'w2cpay_auth'::name,
            'w2cpay_bootstrap'::name,
            'w2cpay_watcher'::name,
            'w2cpay_worker'::name,
            'w2cpay_readonly'::name,
            'w2cpay_backup'::name
        ]
        LOOP
            IF has_function_privilege(v_role, v_function, 'EXECUTE') THEN
                RAISE EXCEPTION
                    '% can bypass business boundary through %',
                    v_role, v_function;
            END IF;
        END LOOP;
    END LOOP;

    SELECT procedure.prosrc INTO v_source
    FROM pg_catalog.pg_proc AS procedure
    WHERE procedure.oid =
        'auth.authorize_admin_tenant_command(uuid,uuid,character varying,uuid,boolean)'::regprocedure;
    IF position(
        'FOR SHARE OF binding, role_row, role_permission, permission_row'
        IN v_source
    ) = 0 THEN
        RAISE EXCEPTION
            'live Tenant authorization does not lock all RBAC definition rows';
    END IF;

    IF NOT has_column_privilege(
        'w2cpay_state_owner', 'auth.roles', 'created_at', 'UPDATE'
    ) OR NOT has_column_privilege(
        'w2cpay_state_owner', 'auth.permissions', 'created_at', 'UPDATE'
    ) OR has_column_privilege(
        'w2cpay_state_owner', 'auth.roles', 'scope_type', 'UPDATE'
    ) OR has_column_privilege(
        'w2cpay_state_owner', 'auth.roles', 'code', 'UPDATE'
    ) OR has_column_privilege(
        'w2cpay_state_owner', 'auth.permissions', 'code', 'UPDATE'
    ) THEN
        RAISE EXCEPTION
            'RBAC definition row-lock capability is absent or over-broad';
    END IF;

    FOREACH v_function IN ARRAY ARRAY[
        'auth.create_admin_step_up_challenge(uuid,uuid,character varying,character varying,uuid,bytea,bytea,bytea,inet,integer,integer)'::regprocedure,
        'auth.load_admin_step_up_challenge(bytea,bytea,uuid,uuid,inet)'::regprocedure,
        'auth.complete_admin_step_up_challenge(bytea,bytea,uuid,uuid,inet,bigint,bytea,integer)'::regprocedure,
        'auth.consume_admin_step_up_grant(bytea,bytea,uuid,uuid,character varying,character varying,uuid,bytea,inet)'::regprocedure
    ]
    LOOP
        SELECT procedure.prosrc INTO v_source
        FROM pg_catalog.pg_proc AS procedure
        WHERE procedure.oid = v_function;
        IF position('is_admin_step_up_action_active' IN v_source) = 0
           OR position('invoice.resolve_no_valid_payment' IN v_source) > 0 THEN
            RAISE EXCEPTION '% still has a literal-only registry', v_function;
        END IF;
    END LOOP;

    FOREACH v_role IN ARRAY ARRAY[
        'w2cpay_api'::name,
        'w2cpay_auth'::name,
        'w2cpay_bootstrap'::name,
        'w2cpay_watcher'::name,
        'w2cpay_worker'::name,
        'w2cpay_readonly'::name
    ]
    LOOP
        IF has_table_privilege(
            v_role, 'infra.admin_command_idempotency', 'SELECT'
        ) OR has_table_privilege(
            v_role, 'infra.admin_command_idempotency', 'INSERT'
        ) OR has_table_privilege(
            v_role, 'infra.admin_command_idempotency', 'UPDATE'
        ) OR has_table_privilege(
            v_role, 'auth.admin_step_up_actions', 'SELECT'
        ) THEN
            RAISE EXCEPTION '% can access internal command state', v_role;
        END IF;
    END LOOP;
END
$catalog_boundary$;

-- Migration 000017 remains authoritative.
DO $direct_dml_denials$
DECLARE
    v_relation regclass;
BEGIN
    FOREACH v_relation IN ARRAY ARRAY[
        'merchant.merchants'::regclass,
        'merchant.stores'::regclass,
        'merchant.store_allowed_origins'::regclass,
        'merchant.store_ip_rules'::regclass,
        'merchant.api_keys'::regclass
    ]
    LOOP
        IF has_table_privilege('w2cpay_api', v_relation, 'INSERT')
           OR has_table_privilege('w2cpay_api', v_relation, 'UPDATE')
           OR has_table_privilege('w2cpay_api', v_relation, 'DELETE')
           OR has_any_column_privilege(
               'w2cpay_api', v_relation, 'INSERT'
           )
           OR has_any_column_privilege(
               'w2cpay_api', v_relation, 'UPDATE'
           ) THEN
            RAISE EXCEPTION 'API regained direct DML on %', v_relation;
        END IF;
    END LOOP;
    IF has_table_privilege(
        'w2cpay_api', 'audit.audit_logs', 'INSERT'
    ) OR has_any_column_privilege(
        'w2cpay_api', 'audit.audit_logs', 'INSERT'
    ) THEN
        RAISE EXCEPTION 'API regained direct Audit INSERT';
    END IF;
    IF has_column_privilege(
        'w2cpay_api', 'merchant.api_keys', 'secret_ciphertext', 'SELECT'
    ) OR has_column_privilege(
        'w2cpay_api', 'merchant.api_keys', 'secret_hash', 'SELECT'
    ) THEN
        RAISE EXCEPTION 'API regained API-key Secret reads';
    END IF;
END
$direct_dml_denials$;

SET ROLE w2cpay_api;
DO $runtime_direct_denials$
DECLARE
    v_denied boolean;
BEGIN
    v_denied := false;
    BEGIN
        INSERT INTO merchant.merchants (
            merchant_no, name, default_pricing_currency_id
        ) VALUES (
            'm_forbidden_016', 'Forbidden',
            '00000000-0000-7000-8000-000000000001'::uuid
        );
    EXCEPTION WHEN insufficient_privilege THEN
        v_denied := true;
    END;
    IF NOT v_denied THEN
        RAISE EXCEPTION 'direct Merchant INSERT succeeded';
    END IF;

    v_denied := false;
    BEGIN
        INSERT INTO audit.audit_logs (action, resource_type)
        VALUES ('forbidden', 'MERCHANT');
    EXCEPTION WHEN insufficient_privilege THEN
        v_denied := true;
    END;
    IF NOT v_denied THEN
        RAISE EXCEPTION 'direct Audit INSERT succeeded';
    END IF;
END
$runtime_direct_denials$;
RESET ROLE;

-- Test-only Go-compatible request hash builder.
CREATE FUNCTION pg_temp.test_admin_step_hash(
    p_action text,
    p_type text,
    p_resource uuid,
    p_method text,
    p_route text,
    p_body_hash bytea
)
RETURNS bytea
LANGUAGE sql
IMMUTABLE
AS $function$
    SELECT public.digest(
        convert_to('W2CPAY_ADMIN_STEP_UP_V1', 'UTF8')
        || decode('00', 'hex')
        || int4send(octet_length(p_action))
        || convert_to(p_action, 'UTF8')
        || int4send(octet_length(p_type))
        || convert_to(p_type, 'UTF8')
        || int4send(octet_length(p_resource::text))
        || convert_to(p_resource::text, 'UTF8')
        || int4send(octet_length(p_method))
        || convert_to(p_method, 'UTF8')
        || int4send(octet_length(p_route))
        || convert_to(p_route, 'UTF8')
        || int4send(32)
        || p_body_hash,
        'sha256'
    )
$function$;

CREATE FUNCTION pg_temp.assert_true(
    p_condition boolean,
    p_message text
)
RETURNS void
LANGUAGE plpgsql
AS $function$
BEGIN
    IF p_condition IS DISTINCT FROM true THEN
        RAISE EXCEPTION '%', p_message;
    END IF;
END
$function$;

SET ROLE w2cpay_table_owner;

INSERT INTO pricing.currencies (
    id, code, kind, name, display_decimals, calculation_decimals,
    status
)
VALUES
    (
        '00000000-0000-7000-8000-000000001801'::uuid,
        'T18F', 'FIAT', 'Tenant Test Fiat', 2, 8, 'ACTIVE'
    ),
    (
        '00000000-0000-7000-8000-000000001802'::uuid,
        'T18C', 'CRYPTO', 'Tenant Test Crypto', 6, 18, 'ACTIVE'
    ),
    (
        '00000000-0000-7000-8000-000000001803'::uuid,
        'T18D', 'FIAT', 'Disabled Tenant Test Fiat', 2, 8, 'DISABLED'
    );

INSERT INTO auth.users (
    id, username, email, password_hash, role, status,
    two_factor_enabled, credential_version
)
VALUES (
    '00000000-0000-7000-8000-000000001810'::uuid,
    'tenant_admin_18',
    'tenant-admin-18@example.invalid',
    '$argon2id$v=19$m=65536,t=3,p=2$0123456789012345$01234567890123456789012345678901',
    'SUPER_ADMIN',
    'ACTIVE',
    true,
    1
);

INSERT INTO auth.auth_sessions (
    id, user_id, family_id, status, mfa_satisfied_at,
    expires_at, credential_version
)
VALUES (
    '00000000-0000-7000-8000-000000001811'::uuid,
    '00000000-0000-7000-8000-000000001810'::uuid,
    '00000000-0000-7000-8000-000000001812'::uuid,
    'ACTIVE',
    transaction_timestamp() - interval '1 minute',
    transaction_timestamp() + interval '1 hour',
    1
);

INSERT INTO auth.user_mfa_methods (
    id, user_id, method_type, secret_ciphertext, secret_nonce,
    secret_key_version, status, verified_at
)
VALUES (
    '00000000-0000-7000-8000-000000001813'::uuid,
    '00000000-0000-7000-8000-000000001810'::uuid,
    'TOTP',
    decode(repeat('18', 40), 'hex'),
    decode(repeat('19', 12), 'hex'),
    1,
    'ACTIVE',
    transaction_timestamp() - interval '2 minutes'
);

INSERT INTO auth.user_role_bindings (
    user_id, role_id, merchant_id, scope
)
SELECT
    '00000000-0000-7000-8000-000000001810'::uuid,
    role_row.id,
    NULL,
    '{}'::jsonb
FROM auth.roles AS role_row
WHERE role_row.code = 'SUPER_ADMIN';

INSERT INTO auth.users (
    id, username, email, password_hash, role, status,
    two_factor_enabled, credential_version
)
VALUES (
    '00000000-0000-7000-8000-000000001814'::uuid,
    'other_tenant_admin_18',
    'other-tenant-admin-18@example.invalid',
    '$argon2id$v=19$m=65536,t=3,p=2$1123456789012345$11234567890123456789012345678901',
    'SUPER_ADMIN',
    'ACTIVE',
    true,
    1
);
INSERT INTO auth.auth_sessions (
    id, user_id, family_id, status, mfa_satisfied_at,
    expires_at, credential_version
)
VALUES (
    '00000000-0000-7000-8000-000000001815'::uuid,
    '00000000-0000-7000-8000-000000001814'::uuid,
    '00000000-0000-7000-8000-000000001816'::uuid,
    'ACTIVE',
    transaction_timestamp() - interval '1 minute',
    transaction_timestamp() + interval '1 hour',
    1
);
INSERT INTO auth.user_role_bindings (
    user_id, role_id, merchant_id, scope
)
SELECT
    '00000000-0000-7000-8000-000000001814'::uuid,
    role_row.id,
    NULL,
    '{}'::jsonb
FROM auth.roles AS role_row
WHERE role_row.code = 'SUPER_ADMIN';

-- Merchant proof 1.
INSERT INTO auth.mfa_challenges (
    id, user_id, session_id, purpose, action_code, resource_type,
    resource_id, request_hash, status, attempt_count, max_attempts,
    expires_at, consumed_at, created_at, mfa_method_id,
    credential_version, created_ip, preauth_token_hash,
    client_binding_hash
)
VALUES (
    '00000000-0000-7000-8000-000000001820'::uuid,
    '00000000-0000-7000-8000-000000001810'::uuid,
    '00000000-0000-7000-8000-000000001811'::uuid,
    'STEP_UP', 'merchant.create', 'MERCHANT_COLLECTION',
    'bb05e80a-6b7e-4bda-967e-176c350c3046'::uuid,
    pg_temp.test_admin_step_hash(
        'merchant.create',
        'MERCHANT_COLLECTION',
        'bb05e80a-6b7e-4bda-967e-176c350c3046'::uuid,
        'POST',
        '/api/admin/v1/merchants',
        decode(repeat('21', 32), 'hex')
    ),
    'CONSUMED', 0, 5,
    transaction_timestamp() + interval '5 minutes',
    transaction_timestamp(),
    transaction_timestamp() - interval '1 second',
    '00000000-0000-7000-8000-000000001813'::uuid,
    1,
    '203.0.113.18'::inet,
    decode(repeat('22', 32), 'hex'),
    decode(repeat('23', 32), 'hex')
);

INSERT INTO auth.admin_step_up_grants (
    id, challenge_id, user_id, session_id, mfa_method_id,
    credential_version, action_code, resource_type, resource_id,
    request_hash, grant_token_hash, client_binding_hash,
    created_ip, status, issued_at, expires_at
)
VALUES (
    '00000000-0000-7000-8000-000000001821'::uuid,
    '00000000-0000-7000-8000-000000001820'::uuid,
    '00000000-0000-7000-8000-000000001810'::uuid,
    '00000000-0000-7000-8000-000000001811'::uuid,
    '00000000-0000-7000-8000-000000001813'::uuid,
    1,
    'merchant.create',
    'MERCHANT_COLLECTION',
    'bb05e80a-6b7e-4bda-967e-176c350c3046'::uuid,
    pg_temp.test_admin_step_hash(
        'merchant.create',
        'MERCHANT_COLLECTION',
        'bb05e80a-6b7e-4bda-967e-176c350c3046'::uuid,
        'POST',
        '/api/admin/v1/merchants',
        decode(repeat('21', 32), 'hex')
    ),
    decode(repeat('24', 32), 'hex'),
    decode(repeat('23', 32), 'hex'),
    '203.0.113.18'::inet,
    'ACTIVE',
    transaction_timestamp(),
    transaction_timestamp() + interval '2 minutes'
);

RESET ROLE;
SET ROLE w2cpay_api;

SELECT
    result_status AS merchant_create_status,
    result_replayed AS merchant_create_replayed,
    result_merchant_no AS merchant_create_no,
    result_tenant_status AS merchant_tenant_status,
    result_default_pricing_currency_kind AS merchant_currency_kind
FROM merchant.create_admin_merchant(
    '00000000-0000-7000-8000-000000001810'::uuid,
    '00000000-0000-7000-8000-000000001811'::uuid,
    decode(repeat('24', 32), 'hex'),
    decode(repeat('23', 32), 'hex'),
    decode(repeat('21', 32), 'hex'),
    decode(repeat('25', 32), 'hex'),
    'Tenant Merchant 18',
    'UTC',
    'T18F',
    100,
    'Create isolated tenant',
    '203.0.113.18'::inet,
    'w2cpay-sql-security-test',
    'req-tenant-create-18'
)
\gset

SELECT pg_temp.assert_true(
    :'merchant_create_status' = 'CREATED'
    AND :'merchant_create_replayed'::boolean = false
    AND :'merchant_tenant_status' = 'DISABLED'
    AND :'merchant_currency_kind' = 'FIAT'
    AND :'merchant_create_no' ~ '^m_[0-9a-f]{30}$',
    'Merchant create response is invalid'
);

RESET ROLE;
SET ROLE w2cpay_table_owner;

SELECT id::text AS created_merchant_id
FROM merchant.merchants
WHERE merchant_no = :'merchant_create_no'
\gset

SELECT pg_temp.assert_true(
    (
        SELECT count(*)
        FROM merchant.merchants AS merchant_row
        WHERE merchant_row.id = :'created_merchant_id'::uuid
          AND merchant_row.status = 'DISABLED'
          AND merchant_row.default_markup_bps = 100
    ) = 1,
    'Merchant was not persisted as DISABLED'
);
SELECT pg_temp.assert_true(
    (
        SELECT count(*)
        FROM audit.audit_logs AS audit_row
        WHERE audit_row.action = 'merchant.create'
          AND audit_row.resource_id = :'created_merchant_id'::uuid
          AND audit_row.mfa_step_up_id =
              '00000000-0000-7000-8000-000000001820'::uuid
          AND audit_row.admin_step_up_grant_id =
              '00000000-0000-7000-8000-000000001821'::uuid
          AND audit_row.reason = 'Create isolated tenant'
          AND audit_row.request_id = 'req-tenant-create-18'
    ) = 1,
    'Merchant Audit evidence is incomplete'
);
SELECT pg_temp.assert_true(
    (
        SELECT status
        FROM auth.admin_step_up_grants
        WHERE id = '00000000-0000-7000-8000-000000001821'::uuid
    ) = 'CONSUMED',
    'Merchant proof was not consumed'
);

-- Prepare another valid proof to prove that only the original receipt-bound
-- proof may replay the completed command.
INSERT INTO auth.mfa_challenges (
    id, user_id, session_id, purpose, action_code, resource_type,
    resource_id, request_hash, status, expires_at, consumed_at,
    created_at, mfa_method_id, credential_version, created_ip,
    preauth_token_hash, client_binding_hash
)
VALUES (
    '00000000-0000-7000-8000-000000001822'::uuid,
    '00000000-0000-7000-8000-000000001810'::uuid,
    '00000000-0000-7000-8000-000000001811'::uuid,
    'STEP_UP', 'merchant.create', 'MERCHANT_COLLECTION',
    'bb05e80a-6b7e-4bda-967e-176c350c3046'::uuid,
    pg_temp.test_admin_step_hash(
        'merchant.create', 'MERCHANT_COLLECTION',
        'bb05e80a-6b7e-4bda-967e-176c350c3046'::uuid,
        'POST', '/api/admin/v1/merchants',
        decode(repeat('21', 32), 'hex')
    ),
    'CONSUMED',
    transaction_timestamp() + interval '5 minutes',
    transaction_timestamp(),
    transaction_timestamp() - interval '1 second',
    '00000000-0000-7000-8000-000000001813'::uuid,
    1, '203.0.113.18'::inet,
    decode(repeat('26', 32), 'hex'),
    decode(repeat('27', 32), 'hex')
);
INSERT INTO auth.admin_step_up_grants (
    id, challenge_id, user_id, session_id, mfa_method_id,
    credential_version, action_code, resource_type, resource_id,
    request_hash, grant_token_hash, client_binding_hash,
    created_ip, status, issued_at, expires_at
)
VALUES (
    '00000000-0000-7000-8000-000000001823'::uuid,
    '00000000-0000-7000-8000-000000001822'::uuid,
    '00000000-0000-7000-8000-000000001810'::uuid,
    '00000000-0000-7000-8000-000000001811'::uuid,
    '00000000-0000-7000-8000-000000001813'::uuid,
    1, 'merchant.create', 'MERCHANT_COLLECTION',
    'bb05e80a-6b7e-4bda-967e-176c350c3046'::uuid,
    pg_temp.test_admin_step_hash(
        'merchant.create', 'MERCHANT_COLLECTION',
        'bb05e80a-6b7e-4bda-967e-176c350c3046'::uuid,
        'POST', '/api/admin/v1/merchants',
        decode(repeat('21', 32), 'hex')
    ),
    decode(repeat('28', 32), 'hex'),
    decode(repeat('27', 32), 'hex'),
    '203.0.113.18'::inet, 'ACTIVE',
    transaction_timestamp(),
    transaction_timestamp() + interval '2 minutes'
);

RESET ROLE;
SET ROLE w2cpay_api;

SELECT
    result_status AS merchant_replay_status,
    result_replayed AS merchant_replayed,
    result_merchant_no AS merchant_replay_no
FROM merchant.create_admin_merchant(
    '00000000-0000-7000-8000-000000001810'::uuid,
    '00000000-0000-7000-8000-000000001811'::uuid,
    decode(repeat('24', 32), 'hex'),
    decode(repeat('23', 32), 'hex'),
    decode(repeat('21', 32), 'hex'),
    decode(repeat('25', 32), 'hex'),
    'Tenant Merchant 18', 'UTC', 'T18F', 100,
    'Create isolated tenant',
    '203.0.113.18'::inet,
    'w2cpay-sql-security-test',
    'req-tenant-create-18-replay'
)
\gset

SELECT pg_temp.assert_true(
    :'merchant_replay_status' = 'REPLAYED'
    AND :'merchant_replayed'::boolean = true
    AND :'merchant_replay_no' = :'merchant_create_no',
    'same-key replay did not reconstruct Merchant'
);

SELECT result_status AS different_proof_replay_status
FROM merchant.create_admin_merchant(
    '00000000-0000-7000-8000-000000001810'::uuid,
    '00000000-0000-7000-8000-000000001811'::uuid,
    decode(repeat('28', 32), 'hex'),
    decode(repeat('27', 32), 'hex'),
    decode(repeat('21', 32), 'hex'),
    decode(repeat('25', 32), 'hex'),
    'Tenant Merchant 18', 'UTC', 'T18F', 100,
    'Create isolated tenant',
    '203.0.113.18'::inet,
    'w2cpay-sql-security-test',
    'req-tenant-create-18-different-proof'
)
\gset

SELECT pg_temp.assert_true(
    :'different_proof_replay_status' = 'REJECTED',
    'another proof replayed a completed receipt'
);

SELECT result_status AS different_actor_replay_status
FROM merchant.create_admin_merchant(
    '00000000-0000-7000-8000-000000001814'::uuid,
    '00000000-0000-7000-8000-000000001815'::uuid,
    decode(repeat('24', 32), 'hex'),
    decode(repeat('23', 32), 'hex'),
    decode(repeat('21', 32), 'hex'),
    decode(repeat('25', 32), 'hex'),
    'Tenant Merchant 18', 'UTC', 'T18F', 100,
    'Create isolated tenant',
    '203.0.113.18'::inet,
    'w2cpay-sql-security-test',
    'req-tenant-create-18-different-actor'
)
\gset
SELECT pg_temp.assert_true(
    :'different_actor_replay_status' = 'REJECTED',
    'another actor replayed a completed receipt'
);

RESET ROLE;
SET ROLE w2cpay_table_owner;
SELECT pg_temp.assert_true(
    (
        SELECT status FROM auth.admin_step_up_grants
        WHERE id = '00000000-0000-7000-8000-000000001823'::uuid
    ) = 'ACTIVE',
    'replay consumed the second proof'
);
SELECT pg_temp.assert_true(
    (
        SELECT count(*) FROM audit.audit_logs
        WHERE action = 'merchant.create'
          AND resource_id = :'created_merchant_id'::uuid
    ) = 1,
    'replay duplicated Audit evidence'
);

RESET ROLE;
SET ROLE w2cpay_api;
SELECT result_status AS merchant_conflict_status
FROM merchant.create_admin_merchant(
    '00000000-0000-7000-8000-000000001810'::uuid,
    '00000000-0000-7000-8000-000000001811'::uuid,
    decode(repeat('24', 32), 'hex'),
    decode(repeat('23', 32), 'hex'),
    decode(repeat('29', 32), 'hex'),
    decode(repeat('25', 32), 'hex'),
    'Different body', 'UTC', 'T18F', 100, 'Different body',
    '203.0.113.18'::inet, 'w2cpay-sql-security-test',
    'req-tenant-create-18-conflict'
)
\gset
SELECT pg_temp.assert_true(
    :'merchant_conflict_status' = 'CONFLICT',
    'same key with another body was not rejected'
);

-- A replay loses access immediately after its platform permission is revoked.
RESET ROLE;
SET ROLE w2cpay_table_owner;
DELETE FROM auth.user_role_bindings AS binding
USING auth.roles AS role_row
WHERE binding.user_id =
      '00000000-0000-7000-8000-000000001810'::uuid
  AND binding.role_id = role_row.id
  AND role_row.code = 'SUPER_ADMIN';

RESET ROLE;
SET ROLE w2cpay_api;
SELECT result_status AS revoked_replay_status
FROM merchant.create_admin_merchant(
    '00000000-0000-7000-8000-000000001810'::uuid,
    '00000000-0000-7000-8000-000000001811'::uuid,
    decode(repeat('24', 32), 'hex'),
    decode(repeat('23', 32), 'hex'),
    decode(repeat('21', 32), 'hex'),
    decode(repeat('25', 32), 'hex'),
    'Tenant Merchant 18', 'UTC', 'T18F', 100,
    'Create isolated tenant',
    '203.0.113.18'::inet, 'w2cpay-sql-security-test',
    'req-tenant-create-18-revoked'
)
\gset
SELECT pg_temp.assert_true(
    :'revoked_replay_status' = 'REJECTED',
    'revoked permission still replayed a command'
);

-- Restore the platform binding for Store and rollback tests.
RESET ROLE;
SET ROLE w2cpay_table_owner;
INSERT INTO auth.user_role_bindings (
    user_id, role_id, merchant_id, scope
)
SELECT
    '00000000-0000-7000-8000-000000001810'::uuid,
    role_row.id, NULL, '{}'::jsonb
FROM auth.roles AS role_row
WHERE role_row.code = 'SUPER_ADMIN';

-- Store proof.
INSERT INTO auth.mfa_challenges (
    id, user_id, session_id, purpose, action_code, resource_type,
    resource_id, request_hash, status, expires_at, consumed_at,
    created_at, mfa_method_id, credential_version, created_ip,
    preauth_token_hash, client_binding_hash
)
VALUES (
    '00000000-0000-7000-8000-000000001830'::uuid,
    '00000000-0000-7000-8000-000000001810'::uuid,
    '00000000-0000-7000-8000-000000001811'::uuid,
    'STEP_UP', 'store.create', 'MERCHANT',
    :'created_merchant_id'::uuid,
    pg_temp.test_admin_step_hash(
        'store.create', 'MERCHANT', :'created_merchant_id'::uuid,
        'POST',
        '/api/admin/v1/merchants/{merchant_no}/stores',
        decode(repeat('31', 32), 'hex')
    ),
    'CONSUMED',
    transaction_timestamp() + interval '5 minutes',
    transaction_timestamp(),
    transaction_timestamp() - interval '1 second',
    '00000000-0000-7000-8000-000000001813'::uuid,
    1, '203.0.113.18'::inet,
    decode(repeat('32', 32), 'hex'),
    decode(repeat('33', 32), 'hex')
);
INSERT INTO auth.admin_step_up_grants (
    id, challenge_id, user_id, session_id, mfa_method_id,
    credential_version, action_code, resource_type, resource_id,
    request_hash, grant_token_hash, client_binding_hash,
    created_ip, status, issued_at, expires_at
)
VALUES (
    '00000000-0000-7000-8000-000000001831'::uuid,
    '00000000-0000-7000-8000-000000001830'::uuid,
    '00000000-0000-7000-8000-000000001810'::uuid,
    '00000000-0000-7000-8000-000000001811'::uuid,
    '00000000-0000-7000-8000-000000001813'::uuid,
    1, 'store.create', 'MERCHANT', :'created_merchant_id'::uuid,
    pg_temp.test_admin_step_hash(
        'store.create', 'MERCHANT', :'created_merchant_id'::uuid,
        'POST',
        '/api/admin/v1/merchants/{merchant_no}/stores',
        decode(repeat('31', 32), 'hex')
    ),
    decode(repeat('34', 32), 'hex'),
    decode(repeat('33', 32), 'hex'),
    '203.0.113.18'::inet, 'ACTIVE',
    transaction_timestamp(),
    transaction_timestamp() + interval '2 minutes'
);

RESET ROLE;
SET ROLE w2cpay_api;
SELECT
    result_status AS store_create_status,
    result_replayed AS store_create_replayed,
    result_store_no AS store_create_no,
    result_tenant_status AS store_tenant_status,
    result_default_pricing_currency_kind AS store_currency_kind
FROM merchant.create_admin_store(
    '00000000-0000-7000-8000-000000001810'::uuid,
    '00000000-0000-7000-8000-000000001811'::uuid,
    decode(repeat('34', 32), 'hex'),
    decode(repeat('33', 32), 'hex'),
    decode(repeat('31', 32), 'hex'),
    decode(repeat('35', 32), 'hex'),
    :'merchant_create_no',
    'Tenant Store 18',
    'tenant-18.example.invalid',
    'T18C',
    'SHARED_EXACT',
    900,
    86400,
    125,
    'Create isolated store',
    '203.0.113.18'::inet,
    'w2cpay-sql-security-test',
    'req-store-create-18'
)
\gset
SELECT pg_temp.assert_true(
    :'store_create_status' = 'CREATED'
    AND :'store_create_replayed'::boolean = false
    AND :'store_tenant_status' = 'DISABLED'
    AND :'store_currency_kind' = 'CRYPTO'
    AND :'store_create_no' ~ '^s_[0-9a-f]{30}$',
    'Store create response is invalid'
);

RESET ROLE;
SET ROLE w2cpay_table_owner;
SELECT pg_temp.assert_true(
    (
        SELECT count(*)
        FROM merchant.stores AS store_row
        WHERE store_row.merchant_id = :'created_merchant_id'::uuid
          AND store_row.store_no = :'store_create_no'
          AND store_row.status = 'DISABLED'
          AND store_row.success_url IS NULL
          AND store_row.cancel_url IS NULL
          AND store_row.logo_url IS NULL
          AND store_row.checkout_settings = '{}'::jsonb
    ) = 1,
    'Store unsafe defaults were persisted'
);
SELECT pg_temp.assert_true(
    NOT EXISTS (
        SELECT 1
        FROM merchant.store_allowed_origins AS origin
        JOIN merchant.stores AS store_row ON store_row.id = origin.store_id
        WHERE store_row.store_no = :'store_create_no'
    ) AND NOT EXISTS (
        SELECT 1
        FROM merchant.store_ip_rules AS ip_rule
        JOIN merchant.stores AS store_row ON store_row.id = ip_rule.store_id
        WHERE store_row.store_no = :'store_create_no'
    ),
    'Store create populated Origin/IP rules'
);
SELECT pg_temp.assert_true(
    (
        SELECT count(*)
        FROM audit.audit_logs AS audit_row
        WHERE audit_row.action = 'store.create'
          AND audit_row.mfa_step_up_id =
              '00000000-0000-7000-8000-000000001830'::uuid
          AND audit_row.admin_step_up_grant_id =
              '00000000-0000-7000-8000-000000001831'::uuid
          AND audit_row.reason = 'Create isolated store'
    ) = 1,
    'Store Audit evidence is incomplete'
);

-- Disabled pricing currency fails after proof consumption begins. The
-- subtransaction must restore the grant and remove the receipt claim.
INSERT INTO auth.mfa_challenges (
    id, user_id, session_id, purpose, action_code, resource_type,
    resource_id, request_hash, status, expires_at, consumed_at,
    created_at, mfa_method_id, credential_version, created_ip,
    preauth_token_hash, client_binding_hash
)
VALUES (
    '00000000-0000-7000-8000-000000001840'::uuid,
    '00000000-0000-7000-8000-000000001810'::uuid,
    '00000000-0000-7000-8000-000000001811'::uuid,
    'STEP_UP', 'store.create', 'MERCHANT',
    :'created_merchant_id'::uuid,
    pg_temp.test_admin_step_hash(
        'store.create', 'MERCHANT', :'created_merchant_id'::uuid,
        'POST',
        '/api/admin/v1/merchants/{merchant_no}/stores',
        decode(repeat('41', 32), 'hex')
    ),
    'CONSUMED',
    transaction_timestamp() + interval '5 minutes',
    transaction_timestamp(),
    transaction_timestamp() - interval '1 second',
    '00000000-0000-7000-8000-000000001813'::uuid,
    1, '203.0.113.18'::inet,
    decode(repeat('42', 32), 'hex'),
    decode(repeat('43', 32), 'hex')
);
INSERT INTO auth.admin_step_up_grants (
    id, challenge_id, user_id, session_id, mfa_method_id,
    credential_version, action_code, resource_type, resource_id,
    request_hash, grant_token_hash, client_binding_hash,
    created_ip, status, issued_at, expires_at
)
VALUES (
    '00000000-0000-7000-8000-000000001841'::uuid,
    '00000000-0000-7000-8000-000000001840'::uuid,
    '00000000-0000-7000-8000-000000001810'::uuid,
    '00000000-0000-7000-8000-000000001811'::uuid,
    '00000000-0000-7000-8000-000000001813'::uuid,
    1, 'store.create', 'MERCHANT', :'created_merchant_id'::uuid,
    pg_temp.test_admin_step_hash(
        'store.create', 'MERCHANT', :'created_merchant_id'::uuid,
        'POST',
        '/api/admin/v1/merchants/{merchant_no}/stores',
        decode(repeat('41', 32), 'hex')
    ),
    decode(repeat('44', 32), 'hex'),
    decode(repeat('43', 32), 'hex'),
    '203.0.113.18'::inet, 'ACTIVE',
    transaction_timestamp(),
    transaction_timestamp() + interval '2 minutes'
);

RESET ROLE;
SET ROLE w2cpay_api;
SELECT result_status AS disabled_currency_status
FROM merchant.create_admin_store(
    '00000000-0000-7000-8000-000000001810'::uuid,
    '00000000-0000-7000-8000-000000001811'::uuid,
    decode(repeat('44', 32), 'hex'),
    decode(repeat('43', 32), 'hex'),
    decode(repeat('41', 32), 'hex'),
    decode(repeat('45', 32), 'hex'),
    :'merchant_create_no',
    'Rejected Store',
    'rejected-18.example.invalid',
    'T18D',
    'SHARED_EXACT',
    900,
    86400,
    0,
    'Must roll back',
    '203.0.113.18'::inet,
    'w2cpay-sql-security-test',
    'req-store-create-18-reject'
)
\gset
SELECT pg_temp.assert_true(
    :'disabled_currency_status' = 'INVALID_INPUT',
    'disabled pricing currency was not rejected'
);

RESET ROLE;
SET ROLE w2cpay_table_owner;
SELECT pg_temp.assert_true(
    (
        SELECT status
        FROM auth.admin_step_up_grants
        WHERE id = '00000000-0000-7000-8000-000000001841'::uuid
    ) = 'ACTIVE',
    'business failure consumed its proof'
);
SELECT pg_temp.assert_true(
    NOT EXISTS (
        SELECT 1
        FROM infra.admin_command_idempotency
        WHERE idempotency_key_hash = decode(repeat('45', 32), 'hex')
    ),
    'business failure retained a receipt claim'
);
SELECT pg_temp.assert_true(
    NOT EXISTS (
        SELECT 1
        FROM merchant.stores
        WHERE domain = 'rejected-18.example.invalid'
    ),
    'business failure retained a Store'
);

-- Unknown parent and malformed input share generic, non-mutating failures.
RESET ROLE;
SET ROLE w2cpay_api;
SELECT result_status AS missing_parent_status
FROM merchant.create_admin_store(
    '00000000-0000-7000-8000-000000001810'::uuid,
    '00000000-0000-7000-8000-000000001811'::uuid,
    decode(repeat('44', 32), 'hex'),
    decode(repeat('43', 32), 'hex'),
    decode(repeat('51', 32), 'hex'),
    decode(repeat('52', 32), 'hex'),
    'm_missing_18',
    'Missing Parent Store',
    'missing-18.example.invalid',
    'T18C',
    'SHARED_EXACT',
    900,
    86400,
    0,
    'Missing parent',
    '203.0.113.18'::inet,
    'w2cpay-sql-security-test',
    'req-store-missing-18'
)
\gset

SELECT result_status AS malformed_status
FROM merchant.create_admin_merchant(
    '00000000-0000-7000-8000-000000001810'::uuid,
    '00000000-0000-7000-8000-000000001811'::uuid,
    decode(repeat('24', 32), 'hex'),
    decode(repeat('23', 32), 'hex'),
    decode(repeat('21', 31), 'hex'),
    decode(repeat('53', 32), 'hex'),
    'Bad', 'UTC', 'T18F', 0, 'Bad hash',
    '203.0.113.18'::inet,
    'w2cpay-sql-security-test',
    'req-invalid-18'
)
\gset

SELECT pg_temp.assert_true(
    :'missing_parent_status' = 'REJECTED'
    AND :'malformed_status' = 'INVALID_INPUT',
    'generic failure mapping changed'
);

RESET ROLE;

ROLLBACK;

-- Security-monotonic downgrade/re-up must be operational because retained
-- Audit/idempotency evidence deliberately survives the down migration.
\ir ../../migrations/000018_admin_tenant_create_boundary.down.sql

DO $down_roundtrip_assertions$
DECLARE
    v_relation regclass;
BEGIN
    IF pg_catalog.to_regprocedure(
        'merchant.create_admin_merchant(uuid,uuid,bytea,bytea,bytea,bytea,character varying,character varying,character varying,integer,text,inet,character varying,character varying)'
    ) IS NOT NULL
       OR pg_catalog.to_regprocedure(
           'merchant.create_admin_store(uuid,uuid,bytea,bytea,bytea,bytea,character varying,character varying,character varying,character varying,character varying,integer,integer,integer,text,inet,character varying,character varying)'
       ) IS NOT NULL
       OR pg_catalog.to_regprocedure(
           'auth.validate_admin_tenant_replay_grant(uuid,bytea,bytea,uuid,uuid,character varying,character varying,uuid,bytea,inet)'
       ) IS NOT NULL THEN
        RAISE EXCEPTION 'down retained a Tenant mutation entry point';
    END IF;

    IF (
        SELECT count(*)
        FROM auth.admin_step_up_actions AS action
        WHERE action.action_code IN ('merchant.create', 'store.create')
          AND action.status = 'DISABLED'
    ) <> 2 THEN
        RAISE EXCEPTION 'down did not disable Tenant STEP_UP actions';
    END IF;

    IF pg_catalog.to_regclass(
        'infra.admin_command_idempotency'
    ) IS NULL
       OR NOT EXISTS (
           SELECT 1
           FROM pg_catalog.pg_attribute AS attribute
           WHERE attribute.attrelid = 'audit.audit_logs'::regclass
             AND attribute.attname = 'admin_step_up_grant_id'
             AND NOT attribute.attisdropped
       ) THEN
        RAISE EXCEPTION 'down discarded retained security evidence';
    END IF;

    -- These privileges were introduced only for v18 business functions.
    IF has_table_privilege(
        'w2cpay_state_owner', 'auth.permissions', 'SELECT'
    ) OR has_table_privilege(
        'w2cpay_state_owner', 'auth.role_permissions', 'SELECT'
    ) OR has_table_privilege(
        'w2cpay_state_owner', 'pricing.currencies', 'SELECT'
    ) OR has_table_privilege(
        'w2cpay_state_owner', 'merchant.merchants', 'SELECT'
    ) OR has_table_privilege(
        'w2cpay_state_owner', 'merchant.stores', 'SELECT'
    ) OR has_table_privilege(
        'w2cpay_state_owner',
        'infra.admin_command_idempotency',
        'SELECT'
    ) OR has_table_privilege(
        'w2cpay_state_owner',
        'infra.admin_command_idempotency',
        'INSERT'
    ) OR has_table_privilege(
        'w2cpay_state_owner',
        'infra.admin_command_idempotency',
        'UPDATE'
    ) THEN
        RAISE EXCEPTION 'down retained a v18 owner mutation capability';
    END IF;
    IF has_column_privilege(
        'w2cpay_state_owner', 'auth.roles', 'created_at', 'UPDATE'
    ) OR has_column_privilege(
        'w2cpay_state_owner', 'auth.permissions', 'created_at', 'UPDATE'
    ) THEN
        RAISE EXCEPTION 'down retained an RBAC definition row-lock capability';
    END IF;
    IF NOT has_table_privilege(
        'w2cpay_backup',
        'infra.admin_command_idempotency',
        'SELECT'
    ) THEN
        RAISE EXCEPTION 'down removed retained evidence from backup';
    END IF;

    -- v17 baseline capabilities required by older Auth/Invoice functions stay.
    IF NOT has_table_privilege(
        'w2cpay_state_owner', 'auth.users', 'SELECT'
    ) OR NOT has_table_privilege(
        'w2cpay_state_owner', 'auth.auth_sessions', 'SELECT'
    ) OR NOT has_table_privilege(
        'w2cpay_state_owner', 'auth.roles', 'SELECT'
    ) OR NOT has_table_privilege(
        'w2cpay_state_owner', 'auth.user_role_bindings', 'SELECT'
    ) OR NOT has_table_privilege(
        'w2cpay_state_owner', 'audit.audit_logs', 'INSERT'
    ) THEN
        RAISE EXCEPTION 'down removed a pre-v18 owner capability';
    END IF;

    FOREACH v_relation IN ARRAY ARRAY[
        'merchant.merchants'::regclass,
        'merchant.stores'::regclass,
        'merchant.store_allowed_origins'::regclass,
        'merchant.store_ip_rules'::regclass,
        'merchant.api_keys'::regclass
    ]
    LOOP
        IF has_table_privilege('w2cpay_api', v_relation, 'INSERT')
           OR has_table_privilege('w2cpay_api', v_relation, 'UPDATE')
           OR has_table_privilege('w2cpay_api', v_relation, 'DELETE')
           OR has_any_column_privilege(
               'w2cpay_api', v_relation, 'INSERT'
           )
           OR has_any_column_privilege(
               'w2cpay_api', v_relation, 'UPDATE'
           ) THEN
            RAISE EXCEPTION
                'down restored direct API DML on %', v_relation;
        END IF;
    END LOOP;
END
$down_roundtrip_assertions$;

\ir ../../migrations/000018_admin_tenant_create_boundary.up.sql

DO $up_roundtrip_assertions$
DECLARE
    v_function regprocedure;
    v_source text;
BEGIN
    IF (
        SELECT count(*)
        FROM auth.admin_step_up_actions AS action
        WHERE action.action_code IN ('merchant.create', 'store.create')
          AND action.status = 'ACTIVE'
    ) <> 2 THEN
        RAISE EXCEPTION 're-up did not reactivate canonical actions';
    END IF;

    FOREACH v_function IN ARRAY ARRAY[
        'merchant.create_admin_merchant(uuid,uuid,bytea,bytea,bytea,bytea,character varying,character varying,character varying,integer,text,inet,character varying,character varying)'::regprocedure,
        'merchant.create_admin_store(uuid,uuid,bytea,bytea,bytea,bytea,character varying,character varying,character varying,character varying,character varying,integer,integer,integer,text,inet,character varying,character varying)'::regprocedure
    ]
    LOOP
        IF NOT has_function_privilege(
            'w2cpay_api', v_function, 'EXECUTE'
        ) OR NOT EXISTS (
            SELECT 1
            FROM pg_catalog.pg_proc AS procedure
            JOIN pg_catalog.pg_roles AS owner
              ON owner.oid = procedure.proowner
            WHERE procedure.oid = v_function
              AND procedure.prosecdef
              AND owner.rolname = 'w2cpay_state_owner'
        ) THEN
            RAISE EXCEPTION 're-up did not restore % safely', v_function;
        END IF;
    END LOOP;

    IF NOT EXISTS (
        SELECT 1
        FROM pg_catalog.pg_constraint AS constraint_row
        WHERE constraint_row.conrelid =
              'infra.admin_command_idempotency'::regclass
          AND constraint_row.conname =
              'admin_command_idempotency_admin_step_up_grant_id_fkey'
          AND constraint_row.convalidated
    ) THEN
        RAISE EXCEPTION 're-up lost receipt/grant binding';
    END IF;
    IF NOT has_table_privilege(
        'w2cpay_state_owner',
        'infra.admin_command_idempotency',
        'SELECT'
    ) THEN
        RAISE EXCEPTION 're-up did not restore receipt reconstruction access';
    END IF;

    SELECT procedure.prosrc INTO v_source
    FROM pg_catalog.pg_proc AS procedure
    WHERE procedure.oid =
        'auth.authorize_admin_tenant_command(uuid,uuid,character varying,uuid,boolean)'::regprocedure;
    IF position(
        'FOR SHARE OF binding, role_row, role_permission, permission_row'
        IN v_source
    ) = 0
       OR NOT has_column_privilege(
           'w2cpay_state_owner', 'auth.roles', 'created_at', 'UPDATE'
       )
       OR NOT has_column_privilege(
           'w2cpay_state_owner', 'auth.permissions', 'created_at', 'UPDATE'
       )
       OR has_column_privilege(
           'w2cpay_state_owner', 'auth.roles', 'scope_type', 'UPDATE'
       )
       OR has_column_privilege(
           'w2cpay_state_owner', 'auth.permissions', 'code', 'UPDATE'
       ) THEN
        RAISE EXCEPTION 're-up restored an unsafe RBAC row-lock boundary';
    END IF;
END
$up_roundtrip_assertions$;
