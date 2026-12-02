\set ON_ERROR_STOP on

-- Run only against an isolated PostgreSQL 16 test database migrated through
-- 000019. This security fixture exercises the supported v19-to-v18-to-v19
-- compatibility cycle and must never run against a production database.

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

CREATE FUNCTION pg_temp.seed_step_up_grant(
    p_user_id uuid,
    p_session_id uuid,
    p_method_id uuid,
    p_action varchar,
    p_resource_type varchar,
    p_resource_id uuid,
    p_http_method varchar,
    p_route varchar,
    p_body_hash bytea,
    p_grant_hash bytea,
    p_binding_hash bytea,
    p_ip inet
)
RETURNS uuid
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, auth, infra, public, pg_temp
AS $function$
DECLARE
    v_now timestamptz := statement_timestamp();
    v_challenge_id uuid := infra.uuid_v7();
    v_grant_id uuid := infra.uuid_v7();
    v_request_hash bytea;
BEGIN
    v_request_hash := pg_temp.test_admin_step_hash(
        p_action,
        p_resource_type,
        p_resource_id,
        p_http_method,
        p_route,
        p_body_hash
    );

    INSERT INTO auth.mfa_challenges (
        id, user_id, session_id, purpose, action_code, resource_type,
        resource_id, request_hash, status, attempt_count, max_attempts,
        expires_at, consumed_at, created_at, mfa_method_id,
        credential_version, created_ip, preauth_token_hash,
        client_binding_hash
    ) VALUES (
        v_challenge_id, p_user_id, p_session_id, 'STEP_UP',
        p_action, p_resource_type, p_resource_id, v_request_hash,
        'CONSUMED', 0, 5, v_now + interval '5 minutes', v_now,
        v_now - interval '1 second', p_method_id, 1, p_ip,
        public.digest(p_grant_hash || decode('ff', 'hex'), 'sha256'),
        p_binding_hash
    );

    INSERT INTO auth.admin_step_up_grants (
        id, challenge_id, user_id, session_id, mfa_method_id,
        credential_version, action_code, resource_type, resource_id,
        request_hash, grant_token_hash, client_binding_hash,
        created_ip, status, issued_at, expires_at
    ) VALUES (
        v_grant_id, v_challenge_id, p_user_id, p_session_id,
        p_method_id, 1, p_action, p_resource_type, p_resource_id,
        v_request_hash, p_grant_hash, p_binding_hash, p_ip,
        'ACTIVE', v_now, v_now + interval '2 minutes'
    );
    RETURN v_grant_id;
END
$function$;

DO $shape_and_acl$
DECLARE
    v_function regprocedure;
    v_owner name;
    v_security_definer boolean;
    v_config text[];
    v_role name;
    v_internal_function regprocedure;
    v_helper_source text;
BEGIN
    IF (
        SELECT count(*)
        FROM pg_catalog.pg_attribute AS attribute
        WHERE attribute.attrelid IN (
                  'merchant.merchants'::regclass,
                  'merchant.stores'::regclass
              )
          AND attribute.attname = 'version'
          AND attribute.atttypid = 'bigint'::regtype
          AND attribute.attnotnull
          AND NOT attribute.attisdropped
    ) <> 2 THEN
        RAISE EXCEPTION 'Tenant versions are absent';
    END IF;

    IF (
        SELECT count(*)
        FROM pg_catalog.pg_attrdef AS default_row
        JOIN pg_catalog.pg_attribute AS attribute
          ON attribute.attrelid = default_row.adrelid
         AND attribute.attnum = default_row.adnum
        WHERE default_row.adrelid IN (
                  'merchant.merchants'::regclass,
                  'merchant.stores'::regclass
              )
          AND attribute.attname = 'status'
          AND pg_catalog.pg_get_expr(
                  default_row.adbin,
                  default_row.adrelid
              ) = '''DISABLED''::character varying'
    ) <> 2 THEN
        RAISE EXCEPTION 'Tenant status default is not fail-closed';
    END IF;

    IF (
        SELECT count(*)
        FROM pg_catalog.pg_constraint AS constraint_row
        WHERE (
                (
                    constraint_row.conrelid =
                        'merchant.merchants'::regclass
                    AND constraint_row.conname = 'ck_merchants_version'
                )
                OR (
                    constraint_row.conrelid = 'merchant.stores'::regclass
                    AND constraint_row.conname = 'ck_stores_version'
                )
            )
          AND constraint_row.contype = 'c'
          AND constraint_row.convalidated
          AND NOT constraint_row.condeferrable
          AND NOT constraint_row.condeferred
          AND pg_catalog.pg_get_constraintdef(
                  constraint_row.oid,
                  true
              ) = 'CHECK (version >= 1)'
    ) <> 2 THEN
        RAISE EXCEPTION 'Tenant version constraint shape drifted';
    END IF;

    IF (
        SELECT count(*)
        FROM auth.admin_step_up_actions AS action
        WHERE (
                action.action_code = 'merchant.update_configuration'
                AND action.resource_type = 'MERCHANT'
                AND action.permission_code = 'merchant.write'
                AND action.scope_policy =
                    'PLATFORM_OR_RESOURCE_MERCHANT'
                AND action.http_method = 'PUT'
                AND action.route_template =
                    '/api/admin/v1/merchants/{merchant_no}'
            )
           OR (
                action.action_code = 'merchant.activate'
                AND action.resource_type = 'MERCHANT'
                AND action.permission_code = 'merchant.write'
                AND action.scope_policy = 'PLATFORM_ONLY'
                AND action.http_method = 'POST'
            )
           OR (
                action.action_code = 'store.update_configuration'
                AND action.resource_type = 'STORE'
                AND action.permission_code = 'store.write'
                AND action.scope_policy =
                    'PLATFORM_OR_RESOURCE_MERCHANT'
                AND action.http_method = 'PUT'
            )
           OR (
                action.action_code = 'store.activate'
                AND action.resource_type = 'STORE'
                AND action.permission_code = 'store.write'
                AND action.scope_policy =
                    'PLATFORM_OR_RESOURCE_MERCHANT'
                AND action.http_method = 'POST'
            )
    ) <> 4 THEN
        RAISE EXCEPTION 'Tenant mutation registry drifted';
    END IF;

    FOREACH v_function IN ARRAY ARRAY[
        'merchant.create_admin_merchant_v2(uuid,uuid,bytea,bytea,bytea,bytea,character varying,character varying,character varying,integer,text,inet,character varying,character varying)'::regprocedure,
        'merchant.create_admin_store_v2(uuid,uuid,bytea,bytea,bytea,bytea,character varying,character varying,character varying,character varying,character varying,integer,integer,integer,text,inet,character varying,character varying)'::regprocedure,
        'merchant.update_admin_merchant_configuration(uuid,uuid,bytea,bytea,bytea,bytea,character varying,character varying,character varying,character varying,integer,bigint,text,inet,character varying,character varying)'::regprocedure,
        'merchant.activate_admin_merchant(uuid,uuid,bytea,bytea,bytea,bytea,character varying,bigint,text,inet,character varying,character varying)'::regprocedure,
        'merchant.update_admin_store_configuration(uuid,uuid,bytea,bytea,bytea,bytea,character varying,character varying,character varying,character varying,character varying,character varying,integer,integer,integer,bigint,text,inet,character varying,character varying)'::regprocedure,
        'merchant.activate_admin_store(uuid,uuid,bytea,bytea,bytea,bytea,character varying,character varying,bigint,text,inet,character varying,character varying)'::regprocedure
    ]
    LOOP
        IF NOT has_function_privilege(
            'w2cpay_api',
            v_function,
            'EXECUTE'
        ) THEN
            RAISE EXCEPTION 'API lacks narrow function %', v_function;
        END IF;

        SELECT owner_role.rolname, procedure.prosecdef, procedure.proconfig
        INTO v_owner, v_security_definer, v_config
        FROM pg_catalog.pg_proc AS procedure
        JOIN pg_catalog.pg_roles AS owner_role
          ON owner_role.oid = procedure.proowner
        WHERE procedure.oid = v_function;

        IF v_owner <> 'w2cpay_state_owner'
           OR NOT v_security_definer
           OR (
               v_config IS DISTINCT FROM ARRAY[
                   'search_path=pg_catalog, merchant, infra, pg_temp',
                   'row_security=on'
               ]::text[]
               AND v_config IS DISTINCT FROM ARRAY[
                   'search_path=pg_catalog, merchant, pg_temp',
                   'row_security=on'
               ]::text[]
           ) THEN
            RAISE EXCEPTION
                'Tenant command function security context drifted: %',
                v_function;
        END IF;

        FOREACH v_role IN ARRAY ARRAY[
            'w2cpay_state_owner'::name,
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
                    'Non-API runtime role % can execute %',
                    v_role,
                    v_function;
            END IF;
        END LOOP;
    END LOOP;

    IF has_function_privilege(
        'w2cpay_api',
        'merchant.create_admin_merchant(uuid,uuid,bytea,bytea,bytea,bytea,character varying,character varying,character varying,integer,text,inet,character varying,character varying)'::regprocedure,
        'EXECUTE'
    ) OR has_function_privilege(
        'w2cpay_api',
        'merchant.execute_admin_tenant_configuration_command(character varying,uuid,uuid,bytea,bytea,bytea,bytea,character varying,character varying,character varying,character varying,character varying,character varying,character varying,integer,integer,integer,bigint,text,inet,character varying,character varying)'::regprocedure,
        'EXECUTE'
    ) THEN
        RAISE EXCEPTION 'API can bypass a v2/narrow wrapper';
    END IF;

    SELECT
        owner_role.rolname,
        procedure.prosecdef,
        procedure.proconfig,
        procedure.prosrc
    INTO v_owner, v_security_definer, v_config, v_helper_source
    FROM pg_catalog.pg_proc AS procedure
    JOIN pg_catalog.pg_roles AS owner_role
      ON owner_role.oid = procedure.proowner
    WHERE procedure.oid =
        'merchant.execute_admin_tenant_configuration_command(character varying,uuid,uuid,bytea,bytea,bytea,bytea,character varying,character varying,character varying,character varying,character varying,character varying,character varying,integer,integer,integer,bigint,text,inet,character varying,character varying)'::regprocedure;

    IF v_owner <> 'w2cpay_state_owner'
       OR v_security_definer
       OR v_config IS DISTINCT FROM ARRAY[
           'search_path=pg_catalog, auth, merchant, pricing, infra, audit, pg_temp',
           'row_security=on'
       ]::text[] THEN
        RAISE EXCEPTION
            'Internal tenant command helper must remain a fixed-context invoker';
    END IF;

    IF v_helper_source ~
           'v_resource_type[[:space:]]*=[[:space:]]*''MERCHANT''[[:space:]]+AND[[:space:]]+v_merchant\.'
       OR v_helper_source ~
           'v_resource_type[[:space:]]*=[[:space:]]*''STORE''[[:space:]]+AND[[:space:]]+v_store\.' THEN
        RAISE EXCEPTION
            'Conditional record access must use explicit resource branches';
    END IF;

    IF has_function_privilege(
        'w2cpay_api',
        'infra.is_valid_admin_tenant_response_snapshot(character varying,jsonb)'::regprocedure,
        'EXECUTE'
    ) OR has_function_privilege(
        'w2cpay_api',
        'infra.build_admin_tenant_response_snapshot(character varying,uuid)'::regprocedure,
        'EXECUTE'
    ) OR has_function_privilege(
        'w2cpay_api',
        'infra.reject_admin_response_snapshot_mutation()'::regprocedure,
        'EXECUTE'
    ) OR has_function_privilege(
        'w2cpay_api',
        'infra.capture_admin_command_response_snapshot()'::regprocedure,
        'EXECUTE'
    ) THEN
        RAISE EXCEPTION 'API can execute an internal snapshot helper';
    END IF;

    FOREACH v_internal_function IN ARRAY ARRAY[
        'infra.is_valid_admin_tenant_response_snapshot(character varying,jsonb)'::regprocedure,
        'infra.build_admin_tenant_response_snapshot(character varying,uuid)'::regprocedure,
        'infra.reject_admin_response_snapshot_mutation()'::regprocedure,
        'infra.capture_admin_command_response_snapshot()'::regprocedure
    ]
    LOOP
        FOREACH v_role IN ARRAY ARRAY[
            'w2cpay_api'::name,
            'w2cpay_auth'::name,
            'w2cpay_bootstrap'::name,
            'w2cpay_watcher'::name,
            'w2cpay_worker'::name,
            'w2cpay_readonly'::name
        ]
        LOOP
            IF has_function_privilege(
                v_role,
                v_internal_function,
                'EXECUTE'
            ) THEN
                RAISE EXCEPTION
                    'Runtime role % can execute internal snapshot helper %',
                    v_role,
                    v_internal_function;
            END IF;
        END LOOP;
    END LOOP;

    IF has_table_privilege(
        'w2cpay_api',
        'infra.admin_command_response_snapshots',
        'SELECT'
    ) OR has_table_privilege(
        'w2cpay_api',
        'infra.admin_command_response_snapshots',
        'INSERT'
    ) OR has_table_privilege(
        'w2cpay_state_owner',
        'infra.admin_command_response_snapshots',
        'INSERT'
    ) OR NOT has_table_privilege(
        'w2cpay_state_owner',
        'infra.admin_command_response_snapshots',
        'SELECT'
    ) OR NOT has_table_privilege(
        'w2cpay_backup',
        'infra.admin_command_response_snapshots',
        'SELECT'
    ) THEN
        RAISE EXCEPTION 'snapshot ACL is unsafe';
    END IF;

    IF (
        SELECT count(*)
        FROM pg_catalog.pg_attribute AS attribute
        WHERE attribute.attrelid =
              'infra.admin_command_response_snapshots'::regclass
          AND attribute.attnum > 0
          AND NOT attribute.attisdropped
    ) <> 4
       OR (
           SELECT count(*)
           FROM (
               VALUES
                   ('receipt_id', 'uuid', true, NULL::text),
                   (
                       'resource_type',
                       'character varying(32)',
                       true,
                       NULL::text
                   ),
                   ('response_payload', 'jsonb', true, NULL::text),
                   (
                       'created_at',
                       'timestamp with time zone',
                       true,
                       'statement_timestamp()'
                   )
           ) AS expected(
               column_name,
               data_type,
               is_not_null,
               default_expression
           )
           JOIN pg_catalog.pg_attribute AS attribute
             ON attribute.attrelid =
                'infra.admin_command_response_snapshots'::regclass
            AND attribute.attname = expected.column_name
            AND attribute.attnum > 0
            AND NOT attribute.attisdropped
           LEFT JOIN pg_catalog.pg_attrdef AS default_row
             ON default_row.adrelid = attribute.attrelid
            AND default_row.adnum = attribute.attnum
           WHERE pg_catalog.format_type(
                     attribute.atttypid,
                     attribute.atttypmod
                 ) = expected.data_type
             AND attribute.attnotnull = expected.is_not_null
             AND pg_catalog.pg_get_expr(
                     default_row.adbin,
                     default_row.adrelid
                 ) IS NOT DISTINCT FROM expected.default_expression
       ) <> 4 THEN
        RAISE EXCEPTION 'snapshot column shape drifted';
    END IF;

    IF (
        SELECT count(*)
        FROM pg_catalog.pg_constraint AS constraint_row
        WHERE constraint_row.conrelid =
              'infra.admin_command_response_snapshots'::regclass
    ) <> 4
       OR (
           SELECT count(*)
           FROM (
               VALUES
                   (
                       'admin_command_response_snapshots_pkey',
                       'p'::"char",
                       'PRIMARY KEY (receipt_id)'
                   ),
                   (
                       'admin_command_response_snapshots_receipt_id_fkey',
                       'f'::"char",
                       'FOREIGN KEY (receipt_id) REFERENCES ' ||
                       'infra.admin_command_idempotency(id) ' ||
                       'ON DELETE RESTRICT'
                   ),
                   (
                       'ck_admin_command_response_snapshots_resource',
                       'c'::"char",
                       'CHECK (resource_type::text = ANY ' ||
                       '(ARRAY[''MERCHANT''::character varying, ' ||
                       '''STORE''::character varying]::text[]))'
                   ),
                   (
                       'ck_admin_command_response_snapshots_payload',
                       'c'::"char",
                       'CHECK (' ||
                       'infra.is_valid_admin_tenant_response_snapshot(' ||
                       'resource_type, response_payload))'
                   )
           ) AS expected(
               constraint_name,
               constraint_type,
               constraint_definition
           )
           JOIN pg_catalog.pg_constraint AS constraint_row
             ON constraint_row.conrelid =
                'infra.admin_command_response_snapshots'::regclass
            AND constraint_row.conname = expected.constraint_name
           WHERE constraint_row.contype = expected.constraint_type
             AND constraint_row.convalidated
             AND NOT constraint_row.condeferrable
             AND NOT constraint_row.condeferred
             AND pg_catalog.pg_get_constraintdef(
                     constraint_row.oid,
                     true
                 ) = expected.constraint_definition
       ) <> 4 THEN
        RAISE EXCEPTION 'snapshot constraint shape drifted';
    END IF;

    IF NOT has_column_privilege(
        'w2cpay_state_owner',
        'auth.admin_step_up_actions',
        'created_at',
        'UPDATE'
    ) OR has_column_privilege(
        'w2cpay_state_owner',
        'auth.admin_step_up_actions',
        'permission_code',
        'UPDATE'
    ) OR has_column_privilege(
        'w2cpay_state_owner',
        'auth.admin_step_up_actions',
        'scope_policy',
        'UPDATE'
    ) OR has_column_privilege(
        'w2cpay_state_owner',
        'auth.admin_step_up_actions',
        'status',
        'UPDATE'
    ) THEN
        RAISE EXCEPTION 'action registry row-lock ACL is unsafe';
    END IF;
END
$shape_and_acl$;

BEGIN;

SET ROLE w2cpay_table_owner;

INSERT INTO pricing.currencies (
    id, code, kind, name, display_decimals, calculation_decimals,
    status
) VALUES
    (
        '00000000-0000-7000-8000-000000001901'::uuid,
        'T19F', 'FIAT', 'Tenant 19 Fiat', 2, 8, 'ACTIVE'
    ),
    (
        '00000000-0000-7000-8000-000000001902'::uuid,
        'T19C', 'CRYPTO', 'Tenant 19 Crypto', 6, 18, 'ACTIVE'
    ),
    (
        '00000000-0000-7000-8000-000000001903'::uuid,
        'T19D', 'FIAT', 'Tenant 19 Disabled', 2, 8, 'DISABLED'
    );

INSERT INTO auth.users (
    id, username, email, password_hash, role, status,
    two_factor_enabled, credential_version
) VALUES (
    '00000000-0000-7000-8000-000000001910'::uuid,
    'tenant_admin_19',
    'tenant-admin-19@example.invalid',
    '$argon2id$v=19$m=65536,t=3,p=2$0123456789012345$01234567890123456789012345678901',
    'SUPER_ADMIN', 'ACTIVE', true, 1
);

INSERT INTO auth.auth_sessions (
    id, user_id, family_id, status, mfa_satisfied_at,
    expires_at, credential_version
) VALUES (
    '00000000-0000-7000-8000-000000001911'::uuid,
    '00000000-0000-7000-8000-000000001910'::uuid,
    '00000000-0000-7000-8000-000000001912'::uuid,
    'ACTIVE', transaction_timestamp() - interval '1 minute',
    transaction_timestamp() + interval '1 hour', 1
);

INSERT INTO auth.user_mfa_methods (
    id, user_id, method_type, secret_ciphertext, secret_nonce,
    secret_key_version, status, verified_at
) VALUES (
    '00000000-0000-7000-8000-000000001913'::uuid,
    '00000000-0000-7000-8000-000000001910'::uuid,
    'TOTP', decode(repeat('19', 40), 'hex'),
    decode(repeat('29', 12), 'hex'), 1, 'ACTIVE',
    transaction_timestamp() - interval '2 minutes'
);

INSERT INTO auth.user_role_bindings (
    user_id, role_id, merchant_id, scope
)
SELECT
    '00000000-0000-7000-8000-000000001910'::uuid,
    role_row.id, NULL, '{}'::jsonb
FROM auth.roles AS role_row
WHERE role_row.code = 'SUPER_ADMIN';

SELECT pg_temp.seed_step_up_grant(
    '00000000-0000-7000-8000-000000001910'::uuid,
    '00000000-0000-7000-8000-000000001911'::uuid,
    '00000000-0000-7000-8000-000000001913'::uuid,
    'merchant.create',
    'MERCHANT_COLLECTION',
    'bb05e80a-6b7e-4bda-967e-176c350c3046'::uuid,
    'POST',
    '/api/admin/v1/merchants',
    decode(repeat('11', 32), 'hex'),
    decode(repeat('12', 32), 'hex'),
    decode(repeat('13', 32), 'hex'),
    '203.0.113.19'::inet
);

RESET ROLE;
SET ROLE w2cpay_api;

SELECT *
FROM merchant.create_admin_merchant_v2(
    '00000000-0000-7000-8000-000000001910'::uuid,
    '00000000-0000-7000-8000-000000001911'::uuid,
    decode(repeat('12', 32), 'hex'),
    decode(repeat('13', 32), 'hex'),
    decode(repeat('11', 32), 'hex'),
    decode(repeat('14', 32), 'hex'),
    'Tenant Nineteen',
    'UTC',
    'T19F',
    25,
    'create Merchant for v19 test',
    '203.0.113.19'::inet,
    'sql017',
    'sql017:create-merchant'
)
\gset merchant_create_

SELECT pg_temp.assert_true(
    :'merchant_create_result_status' = 'CREATED'
    AND :'merchant_create_result_tenant_status' = 'DISABLED'
    AND :'merchant_create_result_version'::bigint = 1,
    'create-v2 Merchant did not return immutable v1'
);

RESET ROLE;
SET ROLE w2cpay_table_owner;

SELECT id AS merchant_id
FROM merchant.merchants
WHERE merchant_no = :'merchant_create_result_merchant_no'
\gset tenant_

SELECT pg_temp.seed_step_up_grant(
    '00000000-0000-7000-8000-000000001910'::uuid,
    '00000000-0000-7000-8000-000000001911'::uuid,
    '00000000-0000-7000-8000-000000001913'::uuid,
    'store.create',
    'MERCHANT',
    :'tenant_merchant_id'::uuid,
    'POST',
    '/api/admin/v1/merchants/{merchant_no}/stores',
    decode(repeat('21', 32), 'hex'),
    decode(repeat('22', 32), 'hex'),
    decode(repeat('23', 32), 'hex'),
    '203.0.113.19'::inet
);

RESET ROLE;
SET ROLE w2cpay_api;

SELECT *
FROM merchant.create_admin_store_v2(
    '00000000-0000-7000-8000-000000001910'::uuid,
    '00000000-0000-7000-8000-000000001911'::uuid,
    decode(repeat('22', 32), 'hex'),
    decode(repeat('23', 32), 'hex'),
    decode(repeat('21', 32), 'hex'),
    decode(repeat('24', 32), 'hex'),
    :'merchant_create_result_merchant_no',
    'Tenant Store Nineteen',
    'shop19.example.com',
    'T19F',
    'SHARED_EXACT',
    900,
    86400,
    10,
    'create Store for v19 test',
    '203.0.113.19'::inet,
    'sql017',
    'sql017:create-store'
)
\gset store_create_

SELECT pg_temp.assert_true(
    :'store_create_result_status' = 'CREATED'
    AND :'store_create_result_tenant_status' = 'DISABLED'
    AND :'store_create_result_version'::bigint = 1,
    'create-v2 Store did not return immutable v1'
);

RESET ROLE;
SET ROLE w2cpay_table_owner;

SELECT id AS store_id
FROM merchant.stores
WHERE merchant_id = :'tenant_merchant_id'::uuid
  AND store_no = :'store_create_result_store_no'
\gset tenant_

-- Store activation before its parent Merchant is ACTIVE must fail without
-- consuming the proof or retaining receipt/Audit state.
SELECT pg_temp.seed_step_up_grant(
    '00000000-0000-7000-8000-000000001910'::uuid,
    '00000000-0000-7000-8000-000000001911'::uuid,
    '00000000-0000-7000-8000-000000001913'::uuid,
    'store.activate', 'STORE', :'tenant_store_id'::uuid,
    'POST',
    '/api/admin/v1/merchants/{merchant_no}/stores/{store_no}/actions/activate',
    decode(repeat('31', 32), 'hex'),
    decode(repeat('32', 32), 'hex'),
    decode(repeat('33', 32), 'hex'),
    '203.0.113.19'::inet
) AS blocked_store_grant_id
\gset blocked_

RESET ROLE;
SET ROLE w2cpay_api;

SELECT *
FROM merchant.activate_admin_store(
    '00000000-0000-7000-8000-000000001910'::uuid,
    '00000000-0000-7000-8000-000000001911'::uuid,
    decode(repeat('32', 32), 'hex'),
    decode(repeat('33', 32), 'hex'),
    decode(repeat('31', 32), 'hex'),
    decode(repeat('34', 32), 'hex'),
    :'merchant_create_result_merchant_no',
    :'store_create_result_store_no',
    1,
    'parent readiness negative test',
    '203.0.113.19'::inet,
    'sql017',
    'sql017:blocked-store-activate'
)
\gset blocked_result_

SELECT pg_temp.assert_true(
    :'blocked_result_result_status' = 'NOT_READY',
    'Store activated under a disabled Merchant'
);

RESET ROLE;
SET ROLE w2cpay_table_owner;

SELECT pg_temp.assert_true(
    (SELECT status = 'ACTIVE'
     FROM auth.admin_step_up_grants
     WHERE id = :'blocked_blocked_store_grant_id'::uuid)
    AND NOT EXISTS (
        SELECT 1
        FROM infra.admin_command_idempotency
        WHERE idempotency_key_hash = decode(repeat('34', 32), 'hex')
    )
    AND NOT EXISTS (
        SELECT 1
        FROM audit.audit_logs
        WHERE request_id = 'sql017:blocked-store-activate'
    ),
    'failed readiness command retained side effects'
);

-- Merchant configuration update.
SELECT pg_temp.seed_step_up_grant(
    '00000000-0000-7000-8000-000000001910'::uuid,
    '00000000-0000-7000-8000-000000001911'::uuid,
    '00000000-0000-7000-8000-000000001913'::uuid,
    'merchant.update_configuration', 'MERCHANT',
    :'tenant_merchant_id'::uuid, 'PUT',
    '/api/admin/v1/merchants/{merchant_no}',
    decode(repeat('41', 32), 'hex'),
    decode(repeat('42', 32), 'hex'),
    decode(repeat('43', 32), 'hex'),
    '203.0.113.19'::inet
);

RESET ROLE;
SET ROLE w2cpay_api;

SELECT *
FROM merchant.update_admin_merchant_configuration(
    '00000000-0000-7000-8000-000000001910'::uuid,
    '00000000-0000-7000-8000-000000001911'::uuid,
    decode(repeat('42', 32), 'hex'),
    decode(repeat('43', 32), 'hex'),
    decode(repeat('41', 32), 'hex'),
    decode(repeat('44', 32), 'hex'),
    :'merchant_create_result_merchant_no',
    'Tenant Nineteen Updated',
    'Asia/Shanghai',
    'T19C',
    50,
    1,
    'update Merchant configuration',
    '203.0.113.19'::inet,
    'sql017',
    'sql017:update-merchant'
)
\gset merchant_update_

SELECT pg_temp.assert_true(
    :'merchant_update_result_status' = 'UPDATED'
    AND :'merchant_update_result_tenant_status' = 'DISABLED'
    AND :'merchant_update_result_version'::bigint = 2
    AND :'merchant_update_result_default_pricing_currency_kind' = 'CRYPTO',
    'Merchant configuration update failed'
);

-- Exact replay returns its immutable v2 response and adds no second Audit row.
SELECT *
FROM merchant.update_admin_merchant_configuration(
    '00000000-0000-7000-8000-000000001910'::uuid,
    '00000000-0000-7000-8000-000000001911'::uuid,
    decode(repeat('42', 32), 'hex'),
    decode(repeat('43', 32), 'hex'),
    decode(repeat('41', 32), 'hex'),
    decode(repeat('44', 32), 'hex'),
    :'merchant_create_result_merchant_no',
    'Tenant Nineteen Updated',
    'Asia/Shanghai',
    'T19C',
    50,
    1,
    'update Merchant configuration',
    '203.0.113.19'::inet,
    'sql017',
    'sql017:update-merchant'
)
\gset merchant_replay_

SELECT pg_temp.assert_true(
    :'merchant_replay_result_status' = 'REPLAYED'
    AND :'merchant_replay_result_replayed'::boolean
    AND :'merchant_replay_result_version'::bigint = 2,
    'Merchant update replay drifted'
);

-- A completed receipt is not an authorization cache. Revoking live RBAC must
-- reject the otherwise exact replay without changing the immutable receipt.
RESET ROLE;
SET ROLE w2cpay_table_owner;

DELETE FROM auth.user_role_bindings
WHERE user_id = '00000000-0000-7000-8000-000000001910'::uuid;

RESET ROLE;
SET ROLE w2cpay_api;

SELECT *
FROM merchant.update_admin_merchant_configuration(
    '00000000-0000-7000-8000-000000001910'::uuid,
    '00000000-0000-7000-8000-000000001911'::uuid,
    decode(repeat('42', 32), 'hex'),
    decode(repeat('43', 32), 'hex'),
    decode(repeat('41', 32), 'hex'),
    decode(repeat('44', 32), 'hex'),
    :'merchant_create_result_merchant_no',
    'Tenant Nineteen Updated',
    'Asia/Shanghai',
    'T19C',
    50,
    1,
    'update Merchant configuration',
    '203.0.113.19'::inet,
    'sql017',
    'sql017:update-merchant'
)
\gset merchant_rbac_replay_

SELECT pg_temp.assert_true(
    :'merchant_rbac_replay_result_status' = 'REJECTED'
    AND NOT :'merchant_rbac_replay_result_replayed'::boolean,
    'Replay ignored live RBAC revocation'
);

RESET ROLE;
SET ROLE w2cpay_table_owner;

INSERT INTO auth.user_role_bindings (
    user_id, role_id, merchant_id, scope
)
SELECT
    '00000000-0000-7000-8000-000000001910'::uuid,
    role_row.id, NULL, '{}'::jsonb
FROM auth.roles AS role_row
WHERE role_row.code = 'SUPER_ADMIN';

RESET ROLE;
SET ROLE w2cpay_api;

-- Same target/route/key with a different raw body is a stable conflict and
-- does not append another Audit row.
SELECT *
FROM merchant.update_admin_merchant_configuration(
    '00000000-0000-7000-8000-000000001910'::uuid,
    '00000000-0000-7000-8000-000000001911'::uuid,
    decode(repeat('42', 32), 'hex'),
    decode(repeat('43', 32), 'hex'),
    decode(repeat('45', 32), 'hex'),
    decode(repeat('44', 32), 'hex'),
    :'merchant_create_result_merchant_no',
    'Tenant Nineteen Updated',
    'Asia/Shanghai',
    'T19C',
    50,
    1,
    'different request body',
    '203.0.113.19'::inet,
    'sql017',
    'sql017:update-merchant-conflict'
)
\gset merchant_idem_conflict_

SELECT pg_temp.assert_true(
    :'merchant_idem_conflict_result_status' =
        'IDEMPOTENCY_CONFLICT',
    'same idempotency key accepted a different body'
);

RESET ROLE;
SET ROLE w2cpay_table_owner;

SELECT pg_temp.assert_true(
    (SELECT count(*) = 1
     FROM audit.audit_logs
     WHERE request_id = 'sql017:update-merchant')
    AND (
        SELECT snapshot.response_payload = audit_row.new_data
        FROM infra.admin_command_idempotency AS receipt
        JOIN infra.admin_command_response_snapshots AS snapshot
          ON snapshot.receipt_id = receipt.id
        JOIN audit.audit_logs AS audit_row
          ON audit_row.admin_step_up_grant_id =
             receipt.admin_step_up_grant_id
        WHERE receipt.idempotency_key_hash =
              decode(repeat('44', 32), 'hex')
    ),
    'Merchant update Audit/snapshot evidence is not exact'
);

-- A disabled pricing currency must fail and roll back proof, receipt and Audit.
SELECT pg_temp.seed_step_up_grant(
    '00000000-0000-7000-8000-000000001910'::uuid,
    '00000000-0000-7000-8000-000000001911'::uuid,
    '00000000-0000-7000-8000-000000001913'::uuid,
    'merchant.update_configuration', 'MERCHANT',
    :'tenant_merchant_id'::uuid, 'PUT',
    '/api/admin/v1/merchants/{merchant_no}',
    decode(repeat('46', 32), 'hex'),
    decode(repeat('47', 32), 'hex'),
    decode(repeat('48', 32), 'hex'),
    '203.0.113.19'::inet
) AS unavailable_currency_grant_id
\gset unavailable_

RESET ROLE;
SET ROLE w2cpay_api;

SELECT *
FROM merchant.update_admin_merchant_configuration(
    '00000000-0000-7000-8000-000000001910'::uuid,
    '00000000-0000-7000-8000-000000001911'::uuid,
    decode(repeat('47', 32), 'hex'),
    decode(repeat('48', 32), 'hex'),
    decode(repeat('46', 32), 'hex'),
    decode(repeat('49', 32), 'hex'),
    :'merchant_create_result_merchant_no',
    'Unavailable Currency Attempt',
    'UTC',
    'T19D',
    0,
    2,
    'disabled currency negative test',
    '203.0.113.19'::inet,
    'sql017',
    'sql017:disabled-currency'
)
\gset unavailable_result_

SELECT pg_temp.assert_true(
    :'unavailable_result_result_status' =
        'PRICING_CURRENCY_UNAVAILABLE',
    'disabled pricing currency was accepted'
);

RESET ROLE;
SET ROLE w2cpay_table_owner;

SELECT pg_temp.assert_true(
    (SELECT status = 'ACTIVE'
     FROM auth.admin_step_up_grants
     WHERE id = :'unavailable_unavailable_currency_grant_id'::uuid)
    AND NOT EXISTS (
        SELECT 1
        FROM infra.admin_command_idempotency
        WHERE idempotency_key_hash = decode(repeat('49', 32), 'hex')
    )
    AND NOT EXISTS (
        SELECT 1
        FROM audit.audit_logs
        WHERE request_id = 'sql017:disabled-currency'
    )
    AND (
        SELECT version = 2 AND name = 'Tenant Nineteen Updated'
        FROM merchant.merchants
        WHERE id = :'tenant_merchant_id'::uuid
    ),
    'pricing failure retained command side effects'
);

-- Merchant activation.
SELECT pg_temp.seed_step_up_grant(
    '00000000-0000-7000-8000-000000001910'::uuid,
    '00000000-0000-7000-8000-000000001911'::uuid,
    '00000000-0000-7000-8000-000000001913'::uuid,
    'merchant.activate', 'MERCHANT', :'tenant_merchant_id'::uuid,
    'POST',
    '/api/admin/v1/merchants/{merchant_no}/actions/activate',
    decode(repeat('51', 32), 'hex'),
    decode(repeat('52', 32), 'hex'),
    decode(repeat('53', 32), 'hex'),
    '203.0.113.19'::inet
);

RESET ROLE;
SET ROLE w2cpay_api;

SELECT *
FROM merchant.activate_admin_merchant(
    '00000000-0000-7000-8000-000000001910'::uuid,
    '00000000-0000-7000-8000-000000001911'::uuid,
    decode(repeat('52', 32), 'hex'),
    decode(repeat('53', 32), 'hex'),
    decode(repeat('51', 32), 'hex'),
    decode(repeat('54', 32), 'hex'),
    :'merchant_create_result_merchant_no',
    2,
    'activate Merchant',
    '203.0.113.19'::inet,
    'sql017',
    'sql017:activate-merchant'
)
\gset merchant_activate_

SELECT pg_temp.assert_true(
    :'merchant_activate_result_status' = 'ACTIVATED'
    AND :'merchant_activate_result_tenant_status' = 'ACTIVE'
    AND :'merchant_activate_result_version'::bigint = 3,
    'Merchant activation failed'
);

-- Store update and activation now that its parent is ACTIVE.
RESET ROLE;
SET ROLE w2cpay_table_owner;

SELECT pg_temp.seed_step_up_grant(
    '00000000-0000-7000-8000-000000001910'::uuid,
    '00000000-0000-7000-8000-000000001911'::uuid,
    '00000000-0000-7000-8000-000000001913'::uuid,
    'store.update_configuration', 'STORE',
    :'tenant_store_id'::uuid, 'PUT',
    '/api/admin/v1/merchants/{merchant_no}/stores/{store_no}',
    decode(repeat('55', 32), 'hex'),
    decode(repeat('56', 32), 'hex'),
    decode(repeat('57', 32), 'hex'),
    '203.0.113.19'::inet
) AS invalid_store_grant_id
\gset invalid_store_

RESET ROLE;
SET ROLE w2cpay_api;

SELECT result_status AS bad_trailing_label_status
FROM merchant.update_admin_store_configuration(
    '00000000-0000-7000-8000-000000001910'::uuid,
    '00000000-0000-7000-8000-000000001911'::uuid,
    decode(repeat('56', 32), 'hex'),
    decode(repeat('57', 32), 'hex'),
    decode(repeat('55', 32), 'hex'),
    decode(repeat('58', 32), 'hex'),
    :'merchant_create_result_merchant_no',
    :'store_create_result_store_no',
    'Invalid Store', 'bad-.example.com', 'T19C',
    'SHARED_EXACT', 900, 86400, 0, 1,
    'invalid trailing label',
    '203.0.113.19'::inet, 'sql017', 'sql017:invalid-store'
)
\gset invalid_one_

SELECT result_status AS bad_leading_label_status
FROM merchant.update_admin_store_configuration(
    '00000000-0000-7000-8000-000000001910'::uuid,
    '00000000-0000-7000-8000-000000001911'::uuid,
    decode(repeat('56', 32), 'hex'),
    decode(repeat('57', 32), 'hex'),
    decode(repeat('55', 32), 'hex'),
    decode(repeat('58', 32), 'hex'),
    :'merchant_create_result_merchant_no',
    :'store_create_result_store_no',
    'Invalid Store', '-bad.example.com', 'T19C',
    'SHARED_EXACT', 900, 86400, 0, 1,
    'invalid leading label',
    '203.0.113.19'::inet, 'sql017', 'sql017:invalid-store'
)
\gset invalid_two_

SELECT result_status AS long_label_status
FROM merchant.update_admin_store_configuration(
    '00000000-0000-7000-8000-000000001910'::uuid,
    '00000000-0000-7000-8000-000000001911'::uuid,
    decode(repeat('56', 32), 'hex'),
    decode(repeat('57', 32), 'hex'),
    decode(repeat('55', 32), 'hex'),
    decode(repeat('58', 32), 'hex'),
    :'merchant_create_result_merchant_no',
    :'store_create_result_store_no',
    'Invalid Store', repeat('a', 64) || '.example.com', 'T19C',
    'SHARED_EXACT', 900, 86400, 0, 1,
    'overlong domain label',
    '203.0.113.19'::inet, 'sql017', 'sql017:invalid-store'
)
\gset invalid_three_

SELECT result_status AS null_mode_status
FROM merchant.update_admin_store_configuration(
    '00000000-0000-7000-8000-000000001910'::uuid,
    '00000000-0000-7000-8000-000000001911'::uuid,
    decode(repeat('56', 32), 'hex'),
    decode(repeat('57', 32), 'hex'),
    decode(repeat('55', 32), 'hex'),
    decode(repeat('58', 32), 'hex'),
    :'merchant_create_result_merchant_no',
    :'store_create_result_store_no',
    'Invalid Store', 'valid.example.com', 'T19C',
    NULL::varchar, 900, 86400, 0, 1,
    'null matching mode',
    '203.0.113.19'::inet, 'sql017', 'sql017:invalid-store'
)
\gset invalid_four_

SELECT pg_temp.assert_true(
    :'invalid_one_bad_trailing_label_status' = 'INVALID_INPUT'
    AND :'invalid_two_bad_leading_label_status' = 'INVALID_INPUT'
    AND :'invalid_three_long_label_status' = 'INVALID_INPUT'
    AND :'invalid_four_null_mode_status' = 'INVALID_INPUT',
    'Store domain/matching validation accepted malformed input'
);

RESET ROLE;
SET ROLE w2cpay_table_owner;

SELECT pg_temp.assert_true(
    (SELECT status = 'ACTIVE'
     FROM auth.admin_step_up_grants
     WHERE id = :'invalid_store_invalid_store_grant_id'::uuid)
    AND NOT EXISTS (
        SELECT 1
        FROM infra.admin_command_idempotency
        WHERE idempotency_key_hash = decode(repeat('58', 32), 'hex')
    )
    AND NOT EXISTS (
        SELECT 1
        FROM audit.audit_logs
        WHERE request_id = 'sql017:invalid-store'
    )
    AND (
        SELECT version = 1
           AND name = 'Tenant Store Nineteen'
           AND domain = 'shop19.example.com'
        FROM merchant.stores
        WHERE id = :'tenant_store_id'::uuid
    ),
    'invalid Store input retained command side effects'
);

SELECT pg_temp.seed_step_up_grant(
    '00000000-0000-7000-8000-000000001910'::uuid,
    '00000000-0000-7000-8000-000000001911'::uuid,
    '00000000-0000-7000-8000-000000001913'::uuid,
    'store.update_configuration', 'STORE',
    :'tenant_store_id'::uuid, 'PUT',
    '/api/admin/v1/merchants/{merchant_no}/stores/{store_no}',
    decode(repeat('61', 32), 'hex'),
    decode(repeat('62', 32), 'hex'),
    decode(repeat('63', 32), 'hex'),
    '203.0.113.19'::inet
);

RESET ROLE;
SET ROLE w2cpay_api;

SELECT *
FROM merchant.update_admin_store_configuration(
    '00000000-0000-7000-8000-000000001910'::uuid,
    '00000000-0000-7000-8000-000000001911'::uuid,
    decode(repeat('62', 32), 'hex'),
    decode(repeat('63', 32), 'hex'),
    decode(repeat('61', 32), 'hex'),
    decode(repeat('64', 32), 'hex'),
    :'merchant_create_result_merchant_no',
    :'store_create_result_store_no',
    'Tenant Store Updated',
    'pay19.example.com',
    'T19C',
    'EXCLUSIVE_ADDRESS',
    1200,
    172800,
    30,
    1,
    'update Store configuration',
    '203.0.113.19'::inet,
    'sql017',
    'sql017:update-store'
)
\gset store_update_

SELECT pg_temp.assert_true(
    :'store_update_result_status' = 'UPDATED'
    AND :'store_update_result_tenant_status' = 'DISABLED'
    AND :'store_update_result_version'::bigint = 2
    AND :'store_update_result_matching_mode' = 'EXCLUSIVE_ADDRESS',
    'Store configuration update failed'
);

RESET ROLE;
SET ROLE w2cpay_table_owner;

-- Regression: both the Merchant and Store update wrappers must traverse their
-- own assigned record branch and produce exact immutable evidence.
SELECT pg_temp.assert_true(
    (
        SELECT count(*) = 2
        FROM audit.audit_logs
        WHERE request_id IN (
            'sql017:update-merchant',
            'sql017:update-store'
        )
          AND action IN (
              'merchant.update_configuration',
              'store.update_configuration'
          )
    )
    AND (
        SELECT snapshot.response_payload = audit_row.new_data
           AND audit_row.resource_type = 'STORE'
        FROM infra.admin_command_idempotency AS receipt
        JOIN infra.admin_command_response_snapshots AS snapshot
          ON snapshot.receipt_id = receipt.id
        JOIN audit.audit_logs AS audit_row
          ON audit_row.admin_step_up_grant_id =
             receipt.admin_step_up_grant_id
        WHERE receipt.idempotency_key_hash =
              decode(repeat('64', 32), 'hex')
    ),
    'Merchant/Store record branches did not produce exact wrapper evidence'
);

SELECT pg_temp.seed_step_up_grant(
    '00000000-0000-7000-8000-000000001910'::uuid,
    '00000000-0000-7000-8000-000000001911'::uuid,
    '00000000-0000-7000-8000-000000001913'::uuid,
    'store.activate', 'STORE', :'tenant_store_id'::uuid,
    'POST',
    '/api/admin/v1/merchants/{merchant_no}/stores/{store_no}/actions/activate',
    decode(repeat('71', 32), 'hex'),
    decode(repeat('72', 32), 'hex'),
    decode(repeat('73', 32), 'hex'),
    '203.0.113.19'::inet
);

RESET ROLE;
SET ROLE w2cpay_api;

SELECT *
FROM merchant.activate_admin_store(
    '00000000-0000-7000-8000-000000001910'::uuid,
    '00000000-0000-7000-8000-000000001911'::uuid,
    decode(repeat('72', 32), 'hex'),
    decode(repeat('73', 32), 'hex'),
    decode(repeat('71', 32), 'hex'),
    decode(repeat('74', 32), 'hex'),
    :'merchant_create_result_merchant_no',
    :'store_create_result_store_no',
    2,
    'activate Store administratively',
    '203.0.113.19'::inet,
    'sql017',
    'sql017:activate-store'
)
\gset store_activate_

SELECT pg_temp.assert_true(
    :'store_activate_result_status' = 'ACTIVATED'
    AND :'store_activate_result_tenant_status' = 'ACTIVE'
    AND :'store_activate_result_version'::bigint = 3,
    'Store activation failed'
);

RESET ROLE;
SET ROLE w2cpay_table_owner;

SELECT pg_temp.seed_step_up_grant(
    '00000000-0000-7000-8000-000000001910'::uuid,
    '00000000-0000-7000-8000-000000001911'::uuid,
    '00000000-0000-7000-8000-000000001913'::uuid,
    'store.update_configuration', 'STORE',
    :'tenant_store_id'::uuid, 'PUT',
    '/api/admin/v1/merchants/{merchant_no}/stores/{store_no}',
    decode(repeat('81', 32), 'hex'),
    decode(repeat('82', 32), 'hex'),
    decode(repeat('83', 32), 'hex'),
    '203.0.113.19'::inet
) AS version_conflict_grant_id
\gset version_

SELECT pg_temp.seed_step_up_grant(
    '00000000-0000-7000-8000-000000001910'::uuid,
    '00000000-0000-7000-8000-000000001911'::uuid,
    '00000000-0000-7000-8000-000000001913'::uuid,
    'store.update_configuration', 'STORE',
    :'tenant_store_id'::uuid, 'PUT',
    '/api/admin/v1/merchants/{merchant_no}/stores/{store_no}',
    decode(repeat('85', 32), 'hex'),
    decode(repeat('86', 32), 'hex'),
    decode(repeat('87', 32), 'hex'),
    '203.0.113.19'::inet
) AS invalid_state_grant_id
\gset state_

RESET ROLE;
SET ROLE w2cpay_api;

SELECT result_status AS version_status
FROM merchant.update_admin_store_configuration(
    '00000000-0000-7000-8000-000000001910'::uuid,
    '00000000-0000-7000-8000-000000001911'::uuid,
    decode(repeat('82', 32), 'hex'),
    decode(repeat('83', 32), 'hex'),
    decode(repeat('81', 32), 'hex'),
    decode(repeat('84', 32), 'hex'),
    :'merchant_create_result_merchant_no',
    :'store_create_result_store_no',
    'Conflict Store', 'conflict.example.com', 'T19C',
    'SHARED_EXACT', 900, 86400, 0, 2,
    'version conflict test',
    '203.0.113.19'::inet, 'sql017', 'sql017:version-conflict'
)
\gset version_result_

SELECT result_status AS state_status
FROM merchant.update_admin_store_configuration(
    '00000000-0000-7000-8000-000000001910'::uuid,
    '00000000-0000-7000-8000-000000001911'::uuid,
    decode(repeat('86', 32), 'hex'),
    decode(repeat('87', 32), 'hex'),
    decode(repeat('85', 32), 'hex'),
    decode(repeat('88', 32), 'hex'),
    :'merchant_create_result_merchant_no',
    :'store_create_result_store_no',
    'State Store', 'state.example.com', 'T19C',
    'SHARED_EXACT', 900, 86400, 0, 3,
    'invalid state test',
    '203.0.113.19'::inet, 'sql017', 'sql017:invalid-state'
)
\gset state_result_

SELECT pg_temp.assert_true(
    :'version_result_version_status' = 'VERSION_CONFLICT'
    AND :'state_result_state_status' = 'INVALID_STATE',
    'version/state guards returned the wrong outcome'
);

RESET ROLE;
SET ROLE w2cpay_table_owner;

SELECT pg_temp.assert_true(
    (SELECT status = 'ACTIVE'
     FROM auth.admin_step_up_grants
     WHERE id = :'version_version_conflict_grant_id'::uuid)
    AND
    (SELECT status = 'ACTIVE'
     FROM auth.admin_step_up_grants
     WHERE id = :'state_invalid_state_grant_id'::uuid)
    AND NOT EXISTS (
        SELECT 1
        FROM infra.admin_command_idempotency
        WHERE idempotency_key_hash IN (
            decode(repeat('84', 32), 'hex'),
            decode(repeat('88', 32), 'hex')
        )
    )
    AND NOT EXISTS (
        SELECT 1
        FROM audit.audit_logs
        WHERE request_id IN (
            'sql017:version-conflict',
            'sql017:invalid-state'
        )
    )
    AND (
        SELECT status = 'ACTIVE'
           AND version = 3
           AND name = 'Tenant Store Updated'
        FROM merchant.stores
        WHERE id = :'tenant_store_id'::uuid
    ),
    'version/state failure retained command side effects'
);

DO $snapshot_immutable$
DECLARE
    v_denied boolean;
BEGIN
    v_denied := false;
    BEGIN
        UPDATE infra.admin_command_response_snapshots
        SET response_payload = response_payload;
    EXCEPTION WHEN object_not_in_prerequisite_state THEN
        v_denied := true;
    END;
    IF NOT v_denied THEN
        RAISE EXCEPTION 'snapshot UPDATE was not rejected';
    END IF;

    v_denied := false;
    BEGIN
        DELETE FROM infra.admin_command_response_snapshots;
    EXCEPTION WHEN object_not_in_prerequisite_state THEN
        v_denied := true;
    END;
    IF NOT v_denied THEN
        RAISE EXCEPTION 'snapshot DELETE was not rejected';
    END IF;
END
$snapshot_immutable$;

RESET ROLE;
SET ROLE w2cpay_api;

-- Original create replays must remain DISABLED/version 1 after mutation.
SELECT *
FROM merchant.create_admin_merchant_v2(
    '00000000-0000-7000-8000-000000001910'::uuid,
    '00000000-0000-7000-8000-000000001911'::uuid,
    decode(repeat('12', 32), 'hex'),
    decode(repeat('13', 32), 'hex'),
    decode(repeat('11', 32), 'hex'),
    decode(repeat('14', 32), 'hex'),
    'Tenant Nineteen',
    'UTC',
    'T19F',
    25,
    'create Merchant for v19 test',
    '203.0.113.19'::inet,
    'sql017',
    'sql017:create-merchant'
)
\gset merchant_create_replay_

SELECT *
FROM merchant.create_admin_store_v2(
    '00000000-0000-7000-8000-000000001910'::uuid,
    '00000000-0000-7000-8000-000000001911'::uuid,
    decode(repeat('22', 32), 'hex'),
    decode(repeat('23', 32), 'hex'),
    decode(repeat('21', 32), 'hex'),
    decode(repeat('24', 32), 'hex'),
    :'merchant_create_result_merchant_no',
    'Tenant Store Nineteen',
    'shop19.example.com',
    'T19F',
    'SHARED_EXACT',
    900,
    86400,
    10,
    'create Store for v19 test',
    '203.0.113.19'::inet,
    'sql017',
    'sql017:create-store'
)
\gset store_create_replay_

SELECT pg_temp.assert_true(
    :'merchant_create_replay_result_status' = 'REPLAYED'
    AND :'merchant_create_replay_result_tenant_status' = 'DISABLED'
    AND :'merchant_create_replay_result_version'::bigint = 1
    AND :'store_create_replay_result_status' = 'REPLAYED'
    AND :'store_create_replay_result_tenant_status' = 'DISABLED'
    AND :'store_create_replay_result_version'::bigint = 1,
    'create replay drifted after Tenant mutation'
);

RESET ROLE;
ROLLBACK;

-- Security-monotonic v19 -> v18 -> v19 round-trip.
BEGIN;
SET ROLE w2cpay_table_owner;

INSERT INTO auth.users (
    id, username, email, password_hash, role, status,
    two_factor_enabled, credential_version
) VALUES (
    '00000000-0000-7000-8000-000000001920'::uuid,
    'tenant_downgrade_19',
    'tenant-downgrade-19@example.invalid',
    '$argon2id$v=19$m=65536,t=3,p=2$0123456789012345$01234567890123456789012345678901',
    'SUPER_ADMIN', 'ACTIVE', true, 1
);

INSERT INTO auth.auth_sessions (
    id, user_id, family_id, status, mfa_satisfied_at,
    expires_at, credential_version
) VALUES (
    '00000000-0000-7000-8000-000000001921'::uuid,
    '00000000-0000-7000-8000-000000001920'::uuid,
    '00000000-0000-7000-8000-000000001922'::uuid,
    'ACTIVE', transaction_timestamp() - interval '1 minute',
    transaction_timestamp() + interval '1 hour', 1
);

INSERT INTO auth.user_mfa_methods (
    id, user_id, method_type, secret_ciphertext, secret_nonce,
    secret_key_version, status, verified_at
) VALUES (
    '00000000-0000-7000-8000-000000001923'::uuid,
    '00000000-0000-7000-8000-000000001920'::uuid,
    'TOTP', decode(repeat('19', 40), 'hex'),
    decode(repeat('29', 12), 'hex'), 1, 'ACTIVE',
    transaction_timestamp() - interval '2 minutes'
);

SELECT pg_temp.seed_step_up_grant(
    '00000000-0000-7000-8000-000000001920'::uuid,
    '00000000-0000-7000-8000-000000001921'::uuid,
    '00000000-0000-7000-8000-000000001923'::uuid,
    'merchant.activate',
    'MERCHANT',
    '00000000-0000-7000-8000-000000001924'::uuid,
    'POST',
    '/api/admin/v1/merchants/{merchant_no}/actions/activate',
    decode(repeat('91', 32), 'hex'),
    decode(repeat('92', 32), 'hex'),
    decode(repeat('93', 32), 'hex'),
    '203.0.113.19'::inet
) AS grant_id
\gset downgrade_

INSERT INTO auth.mfa_challenges (
    id, user_id, session_id, purpose, action_code, resource_type,
    resource_id, request_hash, status, attempt_count, max_attempts,
    expires_at, consumed_at, created_at, mfa_method_id,
    credential_version, created_ip, preauth_token_hash,
    client_binding_hash
) VALUES (
    '00000000-0000-7000-8000-000000001925'::uuid,
    '00000000-0000-7000-8000-000000001920'::uuid,
    '00000000-0000-7000-8000-000000001921'::uuid,
    'STEP_UP', 'store.activate', 'STORE',
    '00000000-0000-7000-8000-000000001926'::uuid,
    pg_temp.test_admin_step_hash(
        'store.activate',
        'STORE',
        '00000000-0000-7000-8000-000000001926'::uuid,
        'POST',
        '/api/admin/v1/merchants/{merchant_no}/stores/{store_no}/actions/activate',
        decode(repeat('94', 32), 'hex')
    ),
    'PENDING', 0, 5,
    transaction_timestamp() + interval '5 minutes',
    NULL,
    transaction_timestamp(),
    '00000000-0000-7000-8000-000000001923'::uuid,
    1,
    '203.0.113.19'::inet,
    decode(repeat('95', 32), 'hex'),
    decode(repeat('96', 32), 'hex')
);

RESET ROLE;
COMMIT;

\ir ../../migrations/000019_admin_tenant_activation_boundary.down.sql

DO $down_shape$
DECLARE
    v_signature text;
BEGIN
    FOREACH v_signature IN ARRAY ARRAY[
        'merchant.update_admin_merchant_configuration(uuid,uuid,bytea,bytea,bytea,bytea,character varying,character varying,character varying,character varying,integer,bigint,text,inet,character varying,character varying)',
        'merchant.activate_admin_merchant(uuid,uuid,bytea,bytea,bytea,bytea,character varying,bigint,text,inet,character varying,character varying)',
        'merchant.update_admin_store_configuration(uuid,uuid,bytea,bytea,bytea,bytea,character varying,character varying,character varying,character varying,character varying,character varying,integer,integer,integer,bigint,text,inet,character varying,character varying)',
        'merchant.activate_admin_store(uuid,uuid,bytea,bytea,bytea,bytea,character varying,character varying,bigint,text,inet,character varying,character varying)',
        'merchant.execute_admin_tenant_configuration_command(character varying,uuid,uuid,bytea,bytea,bytea,bytea,character varying,character varying,character varying,character varying,character varying,character varying,character varying,integer,integer,integer,bigint,text,inet,character varying,character varying)'
    ]
    LOOP
        IF pg_catalog.to_regprocedure(v_signature) IS NOT NULL THEN
            RAISE EXCEPTION 'down retained function %', v_signature;
        END IF;
    END LOOP;

    IF pg_catalog.to_regprocedure(
        'merchant.create_admin_merchant_v2(uuid,uuid,bytea,bytea,bytea,bytea,character varying,character varying,character varying,integer,text,inet,character varying,character varying)'
    ) IS NULL
       OR pg_catalog.to_regclass(
           'infra.admin_command_response_snapshots'
       ) IS NULL THEN
        RAISE EXCEPTION 'down removed retained create response evidence';
    END IF;

    IF (
        SELECT count(*)
        FROM auth.admin_step_up_actions
        WHERE action_code IN (
            'merchant.update_configuration',
            'merchant.activate',
            'store.update_configuration',
            'store.activate'
        )
          AND status = 'DISABLED'
    ) <> 4
       OR has_column_privilege(
           'w2cpay_state_owner',
           'merchant.merchants',
           'status',
           'UPDATE'
       )
       OR has_column_privilege(
           'w2cpay_state_owner',
           'auth.admin_step_up_actions',
           'created_at',
           'UPDATE'
    ) THEN
        RAISE EXCEPTION 'down retained v19 mutation capability';
    END IF;

    IF (
        SELECT status
        FROM auth.admin_step_up_grants
        WHERE user_id =
              '00000000-0000-7000-8000-000000001920'::uuid
          AND action_code = 'merchant.activate'
    ) <> 'REVOKED'
       OR (
           SELECT status
           FROM auth.mfa_challenges
           WHERE id =
               '00000000-0000-7000-8000-000000001925'::uuid
       ) <> 'FAILED'
       OR (
           SELECT count(*)
           FROM auth.auth_security_events AS security_event
           WHERE security_event.user_id =
                 '00000000-0000-7000-8000-000000001920'::uuid
             AND (
                 (
                     security_event.event_type =
                         'auth.mfa.step_up.tenant_v19_grant_downgrade'
                     AND security_event.details->>'resource_id' =
                         '00000000-0000-7000-8000-000000001924'
                     AND security_event.details->>'terminal_status' =
                         'REVOKED'
                 )
                 OR (
                     security_event.event_type =
                         'auth.mfa.step_up.tenant_v19_challenge_downgrade'
                     AND security_event.details->>'challenge_id' =
                         '00000000-0000-7000-8000-000000001925'
                     AND security_event.details->>'terminal_status' =
                         'FAILED'
                 )
             )
       ) <> 2 THEN
        RAISE EXCEPTION
            'down failed to terminate live v19 step-up credentials';
    END IF;
END
$down_shape$;

\ir ../../migrations/000019_admin_tenant_activation_boundary.up.sql

DO $reup_shape$
BEGIN
    IF pg_catalog.to_regprocedure(
        'merchant.update_admin_merchant_configuration(uuid,uuid,bytea,bytea,bytea,bytea,character varying,character varying,character varying,character varying,integer,bigint,text,inet,character varying,character varying)'
    ) IS NULL
       OR (
           SELECT count(*)
           FROM auth.admin_step_up_actions
           WHERE action_code IN (
               'merchant.update_configuration',
               'merchant.activate',
               'store.update_configuration',
               'store.activate'
           )
             AND status = 'ACTIVE'
       ) <> 4
       OR NOT has_table_privilege(
           'w2cpay_state_owner',
           'infra.admin_command_response_snapshots',
           'SELECT'
       )
       OR has_table_privilege(
           'w2cpay_state_owner',
           'infra.admin_command_response_snapshots',
           'INSERT'
       ) THEN
        RAISE EXCEPTION 're-up did not restore the safe v19 boundary';
    END IF;
END
$reup_shape$;

BEGIN;
SET ROLE w2cpay_table_owner;

DELETE FROM auth.auth_security_events
WHERE user_id = '00000000-0000-7000-8000-000000001920'::uuid;
DELETE FROM auth.admin_step_up_grants
WHERE user_id = '00000000-0000-7000-8000-000000001920'::uuid;
DELETE FROM auth.mfa_challenges
WHERE user_id = '00000000-0000-7000-8000-000000001920'::uuid;
DELETE FROM auth.user_mfa_methods
WHERE user_id = '00000000-0000-7000-8000-000000001920'::uuid;
DELETE FROM auth.auth_sessions
WHERE user_id = '00000000-0000-7000-8000-000000001920'::uuid;
DELETE FROM auth.users
WHERE id = '00000000-0000-7000-8000-000000001920'::uuid;

RESET ROLE;
COMMIT;
