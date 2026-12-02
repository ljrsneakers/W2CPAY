\set ON_ERROR_STOP on

-- Administrator API Key create-once/revoke boundary tests.
-- Run against an isolated PostgreSQL 16 database migrated through 000020.
--
-- No plaintext API Secret appears in this file. The database accepts an
-- application-generated AEAD envelope and returns only metadata plus the
-- opaque issuance correlation id.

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

DO $catalog_boundary$
DECLARE
    v_create regprocedure :=
        'merchant.create_admin_api_key(uuid,uuid,bytea,bytea,bytea,bytea,character varying,character varying,uuid,uuid,uuid,uuid,character varying,bytea,bytea,integer,integer,bytea,character,text[],cidr[],timestamp with time zone,text,inet,character varying,character varying)'::regprocedure;
    v_revoke regprocedure :=
        'merchant.revoke_admin_api_key(uuid,uuid,bytea,bytea,bytea,bytea,character varying,character varying,character varying,bigint,text,inet,character varying,character varying)'::regprocedure;
    v_kek regprocedure :=
        'merchant.required_api_key_kek_versions()'::regprocedure;
    v_internal regprocedure :=
        'merchant.execute_admin_api_key_command(character varying,uuid,uuid,bytea,bytea,bytea,bytea,character varying,character varying,uuid,uuid,uuid,uuid,character varying,bytea,bytea,integer,integer,bytea,character varying,text[],cidr[],timestamp with time zone,bigint,text,inet,character varying,character varying)'::regprocedure;
    v_audit_text regprocedure :=
        'infra.is_api_key_audit_text_safe(text)'::regprocedure;
    v_function regprocedure;
    v_role name;
    v_owner name;
    v_security_definer boolean;
    v_config text[];
    v_result_type text;
    v_definition text;
BEGIN
    IF (
        SELECT count(*)
        FROM (
            VALUES
                ('issuance_id', 'uuid', true, NULL::text),
                (
                    'secret_envelope_version',
                    'smallint',
                    true,
                    '1'
                ),
                ('version', 'bigint', true, '1'),
                (
                    'updated_at',
                    'timestamp with time zone',
                    true,
                    'clock_timestamp()'
                )
        ) AS expected(name, data_type, not_null, default_expression)
        JOIN pg_catalog.pg_attribute AS attribute
          ON attribute.attrelid = 'merchant.api_keys'::regclass
         AND attribute.attname = expected.name
         AND attribute.attnum > 0
         AND NOT attribute.attisdropped
        LEFT JOIN pg_catalog.pg_attrdef AS default_row
          ON default_row.adrelid = attribute.attrelid
         AND default_row.adnum = attribute.attnum
        WHERE pg_catalog.format_type(
                  attribute.atttypid,
                  attribute.atttypmod
              ) = expected.data_type
          AND attribute.attnotnull = expected.not_null
          AND pg_catalog.pg_get_expr(
                  default_row.adbin,
                  default_row.adrelid
              ) IS NOT DISTINCT FROM expected.default_expression
    ) <> 4 THEN
        RAISE EXCEPTION 'API Key v20 column shape drifted';
    END IF;

    IF EXISTS (
        SELECT 1
        FROM pg_catalog.pg_attrdef AS default_row
        JOIN pg_catalog.pg_attribute AS attribute
          ON attribute.attrelid = default_row.adrelid
         AND attribute.attnum = default_row.adnum
        WHERE default_row.adrelid = 'merchant.api_keys'::regclass
          AND attribute.attname IN (
              'id', 'key_id', 'permissions', 'allowed_ips', 'status'
          )
    ) THEN
        RAISE EXCEPTION 'API Key caller-controlled column regained a default';
    END IF;

    IF (
        SELECT count(*)
        FROM pg_catalog.pg_constraint AS constraint_row
        WHERE constraint_row.conrelid = 'merchant.api_keys'::regclass
          AND constraint_row.conname IN (
              'ck_api_keys_identifiers',
              'ck_api_keys_key_id_format',
              'ck_api_keys_envelope_version',
              'ck_api_keys_key_version',
              'ck_api_keys_status',
              'ck_api_keys_secret_material',
              'ck_api_keys_secret_fingerprint',
              'ck_api_keys_permissions',
              'ck_api_keys_allowed_ips',
              'ck_api_keys_version',
              'ck_api_keys_lifecycle',
              'uq_api_keys_issuance_id',
              'uq_api_keys_secret_hash',
              'uq_api_keys_kek_nonce'
          )
          AND constraint_row.convalidated
          AND NOT constraint_row.condeferrable
          AND NOT constraint_row.condeferred
    ) <> 14 THEN
        RAISE EXCEPTION 'API Key v20 constraints are incomplete';
    END IF;

    IF infra.is_canonical_api_key_allowed_ips(
           ARRAY[
               '10.0.0.0/8'::cidr,
               '2.0.0.0/8'::cidr,
               '2001:db8::/32'::cidr,
               'fd00::/8'::cidr
           ]
       ) IS DISTINCT FROM true
       OR infra.is_canonical_api_key_allowed_ips(
           ARRAY[
               '2.0.0.0/8'::cidr,
               '10.0.0.0/8'::cidr,
               '2001:db8::/32'::cidr,
               'fd00::/8'::cidr
           ]
       ) IS DISTINCT FROM false
       OR infra.is_canonical_api_key_allowed_ips(
           ARRAY['::ffff:192.0.2.0/120'::cidr]
       ) IS DISTINCT FROM false
       OR infra.is_canonical_api_key_allowed_ips(
           ARRAY['::192.0.2.1/128'::cidr]
       ) IS DISTINCT FROM false
       OR infra.is_canonical_api_key_allowed_ips(
           ARRAY['::c000:201/128'::cidr]
       ) IS DISTINCT FROM false THEN
        RAISE EXCEPTION
            'canonical CIDR text ordering or IPv4 carrier denial drifted';
    END IF;

    IF infra.is_api_key_audit_text_safe(
           'scheduled credential lifecycle review'
       ) IS DISTINCT FROM true
       OR infra.is_api_key_audit_text_safe(
           'W2C_SK_LIVE_redacted'
       ) IS DISTINCT FROM false
       OR infra.is_api_key_audit_text_safe(
           'Bearer REDACTED'
       ) IS DISTINCT FROM false
       OR infra.is_api_key_audit_text_safe(
           'Authorization: REDACTED'
       ) IS DISTINCT FROM false
       OR infra.is_api_key_audit_text_safe(
           'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhZG1pbiJ9.0123456789abcdef'
       ) IS DISTINCT FROM false
       OR infra.is_api_key_audit_text_safe(
           'alpha.beta.gamma'
       ) IS DISTINCT FROM true THEN
        RAISE EXCEPTION
            'API Key Audit credential-pollution predicate drifted';
    END IF;

    IF NOT EXISTS (
        SELECT 1
        FROM pg_catalog.pg_constraint AS constraint_row
        WHERE constraint_row.conrelid = 'audit.audit_logs'::regclass
          AND constraint_row.conname =
              'ck_audit_logs_api_key_credential_pollution'
          AND constraint_row.contype = 'c'
          AND constraint_row.convalidated
          AND NOT constraint_row.condeferrable
          AND NOT constraint_row.condeferred
          AND position(
              'infra.is_api_key_audit_text_safe(reason)'
              IN pg_catalog.pg_get_constraintdef(
                     constraint_row.oid,
                     true
                 )
          ) > 0
          AND position(
              'infra.is_api_key_audit_text_safe(user_agent::text)'
              IN pg_catalog.pg_get_constraintdef(
                     constraint_row.oid,
                     true
                 )
          ) > 0
    ) THEN
        RAISE EXCEPTION
            'API Key Audit credential-pollution CHECK drifted';
    END IF;

    SELECT pg_catalog.pg_get_constraintdef(
               constraint_row.oid,
               true
           )
    INTO v_definition
    FROM pg_catalog.pg_constraint AS constraint_row
    WHERE constraint_row.conrelid = 'merchant.api_keys'::regclass
      AND constraint_row.conname = 'ck_api_keys_key_id_format';
    IF v_definition IS DISTINCT FROM
       'CHECK (key_id::text ~ ''^w2c_pk_live_[a-z2-7]{32}$''::text)' THEN
        RAISE EXCEPTION 'public API Key id format constraint drifted';
    END IF;

    SELECT pg_catalog.pg_get_constraintdef(
               constraint_row.oid,
               true
           )
    INTO v_definition
    FROM pg_catalog.pg_constraint AS constraint_row
    WHERE constraint_row.conrelid = 'merchant.api_keys'::regclass
      AND constraint_row.conname = 'ck_api_keys_identifiers';
    IF position('id::text ~' IN v_definition) = 0
       OR position('issuance_id::text ~' IN v_definition) = 0
       OR position(
           '-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-' IN v_definition
       ) = 0 THEN
        RAISE EXCEPTION
            'API Key UUIDv7/RFC-variant constraint drifted';
    END IF;

    IF (
        SELECT count(*)
        FROM pg_catalog.pg_constraint AS constraint_row
        JOIN (
            VALUES
                (
                    'uq_api_keys_issuance_id',
                    'UNIQUE (issuance_id)'
                ),
                (
                    'uq_api_keys_secret_hash',
                    'UNIQUE (secret_hash)'
                ),
                (
                    'uq_api_keys_kek_nonce',
                    'UNIQUE (secret_key_version, secret_nonce)'
                )
        ) AS expected(name, definition)
          ON expected.name = constraint_row.conname
         AND expected.definition =
             pg_catalog.pg_get_constraintdef(
                 constraint_row.oid,
                 true
             )
        WHERE constraint_row.conrelid = 'merchant.api_keys'::regclass
          AND constraint_row.contype = 'u'
          AND constraint_row.convalidated
          AND NOT constraint_row.condeferrable
    ) <> 3 THEN
        RAISE EXCEPTION 'API Key uniqueness boundary drifted';
    END IF;

    IF (
        SELECT count(*)
        FROM auth.admin_step_up_actions AS action
        WHERE (
                action.action_code = 'api_key.create'
                AND action.resource_type = 'STORE'
                AND action.permission_code = 'api_key.create'
                AND action.scope_policy =
                    'PLATFORM_OR_RESOURCE_MERCHANT'
                AND action.http_method = 'POST'
                AND action.route_template =
                    '/api/admin/v1/merchants/{merchant_no}/stores/{store_no}/api-keys'
                AND action.collection_resource_id IS NULL
                AND action.status = 'ACTIVE'
            )
           OR (
                action.action_code = 'api_key.revoke'
                AND action.resource_type = 'API_KEY'
                AND action.permission_code = 'api_key.revoke'
                AND action.scope_policy =
                    'PLATFORM_OR_RESOURCE_MERCHANT'
                AND action.http_method = 'POST'
                AND action.route_template =
                    '/api/admin/v1/merchants/{merchant_no}/stores/{store_no}/api-keys/{key_id}/actions/revoke'
                AND action.collection_resource_id IS NULL
                AND action.status = 'ACTIVE'
            )
    ) <> 2 THEN
        RAISE EXCEPTION 'API Key STEP_UP action registry drifted';
    END IF;

    FOREACH v_function IN ARRAY ARRAY[v_create, v_revoke, v_kek]
    LOOP
        IF NOT has_function_privilege(
            'w2cpay_api',
            v_function,
            'EXECUTE'
        ) THEN
            RAISE EXCEPTION 'API lost narrow function %', v_function;
        END IF;

        SELECT
            owner_role.rolname,
            procedure.prosecdef,
            procedure.proconfig,
            pg_catalog.pg_get_function_result(procedure.oid)
        INTO
            v_owner,
            v_security_definer,
            v_config,
            v_result_type
        FROM pg_catalog.pg_proc AS procedure
        JOIN pg_catalog.pg_roles AS owner_role
          ON owner_role.oid = procedure.proowner
        WHERE procedure.oid = v_function;

        IF v_owner IS DISTINCT FROM 'w2cpay_state_owner'
           OR v_security_definer IS DISTINCT FROM true
           OR v_config IS DISTINCT FROM ARRAY[
               'search_path=pg_catalog, merchant, pg_temp',
               'row_security=on'
           ]::text[] THEN
            RAISE EXCEPTION
                'API Key public function security context drifted: %',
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
            IF has_function_privilege(
                v_role,
                v_function,
                'EXECUTE'
            ) THEN
                RAISE EXCEPTION
                    'non-API role % can execute %',
                    v_role,
                    v_function;
            END IF;
        END LOOP;

        IF EXISTS (
            SELECT 1
            FROM pg_catalog.pg_proc AS procedure
            CROSS JOIN LATERAL pg_catalog.aclexplode(
                COALESCE(
                    procedure.proacl,
                    pg_catalog.acldefault('f', procedure.proowner)
                )
            ) AS privilege
            WHERE procedure.oid = v_function
              AND privilege.grantee = 0
              AND privilege.privilege_type = 'EXECUTE'
        ) THEN
            RAISE EXCEPTION 'PUBLIC can execute %', v_function;
        END IF;

        IF v_function IN (v_create, v_revoke)
           AND (
               v_result_type ~* '\mbytea\M'
               OR v_result_type ~*
                  'secret_(ciphertext|nonce|hash|key_version|envelope_version)'
           ) THEN
            RAISE EXCEPTION
                'public API Key result exposes secret material: %',
                v_result_type;
        END IF;
    END LOOP;

    SELECT
        owner_role.rolname,
        procedure.prosecdef,
        procedure.proconfig
    INTO v_owner, v_security_definer, v_config
    FROM pg_catalog.pg_proc AS procedure
    JOIN pg_catalog.pg_roles AS owner_role
      ON owner_role.oid = procedure.proowner
    WHERE procedure.oid = v_internal;

    IF v_owner IS DISTINCT FROM 'w2cpay_state_owner'
       OR v_security_definer IS DISTINCT FROM true
       OR v_config IS DISTINCT FROM ARRAY[
           'search_path=pg_catalog, auth, merchant, infra, audit, public, pg_temp',
           'row_security=on'
       ]::text[]
       OR has_function_privilege(
           'w2cpay_api',
           v_internal,
           'EXECUTE'
       )
       OR NOT has_function_privilege(
           'w2cpay_state_owner',
           v_internal,
           'EXECUTE'
       ) THEN
        RAISE EXCEPTION 'internal API Key command boundary drifted';
    END IF;

    IF has_table_privilege(
        'w2cpay_api',
        'merchant.api_keys',
        'SELECT'
    )
       OR has_table_privilege(
           'w2cpay_api',
           'merchant.api_keys',
           'INSERT'
       )
       OR has_table_privilege(
           'w2cpay_api',
           'merchant.api_keys',
           'UPDATE'
       )
       OR has_table_privilege(
           'w2cpay_api',
           'merchant.api_keys',
           'DELETE'
       )
       OR has_any_column_privilege(
           'w2cpay_api',
           'merchant.api_keys',
           'INSERT'
       )
       OR has_any_column_privilege(
           'w2cpay_api',
           'merchant.api_keys',
           'UPDATE'
       ) THEN
        RAISE EXCEPTION 'API retained direct API Key DML';
    END IF;

    FOREACH v_role IN ARRAY ARRAY[
        'w2cpay_api'::name,
        'w2cpay_readonly'::name
    ]
    LOOP
        IF has_column_privilege(
            v_role,
            'merchant.api_keys',
            'issuance_id',
            'SELECT'
        )
           OR has_column_privilege(
               v_role,
               'merchant.api_keys',
               'secret_envelope_version',
               'SELECT'
           )
           OR has_column_privilege(
               v_role,
               'merchant.api_keys',
               'secret_ciphertext',
               'SELECT'
           )
           OR has_column_privilege(
               v_role,
               'merchant.api_keys',
               'secret_nonce',
               'SELECT'
           )
           OR has_column_privilege(
               v_role,
               'merchant.api_keys',
               'secret_key_version',
               'SELECT'
           )
           OR has_column_privilege(
               v_role,
               'merchant.api_keys',
               'secret_hash',
               'SELECT'
           ) THEN
            RAISE EXCEPTION '% can enumerate secret material', v_role;
        END IF;
    END LOOP;

    IF NOT has_column_privilege(
        'w2cpay_api',
        'merchant.api_keys',
        'key_id',
        'SELECT'
    )
       OR NOT has_column_privilege(
           'w2cpay_api',
           'merchant.api_keys',
           'secret_fingerprint',
           'SELECT'
       )
       OR has_table_privilege(
           'w2cpay_state_owner',
           'merchant.api_keys',
           'SELECT'
       )
       OR has_column_privilege(
           'w2cpay_state_owner',
           'merchant.api_keys',
           'secret_ciphertext',
           'SELECT'
       )
       OR has_column_privilege(
           'w2cpay_state_owner',
           'merchant.api_keys',
           'secret_nonce',
           'SELECT'
       )
       OR has_column_privilege(
           'w2cpay_state_owner',
           'merchant.api_keys',
           'secret_hash',
           'SELECT'
       )
       OR NOT has_column_privilege(
           'w2cpay_state_owner',
           'merchant.api_keys',
           'secret_ciphertext',
           'INSERT'
       )
       OR NOT has_column_privilege(
           'w2cpay_state_owner',
           'merchant.api_keys',
           'status',
           'UPDATE'
       )
       OR has_column_privilege(
           'w2cpay_state_owner',
           'merchant.api_keys',
           'secret_ciphertext',
           'UPDATE'
       )
       OR NOT has_table_privilege(
           'w2cpay_backup',
           'merchant.api_keys',
           'SELECT'
       ) THEN
        RAISE EXCEPTION 'API Key owner/backup ACL is unsafe';
    END IF;

    IF has_function_privilege(
        'w2cpay_api',
        'infra.is_canonical_api_key_allowed_ips(cidr[])'::regprocedure,
        'EXECUTE'
    )
       OR has_function_privilege(
           'w2cpay_api',
           v_audit_text,
           'EXECUTE'
       )
       OR NOT has_function_privilege(
           'w2cpay_state_owner',
           v_audit_text,
           'EXECUTE'
       )
       OR has_function_privilege(
           'w2cpay_api',
           'infra.build_admin_tenant_response_snapshot(character varying,uuid)'::regprocedure,
           'EXECUTE'
       )
       OR has_function_privilege(
           'w2cpay_api',
           'infra.capture_admin_command_response_snapshot()'::regprocedure,
           'EXECUTE'
       ) THEN
        RAISE EXCEPTION 'API can execute an internal evidence helper';
    END IF;
END
$catalog_boundary$;

BEGIN;

SET ROLE w2cpay_table_owner;

INSERT INTO pricing.currencies (
    id, code, kind, name, display_decimals, calculation_decimals,
    status
) VALUES (
    '00000000-0000-7000-8000-000000002001'::uuid,
    'T20F', 'FIAT', 'API Key Lifecycle Fiat', 2, 8, 'ACTIVE'
);

INSERT INTO merchant.merchants (
    id, merchant_no, name, status, timezone,
    default_pricing_currency_id, default_markup_bps
) VALUES
    (
        '00000000-0000-7000-8000-000000002002'::uuid,
        'm_api_key_20_a',
        'API Key Merchant A',
        'ACTIVE',
        'UTC',
        '00000000-0000-7000-8000-000000002001'::uuid,
        0
    ),
    (
        '00000000-0000-7000-8000-000000002003'::uuid,
        'm_api_key_20_b',
        'API Key Merchant B',
        'ACTIVE',
        'UTC',
        '00000000-0000-7000-8000-000000002001'::uuid,
        0
    );

INSERT INTO merchant.stores (
    id, merchant_id, store_no, name, domain, status,
    default_pricing_currency_id
) VALUES
    (
        '00000000-0000-7000-8000-000000002004'::uuid,
        '00000000-0000-7000-8000-000000002002'::uuid,
        's_api_key_20_a',
        'API Key Store A',
        'api-key-a.example.invalid',
        'ACTIVE',
        '00000000-0000-7000-8000-000000002001'::uuid
    ),
    (
        '00000000-0000-7000-8000-000000002005'::uuid,
        '00000000-0000-7000-8000-000000002003'::uuid,
        's_api_key_20_b',
        'API Key Store B',
        'api-key-b.example.invalid',
        'ACTIVE',
        '00000000-0000-7000-8000-000000002001'::uuid
    );

INSERT INTO auth.users (
    id, username, email, password_hash, role, status,
    two_factor_enabled, credential_version
) VALUES
    (
        '00000000-0000-7000-8000-000000002010'::uuid,
        'api_key_platform_admin_20',
        'api-key-platform-admin-20@example.invalid',
        '$argon2id$v=19$m=65536,t=3,p=2$0123456789012345$01234567890123456789012345678901',
        'SUPER_ADMIN', 'ACTIVE', true, 1
    ),
    (
        '00000000-0000-7000-8000-000000002020'::uuid,
        'api_key_merchant_b_admin_20',
        'api-key-merchant-b-admin-20@example.invalid',
        '$argon2id$v=19$m=65536,t=3,p=2$0123456789012345$01234567890123456789012345678901',
        'MERCHANT_ADMIN', 'ACTIVE', true, 1
    );

INSERT INTO auth.auth_sessions (
    id, user_id, family_id, status, mfa_satisfied_at,
    expires_at, credential_version
) VALUES
    (
        '00000000-0000-7000-8000-000000002011'::uuid,
        '00000000-0000-7000-8000-000000002010'::uuid,
        '00000000-0000-7000-8000-000000002012'::uuid,
        'ACTIVE',
        transaction_timestamp() - interval '1 minute',
        transaction_timestamp() + interval '1 hour',
        1
    ),
    (
        '00000000-0000-7000-8000-000000002021'::uuid,
        '00000000-0000-7000-8000-000000002020'::uuid,
        '00000000-0000-7000-8000-000000002022'::uuid,
        'ACTIVE',
        transaction_timestamp() - interval '1 minute',
        transaction_timestamp() + interval '1 hour',
        1
    );

INSERT INTO auth.user_mfa_methods (
    id, user_id, method_type, secret_ciphertext, secret_nonce,
    secret_key_version, status, verified_at
) VALUES
    (
        '00000000-0000-7000-8000-000000002013'::uuid,
        '00000000-0000-7000-8000-000000002010'::uuid,
        'TOTP',
        decode(repeat('20', 40), 'hex'),
        decode(repeat('21', 12), 'hex'),
        1,
        'ACTIVE',
        transaction_timestamp() - interval '2 minutes'
    ),
    (
        '00000000-0000-7000-8000-000000002023'::uuid,
        '00000000-0000-7000-8000-000000002020'::uuid,
        'TOTP',
        decode(repeat('22', 40), 'hex'),
        decode(repeat('23', 12), 'hex'),
        1,
        'ACTIVE',
        transaction_timestamp() - interval '2 minutes'
    );

INSERT INTO auth.user_role_bindings (
    user_id, role_id, merchant_id, scope
)
SELECT
    '00000000-0000-7000-8000-000000002010'::uuid,
    role_row.id,
    NULL,
    '{}'::jsonb
FROM auth.roles AS role_row
WHERE role_row.code = 'SUPER_ADMIN';

INSERT INTO auth.user_role_bindings (
    user_id, role_id, merchant_id, scope
)
SELECT
    '00000000-0000-7000-8000-000000002020'::uuid,
    role_row.id,
    '00000000-0000-7000-8000-000000002003'::uuid,
    '{}'::jsonb
FROM auth.roles AS role_row
WHERE role_row.code = 'MERCHANT_ADMIN';

-- Second database layer: even a direct table-owner insert cannot persist a
-- credential-shaped reason or user-agent for either v20 API Key action.
DO $audit_credential_pollution_table_guard$
DECLARE
    v_before bigint;
    v_after bigint;
    v_case record;
    v_rejected boolean;
    v_constraint text;
BEGIN
    SELECT count(*) INTO v_before FROM audit.audit_logs;

    FOR v_case IN
        SELECT *
        FROM (
            VALUES
                (
                    'api_key.create'::varchar,
                    'STORE'::varchar,
                    'W2C_SK_LIVE_redacted'::text,
                    'sql018'::varchar,
                    'sql018:audit-guard-create-reason'::varchar
                ),
                (
                    'api_key.create'::varchar,
                    'STORE'::varchar,
                    'safe reason'::text,
                    'Bearer REDACTED'::varchar,
                    'sql018:audit-guard-create-agent'::varchar
                ),
                (
                    'api_key.revoke'::varchar,
                    'API_KEY'::varchar,
                    'Authorization: REDACTED'::text,
                    'sql018'::varchar,
                    'sql018:audit-guard-revoke-reason'::varchar
                ),
                (
                    'api_key.revoke'::varchar,
                    'API_KEY'::varchar,
                    'safe reason'::text,
                    'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhZG1pbiJ9.0123456789abcdef'::varchar,
                    'sql018:audit-guard-revoke-agent'::varchar
                )
        ) AS polluted(
            action_code,
            resource_type,
            reason,
            user_agent,
            request_id
        )
    LOOP
        v_rejected := false;
        v_constraint := NULL;
        BEGIN
            INSERT INTO audit.audit_logs (
                action,
                resource_type,
                reason,
                user_agent,
                request_id
            ) VALUES (
                v_case.action_code,
                v_case.resource_type,
                v_case.reason,
                v_case.user_agent,
                v_case.request_id
            );
        EXCEPTION WHEN check_violation THEN
            GET STACKED DIAGNOSTICS
                v_constraint = CONSTRAINT_NAME;
            v_rejected :=
                v_constraint =
                    'ck_audit_logs_api_key_credential_pollution';
        END;

        IF NOT v_rejected THEN
            RAISE EXCEPTION
                'Audit credential-pollution table guard failed for %',
                v_case.request_id;
        END IF;
    END LOOP;

    SELECT count(*) INTO v_after FROM audit.audit_logs;
    IF v_after <> v_before
       OR EXISTS (
           SELECT 1
           FROM audit.audit_logs
           WHERE request_id LIKE 'sql018:audit-guard-%'
       ) THEN
        RAISE EXCEPTION
            'Audit credential-pollution guard retained original text';
    END IF;
END
$audit_credential_pollution_table_guard$;

-- First database layer: the create command rejects every credential carrier in
-- both reason and user-agent before STEP_UP consumption, idempotency or Audit.
SELECT pg_temp.seed_step_up_grant(
    '00000000-0000-7000-8000-000000002010'::uuid,
    '00000000-0000-7000-8000-000000002011'::uuid,
    '00000000-0000-7000-8000-000000002013'::uuid,
    'api_key.create', 'STORE',
    '00000000-0000-7000-8000-000000002004'::uuid,
    'POST',
    '/api/admin/v1/merchants/{merchant_no}/stores/{store_no}/api-keys',
    decode(repeat('39', 32), 'hex'),
    decode(repeat('3a', 32), 'hex'),
    decode(repeat('3b', 32), 'hex'),
    '203.0.113.20'::inet
) AS grant_id
\gset pollution_create_

RESET ROLE;
SET ROLE w2cpay_api;

DO $create_credential_pollution_command_guard$
DECLARE
    v_pollutant text;
    v_result record;
BEGIN
    FOREACH v_pollutant IN ARRAY ARRAY[
        'W2C_SK_LIVE_redacted',
        'Bearer REDACTED',
        'Authorization: REDACTED',
        'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhZG1pbiJ9.0123456789abcdef'
    ]::text[]
    LOOP
        SELECT *
        INTO v_result
        FROM merchant.create_admin_api_key(
            '00000000-0000-7000-8000-000000002010'::uuid,
            '00000000-0000-7000-8000-000000002011'::uuid,
            decode(repeat('3a', 32), 'hex'),
            decode(repeat('3b', 32), 'hex'),
            decode(repeat('39', 32), 'hex'),
            decode(repeat('3c', 32), 'hex'),
            'm_api_key_20_a', 's_api_key_20_a',
            '00000000-0000-7000-8000-000000002002'::uuid,
            '00000000-0000-7000-8000-000000002004'::uuid,
            '00000000-0000-7000-8000-000000002160'::uuid,
            '00000000-0000-7000-8000-000000002161'::uuid,
            'w2c_pk_live_gggggggggggggggggggggggggggggggg',
            decode(repeat('e1', 71), 'hex'),
            decode(repeat('e2', 12), 'hex'),
            1::integer, 10,
            decode(repeat('c9', 32), 'hex'),
            'c9c9c9c9c9c9c9c9',
            ARRAY['payment_intent.create']::text[],
            ARRAY[]::cidr[],
            transaction_timestamp() + interval '1 day',
            v_pollutant,
            '203.0.113.20'::inet,
            'sql018',
            'sql018:pollution-create-reason'
        );
        IF v_result.result_status IS DISTINCT FROM 'INVALID_INPUT'
           OR v_result.result_replayed IS DISTINCT FROM false THEN
            RAISE EXCEPTION
                'create accepted a credential-shaped reason';
        END IF;

        SELECT *
        INTO v_result
        FROM merchant.create_admin_api_key(
            '00000000-0000-7000-8000-000000002010'::uuid,
            '00000000-0000-7000-8000-000000002011'::uuid,
            decode(repeat('3a', 32), 'hex'),
            decode(repeat('3b', 32), 'hex'),
            decode(repeat('39', 32), 'hex'),
            decode(repeat('3c', 32), 'hex'),
            'm_api_key_20_a', 's_api_key_20_a',
            '00000000-0000-7000-8000-000000002002'::uuid,
            '00000000-0000-7000-8000-000000002004'::uuid,
            '00000000-0000-7000-8000-000000002160'::uuid,
            '00000000-0000-7000-8000-000000002161'::uuid,
            'w2c_pk_live_gggggggggggggggggggggggggggggggg',
            decode(repeat('e1', 71), 'hex'),
            decode(repeat('e2', 12), 'hex'),
            1::integer, 10,
            decode(repeat('c9', 32), 'hex'),
            'c9c9c9c9c9c9c9c9',
            ARRAY['payment_intent.create']::text[],
            ARRAY[]::cidr[],
            transaction_timestamp() + interval '1 day',
            'safe create reason',
            '203.0.113.20'::inet,
            v_pollutant::varchar,
            'sql018:pollution-create-agent'
        );
        IF v_result.result_status IS DISTINCT FROM 'INVALID_INPUT'
           OR v_result.result_replayed IS DISTINCT FROM false THEN
            RAISE EXCEPTION
                'create accepted a credential-shaped user-agent';
        END IF;
    END LOOP;
END
$create_credential_pollution_command_guard$;

RESET ROLE;
SET ROLE w2cpay_table_owner;

SELECT pg_temp.assert_true(
    (
        SELECT status = 'ACTIVE'
        FROM auth.admin_step_up_grants
        WHERE id = :'pollution_create_grant_id'::uuid
    )
    AND NOT EXISTS (
        SELECT 1
        FROM merchant.api_keys
        WHERE id =
            '00000000-0000-7000-8000-000000002160'::uuid
    )
    AND NOT EXISTS (
        SELECT 1
        FROM infra.admin_command_idempotency
        WHERE idempotency_key_hash =
              decode(repeat('3c', 32), 'hex')
    )
    AND NOT EXISTS (
        SELECT 1
        FROM audit.audit_logs
        WHERE request_id LIKE 'sql018:pollution-create-%'
    ),
    'create credential-pollution rejection retained original text'
);

-- The expected UUIDs close the TOCTOU/name-rebinding boundary. A mismatch is
-- concealed and must roll back proof, receipt, key and Audit.
SELECT pg_temp.seed_step_up_grant(
    '00000000-0000-7000-8000-000000002010'::uuid,
    '00000000-0000-7000-8000-000000002011'::uuid,
    '00000000-0000-7000-8000-000000002013'::uuid,
    'api_key.create', 'STORE',
    '00000000-0000-7000-8000-000000002004'::uuid,
    'POST',
    '/api/admin/v1/merchants/{merchant_no}/stores/{store_no}/api-keys',
    decode(repeat('41', 32), 'hex'),
    decode(repeat('42', 32), 'hex'),
    decode(repeat('43', 32), 'hex'),
    '203.0.113.20'::inet
) AS grant_id
\gset expected_id_

RESET ROLE;
SET ROLE w2cpay_api;

DO $expected_id_mismatch$
DECLARE
    v_result record;
BEGIN
    SELECT *
    INTO v_result
    FROM merchant.create_admin_api_key(
        '00000000-0000-7000-8000-000000002010'::uuid,
        '00000000-0000-7000-8000-000000002011'::uuid,
        decode(repeat('42', 32), 'hex'),
        decode(repeat('43', 32), 'hex'),
        decode(repeat('41', 32), 'hex'),
        decode(repeat('44', 32), 'hex'),
        'm_api_key_20_a', 's_api_key_20_a',
        '00000000-0000-7000-8000-000000002003'::uuid,
        '00000000-0000-7000-8000-000000002004'::uuid,
        '00000000-0000-7000-8000-000000002110'::uuid,
        '00000000-0000-7000-8000-000000002111'::uuid,
        'w2c_pk_live_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
        decode(repeat('a2', 71), 'hex'),
        decode(repeat('b2', 12), 'hex'),
        1::integer, 8,
        decode(repeat('c2', 32), 'hex'),
        'c2c2c2c2c2c2c2c2',
        ARRAY['payment_intent.create']::text[],
        ARRAY[]::cidr[],
        transaction_timestamp() + interval '1 day',
        'expected parent id mismatch',
        '203.0.113.20'::inet,
        'sql018',
        'sql018:expected-id'
    );

    IF v_result.result_status IS DISTINCT FROM 'REJECTED'
       OR v_result.result_replayed IS DISTINCT FROM false THEN
        RAISE EXCEPTION 'mismatched expected parent id was accepted';
    END IF;
END
$expected_id_mismatch$;

RESET ROLE;
SET ROLE w2cpay_table_owner;

SELECT pg_temp.assert_true(
    (
        SELECT status = 'ACTIVE'
        FROM auth.admin_step_up_grants
        WHERE id = :'expected_id_grant_id'::uuid
    )
    AND NOT EXISTS (
        SELECT 1 FROM merchant.api_keys
        WHERE id =
            '00000000-0000-7000-8000-000000002110'::uuid
    )
    AND NOT EXISTS (
        SELECT 1 FROM infra.admin_command_idempotency
        WHERE idempotency_key_hash =
              decode(repeat('44', 32), 'hex')
    )
    AND NOT EXISTS (
        SELECT 1 FROM audit.audit_logs
        WHERE request_id = 'sql018:expected-id'
    ),
    'expected-id rejection retained command side effects'
);

-- Application-generated API Key and issuance ids must be canonical UUIDv7
-- values with an RFC 4122 variant. A UUIDv4 is rejected before proof use.
SELECT pg_temp.seed_step_up_grant(
    '00000000-0000-7000-8000-000000002010'::uuid,
    '00000000-0000-7000-8000-000000002011'::uuid,
    '00000000-0000-7000-8000-000000002013'::uuid,
    'api_key.create', 'STORE',
    '00000000-0000-7000-8000-000000002004'::uuid,
    'POST',
    '/api/admin/v1/merchants/{merchant_no}/stores/{store_no}/api-keys',
    decode(repeat('55', 32), 'hex'),
    decode(repeat('56', 32), 'hex'),
    decode(repeat('57', 32), 'hex'),
    '203.0.113.20'::inet
) AS grant_id
\gset uuid_v4_

RESET ROLE;
SET ROLE w2cpay_api;

DO $uuid_v4_create$
DECLARE
    v_result record;
BEGIN
    SELECT *
    INTO v_result
    FROM merchant.create_admin_api_key(
        '00000000-0000-7000-8000-000000002010'::uuid,
        '00000000-0000-7000-8000-000000002011'::uuid,
        decode(repeat('56', 32), 'hex'),
        decode(repeat('57', 32), 'hex'),
        decode(repeat('55', 32), 'hex'),
        decode(repeat('58', 32), 'hex'),
        'm_api_key_20_a', 's_api_key_20_a',
        '00000000-0000-7000-8000-000000002002'::uuid,
        '00000000-0000-7000-8000-000000002004'::uuid,
        '00000000-0000-4000-8000-000000002150'::uuid,
        '00000000-0000-7000-8000-000000002151'::uuid,
        'w2c_pk_live_ffffffffffffffffffffffffffffffff',
        decode(repeat('a6', 71), 'hex'),
        decode(repeat('b6', 12), 'hex'),
        1::integer, 8,
        decode(repeat('c5', 32), 'hex'),
        'c5c5c5c5c5c5c5c5',
        ARRAY['payment_intent.create']::text[],
        ARRAY[]::cidr[],
        transaction_timestamp() + interval '1 day',
        'UUIDv4 must fail',
        '203.0.113.20'::inet,
        'sql018',
        'sql018:uuid-v4'
    );

    IF v_result.result_status IS DISTINCT FROM 'INVALID_INPUT'
       OR v_result.result_replayed IS DISTINCT FROM false THEN
        RAISE EXCEPTION 'UUIDv4 API Key id was accepted';
    END IF;
END
$uuid_v4_create$;

RESET ROLE;
SET ROLE w2cpay_table_owner;

SELECT pg_temp.assert_true(
    (
        SELECT status = 'ACTIVE'
        FROM auth.admin_step_up_grants
        WHERE id = :'uuid_v4_grant_id'::uuid
    )
    AND NOT EXISTS (
        SELECT 1 FROM merchant.api_keys
        WHERE id =
            '00000000-0000-4000-8000-000000002150'::uuid
    )
    AND NOT EXISTS (
        SELECT 1 FROM infra.admin_command_idempotency
        WHERE idempotency_key_hash =
              decode(repeat('58', 32), 'hex')
    )
    AND NOT EXISTS (
        SELECT 1 FROM audit.audit_logs
        WHERE request_id = 'sql018:uuid-v4'
    ),
    'UUIDv4 rejection retained command side effects'
);

-- Create is fail-closed when either parent is inactive.
UPDATE merchant.stores
SET status = 'DISABLED',
    updated_at = statement_timestamp()
WHERE id = '00000000-0000-7000-8000-000000002004'::uuid;

SELECT pg_temp.seed_step_up_grant(
    '00000000-0000-7000-8000-000000002010'::uuid,
    '00000000-0000-7000-8000-000000002011'::uuid,
    '00000000-0000-7000-8000-000000002013'::uuid,
    'api_key.create', 'STORE',
    '00000000-0000-7000-8000-000000002004'::uuid,
    'POST',
    '/api/admin/v1/merchants/{merchant_no}/stores/{store_no}/api-keys',
    decode(repeat('45', 32), 'hex'),
    decode(repeat('46', 32), 'hex'),
    decode(repeat('47', 32), 'hex'),
    '203.0.113.20'::inet
) AS grant_id
\gset parent_inactive_

RESET ROLE;
SET ROLE w2cpay_api;

DO $inactive_parent_create$
DECLARE
    v_result record;
BEGIN
    SELECT *
    INTO v_result
    FROM merchant.create_admin_api_key(
        '00000000-0000-7000-8000-000000002010'::uuid,
        '00000000-0000-7000-8000-000000002011'::uuid,
        decode(repeat('46', 32), 'hex'),
        decode(repeat('47', 32), 'hex'),
        decode(repeat('45', 32), 'hex'),
        decode(repeat('48', 32), 'hex'),
        'm_api_key_20_a', 's_api_key_20_a',
        '00000000-0000-7000-8000-000000002002'::uuid,
        '00000000-0000-7000-8000-000000002004'::uuid,
        '00000000-0000-7000-8000-000000002120'::uuid,
        '00000000-0000-7000-8000-000000002121'::uuid,
        'w2c_pk_live_cccccccccccccccccccccccccccccccc',
        decode(repeat('a3', 71), 'hex'),
        decode(repeat('b3', 12), 'hex'),
        1::integer, 8,
        decode(repeat('c3', 32), 'hex'),
        'c3c3c3c3c3c3c3c3',
        ARRAY['payment_intent.create']::text[],
        ARRAY[]::cidr[],
        transaction_timestamp() + interval '1 day',
        'inactive parent must fail',
        '203.0.113.20'::inet,
        'sql018',
        'sql018:parent-inactive'
    );

    IF v_result.result_status IS DISTINCT FROM 'PARENT_INACTIVE'
       OR v_result.result_replayed IS DISTINCT FROM false THEN
        RAISE EXCEPTION 'inactive parent create was not rejected';
    END IF;
END
$inactive_parent_create$;

RESET ROLE;
SET ROLE w2cpay_table_owner;

SELECT pg_temp.assert_true(
    (
        SELECT status = 'ACTIVE'
        FROM auth.admin_step_up_grants
        WHERE id = :'parent_inactive_grant_id'::uuid
    )
    AND NOT EXISTS (
        SELECT 1 FROM merchant.api_keys
        WHERE id =
            '00000000-0000-7000-8000-000000002120'::uuid
    )
    AND NOT EXISTS (
        SELECT 1 FROM infra.admin_command_idempotency
        WHERE idempotency_key_hash =
              decode(repeat('48', 32), 'hex')
    )
    AND NOT EXISTS (
        SELECT 1 FROM audit.audit_logs
        WHERE request_id = 'sql018:parent-inactive'
    ),
    'inactive-parent create retained side effects'
);

UPDATE merchant.stores
SET status = 'ACTIVE',
    updated_at = statement_timestamp()
WHERE id = '00000000-0000-7000-8000-000000002004'::uuid;

-- A Merchant B administrator cannot create a key for Merchant A.
SELECT pg_temp.seed_step_up_grant(
    '00000000-0000-7000-8000-000000002020'::uuid,
    '00000000-0000-7000-8000-000000002021'::uuid,
    '00000000-0000-7000-8000-000000002023'::uuid,
    'api_key.create', 'STORE',
    '00000000-0000-7000-8000-000000002004'::uuid,
    'POST',
    '/api/admin/v1/merchants/{merchant_no}/stores/{store_no}/api-keys',
    decode(repeat('49', 32), 'hex'),
    decode(repeat('4a', 32), 'hex'),
    decode(repeat('4b', 32), 'hex'),
    '203.0.113.21'::inet
) AS grant_id
\gset cross_create_

RESET ROLE;
SET ROLE w2cpay_api;

DO $cross_tenant_create$
DECLARE
    v_result record;
BEGIN
    SELECT *
    INTO v_result
    FROM merchant.create_admin_api_key(
        '00000000-0000-7000-8000-000000002020'::uuid,
        '00000000-0000-7000-8000-000000002021'::uuid,
        decode(repeat('4a', 32), 'hex'),
        decode(repeat('4b', 32), 'hex'),
        decode(repeat('49', 32), 'hex'),
        decode(repeat('4c', 32), 'hex'),
        'm_api_key_20_a', 's_api_key_20_a',
        '00000000-0000-7000-8000-000000002002'::uuid,
        '00000000-0000-7000-8000-000000002004'::uuid,
        '00000000-0000-7000-8000-000000002130'::uuid,
        '00000000-0000-7000-8000-000000002131'::uuid,
        'w2c_pk_live_dddddddddddddddddddddddddddddddd',
        decode(repeat('a4', 71), 'hex'),
        decode(repeat('b4', 12), 'hex'),
        1::integer, 8,
        decode(repeat('c4', 32), 'hex'),
        'c4c4c4c4c4c4c4c4',
        ARRAY['payment_intent.create']::text[],
        ARRAY[]::cidr[],
        transaction_timestamp() + interval '1 day',
        'cross Tenant create must fail',
        '203.0.113.21'::inet,
        'sql018',
        'sql018:cross-create'
    );

    IF v_result.result_status IS DISTINCT FROM 'REJECTED'
       OR v_result.result_replayed IS DISTINCT FROM false THEN
        RAISE EXCEPTION 'cross-Tenant create was not concealed';
    END IF;
END
$cross_tenant_create$;

RESET ROLE;
SET ROLE w2cpay_table_owner;

SELECT pg_temp.assert_true(
    (
        SELECT status = 'ACTIVE'
        FROM auth.admin_step_up_grants
        WHERE id = :'cross_create_grant_id'::uuid
    )
    AND NOT EXISTS (
        SELECT 1 FROM merchant.api_keys
        WHERE id =
            '00000000-0000-7000-8000-000000002130'::uuid
    )
    AND NOT EXISTS (
        SELECT 1 FROM infra.admin_command_idempotency
        WHERE idempotency_key_hash =
              decode(repeat('4c', 32), 'hex')
    ),
    'cross-Tenant create retained side effects'
);

-- Seed a second valid key through the same public boundary so the next
-- command exercises a real uniqueness collision.
SELECT pg_temp.seed_step_up_grant(
    '00000000-0000-7000-8000-000000002010'::uuid,
    '00000000-0000-7000-8000-000000002011'::uuid,
    '00000000-0000-7000-8000-000000002013'::uuid,
    'api_key.create', 'STORE',
    '00000000-0000-7000-8000-000000002004'::uuid,
    'POST',
    '/api/admin/v1/merchants/{merchant_no}/stores/{store_no}/api-keys',
    decode(repeat('51', 32), 'hex'),
    decode(repeat('52', 32), 'hex'),
    decode(repeat('53', 32), 'hex'),
    '203.0.113.20'::inet
);

RESET ROLE;
SET ROLE w2cpay_api;

DO $collision_seed$
DECLARE
    v_result record;
BEGIN
    SELECT *
    INTO v_result
    FROM merchant.create_admin_api_key(
        '00000000-0000-7000-8000-000000002010'::uuid,
        '00000000-0000-7000-8000-000000002011'::uuid,
        decode(repeat('52', 32), 'hex'),
        decode(repeat('53', 32), 'hex'),
        decode(repeat('51', 32), 'hex'),
        decode(repeat('54', 32), 'hex'),
        'm_api_key_20_a', 's_api_key_20_a',
        '00000000-0000-7000-8000-000000002002'::uuid,
        '00000000-0000-7000-8000-000000002004'::uuid,
        '00000000-0000-7000-8000-000000002180'::uuid,
        '00000000-0000-7000-8000-000000002181'::uuid,
        'w2c_pk_live_zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz',
        decode(repeat('a0', 71), 'hex'),
        decode(repeat('b0', 12), 'hex'),
        1::integer, 6,
        decode(repeat('c1', 32), 'hex'),
        'c1c1c1c1c1c1c1c1',
        ARRAY['payment_intent.create']::text[],
        ARRAY[]::cidr[],
        transaction_timestamp() + interval '1 day',
        'seed secret material collision',
        '203.0.113.20'::inet,
        'sql018',
        'sql018:collision-seed'
    );

    IF v_result.result_status IS DISTINCT FROM 'CREATED'
       OR v_result.result_replayed IS DISTINCT FROM false THEN
        RAISE EXCEPTION 'failed to seed secret-material collision';
    END IF;
END
$collision_seed$;

RESET ROLE;
SET ROLE w2cpay_table_owner;

-- Duplicate secret hash is a non-recoverable material conflict.
SELECT pg_temp.seed_step_up_grant(
    '00000000-0000-7000-8000-000000002010'::uuid,
    '00000000-0000-7000-8000-000000002011'::uuid,
    '00000000-0000-7000-8000-000000002013'::uuid,
    'api_key.create', 'STORE',
    '00000000-0000-7000-8000-000000002004'::uuid,
    'POST',
    '/api/admin/v1/merchants/{merchant_no}/stores/{store_no}/api-keys',
    decode(repeat('4d', 32), 'hex'),
    decode(repeat('4e', 32), 'hex'),
    decode(repeat('4f', 32), 'hex'),
    '203.0.113.20'::inet
) AS grant_id
\gset material_conflict_

RESET ROLE;
SET ROLE w2cpay_api;

DO $material_conflict$
DECLARE
    v_result record;
BEGIN
    SELECT *
    INTO v_result
    FROM merchant.create_admin_api_key(
        '00000000-0000-7000-8000-000000002010'::uuid,
        '00000000-0000-7000-8000-000000002011'::uuid,
        decode(repeat('4e', 32), 'hex'),
        decode(repeat('4f', 32), 'hex'),
        decode(repeat('4d', 32), 'hex'),
        decode(repeat('50', 32), 'hex'),
        'm_api_key_20_a', 's_api_key_20_a',
        '00000000-0000-7000-8000-000000002002'::uuid,
        '00000000-0000-7000-8000-000000002004'::uuid,
        '00000000-0000-7000-8000-000000002140'::uuid,
        '00000000-0000-7000-8000-000000002141'::uuid,
        'w2c_pk_live_eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee',
        decode(repeat('a5', 71), 'hex'),
        decode(repeat('b5', 12), 'hex'),
        1::integer, 8,
        decode(repeat('c1', 32), 'hex'),
        'c1c1c1c1c1c1c1c1',
        ARRAY['payment_intent.create']::text[],
        ARRAY[]::cidr[],
        transaction_timestamp() + interval '1 day',
        'duplicate secret hash must fail',
        '203.0.113.20'::inet,
        'sql018',
        'sql018:material-conflict'
    );

    IF v_result.result_status IS DISTINCT FROM
       'KEY_MATERIAL_CONFLICT'
       OR v_result.result_replayed IS DISTINCT FROM false THEN
        RAISE EXCEPTION 'duplicate secret hash was accepted';
    END IF;
END
$material_conflict$;

RESET ROLE;
SET ROLE w2cpay_table_owner;

SELECT pg_temp.assert_true(
    (
        SELECT status = 'ACTIVE'
        FROM auth.admin_step_up_grants
        WHERE id = :'material_conflict_grant_id'::uuid
    )
    AND NOT EXISTS (
        SELECT 1 FROM merchant.api_keys
        WHERE id =
            '00000000-0000-7000-8000-000000002140'::uuid
    )
    AND NOT EXISTS (
        SELECT 1 FROM infra.admin_command_idempotency
        WHERE idempotency_key_hash =
              decode(repeat('50', 32), 'hex')
    )
    AND NOT EXISTS (
        SELECT 1 FROM audit.audit_logs
        WHERE request_id = 'sql018:material-conflict'
    ),
    'material conflict retained command side effects'
);
SELECT pg_temp.seed_step_up_grant(
    '00000000-0000-7000-8000-000000002010'::uuid,
    '00000000-0000-7000-8000-000000002011'::uuid,
    '00000000-0000-7000-8000-000000002013'::uuid,
    'api_key.create',
    'STORE',
    '00000000-0000-7000-8000-000000002004'::uuid,
    'POST',
    '/api/admin/v1/merchants/{merchant_no}/stores/{store_no}/api-keys',
    decode(repeat('31', 32), 'hex'),
    decode(repeat('32', 32), 'hex'),
    decode(repeat('33', 32), 'hex'),
    '203.0.113.20'::inet
) AS grant_id
\gset create_

RESET ROLE;
SET ROLE w2cpay_api;

SELECT *
FROM merchant.create_admin_api_key(
    '00000000-0000-7000-8000-000000002010'::uuid,
    '00000000-0000-7000-8000-000000002011'::uuid,
    decode(repeat('32', 32), 'hex'),
    decode(repeat('33', 32), 'hex'),
    decode(repeat('31', 32), 'hex'),
    decode(repeat('34', 32), 'hex'),
    'm_api_key_20_a',
    's_api_key_20_a',
    '00000000-0000-7000-8000-000000002002'::uuid,
    '00000000-0000-7000-8000-000000002004'::uuid,
    '00000000-0000-7000-8000-000000002100'::uuid,
    '00000000-0000-7000-8000-000000002101'::uuid,
    'w2c_pk_live_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
    decode(repeat('a1', 71), 'hex'),
    decode(repeat('b1', 12), 'hex'),
    1::integer,
    7,
    decode(repeat('c6', 32), 'hex'),
    'c6c6c6c6c6c6c6c6',
    ARRAY['payment_intent.create']::text[],
    ARRAY['203.0.113.0/24'::cidr],
    transaction_timestamp() + interval '1 day',
    'create API Key for SQL018',
    '203.0.113.20'::inet,
    'sql018',
    'sql018:create'
)
\gset key_create_

SELECT pg_temp.assert_true(
    :'key_create_result_status' = 'CREATED'
    AND NOT :'key_create_result_replayed'::boolean
    AND :'key_create_result_issuance_id'::uuid =
        '00000000-0000-7000-8000-000000002101'::uuid
    AND :'key_create_result_merchant_no' = 'm_api_key_20_a'
    AND :'key_create_result_store_no' = 's_api_key_20_a'
    AND :'key_create_result_key_id' =
        'w2c_pk_live_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
    AND :'key_create_result_secret_fingerprint' =
        'c6c6c6c6c6c6c6c6'
    AND :'key_create_result_api_key_status' = 'ACTIVE'
    AND :'key_create_result_version'::bigint = 1,
    'API Key create result drifted'
);

-- Exact replay is metadata-only, remains bound to the original grant, and
-- returns the same issuance id without re-inserting Audit evidence.
SELECT *
FROM merchant.create_admin_api_key(
    '00000000-0000-7000-8000-000000002010'::uuid,
    '00000000-0000-7000-8000-000000002011'::uuid,
    decode(repeat('32', 32), 'hex'),
    decode(repeat('33', 32), 'hex'),
    decode(repeat('31', 32), 'hex'),
    decode(repeat('34', 32), 'hex'),
    'm_api_key_20_a',
    's_api_key_20_a',
    '00000000-0000-7000-8000-000000002002'::uuid,
    '00000000-0000-7000-8000-000000002004'::uuid,
    '00000000-0000-7000-8000-000000002100'::uuid,
    '00000000-0000-7000-8000-000000002101'::uuid,
    'w2c_pk_live_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
    decode(repeat('a1', 71), 'hex'),
    decode(repeat('b1', 12), 'hex'),
    1::integer,
    7,
    decode(repeat('c6', 32), 'hex'),
    'c6c6c6c6c6c6c6c6',
    ARRAY['payment_intent.create']::text[],
    ARRAY['203.0.113.0/24'::cidr],
    transaction_timestamp() + interval '1 day',
    'create API Key for SQL018',
    '203.0.113.20'::inet,
    'sql018',
    'sql018:create'
)
\gset key_replay_

SELECT pg_temp.assert_true(
    :'key_replay_result_status' = 'REPLAYED'
    AND :'key_replay_result_replayed'::boolean
    AND :'key_replay_result_issuance_id'::uuid =
        :'key_create_result_issuance_id'::uuid
    AND :'key_replay_result_key_id' =
        :'key_create_result_key_id'
    AND :'key_replay_result_version'::bigint = 1,
    'API Key exact replay drifted'
);

RESET ROLE;
SET ROLE w2cpay_table_owner;

SELECT pg_temp.assert_true(
    (
        SELECT
            merchant_id =
                '00000000-0000-7000-8000-000000002002'::uuid
            AND store_id =
                '00000000-0000-7000-8000-000000002004'::uuid
            AND issuance_id =
                '00000000-0000-7000-8000-000000002101'::uuid
            AND secret_envelope_version = 1
            AND secret_ciphertext = decode(repeat('a1', 71), 'hex')
            AND secret_nonce = decode(repeat('b1', 12), 'hex')
            AND secret_key_version = 7
            AND secret_hash = decode(repeat('c6', 32), 'hex')
            AND secret_fingerprint = 'c6c6c6c6c6c6c6c6'
            AND permissions =
                ARRAY['payment_intent.create']::text[]
            AND allowed_ips =
                ARRAY['203.0.113.0/24'::cidr]
            AND status = 'ACTIVE'
            AND version = 1
        FROM merchant.api_keys
        WHERE id =
            '00000000-0000-7000-8000-000000002100'::uuid
    )
    AND (
        SELECT count(*) = 1
        FROM audit.audit_logs
        WHERE request_id = 'sql018:create'
          AND action = 'api_key.create'
          AND resource_type = 'API_KEY'
          AND resource_id =
              '00000000-0000-7000-8000-000000002100'::uuid
          AND admin_step_up_grant_id = :'create_grant_id'::uuid
    )
    AND (
        SELECT
            receipt.state = 'COMPLETED'
            AND receipt.response_status = 201
            AND receipt.resource_type = 'API_KEY'
            AND receipt.resource_id =
                '00000000-0000-7000-8000-000000002100'::uuid
            AND snapshot.resource_type = 'API_KEY'
            AND (
                SELECT count(*)
                FROM jsonb_object_keys(snapshot.response_payload)
            ) = 13
            AND snapshot.response_payload ?&
                ARRAY[
                    'merchant_no', 'store_no', 'key_id',
                    'secret_fingerprint', 'permissions', 'allowed_ips',
                    'status', 'expires_at', 'last_used_at',
                    'revoked_at', 'version', 'created_at', 'updated_at'
                ]
            AND NOT snapshot.response_payload ?| ARRAY[
                'issuance_id', 'secret_ciphertext', 'secret_nonce',
                'secret_key_version', 'secret_hash',
                'secret_envelope_version', 'plaintext', 'api_secret'
            ]
            AND audit_row.new_data = snapshot.response_payload
            AND audit_row.old_data IS NULL
        FROM infra.admin_command_idempotency AS receipt
        JOIN infra.admin_command_response_snapshots AS snapshot
          ON snapshot.receipt_id = receipt.id
        JOIN audit.audit_logs AS audit_row
          ON audit_row.admin_step_up_grant_id =
             receipt.admin_step_up_grant_id
        WHERE receipt.idempotency_key_hash =
              decode(repeat('34', 32), 'hex')
    ),
    'API Key create retained unsafe or inexact evidence'
);

-- The same command-layer pollution guard applies to revoke and both Audit text
-- fields; rejection must leave the active key and all proof state untouched.
SELECT pg_temp.seed_step_up_grant(
    '00000000-0000-7000-8000-000000002010'::uuid,
    '00000000-0000-7000-8000-000000002011'::uuid,
    '00000000-0000-7000-8000-000000002013'::uuid,
    'api_key.revoke', 'API_KEY',
    '00000000-0000-7000-8000-000000002100'::uuid,
    'POST',
    '/api/admin/v1/merchants/{merchant_no}/stores/{store_no}/api-keys/{key_id}/actions/revoke',
    decode(repeat('d4', 32), 'hex'),
    decode(repeat('d5', 32), 'hex'),
    decode(repeat('d6', 32), 'hex'),
    '203.0.113.20'::inet
) AS grant_id
\gset pollution_revoke_

RESET ROLE;
SET ROLE w2cpay_api;

DO $revoke_credential_pollution_command_guard$
DECLARE
    v_pollutant text;
    v_result record;
BEGIN
    FOREACH v_pollutant IN ARRAY ARRAY[
        'W2C_SK_LIVE_redacted',
        'Bearer REDACTED',
        'Authorization: REDACTED',
        'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhZG1pbiJ9.0123456789abcdef'
    ]::text[]
    LOOP
        SELECT *
        INTO v_result
        FROM merchant.revoke_admin_api_key(
            '00000000-0000-7000-8000-000000002010'::uuid,
            '00000000-0000-7000-8000-000000002011'::uuid,
            decode(repeat('d5', 32), 'hex'),
            decode(repeat('d6', 32), 'hex'),
            decode(repeat('d4', 32), 'hex'),
            decode(repeat('d7', 32), 'hex'),
            'm_api_key_20_a',
            's_api_key_20_a',
            'w2c_pk_live_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
            1,
            v_pollutant,
            '203.0.113.20'::inet,
            'sql018',
            'sql018:pollution-revoke-reason'
        );
        IF v_result.result_status IS DISTINCT FROM 'INVALID_INPUT'
           OR v_result.result_replayed IS DISTINCT FROM false THEN
            RAISE EXCEPTION
                'revoke accepted a credential-shaped reason';
        END IF;

        SELECT *
        INTO v_result
        FROM merchant.revoke_admin_api_key(
            '00000000-0000-7000-8000-000000002010'::uuid,
            '00000000-0000-7000-8000-000000002011'::uuid,
            decode(repeat('d5', 32), 'hex'),
            decode(repeat('d6', 32), 'hex'),
            decode(repeat('d4', 32), 'hex'),
            decode(repeat('d7', 32), 'hex'),
            'm_api_key_20_a',
            's_api_key_20_a',
            'w2c_pk_live_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
            1,
            'safe revoke reason',
            '203.0.113.20'::inet,
            v_pollutant::varchar,
            'sql018:pollution-revoke-agent'
        );
        IF v_result.result_status IS DISTINCT FROM 'INVALID_INPUT'
           OR v_result.result_replayed IS DISTINCT FROM false THEN
            RAISE EXCEPTION
                'revoke accepted a credential-shaped user-agent';
        END IF;
    END LOOP;
END
$revoke_credential_pollution_command_guard$;

RESET ROLE;
SET ROLE w2cpay_table_owner;

SELECT pg_temp.assert_true(
    (
        SELECT status = 'ACTIVE'
        FROM auth.admin_step_up_grants
        WHERE id = :'pollution_revoke_grant_id'::uuid
    )
    AND (
        SELECT status = 'ACTIVE'
               AND version = 1
               AND revoked_at IS NULL
        FROM merchant.api_keys
        WHERE id =
            '00000000-0000-7000-8000-000000002100'::uuid
    )
    AND NOT EXISTS (
        SELECT 1
        FROM infra.admin_command_idempotency
        WHERE idempotency_key_hash =
              decode(repeat('d7', 32), 'hex')
    )
    AND NOT EXISTS (
        SELECT 1
        FROM audit.audit_logs
        WHERE request_id LIKE 'sql018:pollution-revoke-%'
    ),
    'revoke credential-pollution rejection retained original text'
);

DO $lifecycle_coupling_denials$
DECLARE
    v_constraint text;
    v_active_v9_rejected boolean := false;
    v_revoked_v1_rejected boolean := false;
    v_snapshot jsonb;
BEGIN
    BEGIN
        UPDATE merchant.api_keys
        SET version = 9,
            updated_at = statement_timestamp()
        WHERE id =
              '00000000-0000-7000-8000-000000002100'::uuid;
    EXCEPTION
        WHEN check_violation THEN
            GET STACKED DIAGNOSTICS
                v_constraint = CONSTRAINT_NAME;
            v_active_v9_rejected :=
                v_constraint = 'ck_api_keys_lifecycle';
    END;

    BEGIN
        UPDATE merchant.api_keys
        SET status = 'REVOKED',
            version = 1,
            revoked_at = statement_timestamp(),
            updated_at = statement_timestamp()
        WHERE id =
              '00000000-0000-7000-8000-000000002100'::uuid;
    EXCEPTION
        WHEN check_violation THEN
            GET STACKED DIAGNOSTICS
                v_constraint = CONSTRAINT_NAME;
            v_revoked_v1_rejected :=
                v_constraint = 'ck_api_keys_lifecycle';
    END;

    IF NOT v_active_v9_rejected
       OR NOT v_revoked_v1_rejected THEN
        RAISE EXCEPTION
            'API Key lifecycle constraint accepted ACTIVE/v9 or REVOKED/v1 tamper';
    END IF;

    IF NOT EXISTS (
        SELECT 1
        FROM merchant.api_keys AS api_key
        WHERE api_key.id =
              '00000000-0000-7000-8000-000000002100'::uuid
          AND api_key.status = 'ACTIVE'
          AND api_key.version = 1
          AND api_key.revoked_at IS NULL
    ) THEN
        RAISE EXCEPTION
            'rejected lifecycle tamper changed the API Key row';
    END IF;

    v_snapshot := infra.build_admin_tenant_response_snapshot(
        'API_KEY',
        '00000000-0000-7000-8000-000000002100'::uuid
    );

    IF v_snapshot IS NULL
       OR NOT infra.is_valid_admin_tenant_response_snapshot(
           'API_KEY',
           v_snapshot
       ) THEN
        RAISE EXCEPTION
            'valid ACTIVE/v1 API Key snapshot was rejected';
    END IF;

    IF infra.is_valid_admin_tenant_response_snapshot(
           'API_KEY',
           v_snapshot || jsonb_build_object('version', 9)
       ) IS DISTINCT FROM false
       OR infra.is_valid_admin_tenant_response_snapshot(
           'API_KEY',
           v_snapshot || jsonb_build_object(
               'status', 'REVOKED',
               'version', 1,
               'revoked_at', statement_timestamp()
           )
       ) IS DISTINCT FROM false THEN
        RAISE EXCEPTION
            'snapshot validator accepted ACTIVE/v9 or REVOKED/v1';
    END IF;
END
$lifecycle_coupling_denials$;

RESET ROLE;

SELECT COALESCE(
           pg_catalog.to_regrole('w2cpay_api_login')::text,
           'w2cpay_api'
       ) AS api_session_role
\gset

SET SESSION AUTHORIZATION :"api_session_role";

SELECT merchant.required_api_key_kek_versions() AS versions
\gset required_kek_

RESET SESSION AUTHORIZATION;

SELECT pg_temp.assert_true(
    array_position(
        :'required_kek_versions'::integer[],
        6
    ) IS NOT NULL
    AND array_position(
        :'required_kek_versions'::integer[],
        7
    ) IS NOT NULL
    AND :'required_kek_versions'::integer[] = (
        SELECT array_agg(
            DISTINCT version
            ORDER BY version
        )
        FROM unnest(
            :'required_kek_versions'::integer[]
        ) AS required(version)
    ),
    'KEK discovery was not a sorted, distinct version set'
);

SET ROLE w2cpay_api;

DO $runtime_secret_denials$
DECLARE
    v_denied boolean;
BEGIN
    v_denied := false;
    BEGIN
        PERFORM
            issuance_id,
            secret_envelope_version,
            secret_ciphertext,
            secret_nonce,
            secret_key_version,
            secret_hash
        FROM merchant.api_keys
        WHERE false;
    EXCEPTION
        WHEN insufficient_privilege THEN
            v_denied := true;
    END;
    IF NOT v_denied THEN
        RAISE EXCEPTION 'API runtime read secret API Key material';
    END IF;

    v_denied := false;
    BEGIN
        UPDATE merchant.api_keys
        SET status = status
        WHERE false;
    EXCEPTION
        WHEN insufficient_privilege THEN
            v_denied := true;
    END;
    IF NOT v_denied THEN
        RAISE EXCEPTION 'API runtime directly updated an API Key';
    END IF;
END
$runtime_secret_denials$;

RESET ROLE;
SET ROLE w2cpay_table_owner;

-- Only the grant captured by the completed receipt can replay it.
SELECT pg_temp.seed_step_up_grant(
    '00000000-0000-7000-8000-000000002010'::uuid,
    '00000000-0000-7000-8000-000000002011'::uuid,
    '00000000-0000-7000-8000-000000002013'::uuid,
    'api_key.create', 'STORE',
    '00000000-0000-7000-8000-000000002004'::uuid,
    'POST',
    '/api/admin/v1/merchants/{merchant_no}/stores/{store_no}/api-keys',
    decode(repeat('31', 32), 'hex'),
    decode(repeat('35', 32), 'hex'),
    decode(repeat('38', 32), 'hex'),
    '203.0.113.20'::inet
) AS grant_id
\gset alternate_

RESET ROLE;
SET ROLE w2cpay_api;

DO $alternate_replay$
DECLARE
    v_result record;
BEGIN
    SELECT *
    INTO v_result
    FROM merchant.create_admin_api_key(
        '00000000-0000-7000-8000-000000002010'::uuid,
        '00000000-0000-7000-8000-000000002011'::uuid,
        decode(repeat('35', 32), 'hex'),
        decode(repeat('38', 32), 'hex'),
        decode(repeat('31', 32), 'hex'),
        decode(repeat('34', 32), 'hex'),
        'm_api_key_20_a', 's_api_key_20_a',
        '00000000-0000-7000-8000-000000002002'::uuid,
        '00000000-0000-7000-8000-000000002004'::uuid,
        '00000000-0000-7000-8000-000000002100'::uuid,
        '00000000-0000-7000-8000-000000002101'::uuid,
        'w2c_pk_live_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
        decode(repeat('a1', 71), 'hex'),
        decode(repeat('b1', 12), 'hex'),
        1::integer, 7,
        decode(repeat('c6', 32), 'hex'),
        'c6c6c6c6c6c6c6c6',
        ARRAY['payment_intent.create']::text[],
        ARRAY['203.0.113.0/24'::cidr],
        transaction_timestamp() + interval '1 day',
        'create API Key for SQL018',
        '203.0.113.20'::inet,
        'sql018',
        'sql018:create'
    );

    IF v_result.result_status IS DISTINCT FROM 'REJECTED'
       OR v_result.result_replayed IS DISTINCT FROM false THEN
        RAISE EXCEPTION 'alternate grant replayed completed create';
    END IF;
END
$alternate_replay$;

RESET ROLE;
SET ROLE w2cpay_table_owner;

SELECT pg_temp.assert_true(
    (
        SELECT status = 'ACTIVE'
        FROM auth.admin_step_up_grants
        WHERE id = :'alternate_grant_id'::uuid
    ),
    'rejected alternate replay consumed its grant'
);

-- Same route/idempotency key but a different raw body is a stable conflict.
RESET ROLE;
SET ROLE w2cpay_api;

DO $different_body$
DECLARE
    v_result record;
BEGIN
    SELECT *
    INTO v_result
    FROM merchant.create_admin_api_key(
        '00000000-0000-7000-8000-000000002010'::uuid,
        '00000000-0000-7000-8000-000000002011'::uuid,
        decode(repeat('32', 32), 'hex'),
        decode(repeat('33', 32), 'hex'),
        decode(repeat('36', 32), 'hex'),
        decode(repeat('34', 32), 'hex'),
        'm_api_key_20_a', 's_api_key_20_a',
        '00000000-0000-7000-8000-000000002002'::uuid,
        '00000000-0000-7000-8000-000000002004'::uuid,
        '00000000-0000-7000-8000-000000002100'::uuid,
        '00000000-0000-7000-8000-000000002101'::uuid,
        'w2c_pk_live_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
        decode(repeat('a1', 71), 'hex'),
        decode(repeat('b1', 12), 'hex'),
        1::integer, 7,
        decode(repeat('c6', 32), 'hex'),
        'c6c6c6c6c6c6c6c6',
        ARRAY['payment_intent.create']::text[],
        ARRAY['203.0.113.0/24'::cidr],
        transaction_timestamp() + interval '1 day',
        'different raw body',
        '203.0.113.20'::inet,
        'sql018',
        'sql018:create-conflict'
    );

    IF v_result.result_status IS DISTINCT FROM
       'IDEMPOTENCY_CONFLICT'
       OR v_result.result_replayed IS DISTINCT FROM false THEN
        RAISE EXCEPTION 'different body reused create receipt';
    END IF;
END
$different_body$;

-- Completed receipts do not cache live RBAC authorization.
RESET ROLE;
SET ROLE w2cpay_table_owner;

DELETE FROM auth.user_role_bindings
WHERE user_id =
      '00000000-0000-7000-8000-000000002010'::uuid;

RESET ROLE;
SET ROLE w2cpay_api;

DO $revoked_rbac_replay$
DECLARE
    v_result record;
BEGIN
    SELECT *
    INTO v_result
    FROM merchant.create_admin_api_key(
        '00000000-0000-7000-8000-000000002010'::uuid,
        '00000000-0000-7000-8000-000000002011'::uuid,
        decode(repeat('32', 32), 'hex'),
        decode(repeat('33', 32), 'hex'),
        decode(repeat('31', 32), 'hex'),
        decode(repeat('34', 32), 'hex'),
        'm_api_key_20_a', 's_api_key_20_a',
        '00000000-0000-7000-8000-000000002002'::uuid,
        '00000000-0000-7000-8000-000000002004'::uuid,
        '00000000-0000-7000-8000-000000002100'::uuid,
        '00000000-0000-7000-8000-000000002101'::uuid,
        'w2c_pk_live_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
        decode(repeat('a1', 71), 'hex'),
        decode(repeat('b1', 12), 'hex'),
        1::integer, 7,
        decode(repeat('c6', 32), 'hex'),
        'c6c6c6c6c6c6c6c6',
        ARRAY['payment_intent.create']::text[],
        ARRAY['203.0.113.0/24'::cidr],
        transaction_timestamp() + interval '1 day',
        'create API Key for SQL018',
        '203.0.113.20'::inet,
        'sql018',
        'sql018:create'
    );

    IF v_result.result_status IS DISTINCT FROM 'REJECTED'
       OR v_result.result_replayed IS DISTINCT FROM false THEN
        RAISE EXCEPTION 'create replay ignored live RBAC revocation';
    END IF;
END
$revoked_rbac_replay$;

RESET ROLE;
SET ROLE w2cpay_table_owner;

INSERT INTO auth.user_role_bindings (
    user_id, role_id, merchant_id, scope
)
SELECT
    '00000000-0000-7000-8000-000000002010'::uuid,
    role_row.id,
    NULL,
    '{}'::jsonb
FROM auth.roles AS role_row
WHERE role_row.code = 'SUPER_ADMIN';

-- Revoke uses optimistic CAS. A stale version rolls back every command-side
-- effect and leaves the key active.
SELECT pg_temp.seed_step_up_grant(
    '00000000-0000-7000-8000-000000002010'::uuid,
    '00000000-0000-7000-8000-000000002011'::uuid,
    '00000000-0000-7000-8000-000000002013'::uuid,
    'api_key.revoke', 'API_KEY',
    '00000000-0000-7000-8000-000000002100'::uuid,
    'POST',
    '/api/admin/v1/merchants/{merchant_no}/stores/{store_no}/api-keys/{key_id}/actions/revoke',
    decode(repeat('61', 32), 'hex'),
    decode(repeat('62', 32), 'hex'),
    decode(repeat('63', 32), 'hex'),
    '203.0.113.20'::inet
) AS grant_id
\gset stale_

RESET ROLE;
SET ROLE w2cpay_api;

DO $stale_revoke$
DECLARE
    v_result record;
BEGIN
    SELECT *
    INTO v_result
    FROM merchant.revoke_admin_api_key(
        '00000000-0000-7000-8000-000000002010'::uuid,
        '00000000-0000-7000-8000-000000002011'::uuid,
        decode(repeat('62', 32), 'hex'),
        decode(repeat('63', 32), 'hex'),
        decode(repeat('61', 32), 'hex'),
        decode(repeat('64', 32), 'hex'),
        'm_api_key_20_a',
        's_api_key_20_a',
        'w2c_pk_live_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
        2,
        'stale expected version',
        '203.0.113.20'::inet,
        'sql018',
        'sql018:stale-revoke'
    );

    IF v_result.result_status IS DISTINCT FROM 'VERSION_CONFLICT'
       OR v_result.result_replayed IS DISTINCT FROM false THEN
        RAISE EXCEPTION 'stale API Key version was accepted';
    END IF;
END
$stale_revoke$;

RESET ROLE;
SET ROLE w2cpay_table_owner;

SELECT pg_temp.assert_true(
    (
        SELECT status = 'ACTIVE'
        FROM auth.admin_step_up_grants
        WHERE id = :'stale_grant_id'::uuid
    )
    AND (
        SELECT status = 'ACTIVE' AND version = 1
        FROM merchant.api_keys
        WHERE id =
            '00000000-0000-7000-8000-000000002100'::uuid
    )
    AND NOT EXISTS (
        SELECT 1 FROM infra.admin_command_idempotency
        WHERE idempotency_key_hash =
              decode(repeat('64', 32), 'hex')
    )
    AND NOT EXISTS (
        SELECT 1 FROM audit.audit_logs
        WHERE request_id = 'sql018:stale-revoke'
    ),
    'stale revoke retained command side effects'
);

-- A Merchant B administrator cannot revoke Merchant A's key.
SELECT pg_temp.seed_step_up_grant(
    '00000000-0000-7000-8000-000000002020'::uuid,
    '00000000-0000-7000-8000-000000002021'::uuid,
    '00000000-0000-7000-8000-000000002023'::uuid,
    'api_key.revoke', 'API_KEY',
    '00000000-0000-7000-8000-000000002100'::uuid,
    'POST',
    '/api/admin/v1/merchants/{merchant_no}/stores/{store_no}/api-keys/{key_id}/actions/revoke',
    decode(repeat('65', 32), 'hex'),
    decode(repeat('66', 32), 'hex'),
    decode(repeat('67', 32), 'hex'),
    '203.0.113.21'::inet
) AS grant_id
\gset cross_revoke_

RESET ROLE;
SET ROLE w2cpay_api;

DO $cross_tenant_revoke$
DECLARE
    v_result record;
BEGIN
    SELECT *
    INTO v_result
    FROM merchant.revoke_admin_api_key(
        '00000000-0000-7000-8000-000000002020'::uuid,
        '00000000-0000-7000-8000-000000002021'::uuid,
        decode(repeat('66', 32), 'hex'),
        decode(repeat('67', 32), 'hex'),
        decode(repeat('65', 32), 'hex'),
        decode(repeat('68', 32), 'hex'),
        'm_api_key_20_a',
        's_api_key_20_a',
        'w2c_pk_live_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
        1,
        'cross Tenant revoke must fail',
        '203.0.113.21'::inet,
        'sql018',
        'sql018:cross-revoke'
    );

    IF v_result.result_status IS DISTINCT FROM 'REJECTED'
       OR v_result.result_replayed IS DISTINCT FROM false THEN
        RAISE EXCEPTION 'cross-Tenant revoke was not concealed';
    END IF;
END
$cross_tenant_revoke$;

RESET ROLE;
SET ROLE w2cpay_table_owner;

SELECT pg_temp.assert_true(
    (
        SELECT status = 'ACTIVE'
        FROM auth.admin_step_up_grants
        WHERE id = :'cross_revoke_grant_id'::uuid
    )
    AND (
        SELECT status = 'ACTIVE' AND version = 1
        FROM merchant.api_keys
        WHERE id =
            '00000000-0000-7000-8000-000000002100'::uuid
    )
    AND NOT EXISTS (
        SELECT 1 FROM infra.admin_command_idempotency
        WHERE idempotency_key_hash =
              decode(repeat('68', 32), 'hex')
    ),
    'cross-Tenant revoke retained side effects'
);

-- Incident response revocation remains available after both parent rows are
-- disabled.
UPDATE merchant.stores
SET status = 'DISABLED',
    updated_at = statement_timestamp()
WHERE id = '00000000-0000-7000-8000-000000002004'::uuid;

UPDATE merchant.merchants
SET status = 'DISABLED',
    updated_at = statement_timestamp()
WHERE id = '00000000-0000-7000-8000-000000002002'::uuid;

SELECT pg_temp.seed_step_up_grant(
    '00000000-0000-7000-8000-000000002010'::uuid,
    '00000000-0000-7000-8000-000000002011'::uuid,
    '00000000-0000-7000-8000-000000002013'::uuid,
    'api_key.revoke', 'API_KEY',
    '00000000-0000-7000-8000-000000002100'::uuid,
    'POST',
    '/api/admin/v1/merchants/{merchant_no}/stores/{store_no}/api-keys/{key_id}/actions/revoke',
    decode(repeat('69', 32), 'hex'),
    decode(repeat('6a', 32), 'hex'),
    decode(repeat('6b', 32), 'hex'),
    '203.0.113.20'::inet
) AS grant_id
\gset revoke_

RESET ROLE;
SET ROLE w2cpay_api;

SELECT *
FROM merchant.revoke_admin_api_key(
    '00000000-0000-7000-8000-000000002010'::uuid,
    '00000000-0000-7000-8000-000000002011'::uuid,
    decode(repeat('6a', 32), 'hex'),
    decode(repeat('6b', 32), 'hex'),
    decode(repeat('69', 32), 'hex'),
    decode(repeat('6c', 32), 'hex'),
    'm_api_key_20_a',
    's_api_key_20_a',
    'w2c_pk_live_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
    1,
    'revoke under disabled parents',
    '203.0.113.20'::inet,
    'sql018',
    'sql018:revoke'
)
\gset key_revoke_

SELECT pg_temp.assert_true(
    :'key_revoke_result_status' = 'REVOKED'
    AND NOT :'key_revoke_result_replayed'::boolean
    AND :'key_revoke_result_issuance_id'::uuid =
        '00000000-0000-7000-8000-000000002101'::uuid
    AND :'key_revoke_result_api_key_status' = 'REVOKED'
    AND :'key_revoke_result_version'::bigint = 2
    AND :'key_revoke_result_revoked_at' <> '',
    'revoke failed under disabled parents'
);

SELECT *
FROM merchant.revoke_admin_api_key(
    '00000000-0000-7000-8000-000000002010'::uuid,
    '00000000-0000-7000-8000-000000002011'::uuid,
    decode(repeat('6a', 32), 'hex'),
    decode(repeat('6b', 32), 'hex'),
    decode(repeat('69', 32), 'hex'),
    decode(repeat('6c', 32), 'hex'),
    'm_api_key_20_a',
    's_api_key_20_a',
    'w2c_pk_live_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
    1,
    'revoke under disabled parents',
    '203.0.113.20'::inet,
    'sql018',
    'sql018:revoke'
)
\gset revoke_replay_

SELECT pg_temp.assert_true(
    :'revoke_replay_result_status' = 'REPLAYED'
    AND :'revoke_replay_result_replayed'::boolean
    AND :'revoke_replay_result_issuance_id'::uuid =
        :'key_revoke_result_issuance_id'::uuid
    AND :'revoke_replay_result_version'::bigint = 2
    AND :'revoke_replay_result_revoked_at' =
        :'key_revoke_result_revoked_at',
    'revoke exact replay drifted'
);

RESET ROLE;
SET ROLE w2cpay_table_owner;

SELECT pg_temp.assert_true(
    (
        SELECT
            status = 'REVOKED'
            AND version = 2
            AND revoked_at IS NOT NULL
            AND secret_envelope_version = 1
            AND secret_ciphertext = decode(repeat('a1', 71), 'hex')
            AND secret_nonce = decode(repeat('b1', 12), 'hex')
            AND secret_key_version = 7
            AND secret_hash = decode(repeat('c6', 32), 'hex')
        FROM merchant.api_keys
        WHERE id =
            '00000000-0000-7000-8000-000000002100'::uuid
    )
    AND (
        SELECT count(*) = 1
        FROM audit.audit_logs
        WHERE request_id = 'sql018:revoke'
          AND action = 'api_key.revoke'
          AND resource_type = 'API_KEY'
          AND resource_id =
              '00000000-0000-7000-8000-000000002100'::uuid
          AND admin_step_up_grant_id = :'revoke_grant_id'::uuid
          AND old_data->>'status' = 'ACTIVE'
          AND (old_data->>'version')::bigint = 1
          AND new_data->>'status' = 'REVOKED'
          AND (new_data->>'version')::bigint = 2
          AND NOT (old_data || new_data) ?| ARRAY[
              'issuance_id', 'secret_ciphertext', 'secret_nonce',
              'secret_key_version', 'secret_hash',
              'secret_envelope_version', 'plaintext', 'api_secret'
          ]
    )
    AND (
        SELECT
            receipt.response_status = 200
            AND snapshot.resource_type = 'API_KEY'
            AND snapshot.response_payload->>'status' = 'REVOKED'
            AND (snapshot.response_payload->>'version')::bigint = 2
            AND NOT snapshot.response_payload ?| ARRAY[
                'issuance_id', 'secret_ciphertext', 'secret_nonce',
                'secret_key_version', 'secret_hash',
                'secret_envelope_version', 'plaintext', 'api_secret'
            ]
        FROM infra.admin_command_idempotency AS receipt
        JOIN infra.admin_command_response_snapshots AS snapshot
          ON snapshot.receipt_id = receipt.id
        WHERE receipt.idempotency_key_hash =
              decode(repeat('6c', 32), 'hex')
    ),
    'revoke changed secret material or retained unsafe evidence'
);

-- Revoke replay also rechecks live RBAC.
DELETE FROM auth.user_role_bindings
WHERE user_id =
      '00000000-0000-7000-8000-000000002010'::uuid;

RESET ROLE;
SET ROLE w2cpay_api;

DO $revoked_rbac_revoke_replay$
DECLARE
    v_result record;
BEGIN
    SELECT *
    INTO v_result
    FROM merchant.revoke_admin_api_key(
        '00000000-0000-7000-8000-000000002010'::uuid,
        '00000000-0000-7000-8000-000000002011'::uuid,
        decode(repeat('6a', 32), 'hex'),
        decode(repeat('6b', 32), 'hex'),
        decode(repeat('69', 32), 'hex'),
        decode(repeat('6c', 32), 'hex'),
        'm_api_key_20_a',
        's_api_key_20_a',
        'w2c_pk_live_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
        1,
        'revoke under disabled parents',
        '203.0.113.20'::inet,
        'sql018',
        'sql018:revoke'
    );

    IF v_result.result_status IS DISTINCT FROM 'REJECTED'
       OR v_result.result_replayed IS DISTINCT FROM false THEN
        RAISE EXCEPTION 'revoke replay ignored live RBAC revocation';
    END IF;
END
$revoked_rbac_revoke_replay$;

RESET ROLE;
SET ROLE w2cpay_table_owner;

INSERT INTO auth.user_role_bindings (
    user_id, role_id, merchant_id, scope
)
SELECT
    '00000000-0000-7000-8000-000000002010'::uuid,
    role_row.id,
    NULL,
    '{}'::jsonb
FROM auth.roles AS role_row
WHERE role_row.code = 'SUPER_ADMIN';

-- A new receipt cannot revoke a key that is already terminal.
SELECT pg_temp.seed_step_up_grant(
    '00000000-0000-7000-8000-000000002010'::uuid,
    '00000000-0000-7000-8000-000000002011'::uuid,
    '00000000-0000-7000-8000-000000002013'::uuid,
    'api_key.revoke', 'API_KEY',
    '00000000-0000-7000-8000-000000002100'::uuid,
    'POST',
    '/api/admin/v1/merchants/{merchant_no}/stores/{store_no}/api-keys/{key_id}/actions/revoke',
    decode(repeat('6d', 32), 'hex'),
    decode(repeat('6e', 32), 'hex'),
    decode(repeat('6f', 32), 'hex'),
    '203.0.113.20'::inet
) AS grant_id
\gset invalid_state_

RESET ROLE;
SET ROLE w2cpay_api;

DO $already_revoked$
DECLARE
    v_result record;
BEGIN
    SELECT *
    INTO v_result
    FROM merchant.revoke_admin_api_key(
        '00000000-0000-7000-8000-000000002010'::uuid,
        '00000000-0000-7000-8000-000000002011'::uuid,
        decode(repeat('6e', 32), 'hex'),
        decode(repeat('6f', 32), 'hex'),
        decode(repeat('6d', 32), 'hex'),
        decode(repeat('70', 32), 'hex'),
        'm_api_key_20_a',
        's_api_key_20_a',
        'w2c_pk_live_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
        2,
        'already revoked must fail',
        '203.0.113.20'::inet,
        'sql018',
        'sql018:invalid-state'
    );

    IF v_result.result_status IS DISTINCT FROM 'INVALID_STATE'
       OR v_result.result_replayed IS DISTINCT FROM false THEN
        RAISE EXCEPTION 'already-revoked key was accepted';
    END IF;
END
$already_revoked$;

RESET ROLE;
SET ROLE w2cpay_table_owner;

SELECT pg_temp.assert_true(
    (
        SELECT status = 'ACTIVE'
        FROM auth.admin_step_up_grants
        WHERE id = :'invalid_state_grant_id'::uuid
    )
    AND NOT EXISTS (
        SELECT 1 FROM infra.admin_command_idempotency
        WHERE idempotency_key_hash =
              decode(repeat('70', 32), 'hex')
    )
    AND NOT EXISTS (
        SELECT 1 FROM audit.audit_logs
        WHERE request_id = 'sql018:invalid-state'
    ),
    'invalid-state revoke retained command side effects'
);

RESET ROLE;
ROLLBACK;

-- Security-monotonic v20 -> v19 -> v20 round-trip.
BEGIN;
SET ROLE w2cpay_table_owner;

INSERT INTO pricing.currencies (
    id, code, kind, name, display_decimals, calculation_decimals,
    status
) VALUES (
    '00000000-0000-7000-8000-000000002901'::uuid,
    'D20F', 'FIAT', 'API Key Downgrade Fiat', 2, 8, 'ACTIVE'
);

INSERT INTO merchant.merchants (
    id, merchant_no, name, status, timezone,
    default_pricing_currency_id
) VALUES (
    '00000000-0000-7000-8000-000000002902'::uuid,
    'm_api_key_down_20',
    'API Key Downgrade Merchant',
    'ACTIVE',
    'UTC',
    '00000000-0000-7000-8000-000000002901'::uuid
);

INSERT INTO merchant.stores (
    id, merchant_id, store_no, name, domain, status,
    default_pricing_currency_id
) VALUES (
    '00000000-0000-7000-8000-000000002903'::uuid,
    '00000000-0000-7000-8000-000000002902'::uuid,
    's_api_key_down_20',
    'API Key Downgrade Store',
    'api-key-down.example.invalid',
    'ACTIVE',
    '00000000-0000-7000-8000-000000002901'::uuid
);

INSERT INTO merchant.api_keys (
    id, issuance_id, merchant_id, store_id, key_id,
    secret_envelope_version, secret_ciphertext, secret_nonce,
    secret_key_version, secret_hash, secret_fingerprint,
    permissions, allowed_ips, status, expires_at, last_used_at,
    revoked_at, version, created_at, updated_at
) VALUES (
    '00000000-0000-7000-8000-000000002904'::uuid,
    '00000000-0000-7000-8000-000000002905'::uuid,
    '00000000-0000-7000-8000-000000002902'::uuid,
    '00000000-0000-7000-8000-000000002903'::uuid,
    'w2c_pk_live_yyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyy',
    1,
    decode(repeat('d1', 71), 'hex'),
    decode(repeat('d2', 12), 'hex'),
    9,
    decode(repeat('d3', 32), 'hex'),
    'd3d3d3d3d3d3d3d3',
    ARRAY['payment_intent.create']::text[],
    ARRAY[]::cidr[],
    'REVOKED',
    transaction_timestamp() + interval '1 day',
    NULL,
    transaction_timestamp(),
    2,
    transaction_timestamp() - interval '1 minute',
    transaction_timestamp()
);

INSERT INTO auth.users (
    id, username, email, password_hash, role, status,
    two_factor_enabled, credential_version
) VALUES (
    '00000000-0000-7000-8000-000000002920'::uuid,
    'api_key_downgrade_admin_20',
    'api-key-downgrade-admin-20@example.invalid',
    '$argon2id$v=19$m=65536,t=3,p=2$0123456789012345$01234567890123456789012345678901',
    'SUPER_ADMIN', 'ACTIVE', true, 1
);

INSERT INTO auth.auth_sessions (
    id, user_id, family_id, status, mfa_satisfied_at,
    expires_at, credential_version
) VALUES (
    '00000000-0000-7000-8000-000000002921'::uuid,
    '00000000-0000-7000-8000-000000002920'::uuid,
    '00000000-0000-7000-8000-000000002922'::uuid,
    'ACTIVE',
    transaction_timestamp() - interval '1 minute',
    transaction_timestamp() + interval '1 hour',
    1
);

INSERT INTO auth.user_mfa_methods (
    id, user_id, method_type, secret_ciphertext, secret_nonce,
    secret_key_version, status, verified_at
) VALUES (
    '00000000-0000-7000-8000-000000002923'::uuid,
    '00000000-0000-7000-8000-000000002920'::uuid,
    'TOTP',
    decode(repeat('24', 40), 'hex'),
    decode(repeat('25', 12), 'hex'),
    1,
    'ACTIVE',
    transaction_timestamp() - interval '2 minutes'
);

SELECT pg_temp.seed_step_up_grant(
    '00000000-0000-7000-8000-000000002920'::uuid,
    '00000000-0000-7000-8000-000000002921'::uuid,
    '00000000-0000-7000-8000-000000002923'::uuid,
    'api_key.create', 'STORE',
    '00000000-0000-7000-8000-000000002903'::uuid,
    'POST',
    '/api/admin/v1/merchants/{merchant_no}/stores/{store_no}/api-keys',
    decode(repeat('91', 32), 'hex'),
    decode(repeat('92', 32), 'hex'),
    decode(repeat('93', 32), 'hex'),
    '203.0.113.29'::inet
) AS grant_id
\gset downgrade_

INSERT INTO auth.mfa_challenges (
    id, user_id, session_id, purpose, action_code, resource_type,
    resource_id, request_hash, status, attempt_count, max_attempts,
    expires_at, consumed_at, created_at, mfa_method_id,
    credential_version, created_ip, preauth_token_hash,
    client_binding_hash
) VALUES (
    '00000000-0000-7000-8000-000000002925'::uuid,
    '00000000-0000-7000-8000-000000002920'::uuid,
    '00000000-0000-7000-8000-000000002921'::uuid,
    'STEP_UP',
    'api_key.revoke',
    'API_KEY',
    '00000000-0000-7000-8000-000000002904'::uuid,
    pg_temp.test_admin_step_hash(
        'api_key.revoke',
        'API_KEY',
        '00000000-0000-7000-8000-000000002904'::uuid,
        'POST',
        '/api/admin/v1/merchants/{merchant_no}/stores/{store_no}/api-keys/{key_id}/actions/revoke',
        decode(repeat('94', 32), 'hex')
    ),
    'PENDING',
    0,
    5,
    transaction_timestamp() + interval '5 minutes',
    NULL,
    transaction_timestamp(),
    '00000000-0000-7000-8000-000000002923'::uuid,
    1,
    '203.0.113.29'::inet,
    decode(repeat('95', 32), 'hex'),
    decode(repeat('96', 32), 'hex')
);

RESET ROLE;
COMMIT;

\ir ../../migrations/000020_admin_api_key_lifecycle.down.sql

DO $down_shape$
DECLARE
    v_signature text;
    v_audit_before bigint;
    v_audit_after bigint;
    v_pollution_rejected boolean := false;
    v_constraint text;
BEGIN
    FOREACH v_signature IN ARRAY ARRAY[
        'merchant.create_admin_api_key(uuid,uuid,bytea,bytea,bytea,bytea,character varying,character varying,uuid,uuid,uuid,uuid,character varying,bytea,bytea,integer,integer,bytea,character,text[],cidr[],timestamp with time zone,text,inet,character varying,character varying)',
        'merchant.revoke_admin_api_key(uuid,uuid,bytea,bytea,bytea,bytea,character varying,character varying,character varying,bigint,text,inet,character varying,character varying)',
        'merchant.required_api_key_kek_versions()',
        'merchant.execute_admin_api_key_command(character varying,uuid,uuid,bytea,bytea,bytea,bytea,character varying,character varying,uuid,uuid,uuid,uuid,character varying,bytea,bytea,integer,integer,bytea,character varying,text[],cidr[],timestamp with time zone,bigint,text,inet,character varying,character varying)'
    ]
    LOOP
        IF pg_catalog.to_regprocedure(v_signature) IS NOT NULL THEN
            RAISE EXCEPTION 'down retained v20 function %', v_signature;
        END IF;
    END LOOP;

    IF pg_catalog.to_regprocedure(
           'infra.is_api_key_audit_text_safe(text)'
       ) IS NULL
       OR has_function_privilege(
           'w2cpay_api',
           'infra.is_api_key_audit_text_safe(text)'::regprocedure,
           'EXECUTE'
       )
       OR NOT has_function_privilege(
           'w2cpay_state_owner',
           'infra.is_api_key_audit_text_safe(text)'::regprocedure,
           'EXECUTE'
       )
       OR NOT EXISTS (
           SELECT 1
           FROM pg_catalog.pg_constraint AS constraint_row
           WHERE constraint_row.conrelid = 'audit.audit_logs'::regclass
             AND constraint_row.conname =
                 'ck_audit_logs_api_key_credential_pollution'
             AND constraint_row.contype = 'c'
             AND constraint_row.convalidated
             AND NOT constraint_row.condeferrable
             AND NOT constraint_row.condeferred
       ) THEN
        RAISE EXCEPTION
            'down weakened the Audit credential-pollution floor';
    END IF;

    IF (
        SELECT count(*)
        FROM auth.admin_step_up_actions
        WHERE (action_code, resource_type) IN (
            ('api_key.create', 'STORE'),
            ('api_key.revoke', 'API_KEY')
        )
          AND status = 'DISABLED'
    ) <> 2
       OR has_table_privilege(
           'w2cpay_state_owner',
           'merchant.api_keys',
           'INSERT'
       )
       OR has_any_column_privilege(
           'w2cpay_state_owner',
           'merchant.api_keys',
           'INSERT'
       )
       OR has_any_column_privilege(
           'w2cpay_state_owner',
           'merchant.api_keys',
           'UPDATE'
       )
       OR has_table_privilege(
           'w2cpay_api',
           'merchant.api_keys',
           'SELECT'
       )
       OR has_any_column_privilege(
           'w2cpay_api',
           'merchant.api_keys',
           'INSERT'
       )
       OR has_any_column_privilege(
           'w2cpay_api',
           'merchant.api_keys',
           'UPDATE'
       )
       OR NOT has_column_privilege(
           'w2cpay_api',
           'merchant.api_keys',
           'key_id',
           'SELECT'
       )
       OR has_column_privilege(
           'w2cpay_api',
           'merchant.api_keys',
           'secret_ciphertext',
           'SELECT'
       ) THEN
        RAISE EXCEPTION 'down retained mutation or secret capability';
    END IF;

    IF (
        SELECT
            issuance_id =
                '00000000-0000-7000-8000-000000002905'::uuid
            AND status = 'REVOKED'
            AND version = 2
            AND secret_envelope_version = 1
            AND secret_ciphertext = decode(repeat('d1', 71), 'hex')
            AND secret_nonce = decode(repeat('d2', 12), 'hex')
            AND secret_key_version = 9
            AND secret_hash = decode(repeat('d3', 32), 'hex')
        FROM merchant.api_keys
        WHERE id =
            '00000000-0000-7000-8000-000000002904'::uuid
    ) IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'down changed retained API Key evidence';
    END IF;

    IF (
        SELECT status
        FROM auth.admin_step_up_grants
        WHERE user_id =
              '00000000-0000-7000-8000-000000002920'::uuid
          AND action_code = 'api_key.create'
          AND resource_type = 'STORE'
          AND resource_id =
              '00000000-0000-7000-8000-000000002903'::uuid
    ) <> 'REVOKED'
       OR (
           SELECT status
           FROM auth.mfa_challenges
           WHERE id =
               '00000000-0000-7000-8000-000000002925'::uuid
       ) <> 'FAILED'
       OR (
           SELECT count(*)
           FROM auth.auth_security_events AS security_event
           WHERE security_event.user_id =
                 '00000000-0000-7000-8000-000000002920'::uuid
             AND (
                 (
                     security_event.event_type =
                         'auth.mfa.step_up.api_key_v20_grant_downgrade'
                     AND security_event.details->>'action_code' =
                         'api_key.create'
                     AND security_event.details->>'resource_id' =
                         '00000000-0000-7000-8000-000000002903'
                     AND security_event.details->>'terminal_status' =
                         'REVOKED'
                 )
                 OR (
                     security_event.event_type =
                         'auth.mfa.step_up.api_key_v20_challenge_downgrade'
                     AND security_event.details->>'challenge_id' =
                         '00000000-0000-7000-8000-000000002925'
                     AND security_event.details->>'terminal_status' =
                         'FAILED'
                 )
             )
       ) <> 2 THEN
        RAISE EXCEPTION
            'down failed to terminate live API Key credentials';
    END IF;

    SELECT count(*) INTO v_audit_before FROM audit.audit_logs;
    BEGIN
        INSERT INTO audit.audit_logs (
            action,
            resource_type,
            reason,
            user_agent,
            request_id
        ) VALUES (
            'api_key.revoke',
            'API_KEY',
            'safe rollback reason',
            'Authorization: REDACTED',
            'sql018:down-audit-pollution'
        );
    EXCEPTION WHEN check_violation THEN
        GET STACKED DIAGNOSTICS
            v_constraint = CONSTRAINT_NAME;
        v_pollution_rejected :=
            v_constraint =
                'ck_audit_logs_api_key_credential_pollution';
    END;
    SELECT count(*) INTO v_audit_after FROM audit.audit_logs;

    IF NOT v_pollution_rejected
       OR v_audit_after <> v_audit_before
       OR EXISTS (
           SELECT 1
           FROM audit.audit_logs
           WHERE request_id = 'sql018:down-audit-pollution'
       ) THEN
        RAISE EXCEPTION
            'down persisted credential-shaped Audit text';
    END IF;
END
$down_shape$;

\ir ../../migrations/000020_admin_api_key_lifecycle.up.sql

DO $reup_shape$
DECLARE
    v_create regprocedure :=
        'merchant.create_admin_api_key(uuid,uuid,bytea,bytea,bytea,bytea,character varying,character varying,uuid,uuid,uuid,uuid,character varying,bytea,bytea,integer,integer,bytea,character,text[],cidr[],timestamp with time zone,text,inet,character varying,character varying)'::regprocedure;
BEGIN
    IF NOT has_function_privilege(
        'w2cpay_api',
        v_create,
        'EXECUTE'
    )
       OR pg_catalog.to_regprocedure(
           'merchant.required_api_key_kek_versions()'
       ) IS NULL
       OR pg_catalog.to_regprocedure(
           'infra.is_api_key_audit_text_safe(text)'
       ) IS NULL
       OR NOT EXISTS (
           SELECT 1
           FROM pg_catalog.pg_constraint AS constraint_row
           WHERE constraint_row.conrelid = 'audit.audit_logs'::regclass
             AND constraint_row.conname =
                 'ck_audit_logs_api_key_credential_pollution'
             AND constraint_row.contype = 'c'
             AND constraint_row.convalidated
       )
       OR (
           SELECT count(*)
           FROM auth.admin_step_up_actions
           WHERE (action_code, resource_type) IN (
               ('api_key.create', 'STORE'),
               ('api_key.revoke', 'API_KEY')
           )
             AND status = 'ACTIVE'
       ) <> 2
       OR NOT has_column_privilege(
           'w2cpay_state_owner',
           'merchant.api_keys',
           'secret_ciphertext',
           'INSERT'
       )
       OR has_column_privilege(
           'w2cpay_state_owner',
           'merchant.api_keys',
           'secret_ciphertext',
           'SELECT'
       )
       OR has_table_privilege(
           'w2cpay_api',
           'merchant.api_keys',
           'SELECT'
       )
       OR has_column_privilege(
           'w2cpay_api',
           'merchant.api_keys',
           'secret_hash',
           'SELECT'
       ) THEN
        RAISE EXCEPTION 're-up did not restore safe v20 boundary';
    END IF;

    IF (
        SELECT
            status = 'REVOKED'
            AND version = 2
            AND secret_ciphertext = decode(repeat('d1', 71), 'hex')
            AND secret_hash = decode(repeat('d3', 32), 'hex')
        FROM merchant.api_keys
        WHERE id =
            '00000000-0000-7000-8000-000000002904'::uuid
    ) IS DISTINCT FROM true THEN
        RAISE EXCEPTION 're-up changed retained API Key evidence';
    END IF;
END
$reup_shape$;

RESET ROLE;

SELECT COALESCE(
           pg_catalog.to_regrole('w2cpay_api_login')::text,
           'w2cpay_api'
       ) AS api_session_role
\gset

SET SESSION AUTHORIZATION :"api_session_role";

SELECT pg_temp.assert_true(
    array_position(
        merchant.required_api_key_kek_versions(),
        9
    ) IS NOT NULL,
    're-up KEK discovery omitted the retained version'
);

RESET SESSION AUTHORIZATION;

BEGIN;
SET ROLE w2cpay_table_owner;

DELETE FROM auth.auth_security_events
WHERE user_id =
      '00000000-0000-7000-8000-000000002920'::uuid;
DELETE FROM auth.admin_step_up_grants
WHERE user_id =
      '00000000-0000-7000-8000-000000002920'::uuid;
DELETE FROM auth.mfa_challenges
WHERE user_id =
      '00000000-0000-7000-8000-000000002920'::uuid;
DELETE FROM auth.user_mfa_methods
WHERE user_id =
      '00000000-0000-7000-8000-000000002920'::uuid;
DELETE FROM auth.auth_sessions
WHERE user_id =
      '00000000-0000-7000-8000-000000002920'::uuid;
DELETE FROM auth.users
WHERE id =
      '00000000-0000-7000-8000-000000002920'::uuid;
DELETE FROM merchant.api_keys
WHERE id =
      '00000000-0000-7000-8000-000000002904'::uuid;
DELETE FROM merchant.stores
WHERE id =
      '00000000-0000-7000-8000-000000002903'::uuid;
DELETE FROM merchant.merchants
WHERE id =
      '00000000-0000-7000-8000-000000002902'::uuid;
DELETE FROM pricing.currencies
WHERE id =
      '00000000-0000-7000-8000-000000002901'::uuid;

RESET ROLE;
COMMIT;
