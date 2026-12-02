-- Step-up-bound administrator Tenant create boundary.
--
-- API retains no direct Tenant/Audit DML. First execution, live authorization,
-- idempotency claim, disabled resource creation and Audit evidence are atomic.

BEGIN;

SET ROLE w2cpay_table_owner;

CREATE TABLE IF NOT EXISTS auth.admin_step_up_actions (
    action_code varchar(96) NOT NULL,
    resource_type varchar(64) NOT NULL,
    permission_code varchar(96) NOT NULL
        REFERENCES auth.permissions(code) ON DELETE RESTRICT,
    scope_policy varchar(40) NOT NULL,
    http_method varchar(8) NOT NULL,
    route_template varchar(256) NOT NULL,
    collection_resource_id uuid,
    status varchar(16) NOT NULL DEFAULT 'ACTIVE',
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (action_code, resource_type),
    CONSTRAINT ck_admin_step_up_actions_scope CHECK (
        scope_policy IN (
            'PLATFORM_ONLY',
            'PLATFORM_OR_RESOURCE_MERCHANT'
        )
    ),
    CONSTRAINT ck_admin_step_up_actions_method CHECK (
        http_method IN ('POST', 'PUT', 'PATCH', 'DELETE')
    ),
    CONSTRAINT ck_admin_step_up_actions_route CHECK (
        char_length(route_template) BETWEEN 2 AND 256
        AND left(route_template, 1) = '/'
    ),
    CONSTRAINT ck_admin_step_up_actions_status CHECK (
        status IN ('ACTIVE', 'DISABLED')
    ),
    CONSTRAINT ck_admin_step_up_actions_collection CHECK (
        (
            resource_type = 'MERCHANT_COLLECTION'
            AND collection_resource_id IS NOT NULL
        )
        OR (
            resource_type <> 'MERCHANT_COLLECTION'
            AND collection_resource_id IS NULL
        )
    )
);

DO $validate_admin_step_up_actions_shape$
DECLARE
    v_owner name;
BEGIN
    SELECT owner.rolname INTO v_owner
    FROM pg_catalog.pg_class AS relation
    JOIN pg_catalog.pg_roles AS owner ON owner.oid = relation.relowner
    WHERE relation.oid = 'auth.admin_step_up_actions'::regclass
      AND relation.relkind = 'r';
    IF v_owner IS DISTINCT FROM 'w2cpay_table_owner'
       OR (
           SELECT count(*)
           FROM pg_catalog.pg_attribute AS attribute
           JOIN (
               VALUES
                   ('action_code', 'character varying(96)', true),
                   ('resource_type', 'character varying(64)', true),
                   ('permission_code', 'character varying(96)', true),
                   ('scope_policy', 'character varying(40)', true),
                   ('http_method', 'character varying(8)', true),
                   ('route_template', 'character varying(256)', true),
                   ('collection_resource_id', 'uuid', false),
                   ('status', 'character varying(16)', true),
                   ('created_at', 'timestamp with time zone', true),
                   ('updated_at', 'timestamp with time zone', true)
           ) AS expected(name, data_type, not_null)
             ON expected.name = attribute.attname
            AND expected.data_type =
                pg_catalog.format_type(
                    attribute.atttypid,
                    attribute.atttypmod
                )
            AND expected.not_null = attribute.attnotnull
           WHERE attribute.attrelid =
                 'auth.admin_step_up_actions'::regclass
             AND attribute.attnum > 0
             AND NOT attribute.attisdropped
       ) <> 10
       OR (
           SELECT count(*)
           FROM pg_catalog.pg_attrdef AS default_row
           JOIN pg_catalog.pg_attribute AS attribute
             ON attribute.attrelid = default_row.adrelid
            AND attribute.attnum = default_row.adnum
           JOIN (
               VALUES
                   ('status', '''ACTIVE''::character varying'),
                   ('created_at', 'statement_timestamp()'),
                   ('updated_at', 'statement_timestamp()')
           ) AS expected(name, expression)
             ON expected.name = attribute.attname
            AND expected.expression =
                pg_catalog.pg_get_expr(
                    default_row.adbin,
                    default_row.adrelid
                )
           WHERE default_row.adrelid =
                 'auth.admin_step_up_actions'::regclass
       ) <> 3
       OR (
           SELECT count(*)
           FROM pg_catalog.pg_attrdef AS default_row
           WHERE default_row.adrelid =
                 'auth.admin_step_up_actions'::regclass
       ) <> 3
       OR (
           SELECT count(*)
           FROM pg_catalog.pg_constraint AS constraint_row
           JOIN (
               VALUES
                   (
                       'admin_step_up_actions_pkey',
                       'PRIMARY KEY (action_code, resource_type)'
                   ),
                   (
                       'admin_step_up_actions_permission_code_fkey',
                       'FOREIGN KEY (permission_code) REFERENCES auth.permissions(code) ON DELETE RESTRICT'
                   ),
                   (
                       'ck_admin_step_up_actions_scope',
                       'CHECK (scope_policy::text = ANY (ARRAY[''PLATFORM_ONLY''::character varying, ''PLATFORM_OR_RESOURCE_MERCHANT''::character varying]::text[]))'
                   ),
                   (
                       'ck_admin_step_up_actions_method',
                       'CHECK (http_method::text = ANY (ARRAY[''POST''::character varying, ''PUT''::character varying, ''PATCH''::character varying, ''DELETE''::character varying]::text[]))'
                   ),
                   (
                       'ck_admin_step_up_actions_route',
                       'CHECK (char_length(route_template::text) >= 2 AND char_length(route_template::text) <= 256 AND "left"(route_template::text, 1) = ''/''::text)'
                   ),
                   (
                       'ck_admin_step_up_actions_status',
                       'CHECK (status::text = ANY (ARRAY[''ACTIVE''::character varying, ''DISABLED''::character varying]::text[]))'
                   ),
                   (
                       'ck_admin_step_up_actions_collection',
                       'CHECK (resource_type::text = ''MERCHANT_COLLECTION''::text AND collection_resource_id IS NOT NULL OR resource_type::text <> ''MERCHANT_COLLECTION''::text AND collection_resource_id IS NULL)'
                   )
           ) AS expected(name, definition)
             ON expected.name = constraint_row.conname
            AND expected.definition =
                pg_catalog.pg_get_constraintdef(
                    constraint_row.oid,
                    true
                )
           WHERE constraint_row.conrelid =
                 'auth.admin_step_up_actions'::regclass
             AND constraint_row.convalidated
       ) <> 7
       OR (
           SELECT count(*)
           FROM pg_catalog.pg_attribute AS attribute
           WHERE attribute.attrelid =
                 'auth.admin_step_up_actions'::regclass
             AND attribute.attnum > 0
             AND NOT attribute.attisdropped
       ) <> 10
       OR NOT EXISTS (
           SELECT 1
           FROM pg_catalog.pg_constraint AS constraint_row
           WHERE constraint_row.conrelid =
                 'auth.admin_step_up_actions'::regclass
             AND constraint_row.contype = 'p'
             AND constraint_row.conkey = ARRAY[1, 2]::smallint[]
       ) THEN
        RAISE EXCEPTION USING ERRCODE = '55000',
            MESSAGE = 'retained STEP_UP action registry has unsafe shape';
    END IF;
END
$validate_admin_step_up_actions_shape$;

INSERT INTO auth.admin_step_up_actions (
    action_code, resource_type, permission_code, scope_policy,
    http_method, route_template, collection_resource_id, status
)
VALUES
    (
        'invoice.resolve_no_valid_payment',
        'INVOICE',
        'invoice.manual_confirm',
        'PLATFORM_OR_RESOURCE_MERCHANT',
        'POST',
        '/api/admin/v1/invoices/{invoice_no}/actions/resolve-no-valid-payment',
        NULL,
        'ACTIVE'
    ),
    (
        'merchant.create',
        'MERCHANT_COLLECTION',
        'merchant.write',
        'PLATFORM_ONLY',
        'POST',
        '/api/admin/v1/merchants',
        'bb05e80a-6b7e-4bda-967e-176c350c3046'::uuid,
        'ACTIVE'
    ),
    (
        'store.create',
        'MERCHANT',
        'store.write',
        'PLATFORM_OR_RESOURCE_MERCHANT',
        'POST',
        '/api/admin/v1/merchants/{merchant_no}/stores',
        NULL,
        'ACTIVE'
    )
ON CONFLICT (action_code, resource_type) DO UPDATE
SET permission_code = EXCLUDED.permission_code,
    scope_policy = EXCLUDED.scope_policy,
    http_method = EXCLUDED.http_method,
    route_template = EXCLUDED.route_template,
    collection_resource_id = EXCLUDED.collection_resource_id,
    status = 'ACTIVE',
    updated_at = statement_timestamp();

-- Keep the old constraint name for compatibility with the v17 catalog test.
-- The FK makes the table-backed registry authoritative for known pairs.
ALTER TABLE auth.admin_step_up_grants
    DROP CONSTRAINT ck_admin_step_up_grants_registry,
    DROP CONSTRAINT IF EXISTS fk_admin_step_up_grants_action_registry,
    ADD CONSTRAINT ck_admin_step_up_grants_registry CHECK (
        (
            action_code = 'invoice.resolve_no_valid_payment'
            AND resource_type = 'INVOICE'
        )
        OR (
            action_code = 'merchant.create'
            AND resource_type = 'MERCHANT_COLLECTION'
        )
        OR (
            action_code = 'store.create'
            AND resource_type = 'MERCHANT'
        )
    ),
    ADD CONSTRAINT fk_admin_step_up_grants_action_registry
        FOREIGN KEY (action_code, resource_type)
        REFERENCES auth.admin_step_up_actions (
            action_code, resource_type
        )
        ON DELETE RESTRICT;

ALTER TABLE audit.audit_logs
    ADD COLUMN IF NOT EXISTS admin_step_up_grant_id uuid;

DO $ensure_audit_step_up_grant_fk$
DECLARE
    v_definition text;
BEGIN
    SELECT pg_catalog.pg_get_constraintdef(constraint_row.oid, true)
    INTO v_definition
    FROM pg_catalog.pg_constraint AS constraint_row
    WHERE constraint_row.conrelid = 'audit.audit_logs'::regclass
      AND constraint_row.conname = 'fk_audit_logs_admin_step_up_grant';
    IF v_definition IS NULL THEN
        ALTER TABLE audit.audit_logs
            ADD CONSTRAINT fk_audit_logs_admin_step_up_grant
            FOREIGN KEY (admin_step_up_grant_id)
            REFERENCES auth.admin_step_up_grants(id)
            ON DELETE RESTRICT;
    ELSIF v_definition NOT LIKE
          'FOREIGN KEY (admin_step_up_grant_id) REFERENCES auth.admin_step_up_grants(id)%' THEN
        RAISE EXCEPTION USING ERRCODE = '55000',
            MESSAGE = 'retained Audit STEP_UP grant FK has unsafe shape';
    END IF;
END
$ensure_audit_step_up_grant_fk$;

CREATE INDEX IF NOT EXISTS ix_audit_logs_admin_step_up_grant
    ON audit.audit_logs (admin_step_up_grant_id)
    WHERE admin_step_up_grant_id IS NOT NULL;

DO $validate_audit_step_up_evidence_shape$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_catalog.pg_attribute AS attribute
        WHERE attribute.attrelid = 'audit.audit_logs'::regclass
          AND attribute.attname = 'admin_step_up_grant_id'
          AND attribute.atttypid = 'uuid'::regtype
          AND NOT attribute.attnotnull
    ) OR NOT EXISTS (
        SELECT 1
        FROM pg_catalog.pg_indexes AS index_row
        WHERE index_row.schemaname = 'audit'
          AND index_row.tablename = 'audit_logs'
          AND index_row.indexname = 'ix_audit_logs_admin_step_up_grant'
          AND index_row.indexdef =
              'CREATE INDEX ix_audit_logs_admin_step_up_grant ON audit.audit_logs USING btree (admin_step_up_grant_id) WHERE (admin_step_up_grant_id IS NOT NULL)'
    ) THEN
        RAISE EXCEPTION USING ERRCODE = '55000',
            MESSAGE = 'retained Audit STEP_UP evidence has unsafe shape';
    END IF;
END
$validate_audit_step_up_evidence_shape$;

CREATE TABLE IF NOT EXISTS infra.admin_command_idempotency (
    id uuid PRIMARY KEY DEFAULT infra.uuid_v7(),
    scope_type varchar(20) NOT NULL,
    scope_id uuid NOT NULL,
    route_scope varchar(256) NOT NULL,
    idempotency_key_hash bytea NOT NULL,
    request_fingerprint bytea NOT NULL,
    actor_user_id uuid NOT NULL
        REFERENCES auth.users(id) ON DELETE RESTRICT,
    admin_step_up_grant_id uuid NOT NULL
        REFERENCES auth.admin_step_up_grants(id) ON DELETE RESTRICT,
    resource_type varchar(32) NOT NULL,
    resource_id uuid,
    state varchar(16) NOT NULL DEFAULT 'PROCESSING',
    response_status smallint,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    completed_at timestamptz,
    expires_at timestamptz NOT NULL,
    CONSTRAINT uq_admin_command_idempotency UNIQUE (
        scope_type, scope_id, route_scope, idempotency_key_hash
    ),
    CONSTRAINT ck_admin_command_idempotency_scope CHECK (
        scope_type IN ('PLATFORM', 'MERCHANT')
    ),
    CONSTRAINT ck_admin_command_idempotency_route CHECK (
        char_length(route_scope) BETWEEN 2 AND 256
        AND left(route_scope, 1) = '/'
    ),
    CONSTRAINT ck_admin_command_idempotency_hashes CHECK (
        octet_length(idempotency_key_hash) = 32
        AND idempotency_key_hash <> decode(repeat('00', 32), 'hex')
        AND octet_length(request_fingerprint) = 32
        AND request_fingerprint <> decode(repeat('00', 32), 'hex')
    ),
    CONSTRAINT ck_admin_command_idempotency_resource CHECK (
        resource_type IN ('MERCHANT', 'STORE')
    ),
    CONSTRAINT ck_admin_command_idempotency_state CHECK (
        state IN ('PROCESSING', 'COMPLETED')
    ),
    CONSTRAINT ck_admin_command_idempotency_completion CHECK (
        (
            state = 'PROCESSING'
            AND resource_id IS NULL
            AND response_status IS NULL
            AND completed_at IS NULL
        )
        OR (
            state = 'COMPLETED'
            AND resource_id IS NOT NULL
            AND response_status BETWEEN 200 AND 299
            AND completed_at IS NOT NULL
            AND completed_at >= created_at
        )
    ),
    CONSTRAINT ck_admin_command_idempotency_expiry CHECK (
        expires_at > created_at
        AND expires_at <= created_at + interval '31 days'
    )
);

DO $validate_admin_command_idempotency_shape$
DECLARE
    v_owner name;
BEGIN
    SELECT owner.rolname INTO v_owner
    FROM pg_catalog.pg_class AS relation
    JOIN pg_catalog.pg_roles AS owner ON owner.oid = relation.relowner
    WHERE relation.oid = 'infra.admin_command_idempotency'::regclass
      AND relation.relkind = 'r';
    IF v_owner IS DISTINCT FROM 'w2cpay_table_owner'
       OR (
           SELECT count(*)
           FROM pg_catalog.pg_attribute AS attribute
           JOIN (
               VALUES
                   ('id', 'uuid', true),
                   ('scope_type', 'character varying(20)', true),
                   ('scope_id', 'uuid', true),
                   ('route_scope', 'character varying(256)', true),
                   ('idempotency_key_hash', 'bytea', true),
                   ('request_fingerprint', 'bytea', true),
                   ('actor_user_id', 'uuid', true),
                   ('admin_step_up_grant_id', 'uuid', true),
                   ('resource_type', 'character varying(32)', true),
                   ('resource_id', 'uuid', false),
                   ('state', 'character varying(16)', true),
                   ('response_status', 'smallint', false),
                   ('created_at', 'timestamp with time zone', true),
                   ('completed_at', 'timestamp with time zone', false),
                   ('expires_at', 'timestamp with time zone', true)
           ) AS expected(name, data_type, not_null)
             ON expected.name = attribute.attname
            AND expected.data_type =
                pg_catalog.format_type(
                    attribute.atttypid,
                    attribute.atttypmod
                )
            AND expected.not_null = attribute.attnotnull
           WHERE attribute.attrelid =
                 'infra.admin_command_idempotency'::regclass
             AND attribute.attnum > 0
             AND NOT attribute.attisdropped
       ) <> 15
       OR (
           SELECT count(*)
           FROM pg_catalog.pg_attrdef AS default_row
           JOIN pg_catalog.pg_attribute AS attribute
             ON attribute.attrelid = default_row.adrelid
            AND attribute.attnum = default_row.adnum
           JOIN (
               VALUES
                   ('id', 'infra.uuid_v7()'),
                   ('state', '''PROCESSING''::character varying'),
                   ('created_at', 'statement_timestamp()')
           ) AS expected(name, expression)
             ON expected.name = attribute.attname
            AND expected.expression =
                pg_catalog.pg_get_expr(
                    default_row.adbin,
                    default_row.adrelid
                )
           WHERE default_row.adrelid =
                 'infra.admin_command_idempotency'::regclass
       ) <> 3
       OR (
           SELECT count(*)
           FROM pg_catalog.pg_attrdef AS default_row
           WHERE default_row.adrelid =
                 'infra.admin_command_idempotency'::regclass
       ) <> 3
       OR NOT EXISTS (
           SELECT 1
           FROM pg_catalog.pg_attribute AS attribute
           WHERE attribute.attrelid =
                 'infra.admin_command_idempotency'::regclass
             AND attribute.attname = 'admin_step_up_grant_id'
             AND attribute.atttypid = 'uuid'::regtype
             AND attribute.attnotnull
       )
       OR NOT EXISTS (
           SELECT 1
           FROM pg_catalog.pg_constraint AS constraint_row
           WHERE constraint_row.conrelid =
                 'infra.admin_command_idempotency'::regclass
             AND constraint_row.conname =
                 'uq_admin_command_idempotency'
             AND constraint_row.contype = 'u'
             AND constraint_row.convalidated
       )
       OR (
           SELECT count(*)
           FROM pg_catalog.pg_constraint AS constraint_row
           JOIN (
               VALUES
                   (
                       'admin_command_idempotency_pkey',
                       'PRIMARY KEY (id)'
                   ),
                   (
                       'admin_command_idempotency_actor_user_id_fkey',
                       'FOREIGN KEY (actor_user_id) REFERENCES auth.users(id) ON DELETE RESTRICT'
                   ),
                   (
                       'admin_command_idempotency_admin_step_up_grant_id_fkey',
                       'FOREIGN KEY (admin_step_up_grant_id) REFERENCES auth.admin_step_up_grants(id) ON DELETE RESTRICT'
                   ),
                   (
                       'uq_admin_command_idempotency',
                       'UNIQUE (scope_type, scope_id, route_scope, idempotency_key_hash)'
                   ),
                   (
                       'ck_admin_command_idempotency_scope',
                       'CHECK (scope_type::text = ANY (ARRAY[''PLATFORM''::character varying, ''MERCHANT''::character varying]::text[]))'
                   ),
                   (
                       'ck_admin_command_idempotency_route',
                       'CHECK (char_length(route_scope::text) >= 2 AND char_length(route_scope::text) <= 256 AND "left"(route_scope::text, 1) = ''/''::text)'
                   ),
                   (
                       'ck_admin_command_idempotency_hashes',
                       'CHECK (octet_length(idempotency_key_hash) = 32 AND idempotency_key_hash <> decode(repeat(''00''::text, 32), ''hex''::text) AND octet_length(request_fingerprint) = 32 AND request_fingerprint <> decode(repeat(''00''::text, 32), ''hex''::text))'
                   ),
                   (
                       'ck_admin_command_idempotency_resource',
                       'CHECK (resource_type::text = ANY (ARRAY[''MERCHANT''::character varying, ''STORE''::character varying]::text[]))'
                   ),
                   (
                       'ck_admin_command_idempotency_state',
                       'CHECK (state::text = ANY (ARRAY[''PROCESSING''::character varying, ''COMPLETED''::character varying]::text[]))'
                   ),
                   (
                       'ck_admin_command_idempotency_completion',
                       'CHECK (state::text = ''PROCESSING''::text AND resource_id IS NULL AND response_status IS NULL AND completed_at IS NULL OR state::text = ''COMPLETED''::text AND resource_id IS NOT NULL AND response_status >= 200 AND response_status <= 299 AND completed_at IS NOT NULL AND completed_at >= created_at)'
                   ),
                   (
                       'ck_admin_command_idempotency_expiry',
                       'CHECK (expires_at > created_at AND expires_at <= (created_at + ''31 days''::interval))'
                   )
           ) AS expected(name, definition)
             ON expected.name = constraint_row.conname
            AND expected.definition =
                pg_catalog.pg_get_constraintdef(
                    constraint_row.oid,
                    true
                )
           WHERE constraint_row.conrelid =
                 'infra.admin_command_idempotency'::regclass
             AND constraint_row.convalidated
       ) <> 11
       OR (
           SELECT count(*)
           FROM pg_catalog.pg_attribute AS attribute
           WHERE attribute.attrelid =
                 'infra.admin_command_idempotency'::regclass
             AND attribute.attnum > 0
             AND NOT attribute.attisdropped
       ) <> 15
       OR NOT EXISTS (
           SELECT 1
           FROM pg_catalog.pg_constraint AS constraint_row
           WHERE constraint_row.conrelid =
                 'infra.admin_command_idempotency'::regclass
             AND constraint_row.conname =
                 'admin_command_idempotency_admin_step_up_grant_id_fkey'
             AND pg_catalog.pg_get_constraintdef(
                 constraint_row.oid,
                 true
             ) LIKE
                 'FOREIGN KEY (admin_step_up_grant_id) REFERENCES auth.admin_step_up_grants(id)%'
       ) THEN
        RAISE EXCEPTION USING ERRCODE = '55000',
            MESSAGE = 'retained administrator idempotency evidence has unsafe shape';
    END IF;
END
$validate_admin_command_idempotency_shape$;

CREATE INDEX IF NOT EXISTS ix_admin_command_idempotency_expiry
    ON infra.admin_command_idempotency (expires_at);

DO $validate_admin_command_idempotency_index$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_catalog.pg_indexes AS index_row
        WHERE index_row.schemaname = 'infra'
          AND index_row.tablename = 'admin_command_idempotency'
          AND index_row.indexname = 'ix_admin_command_idempotency_expiry'
          AND index_row.indexdef =
              'CREATE INDEX ix_admin_command_idempotency_expiry ON infra.admin_command_idempotency USING btree (expires_at)'
    ) THEN
        RAISE EXCEPTION USING ERRCODE = '55000',
            MESSAGE = 'retained administrator idempotency index has unsafe shape';
    END IF;
END
$validate_admin_command_idempotency_index$;

COMMENT ON TABLE infra.admin_command_idempotency IS
    'Hash-only receipts for administrator commands; raw Idempotency-Key values are never stored';

REVOKE ALL PRIVILEGES ON TABLE
    auth.admin_step_up_actions,
    infra.admin_command_idempotency
FROM PUBLIC, w2cpay_state_owner, w2cpay_api, w2cpay_auth,
     w2cpay_bootstrap, w2cpay_watcher, w2cpay_worker,
     w2cpay_readonly, w2cpay_backup
CASCADE;

GRANT SELECT ON TABLE auth.admin_step_up_actions
    TO w2cpay_state_owner, w2cpay_backup;
GRANT SELECT, INSERT ON TABLE infra.admin_command_idempotency
    TO w2cpay_state_owner;
GRANT UPDATE (state, resource_id, response_status, completed_at)
    ON TABLE infra.admin_command_idempotency TO w2cpay_state_owner;
GRANT SELECT ON TABLE infra.admin_command_idempotency TO w2cpay_backup;

GRANT SELECT ON TABLE
    auth.users,
    auth.auth_sessions,
    auth.roles,
    auth.permissions,
    auth.role_permissions,
    auth.user_role_bindings,
    pricing.currencies,
    merchant.merchants,
    merchant.stores
TO w2cpay_state_owner;

-- Row locks used by live RBAC revalidation require an UPDATE privilege. Only
-- immutable evidence timestamps are granted, never role/scope/permission IDs.
GRANT UPDATE (created_at)
    ON auth.roles, auth.permissions,
       auth.user_role_bindings, auth.role_permissions
    TO w2cpay_state_owner;
GRANT UPDATE (updated_at)
    ON pricing.currencies, merchant.merchants, merchant.stores
    TO w2cpay_state_owner;

GRANT INSERT (
    id, merchant_no, name, status, timezone,
    default_pricing_currency_id, default_markup_bps,
    created_at, updated_at
) ON merchant.merchants TO w2cpay_state_owner;

GRANT INSERT (
    id, merchant_id, store_no, name, domain, status,
    default_pricing_currency_id, matching_mode, invoice_ttl_seconds,
    late_payment_window_seconds, markup_bps, checkout_settings,
    created_at, updated_at
) ON merchant.stores TO w2cpay_state_owner;

GRANT INSERT (
    user_id, merchant_id, store_id, action, resource_type, resource_id,
    old_data, new_data, reason, mfa_step_up_id, admin_step_up_grant_id,
    ip_address, user_agent, request_id, created_at
) ON audit.audit_logs TO w2cpay_state_owner;

GRANT USAGE ON SCHEMA merchant, pricing TO w2cpay_state_owner;
GRANT CREATE ON SCHEMA auth, merchant TO w2cpay_state_owner;

RESET ROLE;
SET ROLE w2cpay_state_owner;

DO $validate_retained_action_helper_owner$
DECLARE
    v_function regprocedure :=
        pg_catalog.to_regprocedure(
            'auth.is_admin_step_up_action_active(character varying,character varying)'
        );
BEGIN
    IF v_function IS NOT NULL
       AND NOT EXISTS (
           SELECT 1
           FROM pg_catalog.pg_proc AS procedure
           JOIN pg_catalog.pg_roles AS owner
             ON owner.oid = procedure.proowner
           WHERE procedure.oid = v_function
             AND owner.rolname = 'w2cpay_state_owner'
             AND procedure.prosecdef
       ) THEN
        RAISE EXCEPTION USING ERRCODE = '55000',
            MESSAGE = 'retained STEP_UP action helper has unsafe owner or mode';
    END IF;
END
$validate_retained_action_helper_owner$;

CREATE OR REPLACE FUNCTION auth.is_admin_step_up_action_active(
    p_action_code varchar,
    p_resource_type varchar
)
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, auth, pg_temp
SET row_security = on
AS $function$
    SELECT EXISTS (
        SELECT 1
        FROM auth.admin_step_up_actions AS action
        WHERE action.action_code = p_action_code
          AND action.resource_type = p_resource_type
          AND action.status = 'ACTIVE'
    )
$function$;

REVOKE ALL PRIVILEGES ON FUNCTION
    auth.is_admin_step_up_action_active(varchar, varchar)
FROM PUBLIC, w2cpay_api, w2cpay_auth, w2cpay_bootstrap,
     w2cpay_watcher, w2cpay_worker, w2cpay_readonly, w2cpay_backup
CASCADE;

-- Replace the four literal validation sites introduced in 000016. Exact
-- source-match guards make an unexpected predecessor fail closed.
DO $generalize_admin_step_up_registry$
DECLARE
    v_function regprocedure;
    v_definition text;
    v_updated text;
    v_old text;
    v_new text;
    v_match_count integer;
BEGIN
    v_function :=
        'auth.create_admin_step_up_challenge(uuid,uuid,character varying,character varying,uuid,bytea,bytea,bytea,inet,integer,integer)'::regprocedure;
    v_definition := pg_catalog.pg_get_functiondef(v_function);
    v_definition := replace(v_definition, E'\r\n', E'\n');
    IF position(E'\r' IN v_definition) > 0 THEN
        RAISE EXCEPTION USING ERRCODE = '55000',
            MESSAGE = 'create STEP_UP registry has unexpected line endings';
    END IF;
    v_old := E'OR p_action_code IS DISTINCT FROM\n          ''invoice.resolve_no_valid_payment''::varchar\n       OR p_resource_type IS DISTINCT FROM ''INVOICE''::varchar';
    v_new := E'OR NOT auth.is_admin_step_up_action_active(\n           p_action_code,\n           p_resource_type\n       )';
    v_match_count :=
        (length(v_definition) - length(replace(v_definition, v_old, '')))
        / length(v_old);
    IF v_match_count = 1 THEN
        v_updated := replace(v_definition, v_old, v_new);
        IF position('invoice.resolve_no_valid_payment' IN v_updated) > 0
           OR (length(v_updated)-length(replace(v_updated,v_new,'')))
              / length(v_new) <> 1 THEN
            RAISE EXCEPTION USING ERRCODE = '55000',
                MESSAGE = 'create STEP_UP registry rewrite failed postcondition';
        END IF;
        EXECUTE v_updated;
    ELSIF v_match_count = 0
          AND position('invoice.resolve_no_valid_payment' IN v_definition) = 0
          AND (length(v_definition)-length(replace(v_definition,v_new,'')))
              / length(v_new) = 1 THEN
        NULL;
    ELSE
        RAISE EXCEPTION USING ERRCODE = '55000',
            MESSAGE = 'create STEP_UP registry source drift';
    END IF;

    v_function :=
        'auth.load_admin_step_up_challenge(bytea,bytea,uuid,uuid,inet)'::regprocedure;
    v_definition := pg_catalog.pg_get_functiondef(v_function);
    v_definition := replace(v_definition, E'\r\n', E'\n');
    IF position(E'\r' IN v_definition) > 0 THEN
        RAISE EXCEPTION USING ERRCODE = '55000',
            MESSAGE = 'load STEP_UP registry has unexpected line endings';
    END IF;
    v_old := E'OR v_action_code IS DISTINCT FROM\n          ''invoice.resolve_no_valid_payment''\n       OR v_resource_type IS DISTINCT FROM ''INVOICE''';
    v_new := E'OR NOT auth.is_admin_step_up_action_active(\n           v_action_code,\n           v_resource_type\n       )';
    v_match_count :=
        (length(v_definition) - length(replace(v_definition, v_old, '')))
        / length(v_old);
    IF v_match_count = 1 THEN
        v_updated := replace(v_definition, v_old, v_new);
        IF position('invoice.resolve_no_valid_payment' IN v_updated) > 0
           OR (length(v_updated)-length(replace(v_updated,v_new,'')))
              / length(v_new) <> 1 THEN
            RAISE EXCEPTION USING ERRCODE = '55000',
                MESSAGE = 'load STEP_UP registry rewrite failed postcondition';
        END IF;
        EXECUTE v_updated;
    ELSIF v_match_count = 0
          AND position('invoice.resolve_no_valid_payment' IN v_definition) = 0
          AND (length(v_definition)-length(replace(v_definition,v_new,'')))
              / length(v_new) = 1 THEN
        NULL;
    ELSE
        RAISE EXCEPTION USING ERRCODE = '55000',
            MESSAGE = 'load STEP_UP registry source drift';
    END IF;

    v_function :=
        'auth.complete_admin_step_up_challenge(bytea,bytea,uuid,uuid,inet,bigint,bytea,integer)'::regprocedure;
    v_definition := pg_catalog.pg_get_functiondef(v_function);
    v_definition := replace(v_definition, E'\r\n', E'\n');
    IF position(E'\r' IN v_definition) > 0 THEN
        RAISE EXCEPTION USING ERRCODE = '55000',
            MESSAGE = 'complete STEP_UP registry has unexpected line endings';
    END IF;
    v_match_count :=
        (length(v_definition) - length(replace(v_definition, v_old, '')))
        / length(v_old);
    IF v_match_count = 1 THEN
        v_updated := replace(v_definition, v_old, v_new);
        IF position('invoice.resolve_no_valid_payment' IN v_updated) > 0
           OR (length(v_updated)-length(replace(v_updated,v_new,'')))
              / length(v_new) <> 1 THEN
            RAISE EXCEPTION USING ERRCODE = '55000',
                MESSAGE = 'complete STEP_UP registry rewrite failed postcondition';
        END IF;
        EXECUTE v_updated;
    ELSIF v_match_count = 0
          AND position('invoice.resolve_no_valid_payment' IN v_definition) = 0
          AND (length(v_definition)-length(replace(v_definition,v_new,'')))
              / length(v_new) = 1 THEN
        NULL;
    ELSE
        RAISE EXCEPTION USING ERRCODE = '55000',
            MESSAGE = 'complete STEP_UP registry source drift';
    END IF;

    v_function :=
        'auth.consume_admin_step_up_grant(bytea,bytea,uuid,uuid,character varying,character varying,uuid,bytea,inet)'::regprocedure;
    v_definition := pg_catalog.pg_get_functiondef(v_function);
    v_definition := replace(v_definition, E'\r\n', E'\n');
    IF position(E'\r' IN v_definition) > 0 THEN
        RAISE EXCEPTION USING ERRCODE = '55000',
            MESSAGE = 'consume STEP_UP registry has unexpected line endings';
    END IF;
    v_old := E'OR p_action_code IS DISTINCT FROM\n          ''invoice.resolve_no_valid_payment''::varchar\n       OR p_resource_type IS DISTINCT FROM ''INVOICE''::varchar';
    v_new := E'OR NOT auth.is_admin_step_up_action_active(\n           p_action_code,\n           p_resource_type\n       )';
    v_match_count :=
        (length(v_definition) - length(replace(v_definition, v_old, '')))
        / length(v_old);
    IF v_match_count = 1 THEN
        v_updated := replace(v_definition, v_old, v_new);
        IF position('invoice.resolve_no_valid_payment' IN v_updated) > 0
           OR (length(v_updated)-length(replace(v_updated,v_new,'')))
              / length(v_new) <> 1 THEN
            RAISE EXCEPTION USING ERRCODE = '55000',
                MESSAGE = 'consume STEP_UP registry rewrite failed postcondition';
        END IF;
        EXECUTE v_updated;
    ELSIF v_match_count = 0
          AND position('invoice.resolve_no_valid_payment' IN v_definition) = 0
          AND (length(v_definition)-length(replace(v_definition,v_new,'')))
              / length(v_new) = 1 THEN
        NULL;
    ELSE
        RAISE EXCEPTION USING ERRCODE = '55000',
            MESSAGE = 'consume STEP_UP registry source drift';
    END IF;
END
$generalize_admin_step_up_registry$;

CREATE FUNCTION auth.build_admin_step_up_request_hash(
    p_action_code varchar,
    p_resource_type varchar,
    p_resource_id uuid,
    p_raw_body_hash bytea
)
RETURNS bytea
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, auth, public, pg_temp
SET row_security = on
AS $function$
DECLARE
    v_method varchar(8);
    v_route varchar(256);
BEGIN
    IF p_action_code IS NULL
       OR p_resource_type IS NULL
       OR p_resource_id IS NULL
       OR p_raw_body_hash IS NULL
       OR octet_length(p_raw_body_hash) <> 32
       OR p_raw_body_hash = decode(repeat('00', 32), 'hex') THEN
        RETURN NULL;
    END IF;

    SELECT action.http_method, action.route_template
    INTO v_method, v_route
    FROM auth.admin_step_up_actions AS action
    WHERE action.action_code = p_action_code
      AND action.resource_type = p_resource_type
      AND action.status = 'ACTIVE';
    IF NOT FOUND THEN
        RETURN NULL;
    END IF;

    RETURN public.digest(
        convert_to('W2CPAY_ADMIN_STEP_UP_V1', 'UTF8')
        || decode('00', 'hex')
        || int4send(octet_length(p_action_code))
        || convert_to(p_action_code, 'UTF8')
        || int4send(octet_length(p_resource_type))
        || convert_to(p_resource_type, 'UTF8')
        || int4send(octet_length(p_resource_id::text))
        || convert_to(p_resource_id::text, 'UTF8')
        || int4send(octet_length(v_method))
        || convert_to(v_method, 'UTF8')
        || int4send(octet_length(v_route))
        || convert_to(v_route, 'UTF8')
        || int4send(32)
        || p_raw_body_hash,
        'sha256'
    );
END
$function$;

REVOKE ALL PRIVILEGES ON FUNCTION
    auth.build_admin_step_up_request_hash(
        varchar, varchar, uuid, bytea
    )
FROM PUBLIC, w2cpay_api, w2cpay_auth, w2cpay_bootstrap,
     w2cpay_watcher, w2cpay_worker, w2cpay_readonly, w2cpay_backup
CASCADE;

CREATE FUNCTION auth.authorize_admin_tenant_command(
    p_user_id uuid,
    p_session_id uuid,
    p_permission_code varchar,
    p_merchant_id uuid,
    p_platform_only boolean
)
RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, auth, pg_temp
SET row_security = on
AS $function$
DECLARE
    v_now timestamptz := statement_timestamp();
    v_session_user_id uuid;
    v_session_status varchar(20);
    v_session_version bigint;
    v_session_expires_at timestamptz;
    v_session_revoked_at timestamptz;
    v_session_compromised_at timestamptz;
    v_session_mfa_at timestamptz;
    v_user_status varchar(20);
    v_user_locked_until timestamptz;
    v_user_two_factor boolean;
    v_user_version bigint;
BEGIN
    IF p_user_id IS NULL
       OR p_session_id IS NULL
       OR p_permission_code IS NULL
       OR p_platform_only IS NULL
       OR (p_platform_only AND p_merchant_id IS NOT NULL)
       OR (NOT p_platform_only AND p_merchant_id IS NULL) THEN
        RETURN false;
    END IF;

    SELECT
        session.user_id, session.status, session.credential_version,
        session.expires_at, session.revoked_at, session.compromised_at,
        session.mfa_satisfied_at
    INTO
        v_session_user_id, v_session_status, v_session_version,
        v_session_expires_at, v_session_revoked_at,
        v_session_compromised_at, v_session_mfa_at
    FROM auth.auth_sessions AS session
    WHERE session.id = p_session_id
    FOR UPDATE;

    IF NOT FOUND
       OR v_session_user_id IS DISTINCT FROM p_user_id
       OR v_session_status IS DISTINCT FROM 'ACTIVE'
       OR v_session_revoked_at IS NOT NULL
       OR v_session_compromised_at IS NOT NULL
       OR v_session_mfa_at IS NULL
       OR v_session_mfa_at > v_now + interval '30 seconds'
       OR v_session_expires_at <= v_now THEN
        RETURN false;
    END IF;

    SELECT
        users.status, users.locked_until, users.two_factor_enabled,
        users.credential_version
    INTO
        v_user_status, v_user_locked_until, v_user_two_factor,
        v_user_version
    FROM auth.users AS users
    WHERE users.id = p_user_id
    FOR SHARE;

    IF NOT FOUND
       OR v_user_status IS DISTINCT FROM 'ACTIVE'
       OR v_user_two_factor IS DISTINCT FROM true
       OR (
           v_user_locked_until IS NOT NULL
           AND v_user_locked_until > v_now
       )
       OR v_session_version IS DISTINCT FROM v_user_version THEN
        RETURN false;
    END IF;

    -- Locks prevent a concurrent permission revocation from committing before
    -- this command commits. RBAC mutation code must keep this lock order.
    PERFORM binding.id
    FROM auth.user_role_bindings AS binding
    JOIN auth.roles AS role_row
      ON role_row.id = binding.role_id
    JOIN auth.role_permissions AS role_permission
      ON role_permission.role_id = role_row.id
    JOIN auth.permissions AS permission_row
      ON permission_row.id = role_permission.permission_id
    WHERE binding.user_id = p_user_id
      AND permission_row.code = p_permission_code
      AND (
          (
              role_row.scope_type = 'PLATFORM'
              AND binding.merchant_id IS NULL
          )
          OR (
              NOT p_platform_only
              AND role_row.scope_type = 'MERCHANT'
              AND binding.merchant_id = p_merchant_id
          )
      )
    ORDER BY binding.id::text, role_permission.permission_id::text
    LIMIT 1
    FOR SHARE OF binding, role_row, role_permission, permission_row;

    RETURN FOUND;
END
$function$;

REVOKE ALL PRIVILEGES ON FUNCTION
    auth.authorize_admin_tenant_command(
        uuid, uuid, varchar, uuid, boolean
    )
FROM PUBLIC, w2cpay_api, w2cpay_auth, w2cpay_bootstrap,
     w2cpay_watcher, w2cpay_worker, w2cpay_readonly, w2cpay_backup
CASCADE;

CREATE FUNCTION auth.validate_admin_tenant_replay_grant(
    p_receipt_grant_id uuid,
    p_grant_token_hash bytea,
    p_client_binding_hash bytea,
    p_user_id uuid,
    p_session_id uuid,
    p_action_code varchar,
    p_resource_type varchar,
    p_resource_id uuid,
    p_request_hash bytea,
    p_request_ip inet
)
RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, auth, pg_temp
SET row_security = on
AS $function$
DECLARE
    v_valid boolean := false;
BEGIN
    IF p_receipt_grant_id IS NULL
       OR p_grant_token_hash IS NULL
       OR octet_length(p_grant_token_hash) <> 32
       OR p_client_binding_hash IS NULL
       OR octet_length(p_client_binding_hash) <> 32
       OR p_user_id IS NULL
       OR p_session_id IS NULL
       OR p_action_code IS NULL
       OR p_resource_type IS NULL
       OR p_resource_id IS NULL
       OR p_request_hash IS NULL
       OR octet_length(p_request_hash) <> 32
       OR p_request_ip IS NULL THEN
        RETURN false;
    END IF;

    PERFORM grant_row.id
    FROM auth.admin_step_up_grants AS grant_row
    JOIN auth.mfa_challenges AS challenge
      ON challenge.id = grant_row.challenge_id
    WHERE grant_row.id = p_receipt_grant_id
      AND grant_row.user_id = p_user_id
      AND grant_row.session_id = p_session_id
      AND grant_row.action_code = p_action_code
      AND grant_row.resource_type = p_resource_type
      AND grant_row.resource_id = p_resource_id
      AND grant_row.request_hash = p_request_hash
      AND grant_row.grant_token_hash = p_grant_token_hash
      AND grant_row.client_binding_hash = p_client_binding_hash
      AND grant_row.created_ip = p_request_ip
      AND grant_row.status = 'CONSUMED'
      AND grant_row.consumed_at IS NOT NULL
      AND challenge.user_id = p_user_id
      AND challenge.session_id = p_session_id
      AND challenge.action_code = p_action_code
      AND challenge.resource_type = p_resource_type
      AND challenge.resource_id = p_resource_id
      AND challenge.request_hash = p_request_hash
      AND challenge.client_binding_hash = p_client_binding_hash
      AND challenge.created_ip = p_request_ip
      AND challenge.status = 'CONSUMED'
      AND challenge.consumed_at = grant_row.issued_at
    FOR SHARE OF grant_row, challenge;

    v_valid := FOUND;
    RETURN v_valid;
END
$function$;

REVOKE ALL PRIVILEGES ON FUNCTION
    auth.validate_admin_tenant_replay_grant(
        uuid, bytea, bytea, uuid, uuid, varchar, varchar, uuid, bytea, inet
    )
FROM PUBLIC, w2cpay_api, w2cpay_auth, w2cpay_bootstrap,
     w2cpay_watcher, w2cpay_worker, w2cpay_readonly, w2cpay_backup
CASCADE;

CREATE FUNCTION merchant.create_admin_merchant(
    p_user_id uuid,
    p_session_id uuid,
    p_grant_token_hash bytea,
    p_client_binding_hash bytea,
    p_raw_body_hash bytea,
    p_idempotency_key_hash bytea,
    p_name varchar,
    p_timezone varchar,
    p_currency_code varchar,
    p_markup_bps integer,
    p_reason text,
    p_request_ip inet,
    p_user_agent varchar,
    p_request_id varchar
)
RETURNS TABLE (
    result_status text,
    result_replayed boolean,
    result_merchant_no varchar,
    result_name varchar,
    result_tenant_status varchar,
    result_timezone varchar,
    result_default_pricing_currency varchar,
    result_default_pricing_currency_kind varchar,
    result_default_markup_bps integer,
    result_created_at timestamptz,
    result_updated_at timestamptz
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, auth, merchant, pricing, infra, audit, public, pg_temp
SET row_security = on
AS $function$
DECLARE
    v_now timestamptz := statement_timestamp();
    v_zero constant bytea := decode(repeat('00', 32), 'hex');
    v_action constant varchar := 'merchant.create';
    v_type constant varchar := 'MERCHANT_COLLECTION';
    v_collection constant uuid :=
        'bb05e80a-6b7e-4bda-967e-176c350c3046'::uuid;
    v_route constant varchar := '/api/admin/v1/merchants';
    v_request_hash bytea;
    v_currency_id uuid;
    v_currency_kind varchar(12);
    v_receipt_seen boolean;
    v_receipt_hash bytea;
    v_receipt_resource uuid;
    v_receipt_state varchar(16);
    v_receipt_actor uuid;
    v_receipt_grant uuid;
    v_merchant_id uuid;
    v_merchant_no varchar(32);
    v_created timestamptz;
    v_updated timestamptz;
    v_consume_status text;
    v_challenge_id uuid;
    v_grant_id uuid;
    v_ignored_consumed_at timestamptz;
    v_outcome text;
    v_raced boolean := false;
    v_replay record;
BEGIN
    IF p_user_id IS NULL OR p_session_id IS NULL
       OR p_grant_token_hash IS NULL
       OR octet_length(p_grant_token_hash) <> 32
       OR p_grant_token_hash = v_zero
       OR p_client_binding_hash IS NULL
       OR octet_length(p_client_binding_hash) <> 32
       OR p_client_binding_hash = v_zero
       OR p_raw_body_hash IS NULL
       OR octet_length(p_raw_body_hash) <> 32
       OR p_raw_body_hash = v_zero
       OR p_idempotency_key_hash IS NULL
       OR octet_length(p_idempotency_key_hash) <> 32
       OR p_idempotency_key_hash = v_zero
       OR p_name IS NULL OR p_name IS DISTINCT FROM btrim(p_name)
       OR char_length(p_name) NOT BETWEEN 1 AND 160
       OR p_name ~ '[[:cntrl:]]'
       OR p_timezone IS NULL
       OR p_timezone IS DISTINCT FROM btrim(p_timezone)
       OR char_length(p_timezone) NOT BETWEEN 1 AND 64
       OR p_timezone ~ '[[:space:]]'
       OR NOT EXISTS (
           SELECT 1 FROM pg_catalog.pg_timezone_names AS zone
           WHERE zone.name = p_timezone
       )
       OR p_currency_code IS NULL
       OR p_currency_code IS DISTINCT FROM upper(p_currency_code)
       OR p_currency_code !~ '^[A-Z0-9]{1,20}$'
       OR p_markup_bps IS NULL OR p_markup_bps NOT BETWEEN 0 AND 10000
       OR p_reason IS NULL OR p_reason IS DISTINCT FROM btrim(p_reason)
       OR char_length(p_reason) NOT BETWEEN 1 AND 512
       OR p_reason ~ '[[:cntrl:]]'
       OR p_request_ip IS NULL OR family(p_request_ip) NOT IN (4, 6)
       OR (family(p_request_ip) = 4 AND masklen(p_request_ip) <> 32)
       OR (family(p_request_ip) = 6 AND masklen(p_request_ip) <> 128)
       OR p_user_agent IS NULL OR char_length(p_user_agent) > 512
       OR p_user_agent ~ '[[:cntrl:]]'
       OR p_request_id IS NULL
       OR p_request_id !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$' THEN
        RETURN QUERY SELECT
            'INVALID_INPUT'::text, false,
            NULL::varchar, NULL::varchar, NULL::varchar, NULL::varchar,
            NULL::varchar, NULL::varchar, NULL::integer,
            NULL::timestamptz, NULL::timestamptz;
        RETURN;
    END IF;

    v_request_hash := auth.build_admin_step_up_request_hash(
        v_action, v_type, v_collection, p_raw_body_hash
    );
    IF v_request_hash IS NULL THEN
        RETURN QUERY SELECT
            'REJECTED'::text, false,
            NULL::varchar, NULL::varchar, NULL::varchar, NULL::varchar,
            NULL::varchar, NULL::varchar, NULL::integer,
            NULL::timestamptz, NULL::timestamptz;
        RETURN;
    END IF;

    PERFORM pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtextextended(
            'W2CPAY_ADMIN_COMMAND_V1|PLATFORM|'
            || v_collection::text || '|' || v_route || '|'
            || encode(p_idempotency_key_hash, 'hex'),
            0
        )
    );

    SELECT
        receipt.request_fingerprint,
        receipt.resource_id,
        receipt.state,
        receipt.actor_user_id,
        receipt.admin_step_up_grant_id
    INTO
        v_receipt_hash,
        v_receipt_resource,
        v_receipt_state,
        v_receipt_actor,
        v_receipt_grant
    FROM infra.admin_command_idempotency AS receipt
    WHERE receipt.scope_type = 'PLATFORM'
      AND receipt.scope_id = v_collection
      AND receipt.route_scope = v_route
      AND receipt.idempotency_key_hash = p_idempotency_key_hash
    FOR SHARE;
    v_receipt_seen := FOUND;

    IF v_receipt_seen THEN
        IF NOT auth.authorize_admin_tenant_command(
            p_user_id, p_session_id, 'merchant.write', NULL, true
        ) THEN
            RETURN QUERY SELECT
                'REJECTED'::text, false,
                NULL::varchar, NULL::varchar, NULL::varchar, NULL::varchar,
                NULL::varchar, NULL::varchar, NULL::integer,
                NULL::timestamptz, NULL::timestamptz;
            RETURN;
        END IF;
        IF v_receipt_actor IS DISTINCT FROM p_user_id THEN
            RETURN QUERY SELECT
                'REJECTED'::text, false,
                NULL::varchar, NULL::varchar, NULL::varchar, NULL::varchar,
                NULL::varchar, NULL::varchar, NULL::integer,
                NULL::timestamptz, NULL::timestamptz;
            RETURN;
        ELSIF v_receipt_hash IS DISTINCT FROM p_raw_body_hash THEN
            RETURN QUERY SELECT
                'CONFLICT'::text, false,
                NULL::varchar, NULL::varchar, NULL::varchar, NULL::varchar,
                NULL::varchar, NULL::varchar, NULL::integer,
                NULL::timestamptz, NULL::timestamptz;
            RETURN;
        END IF;
        IF v_receipt_state IS DISTINCT FROM 'COMPLETED' THEN
            RETURN QUERY SELECT
                'REJECTED'::text, false,
                NULL::varchar, NULL::varchar, NULL::varchar, NULL::varchar,
                NULL::varchar, NULL::varchar, NULL::integer,
                NULL::timestamptz, NULL::timestamptz;
            RETURN;
        END IF;
        IF NOT auth.validate_admin_tenant_replay_grant(
            v_receipt_grant,
            p_grant_token_hash,
            p_client_binding_hash,
            p_user_id,
            p_session_id,
            v_action,
            v_type,
            v_collection,
            v_request_hash,
            p_request_ip
        ) THEN
            RETURN QUERY SELECT
                'REJECTED'::text, false,
                NULL::varchar, NULL::varchar, NULL::varchar, NULL::varchar,
                NULL::varchar, NULL::varchar, NULL::integer,
                NULL::timestamptz, NULL::timestamptz;
            RETURN;
        END IF;
        SELECT
            merchant_row.merchant_no AS merchant_no,
            merchant_row.name AS name,
            merchant_row.status AS status,
            merchant_row.timezone AS timezone,
            currency.code AS currency_code,
            currency.kind AS currency_kind,
            merchant_row.default_markup_bps AS markup_bps,
            merchant_row.created_at AS created_at,
            merchant_row.updated_at AS updated_at
        INTO v_replay
        FROM merchant.merchants AS merchant_row
        JOIN pricing.currencies AS currency
          ON currency.id = merchant_row.default_pricing_currency_id
        WHERE merchant_row.id = v_receipt_resource;
        IF NOT FOUND THEN
            RETURN QUERY SELECT
                'REJECTED'::text, false,
                NULL::varchar, NULL::varchar, NULL::varchar, NULL::varchar,
                NULL::varchar, NULL::varchar, NULL::integer,
                NULL::timestamptz, NULL::timestamptz;
            RETURN;
        END IF;
        RETURN QUERY SELECT
            'REPLAYED'::text, true,
            v_replay.merchant_no::varchar,
            v_replay.name::varchar,
            v_replay.status::varchar,
            v_replay.timezone::varchar,
            v_replay.currency_code::varchar,
            v_replay.currency_kind::varchar,
            v_replay.markup_bps::integer,
            v_replay.created_at::timestamptz,
            v_replay.updated_at::timestamptz;
        RETURN;
    END IF;

    BEGIN
        SELECT
            consumed.result_status, consumed.result_challenge_id,
            consumed.result_grant_id, consumed.result_consumed_at
        INTO
            v_consume_status, v_challenge_id, v_grant_id,
            v_ignored_consumed_at
        FROM auth.consume_admin_step_up_grant(
            p_grant_token_hash, p_client_binding_hash,
            p_user_id, p_session_id, v_action, v_type,
            v_collection, v_request_hash, p_request_ip
        ) AS consumed;
        IF v_consume_status IS DISTINCT FROM 'AUTHORIZED' THEN
            RAISE EXCEPTION USING ERRCODE = '42501',
                MESSAGE = 'administrator authorization rejected';
        END IF;

        IF NOT auth.authorize_admin_tenant_command(
            p_user_id, p_session_id, 'merchant.write', NULL, true
        ) THEN
            RAISE EXCEPTION USING ERRCODE = '42501',
                MESSAGE = 'administrator authorization rejected';
        END IF;

        INSERT INTO infra.admin_command_idempotency (
            scope_type, scope_id, route_scope, idempotency_key_hash,
            request_fingerprint, actor_user_id,
            admin_step_up_grant_id, resource_type,
            state, expires_at
        ) VALUES (
            'PLATFORM', v_collection, v_route, p_idempotency_key_hash,
            p_raw_body_hash, p_user_id, v_grant_id, 'MERCHANT',
            'PROCESSING', v_now + interval '30 days'
        );

        SELECT currency.id, currency.kind
        INTO v_currency_id, v_currency_kind
        FROM pricing.currencies AS currency
        WHERE currency.code = p_currency_code
          AND currency.status = 'ACTIVE'
          AND currency.kind IN ('FIAT', 'CRYPTO')
        FOR SHARE;
        IF NOT FOUND THEN
            RAISE EXCEPTION USING ERRCODE = '22023',
                MESSAGE = 'pricing currency unavailable';
        END IF;

        v_merchant_id := infra.uuid_v7();
        v_merchant_no := 'm_' || encode(public.gen_random_bytes(15), 'hex');
        INSERT INTO merchant.merchants (
            id, merchant_no, name, status, timezone,
            default_pricing_currency_id, default_markup_bps,
            created_at, updated_at
        ) VALUES (
            v_merchant_id, v_merchant_no, p_name, 'DISABLED', p_timezone,
            v_currency_id, p_markup_bps, v_now, v_now
        )
        RETURNING created_at, updated_at INTO v_created, v_updated;

        INSERT INTO audit.audit_logs (
            user_id, merchant_id, action, resource_type, resource_id,
            old_data, new_data, reason, mfa_step_up_id,
            admin_step_up_grant_id, ip_address, user_agent,
            request_id, created_at
        ) VALUES (
            p_user_id, v_merchant_id, v_action, 'MERCHANT', v_merchant_id,
            NULL,
            jsonb_build_object(
                'merchant_no', v_merchant_no,
                'name', p_name,
                'status', 'DISABLED',
                'timezone', p_timezone,
                'default_pricing_currency', p_currency_code,
                'default_pricing_currency_kind', v_currency_kind,
                'default_markup_bps', p_markup_bps
            ),
            p_reason, v_challenge_id, v_grant_id, p_request_ip,
            p_user_agent, p_request_id, v_now
        );

        UPDATE infra.admin_command_idempotency AS receipt
        SET state = 'COMPLETED',
            resource_id = v_merchant_id,
            response_status = 201,
            completed_at = v_now
        WHERE receipt.scope_type = 'PLATFORM'
          AND receipt.scope_id = v_collection
          AND receipt.route_scope = v_route
          AND receipt.idempotency_key_hash = p_idempotency_key_hash
          AND receipt.state = 'PROCESSING';
        IF NOT FOUND THEN
            RAISE EXCEPTION USING ERRCODE = '55000',
                MESSAGE = 'administrator command receipt disappeared';
        END IF;
        v_outcome := 'CREATED';
    EXCEPTION
        WHEN insufficient_privilege THEN v_outcome := 'REJECTED';
        WHEN invalid_parameter_value THEN v_outcome := 'INVALID_INPUT';
        WHEN unique_violation THEN v_raced := true;
    END;

    IF v_outcome = 'CREATED' THEN
        RETURN QUERY SELECT
            'CREATED'::text, false, v_merchant_no, p_name,
            'DISABLED'::varchar, p_timezone, p_currency_code,
            v_currency_kind, p_markup_bps, v_created, v_updated;
        RETURN;
    ELSIF v_outcome IN ('REJECTED', 'INVALID_INPUT') THEN
        RETURN QUERY SELECT
            v_outcome, false,
            NULL::varchar, NULL::varchar, NULL::varchar, NULL::varchar,
            NULL::varchar, NULL::varchar, NULL::integer,
            NULL::timestamptz, NULL::timestamptz;
        RETURN;
    END IF;

    -- A concurrent unique receipt claim rolls back the whole subtransaction,
    -- including this request's grant consumption, before replay reconstruction.
    IF v_raced THEN
        IF NOT auth.authorize_admin_tenant_command(
            p_user_id, p_session_id, 'merchant.write', NULL, true
        ) THEN
            RETURN QUERY SELECT
                'REJECTED'::text, false,
                NULL::varchar, NULL::varchar, NULL::varchar, NULL::varchar,
                NULL::varchar, NULL::varchar, NULL::integer,
                NULL::timestamptz, NULL::timestamptz;
            RETURN;
        END IF;
        SELECT
            receipt.request_fingerprint,
            receipt.resource_id,
            receipt.state,
            receipt.actor_user_id,
            receipt.admin_step_up_grant_id
        INTO
            v_receipt_hash,
            v_receipt_resource,
            v_receipt_state,
            v_receipt_actor,
            v_receipt_grant
        FROM infra.admin_command_idempotency AS receipt
        WHERE receipt.scope_type = 'PLATFORM'
          AND receipt.scope_id = v_collection
          AND receipt.route_scope = v_route
          AND receipt.idempotency_key_hash = p_idempotency_key_hash
        FOR SHARE;
        IF NOT FOUND
           OR v_receipt_state IS DISTINCT FROM 'COMPLETED'
           OR v_receipt_actor IS DISTINCT FROM p_user_id THEN
            RETURN QUERY SELECT
                'REJECTED'::text, false,
                NULL::varchar, NULL::varchar, NULL::varchar, NULL::varchar,
                NULL::varchar, NULL::varchar, NULL::integer,
                NULL::timestamptz, NULL::timestamptz;
            RETURN;
        END IF;
        IF v_receipt_hash IS DISTINCT FROM p_raw_body_hash THEN
            RETURN QUERY SELECT
                'CONFLICT'::text, false,
                NULL::varchar, NULL::varchar, NULL::varchar, NULL::varchar,
                NULL::varchar, NULL::varchar, NULL::integer,
                NULL::timestamptz, NULL::timestamptz;
            RETURN;
        END IF;
        IF NOT auth.validate_admin_tenant_replay_grant(
            v_receipt_grant,
            p_grant_token_hash,
            p_client_binding_hash,
            p_user_id,
            p_session_id,
            v_action,
            v_type,
            v_collection,
            v_request_hash,
            p_request_ip
        ) THEN
            RETURN QUERY SELECT
                'REJECTED'::text, false,
                NULL::varchar, NULL::varchar, NULL::varchar, NULL::varchar,
                NULL::varchar, NULL::varchar, NULL::integer,
                NULL::timestamptz, NULL::timestamptz;
            RETURN;
        END IF;
        SELECT
            merchant_row.merchant_no AS merchant_no,
            merchant_row.name AS name,
            merchant_row.status AS status,
            merchant_row.timezone AS timezone,
            currency.code AS currency_code,
            currency.kind AS currency_kind,
            merchant_row.default_markup_bps AS markup_bps,
            merchant_row.created_at AS created_at,
            merchant_row.updated_at AS updated_at
        INTO v_replay
        FROM merchant.merchants AS merchant_row
        JOIN pricing.currencies AS currency
          ON currency.id = merchant_row.default_pricing_currency_id
        WHERE merchant_row.id = v_receipt_resource;
        IF NOT FOUND THEN
            RETURN QUERY SELECT
                'REJECTED'::text, false,
                NULL::varchar, NULL::varchar, NULL::varchar, NULL::varchar,
                NULL::varchar, NULL::varchar, NULL::integer,
                NULL::timestamptz, NULL::timestamptz;
            RETURN;
        END IF;
        RETURN QUERY SELECT
            'REPLAYED'::text, true,
            v_replay.merchant_no::varchar,
            v_replay.name::varchar,
            v_replay.status::varchar,
            v_replay.timezone::varchar,
            v_replay.currency_code::varchar,
            v_replay.currency_kind::varchar,
            v_replay.markup_bps::integer,
            v_replay.created_at::timestamptz,
            v_replay.updated_at::timestamptz;
        RETURN;
    END IF;

    RETURN QUERY SELECT
        'REJECTED'::text, false,
        NULL::varchar, NULL::varchar, NULL::varchar, NULL::varchar,
        NULL::varchar, NULL::varchar, NULL::integer,
        NULL::timestamptz, NULL::timestamptz;
END
$function$;

CREATE FUNCTION merchant.create_admin_store(
    p_user_id uuid,
    p_session_id uuid,
    p_grant_token_hash bytea,
    p_client_binding_hash bytea,
    p_raw_body_hash bytea,
    p_idempotency_key_hash bytea,
    p_merchant_no varchar,
    p_name varchar,
    p_domain varchar,
    p_currency_code varchar,
    p_matching_mode varchar,
    p_invoice_ttl_seconds integer,
    p_late_payment_window_seconds integer,
    p_markup_bps integer,
    p_reason text,
    p_request_ip inet,
    p_user_agent varchar,
    p_request_id varchar
)
RETURNS TABLE (
    result_status text,
    result_replayed boolean,
    result_merchant_no varchar,
    result_store_no varchar,
    result_name varchar,
    result_domain varchar,
    result_tenant_status varchar,
    result_default_pricing_currency varchar,
    result_default_pricing_currency_kind varchar,
    result_matching_mode varchar,
    result_invoice_ttl_seconds integer,
    result_late_payment_window_seconds integer,
    result_markup_bps integer,
    result_created_at timestamptz,
    result_updated_at timestamptz
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, auth, merchant, pricing, infra, audit, public, pg_temp
SET row_security = on
AS $function$
DECLARE
    v_now timestamptz := statement_timestamp();
    v_zero constant bytea := decode(repeat('00', 32), 'hex');
    v_action constant varchar := 'store.create';
    v_type constant varchar := 'MERCHANT';
    v_route constant varchar :=
        '/api/admin/v1/merchants/{merchant_no}/stores';
    v_request_hash bytea;
    v_merchant_id uuid;
    v_currency_id uuid;
    v_currency_kind varchar(12);
    v_receipt_seen boolean;
    v_receipt_hash bytea;
    v_receipt_resource uuid;
    v_receipt_state varchar(16);
    v_receipt_actor uuid;
    v_receipt_grant uuid;
    v_store_id uuid;
    v_store_no varchar(32);
    v_created timestamptz;
    v_updated timestamptz;
    v_consume_status text;
    v_challenge_id uuid;
    v_grant_id uuid;
    v_ignored_consumed_at timestamptz;
    v_outcome text;
    v_raced boolean := false;
    v_replay record;
BEGIN
    IF p_user_id IS NULL OR p_session_id IS NULL
       OR p_grant_token_hash IS NULL
       OR octet_length(p_grant_token_hash) <> 32
       OR p_grant_token_hash = v_zero
       OR p_client_binding_hash IS NULL
       OR octet_length(p_client_binding_hash) <> 32
       OR p_client_binding_hash = v_zero
       OR p_raw_body_hash IS NULL
       OR octet_length(p_raw_body_hash) <> 32
       OR p_raw_body_hash = v_zero
       OR p_idempotency_key_hash IS NULL
       OR octet_length(p_idempotency_key_hash) <> 32
       OR p_idempotency_key_hash = v_zero
       OR p_merchant_no IS NULL
       OR char_length(p_merchant_no) NOT BETWEEN 3 AND 32
       OR p_merchant_no !~ '^m_[A-Za-z0-9_]+$'
       OR substring(p_merchant_no FROM 3 FOR 1) = '_'
       OR right(p_merchant_no, 1) = '_'
       OR position('__' IN p_merchant_no) > 0
       OR p_name IS NULL OR p_name IS DISTINCT FROM btrim(p_name)
       OR char_length(p_name) NOT BETWEEN 1 AND 160
       OR p_name ~ '[[:cntrl:]]'
       OR p_domain IS NULL OR p_domain IS DISTINCT FROM lower(p_domain)
       OR char_length(p_domain) NOT BETWEEN 1 AND 253
       OR p_domain !~ '^[a-z0-9.-]+$'
       OR p_domain NOT LIKE '%.%'
       OR left(p_domain, 1) = '.' OR right(p_domain, 1) = '.'
       OR position('..' IN p_domain) > 0
       OR EXISTS (
           SELECT 1
           FROM pg_catalog.regexp_split_to_table(
               p_domain,
               '\.'
           ) AS label(value)
           WHERE char_length(label.value) NOT BETWEEN 1 AND 63
              OR label.value !~
                 '^[a-z0-9]([a-z0-9-]*[a-z0-9])?$'
       )
       OR p_currency_code IS NULL
       OR p_currency_code IS DISTINCT FROM upper(p_currency_code)
       OR p_currency_code !~ '^[A-Z0-9]{1,20}$'
       OR p_matching_mode NOT IN ('SHARED_EXACT', 'EXCLUSIVE_ADDRESS')
       OR p_invoice_ttl_seconds IS NULL
       OR p_invoice_ttl_seconds NOT BETWEEN 60 AND 86400
       OR p_late_payment_window_seconds IS NULL
       OR p_late_payment_window_seconds NOT BETWEEN 0 AND 2592000
       OR p_markup_bps IS NULL OR p_markup_bps NOT BETWEEN 0 AND 10000
       OR p_reason IS NULL OR p_reason IS DISTINCT FROM btrim(p_reason)
       OR char_length(p_reason) NOT BETWEEN 1 AND 512
       OR p_reason ~ '[[:cntrl:]]'
       OR p_request_ip IS NULL OR family(p_request_ip) NOT IN (4, 6)
       OR (family(p_request_ip) = 4 AND masklen(p_request_ip) <> 32)
       OR (family(p_request_ip) = 6 AND masklen(p_request_ip) <> 128)
       OR p_user_agent IS NULL OR char_length(p_user_agent) > 512
       OR p_user_agent ~ '[[:cntrl:]]'
       OR p_request_id IS NULL
       OR p_request_id !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$' THEN
        RETURN QUERY SELECT
            'INVALID_INPUT'::text, false,
            NULL::varchar, NULL::varchar, NULL::varchar, NULL::varchar,
            NULL::varchar, NULL::varchar, NULL::varchar, NULL::varchar,
            NULL::integer, NULL::integer, NULL::integer,
            NULL::timestamptz, NULL::timestamptz;
        RETURN;
    END IF;

    -- Resolve without a distinguishing error; the row is locked/revalidated
    -- only after grant consumption and receipt claim.
    SELECT merchant_row.id INTO v_merchant_id
    FROM merchant.merchants AS merchant_row
    WHERE merchant_row.merchant_no = p_merchant_no;
    IF NOT FOUND THEN
        RETURN QUERY SELECT
            'REJECTED'::text, false,
            NULL::varchar, NULL::varchar, NULL::varchar, NULL::varchar,
            NULL::varchar, NULL::varchar, NULL::varchar, NULL::varchar,
            NULL::integer, NULL::integer, NULL::integer,
            NULL::timestamptz, NULL::timestamptz;
        RETURN;
    END IF;

    v_request_hash := auth.build_admin_step_up_request_hash(
        v_action, v_type, v_merchant_id, p_raw_body_hash
    );
    IF v_request_hash IS NULL THEN
        RETURN QUERY SELECT
            'REJECTED'::text, false,
            NULL::varchar, NULL::varchar, NULL::varchar, NULL::varchar,
            NULL::varchar, NULL::varchar, NULL::varchar, NULL::varchar,
            NULL::integer, NULL::integer, NULL::integer,
            NULL::timestamptz, NULL::timestamptz;
        RETURN;
    END IF;

    PERFORM pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtextextended(
            'W2CPAY_ADMIN_COMMAND_V1|MERCHANT|'
            || v_merchant_id::text || '|' || v_route || '|'
            || encode(p_idempotency_key_hash, 'hex'),
            0
        )
    );

    SELECT
        receipt.request_fingerprint,
        receipt.resource_id,
        receipt.state,
        receipt.actor_user_id,
        receipt.admin_step_up_grant_id
    INTO
        v_receipt_hash,
        v_receipt_resource,
        v_receipt_state,
        v_receipt_actor,
        v_receipt_grant
    FROM infra.admin_command_idempotency AS receipt
    WHERE receipt.scope_type = 'MERCHANT'
      AND receipt.scope_id = v_merchant_id
      AND receipt.route_scope = v_route
      AND receipt.idempotency_key_hash = p_idempotency_key_hash
    FOR SHARE;
    v_receipt_seen := FOUND;

    IF v_receipt_seen THEN
        IF NOT auth.authorize_admin_tenant_command(
            p_user_id, p_session_id, 'store.write', v_merchant_id, false
        ) THEN
            RETURN QUERY SELECT
                'REJECTED'::text, false,
                NULL::varchar, NULL::varchar, NULL::varchar, NULL::varchar,
                NULL::varchar, NULL::varchar, NULL::varchar, NULL::varchar,
                NULL::integer, NULL::integer, NULL::integer,
                NULL::timestamptz, NULL::timestamptz;
            RETURN;
        END IF;
        IF v_receipt_actor IS DISTINCT FROM p_user_id THEN
            RETURN QUERY SELECT
                'REJECTED'::text, false,
                NULL::varchar, NULL::varchar, NULL::varchar, NULL::varchar,
                NULL::varchar, NULL::varchar, NULL::varchar, NULL::varchar,
                NULL::integer, NULL::integer, NULL::integer,
                NULL::timestamptz, NULL::timestamptz;
            RETURN;
        ELSIF v_receipt_hash IS DISTINCT FROM p_raw_body_hash THEN
            RETURN QUERY SELECT
                'CONFLICT'::text, false,
                NULL::varchar, NULL::varchar, NULL::varchar, NULL::varchar,
                NULL::varchar, NULL::varchar, NULL::varchar, NULL::varchar,
                NULL::integer, NULL::integer, NULL::integer,
                NULL::timestamptz, NULL::timestamptz;
            RETURN;
        END IF;
        IF v_receipt_state IS DISTINCT FROM 'COMPLETED' THEN
            RETURN QUERY SELECT
                'REJECTED'::text, false,
                NULL::varchar, NULL::varchar, NULL::varchar, NULL::varchar,
                NULL::varchar, NULL::varchar, NULL::varchar, NULL::varchar,
                NULL::integer, NULL::integer, NULL::integer,
                NULL::timestamptz, NULL::timestamptz;
            RETURN;
        END IF;
        IF NOT auth.validate_admin_tenant_replay_grant(
            v_receipt_grant,
            p_grant_token_hash,
            p_client_binding_hash,
            p_user_id,
            p_session_id,
            v_action,
            v_type,
            v_merchant_id,
            v_request_hash,
            p_request_ip
        ) THEN
            RETURN QUERY SELECT
                'REJECTED'::text, false,
                NULL::varchar, NULL::varchar, NULL::varchar, NULL::varchar,
                NULL::varchar, NULL::varchar, NULL::varchar, NULL::varchar,
                NULL::integer, NULL::integer, NULL::integer,
                NULL::timestamptz, NULL::timestamptz;
            RETURN;
        END IF;
        SELECT
            merchant_row.merchant_no AS merchant_no,
            store_row.store_no AS store_no,
            store_row.name AS name,
            store_row.domain AS domain,
            store_row.status AS status,
            currency.code AS currency_code,
            currency.kind AS currency_kind,
            store_row.matching_mode AS matching_mode,
            store_row.invoice_ttl_seconds AS invoice_ttl,
            store_row.late_payment_window_seconds AS late_window,
            store_row.markup_bps AS markup_bps,
            store_row.created_at AS created_at,
            store_row.updated_at AS updated_at
        INTO v_replay
        FROM merchant.stores AS store_row
        JOIN merchant.merchants AS merchant_row
          ON merchant_row.id = store_row.merchant_id
        JOIN pricing.currencies AS currency
          ON currency.id = store_row.default_pricing_currency_id
        WHERE store_row.id = v_receipt_resource
          AND store_row.merchant_id = v_merchant_id;
        IF NOT FOUND THEN
            RETURN QUERY SELECT
                'REJECTED'::text, false,
                NULL::varchar, NULL::varchar, NULL::varchar, NULL::varchar,
                NULL::varchar, NULL::varchar, NULL::varchar, NULL::varchar,
                NULL::integer, NULL::integer, NULL::integer,
                NULL::timestamptz, NULL::timestamptz;
            RETURN;
        END IF;
        RETURN QUERY SELECT
            'REPLAYED'::text, true,
            v_replay.merchant_no::varchar,
            v_replay.store_no::varchar,
            v_replay.name::varchar,
            v_replay.domain::varchar,
            v_replay.status::varchar,
            v_replay.currency_code::varchar,
            v_replay.currency_kind::varchar,
            v_replay.matching_mode::varchar,
            v_replay.invoice_ttl::integer,
            v_replay.late_window::integer,
            v_replay.markup_bps::integer,
            v_replay.created_at::timestamptz,
            v_replay.updated_at::timestamptz;
        RETURN;
    END IF;

    BEGIN
        SELECT
            consumed.result_status, consumed.result_challenge_id,
            consumed.result_grant_id, consumed.result_consumed_at
        INTO
            v_consume_status, v_challenge_id, v_grant_id,
            v_ignored_consumed_at
        FROM auth.consume_admin_step_up_grant(
            p_grant_token_hash, p_client_binding_hash,
            p_user_id, p_session_id, v_action, v_type,
            v_merchant_id, v_request_hash, p_request_ip
        ) AS consumed;
        IF v_consume_status IS DISTINCT FROM 'AUTHORIZED' THEN
            RAISE EXCEPTION USING ERRCODE = '42501',
                MESSAGE = 'administrator authorization rejected';
        END IF;

        IF NOT auth.authorize_admin_tenant_command(
            p_user_id, p_session_id, 'store.write', v_merchant_id, false
        ) THEN
            RAISE EXCEPTION USING ERRCODE = '42501',
                MESSAGE = 'administrator authorization rejected';
        END IF;

        INSERT INTO infra.admin_command_idempotency (
            scope_type, scope_id, route_scope, idempotency_key_hash,
            request_fingerprint, actor_user_id,
            admin_step_up_grant_id, resource_type,
            state, expires_at
        ) VALUES (
            'MERCHANT', v_merchant_id, v_route, p_idempotency_key_hash,
            p_raw_body_hash, p_user_id, v_grant_id, 'STORE',
            'PROCESSING', v_now + interval '30 days'
        );

        PERFORM 1 FROM merchant.merchants AS merchant_row
        WHERE merchant_row.id = v_merchant_id
          AND merchant_row.merchant_no = p_merchant_no
        FOR SHARE;
        IF NOT FOUND THEN
            RAISE EXCEPTION USING ERRCODE = '42501',
                MESSAGE = 'administrator authorization rejected';
        END IF;

        SELECT currency.id, currency.kind
        INTO v_currency_id, v_currency_kind
        FROM pricing.currencies AS currency
        WHERE currency.code = p_currency_code
          AND currency.status = 'ACTIVE'
          AND currency.kind IN ('FIAT', 'CRYPTO')
        FOR SHARE;
        IF NOT FOUND THEN
            RAISE EXCEPTION USING ERRCODE = '22023',
                MESSAGE = 'pricing currency unavailable';
        END IF;

        v_store_id := infra.uuid_v7();
        v_store_no := 's_' || encode(public.gen_random_bytes(15), 'hex');
        INSERT INTO merchant.stores (
            id, merchant_id, store_no, name, domain, status,
            default_pricing_currency_id, matching_mode,
            invoice_ttl_seconds, late_payment_window_seconds,
            markup_bps, checkout_settings, created_at, updated_at
        ) VALUES (
            v_store_id, v_merchant_id, v_store_no, p_name, p_domain,
            'DISABLED', v_currency_id, p_matching_mode,
            p_invoice_ttl_seconds, p_late_payment_window_seconds,
            p_markup_bps, '{}'::jsonb, v_now, v_now
        )
        RETURNING created_at, updated_at INTO v_created, v_updated;

        INSERT INTO audit.audit_logs (
            user_id, merchant_id, store_id, action, resource_type,
            resource_id, old_data, new_data, reason, mfa_step_up_id,
            admin_step_up_grant_id, ip_address, user_agent,
            request_id, created_at
        ) VALUES (
            p_user_id, v_merchant_id, v_store_id, v_action, 'STORE',
            v_store_id, NULL,
            jsonb_build_object(
                'merchant_no', p_merchant_no,
                'store_no', v_store_no,
                'name', p_name,
                'domain', p_domain,
                'status', 'DISABLED',
                'default_pricing_currency', p_currency_code,
                'default_pricing_currency_kind', v_currency_kind,
                'matching_mode', p_matching_mode,
                'invoice_ttl_seconds', p_invoice_ttl_seconds,
                'late_payment_window_seconds',
                    p_late_payment_window_seconds,
                'markup_bps', p_markup_bps
            ),
            p_reason, v_challenge_id, v_grant_id, p_request_ip,
            p_user_agent, p_request_id, v_now
        );

        UPDATE infra.admin_command_idempotency AS receipt
        SET state = 'COMPLETED',
            resource_id = v_store_id,
            response_status = 201,
            completed_at = v_now
        WHERE receipt.scope_type = 'MERCHANT'
          AND receipt.scope_id = v_merchant_id
          AND receipt.route_scope = v_route
          AND receipt.idempotency_key_hash = p_idempotency_key_hash
          AND receipt.state = 'PROCESSING';
        IF NOT FOUND THEN
            RAISE EXCEPTION USING ERRCODE = '55000',
                MESSAGE = 'administrator command receipt disappeared';
        END IF;
        v_outcome := 'CREATED';
    EXCEPTION
        WHEN insufficient_privilege THEN v_outcome := 'REJECTED';
        WHEN invalid_parameter_value THEN v_outcome := 'INVALID_INPUT';
        WHEN unique_violation THEN v_raced := true;
    END;

    IF v_outcome = 'CREATED' THEN
        RETURN QUERY SELECT
            'CREATED'::text, false, p_merchant_no, v_store_no,
            p_name, p_domain, 'DISABLED'::varchar, p_currency_code,
            v_currency_kind, p_matching_mode, p_invoice_ttl_seconds,
            p_late_payment_window_seconds, p_markup_bps,
            v_created, v_updated;
        RETURN;
    ELSIF v_outcome IN ('REJECTED', 'INVALID_INPUT') THEN
        RETURN QUERY SELECT
            v_outcome, false,
            NULL::varchar, NULL::varchar, NULL::varchar, NULL::varchar,
            NULL::varchar, NULL::varchar, NULL::varchar, NULL::varchar,
            NULL::integer, NULL::integer, NULL::integer,
            NULL::timestamptz, NULL::timestamptz;
        RETURN;
    END IF;

    IF v_raced THEN
        IF NOT auth.authorize_admin_tenant_command(
            p_user_id, p_session_id, 'store.write', v_merchant_id, false
        ) THEN
            RETURN QUERY SELECT
                'REJECTED'::text, false,
                NULL::varchar, NULL::varchar, NULL::varchar, NULL::varchar,
                NULL::varchar, NULL::varchar, NULL::varchar, NULL::varchar,
                NULL::integer, NULL::integer, NULL::integer,
                NULL::timestamptz, NULL::timestamptz;
            RETURN;
        END IF;
        SELECT
            receipt.request_fingerprint,
            receipt.resource_id,
            receipt.state,
            receipt.actor_user_id,
            receipt.admin_step_up_grant_id
        INTO
            v_receipt_hash,
            v_receipt_resource,
            v_receipt_state,
            v_receipt_actor,
            v_receipt_grant
        FROM infra.admin_command_idempotency AS receipt
        WHERE receipt.scope_type = 'MERCHANT'
          AND receipt.scope_id = v_merchant_id
          AND receipt.route_scope = v_route
          AND receipt.idempotency_key_hash = p_idempotency_key_hash
        FOR SHARE;
        IF NOT FOUND
           OR v_receipt_state IS DISTINCT FROM 'COMPLETED'
           OR v_receipt_actor IS DISTINCT FROM p_user_id THEN
            RETURN QUERY SELECT
                'REJECTED'::text, false,
                NULL::varchar, NULL::varchar, NULL::varchar, NULL::varchar,
                NULL::varchar, NULL::varchar, NULL::varchar, NULL::varchar,
                NULL::integer, NULL::integer, NULL::integer,
                NULL::timestamptz, NULL::timestamptz;
            RETURN;
        END IF;
        IF v_receipt_hash IS DISTINCT FROM p_raw_body_hash THEN
            RETURN QUERY SELECT
                'CONFLICT'::text, false,
                NULL::varchar, NULL::varchar, NULL::varchar, NULL::varchar,
                NULL::varchar, NULL::varchar, NULL::varchar, NULL::varchar,
                NULL::integer, NULL::integer, NULL::integer,
                NULL::timestamptz, NULL::timestamptz;
            RETURN;
        END IF;
        IF NOT auth.validate_admin_tenant_replay_grant(
            v_receipt_grant,
            p_grant_token_hash,
            p_client_binding_hash,
            p_user_id,
            p_session_id,
            v_action,
            v_type,
            v_merchant_id,
            v_request_hash,
            p_request_ip
        ) THEN
            RETURN QUERY SELECT
                'REJECTED'::text, false,
                NULL::varchar, NULL::varchar, NULL::varchar, NULL::varchar,
                NULL::varchar, NULL::varchar, NULL::varchar, NULL::varchar,
                NULL::integer, NULL::integer, NULL::integer,
                NULL::timestamptz, NULL::timestamptz;
            RETURN;
        END IF;
        SELECT
            merchant_row.merchant_no AS merchant_no,
            store_row.store_no AS store_no,
            store_row.name AS name,
            store_row.domain AS domain,
            store_row.status AS status,
            currency.code AS currency_code,
            currency.kind AS currency_kind,
            store_row.matching_mode AS matching_mode,
            store_row.invoice_ttl_seconds AS invoice_ttl,
            store_row.late_payment_window_seconds AS late_window,
            store_row.markup_bps AS markup_bps,
            store_row.created_at AS created_at,
            store_row.updated_at AS updated_at
        INTO v_replay
        FROM merchant.stores AS store_row
        JOIN merchant.merchants AS merchant_row
          ON merchant_row.id = store_row.merchant_id
        JOIN pricing.currencies AS currency
          ON currency.id = store_row.default_pricing_currency_id
        WHERE store_row.id = v_receipt_resource
          AND store_row.merchant_id = v_merchant_id;
        IF NOT FOUND THEN
            RETURN QUERY SELECT
                'REJECTED'::text, false,
                NULL::varchar, NULL::varchar, NULL::varchar, NULL::varchar,
                NULL::varchar, NULL::varchar, NULL::varchar, NULL::varchar,
                NULL::integer, NULL::integer, NULL::integer,
                NULL::timestamptz, NULL::timestamptz;
            RETURN;
        END IF;
        RETURN QUERY SELECT
            'REPLAYED'::text, true,
            v_replay.merchant_no::varchar,
            v_replay.store_no::varchar,
            v_replay.name::varchar,
            v_replay.domain::varchar,
            v_replay.status::varchar,
            v_replay.currency_code::varchar,
            v_replay.currency_kind::varchar,
            v_replay.matching_mode::varchar,
            v_replay.invoice_ttl::integer,
            v_replay.late_window::integer,
            v_replay.markup_bps::integer,
            v_replay.created_at::timestamptz,
            v_replay.updated_at::timestamptz;
        RETURN;
    END IF;

    RETURN QUERY SELECT
        'REJECTED'::text, false,
        NULL::varchar, NULL::varchar, NULL::varchar, NULL::varchar,
        NULL::varchar, NULL::varchar, NULL::varchar, NULL::varchar,
        NULL::integer, NULL::integer, NULL::integer,
        NULL::timestamptz, NULL::timestamptz;
END
$function$;

REVOKE ALL PRIVILEGES ON FUNCTION merchant.create_admin_merchant(
    uuid, uuid, bytea, bytea, bytea, bytea,
    varchar, varchar, varchar, integer, text, inet, varchar, varchar
) FROM PUBLIC, w2cpay_state_owner, w2cpay_api, w2cpay_auth,
       w2cpay_bootstrap, w2cpay_watcher, w2cpay_worker,
       w2cpay_readonly, w2cpay_backup
CASCADE;

REVOKE ALL PRIVILEGES ON FUNCTION merchant.create_admin_store(
    uuid, uuid, bytea, bytea, bytea, bytea,
    varchar, varchar, varchar, varchar, varchar,
    integer, integer, integer, text, inet, varchar, varchar
) FROM PUBLIC, w2cpay_state_owner, w2cpay_api, w2cpay_auth,
       w2cpay_bootstrap, w2cpay_watcher, w2cpay_worker,
       w2cpay_readonly, w2cpay_backup
CASCADE;

GRANT EXECUTE ON FUNCTION merchant.create_admin_merchant(
    uuid, uuid, bytea, bytea, bytea, bytea,
    varchar, varchar, varchar, integer, text, inet, varchar, varchar
) TO w2cpay_api;

GRANT EXECUTE ON FUNCTION merchant.create_admin_store(
    uuid, uuid, bytea, bytea, bytea, bytea,
    varchar, varchar, varchar, varchar, varchar,
    integer, integer, integer, text, inet, varchar, varchar
) TO w2cpay_api;

RESET ROLE;
SET ROLE w2cpay_table_owner;

REVOKE CREATE ON SCHEMA auth, merchant FROM w2cpay_state_owner;

-- Reassert the 000017 boundary, including possible historical column ACLs.
REVOKE INSERT, UPDATE, DELETE ON TABLE
    merchant.merchants,
    merchant.stores,
    merchant.store_allowed_origins,
    merchant.store_ip_rules,
    merchant.api_keys
FROM w2cpay_api;
REVOKE INSERT ON TABLE audit.audit_logs FROM w2cpay_api;
REVOKE SELECT ON TABLE merchant.api_keys FROM w2cpay_api;

DO $reassert_admin_tenant_column_denials$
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
            quote_ident(attribute.attname),
            ', ' ORDER BY attribute.attnum
        ) INTO v_columns
        FROM pg_catalog.pg_attribute AS attribute
        WHERE attribute.attrelid = v_relation
          AND attribute.attnum > 0
          AND NOT attribute.attisdropped;
        EXECUTE format(
            'REVOKE INSERT (%1$s), UPDATE (%1$s) ON TABLE %2$s FROM w2cpay_api',
            v_columns, v_relation
        );
    END LOOP;

    SELECT string_agg(
        quote_ident(attribute.attname),
        ', ' ORDER BY attribute.attnum
    ) INTO v_columns
    FROM pg_catalog.pg_attribute AS attribute
    WHERE attribute.attrelid = 'merchant.api_keys'::regclass
      AND attribute.attnum > 0
      AND NOT attribute.attisdropped;
    EXECUTE format(
        'REVOKE SELECT (%s) ON merchant.api_keys FROM w2cpay_api',
        v_columns
    );

    SELECT string_agg(
        quote_ident(attribute.attname),
        ', ' ORDER BY attribute.attnum
    ) INTO v_columns
    FROM pg_catalog.pg_attribute AS attribute
    WHERE attribute.attrelid = 'audit.audit_logs'::regclass
      AND attribute.attnum > 0
      AND NOT attribute.attisdropped;
    EXECUTE format(
        'REVOKE INSERT (%s) ON audit.audit_logs FROM w2cpay_api',
        v_columns
    );
END
$reassert_admin_tenant_column_denials$;

GRANT SELECT (
    id, key_id, merchant_id, store_id, secret_fingerprint,
    permissions, allowed_ips, status, expires_at, last_used_at,
    revoked_at, created_at
) ON merchant.api_keys TO w2cpay_api;

RESET ROLE;

COMMIT;
