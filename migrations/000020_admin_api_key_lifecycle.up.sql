-- Create-once and revoke-only administrator API Key lifecycle.
--
-- Plaintext API Secrets never cross this database boundary. The API process
-- generates the public key id, internal UUIDs and AEAD envelope before calling
-- the create wrapper. Immutable command snapshots and Audit evidence contain
-- metadata only.

BEGIN;

SET ROLE w2cpay_table_owner;

-- A pre-v20 row has no trustworthy envelope/AAD provenance. Refuse to invent
-- that provenance. A security-monotonic v20 down retains the marker columns,
-- so a supported 20 -> 19 -> 20 cycle remains distinguishable and safe.
DO $preflight_legacy_api_keys$
DECLARE
    v_has_issuance boolean;
    v_has_envelope boolean;
    v_has_version boolean;
    v_has_updated boolean;
    v_retained_v20_evidence boolean;
BEGIN
    SELECT EXISTS (
        SELECT 1
        FROM pg_catalog.pg_attribute AS attribute
        WHERE attribute.attrelid = 'merchant.api_keys'::regclass
          AND attribute.attname = 'issuance_id'
          AND attribute.attnum > 0
          AND NOT attribute.attisdropped
    ) INTO v_has_issuance;
    SELECT EXISTS (
        SELECT 1
        FROM pg_catalog.pg_attribute AS attribute
        WHERE attribute.attrelid = 'merchant.api_keys'::regclass
          AND attribute.attname = 'secret_envelope_version'
          AND attribute.attnum > 0
          AND NOT attribute.attisdropped
    ) INTO v_has_envelope;
    SELECT EXISTS (
        SELECT 1
        FROM pg_catalog.pg_attribute AS attribute
        WHERE attribute.attrelid = 'merchant.api_keys'::regclass
          AND attribute.attname = 'version'
          AND attribute.attnum > 0
          AND NOT attribute.attisdropped
    ) INTO v_has_version;
    SELECT EXISTS (
        SELECT 1
        FROM pg_catalog.pg_attribute AS attribute
        WHERE attribute.attrelid = 'merchant.api_keys'::regclass
          AND attribute.attname = 'updated_at'
          AND attribute.attnum > 0
          AND NOT attribute.attisdropped
    ) INTO v_has_updated;

    v_retained_v20_evidence :=
        v_has_issuance
        AND v_has_envelope
        AND v_has_version
        AND v_has_updated
        AND (
            SELECT count(*) = 4
            FROM pg_catalog.pg_constraint AS constraint_row
            WHERE constraint_row.conrelid = 'merchant.api_keys'::regclass
              AND constraint_row.conname IN (
                  'ck_api_keys_envelope_version',
                  'uq_api_keys_issuance_id',
                  'uq_api_keys_secret_hash',
                  'uq_api_keys_kek_nonce'
              )
        )
        AND (
            SELECT count(*) = 2
            FROM auth.admin_step_up_actions AS action
            WHERE (action.action_code, action.resource_type) IN (
                ('api_key.create', 'STORE'),
                ('api_key.revoke', 'API_KEY')
            )
        )
        AND EXISTS (
            SELECT 1
            FROM pg_catalog.pg_constraint AS constraint_row
            WHERE constraint_row.conrelid =
                  'infra.admin_command_response_snapshots'::regclass
              AND constraint_row.conname =
                  'ck_admin_command_response_snapshots_resource'
              AND pg_catalog.pg_get_constraintdef(
                      constraint_row.oid,
                      true
                  ) LIKE '%''API_KEY''%'
        );

    IF EXISTS (SELECT 1 FROM merchant.api_keys)
       AND NOT v_retained_v20_evidence THEN
        RAISE EXCEPTION USING ERRCODE = '55000',
            MESSAGE =
                'pre-v20 API Key rows cannot be assigned trusted envelope provenance';
    END IF;
END
$preflight_legacy_api_keys$;

ALTER TABLE merchant.api_keys
    ADD COLUMN IF NOT EXISTS issuance_id uuid,
    ADD COLUMN IF NOT EXISTS secret_envelope_version smallint
        NOT NULL DEFAULT 1,
    ADD COLUMN IF NOT EXISTS version bigint NOT NULL DEFAULT 1,
    ADD COLUMN IF NOT EXISTS updated_at timestamptz
        NOT NULL DEFAULT clock_timestamp();

ALTER TABLE merchant.api_keys
    ALTER COLUMN id DROP DEFAULT,
    ALTER COLUMN issuance_id SET NOT NULL,
    ALTER COLUMN secret_envelope_version SET DEFAULT 1,
    ALTER COLUMN secret_envelope_version SET NOT NULL,
    ALTER COLUMN version SET DEFAULT 1,
    ALTER COLUMN version SET NOT NULL,
    ALTER COLUMN updated_at SET DEFAULT clock_timestamp(),
    ALTER COLUMN updated_at SET NOT NULL,
    ALTER COLUMN key_id DROP DEFAULT,
    ALTER COLUMN permissions DROP DEFAULT,
    ALTER COLUMN allowed_ips DROP DEFAULT,
    ALTER COLUMN status DROP DEFAULT,
    ALTER COLUMN secret_fingerprint TYPE varchar(16)
        USING btrim(secret_fingerprint::text);

CREATE OR REPLACE FUNCTION infra.is_canonical_api_key_allowed_ips(
    p_allowed_ips cidr[]
)
RETURNS boolean
LANGUAGE sql
IMMUTABLE
STRICT
SET search_path = pg_catalog, pg_temp
AS $function$
    SELECT COALESCE(array_ndims(p_allowed_ips), 1) = 1
       AND array_position(p_allowed_ips, NULL) IS NULL
       AND cardinality(p_allowed_ips) <= 64
       AND NOT EXISTS (
           SELECT 1
           FROM unnest(p_allowed_ips) AS mapped(ip)
           WHERE family(mapped.ip) = 6
             AND (
                 -- Go rejects IPv4-compatible and IPv4-mapped IPv6
                 -- carriers. Test containment of the whole CIDR, not merely
                 -- the first address, so a wider ordinary IPv6 prefix is not
                 -- accidentally classified as an IPv4 carrier.
                 mapped.ip <<= '::/96'::cidr
                 OR mapped.ip <<= '::ffff:0:0/96'::cidr
             )
       )
       AND p_allowed_ips = COALESCE(
           (
               SELECT array_agg(
                   canonical.ip
                   ORDER BY canonical.ip::text COLLATE "C"
               )
               FROM (
                   SELECT DISTINCT input.ip
                   FROM unnest(p_allowed_ips) AS input(ip)
               ) AS canonical
           ),
           '{}'::cidr[]
       )
$function$;

REVOKE ALL PRIVILEGES ON FUNCTION
    infra.is_canonical_api_key_allowed_ips(cidr[])
FROM PUBLIC, w2cpay_state_owner, w2cpay_api, w2cpay_auth,
     w2cpay_bootstrap, w2cpay_watcher, w2cpay_worker,
     w2cpay_readonly, w2cpay_backup
CASCADE;

-- Audit reason and user-agent are metadata, never credential carriers. The
-- predicate deliberately rejects four observable carrier shapes:
--   * case-insensitive "w2c_sk_live_";
--   * credential-field assignments (Authorization, API/Webhook Secret,
--     password, and access/refresh/step-up token carriers);
--   * "Bearer" followed by a space/tab/colon and a payload; and
--   * an eyJ-prefixed, three-segment base64url compact-JWT shape.
-- It is used once at the command boundary and again by a table CHECK so an
-- implementation error cannot persist the rejected text in Audit.
CREATE OR REPLACE FUNCTION infra.is_api_key_audit_text_safe(
    p_value text
)
RETURNS boolean
LANGUAGE sql
IMMUTABLE
STRICT
PARALLEL SAFE
SET search_path = pg_catalog, pg_temp
AS $function$
    SELECT p_value !~* 'w2c_sk_live_'
       AND p_value !~*
           '(^|[^[:alnum:]_])(authorization|api_secret|webhook_secret|password|access_token|refresh_token|preauth_token|challenge_token|proof_token)["''[:space:]]*[:=]'
       AND p_value !~*
           '(^|[^[:alnum:]_])bearer[[:space:]:]+[^[:space:]:]+'
       AND p_value !~
           '(^|[^A-Za-z0-9_-])eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+([^A-Za-z0-9_-]|$)'
$function$;

REVOKE ALL PRIVILEGES ON FUNCTION
    infra.is_api_key_audit_text_safe(text)
FROM PUBLIC, w2cpay_state_owner, w2cpay_api, w2cpay_auth,
     w2cpay_bootstrap, w2cpay_watcher, w2cpay_worker,
     w2cpay_readonly, w2cpay_backup
CASCADE;

ALTER TABLE audit.audit_logs
    DROP CONSTRAINT IF EXISTS
        ck_audit_logs_api_key_credential_pollution,
    ADD CONSTRAINT ck_audit_logs_api_key_credential_pollution CHECK (
        action NOT IN ('api_key.create', 'api_key.revoke')
        OR (
            reason IS NOT NULL
            AND user_agent IS NOT NULL
            AND infra.is_api_key_audit_text_safe(reason)
            AND infra.is_api_key_audit_text_safe(user_agent)
        )
    );

DO $preflight_v20_api_keys$
BEGIN
    IF EXISTS (
        SELECT 1
        FROM merchant.api_keys AS api_key
        WHERE api_key.id =
                  '00000000-0000-0000-0000-000000000000'::uuid
           OR api_key.issuance_id =
                  '00000000-0000-0000-0000-000000000000'::uuid
           OR api_key.id = api_key.issuance_id
           OR api_key.id::text !~
              '^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'
           OR api_key.issuance_id::text !~
              '^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'
           OR api_key.key_id !~ '^w2c_pk_live_[a-z2-7]{32}$'
           OR api_key.secret_envelope_version <> 1
           OR api_key.secret_key_version < 1
           OR octet_length(api_key.secret_ciphertext) <> 71
           OR octet_length(api_key.secret_nonce) <> 12
           OR api_key.secret_nonce = decode(repeat('00', 12), 'hex')
           OR octet_length(api_key.secret_hash) <> 32
           OR api_key.secret_hash = decode(repeat('00', 32), 'hex')
           OR api_key.secret_fingerprint !~ '^[0-9a-f]{16}$'
           OR api_key.secret_fingerprint IS DISTINCT FROM
              encode(substring(api_key.secret_hash FROM 1 FOR 8), 'hex')
           OR api_key.permissions IS DISTINCT FROM
              ARRAY['payment_intent.create']::text[]
           OR infra.is_canonical_api_key_allowed_ips(
                  api_key.allowed_ips
              ) IS DISTINCT FROM true
           OR api_key.status NOT IN ('ACTIVE', 'REVOKED')
           OR api_key.version < 1
           OR (
               api_key.status = 'ACTIVE'
               AND api_key.version <> 1
           )
           OR (
               api_key.status = 'REVOKED'
               AND api_key.version <> 2
           )
           OR api_key.updated_at < api_key.created_at
           OR (
               api_key.expires_at IS NOT NULL
               AND api_key.expires_at <= api_key.created_at
           )
           OR (
               api_key.last_used_at IS NOT NULL
               AND api_key.last_used_at < api_key.created_at
           )
           OR (
               api_key.revoked_at IS NOT NULL
               AND (
                   api_key.revoked_at < api_key.created_at
                   OR api_key.revoked_at > api_key.updated_at
               )
           )
           OR (
               api_key.status = 'REVOKED'
               AND api_key.revoked_at IS NULL
           )
           OR (
               api_key.status <> 'REVOKED'
               AND api_key.revoked_at IS NOT NULL
           )
    ) OR EXISTS (
        SELECT 1
        FROM merchant.api_keys
        GROUP BY issuance_id
        HAVING count(*) <> 1
    ) OR EXISTS (
        SELECT 1
        FROM merchant.api_keys
        GROUP BY secret_hash
        HAVING count(*) <> 1
    ) OR EXISTS (
        SELECT 1
        FROM merchant.api_keys
        GROUP BY secret_key_version, secret_nonce
        HAVING count(*) <> 1
    ) THEN
        RAISE EXCEPTION USING ERRCODE = '55000',
            MESSAGE = 'retained v20 API Key rows are unsafe';
    END IF;
END
$preflight_v20_api_keys$;

ALTER TABLE merchant.api_keys
    DROP CONSTRAINT IF EXISTS ck_api_keys_key_version,
    DROP CONSTRAINT IF EXISTS ck_api_keys_status,
    DROP CONSTRAINT IF EXISTS ck_api_keys_secret_material,
    DROP CONSTRAINT IF EXISTS ck_api_keys_secret_fingerprint,
    DROP CONSTRAINT IF EXISTS ck_api_keys_permissions,
    DROP CONSTRAINT IF EXISTS ck_api_keys_allowed_ips,
    DROP CONSTRAINT IF EXISTS ck_api_keys_lifecycle,
    DROP CONSTRAINT IF EXISTS ck_api_keys_identifiers,
    DROP CONSTRAINT IF EXISTS ck_api_keys_key_id_format,
    DROP CONSTRAINT IF EXISTS ck_api_keys_envelope_version,
    DROP CONSTRAINT IF EXISTS ck_api_keys_version,
    ADD CONSTRAINT ck_api_keys_identifiers CHECK (
        id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND issuance_id <>
            '00000000-0000-0000-0000-000000000000'::uuid
        AND id <> issuance_id
        AND id::text ~
            '^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'
        AND issuance_id::text ~
            '^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'
    ),
    ADD CONSTRAINT ck_api_keys_key_id_format CHECK (
        key_id ~ '^w2c_pk_live_[a-z2-7]{32}$'
    ),
    ADD CONSTRAINT ck_api_keys_envelope_version CHECK (
        secret_envelope_version = 1
    ),
    ADD CONSTRAINT ck_api_keys_key_version CHECK (
        secret_key_version >= 1
    ),
    ADD CONSTRAINT ck_api_keys_status CHECK (
        status IN ('ACTIVE', 'REVOKED')
    ),
    ADD CONSTRAINT ck_api_keys_secret_material CHECK (
        octet_length(secret_ciphertext) = 71
        AND octet_length(secret_nonce) = 12
        AND secret_nonce <> decode(repeat('00', 12), 'hex')
        AND octet_length(secret_hash) = 32
        AND secret_hash <> decode(repeat('00', 32), 'hex')
    ),
    ADD CONSTRAINT ck_api_keys_secret_fingerprint CHECK (
        secret_fingerprint ~ '^[0-9a-f]{16}$'
        AND secret_fingerprint =
            encode(substring(secret_hash FROM 1 FOR 8), 'hex')
    ),
    ADD CONSTRAINT ck_api_keys_permissions CHECK (
        permissions = ARRAY['payment_intent.create']::text[]
    ),
    ADD CONSTRAINT ck_api_keys_allowed_ips CHECK (
        infra.is_canonical_api_key_allowed_ips(allowed_ips)
    ),
    ADD CONSTRAINT ck_api_keys_version CHECK (version >= 1),
    ADD CONSTRAINT ck_api_keys_lifecycle CHECK (
        updated_at >= created_at
        AND (expires_at IS NULL OR expires_at > created_at)
        AND (last_used_at IS NULL OR last_used_at >= created_at)
        AND (
            revoked_at IS NULL
            OR (
                revoked_at >= created_at
                AND revoked_at <= updated_at
            )
        )
        AND (
            (
                status = 'ACTIVE'
                AND version = 1
                AND revoked_at IS NULL
            )
            OR (
                status = 'REVOKED'
                AND version = 2
                AND revoked_at IS NOT NULL
            )
        )
    );

DO $api_key_unique_constraints$
DECLARE
    v_definition text;
BEGIN
    SELECT pg_catalog.pg_get_constraintdef(constraint_row.oid, true)
    INTO v_definition
    FROM pg_catalog.pg_constraint AS constraint_row
    WHERE constraint_row.conrelid = 'merchant.api_keys'::regclass
      AND constraint_row.conname = 'uq_api_keys_issuance_id';
    IF v_definition IS NULL THEN
        ALTER TABLE merchant.api_keys
            ADD CONSTRAINT uq_api_keys_issuance_id UNIQUE (issuance_id);
    ELSIF v_definition IS DISTINCT FROM 'UNIQUE (issuance_id)' THEN
        RAISE EXCEPTION USING ERRCODE = '55000',
            MESSAGE = 'API Key issuance uniqueness shape is unsafe';
    END IF;

    SELECT pg_catalog.pg_get_constraintdef(constraint_row.oid, true)
    INTO v_definition
    FROM pg_catalog.pg_constraint AS constraint_row
    WHERE constraint_row.conrelid = 'merchant.api_keys'::regclass
      AND constraint_row.conname = 'uq_api_keys_secret_hash';
    IF v_definition IS NULL THEN
        ALTER TABLE merchant.api_keys
            ADD CONSTRAINT uq_api_keys_secret_hash UNIQUE (secret_hash);
    ELSIF v_definition IS DISTINCT FROM 'UNIQUE (secret_hash)' THEN
        RAISE EXCEPTION USING ERRCODE = '55000',
            MESSAGE = 'API Key secret hash uniqueness shape is unsafe';
    END IF;

    SELECT pg_catalog.pg_get_constraintdef(constraint_row.oid, true)
    INTO v_definition
    FROM pg_catalog.pg_constraint AS constraint_row
    WHERE constraint_row.conrelid = 'merchant.api_keys'::regclass
      AND constraint_row.conname = 'uq_api_keys_kek_nonce';
    IF v_definition IS NULL THEN
        ALTER TABLE merchant.api_keys
            ADD CONSTRAINT uq_api_keys_kek_nonce
            UNIQUE (secret_key_version, secret_nonce);
    ELSIF v_definition IS DISTINCT FROM
          'UNIQUE (secret_key_version, secret_nonce)' THEN
        RAISE EXCEPTION USING ERRCODE = '55000',
            MESSAGE = 'API Key KEK nonce uniqueness shape is unsafe';
    END IF;
END
$api_key_unique_constraints$;

COMMENT ON COLUMN merchant.api_keys.id IS
    'Application-generated UUID bound into the v1 API Secret AEAD AAD';
COMMENT ON COLUMN merchant.api_keys.issuance_id IS
    'Internal issuance correlation id; never part of the public API JSON';
COMMENT ON COLUMN merchant.api_keys.secret_envelope_version IS
    'Opaque API Secret envelope contract; v1 binds merchant.api_keys.id as AAD';

-- Extend the administrator action registry and every literal evidence domain.
INSERT INTO auth.admin_step_up_actions (
    action_code, resource_type, permission_code, scope_policy,
    http_method, route_template, collection_resource_id, status
)
VALUES
    (
        'api_key.create', 'STORE', 'api_key.create',
        'PLATFORM_OR_RESOURCE_MERCHANT', 'POST',
        '/api/admin/v1/merchants/{merchant_no}/stores/{store_no}/api-keys',
        NULL, 'ACTIVE'
    ),
    (
        'api_key.revoke', 'API_KEY', 'api_key.revoke',
        'PLATFORM_OR_RESOURCE_MERCHANT', 'POST',
        '/api/admin/v1/merchants/{merchant_no}/stores/{store_no}/api-keys/{key_id}/actions/revoke',
        NULL, 'ACTIVE'
    )
ON CONFLICT (action_code, resource_type) DO UPDATE
SET permission_code = EXCLUDED.permission_code,
    scope_policy = EXCLUDED.scope_policy,
    http_method = EXCLUDED.http_method,
    route_template = EXCLUDED.route_template,
    collection_resource_id = EXCLUDED.collection_resource_id,
    status = 'ACTIVE',
    updated_at = statement_timestamp();

ALTER TABLE auth.admin_step_up_grants
    DROP CONSTRAINT ck_admin_step_up_grants_registry,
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
            action_code IN (
                'store.create',
                'merchant.update_configuration',
                'merchant.activate'
            )
            AND resource_type = 'MERCHANT'
        )
        OR (
            action_code IN (
                'store.update_configuration',
                'store.activate',
                'api_key.create'
            )
            AND resource_type = 'STORE'
        )
        OR (
            action_code = 'api_key.revoke'
            AND resource_type = 'API_KEY'
        )
    );

ALTER TABLE infra.admin_command_idempotency
    DROP CONSTRAINT ck_admin_command_idempotency_resource,
    ADD CONSTRAINT ck_admin_command_idempotency_resource CHECK (
        resource_type IN ('MERCHANT', 'STORE', 'API_KEY')
    );

CREATE OR REPLACE FUNCTION infra.is_valid_admin_tenant_response_snapshot(
    p_resource_type varchar,
    p_payload jsonb
)
RETURNS boolean
LANGUAGE sql
IMMUTABLE
STRICT
SET search_path = pg_catalog, pg_temp
AS $function$
    SELECT jsonb_typeof(p_payload) = 'object'
       AND pg_column_size(p_payload) <= 16384
       AND CASE p_resource_type
           WHEN 'MERCHANT' THEN
               p_payload ?& ARRAY[
                   'merchant_no', 'name', 'status', 'timezone',
                   'default_pricing_currency',
                   'default_pricing_currency_kind',
                   'default_markup_bps', 'version',
                   'created_at', 'updated_at'
               ]
               AND NOT EXISTS (
                   SELECT 1
                   FROM jsonb_object_keys(p_payload)
                        AS snapshot_key(key_name)
                   WHERE snapshot_key.key_name <> ALL (ARRAY[
                       'merchant_no', 'name', 'status', 'timezone',
                       'default_pricing_currency',
                       'default_pricing_currency_kind',
                       'default_markup_bps', 'version',
                       'created_at', 'updated_at'
                   ])
               )
               AND jsonb_typeof(p_payload->'merchant_no') = 'string'
               AND jsonb_typeof(p_payload->'name') = 'string'
               AND jsonb_typeof(p_payload->'status') = 'string'
               AND (p_payload->>'status') IN (
                   'ACTIVE', 'SUSPENDED', 'DISABLED'
               )
               AND jsonb_typeof(p_payload->'timezone') = 'string'
               AND jsonb_typeof(
                   p_payload->'default_pricing_currency'
               ) = 'string'
               AND jsonb_typeof(
                   p_payload->'default_pricing_currency_kind'
               ) = 'string'
               AND (p_payload->>'default_pricing_currency_kind')
                   IN ('FIAT', 'CRYPTO')
               AND jsonb_typeof(
                   p_payload->'default_markup_bps'
               ) = 'number'
               AND (p_payload->>'default_markup_bps') ~ '^[0-9]{1,5}$'
               AND (p_payload->>'default_markup_bps')::integer
                   BETWEEN 0 AND 10000
               AND jsonb_typeof(p_payload->'version') = 'number'
               AND (p_payload->>'version') ~ '^[1-9][0-9]*$'
               AND (p_payload->>'version')::numeric
                   BETWEEN 1 AND 9223372036854775807
               AND jsonb_typeof(p_payload->'created_at') = 'string'
               AND jsonb_typeof(p_payload->'updated_at') = 'string'
           WHEN 'STORE' THEN
               p_payload ?& ARRAY[
                   'merchant_no', 'store_no', 'name', 'domain', 'status',
                   'default_pricing_currency',
                   'default_pricing_currency_kind', 'matching_mode',
                   'invoice_ttl_seconds', 'late_payment_window_seconds',
                   'markup_bps', 'version', 'created_at', 'updated_at'
               ]
               AND NOT EXISTS (
                   SELECT 1
                   FROM jsonb_object_keys(p_payload)
                        AS snapshot_key(key_name)
                   WHERE snapshot_key.key_name <> ALL (ARRAY[
                       'merchant_no', 'store_no', 'name', 'domain', 'status',
                       'default_pricing_currency',
                       'default_pricing_currency_kind', 'matching_mode',
                       'invoice_ttl_seconds', 'late_payment_window_seconds',
                       'markup_bps', 'version', 'created_at', 'updated_at'
                   ])
               )
               AND jsonb_typeof(p_payload->'merchant_no') = 'string'
               AND jsonb_typeof(p_payload->'store_no') = 'string'
               AND jsonb_typeof(p_payload->'name') = 'string'
               AND jsonb_typeof(p_payload->'domain') = 'string'
               AND jsonb_typeof(p_payload->'status') = 'string'
               AND (p_payload->>'status') IN (
                   'ACTIVE', 'SUSPENDED', 'DISABLED'
               )
               AND jsonb_typeof(
                   p_payload->'default_pricing_currency'
               ) = 'string'
               AND jsonb_typeof(
                   p_payload->'default_pricing_currency_kind'
               ) = 'string'
               AND (p_payload->>'default_pricing_currency_kind')
                   IN ('FIAT', 'CRYPTO')
               AND jsonb_typeof(p_payload->'matching_mode') = 'string'
               AND (p_payload->>'matching_mode') IN (
                   'SHARED_EXACT', 'EXCLUSIVE_ADDRESS'
               )
               AND jsonb_typeof(
                   p_payload->'invoice_ttl_seconds'
               ) = 'number'
               AND (p_payload->>'invoice_ttl_seconds') ~ '^[0-9]{1,5}$'
               AND (p_payload->>'invoice_ttl_seconds')::integer
                   BETWEEN 60 AND 86400
               AND jsonb_typeof(
                   p_payload->'late_payment_window_seconds'
               ) = 'number'
               AND (p_payload->>'late_payment_window_seconds')
                   ~ '^[0-9]{1,7}$'
               AND (p_payload->>'late_payment_window_seconds')::integer
                   BETWEEN 0 AND 2592000
               AND jsonb_typeof(p_payload->'markup_bps') = 'number'
               AND (p_payload->>'markup_bps') ~ '^[0-9]{1,5}$'
               AND (p_payload->>'markup_bps')::integer
                   BETWEEN 0 AND 10000
               AND jsonb_typeof(p_payload->'version') = 'number'
               AND (p_payload->>'version') ~ '^[1-9][0-9]*$'
               AND (p_payload->>'version')::numeric
                   BETWEEN 1 AND 9223372036854775807
               AND jsonb_typeof(p_payload->'created_at') = 'string'
               AND jsonb_typeof(p_payload->'updated_at') = 'string'
           WHEN 'API_KEY' THEN
               p_payload ?& ARRAY[
                   'merchant_no', 'store_no', 'key_id',
                   'secret_fingerprint', 'permissions', 'allowed_ips',
                   'status', 'expires_at', 'last_used_at', 'revoked_at',
                   'version', 'created_at', 'updated_at'
               ]
               AND NOT EXISTS (
                   SELECT 1
                   FROM jsonb_object_keys(p_payload)
                        AS snapshot_key(key_name)
                   WHERE snapshot_key.key_name <> ALL (ARRAY[
                       'merchant_no', 'store_no', 'key_id',
                       'secret_fingerprint', 'permissions', 'allowed_ips',
                       'status', 'expires_at', 'last_used_at', 'revoked_at',
                       'version', 'created_at', 'updated_at'
                   ])
               )
               AND jsonb_typeof(p_payload->'merchant_no') = 'string'
               AND jsonb_typeof(p_payload->'store_no') = 'string'
               AND jsonb_typeof(p_payload->'key_id') = 'string'
               AND (p_payload->>'key_id')
                   ~ '^w2c_pk_live_[a-z2-7]{32}$'
               AND jsonb_typeof(
                   p_payload->'secret_fingerprint'
               ) = 'string'
               AND (p_payload->>'secret_fingerprint')
                   ~ '^[0-9a-f]{16}$'
               AND p_payload->'permissions' =
                   '["payment_intent.create"]'::jsonb
               AND CASE
                   WHEN jsonb_typeof(p_payload->'allowed_ips') = 'array'
                   THEN jsonb_array_length(
                            p_payload->'allowed_ips'
                        ) <= 64
                        AND NOT EXISTS (
                            SELECT 1
                            FROM jsonb_array_elements(
                                p_payload->'allowed_ips'
                            ) AS allowed_ip(value)
                            WHERE jsonb_typeof(allowed_ip.value) <> 'string'
                               OR char_length(
                                      allowed_ip.value #>> '{}'
                                  ) NOT BETWEEN 2 AND 49
                               OR (allowed_ip.value #>> '{}')
                                  ~ '[[:cntrl:]]'
                        )
                   ELSE false
               END
               AND jsonb_typeof(p_payload->'status') = 'string'
               AND (p_payload->>'status') IN ('ACTIVE', 'REVOKED')
               AND jsonb_typeof(p_payload->'expires_at')
                   IN ('string', 'null')
               AND jsonb_typeof(p_payload->'last_used_at')
                   IN ('string', 'null')
               AND jsonb_typeof(p_payload->'revoked_at')
                   IN ('string', 'null')
               AND (
                   (
                       p_payload->>'status' = 'ACTIVE'
                       AND jsonb_typeof(p_payload->'revoked_at') = 'null'
                   )
                   OR (
                       p_payload->>'status' = 'REVOKED'
                       AND jsonb_typeof(p_payload->'revoked_at') = 'string'
                   )
               )
               AND jsonb_typeof(p_payload->'version') = 'number'
               AND (p_payload->>'version') ~ '^[1-9][0-9]*$'
               AND (p_payload->>'version')::numeric
                   BETWEEN 1 AND 9223372036854775807
               AND (
                   (
                       p_payload->>'status' = 'ACTIVE'
                       AND p_payload->>'version' = '1'
                   )
                   OR (
                       p_payload->>'status' = 'REVOKED'
                       AND p_payload->>'version' = '2'
                   )
               )
               AND jsonb_typeof(p_payload->'created_at') = 'string'
               AND jsonb_typeof(p_payload->'updated_at') = 'string'
           ELSE false
       END
$function$;

REVOKE ALL PRIVILEGES ON FUNCTION
    infra.is_valid_admin_tenant_response_snapshot(varchar, jsonb)
FROM PUBLIC, w2cpay_state_owner, w2cpay_api, w2cpay_auth,
     w2cpay_bootstrap, w2cpay_watcher, w2cpay_worker,
     w2cpay_readonly, w2cpay_backup
CASCADE;

ALTER TABLE infra.admin_command_response_snapshots
    DROP CONSTRAINT ck_admin_command_response_snapshots_resource,
    DROP CONSTRAINT ck_admin_command_response_snapshots_payload,
    ADD CONSTRAINT ck_admin_command_response_snapshots_resource CHECK (
        resource_type IN ('MERCHANT', 'STORE', 'API_KEY')
    ),
    ADD CONSTRAINT ck_admin_command_response_snapshots_payload CHECK (
        infra.is_valid_admin_tenant_response_snapshot(
            resource_type,
            response_payload
        )
    );

CREATE OR REPLACE FUNCTION infra.build_admin_tenant_response_snapshot(
    p_resource_type varchar,
    p_resource_id uuid
)
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, merchant, pricing, infra, pg_temp
SET row_security = on
AS $function$
DECLARE
    v_payload jsonb;
BEGIN
    IF p_resource_type = 'MERCHANT' THEN
        SELECT jsonb_build_object(
            'merchant_no', merchant_row.merchant_no,
            'name', merchant_row.name,
            'status', merchant_row.status,
            'timezone', merchant_row.timezone,
            'default_pricing_currency', currency.code,
            'default_pricing_currency_kind', currency.kind,
            'default_markup_bps', merchant_row.default_markup_bps,
            'version', merchant_row.version,
            'created_at', merchant_row.created_at,
            'updated_at', merchant_row.updated_at
        )
        INTO v_payload
        FROM merchant.merchants AS merchant_row
        JOIN pricing.currencies AS currency
          ON currency.id = merchant_row.default_pricing_currency_id
        WHERE merchant_row.id = p_resource_id;
    ELSIF p_resource_type = 'STORE' THEN
        SELECT jsonb_build_object(
            'merchant_no', merchant_row.merchant_no,
            'store_no', store_row.store_no,
            'name', store_row.name,
            'domain', store_row.domain,
            'status', store_row.status,
            'default_pricing_currency', currency.code,
            'default_pricing_currency_kind', currency.kind,
            'matching_mode', store_row.matching_mode,
            'invoice_ttl_seconds', store_row.invoice_ttl_seconds,
            'late_payment_window_seconds',
                store_row.late_payment_window_seconds,
            'markup_bps', store_row.markup_bps,
            'version', store_row.version,
            'created_at', store_row.created_at,
            'updated_at', store_row.updated_at
        )
        INTO v_payload
        FROM merchant.stores AS store_row
        JOIN merchant.merchants AS merchant_row
          ON merchant_row.id = store_row.merchant_id
        JOIN pricing.currencies AS currency
          ON currency.id = store_row.default_pricing_currency_id
        WHERE store_row.id = p_resource_id;
    ELSIF p_resource_type = 'API_KEY' THEN
        SELECT jsonb_build_object(
            'merchant_no', merchant_row.merchant_no,
            'store_no', store_row.store_no,
            'key_id', api_key.key_id,
            'secret_fingerprint', api_key.secret_fingerprint,
            'permissions', api_key.permissions,
            'allowed_ips', api_key.allowed_ips,
            'status', api_key.status,
            'expires_at', api_key.expires_at,
            'last_used_at', api_key.last_used_at,
            'revoked_at', api_key.revoked_at,
            'version', api_key.version,
            'created_at', api_key.created_at,
            'updated_at', api_key.updated_at
        )
        INTO v_payload
        FROM merchant.api_keys AS api_key
        JOIN merchant.stores AS store_row
          ON store_row.id = api_key.store_id
         AND store_row.merchant_id = api_key.merchant_id
        JOIN merchant.merchants AS merchant_row
          ON merchant_row.id = api_key.merchant_id
        WHERE api_key.id = p_resource_id;
    ELSE
        RETURN NULL;
    END IF;

    IF v_payload IS NULL
       OR NOT infra.is_valid_admin_tenant_response_snapshot(
           p_resource_type,
           v_payload
       ) THEN
        RETURN NULL;
    END IF;
    RETURN v_payload;
END
$function$;

GRANT CREATE ON SCHEMA merchant TO w2cpay_state_owner;

RESET ROLE;
SET ROLE w2cpay_state_owner;

DO $prepare_retained_api_key_wrappers$
BEGIN
    IF pg_catalog.to_regprocedure(
        'merchant.create_admin_api_key(uuid,uuid,bytea,bytea,bytea,bytea,character varying,character varying,uuid,uuid,uuid,uuid,character varying,bytea,bytea,integer,integer,bytea,character,text[],cidr[],timestamp with time zone,text,inet,character varying,character varying)'
    ) IS NOT NULL THEN
        GRANT EXECUTE ON FUNCTION merchant.create_admin_api_key(
            uuid, uuid, bytea, bytea, bytea, bytea,
            varchar, varchar, uuid, uuid, uuid, uuid,
            varchar, bytea, bytea, integer, integer,
            bytea, character, text[], cidr[],
            timestamptz, text, inet, varchar, varchar
        ) TO w2cpay_state_owner;
    END IF;

    IF pg_catalog.to_regprocedure(
        'merchant.revoke_admin_api_key(uuid,uuid,bytea,bytea,bytea,bytea,character varying,character varying,character varying,bigint,text,inet,character varying,character varying)'
    ) IS NOT NULL THEN
        GRANT EXECUTE ON FUNCTION merchant.revoke_admin_api_key(
            uuid, uuid, bytea, bytea, bytea, bytea,
            varchar, varchar, varchar, bigint,
            text, inet, varchar, varchar
        ) TO w2cpay_state_owner;
    END IF;
END
$prepare_retained_api_key_wrappers$;

CREATE OR REPLACE FUNCTION merchant.create_admin_api_key(
    p_user_id uuid,
    p_session_id uuid,
    p_grant_token_hash bytea,
    p_client_binding_hash bytea,
    p_raw_body_hash bytea,
    p_idempotency_key_hash bytea,
    p_merchant_no varchar,
    p_store_no varchar,
    p_expected_merchant_id uuid,
    p_expected_store_id uuid,
    p_api_key_id uuid,
    p_issuance_id uuid,
    p_key_id varchar,
    p_secret_ciphertext bytea,
    p_secret_nonce bytea,
    p_secret_envelope_version integer,
    p_secret_key_version integer,
    p_secret_hash bytea,
    p_secret_fingerprint character(16),
    p_permissions text[],
    p_allowed_ips cidr[],
    p_expires_at timestamptz,
    p_reason text,
    p_request_ip inet,
    p_user_agent varchar,
    p_request_id varchar
)
RETURNS TABLE (
    result_status text,
    result_replayed boolean,
    result_issuance_id uuid,
    result_merchant_no varchar,
    result_store_no varchar,
    result_key_id varchar,
    result_secret_fingerprint varchar,
    result_permissions text[],
    result_allowed_ips cidr[],
    result_api_key_status varchar,
    result_expires_at timestamptz,
    result_last_used_at timestamptz,
    result_revoked_at timestamptz,
    result_version bigint,
    result_created_at timestamptz,
    result_updated_at timestamptz
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, merchant, pg_temp
SET row_security = on
AS $function$
DECLARE
    v_result record;
BEGIN
    SELECT *
    INTO v_result
    FROM merchant.execute_admin_api_key_command(
        'api_key.create',
        p_user_id,
        p_session_id,
        p_grant_token_hash,
        p_client_binding_hash,
        p_raw_body_hash,
        p_idempotency_key_hash,
        p_merchant_no,
        p_store_no,
        p_expected_merchant_id,
        p_expected_store_id,
        p_api_key_id,
        p_issuance_id,
        p_key_id,
        p_secret_ciphertext,
        p_secret_nonce,
        p_secret_envelope_version,
        p_secret_key_version,
        p_secret_hash,
        p_secret_fingerprint::varchar,
        p_permissions,
        p_allowed_ips,
        p_expires_at,
        NULL::bigint,
        p_reason,
        p_request_ip,
        p_user_agent,
        p_request_id
    );

    RETURN QUERY SELECT
        v_result.result_status::text,
        COALESCE(v_result.result_replayed, false)::boolean,
        v_result.result_issuance_id::uuid,
        (v_result.result_payload->>'merchant_no')::varchar,
        (v_result.result_payload->>'store_no')::varchar,
        (v_result.result_payload->>'key_id')::varchar,
        (v_result.result_payload->>'secret_fingerprint')::varchar,
        CASE
            WHEN v_result.result_payload IS NULL THEN NULL::text[]
            ELSE ARRAY(
                SELECT permission.value
                FROM jsonb_array_elements_text(
                    v_result.result_payload->'permissions'
                ) AS permission(value)
            )::text[]
        END,
        CASE
            WHEN v_result.result_payload IS NULL THEN NULL::cidr[]
            ELSE ARRAY(
                SELECT allowed_ip.value::cidr
                FROM jsonb_array_elements_text(
                    v_result.result_payload->'allowed_ips'
                ) AS allowed_ip(value)
            )::cidr[]
        END,
        (v_result.result_payload->>'status')::varchar,
        (v_result.result_payload->>'expires_at')::timestamptz,
        (v_result.result_payload->>'last_used_at')::timestamptz,
        (v_result.result_payload->>'revoked_at')::timestamptz,
        (v_result.result_payload->>'version')::bigint,
        (v_result.result_payload->>'created_at')::timestamptz,
        (v_result.result_payload->>'updated_at')::timestamptz;
END
$function$;

CREATE OR REPLACE FUNCTION merchant.revoke_admin_api_key(
    p_user_id uuid,
    p_session_id uuid,
    p_grant_token_hash bytea,
    p_client_binding_hash bytea,
    p_raw_body_hash bytea,
    p_idempotency_key_hash bytea,
    p_merchant_no varchar,
    p_store_no varchar,
    p_key_id varchar,
    p_expected_version bigint,
    p_reason text,
    p_request_ip inet,
    p_user_agent varchar,
    p_request_id varchar
)
RETURNS TABLE (
    result_status text,
    result_replayed boolean,
    result_issuance_id uuid,
    result_merchant_no varchar,
    result_store_no varchar,
    result_key_id varchar,
    result_secret_fingerprint varchar,
    result_permissions text[],
    result_allowed_ips cidr[],
    result_api_key_status varchar,
    result_expires_at timestamptz,
    result_last_used_at timestamptz,
    result_revoked_at timestamptz,
    result_version bigint,
    result_created_at timestamptz,
    result_updated_at timestamptz
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, merchant, pg_temp
SET row_security = on
AS $function$
DECLARE
    v_result record;
BEGIN
    SELECT *
    INTO v_result
    FROM merchant.execute_admin_api_key_command(
        'api_key.revoke',
        p_user_id,
        p_session_id,
        p_grant_token_hash,
        p_client_binding_hash,
        p_raw_body_hash,
        p_idempotency_key_hash,
        p_merchant_no,
        p_store_no,
        NULL::uuid,
        NULL::uuid,
        NULL::uuid,
        NULL::uuid,
        p_key_id,
        NULL::bytea,
        NULL::bytea,
        NULL::integer,
        NULL::integer,
        NULL::bytea,
        NULL::varchar,
        NULL::text[],
        NULL::cidr[],
        NULL::timestamptz,
        p_expected_version,
        p_reason,
        p_request_ip,
        p_user_agent,
        p_request_id
    );

    RETURN QUERY SELECT
        v_result.result_status::text,
        COALESCE(v_result.result_replayed, false)::boolean,
        v_result.result_issuance_id::uuid,
        (v_result.result_payload->>'merchant_no')::varchar,
        (v_result.result_payload->>'store_no')::varchar,
        (v_result.result_payload->>'key_id')::varchar,
        (v_result.result_payload->>'secret_fingerprint')::varchar,
        CASE
            WHEN v_result.result_payload IS NULL THEN NULL::text[]
            ELSE ARRAY(
                SELECT permission.value
                FROM jsonb_array_elements_text(
                    v_result.result_payload->'permissions'
                ) AS permission(value)
            )::text[]
        END,
        CASE
            WHEN v_result.result_payload IS NULL THEN NULL::cidr[]
            ELSE ARRAY(
                SELECT allowed_ip.value::cidr
                FROM jsonb_array_elements_text(
                    v_result.result_payload->'allowed_ips'
                ) AS allowed_ip(value)
            )::cidr[]
        END,
        (v_result.result_payload->>'status')::varchar,
        (v_result.result_payload->>'expires_at')::timestamptz,
        (v_result.result_payload->>'last_used_at')::timestamptz,
        (v_result.result_payload->>'revoked_at')::timestamptz,
        (v_result.result_payload->>'version')::bigint,
        (v_result.result_payload->>'created_at')::timestamptz,
        (v_result.result_payload->>'updated_at')::timestamptz;
END
$function$;

REVOKE ALL PRIVILEGES ON FUNCTION
    merchant.create_admin_api_key(
        uuid, uuid, bytea, bytea, bytea, bytea,
        varchar, varchar, uuid, uuid, uuid, uuid,
        varchar, bytea, bytea, integer, integer,
        bytea, character, text[], cidr[],
        timestamptz, text, inet, varchar, varchar
    )
FROM PUBLIC, w2cpay_state_owner, w2cpay_api, w2cpay_auth,
     w2cpay_bootstrap, w2cpay_watcher, w2cpay_worker,
     w2cpay_readonly, w2cpay_backup
CASCADE;

REVOKE ALL PRIVILEGES ON FUNCTION
    merchant.revoke_admin_api_key(
        uuid, uuid, bytea, bytea, bytea, bytea,
        varchar, varchar, varchar, bigint,
        text, inet, varchar, varchar
    )
FROM PUBLIC, w2cpay_state_owner, w2cpay_api, w2cpay_auth,
     w2cpay_bootstrap, w2cpay_watcher, w2cpay_worker,
     w2cpay_readonly, w2cpay_backup
CASCADE;

GRANT EXECUTE ON FUNCTION
    merchant.create_admin_api_key(
        uuid, uuid, bytea, bytea, bytea, bytea,
        varchar, varchar, uuid, uuid, uuid, uuid,
        varchar, bytea, bytea, integer, integer,
        bytea, character, text[], cidr[],
        timestamptz, text, inet, varchar, varchar
    )
TO w2cpay_api;

GRANT EXECUTE ON FUNCTION
    merchant.revoke_admin_api_key(
        uuid, uuid, bytea, bytea, bytea, bytea,
        varchar, varchar, varchar, bigint,
        text, inet, varchar, varchar
    )
TO w2cpay_api;

RESET ROLE;
SET ROLE w2cpay_table_owner;

REVOKE ALL PRIVILEGES ON FUNCTION
    infra.build_admin_tenant_response_snapshot(varchar, uuid)
FROM PUBLIC, w2cpay_state_owner, w2cpay_api, w2cpay_auth,
     w2cpay_bootstrap, w2cpay_watcher, w2cpay_worker,
     w2cpay_readonly, w2cpay_backup
CASCADE;

CREATE OR REPLACE FUNCTION infra.capture_admin_command_response_snapshot()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, infra, audit, auth, merchant, pg_temp
SET row_security = on
AS $function$
DECLARE
    v_audit_count bigint;
    v_action_code varchar(96);
    v_grant_resource_type varchar(64);
    v_grant_resource_id uuid;
    v_api_key_store_id uuid;
    v_payload jsonb;
BEGIN
    IF OLD.state = 'COMPLETED' OR NEW.state <> 'COMPLETED' THEN
        RETURN NEW;
    END IF;

    v_payload := infra.build_admin_tenant_response_snapshot(
        NEW.resource_type,
        NEW.resource_id
    );
    IF v_payload IS NULL THEN
        RAISE EXCEPTION USING ERRCODE = '55000',
            MESSAGE = 'administrator response snapshot could not be built';
    END IF;

    SELECT
        grant_row.action_code,
        grant_row.resource_type,
        grant_row.resource_id
    INTO
        v_action_code,
        v_grant_resource_type,
        v_grant_resource_id
    FROM auth.admin_step_up_grants AS grant_row
    WHERE grant_row.id = NEW.admin_step_up_grant_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE = '55000',
            MESSAGE = 'completed administrator command lacks grant evidence';
    END IF;

    IF NEW.resource_type = 'API_KEY' THEN
        SELECT api_key.store_id
        INTO v_api_key_store_id
        FROM merchant.api_keys AS api_key
        WHERE api_key.id = NEW.resource_id;
        IF NOT FOUND
           OR (
               v_action_code = 'api_key.create'
               AND (
                   v_grant_resource_type IS DISTINCT FROM 'STORE'
                   OR v_grant_resource_id IS DISTINCT FROM
                      v_api_key_store_id
               )
           )
           OR (
               v_action_code = 'api_key.revoke'
               AND (
                   v_grant_resource_type IS DISTINCT FROM 'API_KEY'
                   OR v_grant_resource_id IS DISTINCT FROM NEW.resource_id
               )
           ) THEN
            RAISE EXCEPTION USING ERRCODE = '55000',
                MESSAGE =
                    'completed API Key command has mismatched grant evidence';
        END IF;
    END IF;

    SELECT count(*)
    INTO v_audit_count
    FROM audit.audit_logs AS audit_row
    WHERE audit_row.admin_step_up_grant_id =
          NEW.admin_step_up_grant_id
      AND audit_row.resource_id = NEW.resource_id
      AND audit_row.resource_type = NEW.resource_type
      AND audit_row.action = v_action_code
      AND (
          (
              v_action_code IN ('merchant.create', 'store.create')
              AND audit_row.new_data = (
                  v_payload - 'version' - 'created_at' - 'updated_at'
              )
              AND v_payload->>'status' = 'DISABLED'
              AND v_payload->>'version' = '1'
              AND (v_payload->>'created_at')::timestamptz =
                  audit_row.created_at
              AND (v_payload->>'updated_at')::timestamptz =
                  audit_row.created_at
          )
          OR (
              v_action_code IN (
                  'merchant.update_configuration',
                  'merchant.activate',
                  'store.update_configuration',
                  'store.activate'
              )
              AND audit_row.new_data = v_payload
          )
          OR (
              v_action_code = 'api_key.create'
              AND NEW.response_status = 201
              AND audit_row.old_data IS NULL
              AND audit_row.new_data = v_payload
              AND v_payload->>'status' = 'ACTIVE'
              AND v_payload->>'version' = '1'
          )
          OR (
              v_action_code = 'api_key.revoke'
              AND NEW.response_status = 200
              AND infra.is_valid_admin_tenant_response_snapshot(
                  'API_KEY',
                  audit_row.old_data
              )
              AND audit_row.old_data->>'status' = 'ACTIVE'
              AND audit_row.new_data = v_payload
              AND v_payload->>'status' = 'REVOKED'
              AND (
                  audit_row.old_data->>'version'
              )::bigint + 1 = (v_payload->>'version')::bigint
              AND (
                  audit_row.old_data
                  - 'status' - 'revoked_at' - 'version' - 'updated_at'
              ) = (
                  v_payload
                  - 'status' - 'revoked_at' - 'version' - 'updated_at'
              )
          )
      );

    IF v_audit_count <> 1 THEN
        RAISE EXCEPTION USING ERRCODE = '55000',
            MESSAGE =
                'completed administrator command lacks exact Audit evidence';
    END IF;

    INSERT INTO infra.admin_command_response_snapshots (
        receipt_id, resource_type, response_payload, created_at
    ) VALUES (
        NEW.id, NEW.resource_type, v_payload, NEW.completed_at
    );
    RETURN NEW;
END
$function$;

REVOKE ALL PRIVILEGES ON FUNCTION
    infra.capture_admin_command_response_snapshot()
FROM PUBLIC, w2cpay_state_owner, w2cpay_api, w2cpay_auth,
     w2cpay_bootstrap, w2cpay_watcher, w2cpay_worker,
     w2cpay_readonly, w2cpay_backup
CASCADE;

-- Normalize relation- and column-level API grants after adding new columns.
REVOKE INSERT, UPDATE, DELETE ON TABLE merchant.api_keys
FROM w2cpay_api;
REVOKE SELECT ON TABLE merchant.api_keys FROM w2cpay_api;

DO $normalize_v20_api_key_column_acls$
DECLARE
    v_columns text;
BEGIN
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
        'REVOKE SELECT (%1$s), INSERT (%1$s), UPDATE (%1$s) ' ||
        'ON TABLE merchant.api_keys FROM w2cpay_api',
        v_columns
    );
END
$normalize_v20_api_key_column_acls$;

GRANT SELECT (
    id, merchant_id, store_id, key_id, secret_fingerprint,
    permissions, allowed_ips, status, expires_at, last_used_at,
    revoked_at, version, created_at, updated_at
) ON TABLE merchant.api_keys TO w2cpay_api;

GRANT SELECT (
    id, issuance_id, merchant_id, store_id, key_id,
    secret_key_version, secret_fingerprint, permissions, allowed_ips,
    status, expires_at, last_used_at, revoked_at, version,
    created_at, updated_at
) ON TABLE merchant.api_keys TO w2cpay_state_owner;

GRANT INSERT (
    id, issuance_id, merchant_id, store_id, key_id,
    secret_envelope_version, secret_ciphertext, secret_nonce,
    secret_key_version, secret_hash, secret_fingerprint,
    permissions, allowed_ips, status, expires_at, last_used_at,
    revoked_at, version, created_at, updated_at
) ON TABLE merchant.api_keys TO w2cpay_state_owner;

GRANT UPDATE (status, revoked_at, version, updated_at)
ON TABLE merchant.api_keys TO w2cpay_state_owner;

GRANT SELECT (version, updated_at)
ON TABLE merchant.api_keys TO w2cpay_readonly;

GRANT EXECUTE ON FUNCTION
    infra.is_canonical_api_key_allowed_ips(cidr[])
TO w2cpay_state_owner;

GRANT EXECUTE ON FUNCTION
    infra.is_api_key_audit_text_safe(text)
TO w2cpay_state_owner;

GRANT CREATE ON SCHEMA merchant TO w2cpay_state_owner;

RESET ROLE;
SET ROLE w2cpay_state_owner;

DO $prepare_retained_api_key_kek_preflight$
BEGIN
    IF pg_catalog.to_regprocedure(
        'merchant.required_api_key_kek_versions()'
    ) IS NOT NULL THEN
        GRANT EXECUTE ON FUNCTION
            merchant.required_api_key_kek_versions()
        TO w2cpay_state_owner;
    END IF;
END
$prepare_retained_api_key_kek_preflight$;

-- Narrow startup preflight: callers can learn only which KEK versions must be
-- present. No ciphertext, nonce, hash, fingerprint or per-key mapping crosses
-- this boundary.
CREATE OR REPLACE FUNCTION merchant.required_api_key_kek_versions()
RETURNS integer[]
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, merchant, pg_temp
SET row_security = on
AS $function$
DECLARE
    v_versions integer[];
BEGIN
    IF NOT pg_catalog.pg_has_role(
        session_user,
        'w2cpay_api',
        'MEMBER'
    ) THEN
        RAISE EXCEPTION USING ERRCODE = '42501',
            MESSAGE = 'API runtime role required';
    END IF;

    SELECT COALESCE(
        array_agg(
            DISTINCT api_key.secret_key_version
            ORDER BY api_key.secret_key_version
        ),
        '{}'::integer[]
    )
    INTO v_versions
    FROM merchant.api_keys AS api_key;

    RETURN v_versions;
END
$function$;

REVOKE ALL PRIVILEGES ON FUNCTION
    merchant.required_api_key_kek_versions()
FROM PUBLIC, w2cpay_state_owner, w2cpay_api, w2cpay_auth,
     w2cpay_bootstrap, w2cpay_watcher, w2cpay_worker,
     w2cpay_readonly, w2cpay_backup
CASCADE;
GRANT EXECUTE ON FUNCTION
    merchant.required_api_key_kek_versions()
TO w2cpay_api;

CREATE OR REPLACE FUNCTION merchant.execute_admin_api_key_command(
    p_action_code varchar,
    p_user_id uuid,
    p_session_id uuid,
    p_grant_token_hash bytea,
    p_client_binding_hash bytea,
    p_raw_body_hash bytea,
    p_idempotency_key_hash bytea,
    p_merchant_no varchar,
    p_store_no varchar,
    p_expected_merchant_id uuid,
    p_expected_store_id uuid,
    p_api_key_id uuid,
    p_issuance_id uuid,
    p_key_id varchar,
    p_secret_ciphertext bytea,
    p_secret_nonce bytea,
    p_secret_envelope_version integer,
    p_secret_key_version integer,
    p_secret_hash bytea,
    p_secret_fingerprint varchar,
    p_permissions text[],
    p_allowed_ips cidr[],
    p_expires_at timestamptz,
    p_expected_version bigint,
    p_reason text,
    p_request_ip inet,
    p_user_agent varchar,
    p_request_id varchar
)
RETURNS TABLE (
    result_status text,
    result_replayed boolean,
    result_issuance_id uuid,
    result_payload jsonb
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path =
    pg_catalog, auth, merchant, infra, audit, public, pg_temp
SET row_security = on
AS $function$
DECLARE
    v_now timestamptz := statement_timestamp();
    v_zero constant bytea := decode(repeat('00', 32), 'hex');
    v_zero_uuid constant uuid :=
        '00000000-0000-0000-0000-000000000000'::uuid;
    v_resource_type varchar(64);
    v_permission_code varchar(96);
    v_route_template varchar(256);
    v_route_scope varchar(256);
    v_request_hash bytea;
    v_grant_resource_id uuid;
    v_merchant_id uuid;
    v_store_id uuid;
    v_merchant_status varchar(20);
    v_store_status varchar(20);
    v_target_api_key_id uuid;
    v_target_issuance_id uuid;
    v_receipt_seen boolean;
    v_receipt_hash bytea;
    v_receipt_resource uuid;
    v_receipt_state varchar(16);
    v_receipt_actor uuid;
    v_receipt_grant uuid;
    v_receipt_response smallint;
    v_consume_status text;
    v_challenge_id uuid;
    v_grant_id uuid;
    v_ignored_consumed_at timestamptz;
    v_key record;
    v_snapshot jsonb;
    v_old_payload jsonb;
    v_new_payload jsonb;
    v_outcome text;
BEGIN
    IF p_action_code NOT IN ('api_key.create', 'api_key.revoke')
       OR p_user_id IS NULL
       OR p_session_id IS NULL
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
       OR left(p_merchant_no, 2) <> 'm_'
       OR substring(p_merchant_no FROM 3) !~ '^[A-Za-z0-9_]+$'
       OR left(substring(p_merchant_no FROM 3), 1)
          !~ '^[A-Za-z0-9]$'
       OR right(p_merchant_no, 1) !~ '^[A-Za-z0-9]$'
       OR position('__' IN p_merchant_no) > 0
       OR p_store_no IS NULL
       OR char_length(p_store_no) NOT BETWEEN 3 AND 32
       OR left(p_store_no, 2) <> 's_'
       OR substring(p_store_no FROM 3) !~ '^[A-Za-z0-9_]+$'
       OR left(substring(p_store_no FROM 3), 1)
          !~ '^[A-Za-z0-9]$'
       OR right(p_store_no, 1) !~ '^[A-Za-z0-9]$'
       OR position('__' IN p_store_no) > 0
       OR p_key_id IS NULL
       OR p_key_id !~ '^w2c_pk_live_[a-z2-7]{32}$'
       OR p_reason IS NULL
       OR p_reason IS DISTINCT FROM btrim(p_reason)
       OR char_length(p_reason) NOT BETWEEN 1 AND 512
       OR p_reason ~ '[[:cntrl:]]'
       OR infra.is_api_key_audit_text_safe(p_reason)
          IS DISTINCT FROM true
       OR p_request_ip IS NULL
       OR family(p_request_ip) NOT IN (4, 6)
       OR (
           family(p_request_ip) = 4
           AND masklen(p_request_ip) <> 32
       )
       OR (
           family(p_request_ip) = 6
           AND masklen(p_request_ip) <> 128
       )
       OR p_user_agent IS NULL
       OR char_length(p_user_agent) > 512
       OR p_user_agent ~ '[[:cntrl:]]'
       OR infra.is_api_key_audit_text_safe(p_user_agent)
          IS DISTINCT FROM true
       OR p_request_id IS NULL
       OR p_request_id !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$'
    THEN
        RETURN QUERY SELECT
            'INVALID_INPUT'::text,
            false,
            NULL::uuid,
            NULL::jsonb;
        RETURN;
    END IF;

    IF p_action_code = 'api_key.create' THEN
        v_resource_type := 'STORE';
        v_permission_code := 'api_key.create';
        v_route_template :=
            '/api/admin/v1/merchants/{merchant_no}/stores/{store_no}/api-keys';

        IF p_expected_merchant_id IS NULL
           OR p_expected_merchant_id = v_zero_uuid
           OR p_expected_store_id IS NULL
           OR p_expected_store_id = v_zero_uuid
           OR p_api_key_id IS NULL
           OR p_api_key_id = v_zero_uuid
           OR p_api_key_id::text !~
              '^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'
           OR p_issuance_id IS NULL
           OR p_issuance_id = v_zero_uuid
           OR p_issuance_id::text !~
              '^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'
           OR p_issuance_id = p_api_key_id
           OR p_secret_ciphertext IS NULL
           OR octet_length(p_secret_ciphertext) <> 71
           OR p_secret_nonce IS NULL
           OR octet_length(p_secret_nonce) <> 12
           OR p_secret_nonce = decode(repeat('00', 12), 'hex')
           OR p_secret_key_version IS NULL
           OR p_secret_key_version < 1
           OR p_secret_envelope_version IS DISTINCT FROM 1
           OR p_secret_hash IS NULL
           OR octet_length(p_secret_hash) <> 32
           OR p_secret_hash = v_zero
           OR p_secret_fingerprint IS NULL
           OR p_secret_fingerprint !~ '^[0-9a-f]{16}$'
           OR p_secret_fingerprint IS DISTINCT FROM
              encode(substring(p_secret_hash FROM 1 FOR 8), 'hex')
           OR p_permissions IS DISTINCT FROM
              ARRAY['payment_intent.create']::text[]
           OR infra.is_canonical_api_key_allowed_ips(
                  p_allowed_ips
              ) IS DISTINCT FROM true
           OR (
               p_expires_at IS NOT NULL
               AND p_expires_at <= v_now
           )
           OR p_expected_version IS NOT NULL
        THEN
            RETURN QUERY SELECT
                'INVALID_INPUT'::text,
                false,
                NULL::uuid,
                NULL::jsonb;
            RETURN;
        END IF;
    ELSE
        v_resource_type := 'API_KEY';
        v_permission_code := 'api_key.revoke';
        v_route_template :=
            '/api/admin/v1/merchants/{merchant_no}/stores/{store_no}/api-keys/{key_id}/actions/revoke';

        IF p_expected_merchant_id IS NOT NULL
           OR p_expected_store_id IS NOT NULL
           OR p_api_key_id IS NOT NULL
           OR p_issuance_id IS NOT NULL
           OR p_secret_ciphertext IS NOT NULL
           OR p_secret_nonce IS NOT NULL
           OR p_secret_key_version IS NOT NULL
           OR p_secret_envelope_version IS NOT NULL
           OR p_secret_hash IS NOT NULL
           OR p_secret_fingerprint IS NOT NULL
           OR p_permissions IS NOT NULL
           OR p_allowed_ips IS NOT NULL
           OR p_expires_at IS NOT NULL
           OR p_expected_version IS NULL
           OR p_expected_version < 1
        THEN
            RETURN QUERY SELECT
                'INVALID_INPUT'::text,
                false,
                NULL::uuid,
                NULL::jsonb;
            RETURN;
        END IF;
    END IF;

    -- Registry first: action disablement cannot commit ahead of this command.
    PERFORM action.action_code
    FROM auth.admin_step_up_actions AS action
    WHERE action.action_code = p_action_code
      AND action.resource_type = v_resource_type
      AND action.permission_code = v_permission_code
      AND action.scope_policy = 'PLATFORM_OR_RESOURCE_MERCHANT'
      AND action.http_method = 'POST'
      AND action.route_template = v_route_template
      AND action.collection_resource_id IS NULL
      AND action.status = 'ACTIVE'
    FOR SHARE;
    IF NOT FOUND THEN
        RETURN QUERY SELECT
            'REJECTED'::text, false, NULL::uuid, NULL::jsonb;
        RETURN;
    END IF;

    -- Identifier resolution is deliberately non-distinguishing and unlocked;
    -- authoritative parent/key locks happen only after proof consumption.
    SELECT merchant_row.id, store_row.id
    INTO v_merchant_id, v_store_id
    FROM merchant.merchants AS merchant_row
    JOIN merchant.stores AS store_row
      ON store_row.merchant_id = merchant_row.id
    WHERE merchant_row.merchant_no = p_merchant_no
      AND store_row.store_no = p_store_no;
    IF NOT FOUND THEN
        RETURN QUERY SELECT
            'REJECTED'::text, false, NULL::uuid, NULL::jsonb;
        RETURN;
    END IF;

    IF p_action_code = 'api_key.create' THEN
        v_grant_resource_id := v_store_id;
        v_route_scope :=
            '/api/admin/v1/merchants/' || p_merchant_no
            || '/stores/' || p_store_no || '/api-keys';
    ELSE
        SELECT api_key.id, api_key.issuance_id
        INTO v_target_api_key_id, v_target_issuance_id
        FROM merchant.api_keys AS api_key
        WHERE api_key.merchant_id = v_merchant_id
          AND api_key.store_id = v_store_id
          AND api_key.key_id = p_key_id;
        IF NOT FOUND THEN
            RETURN QUERY SELECT
                'REJECTED'::text, false, NULL::uuid, NULL::jsonb;
            RETURN;
        END IF;
        v_grant_resource_id := v_target_api_key_id;
        v_route_scope :=
            '/api/admin/v1/merchants/' || p_merchant_no
            || '/stores/' || p_store_no || '/api-keys/'
            || p_key_id || '/actions/revoke';
    END IF;

    v_request_hash := auth.build_admin_step_up_request_hash(
        p_action_code,
        v_resource_type,
        v_grant_resource_id,
        p_raw_body_hash
    );
    IF v_request_hash IS NULL THEN
        RETURN QUERY SELECT
            'REJECTED'::text, false, NULL::uuid, NULL::jsonb;
        RETURN;
    END IF;

    PERFORM pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtextextended(
            'W2CPAY_ADMIN_COMMAND_V1|MERCHANT|'
            || v_merchant_id::text || '|' || v_route_scope || '|'
            || encode(p_idempotency_key_hash, 'hex'),
            0
        )
    );

    SELECT
        receipt.request_fingerprint,
        receipt.resource_id,
        receipt.state,
        receipt.actor_user_id,
        receipt.admin_step_up_grant_id,
        receipt.response_status
    INTO
        v_receipt_hash,
        v_receipt_resource,
        v_receipt_state,
        v_receipt_actor,
        v_receipt_grant,
        v_receipt_response
    FROM infra.admin_command_idempotency AS receipt
    WHERE receipt.scope_type = 'MERCHANT'
      AND receipt.scope_id = v_merchant_id
      AND receipt.route_scope = v_route_scope
      AND receipt.idempotency_key_hash = p_idempotency_key_hash
    FOR SHARE;
    v_receipt_seen := FOUND;

    IF v_receipt_seen THEN
        IF NOT auth.authorize_admin_tenant_command(
            p_user_id,
            p_session_id,
            v_permission_code,
            v_merchant_id,
            false
        ) THEN
            RETURN QUERY SELECT
                'REJECTED'::text, false, NULL::uuid, NULL::jsonb;
            RETURN;
        END IF;
        IF v_receipt_actor IS DISTINCT FROM p_user_id THEN
            RETURN QUERY SELECT
                'REJECTED'::text, false, NULL::uuid, NULL::jsonb;
            RETURN;
        ELSIF v_receipt_hash IS DISTINCT FROM p_raw_body_hash THEN
            RETURN QUERY SELECT
                'IDEMPOTENCY_CONFLICT'::text,
                false,
                NULL::uuid,
                NULL::jsonb;
            RETURN;
        END IF;
        IF v_receipt_state IS DISTINCT FROM 'COMPLETED'
           OR (
               p_action_code = 'api_key.create'
               AND v_receipt_response IS DISTINCT FROM 201
           )
           OR (
               p_action_code = 'api_key.revoke'
               AND v_receipt_response IS DISTINCT FROM 200
           )
        THEN
            RETURN QUERY SELECT
                'REJECTED'::text, false, NULL::uuid, NULL::jsonb;
            RETURN;
        END IF;
        IF NOT auth.validate_admin_tenant_replay_grant(
            v_receipt_grant,
            p_grant_token_hash,
            p_client_binding_hash,
            p_user_id,
            p_session_id,
            p_action_code,
            v_resource_type,
            v_grant_resource_id,
            v_request_hash,
            p_request_ip
        ) THEN
            RETURN QUERY SELECT
                'REJECTED'::text, false, NULL::uuid, NULL::jsonb;
            RETURN;
        END IF;

        SELECT api_key.issuance_id, snapshot.response_payload
        INTO v_target_issuance_id, v_snapshot
        FROM merchant.api_keys AS api_key
        JOIN infra.admin_command_response_snapshots AS snapshot
          ON snapshot.receipt_id = (
              SELECT receipt.id
              FROM infra.admin_command_idempotency AS receipt
              WHERE receipt.scope_type = 'MERCHANT'
                AND receipt.scope_id = v_merchant_id
                AND receipt.route_scope = v_route_scope
                AND receipt.idempotency_key_hash =
                    p_idempotency_key_hash
          )
        WHERE api_key.id = v_receipt_resource
          AND api_key.merchant_id = v_merchant_id
          AND api_key.store_id = v_store_id
          AND snapshot.resource_type = 'API_KEY';
        IF NOT FOUND THEN
            RETURN QUERY SELECT
                'REJECTED'::text, false, NULL::uuid, NULL::jsonb;
            RETURN;
        END IF;

        RETURN QUERY SELECT
            'REPLAYED'::text,
            true,
            v_target_issuance_id,
            v_snapshot;
        RETURN;
    END IF;

    BEGIN
        SELECT
            consumed.result_status,
            consumed.result_challenge_id,
            consumed.result_grant_id,
            consumed.result_consumed_at
        INTO
            v_consume_status,
            v_challenge_id,
            v_grant_id,
            v_ignored_consumed_at
        FROM auth.consume_admin_step_up_grant(
            p_grant_token_hash,
            p_client_binding_hash,
            p_user_id,
            p_session_id,
            p_action_code,
            v_resource_type,
            v_grant_resource_id,
            v_request_hash,
            p_request_ip
        ) AS consumed;
        IF v_consume_status IS DISTINCT FROM 'AUTHORIZED' THEN
            RAISE EXCEPTION USING ERRCODE = '42501',
                MESSAGE = 'administrator authorization rejected';
        END IF;

        IF NOT auth.authorize_admin_tenant_command(
            p_user_id,
            p_session_id,
            v_permission_code,
            v_merchant_id,
            false
        ) THEN
            RAISE EXCEPTION USING ERRCODE = '42501',
                MESSAGE = 'administrator authorization rejected';
        END IF;

        INSERT INTO infra.admin_command_idempotency (
            scope_type,
            scope_id,
            route_scope,
            idempotency_key_hash,
            request_fingerprint,
            actor_user_id,
            admin_step_up_grant_id,
            resource_type,
            state,
            expires_at
        ) VALUES (
            'MERCHANT',
            v_merchant_id,
            v_route_scope,
            p_idempotency_key_hash,
            p_raw_body_hash,
            p_user_id,
            v_grant_id,
            'API_KEY',
            'PROCESSING',
            v_now + interval '30 days'
        );

        -- Authoritative lock order: Merchant -> Store -> API Key.
        SELECT merchant_row.status
        INTO v_merchant_status
        FROM merchant.merchants AS merchant_row
        WHERE merchant_row.id = v_merchant_id
          AND merchant_row.merchant_no = p_merchant_no
        FOR SHARE;
        IF NOT FOUND THEN
            RAISE EXCEPTION USING ERRCODE = '42501',
                MESSAGE = 'administrator authorization rejected';
        END IF;

        SELECT store_row.status
        INTO v_store_status
        FROM merchant.stores AS store_row
        WHERE store_row.id = v_store_id
          AND store_row.merchant_id = v_merchant_id
          AND store_row.store_no = p_store_no
        FOR SHARE;
        IF NOT FOUND THEN
            RAISE EXCEPTION USING ERRCODE = '42501',
                MESSAGE = 'administrator authorization rejected';
        END IF;

        IF p_action_code = 'api_key.create' THEN
            IF v_merchant_id IS DISTINCT FROM p_expected_merchant_id
               OR v_store_id IS DISTINCT FROM p_expected_store_id
            THEN
                RAISE EXCEPTION USING ERRCODE = '42501',
                    MESSAGE =
                        'administrator API Key parent context rejected';
            END IF;
            IF v_merchant_status IS DISTINCT FROM 'ACTIVE'
               OR v_store_status IS DISTINCT FROM 'ACTIVE'
            THEN
                RAISE EXCEPTION USING ERRCODE = 'W2R01',
                    MESSAGE =
                        'API Key parent Merchant and Store must be active';
            END IF;

            INSERT INTO merchant.api_keys (
                id,
                issuance_id,
                merchant_id,
                store_id,
                key_id,
                secret_envelope_version,
                secret_ciphertext,
                secret_nonce,
                secret_key_version,
                secret_hash,
                secret_fingerprint,
                permissions,
                allowed_ips,
                status,
                expires_at,
                last_used_at,
                revoked_at,
                version,
                created_at,
                updated_at
            ) VALUES (
                p_api_key_id,
                p_issuance_id,
                v_merchant_id,
                v_store_id,
                p_key_id,
                p_secret_envelope_version,
                p_secret_ciphertext,
                p_secret_nonce,
                p_secret_key_version,
                p_secret_hash,
                p_secret_fingerprint,
                p_permissions,
                p_allowed_ips,
                'ACTIVE',
                p_expires_at,
                NULL,
                NULL,
                1,
                v_now,
                v_now
            );

            v_target_api_key_id := p_api_key_id;
            v_target_issuance_id := p_issuance_id;
            v_new_payload := jsonb_build_object(
                'merchant_no', p_merchant_no,
                'store_no', p_store_no,
                'key_id', p_key_id,
                'secret_fingerprint', p_secret_fingerprint,
                'permissions', p_permissions,
                'allowed_ips', p_allowed_ips,
                'status', 'ACTIVE',
                'expires_at', p_expires_at,
                'last_used_at', NULL,
                'revoked_at', NULL,
                'version', 1,
                'created_at', v_now,
                'updated_at', v_now
            );

            INSERT INTO audit.audit_logs (
                user_id,
                merchant_id,
                store_id,
                action,
                resource_type,
                resource_id,
                old_data,
                new_data,
                reason,
                mfa_step_up_id,
                admin_step_up_grant_id,
                ip_address,
                user_agent,
                request_id,
                created_at
            ) VALUES (
                p_user_id,
                v_merchant_id,
                v_store_id,
                p_action_code,
                'API_KEY',
                v_target_api_key_id,
                NULL,
                v_new_payload,
                p_reason,
                v_challenge_id,
                v_grant_id,
                p_request_ip,
                p_user_agent,
                p_request_id,
                v_now
            );

            UPDATE infra.admin_command_idempotency AS receipt
            SET state = 'COMPLETED',
                resource_id = v_target_api_key_id,
                response_status = 201,
                completed_at = v_now
            WHERE receipt.scope_type = 'MERCHANT'
              AND receipt.scope_id = v_merchant_id
              AND receipt.route_scope = v_route_scope
              AND receipt.idempotency_key_hash =
                  p_idempotency_key_hash
              AND receipt.state = 'PROCESSING';
            IF NOT FOUND THEN
                RAISE EXCEPTION USING ERRCODE = '55000',
                    MESSAGE =
                        'administrator API Key receipt disappeared';
            END IF;
            v_outcome := 'CREATED';
        ELSE
            SELECT
                api_key.id,
                api_key.issuance_id,
                api_key.key_id,
                api_key.secret_fingerprint,
                api_key.permissions,
                api_key.allowed_ips,
                api_key.status,
                api_key.expires_at,
                api_key.last_used_at,
                api_key.revoked_at,
                api_key.version,
                api_key.created_at,
                api_key.updated_at
            INTO v_key
            FROM merchant.api_keys AS api_key
            WHERE api_key.id = v_target_api_key_id
              AND api_key.merchant_id = v_merchant_id
              AND api_key.store_id = v_store_id
              AND api_key.key_id = p_key_id
            FOR UPDATE;
            IF NOT FOUND THEN
                RAISE EXCEPTION USING ERRCODE = '42501',
                    MESSAGE = 'administrator authorization rejected';
            END IF;
            IF v_key.status IS DISTINCT FROM 'ACTIVE' THEN
                RAISE EXCEPTION USING ERRCODE = 'W2S01',
                    MESSAGE = 'API Key is not active';
            END IF;
            IF v_key.version IS DISTINCT FROM p_expected_version THEN
                RAISE EXCEPTION USING ERRCODE = 'W2V01',
                    MESSAGE = 'API Key version conflict';
            END IF;

            v_old_payload := jsonb_build_object(
                'merchant_no', p_merchant_no,
                'store_no', p_store_no,
                'key_id', v_key.key_id,
                'secret_fingerprint', v_key.secret_fingerprint,
                'permissions', v_key.permissions,
                'allowed_ips', v_key.allowed_ips,
                'status', v_key.status,
                'expires_at', v_key.expires_at,
                'last_used_at', v_key.last_used_at,
                'revoked_at', v_key.revoked_at,
                'version', v_key.version,
                'created_at', v_key.created_at,
                'updated_at', v_key.updated_at
            );

            UPDATE merchant.api_keys AS api_key
            SET status = 'REVOKED',
                revoked_at = v_now,
                version = api_key.version + 1,
                updated_at = v_now
            WHERE api_key.id = v_target_api_key_id
              AND api_key.merchant_id = v_merchant_id
              AND api_key.store_id = v_store_id
              AND api_key.status = 'ACTIVE'
              AND api_key.version = p_expected_version;
            IF NOT FOUND THEN
                RAISE EXCEPTION USING ERRCODE = '55000',
                    MESSAGE = 'locked API Key revoke was lost';
            END IF;

            v_new_payload := v_old_payload || jsonb_build_object(
                'status', 'REVOKED',
                'revoked_at', v_now,
                'version', p_expected_version + 1,
                'updated_at', v_now
            );

            INSERT INTO audit.audit_logs (
                user_id,
                merchant_id,
                store_id,
                action,
                resource_type,
                resource_id,
                old_data,
                new_data,
                reason,
                mfa_step_up_id,
                admin_step_up_grant_id,
                ip_address,
                user_agent,
                request_id,
                created_at
            ) VALUES (
                p_user_id,
                v_merchant_id,
                v_store_id,
                p_action_code,
                'API_KEY',
                v_target_api_key_id,
                v_old_payload,
                v_new_payload,
                p_reason,
                v_challenge_id,
                v_grant_id,
                p_request_ip,
                p_user_agent,
                p_request_id,
                v_now
            );

            UPDATE infra.admin_command_idempotency AS receipt
            SET state = 'COMPLETED',
                resource_id = v_target_api_key_id,
                response_status = 200,
                completed_at = v_now
            WHERE receipt.scope_type = 'MERCHANT'
              AND receipt.scope_id = v_merchant_id
              AND receipt.route_scope = v_route_scope
              AND receipt.idempotency_key_hash =
                  p_idempotency_key_hash
              AND receipt.state = 'PROCESSING';
            IF NOT FOUND THEN
                RAISE EXCEPTION USING ERRCODE = '55000',
                    MESSAGE =
                        'administrator API Key receipt disappeared';
            END IF;
            v_target_issuance_id := v_key.issuance_id;
            v_outcome := 'REVOKED';
        END IF;

        SELECT snapshot.response_payload
        INTO v_snapshot
        FROM infra.admin_command_idempotency AS receipt
        JOIN infra.admin_command_response_snapshots AS snapshot
          ON snapshot.receipt_id = receipt.id
        WHERE receipt.scope_type = 'MERCHANT'
          AND receipt.scope_id = v_merchant_id
          AND receipt.route_scope = v_route_scope
          AND receipt.idempotency_key_hash = p_idempotency_key_hash
          AND receipt.state = 'COMPLETED'
          AND receipt.resource_type = 'API_KEY'
          AND receipt.resource_id = v_target_api_key_id
          AND snapshot.resource_type = 'API_KEY';
        IF NOT FOUND OR v_snapshot IS DISTINCT FROM v_new_payload THEN
            RAISE EXCEPTION USING ERRCODE = '55000',
                MESSAGE =
                    'administrator API Key response evidence mismatch';
        END IF;
    EXCEPTION
        WHEN insufficient_privilege THEN
            v_outcome := 'REJECTED';
        WHEN SQLSTATE 'W2R01' THEN
            v_outcome := 'PARENT_INACTIVE';
        WHEN SQLSTATE 'W2V01' THEN
            v_outcome := 'VERSION_CONFLICT';
        WHEN SQLSTATE 'W2S01' THEN
            v_outcome := 'INVALID_STATE';
        WHEN invalid_parameter_value THEN
            v_outcome := 'INVALID_INPUT';
        WHEN unique_violation THEN
            v_outcome := 'KEY_MATERIAL_CONFLICT';
    END;

    IF v_outcome IN ('CREATED', 'REVOKED') THEN
        RETURN QUERY SELECT
            v_outcome,
            false,
            v_target_issuance_id,
            v_snapshot;
    ELSE
        RETURN QUERY SELECT
            v_outcome,
            false,
            NULL::uuid,
            NULL::jsonb;
    END IF;
END
$function$;

REVOKE ALL PRIVILEGES ON FUNCTION
    merchant.execute_admin_api_key_command(
        varchar, uuid, uuid, bytea, bytea, bytea, bytea,
        varchar, varchar, uuid, uuid, uuid, uuid, varchar,
        bytea, bytea, integer, integer, bytea, varchar,
        text[], cidr[], timestamptz, bigint,
        text, inet, varchar, varchar
    )
FROM PUBLIC, w2cpay_api, w2cpay_auth, w2cpay_bootstrap,
     w2cpay_watcher, w2cpay_worker, w2cpay_readonly, w2cpay_backup
CASCADE;
GRANT EXECUTE ON FUNCTION
    merchant.execute_admin_api_key_command(
        varchar, uuid, uuid, bytea, bytea, bytea, bytea,
        varchar, varchar, uuid, uuid, uuid, uuid, varchar,
        bytea, bytea, integer, integer, bytea, varchar,
        text[], cidr[], timestamptz, bigint,
        text, inet, varchar, varchar
    )
TO w2cpay_state_owner;

RESET ROLE;
SET ROLE w2cpay_table_owner;

REVOKE CREATE ON SCHEMA merchant FROM w2cpay_state_owner;

-- Reassert that the API role has neither direct mutation nor secret-material
-- reads. Public wrappers are its only API Key write capability.
REVOKE INSERT, UPDATE, DELETE ON TABLE merchant.api_keys
FROM w2cpay_api;
REVOKE SELECT (
    issuance_id,
    secret_envelope_version,
    secret_ciphertext,
    secret_nonce,
    secret_key_version,
    secret_hash
) ON TABLE merchant.api_keys FROM w2cpay_api;

RESET ROLE;

COMMIT;
