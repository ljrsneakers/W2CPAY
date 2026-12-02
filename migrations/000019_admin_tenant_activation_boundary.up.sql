-- Versioned administrator Tenant configuration and controlled activation.
--
-- Admin ACTIVE is an administrative lifecycle state. It is never sufficient
-- evidence that a Store can accept a payment; payment admission must recheck
-- API credentials, rates, wallet assignment and live wallet eligibility.

BEGIN;

SET ROLE w2cpay_table_owner;

ALTER TABLE merchant.merchants
    ADD COLUMN IF NOT EXISTS version bigint NOT NULL DEFAULT 1;
ALTER TABLE merchant.stores
    ADD COLUMN IF NOT EXISTS version bigint NOT NULL DEFAULT 1;

ALTER TABLE merchant.merchants
    ALTER COLUMN status SET DEFAULT 'DISABLED';
ALTER TABLE merchant.stores
    ALTER COLUMN status SET DEFAULT 'DISABLED';

COMMENT ON COLUMN merchant.merchants.status IS
    'Administrative lifecycle only; ACTIVE is not payment readiness';
COMMENT ON COLUMN merchant.stores.status IS
    'Administrative lifecycle only; payment admission must recheck credentials, rates and live wallet eligibility';

DO $tenant_version_constraints$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_catalog.pg_constraint AS constraint_row
        WHERE constraint_row.conrelid = 'merchant.merchants'::regclass
          AND constraint_row.conname = 'ck_merchants_version'
    ) THEN
        ALTER TABLE merchant.merchants
            ADD CONSTRAINT ck_merchants_version CHECK (version >= 1);
    END IF;
    IF NOT EXISTS (
        SELECT 1
        FROM pg_catalog.pg_constraint AS constraint_row
        WHERE constraint_row.conrelid = 'merchant.stores'::regclass
          AND constraint_row.conname = 'ck_stores_version'
    ) THEN
        ALTER TABLE merchant.stores
            ADD CONSTRAINT ck_stores_version CHECK (version >= 1);
    END IF;
END
$tenant_version_constraints$;

DO $validate_tenant_versions$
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
    ) <> 2
       OR (
           SELECT count(*)
           FROM pg_catalog.pg_attrdef AS default_row
           JOIN pg_catalog.pg_attribute AS attribute
             ON attribute.attrelid = default_row.adrelid
            AND attribute.attnum = default_row.adnum
           WHERE default_row.adrelid IN (
                     'merchant.merchants'::regclass,
                     'merchant.stores'::regclass
                 )
             AND attribute.attname = 'version'
             AND pg_catalog.pg_get_expr(
                     default_row.adbin,
                     default_row.adrelid
                 ) = '1'
       ) <> 2
       OR (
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
       ) <> 2
       OR (
           SELECT count(*)
           FROM pg_catalog.pg_constraint AS constraint_row
           WHERE (
                   (
                       constraint_row.conrelid =
                           'merchant.merchants'::regclass
                       AND constraint_row.conname =
                           'ck_merchants_version'
                   )
                   OR (
                       constraint_row.conrelid =
                           'merchant.stores'::regclass
                       AND constraint_row.conname =
                           'ck_stores_version'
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
        RAISE EXCEPTION USING ERRCODE = '55000',
            MESSAGE = 'Tenant version/default shape is unsafe';
    END IF;
END
$validate_tenant_versions$;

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
           ELSE false
       END
$function$;

REVOKE ALL PRIVILEGES ON FUNCTION
    infra.is_valid_admin_tenant_response_snapshot(varchar, jsonb)
FROM PUBLIC, w2cpay_state_owner, w2cpay_api, w2cpay_auth,
     w2cpay_bootstrap, w2cpay_watcher, w2cpay_worker,
     w2cpay_readonly, w2cpay_backup
CASCADE;

CREATE TABLE IF NOT EXISTS infra.admin_command_response_snapshots (
    receipt_id uuid PRIMARY KEY
        REFERENCES infra.admin_command_idempotency(id) ON DELETE RESTRICT,
    resource_type varchar(32) NOT NULL,
    response_payload jsonb NOT NULL,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CONSTRAINT ck_admin_command_response_snapshots_resource CHECK (
        resource_type IN ('MERCHANT', 'STORE')
    ),
    CONSTRAINT ck_admin_command_response_snapshots_payload CHECK (
        infra.is_valid_admin_tenant_response_snapshot(
            resource_type,
            response_payload
        )
    )
);

DO $validate_admin_response_snapshot_shape$
DECLARE
    v_owner name;
BEGIN
    SELECT owner.rolname
    INTO v_owner
    FROM pg_catalog.pg_class AS relation
    JOIN pg_catalog.pg_roles AS owner ON owner.oid = relation.relowner
    WHERE relation.oid =
          'infra.admin_command_response_snapshots'::regclass
      AND relation.relkind = 'r';

    IF v_owner IS DISTINCT FROM 'w2cpay_table_owner'
       OR (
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
        RAISE EXCEPTION USING ERRCODE = '55000',
            MESSAGE = 'administrator response snapshot shape is unsafe';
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
        RAISE EXCEPTION USING ERRCODE = '55000',
            MESSAGE =
                'administrator response snapshot constraints are unsafe';
    END IF;
END
$validate_admin_response_snapshot_shape$;

COMMENT ON TABLE infra.admin_command_response_snapshots IS
    'Immutable, secret-free response evidence for completed administrator commands';

CREATE OR REPLACE FUNCTION infra.build_admin_tenant_response_snapshot(
    p_resource_type varchar,
    p_resource_id uuid
)
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, merchant, pricing, pg_temp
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

REVOKE ALL PRIVILEGES ON FUNCTION
    infra.build_admin_tenant_response_snapshot(varchar, uuid)
FROM PUBLIC, w2cpay_state_owner, w2cpay_api, w2cpay_auth,
     w2cpay_bootstrap, w2cpay_watcher, w2cpay_worker,
     w2cpay_readonly, w2cpay_backup
CASCADE;

CREATE OR REPLACE FUNCTION infra.reject_admin_response_snapshot_mutation()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
SET row_security = on
AS $function$
BEGIN
    RAISE EXCEPTION USING ERRCODE = '55000',
        MESSAGE = 'administrator response snapshots are immutable';
END
$function$;

REVOKE ALL PRIVILEGES ON FUNCTION
    infra.reject_admin_response_snapshot_mutation()
FROM PUBLIC, w2cpay_state_owner, w2cpay_api, w2cpay_auth,
     w2cpay_bootstrap, w2cpay_watcher, w2cpay_worker,
     w2cpay_readonly, w2cpay_backup
CASCADE;

DROP TRIGGER IF EXISTS trg_admin_response_snapshots_immutable
    ON infra.admin_command_response_snapshots;
CREATE TRIGGER trg_admin_response_snapshots_immutable
BEFORE UPDATE OR DELETE ON infra.admin_command_response_snapshots
FOR EACH ROW
EXECUTE FUNCTION infra.reject_admin_response_snapshot_mutation();

-- v18 had no Merchant/Store mutation path. Therefore the current resource row
-- is still the exact create response for every existing completed receipt.
CREATE TEMPORARY TABLE admin_response_snapshot_backfill_candidates
ON COMMIT DROP
AS
SELECT receipt.id
FROM infra.admin_command_idempotency AS receipt
LEFT JOIN infra.admin_command_response_snapshots AS snapshot
  ON snapshot.receipt_id = receipt.id
WHERE receipt.state = 'COMPLETED'
  AND snapshot.receipt_id IS NULL;

DO $preflight_admin_response_snapshot_backfill$
BEGIN
    IF EXISTS (
        SELECT 1
        FROM infra.admin_command_idempotency AS receipt
        JOIN admin_response_snapshot_backfill_candidates AS candidate
          ON candidate.id = receipt.id
        JOIN auth.admin_step_up_grants AS grant_row
          ON grant_row.id = receipt.admin_step_up_grant_id
        WHERE receipt.state = 'COMPLETED'
          AND (
              receipt.response_status IS DISTINCT FROM 201
              OR (
                  receipt.resource_type = 'MERCHANT'
                  AND (
                      grant_row.action_code IS DISTINCT FROM
                          'merchant.create'
                      OR grant_row.resource_type IS DISTINCT FROM
                          'MERCHANT_COLLECTION'
                  )
              )
              OR (
                  receipt.resource_type = 'STORE'
                  AND (
                      grant_row.action_code IS DISTINCT FROM 'store.create'
                      OR grant_row.resource_type IS DISTINCT FROM 'MERCHANT'
                  )
              )
              OR (
                  SELECT count(*)
                  FROM audit.audit_logs AS audit_row
                  WHERE audit_row.admin_step_up_grant_id =
                        receipt.admin_step_up_grant_id
                    AND audit_row.resource_id = receipt.resource_id
                    AND audit_row.resource_type = receipt.resource_type
                    AND audit_row.action = grant_row.action_code
                    AND audit_row.new_data = (
                        infra.build_admin_tenant_response_snapshot(
                            receipt.resource_type,
                            receipt.resource_id
                        )
                        - 'version' - 'created_at' - 'updated_at'
                    )
              ) <> 1
              OR (
                  infra.build_admin_tenant_response_snapshot(
                      receipt.resource_type,
                      receipt.resource_id
                  )->>'status'
              ) IS DISTINCT FROM 'DISABLED'
              OR (
                  infra.build_admin_tenant_response_snapshot(
                      receipt.resource_type,
                      receipt.resource_id
                  )->>'version'
              ) IS DISTINCT FROM '1'
          )
    ) THEN
        RAISE EXCEPTION USING ERRCODE = '55000',
            MESSAGE = 'completed create receipt is unsafe to snapshot';
    END IF;
END
$preflight_admin_response_snapshot_backfill$;

INSERT INTO infra.admin_command_response_snapshots (
    receipt_id, resource_type, response_payload, created_at
)
SELECT
    receipt.id,
    receipt.resource_type,
    infra.build_admin_tenant_response_snapshot(
        receipt.resource_type,
        receipt.resource_id
    ),
    receipt.completed_at
FROM infra.admin_command_idempotency AS receipt
JOIN admin_response_snapshot_backfill_candidates AS candidate
  ON candidate.id = receipt.id
WHERE receipt.state = 'COMPLETED';

DO $validate_admin_response_snapshot_backfill$
BEGIN
    IF EXISTS (
        SELECT 1
        FROM infra.admin_command_idempotency AS receipt
        JOIN admin_response_snapshot_backfill_candidates AS candidate
          ON candidate.id = receipt.id
        LEFT JOIN infra.admin_command_response_snapshots AS snapshot
          ON snapshot.receipt_id = receipt.id
        WHERE receipt.state = 'COMPLETED'
          AND (
              snapshot.receipt_id IS NULL
              OR snapshot.resource_type IS DISTINCT FROM
                 receipt.resource_type
              OR snapshot.response_payload IS DISTINCT FROM
                 infra.build_admin_tenant_response_snapshot(
                     receipt.resource_type,
                     receipt.resource_id
                 )
          )
    ) OR EXISTS (
        SELECT 1
        FROM infra.admin_command_idempotency AS receipt
        LEFT JOIN infra.admin_command_response_snapshots AS snapshot
          ON snapshot.receipt_id = receipt.id
        WHERE receipt.state = 'COMPLETED'
          AND snapshot.receipt_id IS NULL
    ) THEN
        RAISE EXCEPTION USING ERRCODE = '55000',
            MESSAGE = 'administrator response snapshot backfill is incomplete';
    END IF;
END
$validate_admin_response_snapshot_backfill$;

CREATE OR REPLACE FUNCTION infra.capture_admin_command_response_snapshot()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, infra, audit, auth, pg_temp
SET row_security = on
AS $function$
DECLARE
    v_audit_count bigint;
    v_action_code varchar(96);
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

    SELECT grant_row.action_code
    INTO v_action_code
    FROM auth.admin_step_up_grants AS grant_row
    WHERE grant_row.id = NEW.admin_step_up_grant_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE = '55000',
            MESSAGE = 'completed administrator command lacks grant evidence';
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
      );

    IF v_audit_count <> 1 THEN
        RAISE EXCEPTION USING ERRCODE = '55000',
            MESSAGE = 'completed administrator command lacks exact Audit evidence';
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

DROP TRIGGER IF EXISTS trg_admin_command_response_snapshot
    ON infra.admin_command_idempotency;
CREATE TRIGGER trg_admin_command_response_snapshot
AFTER UPDATE OF state, resource_id, response_status, completed_at
ON infra.admin_command_idempotency
FOR EACH ROW
WHEN (OLD.state IS DISTINCT FROM NEW.state)
EXECUTE FUNCTION infra.capture_admin_command_response_snapshot();

INSERT INTO auth.admin_step_up_actions (
    action_code, resource_type, permission_code, scope_policy,
    http_method, route_template, collection_resource_id, status
)
VALUES
    (
        'merchant.update_configuration', 'MERCHANT', 'merchant.write',
        'PLATFORM_OR_RESOURCE_MERCHANT', 'PUT',
        '/api/admin/v1/merchants/{merchant_no}', NULL, 'ACTIVE'
    ),
    (
        'merchant.activate', 'MERCHANT', 'merchant.write',
        'PLATFORM_ONLY', 'POST',
        '/api/admin/v1/merchants/{merchant_no}/actions/activate',
        NULL, 'ACTIVE'
    ),
    (
        'store.update_configuration', 'STORE', 'store.write',
        'PLATFORM_OR_RESOURCE_MERCHANT', 'PUT',
        '/api/admin/v1/merchants/{merchant_no}/stores/{store_no}',
        NULL, 'ACTIVE'
    ),
    (
        'store.activate', 'STORE', 'store.write',
        'PLATFORM_OR_RESOURCE_MERCHANT', 'POST',
        '/api/admin/v1/merchants/{merchant_no}/stores/{store_no}/actions/activate',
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
            action_code IN ('store.update_configuration', 'store.activate')
            AND resource_type = 'STORE'
        )
    );

REVOKE ALL PRIVILEGES ON TABLE
    infra.admin_command_response_snapshots
FROM PUBLIC, w2cpay_state_owner, w2cpay_api, w2cpay_auth,
     w2cpay_bootstrap, w2cpay_watcher, w2cpay_worker,
     w2cpay_readonly, w2cpay_backup
CASCADE;

GRANT SELECT ON TABLE
    infra.admin_command_response_snapshots
TO w2cpay_state_owner;
GRANT SELECT ON TABLE
    infra.admin_command_response_snapshots
TO w2cpay_backup;

GRANT UPDATE (
    name, timezone, default_pricing_currency_id,
    default_markup_bps, status, version
) ON merchant.merchants TO w2cpay_state_owner;

GRANT UPDATE (
    name, domain, default_pricing_currency_id, matching_mode,
    invoice_ttl_seconds, late_payment_window_seconds,
    markup_bps, status, version
) ON merchant.stores TO w2cpay_state_owner;

-- The live registry row is locked through commit so disabling an action cannot
-- commit before an in-flight command. Only an immutable evidence timestamp is
-- update-capable; action policy columns remain non-writable.
GRANT UPDATE (created_at)
    ON auth.admin_step_up_actions TO w2cpay_state_owner;

-- Function creation is temporarily delegated and revoked before commit.
GRANT CREATE ON SCHEMA merchant TO w2cpay_state_owner;

RESET ROLE;
SET ROLE w2cpay_state_owner;

-- A security-monotonic v19 down retains create-v2 while its owner EXECUTE ACL
-- remains revoked. Temporarily restore only owner EXECUTE so PostgreSQL can
-- replace the retained definitions, then normalize it away below.
DO $prepare_retained_create_v2_replacement$
BEGIN
    IF pg_catalog.to_regprocedure(
        'merchant.create_admin_merchant_v2(uuid,uuid,bytea,bytea,bytea,bytea,character varying,character varying,character varying,integer,text,inet,character varying,character varying)'
    ) IS NOT NULL THEN
        GRANT EXECUTE ON FUNCTION merchant.create_admin_merchant_v2(
            uuid, uuid, bytea, bytea, bytea, bytea,
            varchar, varchar, varchar, integer, text, inet, varchar, varchar
        ) TO w2cpay_state_owner;
    END IF;
    IF pg_catalog.to_regprocedure(
        'merchant.create_admin_store_v2(uuid,uuid,bytea,bytea,bytea,bytea,character varying,character varying,character varying,character varying,character varying,integer,integer,integer,text,inet,character varying,character varying)'
    ) IS NOT NULL THEN
        GRANT EXECUTE ON FUNCTION merchant.create_admin_store_v2(
            uuid, uuid, bytea, bytea, bytea, bytea,
            varchar, varchar, varchar, varchar, varchar,
            integer, integer, integer, text, inet, varchar, varchar
        ) TO w2cpay_state_owner;
    END IF;
END
$prepare_retained_create_v2_replacement$;

CREATE OR REPLACE FUNCTION merchant.create_admin_merchant_v2(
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
    result_version bigint,
    result_created_at timestamptz,
    result_updated_at timestamptz
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, merchant, infra, pg_temp
SET row_security = on
AS $function$
DECLARE
    v_old record;
    v_payload jsonb;
    v_collection constant uuid :=
        'bb05e80a-6b7e-4bda-967e-176c350c3046'::uuid;
    v_route constant varchar := '/api/admin/v1/merchants';
BEGIN
    SELECT *
    INTO v_old
    FROM merchant.create_admin_merchant(
        p_user_id,
        p_session_id,
        p_grant_token_hash,
        p_client_binding_hash,
        p_raw_body_hash,
        p_idempotency_key_hash,
        p_name,
        p_timezone,
        p_currency_code,
        p_markup_bps,
        p_reason,
        p_request_ip,
        p_user_agent,
        p_request_id
    );

    IF v_old.result_status NOT IN ('CREATED', 'REPLAYED') THEN
        RETURN QUERY SELECT
            v_old.result_status::text,
            COALESCE(v_old.result_replayed, false)::boolean,
            v_old.result_merchant_no::varchar,
            v_old.result_name::varchar,
            v_old.result_tenant_status::varchar,
            v_old.result_timezone::varchar,
            v_old.result_default_pricing_currency::varchar,
            v_old.result_default_pricing_currency_kind::varchar,
            v_old.result_default_markup_bps::integer,
            NULL::bigint,
            v_old.result_created_at::timestamptz,
            v_old.result_updated_at::timestamptz;
        RETURN;
    END IF;

    SELECT snapshot.response_payload
    INTO v_payload
    FROM infra.admin_command_idempotency AS receipt
    JOIN infra.admin_command_response_snapshots AS snapshot
      ON snapshot.receipt_id = receipt.id
    WHERE receipt.scope_type = 'PLATFORM'
      AND receipt.scope_id = v_collection
      AND receipt.route_scope = v_route
      AND receipt.idempotency_key_hash = p_idempotency_key_hash
      AND receipt.request_fingerprint = p_raw_body_hash
      AND receipt.actor_user_id = p_user_id
      AND receipt.state = 'COMPLETED'
      AND receipt.resource_type = 'MERCHANT';

    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE = '55000',
            MESSAGE = 'administrator create response evidence is unavailable';
    END IF;

    RETURN QUERY SELECT
        v_old.result_status::text,
        COALESCE(v_old.result_replayed, false)::boolean,
        (v_payload->>'merchant_no')::varchar,
        (v_payload->>'name')::varchar,
        (v_payload->>'status')::varchar,
        (v_payload->>'timezone')::varchar,
        (v_payload->>'default_pricing_currency')::varchar,
        (v_payload->>'default_pricing_currency_kind')::varchar,
        (v_payload->>'default_markup_bps')::integer,
        (v_payload->>'version')::bigint,
        (v_payload->>'created_at')::timestamptz,
        (v_payload->>'updated_at')::timestamptz;
END
$function$;

CREATE OR REPLACE FUNCTION merchant.create_admin_store_v2(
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
    result_version bigint,
    result_created_at timestamptz,
    result_updated_at timestamptz
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, merchant, infra, pg_temp
SET row_security = on
AS $function$
DECLARE
    v_old record;
    v_payload jsonb;
    v_route constant varchar :=
        '/api/admin/v1/merchants/{merchant_no}/stores';
BEGIN
    SELECT *
    INTO v_old
    FROM merchant.create_admin_store(
        p_user_id,
        p_session_id,
        p_grant_token_hash,
        p_client_binding_hash,
        p_raw_body_hash,
        p_idempotency_key_hash,
        p_merchant_no,
        p_name,
        p_domain,
        p_currency_code,
        p_matching_mode,
        p_invoice_ttl_seconds,
        p_late_payment_window_seconds,
        p_markup_bps,
        p_reason,
        p_request_ip,
        p_user_agent,
        p_request_id
    );

    IF v_old.result_status NOT IN ('CREATED', 'REPLAYED') THEN
        RETURN QUERY SELECT
            v_old.result_status::text,
            COALESCE(v_old.result_replayed, false)::boolean,
            v_old.result_merchant_no::varchar,
            v_old.result_store_no::varchar,
            v_old.result_name::varchar,
            v_old.result_domain::varchar,
            v_old.result_tenant_status::varchar,
            v_old.result_default_pricing_currency::varchar,
            v_old.result_default_pricing_currency_kind::varchar,
            v_old.result_matching_mode::varchar,
            v_old.result_invoice_ttl_seconds::integer,
            v_old.result_late_payment_window_seconds::integer,
            v_old.result_markup_bps::integer,
            NULL::bigint,
            v_old.result_created_at::timestamptz,
            v_old.result_updated_at::timestamptz;
        RETURN;
    END IF;

    SELECT snapshot.response_payload
    INTO v_payload
    FROM infra.admin_command_idempotency AS receipt
    JOIN infra.admin_command_response_snapshots AS snapshot
      ON snapshot.receipt_id = receipt.id
    JOIN merchant.merchants AS merchant_row
      ON merchant_row.id = receipt.scope_id
    WHERE receipt.scope_type = 'MERCHANT'
      AND merchant_row.merchant_no = p_merchant_no
      AND receipt.route_scope = v_route
      AND receipt.idempotency_key_hash = p_idempotency_key_hash
      AND receipt.request_fingerprint = p_raw_body_hash
      AND receipt.actor_user_id = p_user_id
      AND receipt.state = 'COMPLETED'
      AND receipt.resource_type = 'STORE';

    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE = '55000',
            MESSAGE = 'administrator create response evidence is unavailable';
    END IF;

    RETURN QUERY SELECT
        v_old.result_status::text,
        COALESCE(v_old.result_replayed, false)::boolean,
        (v_payload->>'merchant_no')::varchar,
        (v_payload->>'store_no')::varchar,
        (v_payload->>'name')::varchar,
        (v_payload->>'domain')::varchar,
        (v_payload->>'status')::varchar,
        (v_payload->>'default_pricing_currency')::varchar,
        (v_payload->>'default_pricing_currency_kind')::varchar,
        (v_payload->>'matching_mode')::varchar,
        (v_payload->>'invoice_ttl_seconds')::integer,
        (v_payload->>'late_payment_window_seconds')::integer,
        (v_payload->>'markup_bps')::integer,
        (v_payload->>'version')::bigint,
        (v_payload->>'created_at')::timestamptz,
        (v_payload->>'updated_at')::timestamptz;
END
$function$;

REVOKE ALL PRIVILEGES ON FUNCTION merchant.create_admin_merchant(
    uuid, uuid, bytea, bytea, bytea, bytea,
    varchar, varchar, varchar, integer, text, inet, varchar, varchar
) FROM w2cpay_api;

REVOKE ALL PRIVILEGES ON FUNCTION merchant.create_admin_store(
    uuid, uuid, bytea, bytea, bytea, bytea,
    varchar, varchar, varchar, varchar, varchar,
    integer, integer, integer, text, inet, varchar, varchar
) FROM w2cpay_api;

-- create-v2 delegates to the retained v18 state machine, then discards its
-- mutable-row response and returns only immutable snapshot evidence. The
-- NOLOGIN state owner needs internal EXECUTE; API never receives it.
GRANT EXECUTE ON FUNCTION merchant.create_admin_merchant(
    uuid, uuid, bytea, bytea, bytea, bytea,
    varchar, varchar, varchar, integer, text, inet, varchar, varchar
) TO w2cpay_state_owner;

GRANT EXECUTE ON FUNCTION merchant.create_admin_store(
    uuid, uuid, bytea, bytea, bytea, bytea,
    varchar, varchar, varchar, varchar, varchar,
    integer, integer, integer, text, inet, varchar, varchar
) TO w2cpay_state_owner;

REVOKE ALL PRIVILEGES ON FUNCTION merchant.create_admin_merchant_v2(
    uuid, uuid, bytea, bytea, bytea, bytea,
    varchar, varchar, varchar, integer, text, inet, varchar, varchar
) FROM PUBLIC, w2cpay_state_owner, w2cpay_api, w2cpay_auth,
       w2cpay_bootstrap, w2cpay_watcher, w2cpay_worker,
       w2cpay_readonly, w2cpay_backup
CASCADE;

REVOKE ALL PRIVILEGES ON FUNCTION merchant.create_admin_store_v2(
    uuid, uuid, bytea, bytea, bytea, bytea,
    varchar, varchar, varchar, varchar, varchar,
    integer, integer, integer, text, inet, varchar, varchar
) FROM PUBLIC, w2cpay_state_owner, w2cpay_api, w2cpay_auth,
       w2cpay_bootstrap, w2cpay_watcher, w2cpay_worker,
       w2cpay_readonly, w2cpay_backup
CASCADE;

GRANT EXECUTE ON FUNCTION merchant.create_admin_merchant_v2(
    uuid, uuid, bytea, bytea, bytea, bytea,
    varchar, varchar, varchar, integer, text, inet, varchar, varchar
) TO w2cpay_api;

GRANT EXECUTE ON FUNCTION merchant.create_admin_store_v2(
    uuid, uuid, bytea, bytea, bytea, bytea,
    varchar, varchar, varchar, varchar, varchar,
    integer, integer, integer, text, inet, varchar, varchar
) TO w2cpay_api;

CREATE OR REPLACE FUNCTION merchant.execute_admin_tenant_configuration_command(
    p_action_code varchar,
    p_user_id uuid,
    p_session_id uuid,
    p_grant_token_hash bytea,
    p_client_binding_hash bytea,
    p_raw_body_hash bytea,
    p_idempotency_key_hash bytea,
    p_merchant_no varchar,
    p_store_no varchar,
    p_name varchar,
    p_timezone varchar,
    p_domain varchar,
    p_currency_code varchar,
    p_matching_mode varchar,
    p_invoice_ttl_seconds integer,
    p_late_payment_window_seconds integer,
    p_markup_bps integer,
    p_expected_version bigint,
    p_reason text,
    p_request_ip inet,
    p_user_agent varchar,
    p_request_id varchar
)
RETURNS TABLE (
    result_status text,
    result_replayed boolean,
    result_payload jsonb
)
LANGUAGE plpgsql
SET search_path = pg_catalog, auth, merchant, pricing, infra, audit, pg_temp
SET row_security = on
AS $function$
DECLARE
    v_zero constant bytea := decode(repeat('00', 32), 'hex');
    v_now timestamptz := statement_timestamp();
    v_resource_type varchar(64);
    v_permission_code varchar(96);
    v_platform_only boolean;
    v_route_template varchar(256);
    v_route_scope varchar(256);
    v_merchant_id uuid;
    v_store_id uuid;
    v_resource_id uuid;
    v_request_hash bytea;
    v_receipt record;
    v_receipt_seen boolean;
    v_snapshot jsonb;
    v_consume_status text;
    v_challenge_id uuid;
    v_grant_id uuid;
    v_ignored_consumed_at timestamptz;
    v_merchant record;
    v_store record;
    v_currency_id uuid;
    v_currency_code varchar(20);
    v_currency_kind varchar(12);
    v_old_currency_code varchar(20);
    v_old_currency_kind varchar(12);
    v_old_payload jsonb;
    v_new_payload jsonb;
    v_outcome text;
BEGIN
    IF p_action_code NOT IN (
           'merchant.update_configuration',
           'merchant.activate',
           'store.update_configuration',
           'store.activate'
       )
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
       OR left(substring(p_merchant_no FROM 3), 1) !~ '^[A-Za-z0-9]$'
       OR right(p_merchant_no, 1) !~ '^[A-Za-z0-9]$'
       OR position('__' IN p_merchant_no) > 0
       OR p_expected_version IS NULL
       OR p_expected_version < 1
       OR p_reason IS NULL
       OR p_reason IS DISTINCT FROM btrim(p_reason)
       OR char_length(p_reason) NOT BETWEEN 1 AND 512
       OR p_reason ~ '[[:cntrl:]]'
       OR p_request_ip IS NULL
       OR family(p_request_ip) NOT IN (4, 6)
       OR (family(p_request_ip) = 4 AND masklen(p_request_ip) <> 32)
       OR (family(p_request_ip) = 6 AND masklen(p_request_ip) <> 128)
       OR p_user_agent IS NULL
       OR char_length(p_user_agent) > 512
       OR p_user_agent ~ '[[:cntrl:]]'
       OR p_request_id IS NULL
       OR p_request_id !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$' THEN
        RETURN QUERY SELECT 'INVALID_INPUT'::text, false, NULL::jsonb;
        RETURN;
    END IF;

    IF p_action_code = 'merchant.update_configuration' THEN
        v_resource_type := 'MERCHANT';
        v_permission_code := 'merchant.write';
        v_platform_only := false;
        v_route_template := '/api/admin/v1/merchants/{merchant_no}';
        v_route_scope := '/api/admin/v1/merchants/' || p_merchant_no;
        IF p_store_no IS NOT NULL
           OR p_name IS NULL
           OR p_name IS DISTINCT FROM btrim(p_name)
           OR char_length(p_name) NOT BETWEEN 1 AND 160
           OR p_name ~ '[[:cntrl:]]'
           OR p_timezone IS NULL
           OR p_timezone IS DISTINCT FROM btrim(p_timezone)
           OR char_length(p_timezone) NOT BETWEEN 1 AND 64
           OR p_timezone ~ '[[:space:]]'
           OR NOT EXISTS (
               SELECT 1
               FROM pg_catalog.pg_timezone_names AS zone
               WHERE zone.name = p_timezone
           )
           OR p_domain IS NOT NULL
           OR p_currency_code IS NULL
           OR p_currency_code IS DISTINCT FROM upper(p_currency_code)
           OR p_currency_code !~ '^[A-Z0-9]{1,20}$'
           OR p_matching_mode IS NOT NULL
           OR p_invoice_ttl_seconds IS NOT NULL
           OR p_late_payment_window_seconds IS NOT NULL
           OR p_markup_bps IS NULL
           OR p_markup_bps NOT BETWEEN 0 AND 10000 THEN
            RETURN QUERY SELECT
                'INVALID_INPUT'::text, false, NULL::jsonb;
            RETURN;
        END IF;
    ELSIF p_action_code = 'merchant.activate' THEN
        v_resource_type := 'MERCHANT';
        v_permission_code := 'merchant.write';
        v_platform_only := true;
        v_route_template :=
            '/api/admin/v1/merchants/{merchant_no}/actions/activate';
        v_route_scope :=
            '/api/admin/v1/merchants/' || p_merchant_no
            || '/actions/activate';
        IF p_store_no IS NOT NULL OR p_name IS NOT NULL
           OR p_timezone IS NOT NULL OR p_domain IS NOT NULL
           OR p_currency_code IS NOT NULL OR p_matching_mode IS NOT NULL
           OR p_invoice_ttl_seconds IS NOT NULL
           OR p_late_payment_window_seconds IS NOT NULL
           OR p_markup_bps IS NOT NULL THEN
            RETURN QUERY SELECT
                'INVALID_INPUT'::text, false, NULL::jsonb;
            RETURN;
        END IF;
    ELSE
        v_resource_type := 'STORE';
        v_permission_code := 'store.write';
        v_platform_only := false;
        IF p_store_no IS NULL
           OR char_length(p_store_no) NOT BETWEEN 3 AND 32
           OR left(p_store_no, 2) <> 's_'
           OR substring(p_store_no FROM 3) !~ '^[A-Za-z0-9_]+$'
           OR left(substring(p_store_no FROM 3), 1)
              !~ '^[A-Za-z0-9]$'
           OR right(p_store_no, 1) !~ '^[A-Za-z0-9]$'
           OR position('__' IN p_store_no) > 0 THEN
            RETURN QUERY SELECT
                'INVALID_INPUT'::text, false, NULL::jsonb;
            RETURN;
        END IF;

        IF p_action_code = 'store.update_configuration' THEN
            v_route_template :=
                '/api/admin/v1/merchants/{merchant_no}/stores/{store_no}';
            v_route_scope :=
                '/api/admin/v1/merchants/' || p_merchant_no
                || '/stores/' || p_store_no;
            IF p_name IS NULL
               OR p_name IS DISTINCT FROM btrim(p_name)
               OR char_length(p_name) NOT BETWEEN 1 AND 160
               OR p_name ~ '[[:cntrl:]]'
               OR p_timezone IS NOT NULL
               OR p_domain IS NULL
               OR p_domain IS DISTINCT FROM lower(p_domain)
               OR char_length(p_domain) NOT BETWEEN 3 AND 253
               OR octet_length(p_domain) <> char_length(p_domain)
               OR p_domain !~ '^[a-z0-9][a-z0-9.-]*[a-z0-9]$'
               OR position('.' IN p_domain) = 0
               OR position('..' IN p_domain) > 0
               OR EXISTS (
                   SELECT 1
                   FROM pg_catalog.regexp_split_to_table(
                       p_domain,
                       '\.'
                   ) AS domain_label(label)
                   WHERE char_length(domain_label.label)
                         NOT BETWEEN 1 AND 63
                      OR left(domain_label.label, 1)
                         !~ '^[a-z0-9]$'
                      OR right(domain_label.label, 1)
                         !~ '^[a-z0-9]$'
                      OR domain_label.label !~ '^[a-z0-9-]+$'
               )
               OR p_currency_code IS NULL
               OR p_currency_code IS DISTINCT FROM upper(p_currency_code)
               OR p_currency_code !~ '^[A-Z0-9]{1,20}$'
               OR p_matching_mode IS NULL
               OR p_matching_mode NOT IN (
                   'SHARED_EXACT', 'EXCLUSIVE_ADDRESS'
               )
               OR p_invoice_ttl_seconds IS NULL
               OR p_invoice_ttl_seconds NOT BETWEEN 60 AND 86400
               OR p_late_payment_window_seconds IS NULL
               OR p_late_payment_window_seconds
                  NOT BETWEEN 0 AND 2592000
               OR p_markup_bps IS NULL
               OR p_markup_bps NOT BETWEEN 0 AND 10000 THEN
                RETURN QUERY SELECT
                    'INVALID_INPUT'::text, false, NULL::jsonb;
                RETURN;
            END IF;
        ELSE
            v_route_template :=
                '/api/admin/v1/merchants/{merchant_no}/stores/{store_no}/actions/activate';
            v_route_scope :=
                '/api/admin/v1/merchants/' || p_merchant_no
                || '/stores/' || p_store_no || '/actions/activate';
            IF p_name IS NOT NULL OR p_timezone IS NOT NULL
               OR p_domain IS NOT NULL OR p_currency_code IS NOT NULL
               OR p_matching_mode IS NOT NULL
               OR p_invoice_ttl_seconds IS NOT NULL
               OR p_late_payment_window_seconds IS NOT NULL
               OR p_markup_bps IS NOT NULL THEN
                RETURN QUERY SELECT
                    'INVALID_INPUT'::text, false, NULL::jsonb;
                RETURN;
            END IF;
        END IF;
    END IF;

    IF v_resource_type = 'MERCHANT' THEN
        SELECT merchant_row.id
        INTO v_merchant_id
        FROM merchant.merchants AS merchant_row
        WHERE merchant_row.merchant_no = p_merchant_no;
        IF NOT FOUND THEN
            RETURN QUERY SELECT 'REJECTED'::text, false, NULL::jsonb;
            RETURN;
        END IF;
        v_resource_id := v_merchant_id;
    ELSE
        SELECT merchant_row.id, store_row.id
        INTO v_merchant_id, v_store_id
        FROM merchant.merchants AS merchant_row
        JOIN merchant.stores AS store_row
          ON store_row.merchant_id = merchant_row.id
        WHERE merchant_row.merchant_no = p_merchant_no
          AND store_row.store_no = p_store_no;
        IF NOT FOUND THEN
            RETURN QUERY SELECT 'REJECTED'::text, false, NULL::jsonb;
            RETURN;
        END IF;
        v_resource_id := v_store_id;
    END IF;

    SELECT action.route_template
    INTO v_route_template
    FROM auth.admin_step_up_actions AS action
    WHERE action.action_code = p_action_code
      AND action.resource_type = v_resource_type
      AND action.permission_code = v_permission_code
      AND action.scope_policy = CASE
          WHEN v_platform_only THEN 'PLATFORM_ONLY'
          ELSE 'PLATFORM_OR_RESOURCE_MERCHANT'
      END
      AND action.http_method = CASE
          WHEN p_action_code IN (
              'merchant.update_configuration',
              'store.update_configuration'
          ) THEN 'PUT'
          ELSE 'POST'
      END
      AND action.route_template = v_route_template
      AND action.status = 'ACTIVE'
    FOR SHARE;
    IF NOT FOUND THEN
        RETURN QUERY SELECT 'REJECTED'::text, false, NULL::jsonb;
        RETURN;
    END IF;

    v_request_hash := auth.build_admin_step_up_request_hash(
        p_action_code,
        v_resource_type,
        v_resource_id,
        p_raw_body_hash
    );
    IF v_request_hash IS NULL THEN
        RETURN QUERY SELECT 'REJECTED'::text, false, NULL::jsonb;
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
        receipt.id,
        receipt.request_fingerprint,
        receipt.resource_id,
        receipt.state,
        receipt.actor_user_id,
        receipt.admin_step_up_grant_id
    INTO v_receipt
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
            CASE WHEN v_platform_only THEN NULL ELSE v_merchant_id END,
            v_platform_only
        ) THEN
            RETURN QUERY SELECT 'REJECTED'::text, false, NULL::jsonb;
            RETURN;
        END IF;
        IF v_receipt.actor_user_id IS DISTINCT FROM p_user_id
           OR v_receipt.resource_id IS DISTINCT FROM v_resource_id THEN
            RETURN QUERY SELECT 'REJECTED'::text, false, NULL::jsonb;
            RETURN;
        END IF;
        IF v_receipt.request_fingerprint IS DISTINCT FROM p_raw_body_hash THEN
            RETURN QUERY SELECT
                'IDEMPOTENCY_CONFLICT'::text, false, NULL::jsonb;
            RETURN;
        END IF;
        IF v_receipt.state IS DISTINCT FROM 'COMPLETED' THEN
            RETURN QUERY SELECT 'REJECTED'::text, false, NULL::jsonb;
            RETURN;
        END IF;
        IF NOT auth.validate_admin_tenant_replay_grant(
            v_receipt.admin_step_up_grant_id,
            p_grant_token_hash,
            p_client_binding_hash,
            p_user_id,
            p_session_id,
            p_action_code,
            v_resource_type,
            v_resource_id,
            v_request_hash,
            p_request_ip
        ) THEN
            RETURN QUERY SELECT 'REJECTED'::text, false, NULL::jsonb;
            RETURN;
        END IF;
        SELECT snapshot.response_payload
        INTO v_snapshot
        FROM infra.admin_command_response_snapshots AS snapshot
        WHERE snapshot.receipt_id = v_receipt.id
          AND snapshot.resource_type = v_resource_type;
        IF NOT FOUND THEN
            RAISE EXCEPTION USING ERRCODE = '55000',
                MESSAGE = 'administrator replay response evidence is unavailable';
        END IF;
        RETURN QUERY SELECT 'REPLAYED'::text, true, v_snapshot;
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
            v_resource_id,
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
            CASE WHEN v_platform_only THEN NULL ELSE v_merchant_id END,
            v_platform_only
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
            v_resource_type,
            'PROCESSING',
            v_now + interval '30 days'
        );

        -- Parent before child is the invariant lock order for every Store
        -- command, including commands which only read the parent lifecycle.
        SELECT
            merchant_row.id,
            merchant_row.merchant_no,
            merchant_row.name,
            merchant_row.status,
            merchant_row.timezone,
            merchant_row.default_pricing_currency_id,
            merchant_row.default_markup_bps,
            merchant_row.version,
            merchant_row.created_at,
            merchant_row.updated_at
        INTO v_merchant
        FROM merchant.merchants AS merchant_row
        WHERE merchant_row.id = v_merchant_id
          AND merchant_row.merchant_no = p_merchant_no
        FOR UPDATE;
        IF NOT FOUND THEN
            RAISE EXCEPTION USING ERRCODE = '42501',
                MESSAGE = 'administrator authorization rejected';
        END IF;

        IF v_resource_type = 'STORE' THEN
            SELECT
                store_row.id,
                store_row.merchant_id,
                store_row.store_no,
                store_row.name,
                store_row.domain,
                store_row.status,
                store_row.default_pricing_currency_id,
                store_row.matching_mode,
                store_row.invoice_ttl_seconds,
                store_row.late_payment_window_seconds,
                store_row.markup_bps,
                store_row.version,
                store_row.created_at,
                store_row.updated_at
            INTO v_store
            FROM merchant.stores AS store_row
            WHERE store_row.id = v_store_id
              AND store_row.merchant_id = v_merchant_id
              AND store_row.store_no = p_store_no
            FOR UPDATE;
            IF NOT FOUND THEN
                RAISE EXCEPTION USING ERRCODE = '42501',
                    MESSAGE = 'administrator authorization rejected';
            END IF;
        END IF;

        IF p_expected_version = 9223372036854775807 THEN
            RAISE EXCEPTION USING ERRCODE = 'W2V01',
                MESSAGE = 'administrator resource version conflict';
        END IF;

        -- Never combine field access from conditionally assigned records in
        -- one boolean expression. PL/pgSQL/SQL does not promise expression
        -- evaluation order, so an apparently guarded v_store/v_merchant field
        -- may still be evaluated while that record is unassigned.
        IF v_resource_type = 'MERCHANT' THEN
            IF v_merchant.version IS DISTINCT FROM p_expected_version THEN
                RAISE EXCEPTION USING ERRCODE = 'W2V01',
                    MESSAGE = 'administrator resource version conflict';
            END IF;
            IF v_merchant.status IS DISTINCT FROM 'DISABLED' THEN
                RAISE EXCEPTION USING ERRCODE = 'W2S01',
                    MESSAGE = 'administrator resource state conflict';
            END IF;
        ELSIF v_resource_type = 'STORE' THEN
            IF v_store.version IS DISTINCT FROM p_expected_version THEN
                RAISE EXCEPTION USING ERRCODE = 'W2V01',
                    MESSAGE = 'administrator resource version conflict';
            END IF;
            IF v_store.status IS DISTINCT FROM 'DISABLED' THEN
                RAISE EXCEPTION USING ERRCODE = 'W2S01',
                    MESSAGE = 'administrator resource state conflict';
            END IF;
        ELSE
            RAISE EXCEPTION USING ERRCODE = '55000',
                MESSAGE = 'administrator resource type is unsupported';
        END IF;

        IF p_action_code = 'merchant.update_configuration' THEN
            SELECT currency.id, currency.code, currency.kind
            INTO v_currency_id, v_currency_code, v_currency_kind
            FROM pricing.currencies AS currency
            WHERE currency.code = p_currency_code
              AND currency.status = 'ACTIVE'
              AND currency.kind IN ('FIAT', 'CRYPTO')
            FOR SHARE;
            IF NOT FOUND THEN
                RAISE EXCEPTION USING ERRCODE = 'W2C01',
                    MESSAGE = 'pricing currency unavailable';
            END IF;

            SELECT currency.code, currency.kind
            INTO v_old_currency_code, v_old_currency_kind
            FROM pricing.currencies AS currency
            WHERE currency.id = v_merchant.default_pricing_currency_id;
            v_old_payload := jsonb_build_object(
                'merchant_no', v_merchant.merchant_no,
                'name', v_merchant.name,
                'status', v_merchant.status,
                'timezone', v_merchant.timezone,
                'default_pricing_currency', v_old_currency_code,
                'default_pricing_currency_kind', v_old_currency_kind,
                'default_markup_bps', v_merchant.default_markup_bps,
                'version', v_merchant.version,
                'created_at', v_merchant.created_at,
                'updated_at', v_merchant.updated_at
            );

            UPDATE merchant.merchants AS merchant_row
            SET name = p_name,
                timezone = p_timezone,
                default_pricing_currency_id = v_currency_id,
                default_markup_bps = p_markup_bps,
                version = merchant_row.version + 1,
                updated_at = v_now
            WHERE merchant_row.id = v_merchant_id
              AND merchant_row.status = 'DISABLED'
              AND merchant_row.version = p_expected_version;
            IF NOT FOUND THEN
                RAISE EXCEPTION USING ERRCODE = '55000',
                    MESSAGE = 'locked Merchant update was lost';
            END IF;

            v_new_payload := jsonb_build_object(
                'merchant_no', v_merchant.merchant_no,
                'name', p_name,
                'status', 'DISABLED',
                'timezone', p_timezone,
                'default_pricing_currency', p_currency_code,
                'default_pricing_currency_kind', v_currency_kind,
                'default_markup_bps', p_markup_bps,
                'version', p_expected_version + 1,
                'created_at', v_merchant.created_at,
                'updated_at', v_now
            );
            v_outcome := 'UPDATED';
        ELSIF p_action_code = 'merchant.activate' THEN
            SELECT currency.code, currency.kind
            INTO v_currency_code, v_currency_kind
            FROM pricing.currencies AS currency
            WHERE currency.id = v_merchant.default_pricing_currency_id
              AND currency.status = 'ACTIVE'
              AND currency.kind IN ('FIAT', 'CRYPTO')
            FOR SHARE;
            IF NOT FOUND THEN
                RAISE EXCEPTION USING ERRCODE = 'W2C01',
                    MESSAGE = 'pricing currency unavailable';
            END IF;

            v_old_payload := jsonb_build_object(
                'merchant_no', v_merchant.merchant_no,
                'name', v_merchant.name,
                'status', v_merchant.status,
                'timezone', v_merchant.timezone,
                'default_pricing_currency', v_currency_code,
                'default_pricing_currency_kind', v_currency_kind,
                'default_markup_bps', v_merchant.default_markup_bps,
                'version', v_merchant.version,
                'created_at', v_merchant.created_at,
                'updated_at', v_merchant.updated_at
            );

            UPDATE merchant.merchants AS merchant_row
            SET status = 'ACTIVE',
                version = merchant_row.version + 1,
                updated_at = v_now
            WHERE merchant_row.id = v_merchant_id
              AND merchant_row.status = 'DISABLED'
              AND merchant_row.version = p_expected_version;
            IF NOT FOUND THEN
                RAISE EXCEPTION USING ERRCODE = '55000',
                    MESSAGE = 'locked Merchant activation was lost';
            END IF;

            v_new_payload := v_old_payload || jsonb_build_object(
                'status', 'ACTIVE',
                'version', p_expected_version + 1,
                'updated_at', v_now
            );
            v_outcome := 'ACTIVATED';
        ELSIF p_action_code = 'store.update_configuration' THEN
            SELECT currency.id, currency.code, currency.kind
            INTO v_currency_id, v_currency_code, v_currency_kind
            FROM pricing.currencies AS currency
            WHERE currency.code = p_currency_code
              AND currency.status = 'ACTIVE'
              AND currency.kind IN ('FIAT', 'CRYPTO')
            FOR SHARE;
            IF NOT FOUND THEN
                RAISE EXCEPTION USING ERRCODE = 'W2C01',
                    MESSAGE = 'pricing currency unavailable';
            END IF;

            SELECT currency.code, currency.kind
            INTO v_old_currency_code, v_old_currency_kind
            FROM pricing.currencies AS currency
            WHERE currency.id = v_store.default_pricing_currency_id;
            v_old_payload := jsonb_build_object(
                'merchant_no', v_merchant.merchant_no,
                'store_no', v_store.store_no,
                'name', v_store.name,
                'domain', v_store.domain,
                'status', v_store.status,
                'default_pricing_currency', v_old_currency_code,
                'default_pricing_currency_kind', v_old_currency_kind,
                'matching_mode', v_store.matching_mode,
                'invoice_ttl_seconds', v_store.invoice_ttl_seconds,
                'late_payment_window_seconds',
                    v_store.late_payment_window_seconds,
                'markup_bps', v_store.markup_bps,
                'version', v_store.version,
                'created_at', v_store.created_at,
                'updated_at', v_store.updated_at
            );

            UPDATE merchant.stores AS store_row
            SET name = p_name,
                domain = p_domain,
                default_pricing_currency_id = v_currency_id,
                matching_mode = p_matching_mode,
                invoice_ttl_seconds = p_invoice_ttl_seconds,
                late_payment_window_seconds =
                    p_late_payment_window_seconds,
                markup_bps = p_markup_bps,
                version = store_row.version + 1,
                updated_at = v_now
            WHERE store_row.id = v_store_id
              AND store_row.merchant_id = v_merchant_id
              AND store_row.status = 'DISABLED'
              AND store_row.version = p_expected_version;
            IF NOT FOUND THEN
                RAISE EXCEPTION USING ERRCODE = '55000',
                    MESSAGE = 'locked Store update was lost';
            END IF;

            v_new_payload := jsonb_build_object(
                'merchant_no', v_merchant.merchant_no,
                'store_no', v_store.store_no,
                'name', p_name,
                'domain', p_domain,
                'status', 'DISABLED',
                'default_pricing_currency', p_currency_code,
                'default_pricing_currency_kind', v_currency_kind,
                'matching_mode', p_matching_mode,
                'invoice_ttl_seconds', p_invoice_ttl_seconds,
                'late_payment_window_seconds',
                    p_late_payment_window_seconds,
                'markup_bps', p_markup_bps,
                'version', p_expected_version + 1,
                'created_at', v_store.created_at,
                'updated_at', v_now
            );
            v_outcome := 'UPDATED';
        ELSE
            IF v_merchant.status IS DISTINCT FROM 'ACTIVE' THEN
                RAISE EXCEPTION USING ERRCODE = 'W2R01',
                    MESSAGE = 'Store parent Merchant is not active';
            END IF;
            SELECT currency.code, currency.kind
            INTO v_currency_code, v_currency_kind
            FROM pricing.currencies AS currency
            WHERE currency.id = v_store.default_pricing_currency_id
              AND currency.status = 'ACTIVE'
              AND currency.kind IN ('FIAT', 'CRYPTO')
            FOR SHARE;
            IF NOT FOUND THEN
                RAISE EXCEPTION USING ERRCODE = 'W2C01',
                    MESSAGE = 'pricing currency unavailable';
            END IF;

            v_old_payload := jsonb_build_object(
                'merchant_no', v_merchant.merchant_no,
                'store_no', v_store.store_no,
                'name', v_store.name,
                'domain', v_store.domain,
                'status', v_store.status,
                'default_pricing_currency', v_currency_code,
                'default_pricing_currency_kind', v_currency_kind,
                'matching_mode', v_store.matching_mode,
                'invoice_ttl_seconds', v_store.invoice_ttl_seconds,
                'late_payment_window_seconds',
                    v_store.late_payment_window_seconds,
                'markup_bps', v_store.markup_bps,
                'version', v_store.version,
                'created_at', v_store.created_at,
                'updated_at', v_store.updated_at
            );

            UPDATE merchant.stores AS store_row
            SET status = 'ACTIVE',
                version = store_row.version + 1,
                updated_at = v_now
            WHERE store_row.id = v_store_id
              AND store_row.merchant_id = v_merchant_id
              AND store_row.status = 'DISABLED'
              AND store_row.version = p_expected_version;
            IF NOT FOUND THEN
                RAISE EXCEPTION USING ERRCODE = '55000',
                    MESSAGE = 'locked Store activation was lost';
            END IF;

            v_new_payload := v_old_payload || jsonb_build_object(
                'status', 'ACTIVE',
                'version', p_expected_version + 1,
                'updated_at', v_now
            );
            v_outcome := 'ACTIVATED';
        END IF;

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
            CASE WHEN v_resource_type = 'STORE' THEN v_store_id END,
            p_action_code,
            v_resource_type,
            v_resource_id,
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
            resource_id = v_resource_id,
            response_status = 200,
            completed_at = v_now
        WHERE receipt.scope_type = 'MERCHANT'
          AND receipt.scope_id = v_merchant_id
          AND receipt.route_scope = v_route_scope
          AND receipt.idempotency_key_hash = p_idempotency_key_hash
          AND receipt.state = 'PROCESSING';
        IF NOT FOUND THEN
            RAISE EXCEPTION USING ERRCODE = '55000',
                MESSAGE = 'administrator command receipt disappeared';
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
          AND receipt.state = 'COMPLETED';
        IF NOT FOUND OR v_snapshot IS DISTINCT FROM v_new_payload THEN
            RAISE EXCEPTION USING ERRCODE = '55000',
                MESSAGE = 'administrator response evidence mismatch';
        END IF;
    EXCEPTION
        WHEN insufficient_privilege THEN
            v_outcome := 'REJECTED';
        WHEN SQLSTATE 'W2V01' THEN
            v_outcome := 'VERSION_CONFLICT';
        WHEN SQLSTATE 'W2S01' THEN
            v_outcome := 'INVALID_STATE';
        WHEN SQLSTATE 'W2R01' THEN
            v_outcome := 'NOT_READY';
        WHEN SQLSTATE 'W2C01' THEN
            v_outcome := 'PRICING_CURRENCY_UNAVAILABLE';
        WHEN invalid_parameter_value THEN
            v_outcome := 'INVALID_INPUT';
        WHEN unique_violation THEN
            v_outcome := 'IDEMPOTENCY_CONFLICT';
    END;

    IF v_outcome IN ('UPDATED', 'ACTIVATED') THEN
        RETURN QUERY SELECT v_outcome, false, v_snapshot;
    ELSE
        RETURN QUERY SELECT v_outcome, false, NULL::jsonb;
    END IF;
END
$function$;

REVOKE ALL PRIVILEGES ON FUNCTION
    merchant.execute_admin_tenant_configuration_command(
        varchar, uuid, uuid, bytea, bytea, bytea, bytea,
        varchar, varchar, varchar, varchar, varchar, varchar, varchar,
        integer, integer, integer, bigint, text, inet, varchar, varchar
    )
FROM PUBLIC, w2cpay_api, w2cpay_auth, w2cpay_bootstrap,
     w2cpay_watcher, w2cpay_worker, w2cpay_readonly, w2cpay_backup
CASCADE;

CREATE OR REPLACE FUNCTION merchant.update_admin_merchant_configuration(
    p_user_id uuid,
    p_session_id uuid,
    p_grant_token_hash bytea,
    p_client_binding_hash bytea,
    p_raw_body_hash bytea,
    p_idempotency_key_hash bytea,
    p_merchant_no varchar,
    p_name varchar,
    p_timezone varchar,
    p_currency_code varchar,
    p_markup_bps integer,
    p_expected_version bigint,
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
    FROM merchant.execute_admin_tenant_configuration_command(
        'merchant.update_configuration',
        p_user_id, p_session_id, p_grant_token_hash,
        p_client_binding_hash, p_raw_body_hash,
        p_idempotency_key_hash, p_merchant_no,
        NULL, p_name, p_timezone, NULL, p_currency_code,
        NULL, NULL, NULL, p_markup_bps, p_expected_version,
        p_reason, p_request_ip, p_user_agent, p_request_id
    );

    RETURN QUERY SELECT
        v_result.result_status::text,
        COALESCE(v_result.result_replayed, false)::boolean,
        (v_result.result_payload->>'merchant_no')::varchar,
        (v_result.result_payload->>'name')::varchar,
        (v_result.result_payload->>'status')::varchar,
        (v_result.result_payload->>'timezone')::varchar,
        (v_result.result_payload->>'default_pricing_currency')::varchar,
        (v_result.result_payload->>'default_pricing_currency_kind')::varchar,
        (v_result.result_payload->>'default_markup_bps')::integer,
        (v_result.result_payload->>'version')::bigint,
        (v_result.result_payload->>'created_at')::timestamptz,
        (v_result.result_payload->>'updated_at')::timestamptz;
END
$function$;

CREATE OR REPLACE FUNCTION merchant.activate_admin_merchant(
    p_user_id uuid,
    p_session_id uuid,
    p_grant_token_hash bytea,
    p_client_binding_hash bytea,
    p_raw_body_hash bytea,
    p_idempotency_key_hash bytea,
    p_merchant_no varchar,
    p_expected_version bigint,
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
    FROM merchant.execute_admin_tenant_configuration_command(
        'merchant.activate',
        p_user_id, p_session_id, p_grant_token_hash,
        p_client_binding_hash, p_raw_body_hash,
        p_idempotency_key_hash, p_merchant_no,
        NULL, NULL, NULL, NULL, NULL,
        NULL, NULL, NULL, NULL, p_expected_version,
        p_reason, p_request_ip, p_user_agent, p_request_id
    );

    RETURN QUERY SELECT
        v_result.result_status::text,
        COALESCE(v_result.result_replayed, false)::boolean,
        (v_result.result_payload->>'merchant_no')::varchar,
        (v_result.result_payload->>'name')::varchar,
        (v_result.result_payload->>'status')::varchar,
        (v_result.result_payload->>'timezone')::varchar,
        (v_result.result_payload->>'default_pricing_currency')::varchar,
        (v_result.result_payload->>'default_pricing_currency_kind')::varchar,
        (v_result.result_payload->>'default_markup_bps')::integer,
        (v_result.result_payload->>'version')::bigint,
        (v_result.result_payload->>'created_at')::timestamptz,
        (v_result.result_payload->>'updated_at')::timestamptz;
END
$function$;

CREATE OR REPLACE FUNCTION merchant.update_admin_store_configuration(
    p_user_id uuid,
    p_session_id uuid,
    p_grant_token_hash bytea,
    p_client_binding_hash bytea,
    p_raw_body_hash bytea,
    p_idempotency_key_hash bytea,
    p_merchant_no varchar,
    p_store_no varchar,
    p_name varchar,
    p_domain varchar,
    p_currency_code varchar,
    p_matching_mode varchar,
    p_invoice_ttl_seconds integer,
    p_late_payment_window_seconds integer,
    p_markup_bps integer,
    p_expected_version bigint,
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
    FROM merchant.execute_admin_tenant_configuration_command(
        'store.update_configuration',
        p_user_id, p_session_id, p_grant_token_hash,
        p_client_binding_hash, p_raw_body_hash,
        p_idempotency_key_hash, p_merchant_no,
        p_store_no, p_name, NULL, p_domain, p_currency_code,
        p_matching_mode, p_invoice_ttl_seconds,
        p_late_payment_window_seconds, p_markup_bps,
        p_expected_version, p_reason, p_request_ip,
        p_user_agent, p_request_id
    );

    RETURN QUERY SELECT
        v_result.result_status::text,
        COALESCE(v_result.result_replayed, false)::boolean,
        (v_result.result_payload->>'merchant_no')::varchar,
        (v_result.result_payload->>'store_no')::varchar,
        (v_result.result_payload->>'name')::varchar,
        (v_result.result_payload->>'domain')::varchar,
        (v_result.result_payload->>'status')::varchar,
        (v_result.result_payload->>'default_pricing_currency')::varchar,
        (v_result.result_payload->>'default_pricing_currency_kind')::varchar,
        (v_result.result_payload->>'matching_mode')::varchar,
        (v_result.result_payload->>'invoice_ttl_seconds')::integer,
        (v_result.result_payload->>'late_payment_window_seconds')::integer,
        (v_result.result_payload->>'markup_bps')::integer,
        (v_result.result_payload->>'version')::bigint,
        (v_result.result_payload->>'created_at')::timestamptz,
        (v_result.result_payload->>'updated_at')::timestamptz;
END
$function$;

CREATE OR REPLACE FUNCTION merchant.activate_admin_store(
    p_user_id uuid,
    p_session_id uuid,
    p_grant_token_hash bytea,
    p_client_binding_hash bytea,
    p_raw_body_hash bytea,
    p_idempotency_key_hash bytea,
    p_merchant_no varchar,
    p_store_no varchar,
    p_expected_version bigint,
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
    FROM merchant.execute_admin_tenant_configuration_command(
        'store.activate',
        p_user_id, p_session_id, p_grant_token_hash,
        p_client_binding_hash, p_raw_body_hash,
        p_idempotency_key_hash, p_merchant_no,
        p_store_no, NULL, NULL, NULL, NULL,
        NULL, NULL, NULL, NULL, p_expected_version,
        p_reason, p_request_ip, p_user_agent, p_request_id
    );

    RETURN QUERY SELECT
        v_result.result_status::text,
        COALESCE(v_result.result_replayed, false)::boolean,
        (v_result.result_payload->>'merchant_no')::varchar,
        (v_result.result_payload->>'store_no')::varchar,
        (v_result.result_payload->>'name')::varchar,
        (v_result.result_payload->>'domain')::varchar,
        (v_result.result_payload->>'status')::varchar,
        (v_result.result_payload->>'default_pricing_currency')::varchar,
        (v_result.result_payload->>'default_pricing_currency_kind')::varchar,
        (v_result.result_payload->>'matching_mode')::varchar,
        (v_result.result_payload->>'invoice_ttl_seconds')::integer,
        (v_result.result_payload->>'late_payment_window_seconds')::integer,
        (v_result.result_payload->>'markup_bps')::integer,
        (v_result.result_payload->>'version')::bigint,
        (v_result.result_payload->>'created_at')::timestamptz,
        (v_result.result_payload->>'updated_at')::timestamptz;
END
$function$;

REVOKE ALL PRIVILEGES ON FUNCTION
    merchant.update_admin_merchant_configuration(
        uuid, uuid, bytea, bytea, bytea, bytea,
        varchar, varchar, varchar, varchar, integer, bigint,
        text, inet, varchar, varchar
    )
FROM PUBLIC, w2cpay_state_owner, w2cpay_api, w2cpay_auth,
     w2cpay_bootstrap, w2cpay_watcher, w2cpay_worker,
     w2cpay_readonly, w2cpay_backup
CASCADE;

REVOKE ALL PRIVILEGES ON FUNCTION merchant.activate_admin_merchant(
    uuid, uuid, bytea, bytea, bytea, bytea,
    varchar, bigint, text, inet, varchar, varchar
) FROM PUBLIC, w2cpay_state_owner, w2cpay_api, w2cpay_auth,
       w2cpay_bootstrap, w2cpay_watcher, w2cpay_worker,
       w2cpay_readonly, w2cpay_backup
CASCADE;

REVOKE ALL PRIVILEGES ON FUNCTION
    merchant.update_admin_store_configuration(
        uuid, uuid, bytea, bytea, bytea, bytea,
        varchar, varchar, varchar, varchar, varchar, varchar,
        integer, integer, integer, bigint, text, inet, varchar, varchar
    )
FROM PUBLIC, w2cpay_state_owner, w2cpay_api, w2cpay_auth,
     w2cpay_bootstrap, w2cpay_watcher, w2cpay_worker,
     w2cpay_readonly, w2cpay_backup
CASCADE;

REVOKE ALL PRIVILEGES ON FUNCTION merchant.activate_admin_store(
    uuid, uuid, bytea, bytea, bytea, bytea,
    varchar, varchar, bigint, text, inet, varchar, varchar
) FROM PUBLIC, w2cpay_state_owner, w2cpay_api, w2cpay_auth,
       w2cpay_bootstrap, w2cpay_watcher, w2cpay_worker,
       w2cpay_readonly, w2cpay_backup
CASCADE;

GRANT EXECUTE ON FUNCTION
    merchant.update_admin_merchant_configuration(
        uuid, uuid, bytea, bytea, bytea, bytea,
        varchar, varchar, varchar, varchar, integer, bigint,
        text, inet, varchar, varchar
    )
TO w2cpay_api;

GRANT EXECUTE ON FUNCTION merchant.activate_admin_merchant(
    uuid, uuid, bytea, bytea, bytea, bytea,
    varchar, bigint, text, inet, varchar, varchar
) TO w2cpay_api;

GRANT EXECUTE ON FUNCTION
    merchant.update_admin_store_configuration(
        uuid, uuid, bytea, bytea, bytea, bytea,
        varchar, varchar, varchar, varchar, varchar, varchar,
        integer, integer, integer, bigint, text, inet, varchar, varchar
    )
TO w2cpay_api;

GRANT EXECUTE ON FUNCTION merchant.activate_admin_store(
    uuid, uuid, bytea, bytea, bytea, bytea,
    varchar, varchar, bigint, text, inet, varchar, varchar
) TO w2cpay_api;

RESET ROLE;
SET ROLE w2cpay_table_owner;

REVOKE CREATE ON SCHEMA merchant FROM w2cpay_state_owner;

RESET ROLE;

COMMIT;
