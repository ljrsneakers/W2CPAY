-- Security-monotonic downgrade for administrator Tenant creation.
--
-- Quiesce Admin traffic before running. New actions are disabled and every
-- still-usable proof/challenge is invalidated. Audit and idempotency evidence
-- is retained, and migration 000017's direct-DML denials are not reversed.

BEGIN;

SET ROLE w2cpay_state_owner;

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

WITH revoked AS (
    UPDATE auth.admin_step_up_grants AS grant_row
    SET status = CASE
        WHEN grant_row.expires_at <= statement_timestamp() THEN 'EXPIRED'
        ELSE 'REVOKED'
    END
    WHERE grant_row.status = 'ACTIVE'
      AND (
          (
              grant_row.action_code = 'merchant.create'
              AND grant_row.resource_type = 'MERCHANT_COLLECTION'
          )
          OR (
              grant_row.action_code = 'store.create'
              AND grant_row.resource_type = 'MERCHANT'
          )
      )
    RETURNING
        grant_row.id,
        grant_row.challenge_id,
        grant_row.user_id,
        grant_row.session_id,
        grant_row.action_code,
        grant_row.resource_type,
        grant_row.resource_id,
        grant_row.created_ip,
        grant_row.status
)
INSERT INTO auth.auth_security_events (
    user_id, session_id, event_type, ip_address, details, created_at
)
SELECT
    revoked.user_id,
    revoked.session_id,
    'auth.mfa.step_up.tenant_create_downgrade_invalidated',
    revoked.created_ip,
    jsonb_build_object(
        'challenge_id', revoked.challenge_id,
        'grant_id', revoked.id,
        'action_code', revoked.action_code,
        'resource_type', revoked.resource_type,
        'resource_id', revoked.resource_id,
        'terminal_status', revoked.status,
        'migration', '000018',
        'direction', 'down'
    ),
    statement_timestamp()
FROM revoked;

WITH invalidated AS (
    UPDATE auth.mfa_challenges AS challenge
    SET status = CASE
        WHEN challenge.expires_at <= statement_timestamp() THEN 'EXPIRED'
        ELSE 'FAILED'
    END
    WHERE challenge.purpose = 'STEP_UP'
      AND challenge.status = 'PENDING'
      AND (
          (
              challenge.action_code = 'merchant.create'
              AND challenge.resource_type = 'MERCHANT_COLLECTION'
          )
          OR (
              challenge.action_code = 'store.create'
              AND challenge.resource_type = 'MERCHANT'
          )
      )
    RETURNING
        challenge.id,
        challenge.user_id,
        challenge.session_id,
        challenge.action_code,
        challenge.resource_type,
        challenge.resource_id,
        challenge.created_ip,
        challenge.status
)
INSERT INTO auth.auth_security_events (
    user_id, session_id, event_type, ip_address, details, created_at
)
SELECT
    invalidated.user_id,
    invalidated.session_id,
    'auth.mfa.step_up.tenant_create_challenge_downgrade_invalidated',
    invalidated.created_ip,
    jsonb_build_object(
        'challenge_id', invalidated.id,
        'action_code', invalidated.action_code,
        'resource_type', invalidated.resource_type,
        'resource_id', invalidated.resource_id,
        'terminal_status', invalidated.status,
        'migration', '000018',
        'direction', 'down'
    ),
    statement_timestamp()
FROM invalidated;

DROP FUNCTION merchant.create_admin_store(
    uuid, uuid, bytea, bytea, bytea, bytea,
    varchar, varchar, varchar, varchar, varchar,
    integer, integer, integer, text, inet, varchar, varchar
);
DROP FUNCTION merchant.create_admin_merchant(
    uuid, uuid, bytea, bytea, bytea, bytea,
    varchar, varchar, varchar, integer, text, inet, varchar, varchar
);

REVOKE ALL PRIVILEGES ON FUNCTION
    auth.validate_admin_tenant_replay_grant(
        uuid, bytea, bytea, uuid, uuid, varchar, varchar, uuid, bytea, inet
    )
FROM PUBLIC, w2cpay_state_owner, w2cpay_api, w2cpay_auth,
     w2cpay_bootstrap, w2cpay_watcher, w2cpay_worker,
     w2cpay_readonly, w2cpay_backup
CASCADE;
DROP FUNCTION auth.validate_admin_tenant_replay_grant(
    uuid, bytea, bytea, uuid, uuid, varchar, varchar, uuid, bytea, inet
);
DROP FUNCTION auth.authorize_admin_tenant_command(
    uuid, uuid, varchar, uuid, boolean
);
DROP FUNCTION auth.build_admin_step_up_request_hash(
    varchar, varchar, uuid, bytea
);

RESET ROLE;
SET ROLE w2cpay_table_owner;

UPDATE auth.admin_step_up_actions
SET status = 'DISABLED',
    updated_at = statement_timestamp()
WHERE action_code IN ('merchant.create', 'store.create');

-- Evidence remains readable to backup, but no v18 Tenant owner capability
-- survives the downgrade.
REVOKE SELECT, INSERT ON infra.admin_command_idempotency
    FROM w2cpay_state_owner;
REVOKE UPDATE (state, resource_id, response_status, completed_at)
    ON infra.admin_command_idempotency FROM w2cpay_state_owner;

REVOKE INSERT (
    id, merchant_no, name, status, timezone,
    default_pricing_currency_id, default_markup_bps,
    created_at, updated_at
) ON merchant.merchants FROM w2cpay_state_owner;
REVOKE INSERT (
    id, merchant_id, store_no, name, domain, status,
    default_pricing_currency_id, matching_mode, invoice_ttl_seconds,
    late_payment_window_seconds, markup_bps, checkout_settings,
    created_at, updated_at
) ON merchant.stores FROM w2cpay_state_owner;
REVOKE UPDATE (created_at)
    ON auth.roles, auth.permissions,
       auth.user_role_bindings, auth.role_permissions
    FROM w2cpay_state_owner;
REVOKE UPDATE (updated_at)
    ON pricing.currencies, merchant.merchants, merchant.stores
    FROM w2cpay_state_owner;
REVOKE SELECT ON
    auth.permissions,
    auth.role_permissions,
    pricing.currencies,
    merchant.merchants,
    merchant.stores
FROM w2cpay_state_owner;

REVOKE USAGE ON SCHEMA merchant, pricing FROM w2cpay_state_owner;
REVOKE CREATE ON SCHEMA auth, merchant FROM w2cpay_state_owner;

-- Never restore the broad API capability removed by migration 000017.
REVOKE INSERT, UPDATE, DELETE ON TABLE
    merchant.merchants,
    merchant.stores,
    merchant.store_allowed_origins,
    merchant.store_ip_rules,
    merchant.api_keys
FROM w2cpay_api;
REVOKE INSERT ON audit.audit_logs FROM w2cpay_api;
REVOKE SELECT ON merchant.api_keys FROM w2cpay_api;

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
