-- Security-monotonic downgrade for versioned Tenant configuration/activation.
--
-- Quiesce Admin traffic before running. Mutation actions are disabled and
-- their live credentials invalidated. Version, response snapshots, action
-- rows and safe create-v2 semantics remain as retained evidence/capability.
-- This migration formally supports only 000019 -> 000018 -> 000019.

BEGIN;

SET ROLE w2cpay_state_owner;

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

WITH revoked AS (
    UPDATE auth.admin_step_up_grants AS grant_row
    SET status = CASE
        WHEN grant_row.expires_at <= statement_timestamp() THEN 'EXPIRED'
        ELSE 'REVOKED'
    END
    WHERE grant_row.status = 'ACTIVE'
      AND grant_row.action_code IN (
          'merchant.update_configuration',
          'merchant.activate',
          'store.update_configuration',
          'store.activate'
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
    'auth.mfa.step_up.tenant_v19_grant_downgrade',
    revoked.created_ip,
    jsonb_build_object(
        'challenge_id', revoked.challenge_id,
        'grant_id', revoked.id,
        'action_code', revoked.action_code,
        'resource_type', revoked.resource_type,
        'resource_id', revoked.resource_id,
        'terminal_status', revoked.status,
        'migration', '000019',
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
      AND challenge.action_code IN (
          'merchant.update_configuration',
          'merchant.activate',
          'store.update_configuration',
          'store.activate'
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
    'auth.mfa.step_up.tenant_v19_challenge_downgrade',
    invalidated.created_ip,
    jsonb_build_object(
        'challenge_id', invalidated.id,
        'action_code', invalidated.action_code,
        'resource_type', invalidated.resource_type,
        'resource_id', invalidated.resource_id,
        'terminal_status', invalidated.status,
        'migration', '000019',
        'direction', 'down'
    ),
    statement_timestamp()
FROM invalidated;

DROP FUNCTION merchant.update_admin_merchant_configuration(
    uuid, uuid, bytea, bytea, bytea, bytea,
    varchar, varchar, varchar, varchar, integer, bigint,
    text, inet, varchar, varchar
);
DROP FUNCTION merchant.activate_admin_merchant(
    uuid, uuid, bytea, bytea, bytea, bytea,
    varchar, bigint, text, inet, varchar, varchar
);
DROP FUNCTION merchant.update_admin_store_configuration(
    uuid, uuid, bytea, bytea, bytea, bytea,
    varchar, varchar, varchar, varchar, varchar, varchar,
    integer, integer, integer, bigint, text, inet, varchar, varchar
);
DROP FUNCTION merchant.activate_admin_store(
    uuid, uuid, bytea, bytea, bytea, bytea,
    varchar, varchar, bigint, text, inet, varchar, varchar
);
DROP FUNCTION merchant.execute_admin_tenant_configuration_command(
    varchar, uuid, uuid, bytea, bytea, bytea, bytea,
    varchar, varchar, varchar, varchar, varchar, varchar, varchar,
    integer, integer, integer, bigint, text, inet, varchar, varchar
);

RESET ROLE;
SET ROLE w2cpay_table_owner;

UPDATE auth.admin_step_up_actions
SET status = 'DISABLED',
    updated_at = statement_timestamp()
WHERE action_code IN (
    'merchant.update_configuration',
    'merchant.activate',
    'store.update_configuration',
    'store.activate'
);

REVOKE UPDATE (
    name, timezone, default_pricing_currency_id,
    default_markup_bps, status, version
) ON merchant.merchants FROM w2cpay_state_owner;

REVOKE UPDATE (
    name, domain, default_pricing_currency_id, matching_mode,
    invoice_ttl_seconds, late_payment_window_seconds,
    markup_bps, status, version
) ON merchant.stores FROM w2cpay_state_owner;

REVOKE UPDATE (created_at)
    ON auth.admin_step_up_actions FROM w2cpay_state_owner;

-- Never restore arbitrary API DML. Safe create-v2 remains the only Tenant
-- mutation capability after this downgrade.
REVOKE INSERT, UPDATE, DELETE ON TABLE
    merchant.merchants,
    merchant.stores,
    merchant.store_allowed_origins,
    merchant.store_ip_rules,
    merchant.api_keys
FROM w2cpay_api;
REVOKE INSERT ON audit.audit_logs FROM w2cpay_api;

DO $reassert_v19_down_column_denials$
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
        )
        INTO v_columns
        FROM pg_catalog.pg_attribute AS attribute
        WHERE attribute.attrelid = v_relation
          AND attribute.attnum > 0
          AND NOT attribute.attisdropped;
        EXECUTE format(
            'REVOKE INSERT (%1$s), UPDATE (%1$s) ON TABLE %2$s FROM w2cpay_api',
            v_columns,
            v_relation
        );
    END LOOP;

    SELECT string_agg(
        quote_ident(attribute.attname),
        ', ' ORDER BY attribute.attnum
    )
    INTO v_columns
    FROM pg_catalog.pg_attribute AS attribute
    WHERE attribute.attrelid = 'audit.audit_logs'::regclass
      AND attribute.attnum > 0
      AND NOT attribute.attisdropped;
    EXECUTE format(
        'REVOKE INSERT (%s) ON audit.audit_logs FROM w2cpay_api',
        v_columns
    );
END
$reassert_v19_down_column_denials$;

RESET ROLE;

COMMIT;
