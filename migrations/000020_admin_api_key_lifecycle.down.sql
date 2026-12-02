-- Security-monotonic downgrade for the administrator API Key lifecycle.
--
-- Quiesce Admin API traffic before applying. This migration disables only the
-- v20 mutation capability. API Key rows, encrypted material, lifecycle state,
-- constraints, receipts, immutable snapshots, Audit and action registry rows
-- remain as evidence. Formally supported cycle: 000020 -> 000019 -> 000020.

BEGIN;

SET ROLE w2cpay_state_owner;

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

REVOKE ALL PRIVILEGES ON FUNCTION
    merchant.required_api_key_kek_versions()
FROM PUBLIC, w2cpay_state_owner, w2cpay_api, w2cpay_auth,
     w2cpay_bootstrap, w2cpay_watcher, w2cpay_worker,
     w2cpay_readonly, w2cpay_backup
CASCADE;

REVOKE ALL PRIVILEGES ON FUNCTION
    merchant.execute_admin_api_key_command(
        varchar, uuid, uuid, bytea, bytea, bytea, bytea,
        varchar, varchar, uuid, uuid, uuid, uuid, varchar,
        bytea, bytea, integer, integer, bytea, varchar,
        text[], cidr[], timestamptz, bigint,
        text, inet, varchar, varchar
    )
FROM PUBLIC, w2cpay_state_owner, w2cpay_api, w2cpay_auth,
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
      AND grant_row.action_code IN ('api_key.create', 'api_key.revoke')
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
    'auth.mfa.step_up.api_key_v20_grant_downgrade',
    revoked.created_ip,
    jsonb_build_object(
        'challenge_id', revoked.challenge_id,
        'grant_id', revoked.id,
        'action_code', revoked.action_code,
        'resource_type', revoked.resource_type,
        'resource_id', revoked.resource_id,
        'terminal_status', revoked.status,
        'migration', '000020',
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
      AND challenge.action_code IN ('api_key.create', 'api_key.revoke')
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
    'auth.mfa.step_up.api_key_v20_challenge_downgrade',
    invalidated.created_ip,
    jsonb_build_object(
        'challenge_id', invalidated.id,
        'action_code', invalidated.action_code,
        'resource_type', invalidated.resource_type,
        'resource_id', invalidated.resource_id,
        'terminal_status', invalidated.status,
        'migration', '000020',
        'direction', 'down'
    ),
    statement_timestamp()
FROM invalidated;

DROP FUNCTION merchant.create_admin_api_key(
    uuid, uuid, bytea, bytea, bytea, bytea,
    varchar, varchar, uuid, uuid, uuid, uuid,
    varchar, bytea, bytea, integer, integer,
    bytea, character, text[], cidr[],
    timestamptz, text, inet, varchar, varchar
);
DROP FUNCTION merchant.revoke_admin_api_key(
    uuid, uuid, bytea, bytea, bytea, bytea,
    varchar, varchar, varchar, bigint,
    text, inet, varchar, varchar
);
DROP FUNCTION merchant.required_api_key_kek_versions();
DROP FUNCTION merchant.execute_admin_api_key_command(
    varchar, uuid, uuid, bytea, bytea, bytea, bytea,
    varchar, varchar, uuid, uuid, uuid, uuid, varchar,
    bytea, bytea, integer, integer, bytea, varchar,
    text[], cidr[], timestamptz, bigint,
    text, inet, varchar, varchar
);

RESET ROLE;
SET ROLE w2cpay_table_owner;

-- Security-monotonic downgrade: the v20 command functions are removed below,
-- but the credential-pollution predicate and the validated Audit CHECK remain
-- in place. Refuse the downgrade if that retained floor has been weakened.
DO $retain_v20_audit_credential_floor$
BEGIN
    IF pg_catalog.to_regprocedure(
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
             AND NOT constraint_row.condeferrable
             AND NOT constraint_row.condeferred
       )
    THEN
        RAISE EXCEPTION USING ERRCODE = '55000',
            MESSAGE =
                'API Key Audit credential-pollution floor is missing';
    END IF;
END
$retain_v20_audit_credential_floor$;

UPDATE auth.admin_step_up_actions
SET status = 'DISABLED',
    updated_at = statement_timestamp()
WHERE (action_code, resource_type) IN (
    ('api_key.create', 'STORE'),
    ('api_key.revoke', 'API_KEY')
);

REVOKE INSERT, UPDATE, DELETE ON TABLE merchant.api_keys
FROM w2cpay_state_owner;
REVOKE SELECT ON TABLE merchant.api_keys FROM w2cpay_state_owner;
REVOKE EXECUTE ON FUNCTION
    infra.is_canonical_api_key_allowed_ips(cidr[])
FROM w2cpay_state_owner;

DO $revoke_v20_state_owner_api_key_columns$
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
        'ON TABLE merchant.api_keys FROM w2cpay_state_owner',
        v_columns
    );
END
$revoke_v20_state_owner_api_key_columns$;

REVOKE CREATE ON SCHEMA merchant FROM w2cpay_state_owner;

-- A downgrade must never reopen the original arbitrary API DML or secret
-- projection, including stale column-level grants.
REVOKE INSERT, UPDATE, DELETE ON TABLE merchant.api_keys
FROM w2cpay_api;
REVOKE SELECT ON TABLE merchant.api_keys FROM w2cpay_api;

DO $reassert_v20_down_api_key_denials$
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
$reassert_v20_down_api_key_denials$;

GRANT SELECT (
    id, merchant_id, store_id, key_id, secret_fingerprint,
    permissions, allowed_ips, status, expires_at, last_used_at,
    revoked_at, version, created_at, updated_at
) ON TABLE merchant.api_keys TO w2cpay_api;

RESET ROLE;

COMMIT;
