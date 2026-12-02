-- Seed the application RBAC catalog.
--
-- System roles are authoritative: rerunning this migration reconciles their
-- grants to the matrix below. Route-level authorization must additionally
-- enforce merchant scope. High-risk actions such as invoice.manual_confirm
-- still require chain verification, a reason, audit logging, and MFA step-up;
-- possession of the permission alone is never sufficient.

BEGIN;

SET ROLE w2cpay_table_owner;

INSERT INTO auth.permissions (code, description)
VALUES
    ('merchant.read', 'View merchant profiles and status'),
    ('merchant.write', 'Create or update merchant profiles and status'),
    ('store.read', 'View stores and their non-secret configuration'),
    ('store.write', 'Create or update stores and their configuration'),
    ('invoice.read', 'View payment intents, invoices, and allocated transactions'),
    ('invoice.manual_confirm', 'Request a verified manual invoice confirmation'),
    ('invoice.cancel', 'Cancel an eligible unfunded invoice'),
    ('wallet.read', 'View public wallet addresses, assignments, and health'),
    ('wallet.write', 'Create or update public wallet address configuration'),
    ('webhook.read', 'View webhook endpoints and delivery history'),
    ('webhook.retry', 'Retry an eligible webhook delivery'),
    ('api_key.read', 'View API key identifiers, status, and fingerprints'),
    ('api_key.create', 'Create an API key and receive its secret once'),
    ('api_key.revoke', 'Revoke an API key'),
    ('audit.read', 'View audit records within the authorized scope'),
    ('setting.read', 'View platform system settings'),
    ('setting.write', 'Update platform system settings')
ON CONFLICT (code) DO UPDATE
SET description = EXCLUDED.description;

INSERT INTO auth.roles (code, name, scope_type, is_system)
VALUES
    ('SUPER_ADMIN', 'Super Admin', 'PLATFORM', true),
    ('PLATFORM_OPERATOR', 'Platform Operator', 'PLATFORM', true),
    ('MERCHANT_ADMIN', 'Merchant Admin', 'MERCHANT', true),
    ('MERCHANT_FINANCE', 'Merchant Finance', 'MERCHANT', true),
    ('MERCHANT_DEVELOPER', 'Merchant Developer', 'MERCHANT', true),
    ('MERCHANT_VIEWER', 'Merchant Viewer', 'MERCHANT', true)
ON CONFLICT (code) DO UPDATE
SET name = EXCLUDED.name,
    scope_type = EXCLUDED.scope_type,
    is_system = EXCLUDED.is_system,
    updated_at = clock_timestamp();

-- The matrix follows least privilege:
--   SUPER_ADMIN       every permission.
--   PLATFORM_OPERATOR every permission except changing system settings.
--   MERCHANT_ADMIN    every merchant-scoped permission; no platform settings.
--   MERCHANT_FINANCE  invoice operations plus related read/audit access.
--   MERCHANT_DEVELOPER integration reads, webhook retry, and API-key lifecycle.
--   MERCHANT_VIEWER   read-only merchant, store, invoice, wallet, webhook,
--                     API-key metadata, and audit access.
--
-- Clear grants on these reserved system roles first so a rerun converges to
-- this exact matrix instead of preserving an accidental privilege escalation.
DELETE FROM auth.role_permissions AS rp
USING auth.roles AS r
WHERE rp.role_id = r.id
  AND r.code IN (
      'SUPER_ADMIN',
      'PLATFORM_OPERATOR',
      'MERCHANT_ADMIN',
      'MERCHANT_FINANCE',
      'MERCHANT_DEVELOPER',
      'MERCHANT_VIEWER'
  );

WITH seeded_permissions(code) AS (
    VALUES
        ('merchant.read'),
        ('merchant.write'),
        ('store.read'),
        ('store.write'),
        ('invoice.read'),
        ('invoice.manual_confirm'),
        ('invoice.cancel'),
        ('wallet.read'),
        ('wallet.write'),
        ('webhook.read'),
        ('webhook.retry'),
        ('api_key.read'),
        ('api_key.create'),
        ('api_key.revoke'),
        ('audit.read'),
        ('setting.read'),
        ('setting.write')
),
role_matrix(role_code, permission_code) AS (
    SELECT 'SUPER_ADMIN', code
    FROM seeded_permissions

    UNION ALL

    SELECT 'PLATFORM_OPERATOR', code
    FROM seeded_permissions
    WHERE code <> 'setting.write'

    UNION ALL

    SELECT 'MERCHANT_ADMIN', code
    FROM seeded_permissions
    WHERE code NOT LIKE 'setting.%'

    UNION ALL

    SELECT 'MERCHANT_FINANCE', code
    FROM seeded_permissions
    WHERE code IN (
        'merchant.read',
        'store.read',
        'invoice.read',
        'invoice.manual_confirm',
        'invoice.cancel',
        'wallet.read',
        'webhook.read',
        'audit.read'
    )

    UNION ALL

    SELECT 'MERCHANT_DEVELOPER', code
    FROM seeded_permissions
    WHERE code IN (
        'merchant.read',
        'store.read',
        'invoice.read',
        'wallet.read',
        'webhook.read',
        'webhook.retry',
        'api_key.read',
        'api_key.create',
        'api_key.revoke'
    )

    UNION ALL

    SELECT 'MERCHANT_VIEWER', code
    FROM seeded_permissions
    WHERE code IN (
        'merchant.read',
        'store.read',
        'invoice.read',
        'wallet.read',
        'webhook.read',
        'api_key.read',
        'audit.read'
    )
)
INSERT INTO auth.role_permissions (role_id, permission_id)
SELECT r.id, p.id
FROM role_matrix AS m
JOIN auth.roles AS r
  ON r.code = m.role_code
JOIN auth.permissions AS p
  ON p.code = m.permission_code
ON CONFLICT (role_id, permission_id) DO NOTHING;

-- Upgrade administrators created by the pre-RBAC bootstrap command. Only a
-- binding inserted by this migration receives a backfill audit record.
WITH inserted AS (
    INSERT INTO auth.user_role_bindings (
        user_id,
        role_id,
        merchant_id,
        scope
    )
    SELECT
        u.id,
        r.id,
        NULL,
        '{}'::jsonb
    FROM auth.users AS u
    CROSS JOIN auth.roles AS r
    WHERE u.role = 'SUPER_ADMIN'
      AND r.code = 'SUPER_ADMIN'
      AND r.scope_type = 'PLATFORM'
      AND r.is_system
    ON CONFLICT DO NOTHING
    RETURNING user_id
)
INSERT INTO audit.audit_logs (
    user_id,
    action,
    resource_type,
    resource_id,
    new_data,
    reason,
    request_id
)
SELECT
    NULL,
    'auth.rbac.legacy_super_admin_backfilled',
    'user',
    u.id,
    jsonb_build_object(
        'role_code', 'SUPER_ADMIN',
        'mfa_enabled', u.two_factor_enabled,
        'migration', '000005'
    ),
    'RBAC migration backfill',
    'migration:000005'
FROM inserted AS i
JOIN auth.users AS u ON u.id = i.user_id;

CREATE OR REPLACE FUNCTION auth.guard_user_role_binding_scope()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, auth, pg_temp
AS $function$
DECLARE
    bound_scope_type text;
BEGIN
    SELECT r.scope_type
    INTO bound_scope_type
    FROM auth.roles AS r
    WHERE r.id = NEW.role_id;

    IF bound_scope_type IS NULL THEN
        RAISE EXCEPTION USING
            ERRCODE = '23503',
            MESSAGE = 'role binding references an unknown role',
            CONSTRAINT = 'fk_user_role_binding_role';
    END IF;
    IF (bound_scope_type = 'PLATFORM' AND NEW.merchant_id IS NOT NULL)
       OR (bound_scope_type = 'MERCHANT' AND NEW.merchant_id IS NULL) THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'role binding scope does not match its merchant scope',
            CONSTRAINT = 'ck_user_role_binding_role_scope';
    END IF;
    RETURN NEW;
END
$function$;

REVOKE ALL ON FUNCTION auth.guard_user_role_binding_scope() FROM PUBLIC;
DROP TRIGGER IF EXISTS trg_user_role_bindings_scope
    ON auth.user_role_bindings;
CREATE TRIGGER trg_user_role_bindings_scope
BEFORE INSERT OR UPDATE OF role_id, merchant_id
ON auth.user_role_bindings
FOR EACH ROW
EXECUTE FUNCTION auth.guard_user_role_binding_scope();

-- The bootstrap function is owned by the narrowly privileged NOLOGIN state
-- owner. Migration 000006 transfers EXECUTE to a CLI-only capability before
-- runtime services can start; this migration remains upgrade-compatible with
-- installations whose 000001 migration predates that capability.
GRANT SELECT, INSERT ON auth.users TO w2cpay_state_owner;
GRANT SELECT ON auth.roles, auth.user_role_bindings TO w2cpay_state_owner;
GRANT INSERT ON auth.user_role_bindings TO w2cpay_state_owner;
GRANT CREATE ON SCHEMA auth TO w2cpay_state_owner;

RESET ROLE;
SET ROLE w2cpay_state_owner;

CREATE OR REPLACE FUNCTION auth.bootstrap_initial_super_admin(
    p_user_id uuid,
    p_username text,
    p_email text,
    p_password_hash text
)
RETURNS uuid
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, auth, audit, pg_temp
AS $function$
DECLARE
    normalized_username text := lower(btrim(p_username));
    normalized_email text := lower(btrim(p_email));
    super_admin_role_id uuid;
BEGIN
    IF p_user_id IS NULL
       OR normalized_username IS NULL
       OR normalized_email IS NULL
       OR p_password_hash IS NULL
       OR normalized_username !~ '^[a-z0-9._-]{3,64}$'
       OR char_length(normalized_email) NOT BETWEEN 3 AND 254
       OR normalized_email !~ '^[^[:space:]@]+@[^[:space:]@]+$'
       OR char_length(p_password_hash) NOT BETWEEN 64 AND 512
       OR p_password_hash NOT LIKE '$argon2id$v=19$%' THEN
        RAISE EXCEPTION USING
            ERRCODE = '22023',
            MESSAGE = 'invalid initial administrator input',
            CONSTRAINT = 'ck_initial_super_admin_input';
    END IF;

    PERFORM pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtext('w2cpay:init-admin')
    );

    SELECT r.id
    INTO super_admin_role_id
    FROM auth.roles AS r
    WHERE r.code = 'SUPER_ADMIN'
      AND r.scope_type = 'PLATFORM'
      AND r.is_system;

    IF super_admin_role_id IS NULL THEN
        RAISE EXCEPTION USING
            ERRCODE = '55000',
            MESSAGE = 'system SUPER_ADMIN role is unavailable',
            CONSTRAINT = 'ck_initial_super_admin_role';
    END IF;

    IF EXISTS (
        SELECT 1
        FROM auth.users AS u
        LEFT JOIN auth.user_role_bindings AS urb
          ON urb.user_id = u.id
         AND urb.merchant_id IS NULL
         AND urb.role_id = super_admin_role_id
        WHERE urb.id IS NOT NULL OR u.role = 'SUPER_ADMIN'
    ) THEN
        RAISE EXCEPTION USING
            ERRCODE = '23505',
            MESSAGE = 'an initial super administrator already exists',
            CONSTRAINT = 'uq_initial_super_admin';
    END IF;

    INSERT INTO auth.users (
        id,
        username,
        email,
        password_hash,
        role,
        status,
        two_factor_enabled,
        failed_login_count,
        created_at,
        updated_at
    )
    VALUES (
        p_user_id,
        normalized_username,
        normalized_email,
        p_password_hash,
        'SUPER_ADMIN',
        'ACTIVE',
        false,
        0,
        clock_timestamp(),
        clock_timestamp()
    );

    INSERT INTO auth.user_role_bindings (
        user_id,
        role_id,
        merchant_id,
        scope
    )
    VALUES (
        p_user_id,
        super_admin_role_id,
        NULL,
        '{}'::jsonb
    );

    INSERT INTO audit.audit_logs (
        user_id,
        action,
        resource_type,
        resource_id,
        new_data,
        reason
    )
    VALUES (
        NULL,
        'auth.initial_admin.created',
        'user',
        p_user_id,
        jsonb_build_object(
            'username', normalized_username,
            'email', normalized_email,
            'role_code', 'SUPER_ADMIN',
            'mfa_enabled', false
        ),
        'Initial bootstrap; MFA enrollment is still required'
    );

    RETURN p_user_id;
END
$function$;

REVOKE ALL ON FUNCTION auth.bootstrap_initial_super_admin(
    uuid, text, text, text
) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION auth.bootstrap_initial_super_admin(
    uuid, text, text, text
) TO w2cpay_api;

RESET ROLE;
SET ROLE w2cpay_table_owner;

REVOKE CREATE ON SCHEMA auth FROM w2cpay_state_owner;

-- Revoke table and column grants inherited from migration 000004. Authentication
-- and role administration must be exposed later through separately reviewed
-- narrow functions, never by arbitrary runtime SQL.
REVOKE ALL PRIVILEGES ON
    auth.users,
    auth.roles,
    auth.permissions,
    auth.role_permissions,
    auth.user_role_bindings
FROM w2cpay_api;
REVOKE UPDATE (
    username,
    email,
    password_hash,
    role,
    status,
    two_factor_enabled,
    failed_login_count,
    locked_until,
    last_login_ip,
    last_login_at,
    updated_at
) ON auth.users FROM w2cpay_api;
GRANT SELECT (
    id,
    username,
    email,
    role,
    status,
    two_factor_enabled,
    failed_login_count,
    locked_until,
    last_login_ip,
    last_login_at,
    created_at,
    updated_at
) ON auth.users TO w2cpay_api;
GRANT SELECT ON
    auth.roles,
    auth.permissions,
    auth.role_permissions,
    auth.user_role_bindings
TO w2cpay_api;

RESET ROLE;

COMMIT;
