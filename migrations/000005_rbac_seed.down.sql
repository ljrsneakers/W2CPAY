-- Remove the seeded RBAC catalog. This rollback deliberately removes bindings
-- to the reserved system roles, while retaining users and their legacy role
-- marker so a later re-apply can safely backfill the binding again.

BEGIN;

SET ROLE w2cpay_state_owner;

DROP FUNCTION IF EXISTS auth.bootstrap_initial_super_admin(uuid, text, text, text);

RESET ROLE;
SET ROLE w2cpay_table_owner;

DROP TRIGGER IF EXISTS trg_user_role_bindings_scope
    ON auth.user_role_bindings;
DROP FUNCTION IF EXISTS auth.guard_user_role_binding_scope();

-- Restore exactly the runtime grants that migration 000004 provided.
GRANT SELECT, INSERT ON auth.users TO w2cpay_api;
GRANT UPDATE (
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
) ON auth.users TO w2cpay_api;
GRANT SELECT, INSERT, UPDATE ON
    auth.roles,
    auth.permissions,
    auth.role_permissions,
    auth.user_role_bindings
TO w2cpay_api;

REVOKE INSERT ON auth.users FROM w2cpay_state_owner;
REVOKE SELECT ON auth.roles, auth.user_role_bindings
    FROM w2cpay_state_owner;
REVOKE INSERT ON auth.user_role_bindings FROM w2cpay_state_owner;

DELETE FROM auth.user_role_bindings AS urb
USING auth.roles AS r
WHERE urb.role_id = r.id
  AND r.code IN (
      'SUPER_ADMIN',
      'PLATFORM_OPERATOR',
      'MERCHANT_ADMIN',
      'MERCHANT_FINANCE',
      'MERCHANT_DEVELOPER',
      'MERCHANT_VIEWER'
  );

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

DELETE FROM auth.roles
WHERE code IN (
    'SUPER_ADMIN',
    'PLATFORM_OPERATOR',
    'MERCHANT_ADMIN',
    'MERCHANT_FINANCE',
    'MERCHANT_DEVELOPER',
    'MERCHANT_VIEWER'
);

-- Preserve a permission if an independently created role still references it.
DELETE FROM auth.permissions AS p
WHERE p.code IN (
    'merchant.read',
    'merchant.write',
    'store.read',
    'store.write',
    'invoice.read',
    'invoice.manual_confirm',
    'invoice.cancel',
    'wallet.read',
    'wallet.write',
    'webhook.read',
    'webhook.retry',
    'api_key.read',
    'api_key.create',
    'api_key.revoke',
    'audit.read',
    'setting.read',
    'setting.write'
)
AND NOT EXISTS (
    SELECT 1
    FROM auth.role_permissions AS rp
    WHERE rp.permission_id = p.id
);

RESET ROLE;

COMMIT;
