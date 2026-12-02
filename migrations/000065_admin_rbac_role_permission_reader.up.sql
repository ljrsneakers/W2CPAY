-- STAGED (post-cutover) admin curated reader over the RBAC role -> permission model.
--
-- auth.roles / auth.permissions / auth.role_permissions (000002:129-152) are the
-- platform's RBAC DEFINITIONAL catalog: the set of roles (code / name / scope_type /
-- is_system), the set of permissions (code / description) and the many-to-many grant
-- matrix linking them (seeded and reconciled by 000005). This reader gives operators a
-- live, paginated, read-only AUDIT VIEW of that model -- "which role grants which
-- permissions, and at what scope" -- which is exactly the platform-configuration /
-- reference-catalog class already read under setting.read (currencies / chain assets /
-- rate pairs / rate sources / quote candidates / reconciliation findings / webhook
-- deliveries). The service layer asserts platform scope.
--
-- SCOPE (deliberately tight, PII-free). This reader exposes ONLY the definitional
-- model: role code / name / scope_type / is_system, and for each role the jsonb array
-- of granted permission codes + descriptions. It deliberately does NOT touch
-- auth.user_role_bindings, auth.users, or any admin-user identifier: user -> role
-- bindings are a separate, more sensitive surface (they name real admin principals and
-- carry per-binding scope) and are out of scope here. If operators later need a
-- binding-audit view, it must be built as its own reviewed reader, never smuggled in
-- through this one.
--
-- BOUNDARY / OWNERSHIP. All three RBAC tables are owned by w2cpay_table_owner (schema
-- auth is CREATE SCHEMA auth AUTHORIZATION w2cpay_table_owner at 000002:10; the tables
-- are created under SET ROLE w2cpay_table_owner at 000002:18), so a definer owned by
-- w2cpay_table_owner already holds SELECT on every projected column. Like 000060 /
-- 000061 this needs NO new persistent grant and NO transient CREATE-on-schema loan
-- (table_owner owns schema auth); the app pool needs only EXECUTE.
--
-- HONEST NOTE on why a definer here. Unlike 000058 / 000059 / 000061 / 000062 / 000063
-- (where NO admin runtime role could read the base table at all), w2cpay_api DOES retain
-- a direct SELECT on auth.roles / auth.permissions / auth.role_permissions (000004:33-37)
-- and USAGE on schema auth (000004:16). So the definer is NOT strictly required to punch
-- through a read barrier for the app pool. It is used anyway, for three deliberate
-- reasons: (1) it enforces the curated, UUID-free projection at the database boundary,
-- identical to the rest of the 000058-000063 forensic-reader family; (2) it keeps the
-- whole app-pool-calls-definer paradigm uniform; and (3) w2cpay_readonly can NOT read
-- these tables (000004 grants readonly neither SELECT on the RBAC catalog nor USAGE on
-- schema auth), so a readonly-pool reader would 42501 -- the definer serves the read
-- without granting readonly anything new. The projection excludes EVERY internal UUID
-- (roles.id -- surfaced only as the opaque cursor -- permissions.id, and the
-- role_permissions (role_id, permission_id) linkage), exposing roles and permissions
-- solely by their stable public codes.
--
-- GRAIN + CURSOR. The reader is at the ROLE grain: one row per role, carrying a jsonb
-- array of that role's granted permissions (code + description), a permission_count, and
-- the role's scope_type (the scope dimension the schema models -- role_permissions itself
-- carries no per-grant scope column, only created_at). Role grain is chosen over the
-- (role, permission) grain because role_permissions has a COMPOSITE primary key
-- (role_id, permission_id) with no single stable id to page on, whereas auth.roles has a
-- single uuid primary key -- so keyset paging mirrors 000060 / 000061 exactly: internal,
-- newest-first on roles.id, caller passes only (no-cursor flag, after-id, limit) and
-- never sees the raw id except as the opaque cursor text. The per-role permission array
-- is built by a LATERAL aggregate; roles with no grants correctly yield an empty array
-- and permission_count 0 (COALESCE, never dropped).
--
-- STAGING NOTE. This is migration 000065: it can only apply after the irreversible
-- 000055-000057 cutover AND after ReleaseSchemaMax is raised past 54
-- (internal/platform/migration/migration.go:34). It is therefore INERT in ordinary
-- deployments. The consuming Go endpoint is registered behind a default-OFF flag
-- (W2CPAY_RBAC_ROLE_PERMISSION_READ_ENABLED). Neither this function nor the endpoint has
-- any effect until
-- an owner performs the cutover and flips the flag. The always-run v54-live-catalog-audit
-- gate does not yet cover schema >54 definers, so an owner MUST security-review this
-- function (pinned search_path / role check / REVOKE PUBLIC / STABLE / no dynamic SQL /
-- curated projection excluding every internal UUID and all user bindings) before
-- activation. This migration adds NO RBAC seed change: it only READS the RBAC catalog and
-- reuses the already-seeded setting.read permission.

BEGIN;

SET ROLE w2cpay_table_owner;

-- Curated, read-only RBAC role -> permission model reader. Owned by w2cpay_table_owner
-- (which owns auth.roles / auth.permissions / auth.role_permissions and therefore holds
-- SELECT on every projected column); the app pool needs only EXECUTE. STABLE: pure read,
-- no writes and no row locks. Keyset paging is internal: newest-first on the roles uuid
-- primary key, so the caller passes only (no-cursor flag, after-id, limit) and never sees
-- the raw id except as the opaque cursor text returned alongside each row.
CREATE FUNCTION auth.admin_list_rbac_role_permissions_v1(
    p_no_cursor boolean,
    p_after_id uuid,
    p_limit integer
)
RETURNS TABLE (
    item jsonb,
    cursor_id text
)
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, auth, pg_temp
SET row_security = on
AS $function$
BEGIN
    IF NOT pg_catalog.pg_has_role(
        session_user,
        'w2cpay_api',
        'MEMBER'
    ) THEN
        RAISE EXCEPTION USING ERRCODE = '42501',
            MESSAGE = 'API runtime role required';
    END IF;

    IF p_no_cursor IS NULL THEN
        RAISE EXCEPTION USING ERRCODE = '22023',
            MESSAGE = 'cursor presence flag required';
    END IF;

    IF p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 10000 THEN
        RAISE EXCEPTION USING ERRCODE = '22023',
            MESSAGE = 'rbac role permission page limit must be between 1 and 10000';
    END IF;

    IF NOT p_no_cursor AND p_after_id IS NULL THEN
        RAISE EXCEPTION USING ERRCODE = '22023',
            MESSAGE = 'cursor position required when not on the first page';
    END IF;

    RETURN QUERY
    SELECT
        jsonb_build_object(
            'role_code', role_row.code,
            'role_name', role_row.name,
            'scope_type', role_row.scope_type,
            'is_system', role_row.is_system,
            'permission_count', granted.permission_count,
            'permissions', granted.permissions,
            'created_at', role_row.created_at,
            'updated_at', role_row.updated_at
        ) AS item,
        role_row.id::text AS cursor_id
    FROM auth.roles AS role_row
    CROSS JOIN LATERAL (
        SELECT
            COALESCE(
                jsonb_agg(
                    jsonb_build_object(
                        'permission_code', perm.code,
                        'permission_description', perm.description
                    )
                    ORDER BY perm.code
                ),
                '[]'::jsonb
            ) AS permissions,
            count(*)::integer AS permission_count
        FROM auth.role_permissions AS grant_row
        JOIN auth.permissions AS perm
          ON perm.id = grant_row.permission_id
        WHERE grant_row.role_id = role_row.id
    ) AS granted
    WHERE (p_no_cursor OR role_row.id < p_after_id)
    ORDER BY role_row.id DESC
    LIMIT p_limit;
END
$function$;

REVOKE ALL PRIVILEGES ON FUNCTION
    auth.admin_list_rbac_role_permissions_v1(boolean, uuid, integer)
FROM PUBLIC, w2cpay_state_owner, w2cpay_api, w2cpay_auth,
     w2cpay_bootstrap, w2cpay_watcher, w2cpay_worker,
     w2cpay_readonly, w2cpay_backup
CASCADE;

GRANT EXECUTE ON FUNCTION
    auth.admin_list_rbac_role_permissions_v1(boolean, uuid, integer)
TO w2cpay_api;

RESET ROLE;

COMMIT;
