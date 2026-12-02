-- STAGED (post-cutover) admin curated reader over infra.system_settings.
--
-- infra.system_settings (000002:1137-1158) is the scoped key/value configuration
-- store. Each row carries a scope (PLATFORM / MERCHANT / STORE), a setting_key, a
-- jsonb setting_value, and an is_encrypted boolean. When is_encrypted is true the
-- setting_value column holds CIPHERTEXT / secret material and key_version records
-- the envelope key generation (ck_system_settings_encryption enforces
-- is_encrypted <-> key_version presence). This is therefore a SENSITIVE surface:
-- returning setting_value for an encrypted row would leak secret material, and
-- returning key_version would leak encryption metadata useful to an attacker.
--
-- SAFETY-CRITICAL CURATION -- the value mask is enforced INSIDE this definer, never
-- in Go, so no application bug can ever cross ciphertext out of the database:
--   * setting_value is projected as JSON null for EVERY row where is_encrypted is
--     true. The encrypted ciphertext is never selected into the result.
--   * setting_value is ADDITIONALLY masked (projected NULL) for any is_encrypted =
--     false row whose setting_key matches a conservative credential/URL-shaped
--     denylist (secret / password / token / credential / private / api_key / hmac /
--     salt / kms / dek / kek / signing / cipher / nonce / dsn / conn(ection)_str /
--     webhook / callback / endpoint / url / uri). infra.system_settings has NO seed
--     rows in the migrations, so no concrete key list can be enumerated; this
--     pattern is the principled generalization of "when in doubt, mask the value".
--   * The single boolean value_withheld drives the mask: setting_value is NULL
--     exactly when value_withheld is true, and value_withheld is true whenever
--     is_encrypted is true. Encrypted values are thus structurally impossible to
--     project.
--   * key_version (envelope key generation), updated_by, scope_id and the primary
--     key id are all EXCLUDED from the projection (encryption metadata / internal
--     UUIDs); id appears only as the opaque keyset cursor text, never in item.
--
-- Unlike the 000058 / 000060 / 000062 readers -- where NO admin runtime role could
-- read the underlying table at all -- w2cpay_api DOES hold direct SELECT (and
-- INSERT/UPDATE) on infra.system_settings (000004:66, never revoked). The definer
-- here is therefore not an access-boundary workaround but a DEFENSE-IN-DEPTH
-- projection guard: it forces the is_encrypted -> NULL masking to happen inside SQL
-- under the definer's curated projection, so ciphertext can never leave the
-- database even through a Go-layer mistake. The app pool needs only EXECUTE.
--
-- OWNERSHIP. Like 000060/000058 (and unlike the money-path 000059 checkout reader),
-- this reader is owned by w2cpay_table_owner, which owns infra.system_settings
-- (created under SET ROLE w2cpay_table_owner at 000002:18, RESET ROLE at 000002:1167)
-- and therefore already holds SELECT on every column, encrypted ones included. No
-- new persistent grant is required and no transient object is created: the app pool
-- needs only EXECUTE. STABLE: pure read, no writes and no row locks. Keyset paging
-- is internal: newest-first on the uuid_v7 primary key, so the caller passes only
-- (no-cursor flag, after-id, limit) and never sees the raw id except as the opaque
-- cursor text returned alongside each row.
--
-- STAGING NOTE. This is migration 000066: it can only apply after the irreversible
-- 000055-000057 cutover AND after ReleaseSchemaMax is raised past 54
-- (internal/platform/migration/migration.go). It is therefore INERT in ordinary
-- deployments. The consuming Go endpoint is registered behind a default-OFF flag
-- (W2CPAY_SYSTEM_SETTING_READ_ENABLED). Neither this function nor the endpoint has
-- any effect until an owner performs the cutover and flips the flag. The always-run
-- v54-live-catalog-audit gate does not yet cover schema >54 definers, so an owner
-- MUST security-review this function (pinned search_path / role check / REVOKE
-- PUBLIC / STABLE / no dynamic SQL / curated projection / is_encrypted value mask)
-- before activation.

BEGIN;

SET ROLE w2cpay_table_owner;

-- Curated, read-only, scope-neutral system-settings reader. Owned by
-- w2cpay_table_owner (which owns infra.system_settings and therefore holds SELECT
-- on every column); the app pool needs only EXECUTE. STABLE: pure read, no writes
-- and no row locks. Keyset paging is internal: newest-first on the uuid_v7 primary
-- key, so the caller passes only (no-cursor flag, after-id, limit) and never sees
-- the raw id except as the opaque cursor text returned alongside each row.
--
-- The value mask is the safety-critical core of this function: value_withheld is
-- computed once (is_encrypted OR a credential/URL-shaped key match) and the CASE
-- projects setting_value as NULL whenever value_withheld is true, so an encrypted
-- setting_value is never selected into the result under any path.
CREATE FUNCTION infra.admin_list_system_settings_v1(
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
SET search_path = pg_catalog, infra, pg_temp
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
            MESSAGE = 'system setting page limit must be between 1 and 10000';
    END IF;

    IF NOT p_no_cursor AND p_after_id IS NULL THEN
        RAISE EXCEPTION USING ERRCODE = '22023',
            MESSAGE = 'cursor position required when not on the first page';
    END IF;

    RETURN QUERY
    WITH windowed AS (
        SELECT
            setting.id AS id,
            setting.scope_type AS scope_type,
            setting.setting_key AS setting_key,
            setting.is_encrypted AS is_encrypted,
            setting.version AS version,
            setting.updated_at AS updated_at,
            setting.setting_value AS setting_value,
            (
                setting.is_encrypted
                OR pg_catalog.lower(setting.setting_key) ~
                    '(secret|password|passwd|token|credential|private|api[_-]?key|apikey|signing|hmac|salt|kms|dek|kek|cipher|nonce|dsn|conn[_-]?str|connection[_-]?str|webhook|callback|endpoint|url|uri)'
            ) AS value_withheld
        FROM infra.system_settings AS setting
        WHERE (p_no_cursor OR setting.id < p_after_id)
        ORDER BY setting.id DESC
        LIMIT p_limit
    )
    SELECT
        jsonb_build_object(
            'scope_type', windowed.scope_type,
            'setting_key', windowed.setting_key,
            'is_encrypted', windowed.is_encrypted,
            'value_withheld', windowed.value_withheld,
            'setting_value',
                CASE
                    WHEN windowed.value_withheld THEN NULL::jsonb
                    ELSE windowed.setting_value
                END,
            'version', windowed.version,
            'updated_at', windowed.updated_at
        ) AS item,
        windowed.id::text AS cursor_id
    FROM windowed
    ORDER BY windowed.id DESC;
END
$function$;

REVOKE ALL PRIVILEGES ON FUNCTION
    infra.admin_list_system_settings_v1(boolean, uuid, integer)
FROM PUBLIC, w2cpay_state_owner, w2cpay_api, w2cpay_auth,
     w2cpay_bootstrap, w2cpay_watcher, w2cpay_worker,
     w2cpay_readonly, w2cpay_backup
CASCADE;

GRANT EXECUTE ON FUNCTION
    infra.admin_list_system_settings_v1(boolean, uuid, integer)
TO w2cpay_api;

RESET ROLE;

COMMIT;
