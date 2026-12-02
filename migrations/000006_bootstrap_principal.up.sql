-- Move the one-shot initial-administrator function away from the normal API
-- capability. This additive migration supports databases whose 000001
-- migration was already applied before the bootstrap capability existed.

BEGIN;

DO $bootstrap_role$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_catalog.pg_roles
        WHERE rolname = 'w2cpay_bootstrap'
    ) THEN
        CREATE ROLE w2cpay_bootstrap
            NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION
            NOBYPASSRLS NOINHERIT;
    END IF;
END
$bootstrap_role$;

ALTER ROLE w2cpay_bootstrap
    NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION
    NOBYPASSRLS NOINHERIT;
ALTER ROLE w2cpay_bootstrap SET search_path = pg_catalog, auth, audit;

DO $remove_unexpected_membership$
DECLARE
    membership record;
BEGIN
    FOR membership IN
        SELECT granted.rolname AS granted_role
        FROM pg_catalog.pg_auth_members AS am
        JOIN pg_catalog.pg_roles AS granted ON granted.oid = am.roleid
        JOIN pg_catalog.pg_roles AS member ON member.oid = am.member
        WHERE member.rolname = 'w2cpay_bootstrap'
          AND granted.rolname IN (
              'w2cpay_table_owner',
              'w2cpay_state_owner',
              'w2cpay_api',
              'w2cpay_watcher',
              'w2cpay_worker',
              'w2cpay_readonly',
              'w2cpay_backup'
          )
    LOOP
        EXECUTE format(
            'REVOKE %I FROM w2cpay_bootstrap',
            membership.granted_role
        );
    END LOOP;
END
$remove_unexpected_membership$;

SET ROLE w2cpay_table_owner;

GRANT USAGE ON SCHEMA auth TO w2cpay_bootstrap;

RESET ROLE;
SET ROLE w2cpay_state_owner;

REVOKE ALL ON FUNCTION auth.bootstrap_initial_super_admin(
    uuid, text, text, text
) FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION auth.bootstrap_initial_super_admin(
    uuid, text, text, text
) FROM w2cpay_api;
GRANT EXECUTE ON FUNCTION auth.bootstrap_initial_super_admin(
    uuid, text, text, text
) TO w2cpay_bootstrap;

RESET ROLE;

COMMIT;
