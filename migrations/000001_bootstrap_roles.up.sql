-- W2C Crypto Pay database principals.
-- This migration must be run by PostgreSQL superuser or a dedicated migrator
-- with CREATEROLE. Passwords are deliberately not embedded in migrations.

DO $bootstrap$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'w2cpay_table_owner') THEN
        CREATE ROLE w2cpay_table_owner
            NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION
            NOBYPASSRLS NOINHERIT;
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'w2cpay_state_owner') THEN
        CREATE ROLE w2cpay_state_owner
            NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION
            NOBYPASSRLS NOINHERIT;
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'w2cpay_api') THEN
        CREATE ROLE w2cpay_api
            NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION
            NOBYPASSRLS NOINHERIT;
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'w2cpay_watcher') THEN
        CREATE ROLE w2cpay_watcher
            NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION
            NOBYPASSRLS NOINHERIT;
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'w2cpay_worker') THEN
        CREATE ROLE w2cpay_worker
            NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION
            NOBYPASSRLS NOINHERIT;
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'w2cpay_readonly') THEN
        CREATE ROLE w2cpay_readonly
            NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION
            NOBYPASSRLS NOINHERIT;
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'w2cpay_backup') THEN
        CREATE ROLE w2cpay_backup
            NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION
            NOBYPASSRLS NOINHERIT;
    END IF;
END
$bootstrap$;

-- Reassert the security attributes if a role existed before this migration.
ALTER ROLE w2cpay_table_owner
    NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT;
ALTER ROLE w2cpay_state_owner
    NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT;
ALTER ROLE w2cpay_api
    NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT;
ALTER ROLE w2cpay_watcher
    NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT;
ALTER ROLE w2cpay_worker
    NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT;
ALTER ROLE w2cpay_readonly
    NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT;
ALTER ROLE w2cpay_backup
    NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT;

-- A capability role is never a member of either privileged owner role.
DO $remove_owner_membership$
DECLARE
    membership record;
BEGIN
    FOR membership IN
        SELECT granted.rolname AS granted_role, member.rolname AS member_role
        FROM pg_catalog.pg_auth_members AS am
        JOIN pg_catalog.pg_roles AS granted ON granted.oid = am.roleid
        JOIN pg_catalog.pg_roles AS member ON member.oid = am.member
        WHERE granted.rolname IN ('w2cpay_table_owner', 'w2cpay_state_owner')
          AND member.rolname IN (
              'w2cpay_api', 'w2cpay_watcher', 'w2cpay_worker',
              'w2cpay_readonly', 'w2cpay_backup'
          )
    LOOP
        EXECUTE format(
            'REVOKE %I FROM %I',
            membership.granted_role,
            membership.member_role
        );
    END LOOP;
END
$remove_owner_membership$;

ALTER ROLE w2cpay_api SET search_path =
    pg_catalog, auth, merchant, pricing, wallet, payments, chain, infra, audit;
ALTER ROLE w2cpay_watcher SET search_path =
    pg_catalog, chain, wallet, payments, infra, audit;
ALTER ROLE w2cpay_worker SET search_path =
    pg_catalog, payments, infra, merchant, audit;
ALTER ROLE w2cpay_readonly SET search_path =
    pg_catalog, auth, merchant, pricing, wallet, payments, chain, infra, audit;
ALTER ROLE w2cpay_backup SET search_path = pg_catalog;
