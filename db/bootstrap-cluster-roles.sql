\set ON_ERROR_STOP on

-- Prepare cluster-scoped W2C roles before pg_restore.
--
-- Run this script as a PostgreSQL superuser (or an equivalently privileged
-- cluster administrator) against any database in the target cluster. Roles
-- are cluster objects, so the selected database is not otherwise modified.
--
-- This script intentionally does not:
--   * create runtime LOGIN roles or passwords;
--   * grant database/schema/table/function privileges;
--   * change object ownership or direct ACLs; or
--   * remove the ten exact, safely attributed capability grants to matching
--     runtime LOGINs or safe finality-attestor grants to purpose-specific
--     finality LOGINs, or the non-inheriting Matcher identity bridge.
--
-- It is safe to run repeatedly. A managed role is never allowed to be a
-- member of another role, because SET ROLE membership could turn a narrow
-- capability into an escalation bridge. Any membership touching a managed
-- owner, capability, or existing runtime LOGIN is removed unless it is one of
-- the ten exact matching mappings, the v25 finality-attestor mapping
-- pattern, with ADMIN FALSE, INHERIT TRUE, SET FALSE, or the exact
-- w2cpay_watcher -> w2cpay_matcher identity bridge with inheritance and SET
-- both disabled.
--
-- Object ACLs are database-local and are intentionally not normalized here:
-- this cluster bootstrap may be rerun while another database already has the
-- legitimate v25 grants. The controlled restore preflight fail-closes on any
-- unexpected w2cpay_finality_attestor ACL or ownership in its exact target
-- database. A dedicated W2C PostgreSQL cluster remains strongly recommended.

BEGIN;

-- Do not resolve helper functions through a database-controlled schema.
SET LOCAL search_path = pg_catalog;

DO $create_w2cpay_cluster_roles$
DECLARE
    role_name text;
BEGIN
    FOREACH role_name IN ARRAY ARRAY[
        'w2cpay_table_owner',
        'w2cpay_state_owner',
        'w2cpay_api',
        'w2cpay_auth',
        'w2cpay_bootstrap',
        'w2cpay_watcher',
        'w2cpay_worker',
        'w2cpay_rate_ingestor',
        'w2cpay_matcher',
        'w2cpay_reconciler',
        'w2cpay_finality_attestor',
        'w2cpay_readonly',
        'w2cpay_backup'
    ]
    LOOP
        IF NOT EXISTS (
            SELECT 1
            FROM pg_catalog.pg_roles
            WHERE rolname = role_name
        ) THEN
            EXECUTE format(
                'CREATE ROLE %I ' ||
                'NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE ' ||
                'NOREPLICATION NOBYPASSRLS',
                role_name
            );
        END IF;
    END LOOP;
END
$create_w2cpay_cluster_roles$;

-- Reassert every security-relevant attribute. PASSWORD NULL prevents a role
-- that was previously LOGIN-capable from retaining a reusable verifier.
ALTER ROLE w2cpay_table_owner
    NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION
    NOBYPASSRLS CONNECTION LIMIT -1 PASSWORD NULL VALID UNTIL 'infinity';
ALTER ROLE w2cpay_state_owner
    NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION
    NOBYPASSRLS CONNECTION LIMIT -1 PASSWORD NULL VALID UNTIL 'infinity';
ALTER ROLE w2cpay_api
    NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION
    NOBYPASSRLS CONNECTION LIMIT -1 PASSWORD NULL VALID UNTIL 'infinity';
ALTER ROLE w2cpay_auth
    NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION
    NOBYPASSRLS CONNECTION LIMIT -1 PASSWORD NULL VALID UNTIL 'infinity';
ALTER ROLE w2cpay_bootstrap
    NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION
    NOBYPASSRLS CONNECTION LIMIT -1 PASSWORD NULL VALID UNTIL 'infinity';
ALTER ROLE w2cpay_watcher
    NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION
    NOBYPASSRLS CONNECTION LIMIT -1 PASSWORD NULL VALID UNTIL 'infinity';
ALTER ROLE w2cpay_worker
    NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION
    NOBYPASSRLS CONNECTION LIMIT -1 PASSWORD NULL VALID UNTIL 'infinity';
ALTER ROLE w2cpay_rate_ingestor
    NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION
    NOBYPASSRLS CONNECTION LIMIT -1 PASSWORD NULL VALID UNTIL 'infinity';
ALTER ROLE w2cpay_matcher
    NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION
    NOBYPASSRLS CONNECTION LIMIT -1 PASSWORD NULL VALID UNTIL 'infinity';
ALTER ROLE w2cpay_reconciler
    NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION
    NOBYPASSRLS CONNECTION LIMIT -1 PASSWORD NULL VALID UNTIL 'infinity';
ALTER ROLE w2cpay_finality_attestor
    NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION
    NOBYPASSRLS CONNECTION LIMIT -1 PASSWORD NULL VALID UNTIL 'infinity';
ALTER ROLE w2cpay_readonly
    NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION
    NOBYPASSRLS CONNECTION LIMIT -1 PASSWORD NULL VALID UNTIL 'infinity';
ALTER ROLE w2cpay_backup
    NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION
    NOBYPASSRLS CONNECTION LIMIT -1 PASSWORD NULL VALID UNTIL 'infinity';

-- Remove stale role settings before installing the only permitted setting.
ALTER ROLE w2cpay_table_owner RESET ALL;
ALTER ROLE w2cpay_state_owner RESET ALL;
ALTER ROLE w2cpay_api RESET ALL;
ALTER ROLE w2cpay_auth RESET ALL;
ALTER ROLE w2cpay_bootstrap RESET ALL;
ALTER ROLE w2cpay_watcher RESET ALL;
ALTER ROLE w2cpay_worker RESET ALL;
ALTER ROLE w2cpay_rate_ingestor RESET ALL;
ALTER ROLE w2cpay_matcher RESET ALL;
ALTER ROLE w2cpay_reconciler RESET ALL;
ALTER ROLE w2cpay_finality_attestor RESET ALL;
ALTER ROLE w2cpay_readonly RESET ALL;
ALTER ROLE w2cpay_backup RESET ALL;

-- ALTER ROLE ... RESET ALL does not remove database-specific settings.
-- Normalize W2C-owned names across the cluster so a stale per-database GUC
-- cannot survive a restore or change security-sensitive behavior.
DO $reset_w2cpay_database_role_settings$
DECLARE
    role_setting record;
BEGIN
    FOR role_setting IN
        SELECT role_state.rolname, database_state.datname
        FROM pg_catalog.pg_db_role_setting AS setting_state
        JOIN pg_catalog.pg_roles AS role_state
          ON role_state.oid = setting_state.setrole
        JOIN pg_catalog.pg_database AS database_state
          ON database_state.oid = setting_state.setdatabase
        WHERE setting_state.setdatabase <> 0
          AND role_state.rolname = ANY (ARRAY[
              'w2cpay_table_owner',
              'w2cpay_state_owner',
              'w2cpay_api',
              'w2cpay_auth',
              'w2cpay_bootstrap',
              'w2cpay_watcher',
              'w2cpay_worker',
              'w2cpay_rate_ingestor',
              'w2cpay_matcher',
              'w2cpay_reconciler',
              'w2cpay_finality_attestor',
              'w2cpay_readonly',
              'w2cpay_backup',
              'w2cpay_api_login',
              'w2cpay_auth_login',
              'w2cpay_bootstrap_login',
              'w2cpay_watcher_login',
              'w2cpay_worker_login',
              'w2cpay_rate_ingestor_login',
              'w2cpay_matcher_login',
              'w2cpay_reconciler_login',
              'w2cpay_readonly_login',
              'w2cpay_backup_login'
          ])
    LOOP
        EXECUTE format(
            'ALTER ROLE %I IN DATABASE %I RESET ALL',
            role_setting.rolname,
            role_setting.datname
        );
    END LOOP;
END
$reset_w2cpay_database_role_settings$;

ALTER ROLE w2cpay_table_owner SET search_path = pg_catalog;
ALTER ROLE w2cpay_state_owner SET search_path = pg_catalog;
ALTER ROLE w2cpay_api SET search_path =
    pg_catalog, auth, merchant, pricing, wallet, payments, chain, infra, audit;
ALTER ROLE w2cpay_auth SET search_path = pg_catalog, auth;
ALTER ROLE w2cpay_bootstrap SET search_path = pg_catalog, auth, audit;
ALTER ROLE w2cpay_watcher SET search_path =
    pg_catalog, chain, wallet, payments, infra, audit;
ALTER ROLE w2cpay_worker SET search_path =
    pg_catalog, payments, infra, merchant, audit;
ALTER ROLE w2cpay_rate_ingestor SET search_path = pg_catalog, pricing;
ALTER ROLE w2cpay_matcher SET search_path = pg_catalog, chain, payments;
ALTER ROLE w2cpay_reconciler SET search_path =
    pg_catalog, payments;
ALTER ROLE w2cpay_finality_attestor SET search_path = pg_catalog, chain;
ALTER ROLE w2cpay_readonly SET search_path =
    pg_catalog, auth, merchant, pricing, wallet, payments, chain, infra, audit;
ALTER ROLE w2cpay_backup SET search_path = pg_catalog;

-- Remove every outbound membership, every inbound owner membership, and every
-- inbound capability membership other than an exact safe runtime mapping.
-- Object ACLs and ownership remain untouched.
DO $normalize_w2cpay_membership$
DECLARE
    membership record;
BEGIN
    FOR membership IN
        SELECT
            granted.rolname AS granted_role,
            member.rolname AS member_role,
            grantor.rolname AS grantor_role
        FROM pg_catalog.pg_auth_members AS auth_member
        JOIN pg_catalog.pg_roles AS granted
          ON granted.oid = auth_member.roleid
        JOIN pg_catalog.pg_roles AS member
          ON member.oid = auth_member.member
        JOIN pg_catalog.pg_roles AS grantor
          ON grantor.oid = auth_member.grantor
        WHERE (
            member.rolname = ANY (ARRAY[
                'w2cpay_table_owner',
                'w2cpay_state_owner',
                'w2cpay_api',
                'w2cpay_auth',
                'w2cpay_bootstrap',
                'w2cpay_watcher',
                'w2cpay_worker',
                'w2cpay_rate_ingestor',
                'w2cpay_matcher',
                'w2cpay_reconciler',
                'w2cpay_finality_attestor',
                'w2cpay_readonly',
                'w2cpay_backup',
                'w2cpay_api_login',
                'w2cpay_auth_login',
                'w2cpay_bootstrap_login',
                'w2cpay_watcher_login',
                'w2cpay_worker_login',
                'w2cpay_rate_ingestor_login',
                'w2cpay_matcher_login',
                'w2cpay_reconciler_login',
                'w2cpay_readonly_login',
                'w2cpay_backup_login'
            ])
            OR granted.rolname = ANY (ARRAY[
                'w2cpay_table_owner',
                'w2cpay_state_owner',
                'w2cpay_api',
                'w2cpay_auth',
                'w2cpay_bootstrap',
                'w2cpay_watcher',
                'w2cpay_worker',
                'w2cpay_rate_ingestor',
                'w2cpay_matcher',
                'w2cpay_reconciler',
                'w2cpay_finality_attestor',
                'w2cpay_readonly',
                'w2cpay_backup',
                'w2cpay_api_login',
                'w2cpay_auth_login',
                'w2cpay_bootstrap_login',
                'w2cpay_watcher_login',
                'w2cpay_worker_login',
                'w2cpay_rate_ingestor_login',
                'w2cpay_matcher_login',
                'w2cpay_reconciler_login',
                'w2cpay_readonly_login',
                'w2cpay_backup_login'
            ])
            OR grantor.rolname = 'w2cpay_finality_attestor'
        )
          AND NOT (
              (granted.rolname, member.rolname) IN (
                  ('w2cpay_api', 'w2cpay_api_login'),
                  ('w2cpay_auth', 'w2cpay_auth_login'),
                  ('w2cpay_bootstrap', 'w2cpay_bootstrap_login'),
                  ('w2cpay_watcher', 'w2cpay_watcher_login'),
                  ('w2cpay_worker', 'w2cpay_worker_login'),
                  ('w2cpay_rate_ingestor', 'w2cpay_rate_ingestor_login'),
                  ('w2cpay_matcher', 'w2cpay_matcher_login'),
                  ('w2cpay_reconciler', 'w2cpay_reconciler_login'),
                  ('w2cpay_readonly', 'w2cpay_readonly_login'),
                  ('w2cpay_backup', 'w2cpay_backup_login')
              )
              AND NOT auth_member.admin_option
              AND auth_member.inherit_option
              AND NOT auth_member.set_option
          )
          AND NOT (
              granted.rolname = 'w2cpay_watcher'
              AND member.rolname = 'w2cpay_matcher'
              AND NOT auth_member.admin_option
              AND NOT auth_member.inherit_option
              AND NOT auth_member.set_option
          )
          AND NOT (
              granted.rolname = 'w2cpay_finality_attestor'
              AND member.rolname ~
                  '^w2cpay_finality_[a-z0-9_]{1,48}_login$'
              AND member.rolcanlogin
              AND NOT auth_member.admin_option
              AND auth_member.inherit_option
              AND NOT auth_member.set_option
          )
    LOOP
        EXECUTE format(
            'REVOKE %I FROM %I GRANTED BY %I CASCADE',
            membership.granted_role,
            membership.member_role,
            membership.grantor_role
        );
    END LOOP;
END
$normalize_w2cpay_membership$;

-- Fail closed if a future PostgreSQL change or script edit leaves a managed
-- role with an unsafe cluster attribute or membership.
DO $assert_w2cpay_cluster_roles$
DECLARE
    invalid_roles text[];
BEGIN
    SELECT pg_catalog.array_agg(role_state.rolname ORDER BY role_state.rolname)
    INTO invalid_roles
    FROM pg_catalog.pg_authid AS role_state
    WHERE role_state.rolname = ANY (ARRAY[
        'w2cpay_table_owner',
        'w2cpay_state_owner',
        'w2cpay_api',
        'w2cpay_auth',
        'w2cpay_bootstrap',
        'w2cpay_watcher',
        'w2cpay_worker',
        'w2cpay_rate_ingestor',
        'w2cpay_matcher',
        'w2cpay_reconciler',
        'w2cpay_finality_attestor',
        'w2cpay_readonly',
        'w2cpay_backup'
    ])
      AND (
          role_state.rolcanlogin
          OR role_state.rolinherit
          OR role_state.rolsuper
          OR role_state.rolcreatedb
          OR role_state.rolcreaterole
          OR role_state.rolreplication
          OR role_state.rolbypassrls
          OR role_state.rolconnlimit <> -1
          OR role_state.rolpassword IS NOT NULL
          OR role_state.rolvaliduntil IS DISTINCT FROM 'infinity'::timestamptz
      );

    IF invalid_roles IS NOT NULL THEN
        RAISE EXCEPTION
            'unsafe W2C cluster role attributes remain: %',
            invalid_roles;
    END IF;

    IF EXISTS (
        SELECT 1
        FROM pg_catalog.pg_roles AS role_state
        WHERE (
            role_state.rolname = 'w2cpay_finality_attestor'
            AND role_state.rolconfig IS DISTINCT FROM
                ARRAY['search_path=pg_catalog, chain']::text[]
        ) OR (
            role_state.rolname = 'w2cpay_matcher'
            AND role_state.rolconfig IS DISTINCT FROM
                ARRAY['search_path=pg_catalog, chain, payments']::text[]
        ) OR (
            role_state.rolname = 'w2cpay_reconciler'
            AND role_state.rolconfig IS DISTINCT FROM
                ARRAY['search_path=pg_catalog, payments']::text[]
        )
    ) THEN
        RAISE EXCEPTION
            'a purpose-specific chain capability retains unsafe role settings';
    END IF;

    IF EXISTS (
        SELECT 1
        FROM pg_catalog.pg_authid AS login_state
        WHERE login_state.rolname IN (
            'w2cpay_api_login',
            'w2cpay_auth_login',
            'w2cpay_bootstrap_login',
            'w2cpay_watcher_login',
            'w2cpay_worker_login',
            'w2cpay_rate_ingestor_login',
            'w2cpay_matcher_login',
            'w2cpay_reconciler_login',
            'w2cpay_readonly_login',
            'w2cpay_backup_login'
        )
          AND (
              NOT login_state.rolcanlogin
              OR NOT login_state.rolinherit
              OR login_state.rolsuper
              OR login_state.rolcreatedb
              OR login_state.rolcreaterole
              OR login_state.rolreplication
              OR login_state.rolbypassrls
              OR login_state.rolvaliduntil
                    IS DISTINCT FROM 'infinity'::timestamptz
              OR (
                  login_state.rolname = 'w2cpay_bootstrap_login'
                  AND login_state.rolconnlimit <> 1
              )
              OR (
                  login_state.rolname <> 'w2cpay_bootstrap_login'
                  AND login_state.rolconnlimit <> -1
              )
          )
    ) THEN
        RAISE EXCEPTION
            'an existing W2C runtime LOGIN has unsafe attributes';
    END IF;

    IF EXISTS (
        SELECT 1
        FROM pg_catalog.pg_db_role_setting AS setting_state
        JOIN pg_catalog.pg_roles AS role_state
          ON role_state.oid = setting_state.setrole
        WHERE setting_state.setdatabase <> 0
          AND role_state.rolname = ANY (ARRAY[
              'w2cpay_table_owner',
              'w2cpay_state_owner',
              'w2cpay_api',
              'w2cpay_auth',
              'w2cpay_bootstrap',
              'w2cpay_watcher',
              'w2cpay_worker',
              'w2cpay_rate_ingestor',
              'w2cpay_matcher',
              'w2cpay_reconciler',
              'w2cpay_finality_attestor',
              'w2cpay_readonly',
              'w2cpay_backup',
              'w2cpay_api_login',
              'w2cpay_auth_login',
              'w2cpay_bootstrap_login',
              'w2cpay_watcher_login',
              'w2cpay_worker_login',
              'w2cpay_rate_ingestor_login',
              'w2cpay_matcher_login',
              'w2cpay_reconciler_login',
              'w2cpay_readonly_login',
              'w2cpay_backup_login'
          ])
    ) THEN
        RAISE EXCEPTION
            'a managed W2C cluster role retains database-specific settings';
    END IF;

    IF EXISTS (
        SELECT 1
        FROM pg_catalog.pg_auth_members AS auth_member
        JOIN pg_catalog.pg_roles AS granted
          ON granted.oid = auth_member.roleid
        JOIN pg_catalog.pg_roles AS member
          ON member.oid = auth_member.member
        JOIN pg_catalog.pg_roles AS grantor
          ON grantor.oid = auth_member.grantor
        WHERE (
            granted.rolname = ANY (ARRAY[
                'w2cpay_table_owner',
                'w2cpay_state_owner',
                'w2cpay_api',
                'w2cpay_auth',
                'w2cpay_bootstrap',
                'w2cpay_watcher',
                'w2cpay_worker',
                'w2cpay_rate_ingestor',
                'w2cpay_matcher',
                'w2cpay_reconciler',
                'w2cpay_finality_attestor',
                'w2cpay_readonly',
                'w2cpay_backup',
                'w2cpay_api_login',
                'w2cpay_auth_login',
                'w2cpay_bootstrap_login',
                'w2cpay_watcher_login',
                'w2cpay_worker_login',
                'w2cpay_rate_ingestor_login',
                'w2cpay_matcher_login',
                'w2cpay_reconciler_login',
                'w2cpay_readonly_login',
                'w2cpay_backup_login'
            ])
            OR member.rolname = ANY (ARRAY[
                'w2cpay_table_owner',
                'w2cpay_state_owner',
                'w2cpay_api',
                'w2cpay_auth',
                'w2cpay_bootstrap',
                'w2cpay_watcher',
                'w2cpay_worker',
                'w2cpay_rate_ingestor',
                'w2cpay_matcher',
                'w2cpay_reconciler',
                'w2cpay_finality_attestor',
                'w2cpay_readonly',
                'w2cpay_backup',
                'w2cpay_api_login',
                'w2cpay_auth_login',
                'w2cpay_bootstrap_login',
                'w2cpay_watcher_login',
                'w2cpay_worker_login',
                'w2cpay_rate_ingestor_login',
                'w2cpay_matcher_login',
                'w2cpay_reconciler_login',
                'w2cpay_readonly_login',
                'w2cpay_backup_login'
            ])
            OR grantor.rolname = 'w2cpay_finality_attestor'
        )
          AND NOT (
              (granted.rolname, member.rolname) IN (
                  ('w2cpay_api', 'w2cpay_api_login'),
                  ('w2cpay_auth', 'w2cpay_auth_login'),
                  ('w2cpay_bootstrap', 'w2cpay_bootstrap_login'),
                  ('w2cpay_watcher', 'w2cpay_watcher_login'),
                  ('w2cpay_worker', 'w2cpay_worker_login'),
                  ('w2cpay_rate_ingestor', 'w2cpay_rate_ingestor_login'),
                  ('w2cpay_matcher', 'w2cpay_matcher_login'),
                  ('w2cpay_reconciler', 'w2cpay_reconciler_login'),
                  ('w2cpay_readonly', 'w2cpay_readonly_login'),
                  ('w2cpay_backup', 'w2cpay_backup_login')
              )
              AND NOT auth_member.admin_option
              AND auth_member.inherit_option
              AND NOT auth_member.set_option
          )
          AND NOT (
              granted.rolname = 'w2cpay_watcher'
              AND member.rolname = 'w2cpay_matcher'
              AND NOT auth_member.admin_option
              AND NOT auth_member.inherit_option
              AND NOT auth_member.set_option
          )
          AND NOT (
              granted.rolname = 'w2cpay_finality_attestor'
              AND member.rolname ~
                  '^w2cpay_finality_[a-z0-9_]{1,48}_login$'
              AND member.rolcanlogin
              AND NOT auth_member.admin_option
              AND auth_member.inherit_option
              AND NOT auth_member.set_option
          )
    ) THEN
        RAISE EXCEPTION
            'the managed W2C authorization graph retains an unsafe membership';
    END IF;
END
$assert_w2cpay_cluster_roles$;

-- pg_dump does not restore cluster role memberships. Recreate the one
-- purpose-specific identity bridge required by the v28 Matcher wrapper. This
-- bridge grants no inherited privileges and cannot be activated with SET
-- ROLE; it is used only for an explicit membership identity check inside the
-- legacy finality evaluator.
GRANT w2cpay_watcher TO w2cpay_matcher
    WITH ADMIN FALSE, INHERIT FALSE, SET FALSE;

COMMIT;
