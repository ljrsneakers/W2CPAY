\set ON_ERROR_STOP on

-- This test deliberately creates unsafe role edges and direct LOGIN ACLs, then
-- proves that the idempotent provisioner returns the cluster to the exact
-- runtime authorization graph. Run only against an isolated test database.

BEGIN;

CREATE ROLE w2cpay_test_membership_grantor
    NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE w2cpay_test_membership_grantee
    NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;

-- Give a second grantor ADMIN OPTION so PostgreSQL 16 stores another
-- pg_auth_members row for the otherwise expected API capability edge.
GRANT w2cpay_api TO w2cpay_test_membership_grantor
    WITH ADMIN TRUE, INHERIT TRUE, SET TRUE;

SET ROLE w2cpay_test_membership_grantor;

GRANT w2cpay_api TO w2cpay_api_login
    WITH ADMIN TRUE, INHERIT TRUE, SET TRUE;
GRANT w2cpay_api TO w2cpay_test_membership_grantee
    WITH ADMIN FALSE, INHERIT TRUE, SET FALSE;

RESET ROLE;

-- Exercise both directions: a managed LOGIN/capability as member and as the
-- granted role.
GRANT pg_read_all_data TO w2cpay_api_login;
GRANT w2cpay_api_login TO w2cpay_test_membership_grantee;
GRANT pg_monitor TO w2cpay_api;
GRANT w2cpay_state_owner TO w2cpay_api_login
    WITH ADMIN FALSE, INHERIT TRUE, SET TRUE;
GRANT w2cpay_table_owner TO w2cpay_api_login
    WITH ADMIN FALSE, INHERIT TRUE, SET TRUE;

-- Role attributes and per-role settings are part of the authorization
-- boundary, not merely deployment defaults.
ALTER ROLE w2cpay_api
    LOGIN INHERIT SUPERUSER CREATEDB CREATEROLE REPLICATION BYPASSRLS
    CONNECTION LIMIT 9 PASSWORD 'Unsafe-Test-Only-Api-Role'
    VALID UNTIL '2027-01-01 00:00:00+00';
ALTER ROLE w2cpay_api SET statement_timeout = '0';
ALTER ROLE w2cpay_state_owner
    LOGIN INHERIT NOSUPERUSER CREATEDB CREATEROLE NOREPLICATION BYPASSRLS
    CONNECTION LIMIT 7 PASSWORD 'Unsafe-Test-Only-State-Owner'
    VALID UNTIL '2027-01-01 00:00:00+00';
ALTER ROLE w2cpay_api_login
    LOGIN NOINHERIT SUPERUSER CREATEDB CREATEROLE REPLICATION BYPASSRLS
    CONNECTION LIMIT 5 VALID UNTIL '2027-01-01 00:00:00+00';
ALTER ROLE w2cpay_api_login IN DATABASE :"DBNAME"
    SET default_transaction_read_only = on;
ALTER ROLE w2cpay_api IN DATABASE :"DBNAME"
    SET statement_timeout = '0';

-- Direct ACLs must be removed; services receive privileges only through their
-- matching NOLOGIN capability.
GRANT CREATE ON DATABASE :DBNAME TO w2cpay_api_login;
GRANT SELECT ON TABLE auth.users TO w2cpay_api_login;
GRANT UPDATE (email) ON TABLE auth.users TO w2cpay_api_login;
GRANT EXECUTE ON FUNCTION
    auth.bootstrap_initial_super_admin(uuid, text, text, text)
    TO w2cpay_api_login;

\ir ../../db/provision-runtime-logins.sql

BEGIN;

DO $test$
DECLARE
    managed_membership_count bigint;
BEGIN
    SELECT count(*)
    INTO managed_membership_count
    FROM pg_catalog.pg_auth_members AS am
    JOIN pg_catalog.pg_roles AS member ON member.oid = am.member
    JOIN pg_catalog.pg_roles AS granted ON granted.oid = am.roleid
    WHERE (
        member.rolname IN (
            'w2cpay_table_owner', 'w2cpay_state_owner',
            'w2cpay_api', 'w2cpay_auth', 'w2cpay_bootstrap',
            'w2cpay_watcher', 'w2cpay_worker',
            'w2cpay_rate_ingestor', 'w2cpay_matcher',
            'w2cpay_reconciler',
            'w2cpay_readonly', 'w2cpay_backup',
            'w2cpay_api_login', 'w2cpay_auth_login',
            'w2cpay_bootstrap_login',
            'w2cpay_watcher_login', 'w2cpay_worker_login',
            'w2cpay_rate_ingestor_login', 'w2cpay_matcher_login',
            'w2cpay_reconciler_login',
            'w2cpay_readonly_login', 'w2cpay_backup_login'
        )
        OR granted.rolname IN (
            'w2cpay_table_owner', 'w2cpay_state_owner',
            'w2cpay_api', 'w2cpay_auth', 'w2cpay_bootstrap',
            'w2cpay_watcher', 'w2cpay_worker',
            'w2cpay_rate_ingestor', 'w2cpay_matcher',
            'w2cpay_reconciler',
            'w2cpay_readonly', 'w2cpay_backup',
            'w2cpay_api_login', 'w2cpay_auth_login',
            'w2cpay_bootstrap_login',
            'w2cpay_watcher_login', 'w2cpay_worker_login',
            'w2cpay_rate_ingestor_login', 'w2cpay_matcher_login',
            'w2cpay_reconciler_login',
            'w2cpay_readonly_login', 'w2cpay_backup_login'
        )
    );

    IF managed_membership_count <> 11 OR EXISTS (
        WITH expected(member_role, granted_role, inherit_option) AS (
            VALUES
                ('w2cpay_api_login', 'w2cpay_api', true),
                ('w2cpay_auth_login', 'w2cpay_auth', true),
                ('w2cpay_bootstrap_login', 'w2cpay_bootstrap', true),
                ('w2cpay_watcher_login', 'w2cpay_watcher', true),
                ('w2cpay_worker_login', 'w2cpay_worker', true),
                ('w2cpay_rate_ingestor_login', 'w2cpay_rate_ingestor', true),
                ('w2cpay_matcher_login', 'w2cpay_matcher', true),
                ('w2cpay_reconciler_login', 'w2cpay_reconciler', true),
                ('w2cpay_readonly_login', 'w2cpay_readonly', true),
                ('w2cpay_backup_login', 'w2cpay_backup', true),
                ('w2cpay_matcher', 'w2cpay_watcher', false)
        )
        SELECT 1
        FROM expected AS e
        LEFT JOIN pg_catalog.pg_roles AS member
          ON member.rolname = e.member_role
        LEFT JOIN pg_catalog.pg_roles AS granted
          ON granted.rolname = e.granted_role
        LEFT JOIN pg_catalog.pg_auth_members AS am
          ON am.member = member.oid
         AND am.roleid = granted.oid
        WHERE am.roleid IS NULL
           OR am.admin_option
           OR am.inherit_option IS DISTINCT FROM e.inherit_option
           OR am.set_option
    ) THEN
        RAISE EXCEPTION
            'provisioner did not restore the exact runtime memberships and matcher identity bridge';
    END IF;

    IF EXISTS (
        SELECT 1
        FROM pg_catalog.pg_authid
        WHERE rolname IN (
            'w2cpay_table_owner', 'w2cpay_state_owner',
            'w2cpay_api', 'w2cpay_auth', 'w2cpay_bootstrap',
            'w2cpay_watcher',
            'w2cpay_worker', 'w2cpay_rate_ingestor',
            'w2cpay_matcher', 'w2cpay_reconciler',
            'w2cpay_readonly', 'w2cpay_backup'
        )
          AND (
              rolcanlogin
              OR rolinherit
              OR rolsuper
              OR rolcreaterole
              OR rolcreatedb
              OR rolreplication
              OR rolbypassrls
              OR rolconnlimit <> -1
              OR rolvaliduntil IS DISTINCT FROM 'infinity'::timestamptz
              OR rolpassword IS NOT NULL
          )
    ) THEN
        RAISE EXCEPTION
            'provisioner did not normalize an owner/capability role';
    END IF;

    IF NOT EXISTS (
        SELECT 1
        FROM pg_catalog.pg_roles
        WHERE rolname = 'w2cpay_api_login'
          AND rolcanlogin
          AND rolinherit
          AND NOT rolsuper
          AND NOT rolcreaterole
          AND NOT rolcreatedb
          AND NOT rolreplication
          AND NOT rolbypassrls
          AND rolconnlimit = -1
          AND rolvaliduntil = 'infinity'::timestamptz
    ) THEN
        RAISE EXCEPTION 'provisioner did not normalize the API LOGIN role';
    END IF;

    IF EXISTS (
        SELECT 1
        FROM pg_catalog.pg_db_role_setting AS setting_state
        JOIN pg_catalog.pg_roles AS role_state
          ON role_state.oid = setting_state.setrole
        WHERE setting_state.setdatabase <> 0
          AND role_state.rolname IN (
              'w2cpay_table_owner', 'w2cpay_state_owner',
              'w2cpay_api', 'w2cpay_auth', 'w2cpay_bootstrap',
              'w2cpay_watcher', 'w2cpay_worker',
              'w2cpay_rate_ingestor', 'w2cpay_matcher',
              'w2cpay_reconciler',
              'w2cpay_readonly', 'w2cpay_backup',
              'w2cpay_api_login', 'w2cpay_auth_login',
              'w2cpay_bootstrap_login',
              'w2cpay_watcher_login', 'w2cpay_worker_login',
              'w2cpay_rate_ingestor_login', 'w2cpay_matcher_login',
              'w2cpay_reconciler_login',
              'w2cpay_readonly_login', 'w2cpay_backup_login'
          )
    ) THEN
        RAISE EXCEPTION
            'provisioner left database-specific settings on a managed role';
    END IF;

    IF EXISTS (
        SELECT 1
        FROM pg_catalog.pg_shdepend AS dependency
        JOIN pg_catalog.pg_roles AS referenced_role
          ON referenced_role.oid = dependency.refobjid
        WHERE dependency.refclassid = 'pg_catalog.pg_authid'::regclass
          AND dependency.deptype IN ('a', 'o')
          AND referenced_role.rolname IN (
              'w2cpay_api_login', 'w2cpay_auth_login',
              'w2cpay_bootstrap_login',
              'w2cpay_watcher_login', 'w2cpay_worker_login',
              'w2cpay_rate_ingestor_login', 'w2cpay_matcher_login',
              'w2cpay_reconciler_login',
              'w2cpay_readonly_login', 'w2cpay_backup_login'
          )
    ) THEN
        RAISE EXCEPTION
            'provisioner left a direct LOGIN ACL or object ownership dependency';
    END IF;

    IF has_function_privilege(
        'w2cpay_api_login',
        'auth.bootstrap_initial_super_admin(uuid,text,text,text)',
        'EXECUTE'
    ) THEN
        RAISE EXCEPTION
            'API login retained direct bootstrap function execution';
    END IF;
END
$test$;

DROP ROLE w2cpay_test_membership_grantor;
DROP ROLE w2cpay_test_membership_grantee;

COMMIT;

\echo '005_runtime_role_normalization.sql: PASS'
