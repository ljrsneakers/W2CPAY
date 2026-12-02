\set ON_ERROR_STOP on
\set QUIET on

-- Passwords come from process environment so they do not appear in command
-- line arguments or this file.
\getenv api_password W2CPAY_DB_API_PASSWORD
\getenv auth_password W2CPAY_DB_AUTH_PASSWORD
\getenv bootstrap_password W2CPAY_DB_BOOTSTRAP_PASSWORD
\getenv watcher_password W2CPAY_DB_WATCHER_PASSWORD
\getenv worker_password W2CPAY_DB_WORKER_PASSWORD
\getenv rate_ingestor_password W2CPAY_DB_RATE_INGESTOR_PASSWORD
\getenv matcher_password W2CPAY_DB_MATCHER_PASSWORD
\getenv reconciler_password W2CPAY_DB_RECONCILER_PASSWORD
\getenv readonly_password W2CPAY_DB_READONLY_PASSWORD
\getenv backup_password W2CPAY_DB_BACKUP_PASSWORD

\if :{?api_password}
\else
    \echo 'W2CPAY_DB_API_PASSWORD is required'
    DO $configuration_error$ BEGIN RAISE EXCEPTION 'invalid database secret configuration'; END $configuration_error$;
\endif
\if :{?auth_password}
\else
    \echo 'W2CPAY_DB_AUTH_PASSWORD is required'
    DO $configuration_error$ BEGIN RAISE EXCEPTION 'invalid database secret configuration'; END $configuration_error$;
\endif
\if :{?bootstrap_password}
\else
    \echo 'W2CPAY_DB_BOOTSTRAP_PASSWORD is required'
    DO $configuration_error$ BEGIN RAISE EXCEPTION 'invalid database secret configuration'; END $configuration_error$;
\endif
\if :{?watcher_password}
\else
    \echo 'W2CPAY_DB_WATCHER_PASSWORD is required'
    DO $configuration_error$ BEGIN RAISE EXCEPTION 'invalid database secret configuration'; END $configuration_error$;
\endif
\if :{?worker_password}
\else
    \echo 'W2CPAY_DB_WORKER_PASSWORD is required'
    DO $configuration_error$ BEGIN RAISE EXCEPTION 'invalid database secret configuration'; END $configuration_error$;
\endif
\if :{?rate_ingestor_password}
\else
    \echo 'W2CPAY_DB_RATE_INGESTOR_PASSWORD is required'
    DO $configuration_error$ BEGIN RAISE EXCEPTION 'invalid database secret configuration'; END $configuration_error$;
\endif
\if :{?matcher_password}
\else
    \echo 'W2CPAY_DB_MATCHER_PASSWORD is required'
    DO $configuration_error$ BEGIN RAISE EXCEPTION 'invalid database secret configuration'; END $configuration_error$;
\endif
\if :{?reconciler_password}
\else
    \echo 'W2CPAY_DB_RECONCILER_PASSWORD is required'
    DO $configuration_error$ BEGIN RAISE EXCEPTION 'invalid database secret configuration'; END $configuration_error$;
\endif
\if :{?readonly_password}
\else
    \echo 'W2CPAY_DB_READONLY_PASSWORD is required'
    DO $configuration_error$ BEGIN RAISE EXCEPTION 'invalid database secret configuration'; END $configuration_error$;
\endif
\if :{?backup_password}
\else
    \echo 'W2CPAY_DB_BACKUP_PASSWORD is required'
    DO $configuration_error$ BEGIN RAISE EXCEPTION 'invalid database secret configuration'; END $configuration_error$;
\endif

SELECT
    length(:'api_password') >= 24 AS api_password_ok,
    length(:'auth_password') >= 24 AS auth_password_ok,
    length(:'bootstrap_password') >= 24 AS bootstrap_password_ok,
    length(:'watcher_password') >= 24 AS watcher_password_ok,
    length(:'worker_password') >= 24 AS worker_password_ok,
    length(:'rate_ingestor_password') >= 24 AS rate_ingestor_password_ok,
    length(:'matcher_password') >= 24 AS matcher_password_ok,
    length(:'reconciler_password') >= 24 AS reconciler_password_ok,
    length(:'readonly_password') >= 24 AS readonly_password_ok,
    length(:'backup_password') >= 24 AS backup_password_ok
\gset

\if :api_password_ok
\else
    \echo 'W2CPAY_DB_API_PASSWORD must contain at least 24 characters'
    DO $configuration_error$ BEGIN RAISE EXCEPTION 'invalid database secret configuration'; END $configuration_error$;
\endif
\if :auth_password_ok
\else
    \echo 'W2CPAY_DB_AUTH_PASSWORD must contain at least 24 characters'
    DO $configuration_error$ BEGIN RAISE EXCEPTION 'invalid database secret configuration'; END $configuration_error$;
\endif
\if :bootstrap_password_ok
\else
    \echo 'W2CPAY_DB_BOOTSTRAP_PASSWORD must contain at least 24 characters'
    DO $configuration_error$ BEGIN RAISE EXCEPTION 'invalid database secret configuration'; END $configuration_error$;
\endif
\if :watcher_password_ok
\else
    \echo 'W2CPAY_DB_WATCHER_PASSWORD must contain at least 24 characters'
    DO $configuration_error$ BEGIN RAISE EXCEPTION 'invalid database secret configuration'; END $configuration_error$;
\endif
\if :worker_password_ok
\else
    \echo 'W2CPAY_DB_WORKER_PASSWORD must contain at least 24 characters'
    DO $configuration_error$ BEGIN RAISE EXCEPTION 'invalid database secret configuration'; END $configuration_error$;
\endif
\if :rate_ingestor_password_ok
\else
    \echo 'W2CPAY_DB_RATE_INGESTOR_PASSWORD must contain at least 24 characters'
    DO $configuration_error$ BEGIN RAISE EXCEPTION 'invalid database secret configuration'; END $configuration_error$;
\endif
\if :matcher_password_ok
\else
    \echo 'W2CPAY_DB_MATCHER_PASSWORD must contain at least 24 characters'
    DO $configuration_error$ BEGIN RAISE EXCEPTION 'invalid database secret configuration'; END $configuration_error$;
\endif
\if :reconciler_password_ok
\else
    \echo 'W2CPAY_DB_RECONCILER_PASSWORD must contain at least 24 characters'
    DO $configuration_error$ BEGIN RAISE EXCEPTION 'invalid database secret configuration'; END $configuration_error$;
\endif
\if :readonly_password_ok
\else
    \echo 'W2CPAY_DB_READONLY_PASSWORD must contain at least 24 characters'
    DO $configuration_error$ BEGIN RAISE EXCEPTION 'invalid database secret configuration'; END $configuration_error$;
\endif
\if :backup_password_ok
\else
    \echo 'W2CPAY_DB_BACKUP_PASSWORD must contain at least 24 characters'
    DO $configuration_error$ BEGIN RAISE EXCEPTION 'invalid database secret configuration'; END $configuration_error$;
\endif

BEGIN;

DO $provision$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'w2cpay_api_login') THEN
        CREATE ROLE w2cpay_api_login
            LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE
            NOREPLICATION NOBYPASSRLS;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'w2cpay_auth_login') THEN
        CREATE ROLE w2cpay_auth_login
            LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE
            NOREPLICATION NOBYPASSRLS;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'w2cpay_bootstrap_login') THEN
        CREATE ROLE w2cpay_bootstrap_login
            LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE
            NOREPLICATION NOBYPASSRLS CONNECTION LIMIT 1;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'w2cpay_watcher_login') THEN
        CREATE ROLE w2cpay_watcher_login
            LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE
            NOREPLICATION NOBYPASSRLS;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'w2cpay_worker_login') THEN
        CREATE ROLE w2cpay_worker_login
            LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE
            NOREPLICATION NOBYPASSRLS;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'w2cpay_rate_ingestor_login') THEN
        CREATE ROLE w2cpay_rate_ingestor_login
            LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE
            NOREPLICATION NOBYPASSRLS;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'w2cpay_matcher_login') THEN
        CREATE ROLE w2cpay_matcher_login
            LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE
            NOREPLICATION NOBYPASSRLS;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'w2cpay_reconciler_login') THEN
        CREATE ROLE w2cpay_reconciler_login
            LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE
            NOREPLICATION NOBYPASSRLS;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'w2cpay_readonly_login') THEN
        CREATE ROLE w2cpay_readonly_login
            LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE
            NOREPLICATION NOBYPASSRLS;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'w2cpay_backup_login') THEN
        CREATE ROLE w2cpay_backup_login
            LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE
            NOREPLICATION NOBYPASSRLS;
    END IF;
END
$provision$;

-- Reassert the complete security posture of every cluster-scoped W2C owner and
-- capability role. A pre-created or later-tampered role must not retain LOGIN,
-- escalation attributes, credentials, expiration, connection limits, or
-- role-level settings.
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
ALTER ROLE w2cpay_readonly
    NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION
    NOBYPASSRLS CONNECTION LIMIT -1 PASSWORD NULL VALID UNTIL 'infinity';
ALTER ROLE w2cpay_backup
    NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION
    NOBYPASSRLS CONNECTION LIMIT -1 PASSWORD NULL VALID UNTIL 'infinity';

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
ALTER ROLE w2cpay_readonly RESET ALL;
ALTER ROLE w2cpay_backup RESET ALL;

ALTER ROLE w2cpay_api_login
    LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION
    NOBYPASSRLS CONNECTION LIMIT -1 VALID UNTIL 'infinity';
ALTER ROLE w2cpay_auth_login
    LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION
    NOBYPASSRLS CONNECTION LIMIT -1 VALID UNTIL 'infinity';
ALTER ROLE w2cpay_bootstrap_login
    LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION
    NOBYPASSRLS CONNECTION LIMIT 1 VALID UNTIL 'infinity';
ALTER ROLE w2cpay_watcher_login
    LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION
    NOBYPASSRLS CONNECTION LIMIT -1 VALID UNTIL 'infinity';
ALTER ROLE w2cpay_worker_login
    LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION
    NOBYPASSRLS CONNECTION LIMIT -1 VALID UNTIL 'infinity';
ALTER ROLE w2cpay_rate_ingestor_login
    LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION
    NOBYPASSRLS CONNECTION LIMIT -1 VALID UNTIL 'infinity';
ALTER ROLE w2cpay_matcher_login
    LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION
    NOBYPASSRLS CONNECTION LIMIT -1 VALID UNTIL 'infinity';
ALTER ROLE w2cpay_reconciler_login
    LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION
    NOBYPASSRLS CONNECTION LIMIT -1 VALID UNTIL 'infinity';
ALTER ROLE w2cpay_readonly_login
    LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION
    NOBYPASSRLS CONNECTION LIMIT -1 VALID UNTIL 'infinity';
ALTER ROLE w2cpay_backup_login
    LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION
    NOBYPASSRLS CONNECTION LIMIT -1 VALID UNTIL 'infinity';

ALTER ROLE w2cpay_api_login RESET ALL;
ALTER ROLE w2cpay_auth_login RESET ALL;
ALTER ROLE w2cpay_bootstrap_login RESET ALL;
ALTER ROLE w2cpay_watcher_login RESET ALL;
ALTER ROLE w2cpay_worker_login RESET ALL;
ALTER ROLE w2cpay_rate_ingestor_login RESET ALL;
ALTER ROLE w2cpay_matcher_login RESET ALL;
ALTER ROLE w2cpay_reconciler_login RESET ALL;
ALTER ROLE w2cpay_readonly_login RESET ALL;
ALTER ROLE w2cpay_backup_login RESET ALL;

-- Global RESET ALL does not clear ALTER ROLE ... IN DATABASE settings.
-- W2C roles are cluster-scoped and reserved for this deployment, so remove
-- database-specific GUCs for every managed owner, capability, and LOGIN role
-- in every database before installing the safe global search_path values.
DO $reset_managed_database_role_settings$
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
          AND role_state.rolname IN (
              'w2cpay_table_owner', 'w2cpay_state_owner',
              'w2cpay_api', 'w2cpay_auth', 'w2cpay_bootstrap',
              'w2cpay_watcher', 'w2cpay_worker', 'w2cpay_rate_ingestor',
              'w2cpay_matcher', 'w2cpay_reconciler',
              'w2cpay_readonly', 'w2cpay_backup',
              'w2cpay_api_login', 'w2cpay_auth_login',
              'w2cpay_bootstrap_login',
              'w2cpay_watcher_login', 'w2cpay_worker_login',
              'w2cpay_rate_ingestor_login', 'w2cpay_matcher_login',
              'w2cpay_reconciler_login',
              'w2cpay_readonly_login', 'w2cpay_backup_login'
          )
    LOOP
        EXECUTE format(
            'ALTER ROLE %I IN DATABASE %I RESET ALL',
            role_setting.rolname,
            role_setting.datname
        );
    END LOOP;

    IF EXISTS (
        SELECT 1
        FROM pg_catalog.pg_db_role_setting AS setting_state
        JOIN pg_catalog.pg_roles AS role_state
          ON role_state.oid = setting_state.setrole
        WHERE setting_state.setdatabase <> 0
          AND role_state.rolname IN (
              'w2cpay_table_owner', 'w2cpay_state_owner',
              'w2cpay_api', 'w2cpay_auth', 'w2cpay_bootstrap',
              'w2cpay_watcher', 'w2cpay_worker', 'w2cpay_rate_ingestor',
              'w2cpay_matcher', 'w2cpay_reconciler',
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
            'a managed W2C role retains database-specific settings';
    END IF;
END
$reset_managed_database_role_settings$;

-- A pre-existing managed LOGIN must never own an object anywhere in the
-- cluster. Ownership cannot be repaired safely by an idempotent provisioner:
-- DROP OWNED or REASSIGN OWNED could destroy or transfer unrelated data.
DO $assert_no_login_ownership$
BEGIN
    IF EXISTS (
        SELECT 1
        FROM pg_catalog.pg_shdepend AS dependency
        JOIN pg_catalog.pg_roles AS referenced_role
          ON referenced_role.oid = dependency.refobjid
        WHERE dependency.refclassid = 'pg_catalog.pg_authid'::regclass
          AND dependency.deptype = 'o'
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
            'a managed runtime LOGIN owns a database object; manual review is required';
    END IF;
END
$assert_no_login_ownership$;

-- Remove direct ACLs in the current database. Successful provisioning then
-- relies exclusively on inherited capability grants. Unsupported or cross-
-- database ACLs are detected below and fail closed rather than using DROP OWNED.
DO $revoke_direct_login_acl$
DECLARE
    login_name text;
    schema_name text;
    column_grant record;
    type_grant record;
    large_object_grant record;
BEGIN
    FOREACH login_name IN ARRAY ARRAY[
        'w2cpay_api_login', 'w2cpay_auth_login',
        'w2cpay_bootstrap_login',
        'w2cpay_watcher_login', 'w2cpay_worker_login',
        'w2cpay_rate_ingestor_login', 'w2cpay_matcher_login',
        'w2cpay_reconciler_login',
        'w2cpay_readonly_login', 'w2cpay_backup_login'
    ]
    LOOP
        EXECUTE format(
            'REVOKE ALL PRIVILEGES ON DATABASE %I FROM %I',
            current_database(),
            login_name
        );

        FOR schema_name IN
            SELECT n.nspname
            FROM pg_catalog.pg_namespace AS n
            WHERE n.nspname <> 'information_schema'
              AND n.nspname !~ '^pg_'
        LOOP
            EXECUTE format(
                'REVOKE ALL PRIVILEGES ON SCHEMA %I FROM %I',
                schema_name,
                login_name
            );
            EXECUTE format(
                'REVOKE ALL PRIVILEGES ON ALL TABLES IN SCHEMA %I FROM %I',
                schema_name,
                login_name
            );
            EXECUTE format(
                'REVOKE ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA %I FROM %I',
                schema_name,
                login_name
            );
            EXECUTE format(
                'REVOKE ALL PRIVILEGES ON ALL ROUTINES IN SCHEMA %I FROM %I',
                schema_name,
                login_name
            );
        END LOOP;

        FOR column_grant IN
            SELECT DISTINCT
                n.nspname,
                c.relname,
                a.attname,
                privilege.privilege_type
            FROM pg_catalog.pg_attribute AS a
            JOIN pg_catalog.pg_class AS c ON c.oid = a.attrelid
            JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace
            CROSS JOIN LATERAL pg_catalog.aclexplode(a.attacl) AS privilege
            JOIN pg_catalog.pg_roles AS grantee
              ON grantee.oid = privilege.grantee
            WHERE a.attnum > 0
              AND NOT a.attisdropped
              AND grantee.rolname = login_name
        LOOP
            EXECUTE format(
                'REVOKE %s (%I) ON TABLE %I.%I FROM %I',
                column_grant.privilege_type,
                column_grant.attname,
                column_grant.nspname,
                column_grant.relname,
                login_name
            );
        END LOOP;

        FOR type_grant IN
            SELECT DISTINCT n.nspname, t.typname
            FROM pg_catalog.pg_type AS t
            JOIN pg_catalog.pg_namespace AS n ON n.oid = t.typnamespace
            CROSS JOIN LATERAL pg_catalog.aclexplode(t.typacl) AS privilege
            JOIN pg_catalog.pg_roles AS grantee
              ON grantee.oid = privilege.grantee
            WHERE grantee.rolname = login_name
              AND t.typrelid = 0
        LOOP
            EXECUTE format(
                'REVOKE ALL PRIVILEGES ON TYPE %I.%I FROM %I',
                type_grant.nspname,
                type_grant.typname,
                login_name
            );
        END LOOP;

        FOR large_object_grant IN
            SELECT DISTINCT object_metadata.oid
            FROM pg_catalog.pg_largeobject_metadata AS object_metadata
            CROSS JOIN LATERAL
                pg_catalog.aclexplode(object_metadata.lomacl) AS privilege
            JOIN pg_catalog.pg_roles AS grantee
              ON grantee.oid = privilege.grantee
            WHERE grantee.rolname = login_name
        LOOP
            EXECUTE format(
                'REVOKE ALL PRIVILEGES ON LARGE OBJECT %s FROM %I',
                large_object_grant.oid,
                login_name
            );
        END LOOP;
    END LOOP;
END
$revoke_direct_login_acl$;

-- PostgreSQL grants CONNECT to PUBLIC by default. Remove that implicit
-- cluster-wide entry before granting CONNECT only to the ten capability
-- roles below.
SELECT format(
    'REVOKE CONNECT ON DATABASE %I FROM PUBLIC',
    current_database()
) \gexec

DO $grant_capability_database_connect$
DECLARE
    capability_name text;
BEGIN
    FOREACH capability_name IN ARRAY ARRAY[
        'w2cpay_api', 'w2cpay_auth', 'w2cpay_bootstrap', 'w2cpay_watcher',
        'w2cpay_worker', 'w2cpay_rate_ingestor', 'w2cpay_matcher',
        'w2cpay_reconciler',
        'w2cpay_readonly', 'w2cpay_backup'
    ]
    LOOP
        EXECUTE format(
            'GRANT CONNECT ON DATABASE %I TO %I',
            current_database(),
            capability_name
        );
    END LOOP;
END
$grant_capability_database_connect$;

DO $assert_no_direct_login_acl$
BEGIN
    IF EXISTS (
        SELECT 1
        FROM pg_catalog.pg_shdepend AS dependency
        JOIN pg_catalog.pg_roles AS referenced_role
          ON referenced_role.oid = dependency.refobjid
        WHERE dependency.refclassid = 'pg_catalog.pg_authid'::regclass
          AND dependency.deptype = 'a'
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
            'a managed runtime LOGIN retains a direct or cross-database ACL';
    END IF;
END
$assert_no_direct_login_acl$;

-- Remove every inbound or outbound membership touching a managed capability or
-- LOGIN. The exact mappings and the non-inheriting Matcher identity bridge are
-- recreated below.
DO $remove_unexpected_membership$
DECLARE
    membership record;
BEGIN
    FOR membership IN
        SELECT
            granted.rolname AS granted_role,
            member.rolname AS member_role,
            grantor.rolname AS grantor_role
        FROM pg_catalog.pg_auth_members AS am
        JOIN pg_catalog.pg_roles AS granted ON granted.oid = am.roleid
        JOIN pg_catalog.pg_roles AS member ON member.oid = am.member
        JOIN pg_catalog.pg_roles AS grantor ON grantor.oid = am.grantor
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
        )
    LOOP
        -- A preceding CASCADE may already have removed a row captured by the
        -- FOR-query snapshot. Recheck the exact grantor edge to keep reruns
        -- warning-free without weakening the cleanup.
        IF EXISTS (
            SELECT 1
            FROM pg_catalog.pg_auth_members AS am
            JOIN pg_catalog.pg_roles AS granted ON granted.oid = am.roleid
            JOIN pg_catalog.pg_roles AS member ON member.oid = am.member
            JOIN pg_catalog.pg_roles AS grantor ON grantor.oid = am.grantor
            WHERE granted.rolname = membership.granted_role
              AND member.rolname = membership.member_role
              AND grantor.rolname = membership.grantor_role
        ) THEN
            EXECUTE format(
                'REVOKE %I FROM %I GRANTED BY %I CASCADE',
                membership.granted_role,
                membership.member_role,
                membership.grantor_role
            );
        END IF;
    END LOOP;
END
$remove_unexpected_membership$;

GRANT w2cpay_api TO w2cpay_api_login
    WITH ADMIN FALSE, INHERIT TRUE, SET FALSE;
GRANT w2cpay_auth TO w2cpay_auth_login
    WITH ADMIN FALSE, INHERIT TRUE, SET FALSE;
GRANT w2cpay_bootstrap TO w2cpay_bootstrap_login
    WITH ADMIN FALSE, INHERIT TRUE, SET FALSE;
GRANT w2cpay_watcher TO w2cpay_watcher_login
    WITH ADMIN FALSE, INHERIT TRUE, SET FALSE;
GRANT w2cpay_worker TO w2cpay_worker_login
    WITH ADMIN FALSE, INHERIT TRUE, SET FALSE;
GRANT w2cpay_rate_ingestor TO w2cpay_rate_ingestor_login
    WITH ADMIN FALSE, INHERIT TRUE, SET FALSE;
GRANT w2cpay_matcher TO w2cpay_matcher_login
    WITH ADMIN FALSE, INHERIT TRUE, SET FALSE;
GRANT w2cpay_reconciler TO w2cpay_reconciler_login
    WITH ADMIN FALSE, INHERIT TRUE, SET FALSE;
GRANT w2cpay_readonly TO w2cpay_readonly_login
    WITH ADMIN FALSE, INHERIT TRUE, SET FALSE;
GRANT w2cpay_backup TO w2cpay_backup_login
    WITH ADMIN FALSE, INHERIT TRUE, SET FALSE;
GRANT w2cpay_watcher TO w2cpay_matcher
    WITH ADMIN FALSE, INHERIT FALSE, SET FALSE;

DO $assert_exact_membership$
BEGIN
    IF EXISTS (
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
    ) OR EXISTS (
        WITH expected(member_role, granted_role) AS (
            VALUES
                ('w2cpay_api_login', 'w2cpay_api'),
                ('w2cpay_auth_login', 'w2cpay_auth'),
                ('w2cpay_bootstrap_login', 'w2cpay_bootstrap'),
                ('w2cpay_watcher_login', 'w2cpay_watcher'),
                ('w2cpay_worker_login', 'w2cpay_worker'),
                ('w2cpay_rate_ingestor_login', 'w2cpay_rate_ingestor'),
                ('w2cpay_matcher_login', 'w2cpay_matcher'),
                ('w2cpay_reconciler_login', 'w2cpay_reconciler'),
                ('w2cpay_readonly_login', 'w2cpay_readonly'),
                ('w2cpay_backup_login', 'w2cpay_backup'),
                ('w2cpay_matcher', 'w2cpay_watcher')
        )
        SELECT 1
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
        )
          AND NOT EXISTS (
              SELECT 1
              FROM expected AS e
              WHERE e.member_role = member.rolname
                AND e.granted_role = granted.rolname
          )
    ) OR (
        SELECT count(*)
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
        )
    ) <> 11 THEN
        RAISE EXCEPTION
            'runtime LOGIN principals do not have the exact expected memberships';
    END IF;
END
$assert_exact_membership$;

DO $assert_scram_password_encryption$
BEGIN
    IF current_setting('password_encryption') <> 'scram-sha-256' THEN
        RAISE EXCEPTION
            'password_encryption must be scram-sha-256 before provisioning runtime LOGINs';
    END IF;
END
$assert_scram_password_encryption$;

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
ALTER ROLE w2cpay_readonly SET search_path =
    pg_catalog, auth, merchant, pricing, wallet, payments, chain, infra, audit;
ALTER ROLE w2cpay_backup SET search_path = pg_catalog;

ALTER ROLE w2cpay_api_login SET search_path =
    pg_catalog, auth, merchant, pricing, wallet, payments, chain, infra, audit;
ALTER ROLE w2cpay_auth_login SET search_path = pg_catalog, auth;
ALTER ROLE w2cpay_bootstrap_login SET search_path = pg_catalog, auth, audit;
ALTER ROLE w2cpay_watcher_login SET search_path =
    pg_catalog, chain, wallet, payments, infra, audit;
ALTER ROLE w2cpay_worker_login SET search_path =
    pg_catalog, payments, infra, merchant, audit;
ALTER ROLE w2cpay_rate_ingestor_login SET search_path =
    pg_catalog, pricing;
ALTER ROLE w2cpay_matcher_login SET search_path =
    pg_catalog, chain, payments;
ALTER ROLE w2cpay_reconciler_login SET search_path =
    pg_catalog, payments;
ALTER ROLE w2cpay_readonly_login SET search_path =
    pg_catalog, merchant, pricing, wallet, payments, chain, infra, audit;
ALTER ROLE w2cpay_backup_login SET search_path = pg_catalog;

SELECT format('ALTER ROLE w2cpay_api_login PASSWORD %L', :'api_password') \gexec
SELECT format('ALTER ROLE w2cpay_auth_login PASSWORD %L', :'auth_password') \gexec
SELECT format('ALTER ROLE w2cpay_bootstrap_login PASSWORD %L', :'bootstrap_password') \gexec
SELECT format('ALTER ROLE w2cpay_watcher_login PASSWORD %L', :'watcher_password') \gexec
SELECT format('ALTER ROLE w2cpay_worker_login PASSWORD %L', :'worker_password') \gexec
SELECT format('ALTER ROLE w2cpay_rate_ingestor_login PASSWORD %L', :'rate_ingestor_password') \gexec
SELECT format('ALTER ROLE w2cpay_matcher_login PASSWORD %L', :'matcher_password') \gexec
SELECT format('ALTER ROLE w2cpay_reconciler_login PASSWORD %L', :'reconciler_password') \gexec
SELECT format('ALTER ROLE w2cpay_readonly_login PASSWORD %L', :'readonly_password') \gexec
SELECT format('ALTER ROLE w2cpay_backup_login PASSWORD %L', :'backup_password') \gexec

COMMIT;

\set QUIET off
\echo 'W2C Crypto Pay runtime LOGIN principals provisioned.'
