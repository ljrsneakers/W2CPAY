\set ON_ERROR_STOP on
\set QUIET on
\set VERBOSITY terse
\set ECHO none

-- Credential creation and rotation for the dedicated external Schema56
-- controller database. The owner and capability roles remain NOLOGIN. This
-- file creates exactly one fixed LOGIN and grants authority only by one
-- non-admin, inherited, non-SET membership.
--
-- Rotation is fail closed across two committed phases:
--   F: remove every managed ACL and membership, force PASSWORD NULL/NOLOGIN,
--      commit, then terminate every session reachable through the old graph;
--   A: restore the exact ACL graph, install one SCRAM credential, verify, and
--      enable LOGIN atomically.
-- If phase A fails, the durable phase-F fence remains active.

\getenv runtime_password W2CPAY_SCHEMA56_CONTROLLER_RUNTIME_PASSWORD
\if :{?runtime_password}
\else
  \echo 'W2CPAY_SCHEMA56_CONTROLLER_RUNTIME_PASSWORD is required'
  DO $configuration_error$ BEGIN RAISE EXCEPTION 'invalid Schema56 controller runtime secret configuration'; END $configuration_error$;
\endif

SELECT length(:'runtime_password') BETWEEN 32 AND 128
  AND :'runtime_password' ~ '^[A-Za-z0-9._~-]+$' AS runtime_password_ok
\gset
\if :runtime_password_ok
\else
  DO $configuration_error$ BEGIN RAISE EXCEPTION 'invalid Schema56 controller runtime password'; END $configuration_error$;
\endif

SET statement_timeout = '60s';
SET lock_timeout = '5s';
SET idle_in_transaction_session_timeout = '30s';
SET password_encryption = 'scram-sha-256';
SET application_name = 'w2cpay/schema56-controller-runtime-login-provision';
SET search_path = pg_catalog;

DO $acquire_rotation_lock$
BEGIN
  IF NOT pg_catalog.pg_try_advisory_lock(1465012048, 5601) THEN
    RAISE EXCEPTION USING ERRCODE='55P03',
      MESSAGE='another Schema56 controller credential rotation is active';
  END IF;
END
$acquire_rotation_lock$;

CREATE TEMPORARY TABLE schema56_controller_managed_roles (
  role_name text PRIMARY KEY,
  role_kind text NOT NULL CHECK (role_kind IN ('owner','capability','login'))
) ON COMMIT PRESERVE ROWS;

INSERT INTO schema56_controller_managed_roles (role_name, role_kind) VALUES
  ('w2cpay_schema56_controller_owner', 'owner'),
  ('w2cpay_schema56_controller_runtime', 'capability'),
  ('w2cpay_schema56_controller_auditor', 'capability'),
  ('w2cpay_schema56_controller_runtime_login', 'login');

DO $assert_controller_database$
DECLARE
  direct_superuser boolean;
  owner_oid oid;
BEGIN
  SELECT role_state.rolsuper INTO direct_superuser
  FROM pg_catalog.pg_roles AS role_state
  WHERE role_state.rolname = session_user
    AND current_user = session_user;
  SELECT role_state.oid INTO owner_oid
  FROM pg_catalog.pg_roles AS role_state
  WHERE role_state.rolname = 'w2cpay_schema56_controller_owner';

  IF direct_superuser IS DISTINCT FROM true THEN
    RAISE EXCEPTION USING ERRCODE='42501',
      MESSAGE='Schema56 controller LOGIN rotation requires a direct superuser session';
  END IF;
  IF pg_catalog.current_setting('server_version_num')::integer NOT BETWEEN 160000 AND 169999
     OR pg_catalog.current_setting('max_prepared_transactions')::integer <> 0
     OR pg_catalog.current_setting('password_encryption') <> 'scram-sha-256'
     OR pg_catalog.pg_is_in_recovery() THEN
    RAISE EXCEPTION USING ERRCODE='55000',
      MESSAGE='Schema56 controller LOGIN rotation requires writable PG16, SCRAM, and no prepared transactions';
  END IF;
  IF pg_catalog.to_regclass('public.schema_migrations') IS NOT NULL
     OR pg_catalog.to_regnamespace('w2cpay_schema56_control') IS NOT NULL
     OR pg_catalog.to_regnamespace('w2cpay_schema56_controller') IS NULL THEN
    RAISE EXCEPTION USING ERRCODE='55000',
      MESSAGE='Schema56 controller LOGIN rotation refuses a non-controller database';
  END IF;
  IF (SELECT count(*) FROM pg_catalog.pg_roles
      WHERE rolname IN (
        'w2cpay_schema56_controller_owner',
        'w2cpay_schema56_controller_runtime',
        'w2cpay_schema56_controller_auditor'
      )) <> 3 THEN
    RAISE EXCEPTION USING ERRCODE='55000',
      MESSAGE='Schema56 controller capability role roster is incomplete';
  END IF;
  IF (SELECT count(*) FROM pg_catalog.pg_class AS relation
      JOIN pg_catalog.pg_namespace AS namespace ON namespace.oid = relation.relnamespace
      WHERE namespace.nspname = 'w2cpay_schema56_controller'
        AND relation.relkind = 'r') <> 4
     OR EXISTS (
       SELECT 1 FROM pg_catalog.pg_class AS relation
       JOIN pg_catalog.pg_namespace AS namespace ON namespace.oid = relation.relnamespace
       WHERE namespace.nspname = 'w2cpay_schema56_controller'
         AND relation.relkind = 'r'
         AND relation.relowner IS DISTINCT FROM owner_oid
     )
     OR (SELECT count(*) FROM pg_catalog.pg_proc AS procedure_state
         JOIN pg_catalog.pg_namespace AS namespace ON namespace.oid = procedure_state.pronamespace
	     WHERE namespace.nspname = 'w2cpay_schema56_controller') <> 21
     OR EXISTS (
       SELECT 1 FROM pg_catalog.pg_proc AS procedure_state
       JOIN pg_catalog.pg_namespace AS namespace ON namespace.oid = procedure_state.pronamespace
       WHERE namespace.nspname = 'w2cpay_schema56_controller'
         AND (procedure_state.proowner IS DISTINCT FROM owner_oid OR NOT procedure_state.prosecdef)
     ) THEN
    RAISE EXCEPTION USING ERRCODE='55000',
      MESSAGE='Schema56 controller object roster or ownership is not exact';
  END IF;
END
$assert_controller_database$;

CREATE TEMPORARY TABLE schema56_controller_sessions_to_terminate (
  role_name text PRIMARY KEY
) ON COMMIT PRESERVE ROWS;

INSERT INTO schema56_controller_sessions_to_terminate (role_name)
WITH RECURSIVE authorized(role_oid) AS (
  SELECT role_state.oid
  FROM pg_catalog.pg_roles AS role_state
  JOIN schema56_controller_managed_roles AS managed
    ON managed.role_name = role_state.rolname
  UNION
  SELECT membership.member
  FROM pg_catalog.pg_auth_members AS membership
  JOIN authorized AS prior ON prior.role_oid = membership.roleid
)
SELECT role_state.rolname::text
FROM authorized
JOIN pg_catalog.pg_roles AS role_state ON role_state.oid = authorized.role_oid;

-- Phase F: commit durable loss of controller authority before rotating the
-- credential or terminating old sessions.
BEGIN;

LOCK TABLE pg_catalog.pg_authid IN SHARE ROW EXCLUSIVE MODE;
LOCK TABLE pg_catalog.pg_db_role_setting IN SHARE ROW EXCLUSIVE MODE;
LOCK TABLE pg_catalog.pg_auth_members IN SHARE ROW EXCLUSIVE MODE;

DO $create_and_fence_login$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_catalog.pg_roles
    WHERE rolname = 'w2cpay_schema56_controller_runtime_login'
  ) THEN
    CREATE ROLE w2cpay_schema56_controller_runtime_login
      NOLOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION
      NOBYPASSRLS CONNECTION LIMIT 1 PASSWORD NULL VALID UNTIL 'infinity';
  END IF;
  ALTER ROLE w2cpay_schema56_controller_runtime_login
    NOLOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION
    NOBYPASSRLS CONNECTION LIMIT 1 PASSWORD NULL VALID UNTIL 'infinity';
  ALTER ROLE w2cpay_schema56_controller_runtime_login RESET ALL;
  ALTER ROLE w2cpay_schema56_controller_runtime_login SET statement_timeout = '30s';
  ALTER ROLE w2cpay_schema56_controller_runtime_login SET lock_timeout = '5s';
  ALTER ROLE w2cpay_schema56_controller_runtime_login SET idle_in_transaction_session_timeout = '20s';
END
$create_and_fence_login$;

ALTER ROLE w2cpay_schema56_controller_owner
  NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION
  NOBYPASSRLS CONNECTION LIMIT -1 PASSWORD NULL VALID UNTIL 'infinity';
ALTER ROLE w2cpay_schema56_controller_runtime
  NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION
  NOBYPASSRLS CONNECTION LIMIT -1 PASSWORD NULL VALID UNTIL 'infinity';
ALTER ROLE w2cpay_schema56_controller_auditor
  NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION
  NOBYPASSRLS CONNECTION LIMIT -1 PASSWORD NULL VALID UNTIL 'infinity';

DO $remove_managed_memberships$
DECLARE
  edge record;
BEGIN
  FOR edge IN
    SELECT granted.rolname AS granted_role,
           member.rolname AS member_role,
           grantor.rolname AS grantor_role
    FROM pg_catalog.pg_auth_members AS membership
    JOIN pg_catalog.pg_roles AS granted ON granted.oid = membership.roleid
    JOIN pg_catalog.pg_roles AS member ON member.oid = membership.member
    JOIN pg_catalog.pg_roles AS grantor ON grantor.oid = membership.grantor
    WHERE granted.rolname IN (SELECT role_name FROM schema56_controller_managed_roles)
       OR member.rolname IN (SELECT role_name FROM schema56_controller_managed_roles)
       OR grantor.rolname IN (SELECT role_name FROM schema56_controller_managed_roles)
    ORDER BY granted.rolname, member.rolname, grantor.rolname
  LOOP
    EXECUTE pg_catalog.format(
      'REVOKE %I FROM %I GRANTED BY %I CASCADE',
      edge.granted_role, edge.member_role, edge.grantor_role
    );
  END LOOP;
END
$remove_managed_memberships$;

DO $revoke_managed_database_acl$
DECLARE
  database_state record;
  managed record;
BEGIN
  FOR database_state IN SELECT datname FROM pg_catalog.pg_database ORDER BY datname LOOP
    FOR managed IN
      SELECT role_name FROM schema56_controller_managed_roles
      WHERE role_kind IN ('capability','login') ORDER BY role_name
    LOOP
      EXECUTE pg_catalog.format(
        'REVOKE ALL PRIVILEGES ON DATABASE %I FROM %I',
        database_state.datname, managed.role_name
      );
    END LOOP;
  END LOOP;
END
$revoke_managed_database_acl$;

REVOKE ALL ON SCHEMA w2cpay_schema56_controller FROM
  w2cpay_schema56_controller_runtime,
  w2cpay_schema56_controller_auditor,
  w2cpay_schema56_controller_runtime_login;
REVOKE ALL ON ALL TABLES IN SCHEMA w2cpay_schema56_controller FROM
  w2cpay_schema56_controller_runtime,
  w2cpay_schema56_controller_auditor,
  w2cpay_schema56_controller_runtime_login;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA w2cpay_schema56_controller FROM
  w2cpay_schema56_controller_runtime,
  w2cpay_schema56_controller_auditor,
  w2cpay_schema56_controller_runtime_login;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA w2cpay_schema56_controller FROM
  w2cpay_schema56_controller_runtime,
  w2cpay_schema56_controller_auditor,
  w2cpay_schema56_controller_runtime_login;

DO $assert_phase_f$
BEGIN
  IF EXISTS (
    SELECT 1
    FROM pg_catalog.pg_auth_members AS membership
    JOIN pg_catalog.pg_roles AS granted ON granted.oid = membership.roleid
    JOIN pg_catalog.pg_roles AS member ON member.oid = membership.member
    JOIN pg_catalog.pg_roles AS grantor ON grantor.oid = membership.grantor
    WHERE granted.rolname IN (SELECT role_name FROM schema56_controller_managed_roles)
       OR member.rolname IN (SELECT role_name FROM schema56_controller_managed_roles)
       OR grantor.rolname IN (SELECT role_name FROM schema56_controller_managed_roles)
  ) OR EXISTS (
    SELECT 1
    FROM schema56_controller_managed_roles AS managed
    JOIN pg_catalog.pg_roles AS role_state ON role_state.rolname = managed.role_name
    JOIN pg_catalog.pg_authid AS auth_state ON auth_state.oid = role_state.oid
    WHERE role_state.rolcanlogin OR auth_state.rolpassword IS NOT NULL
  ) OR pg_catalog.has_schema_privilege(
    'w2cpay_schema56_controller_runtime', 'w2cpay_schema56_controller', 'USAGE'
  ) OR pg_catalog.has_schema_privilege(
    'w2cpay_schema56_controller_auditor', 'w2cpay_schema56_controller', 'USAGE'
  ) OR pg_catalog.has_schema_privilege(
    'w2cpay_schema56_controller_runtime_login', 'w2cpay_schema56_controller', 'USAGE'
  ) THEN
    RAISE EXCEPTION USING ERRCODE='55000',
      MESSAGE='Schema56 controller phase-F fence is incomplete';
  END IF;
END
$assert_phase_f$;

COMMIT;

CREATE TEMPORARY TABLE schema56_controller_backend_snapshot (
  pid integer PRIMARY KEY,
  backend_start timestamptz NOT NULL
) ON COMMIT PRESERVE ROWS;

INSERT INTO schema56_controller_backend_snapshot (pid, backend_start)
SELECT activity.pid, activity.backend_start
FROM pg_catalog.pg_stat_activity AS activity
JOIN schema56_controller_sessions_to_terminate AS target
  ON target.role_name = activity.usename
WHERE activity.pid <> pg_catalog.pg_backend_pid();

DO $terminate_old_sessions$
DECLARE
  target record;
BEGIN
  FOR target IN SELECT pid FROM schema56_controller_backend_snapshot ORDER BY pid LOOP
    PERFORM pg_catalog.pg_terminate_backend(target.pid, 5000);
  END LOOP;
END
$terminate_old_sessions$;

DO $assert_old_sessions_absent$
BEGIN
  IF EXISTS (
    SELECT 1 FROM pg_catalog.pg_stat_activity AS activity
    JOIN schema56_controller_backend_snapshot AS target
      ON target.pid = activity.pid AND target.backend_start = activity.backend_start
    WHERE activity.pid <> pg_catalog.pg_backend_pid()
  ) OR EXISTS (
    SELECT 1 FROM pg_catalog.pg_stat_activity AS activity
    JOIN schema56_controller_sessions_to_terminate AS target
      ON target.role_name = activity.usename
    WHERE activity.pid <> pg_catalog.pg_backend_pid()
  ) OR EXISTS (
    SELECT 1 FROM pg_catalog.pg_prepared_xacts AS prepared
    JOIN schema56_controller_sessions_to_terminate AS target
      ON target.role_name = prepared.owner
  ) THEN
    RAISE EXCEPTION USING ERRCODE='55000',
      MESSAGE='Schema56 controller old-session barrier is incomplete';
  END IF;
END
$assert_old_sessions_absent$;

-- Phase A: restore only the fixed capability graph and activate one new SCRAM
-- credential. The committed phase-F fence remains if this transaction fails.
BEGIN;

LOCK TABLE pg_catalog.pg_authid IN SHARE ROW EXCLUSIVE MODE;
LOCK TABLE pg_catalog.pg_db_role_setting IN SHARE ROW EXCLUSIVE MODE;
LOCK TABLE pg_catalog.pg_auth_members IN SHARE ROW EXCLUSIVE MODE;

DO $assert_login_has_no_direct_authority$
BEGIN
  IF EXISTS (
    SELECT 1
    FROM pg_catalog.pg_shdepend AS dependency
    JOIN pg_catalog.pg_roles AS role_state ON role_state.oid = dependency.refobjid
    WHERE dependency.refclassid = 'pg_catalog.pg_authid'::regclass
      AND role_state.rolname = 'w2cpay_schema56_controller_runtime_login'
      AND dependency.deptype IN ('a','o')
  ) THEN
    RAISE EXCEPTION USING ERRCODE='55000',
      MESSAGE='Schema56 controller LOGIN owns an object or retains a direct ACL';
  END IF;
END
$assert_login_has_no_direct_authority$;

DO $grant_controller_database_connect$
BEGIN
  EXECUTE pg_catalog.format(
    'GRANT CONNECT ON DATABASE %I TO w2cpay_schema56_controller_runtime, w2cpay_schema56_controller_auditor',
    current_database()
  );
END
$grant_controller_database_connect$;

GRANT USAGE ON SCHEMA w2cpay_schema56_controller TO
  w2cpay_schema56_controller_runtime,
  w2cpay_schema56_controller_auditor;

GRANT EXECUTE ON FUNCTION w2cpay_schema56_controller.claim_operation_v1(
  bytea, text, bytea, bytea, bytea, bigint
) TO w2cpay_schema56_controller_runtime;
GRANT EXECUTE ON FUNCTION w2cpay_schema56_controller.commit_operation_v1(
  bytea, text, bytea, bytea, bigint, bytea, bytea
) TO w2cpay_schema56_controller_runtime;
GRANT EXECUTE ON FUNCTION w2cpay_schema56_controller.resolve_operation_v1(
  bytea, text, bytea, bytea
) TO w2cpay_schema56_controller_runtime, w2cpay_schema56_controller_auditor;
GRANT EXECUTE ON FUNCTION w2cpay_schema56_controller.open_change_session_v1(
  bytea, bytea, bytea, bytea, bytea, bytea, bytea, bigint
) TO w2cpay_schema56_controller_runtime;
GRANT EXECUTE ON FUNCTION w2cpay_schema56_controller.record_credential_fence_v1(
  bytea, bytea, bytea, bytea, bytea, bytea, bytea, bigint
) TO w2cpay_schema56_controller_runtime;
GRANT EXECUTE ON FUNCTION w2cpay_schema56_controller.record_admission_close_v1(
  bytea, bytea, bytea, bytea, bytea, bytea, bytea, bytea, bigint
) TO w2cpay_schema56_controller_runtime;
GRANT EXECUTE ON FUNCTION w2cpay_schema56_controller.release_change_session_v1(
  bytea, bytea, bytea, bigint
) TO w2cpay_schema56_controller_runtime;
GRANT EXECUTE ON FUNCTION w2cpay_schema56_controller.reserve_crash_session_v1(
  bytea, bytea, bytea, bytea, bytea, bytea, bytea, bigint
) TO w2cpay_schema56_controller_runtime;
GRANT EXECUTE ON FUNCTION w2cpay_schema56_controller.bind_crash_evidence_v1(
  bytea, bytea, bytea, bytea, bytea, bytea, bigint, bytea, bytea, bigint
) TO w2cpay_schema56_controller_runtime;
GRANT EXECUTE ON FUNCTION w2cpay_schema56_controller.record_crash_control_termination_v1(
  bytea, bytea, bytea, bytea, bytea, bytea, bigint
) TO w2cpay_schema56_controller_runtime;
GRANT EXECUTE ON FUNCTION w2cpay_schema56_controller.release_crash_session_v1(
  bytea, bytea, bytea, bigint
) TO w2cpay_schema56_controller_runtime;
GRANT EXECUTE ON FUNCTION w2cpay_schema56_controller.inspect_active_session_v1(bytea)
TO w2cpay_schema56_controller_runtime, w2cpay_schema56_controller_auditor;
GRANT EXECUTE ON FUNCTION w2cpay_schema56_controller.resolve_session_v1(bytea, bytea)
TO w2cpay_schema56_controller_runtime, w2cpay_schema56_controller_auditor;
GRANT EXECUTE ON FUNCTION w2cpay_schema56_controller.host_acquire_change_v1(
  bytea, bytea, bytea, bigint, bytea, bytea, bigint
) TO w2cpay_schema56_controller_runtime;
GRANT EXECUTE ON FUNCTION w2cpay_schema56_controller.host_record_credential_v1(
  bytea, bytea, bytea, bytea, bigint
) TO w2cpay_schema56_controller_runtime;
GRANT EXECUTE ON FUNCTION w2cpay_schema56_controller.host_record_admission_v1(
  bytea, bytea, bytea, bytea, bytea, bigint
) TO w2cpay_schema56_controller_runtime;
GRANT EXECUTE ON FUNCTION w2cpay_schema56_controller.host_release_change_v1(
  bytea, bytea, bytea, boolean, bigint
) TO w2cpay_schema56_controller_runtime;
GRANT EXECUTE ON FUNCTION w2cpay_schema56_controller.host_lock_change_v1(
  bytea, bytea, bytea
) TO w2cpay_schema56_controller_runtime;
GRANT EXECUTE ON FUNCTION w2cpay_schema56_controller.host_acquire_crash_v1(
  bytea, bytea, bytea, bigint, bytea, bytea, bytea, bigint
) TO w2cpay_schema56_controller_runtime;
GRANT EXECUTE ON FUNCTION w2cpay_schema56_controller.host_release_crash_v1(
  bytea, bytea, bytea, bigint
) TO w2cpay_schema56_controller_runtime;
GRANT EXECUTE ON FUNCTION w2cpay_schema56_controller.host_inspect_v1(bytea)
TO w2cpay_schema56_controller_runtime, w2cpay_schema56_controller_auditor;

GRANT w2cpay_schema56_controller_runtime
TO w2cpay_schema56_controller_runtime_login
WITH ADMIN FALSE, INHERIT TRUE, SET FALSE;

SELECT pg_catalog.format(
  'ALTER ROLE w2cpay_schema56_controller_runtime_login PASSWORD %L',
  :'runtime_password'
) \gexec
ALTER ROLE w2cpay_schema56_controller_runtime_login LOGIN;

DO $assert_exact_activation$
BEGIN
  IF (
    SELECT count(*)
    FROM pg_catalog.pg_roles AS role_state
    JOIN pg_catalog.pg_authid AS auth_state ON auth_state.oid = role_state.oid
    WHERE role_state.rolname = 'w2cpay_schema56_controller_runtime_login'
      AND role_state.rolcanlogin
      AND role_state.rolinherit
      AND NOT role_state.rolsuper
      AND NOT role_state.rolcreatedb
      AND NOT role_state.rolcreaterole
      AND NOT role_state.rolreplication
      AND NOT role_state.rolbypassrls
      AND role_state.rolconnlimit = 1
      AND role_state.rolvaliduntil = 'infinity'::timestamptz
      AND pg_catalog.cardinality(role_state.rolconfig) = 3
      AND role_state.rolconfig @> ARRAY[
        'statement_timeout=30s',
        'lock_timeout=5s',
        'idle_in_transaction_session_timeout=20s'
      ]::text[]
      AND auth_state.rolpassword LIKE 'SCRAM-SHA-256$%'
  ) <> 1 OR EXISTS (
    SELECT 1
    FROM pg_catalog.pg_roles AS role_state
    JOIN pg_catalog.pg_authid AS auth_state ON auth_state.oid = role_state.oid
    WHERE role_state.rolname IN (
      'w2cpay_schema56_controller_owner',
      'w2cpay_schema56_controller_runtime',
      'w2cpay_schema56_controller_auditor'
    )
      AND (role_state.rolcanlogin OR role_state.rolinherit
           OR role_state.rolsuper OR role_state.rolcreatedb
           OR role_state.rolcreaterole OR role_state.rolreplication
           OR role_state.rolbypassrls OR role_state.rolconnlimit <> -1
           OR auth_state.rolpassword IS NOT NULL)
  ) OR (
    SELECT count(*)
    FROM pg_catalog.pg_auth_members AS membership
    JOIN pg_catalog.pg_roles AS granted ON granted.oid = membership.roleid
    JOIN pg_catalog.pg_roles AS member ON member.oid = membership.member
    WHERE granted.rolname = 'w2cpay_schema56_controller_runtime'
      AND member.rolname = 'w2cpay_schema56_controller_runtime_login'
      AND NOT membership.admin_option
      AND membership.inherit_option
      AND NOT membership.set_option
  ) <> 1 OR EXISTS (
    SELECT 1
    FROM pg_catalog.pg_auth_members AS membership
    JOIN pg_catalog.pg_roles AS granted ON granted.oid = membership.roleid
    JOIN pg_catalog.pg_roles AS member ON member.oid = membership.member
    WHERE (granted.rolname IN (SELECT role_name FROM schema56_controller_managed_roles)
       OR member.rolname IN (SELECT role_name FROM schema56_controller_managed_roles))
      AND (granted.rolname, member.rolname) <>
          ('w2cpay_schema56_controller_runtime', 'w2cpay_schema56_controller_runtime_login')
  ) OR pg_catalog.has_table_privilege(
    'w2cpay_schema56_controller_runtime_login',
    'w2cpay_schema56_controller.operation_journal_v1',
    'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER'
  ) OR pg_catalog.has_table_privilege(
    'w2cpay_schema56_controller_runtime_login',
    'w2cpay_schema56_controller.session_authority_v1',
    'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER'
  ) OR pg_catalog.has_table_privilege(
    'w2cpay_schema56_controller_runtime_login',
    'w2cpay_schema56_controller.session_ledger_v1',
    'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER'
  ) OR pg_catalog.has_table_privilege(
    'w2cpay_schema56_controller_runtime_login',
    'w2cpay_schema56_controller.host_authority_v1',
    'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER'
  ) OR EXISTS (
    SELECT 1
    FROM pg_catalog.pg_shdepend AS dependency
    JOIN pg_catalog.pg_roles AS role_state ON role_state.oid = dependency.refobjid
    WHERE dependency.refclassid = 'pg_catalog.pg_authid'::regclass
      AND role_state.rolname = 'w2cpay_schema56_controller_runtime_login'
      AND dependency.deptype IN ('a','o')
  ) THEN
    RAISE EXCEPTION USING ERRCODE='55000',
      MESSAGE='Schema56 controller runtime LOGIN activation posture is not exact';
  END IF;
END
$assert_exact_activation$;

COMMIT;

DO $release_rotation_lock$
BEGIN
  IF NOT pg_catalog.pg_advisory_unlock(1465012048, 5601) THEN
    RAISE EXCEPTION USING ERRCODE='55000',
      MESSAGE='Schema56 controller rotation lock was not held';
  END IF;
END
$release_rotation_lock$;

\set runtime_password ''
\set QUIET off
\echo 'SCHEMA56_CONTROLLER_RUNTIME_LOGIN_ACTIVE|LOGIN=1|MEMBERSHIP=1|OWNER_LOGIN=0|SCRAM=1|CONNECTION_LIMIT=1'
