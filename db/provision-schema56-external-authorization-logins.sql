\set ON_ERROR_STOP on
\set QUIET on
\set VERBOSITY terse
\set ECHO none

-- Credential rotation for the dedicated external Schema56 authorization
-- control database.  This file is intentionally separate from the one-shot
-- database bootstrap.  It creates exactly three LOGIN identities and never
-- creates a LOGIN for the owner role.
--
-- Rotation is fail closed across two committed phases:
--   F: remove the capability ACLs and every managed membership, force all
--      managed identities to NOLOGIN/PASSWORD NULL, then commit;
--   A: after old-session termination, restore only the fixed ACL graph, install
--      three distinct SCRAM credentials, verify, and enable LOGIN atomically.
-- If phase A fails, phase F remains durable and no old credential can log in.

\getenv issuer_password W2CPAY_SCHEMA56_AUTHORIZATION_ISSUER_PASSWORD
\getenv consumer_password W2CPAY_SCHEMA56_AUTHORIZATION_CONSUMER_PASSWORD
\getenv auditor_password W2CPAY_SCHEMA56_AUTHORIZATION_AUDITOR_PASSWORD

\if :{?issuer_password}
\else
  \echo 'W2CPAY_SCHEMA56_AUTHORIZATION_ISSUER_PASSWORD is required'
  DO $configuration_error$ BEGIN RAISE EXCEPTION 'invalid Schema56 external authorization secret configuration'; END $configuration_error$;
\endif
\if :{?consumer_password}
\else
  \echo 'W2CPAY_SCHEMA56_AUTHORIZATION_CONSUMER_PASSWORD is required'
  DO $configuration_error$ BEGIN RAISE EXCEPTION 'invalid Schema56 external authorization secret configuration'; END $configuration_error$;
\endif
\if :{?auditor_password}
\else
  \echo 'W2CPAY_SCHEMA56_AUTHORIZATION_AUDITOR_PASSWORD is required'
  DO $configuration_error$ BEGIN RAISE EXCEPTION 'invalid Schema56 external authorization secret configuration'; END $configuration_error$;
\endif

SELECT
  length(:'issuer_password') BETWEEN 32 AND 128
    AND :'issuer_password' ~ '^[A-Za-z0-9._~-]+$' AS issuer_password_ok,
  length(:'consumer_password') BETWEEN 32 AND 128
    AND :'consumer_password' ~ '^[A-Za-z0-9._~-]+$' AS consumer_password_ok,
  length(:'auditor_password') BETWEEN 32 AND 128
    AND :'auditor_password' ~ '^[A-Za-z0-9._~-]+$' AS auditor_password_ok,
  :'issuer_password' <> :'consumer_password'
    AND :'issuer_password' <> :'auditor_password'
    AND :'consumer_password' <> :'auditor_password' AS passwords_distinct
\gset

\if :issuer_password_ok
\else
  DO $configuration_error$ BEGIN RAISE EXCEPTION 'invalid Schema56 external authorization issuer password'; END $configuration_error$;
\endif
\if :consumer_password_ok
\else
  DO $configuration_error$ BEGIN RAISE EXCEPTION 'invalid Schema56 external authorization consumer password'; END $configuration_error$;
\endif
\if :auditor_password_ok
\else
  DO $configuration_error$ BEGIN RAISE EXCEPTION 'invalid Schema56 external authorization auditor password'; END $configuration_error$;
\endif
\if :passwords_distinct
\else
  DO $configuration_error$ BEGIN RAISE EXCEPTION 'Schema56 external authorization database passwords must be distinct'; END $configuration_error$;
\endif

SET statement_timeout = '60s';
SET lock_timeout = '5s';
SET idle_in_transaction_session_timeout = '30s';
SET password_encryption = 'scram-sha-256';
SET application_name = 'w2cpay/schema56-external-authorization-login-provision';
SET search_path = pg_catalog;

-- This session-level lock spans both transactions and the termination barrier.
-- A competing invocation refuses instead of waiting behind secret rotation.
DO $acquire_rotation_lock$
BEGIN
  IF NOT pg_catalog.pg_try_advisory_lock(1465012048, 56) THEN
    RAISE EXCEPTION USING ERRCODE='55P03',
      MESSAGE='another Schema56 external authorization credential rotation is active';
  END IF;
END
$acquire_rotation_lock$;

CREATE TEMPORARY TABLE schema56_external_managed_roles (
  role_name text PRIMARY KEY,
  role_kind text NOT NULL CHECK (role_kind IN ('owner','capability','login')),
  capability_role_name text NULL
) ON COMMIT PRESERVE ROWS;

INSERT INTO schema56_external_managed_roles (
  role_name, role_kind, capability_role_name
) VALUES
  ('w2cpay_schema56_control_owner', 'owner', NULL),
  ('w2cpay_schema56_authorization_issuer', 'capability', NULL),
  ('w2cpay_schema56_authorization_consumer', 'capability', NULL),
  ('w2cpay_schema56_authorization_auditor', 'capability', NULL),
  ('w2cpay_schema56_authorization_issuer_login', 'login',
   'w2cpay_schema56_authorization_issuer'),
  ('w2cpay_schema56_authorization_consumer_login', 'login',
   'w2cpay_schema56_authorization_consumer'),
  ('w2cpay_schema56_authorization_auditor_login', 'login',
   'w2cpay_schema56_authorization_auditor');

CREATE TEMPORARY TABLE schema56_external_sessions_to_terminate (
  role_name text PRIMARY KEY
) ON COMMIT PRESERVE ROWS;

-- Refuse an application database or an incomplete/tampered bootstrap before
-- any role mutation.  The application migration tree is never consulted as an
-- authorization source.
DO $assert_external_control_database$
DECLARE
  direct_superuser boolean;
BEGIN
  SELECT role_state.rolsuper
  INTO direct_superuser
  FROM pg_catalog.pg_roles AS role_state
  WHERE role_state.rolname = session_user
    AND current_user = session_user;

  IF direct_superuser IS DISTINCT FROM true THEN
    RAISE EXCEPTION USING ERRCODE='42501',
      MESSAGE='Schema56 external authorization LOGIN provisioning requires a direct superuser session';
  END IF;
  IF pg_catalog.current_setting('max_prepared_transactions')::integer <> 0 THEN
    RAISE EXCEPTION USING ERRCODE='55000',
      MESSAGE='Schema56 external authorization LOGIN provisioning requires max_prepared_transactions=0';
  END IF;
  IF pg_catalog.current_setting('password_encryption') <> 'scram-sha-256' THEN
    RAISE EXCEPTION USING ERRCODE='55000',
      MESSAGE='Schema56 external authorization LOGIN provisioning requires SCRAM';
  END IF;
  IF pg_catalog.to_regclass('public.schema_migrations') IS NOT NULL THEN
    RAISE EXCEPTION USING ERRCODE='55000',
      MESSAGE='Schema56 external authorization LOGIN provisioning refuses the W2CPAY application database';
  END IF;
  IF pg_catalog.to_regnamespace('w2cpay_schema56_control') IS NULL
     OR pg_catalog.to_regclass(
       'w2cpay_schema56_control.process_death_authorizations_v1'
     ) IS NULL
     OR pg_catalog.to_regprocedure(
       'w2cpay_schema56_control.consume_process_death_authorization_v1(bytea,bytea,bigint,bytea)'
     ) IS NULL THEN
    RAISE EXCEPTION USING ERRCODE='55000',
      MESSAGE='Schema56 external authorization bootstrap is incomplete';
  END IF;
  IF (
    SELECT count(*)
    FROM pg_catalog.pg_roles
    WHERE rolname IN (
      'w2cpay_schema56_control_owner',
      'w2cpay_schema56_authorization_issuer',
      'w2cpay_schema56_authorization_consumer',
      'w2cpay_schema56_authorization_auditor'
    )
  ) <> 4 THEN
    RAISE EXCEPTION USING ERRCODE='55000',
      MESSAGE='Schema56 external authorization capability role roster is incomplete';
  END IF;
END
$assert_external_control_database$;

-- Capture every session identity that can reach a managed role through an
-- incoming membership chain.  The snapshot is taken before phase F removes
-- the edges, so pre-existing proxy sessions are included in the barrier.
INSERT INTO schema56_external_sessions_to_terminate (role_name)
WITH RECURSIVE authorized(role_oid) AS (
  SELECT role_state.oid
  FROM pg_catalog.pg_roles AS role_state
  JOIN schema56_external_managed_roles AS managed
    ON managed.role_name = role_state.rolname
  UNION
  SELECT membership.member
  FROM pg_catalog.pg_auth_members AS membership
  JOIN authorized AS prior ON prior.role_oid = membership.roleid
)
SELECT role_state.rolname::text
FROM authorized
JOIN pg_catalog.pg_roles AS role_state ON role_state.oid = authorized.role_oid;

-- Phase F: durable, committed loss of all external authorization runtime
-- authority.  Existing SET ROLE sessions lose the underlying ACLs at commit;
-- new sessions are prevented by NOLOGIN/PASSWORD NULL and removed membership.
BEGIN;

LOCK TABLE pg_catalog.pg_authid IN SHARE ROW EXCLUSIVE MODE;
LOCK TABLE pg_catalog.pg_db_role_setting IN SHARE ROW EXCLUSIVE MODE;
LOCK TABLE pg_catalog.pg_auth_members IN SHARE ROW EXCLUSIVE MODE;

DO $create_and_fence_login_roles$
DECLARE
  managed record;
  role_setting record;
BEGIN
  FOR managed IN
    SELECT role_name
    FROM schema56_external_managed_roles
    WHERE role_kind = 'login'
    ORDER BY role_name
  LOOP
    IF NOT EXISTS (
      SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = managed.role_name
    ) THEN
      EXECUTE pg_catalog.format(
        'CREATE ROLE %I NOLOGIN INHERIT NOSUPERUSER NOCREATEDB ' ||
        'NOCREATEROLE NOREPLICATION NOBYPASSRLS CONNECTION LIMIT -1 ' ||
        'PASSWORD NULL VALID UNTIL ''infinity''',
        managed.role_name
      );
    END IF;
    EXECUTE pg_catalog.format(
      'ALTER ROLE %I NOLOGIN INHERIT NOSUPERUSER NOCREATEDB ' ||
      'NOCREATEROLE NOREPLICATION NOBYPASSRLS CONNECTION LIMIT -1 ' ||
      'PASSWORD NULL VALID UNTIL ''infinity''',
      managed.role_name
    );
    EXECUTE pg_catalog.format('ALTER ROLE %I RESET ALL', managed.role_name);
    EXECUTE pg_catalog.format(
      'ALTER ROLE %I SET search_path = pg_catalog', managed.role_name
    );

    FOR role_setting IN
      SELECT database_state.datname
      FROM pg_catalog.pg_db_role_setting AS setting_state
      JOIN pg_catalog.pg_roles AS role_state
        ON role_state.oid = setting_state.setrole
      JOIN pg_catalog.pg_database AS database_state
        ON database_state.oid = setting_state.setdatabase
      WHERE role_state.rolname = managed.role_name
        AND setting_state.setdatabase <> 0
    LOOP
      EXECUTE pg_catalog.format(
        'ALTER ROLE %I IN DATABASE %I RESET ALL',
        managed.role_name, role_setting.datname
      );
    END LOOP;
  END LOOP;
END
$create_and_fence_login_roles$;

-- Reassert non-login posture for owner and capabilities.  Their passwords and
-- role settings are never credential or policy inputs.
DO $fence_non_login_roles$
DECLARE
  managed record;
  role_setting record;
BEGIN
  FOR managed IN
    SELECT role_name
    FROM schema56_external_managed_roles
    WHERE role_kind <> 'login'
    ORDER BY role_name
  LOOP
    EXECUTE pg_catalog.format(
      'ALTER ROLE %I NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB ' ||
      'NOCREATEROLE NOREPLICATION NOBYPASSRLS CONNECTION LIMIT -1 ' ||
      'PASSWORD NULL VALID UNTIL ''infinity''',
      managed.role_name
    );
    EXECUTE pg_catalog.format('ALTER ROLE %I RESET ALL', managed.role_name);
    FOR role_setting IN
      SELECT database_state.datname
      FROM pg_catalog.pg_db_role_setting AS setting_state
      JOIN pg_catalog.pg_roles AS role_state
        ON role_state.oid = setting_state.setrole
      JOIN pg_catalog.pg_database AS database_state
        ON database_state.oid = setting_state.setdatabase
      WHERE role_state.rolname = managed.role_name
        AND setting_state.setdatabase <> 0
    LOOP
      EXECUTE pg_catalog.format(
        'ALTER ROLE %I IN DATABASE %I RESET ALL',
        managed.role_name, role_setting.datname
      );
    END LOOP;
  END LOOP;
END
$fence_non_login_roles$;

-- Remove every membership with a managed endpoint or managed grantor.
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
    WHERE granted.rolname IN (SELECT role_name FROM schema56_external_managed_roles)
       OR member.rolname IN (SELECT role_name FROM schema56_external_managed_roles)
       OR grantor.rolname IN (SELECT role_name FROM schema56_external_managed_roles)
    ORDER BY granted.rolname, member.rolname, grantor.rolname
  LOOP
    EXECUTE pg_catalog.format(
      'REVOKE %I FROM %I GRANTED BY %I CASCADE',
      edge.granted_role, edge.member_role, edge.grantor_role
    );
  END LOOP;
END
$remove_managed_memberships$;

-- Remove all database ACLs from the three LOGINs and three capabilities.
DO $revoke_managed_database_acl$
DECLARE
  database_state record;
  managed record;
BEGIN
  FOR database_state IN
    SELECT datname FROM pg_catalog.pg_database ORDER BY datname
  LOOP
    FOR managed IN
      SELECT role_name
      FROM schema56_external_managed_roles
      WHERE role_kind IN ('capability','login')
      ORDER BY role_name
    LOOP
      EXECUTE pg_catalog.format(
        'REVOKE ALL PRIVILEGES ON DATABASE %I FROM %I',
        database_state.datname, managed.role_name
      );
    END LOOP;
  END LOOP;
END
$revoke_managed_database_acl$;

REVOKE ALL ON SCHEMA w2cpay_schema56_control FROM
  w2cpay_schema56_authorization_issuer,
  w2cpay_schema56_authorization_consumer,
  w2cpay_schema56_authorization_auditor;
REVOKE ALL ON TABLE
  w2cpay_schema56_control.process_death_authorizations_v1
FROM
  w2cpay_schema56_authorization_issuer,
  w2cpay_schema56_authorization_consumer,
  w2cpay_schema56_authorization_auditor;
REVOKE ALL ON FUNCTION
  w2cpay_schema56_control.consume_process_death_authorization_v1(
    bytea, bytea, bigint, bytea
  )
FROM
  w2cpay_schema56_authorization_issuer,
  w2cpay_schema56_authorization_consumer,
  w2cpay_schema56_authorization_auditor;

DO $revoke_managed_column_acl$
DECLARE
  column_grant record;
BEGIN
  FOR column_grant IN
    SELECT DISTINCT attribute_state.attname,
           privilege_state.privilege_type,
           grantee.rolname AS grantee_name
    FROM pg_catalog.pg_attribute AS attribute_state
    JOIN pg_catalog.pg_class AS relation_state
      ON relation_state.oid = attribute_state.attrelid
    JOIN pg_catalog.pg_namespace AS namespace_state
      ON namespace_state.oid = relation_state.relnamespace
    CROSS JOIN LATERAL pg_catalog.aclexplode(attribute_state.attacl)
      AS privilege_state
    JOIN pg_catalog.pg_roles AS grantee
      ON grantee.oid = privilege_state.grantee
    WHERE namespace_state.nspname = 'w2cpay_schema56_control'
      AND relation_state.relname = 'process_death_authorizations_v1'
      AND attribute_state.attnum > 0
      AND NOT attribute_state.attisdropped
      AND grantee.rolname IN (
        SELECT role_name FROM schema56_external_managed_roles
        WHERE role_kind IN ('capability','login')
      )
  LOOP
    EXECUTE pg_catalog.format(
      'REVOKE %s (%I) ON TABLE ' ||
      'w2cpay_schema56_control.process_death_authorizations_v1 FROM %I',
      column_grant.privilege_type,
      column_grant.attname,
      column_grant.grantee_name
    );
  END LOOP;
END
$revoke_managed_column_acl$;

DO $assert_phase_f$
BEGIN
  IF EXISTS (
    SELECT 1
    FROM pg_catalog.pg_auth_members AS membership
    JOIN pg_catalog.pg_roles AS granted ON granted.oid = membership.roleid
    JOIN pg_catalog.pg_roles AS member ON member.oid = membership.member
    JOIN pg_catalog.pg_roles AS grantor ON grantor.oid = membership.grantor
    WHERE granted.rolname IN (SELECT role_name FROM schema56_external_managed_roles)
       OR member.rolname IN (SELECT role_name FROM schema56_external_managed_roles)
       OR grantor.rolname IN (SELECT role_name FROM schema56_external_managed_roles)
  ) OR EXISTS (
    SELECT 1
    FROM schema56_external_managed_roles AS managed
    JOIN pg_catalog.pg_roles AS role_state ON role_state.rolname = managed.role_name
    JOIN pg_catalog.pg_authid AS auth_state ON auth_state.oid = role_state.oid
    WHERE role_state.rolcanlogin OR auth_state.rolpassword IS NOT NULL
  ) OR pg_catalog.has_schema_privilege(
    'w2cpay_schema56_authorization_issuer',
    'w2cpay_schema56_control', 'USAGE'
  ) OR pg_catalog.has_schema_privilege(
    'w2cpay_schema56_authorization_consumer',
    'w2cpay_schema56_control', 'USAGE'
  ) OR pg_catalog.has_schema_privilege(
    'w2cpay_schema56_authorization_auditor',
    'w2cpay_schema56_control', 'USAGE'
  ) THEN
    RAISE EXCEPTION USING ERRCODE='55000',
      MESSAGE='Schema56 external authorization phase-F fence is incomplete';
  END IF;
END
$assert_phase_f$;

COMMIT;

-- The durable fence is now visible to every backend.  Terminate both direct
-- LOGIN sessions and pre-fence proxy sessions discovered through the old role
-- graph.  PostgreSQL 16 waits up to five seconds for each backend to exit.
CREATE TEMPORARY TABLE schema56_external_backend_snapshot (
  pid integer PRIMARY KEY,
  backend_start timestamptz NOT NULL
) ON COMMIT PRESERVE ROWS;

INSERT INTO schema56_external_backend_snapshot (pid, backend_start)
SELECT activity.pid, activity.backend_start
FROM pg_catalog.pg_stat_activity AS activity
JOIN schema56_external_sessions_to_terminate AS target
  ON target.role_name = activity.usename
WHERE activity.pid <> pg_catalog.pg_backend_pid();

DO $terminate_old_sessions$
DECLARE
  target record;
BEGIN
  FOR target IN
    SELECT pid FROM schema56_external_backend_snapshot ORDER BY pid
  LOOP
    PERFORM pg_catalog.pg_terminate_backend(target.pid, 5000);
  END LOOP;
END
$terminate_old_sessions$;

DO $assert_old_sessions_absent$
BEGIN
  IF EXISTS (
    SELECT 1
    FROM pg_catalog.pg_stat_activity AS activity
    JOIN schema56_external_backend_snapshot AS target
      ON target.pid = activity.pid
     AND target.backend_start = activity.backend_start
    WHERE activity.pid <> pg_catalog.pg_backend_pid()
  ) OR EXISTS (
    SELECT 1
    FROM pg_catalog.pg_stat_activity AS activity
    JOIN schema56_external_sessions_to_terminate AS target
      ON target.role_name = activity.usename
    WHERE activity.pid <> pg_catalog.pg_backend_pid()
  ) OR EXISTS (
    SELECT 1
    FROM pg_catalog.pg_prepared_xacts AS prepared
    JOIN schema56_external_sessions_to_terminate AS target
      ON target.role_name = prepared.owner
  ) THEN
    RAISE EXCEPTION USING ERRCODE='55000',
      MESSAGE='Schema56 external authorization old-session barrier is incomplete';
  END IF;
END
$assert_old_sessions_absent$;

-- Phase A: restore the exact capability and identity graph.  All changes below
-- are rollback-safe while the already-committed phase-F fence remains active.
BEGIN;

LOCK TABLE pg_catalog.pg_authid IN SHARE ROW EXCLUSIVE MODE;
LOCK TABLE pg_catalog.pg_db_role_setting IN SHARE ROW EXCLUSIVE MODE;
LOCK TABLE pg_catalog.pg_auth_members IN SHARE ROW EXCLUSIVE MODE;

DO $assert_owned_objects_unchanged$
DECLARE
  owner_oid oid;
BEGIN
  SELECT oid INTO owner_oid
  FROM pg_catalog.pg_roles
  WHERE rolname = 'w2cpay_schema56_control_owner';

  IF (SELECT nspowner FROM pg_catalog.pg_namespace
      WHERE nspname = 'w2cpay_schema56_control') IS DISTINCT FROM owner_oid
     OR (SELECT relowner FROM pg_catalog.pg_class
         WHERE oid = 'w2cpay_schema56_control.process_death_authorizations_v1'::regclass)
        IS DISTINCT FROM owner_oid
     OR (SELECT proowner FROM pg_catalog.pg_proc
         WHERE oid = 'w2cpay_schema56_control.consume_process_death_authorization_v1(bytea,bytea,bigint,bytea)'::regprocedure)
        IS DISTINCT FROM owner_oid THEN
    RAISE EXCEPTION USING ERRCODE='55000',
      MESSAGE='Schema56 external authorization object ownership changed while fenced';
  END IF;
END
$assert_owned_objects_unchanged$;

-- A LOGIN must not own any object or retain any direct ACL anywhere in the
-- cluster.  Cross-database dependencies are visible through pg_shdepend.
DO $assert_login_has_no_direct_authority$
BEGIN
  IF EXISTS (
    SELECT 1
    FROM pg_catalog.pg_shdepend AS dependency
    JOIN pg_catalog.pg_roles AS referenced_role
      ON referenced_role.oid = dependency.refobjid
    WHERE dependency.refclassid = 'pg_catalog.pg_authid'::regclass
      AND referenced_role.rolname IN (
        SELECT role_name FROM schema56_external_managed_roles
        WHERE role_kind = 'login'
      )
      AND dependency.deptype IN ('a','o')
  ) THEN
    RAISE EXCEPTION USING ERRCODE='55000',
      MESSAGE='a Schema56 external authorization LOGIN owns an object or has a direct ACL';
  END IF;
END
$assert_login_has_no_direct_authority$;

SELECT pg_catalog.format(
  'GRANT CONNECT ON DATABASE %I TO ' ||
  'w2cpay_schema56_authorization_issuer, ' ||
  'w2cpay_schema56_authorization_consumer, ' ||
  'w2cpay_schema56_authorization_auditor',
  current_database()
) \gexec

GRANT USAGE ON SCHEMA w2cpay_schema56_control TO
  w2cpay_schema56_authorization_issuer,
  w2cpay_schema56_authorization_consumer,
  w2cpay_schema56_authorization_auditor;

GRANT INSERT (
  request_facts_sha256, selector_sha256, stopped_receipt_sha256,
  manifest_sha256, request_id, nonce, requester_principal_sha256,
  requested_at_unix, expires_at_unix, authorization_id,
  security_approver_principal_sha256, security_approval_evidence_sha256,
  security_approved_at_unix, security_expires_at_unix,
  security_approval_facts_sha256, operations_approver_principal_sha256,
  operations_approval_evidence_sha256, operations_approved_at_unix,
  operations_expires_at_unix, operations_approval_facts_sha256,
  consumer_principal_sha256, external_authority_sha256, admission_closed
) ON TABLE w2cpay_schema56_control.process_death_authorizations_v1
TO w2cpay_schema56_authorization_issuer;

GRANT SELECT ON TABLE
  w2cpay_schema56_control.process_death_authorizations_v1
TO w2cpay_schema56_authorization_consumer,
   w2cpay_schema56_authorization_auditor;

GRANT EXECUTE ON FUNCTION
  w2cpay_schema56_control.consume_process_death_authorization_v1(
    bytea, bytea, bigint, bytea
  )
TO w2cpay_schema56_authorization_consumer;

GRANT w2cpay_schema56_authorization_issuer
TO w2cpay_schema56_authorization_issuer_login
WITH ADMIN FALSE, INHERIT TRUE, SET FALSE;
GRANT w2cpay_schema56_authorization_consumer
TO w2cpay_schema56_authorization_consumer_login
WITH ADMIN FALSE, INHERIT TRUE, SET FALSE;
GRANT w2cpay_schema56_authorization_auditor
TO w2cpay_schema56_authorization_auditor_login
WITH ADMIN FALSE, INHERIT TRUE, SET FALSE;

SELECT pg_catalog.format(
  'ALTER ROLE w2cpay_schema56_authorization_issuer_login PASSWORD %L',
  :'issuer_password'
) \gexec
SELECT pg_catalog.format(
  'ALTER ROLE w2cpay_schema56_authorization_consumer_login PASSWORD %L',
  :'consumer_password'
) \gexec
SELECT pg_catalog.format(
  'ALTER ROLE w2cpay_schema56_authorization_auditor_login PASSWORD %L',
  :'auditor_password'
) \gexec

ALTER ROLE w2cpay_schema56_authorization_issuer_login LOGIN;
ALTER ROLE w2cpay_schema56_authorization_consumer_login LOGIN;
ALTER ROLE w2cpay_schema56_authorization_auditor_login LOGIN;

DO $assert_exact_activation$
BEGIN
  IF (
    SELECT count(*)
    FROM pg_catalog.pg_roles AS role_state
    JOIN pg_catalog.pg_authid AS auth_state ON auth_state.oid = role_state.oid
    WHERE role_state.rolname IN (
      'w2cpay_schema56_authorization_issuer_login',
      'w2cpay_schema56_authorization_consumer_login',
      'w2cpay_schema56_authorization_auditor_login'
    )
      AND role_state.rolcanlogin
      AND role_state.rolinherit
      AND NOT role_state.rolsuper
      AND NOT role_state.rolcreatedb
      AND NOT role_state.rolcreaterole
      AND NOT role_state.rolreplication
      AND NOT role_state.rolbypassrls
      AND role_state.rolconnlimit = -1
      AND role_state.rolvaliduntil = 'infinity'::timestamptz
      AND role_state.rolconfig IS NOT DISTINCT FROM
          ARRAY['search_path=pg_catalog']::text[]
      AND auth_state.rolpassword LIKE 'SCRAM-SHA-256$%'
  ) <> 3 OR EXISTS (
    SELECT 1
    FROM pg_catalog.pg_roles AS role_state
    JOIN pg_catalog.pg_authid AS auth_state ON auth_state.oid = role_state.oid
    WHERE role_state.rolname IN (
      'w2cpay_schema56_control_owner',
      'w2cpay_schema56_authorization_issuer',
      'w2cpay_schema56_authorization_consumer',
      'w2cpay_schema56_authorization_auditor'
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
    WHERE (granted.rolname IN (SELECT role_name FROM schema56_external_managed_roles)
       OR member.rolname IN (SELECT role_name FROM schema56_external_managed_roles))
      AND (granted.rolname, member.rolname) IN (
        ('w2cpay_schema56_authorization_issuer',
         'w2cpay_schema56_authorization_issuer_login'),
        ('w2cpay_schema56_authorization_consumer',
         'w2cpay_schema56_authorization_consumer_login'),
        ('w2cpay_schema56_authorization_auditor',
         'w2cpay_schema56_authorization_auditor_login')
      )
      AND NOT membership.admin_option
      AND membership.inherit_option
      AND NOT membership.set_option
  ) <> 3 OR EXISTS (
    SELECT 1
    FROM pg_catalog.pg_auth_members AS membership
    JOIN pg_catalog.pg_roles AS granted ON granted.oid = membership.roleid
    JOIN pg_catalog.pg_roles AS member ON member.oid = membership.member
    WHERE (granted.rolname IN (SELECT role_name FROM schema56_external_managed_roles)
       OR member.rolname IN (SELECT role_name FROM schema56_external_managed_roles))
      AND (granted.rolname, member.rolname) NOT IN (
        ('w2cpay_schema56_authorization_issuer',
         'w2cpay_schema56_authorization_issuer_login'),
        ('w2cpay_schema56_authorization_consumer',
         'w2cpay_schema56_authorization_consumer_login'),
        ('w2cpay_schema56_authorization_auditor',
         'w2cpay_schema56_authorization_auditor_login')
      )
  ) OR EXISTS (
    SELECT 1
    FROM pg_catalog.pg_stat_activity AS activity
    JOIN schema56_external_sessions_to_terminate AS target
      ON target.role_name = activity.usename
    WHERE activity.pid <> pg_catalog.pg_backend_pid()
  ) THEN
    RAISE EXCEPTION USING ERRCODE='55000',
      MESSAGE='Schema56 external authorization activation posture is not exact';
  END IF;
END
$assert_exact_activation$;

COMMIT;

DO $release_rotation_lock$
BEGIN
  IF NOT pg_catalog.pg_advisory_unlock(1465012048, 56) THEN
    RAISE EXCEPTION USING ERRCODE='55000',
      MESSAGE='Schema56 external authorization rotation lock was not held';
  END IF;
END
$release_rotation_lock$;

\set issuer_password ''
\set consumer_password ''
\set auditor_password ''
\set QUIET off
\echo 'SCHEMA56_EXTERNAL_AUTHORIZATION_LOGINS_ACTIVE|LOGINS=3|MEMBERSHIPS=3|OWNER_LOGIN=0|SCRAM=3'
