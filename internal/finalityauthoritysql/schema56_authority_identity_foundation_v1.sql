-- Schema56 source unit: authority owner identities and empty schemas.
-- This source creates no LOGIN, runtime binding, function, table, fixture, or
-- grant. The complete 000056 migration must install this unit before creating
-- the reviewed authority relations and owner-only entry functions.

SET LOCAL search_path = pg_catalog;

DO $assert_authority_identities_absent$
BEGIN
  IF EXISTS (
    SELECT 1
    FROM pg_catalog.pg_roles
    WHERE rolname IN (
      'w2cpay_fa_intent_owner',
      'w2cpay_fa_dispatch_owner',
      'w2cpay_fa_fence_owner',
      'w2cpay_fa_admission_owner',
      'w2cpay_fa_workflow_owner'
    )
  ) THEN
    RAISE EXCEPTION USING ERRCODE='55000',
      MESSAGE='a Schema56 authority owner identity already exists';
  END IF;
END
$assert_authority_identities_absent$;

CREATE ROLE w2cpay_fa_intent_owner
  NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE
  NOREPLICATION NOBYPASSRLS CONNECTION LIMIT -1 PASSWORD NULL;
CREATE ROLE w2cpay_fa_dispatch_owner
  NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE
  NOREPLICATION NOBYPASSRLS CONNECTION LIMIT -1 PASSWORD NULL;
CREATE ROLE w2cpay_fa_fence_owner
  NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE
  NOREPLICATION NOBYPASSRLS CONNECTION LIMIT -1 PASSWORD NULL;
CREATE ROLE w2cpay_fa_admission_owner
  NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE
  NOREPLICATION NOBYPASSRLS CONNECTION LIMIT -1 PASSWORD NULL;
CREATE ROLE w2cpay_fa_workflow_owner
  NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE
  NOREPLICATION NOBYPASSRLS CONNECTION LIMIT -1 PASSWORD NULL;

ALTER ROLE w2cpay_fa_intent_owner SET search_path = pg_catalog;
ALTER ROLE w2cpay_fa_dispatch_owner SET search_path = pg_catalog;
ALTER ROLE w2cpay_fa_fence_owner SET search_path = pg_catalog;
ALTER ROLE w2cpay_fa_admission_owner SET search_path = pg_catalog;
ALTER ROLE w2cpay_fa_workflow_owner SET search_path = pg_catalog;

CREATE SCHEMA w2cpay_finality_anchor_witness_intent_pg_v2
  AUTHORIZATION w2cpay_fa_intent_owner;
CREATE SCHEMA w2cpay_finality_anchor_witness_dispatch_pg_v2
  AUTHORIZATION w2cpay_fa_dispatch_owner;
CREATE SCHEMA w2cpay_finality_anchor_witness_dispatch_fence_pg_v2
  AUTHORIZATION w2cpay_fa_fence_owner;
CREATE SCHEMA w2cpay_finality_anchor_witness_admission_pg_v2
  AUTHORIZATION w2cpay_fa_admission_owner;
CREATE SCHEMA w2cpay_finality_anchor_witness_workflow_authority_pg_v2
  AUTHORIZATION w2cpay_fa_workflow_owner;

REVOKE ALL ON SCHEMA
  w2cpay_finality_anchor_witness_intent_pg_v2,
  w2cpay_finality_anchor_witness_dispatch_pg_v2,
  w2cpay_finality_anchor_witness_dispatch_fence_pg_v2,
  w2cpay_finality_anchor_witness_admission_pg_v2,
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2
FROM PUBLIC;

ALTER DEFAULT PRIVILEGES FOR ROLE w2cpay_fa_intent_owner
  IN SCHEMA w2cpay_finality_anchor_witness_intent_pg_v2
  REVOKE ALL ON TABLES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE w2cpay_fa_intent_owner
  IN SCHEMA w2cpay_finality_anchor_witness_intent_pg_v2
  REVOKE ALL ON SEQUENCES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE w2cpay_fa_intent_owner
  IN SCHEMA w2cpay_finality_anchor_witness_intent_pg_v2
  REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;

ALTER DEFAULT PRIVILEGES FOR ROLE w2cpay_fa_dispatch_owner
  IN SCHEMA w2cpay_finality_anchor_witness_dispatch_pg_v2
  REVOKE ALL ON TABLES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE w2cpay_fa_dispatch_owner
  IN SCHEMA w2cpay_finality_anchor_witness_dispatch_pg_v2
  REVOKE ALL ON SEQUENCES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE w2cpay_fa_dispatch_owner
  IN SCHEMA w2cpay_finality_anchor_witness_dispatch_pg_v2
  REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;

ALTER DEFAULT PRIVILEGES FOR ROLE w2cpay_fa_fence_owner
  IN SCHEMA w2cpay_finality_anchor_witness_dispatch_fence_pg_v2
  REVOKE ALL ON TABLES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE w2cpay_fa_fence_owner
  IN SCHEMA w2cpay_finality_anchor_witness_dispatch_fence_pg_v2
  REVOKE ALL ON SEQUENCES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE w2cpay_fa_fence_owner
  IN SCHEMA w2cpay_finality_anchor_witness_dispatch_fence_pg_v2
  REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;

ALTER DEFAULT PRIVILEGES FOR ROLE w2cpay_fa_admission_owner
  IN SCHEMA w2cpay_finality_anchor_witness_admission_pg_v2
  REVOKE ALL ON TABLES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE w2cpay_fa_admission_owner
  IN SCHEMA w2cpay_finality_anchor_witness_admission_pg_v2
  REVOKE ALL ON SEQUENCES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE w2cpay_fa_admission_owner
  IN SCHEMA w2cpay_finality_anchor_witness_admission_pg_v2
  REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;

ALTER DEFAULT PRIVILEGES FOR ROLE w2cpay_fa_workflow_owner
  IN SCHEMA w2cpay_finality_anchor_witness_workflow_authority_pg_v2
  REVOKE ALL ON TABLES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE w2cpay_fa_workflow_owner
  IN SCHEMA w2cpay_finality_anchor_witness_workflow_authority_pg_v2
  REVOKE ALL ON SEQUENCES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE w2cpay_fa_workflow_owner
  IN SCHEMA w2cpay_finality_anchor_witness_workflow_authority_pg_v2
  REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
