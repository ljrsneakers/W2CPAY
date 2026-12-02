\set ON_ERROR_STOP on
\set QUIET on
\set VERBOSITY terse
\set ECHO none

SET statement_timeout = '30s';
SET lock_timeout = '5s';
SET search_path = pg_catalog;

DO $verify_catalog_and_acl$
DECLARE
    unsafe_roles integer;
    touching_memberships integer;
    table_owner text;
    function_owner text;
    function_security_definer boolean;
    function_config text[];
BEGIN
    SELECT count(*)::integer
    INTO unsafe_roles
    FROM pg_catalog.pg_roles
    WHERE rolname IN (
        'w2cpay_schema56_control_owner',
        'w2cpay_schema56_authorization_issuer',
        'w2cpay_schema56_authorization_consumer',
        'w2cpay_schema56_authorization_auditor'
    ) AND (
        rolcanlogin OR rolinherit OR rolsuper OR rolcreatedb OR rolcreaterole
        OR rolreplication OR rolbypassrls
    );
    IF unsafe_roles <> 0 THEN
        RAISE EXCEPTION 'external authorization role attributes are unsafe';
    END IF;
    IF (
        SELECT count(*) FROM pg_catalog.pg_roles
        WHERE rolname LIKE 'w2cpay_schema56_%'
    ) <> 4 THEN
        RAISE EXCEPTION 'external authorization role roster is not exact';
    END IF;
    SELECT count(*)::integer
    INTO touching_memberships
    FROM pg_catalog.pg_auth_members AS membership
    JOIN pg_catalog.pg_roles AS granted ON granted.oid = membership.roleid
    JOIN pg_catalog.pg_roles AS member ON member.oid = membership.member
    WHERE granted.rolname LIKE 'w2cpay_schema56_%'
       OR member.rolname LIKE 'w2cpay_schema56_%';
    IF touching_memberships <> 0 THEN
        RAISE EXCEPTION 'provisioner created or retained role membership';
    END IF;
    SELECT owner.rolname
    INTO table_owner
    FROM pg_catalog.pg_class AS relation
    JOIN pg_catalog.pg_namespace AS namespace ON namespace.oid = relation.relnamespace
    JOIN pg_catalog.pg_roles AS owner ON owner.oid = relation.relowner
    WHERE namespace.nspname = 'w2cpay_schema56_control'
      AND relation.relname = 'process_death_authorizations_v1'
      AND relation.relkind = 'r';
    IF table_owner IS DISTINCT FROM 'w2cpay_schema56_control_owner' THEN
        RAISE EXCEPTION 'external authorization table owner is unsafe';
    END IF;
    SELECT owner.rolname, routine.prosecdef, routine.proconfig
    INTO function_owner, function_security_definer, function_config
    FROM pg_catalog.pg_proc AS routine
    JOIN pg_catalog.pg_namespace AS namespace ON namespace.oid = routine.pronamespace
    JOIN pg_catalog.pg_roles AS owner ON owner.oid = routine.proowner
    WHERE namespace.nspname = 'w2cpay_schema56_control'
      AND routine.proname = 'consume_process_death_authorization_v1'
      AND pg_catalog.pg_get_function_identity_arguments(routine.oid) =
          'expected_request_id bytea, expected_request_facts_sha256 bytea, new_consumed_at_unix bigint, new_consumed_facts_sha256 bytea';
    IF function_owner IS DISTINCT FROM 'w2cpay_schema56_control_owner'
       OR function_security_definer IS DISTINCT FROM true
       OR function_config IS DISTINCT FROM ARRAY['search_path=pg_catalog, pg_temp']::text[] THEN
        RAISE EXCEPTION 'external authorization consume function boundary is unsafe';
    END IF;
    IF pg_catalog.has_database_privilege('public', current_database(), 'CONNECT')
       OR pg_catalog.has_schema_privilege('public', 'w2cpay_schema56_control', 'USAGE')
       OR pg_catalog.has_table_privilege('public', 'w2cpay_schema56_control.process_death_authorizations_v1', 'SELECT')
       OR pg_catalog.has_function_privilege(
            'public',
            'w2cpay_schema56_control.consume_process_death_authorization_v1(bytea,bytea,bigint,bytea)',
            'EXECUTE'
       ) THEN
        RAISE EXCEPTION 'PUBLIC retains external authorization authority';
    END IF;
    IF NOT pg_catalog.has_table_privilege(
        'w2cpay_schema56_authorization_consumer',
        'w2cpay_schema56_control.process_death_authorizations_v1', 'SELECT'
    ) OR pg_catalog.has_table_privilege(
        'w2cpay_schema56_authorization_consumer',
        'w2cpay_schema56_control.process_death_authorizations_v1', 'INSERT,UPDATE,DELETE,TRUNCATE'
    ) OR NOT pg_catalog.has_function_privilege(
        'w2cpay_schema56_authorization_consumer',
        'w2cpay_schema56_control.consume_process_death_authorization_v1(bytea,bytea,bigint,bytea)',
        'EXECUTE'
    ) THEN
        RAISE EXCEPTION 'consumer privilege boundary is unsafe';
    END IF;
    IF pg_catalog.has_table_privilege(
        'w2cpay_schema56_authorization_issuer',
        'w2cpay_schema56_control.process_death_authorizations_v1', 'SELECT,UPDATE,DELETE,TRUNCATE'
    ) OR pg_catalog.has_column_privilege(
        'w2cpay_schema56_authorization_issuer',
        'w2cpay_schema56_control.process_death_authorizations_v1',
        'consumed_at_unix', 'INSERT'
    ) OR pg_catalog.has_column_privilege(
        'w2cpay_schema56_authorization_issuer',
        'w2cpay_schema56_control.process_death_authorizations_v1',
        'consumed_facts_sha256', 'INSERT'
    ) THEN
        RAISE EXCEPTION 'issuer can read, mutate, or preconsume authorization';
    END IF;
    IF NOT pg_catalog.has_table_privilege(
        'w2cpay_schema56_authorization_auditor',
        'w2cpay_schema56_control.process_death_authorizations_v1', 'SELECT'
    ) OR pg_catalog.has_table_privilege(
        'w2cpay_schema56_authorization_auditor',
        'w2cpay_schema56_control.process_death_authorizations_v1', 'INSERT,UPDATE,DELETE,TRUNCATE'
    ) OR pg_catalog.has_function_privilege(
        'w2cpay_schema56_authorization_auditor',
        'w2cpay_schema56_control.consume_process_death_authorization_v1(bytea,bytea,bigint,bytea)',
        'EXECUTE'
    ) THEN
        RAISE EXCEPTION 'auditor privilege boundary is unsafe';
    END IF;
END
$verify_catalog_and_acl$;

SET ROLE w2cpay_schema56_authorization_issuer;
INSERT INTO w2cpay_schema56_control.process_death_authorizations_v1 (
    request_facts_sha256, selector_sha256, stopped_receipt_sha256, manifest_sha256,
    request_id, nonce, requester_principal_sha256, requested_at_unix, expires_at_unix,
    authorization_id, security_approver_principal_sha256,
    security_approval_evidence_sha256, security_approved_at_unix,
    security_expires_at_unix, security_approval_facts_sha256,
    operations_approver_principal_sha256, operations_approval_evidence_sha256,
    operations_approved_at_unix, operations_expires_at_unix,
    operations_approval_facts_sha256, consumer_principal_sha256,
    external_authority_sha256, admission_closed
) VALUES (
    decode(repeat('01',32),'hex'), decode(repeat('02',32),'hex'),
    decode(repeat('03',32),'hex'), decode(repeat('04',32),'hex'),
    decode(repeat('05',32),'hex'), decode(repeat('06',32),'hex'),
    decode(repeat('07',32),'hex'), 1000, 1200,
    decode(repeat('08',32),'hex'), decode(repeat('09',32),'hex'),
    decode(repeat('0a',32),'hex'), 1000, 1200, decode(repeat('0b',32),'hex'),
    decode(repeat('0c',32),'hex'), decode(repeat('0d',32),'hex'),
    1000, 1200, decode(repeat('0e',32),'hex'),
    decode(repeat('0f',32),'hex'), decode(repeat('10',32),'hex'), true
);
RESET ROLE;

SET ROLE w2cpay_schema56_authorization_consumer;
SELECT w2cpay_schema56_control.consume_process_death_authorization_v1(
    decode(repeat('05',32),'hex'), decode(repeat('01',32),'hex'),
    1100, decode(repeat('11',32),'hex')
) AS first_consume \gset
SELECT w2cpay_schema56_control.consume_process_death_authorization_v1(
    decode(repeat('05',32),'hex'), decode(repeat('01',32),'hex'),
    1101, decode(repeat('12',32),'hex')
) AS replay_consume \gset
RESET ROLE;

\if :first_consume
\else
  DO $failure$ BEGIN RAISE EXCEPTION 'consumer could not perform exact first consume'; END $failure$;
\endif
\if :replay_consume
  DO $failure$ BEGIN RAISE EXCEPTION 'consumer replayed one-shot authorization'; END $failure$;
\endif

SET ROLE w2cpay_schema56_authorization_auditor;
SELECT count(*) = 1
       AND min(consumed_at_unix) = 1100
       AND min(octet_length(consumed_facts_sha256)) = 32 AS audit_ok
FROM w2cpay_schema56_control.process_death_authorizations_v1
WHERE request_id = decode(repeat('05',32),'hex')
\gset
RESET ROLE;
\if :audit_ok
\else
  DO $failure$ BEGIN RAISE EXCEPTION 'auditor cannot observe exact durable consumption'; END $failure$;
\endif

DELETE FROM w2cpay_schema56_control.process_death_authorizations_v1
WHERE request_id = decode(repeat('05',32),'hex');

\echo 'SCHEMA56_EXTERNAL_AUTHORIZATION_SECURITY_OK|ROLES=4|ISSUER_BLIND_INSERT=1|CONSUMER_FUNCTION_ONLY=1|AUDITOR_READ_ONLY=1|REPLAY_REFUSED=1'
