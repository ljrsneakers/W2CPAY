\set ON_ERROR_STOP on
\set QUIET on
\set VERBOSITY terse
\set ECHO none

SET statement_timeout = '30s';
SET lock_timeout = '5s';
SET search_path = pg_catalog;

DO $assert_login_and_membership_posture$
BEGIN
  IF (
    SELECT count(*)
    FROM pg_catalog.pg_roles AS role_state
    JOIN pg_catalog.pg_authid AS auth_state ON auth_state.oid=role_state.oid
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
      AND role_state.rolconnlimit=-1
      AND role_state.rolvaliduntil='infinity'::timestamptz
      AND role_state.rolconfig IS NOT DISTINCT FROM
          ARRAY['search_path=pg_catalog']::text[]
      AND auth_state.rolpassword LIKE 'SCRAM-SHA-256$%'
  ) <> 3 OR (
    SELECT count(DISTINCT auth_state.rolpassword)
    FROM pg_catalog.pg_authid AS auth_state
    WHERE auth_state.rolname IN (
      'w2cpay_schema56_authorization_issuer_login',
      'w2cpay_schema56_authorization_consumer_login',
      'w2cpay_schema56_authorization_auditor_login'
    )
  ) <> 3 THEN
    RAISE EXCEPTION 'external authorization LOGIN attributes or SCRAM credentials are unsafe';
  END IF;

  IF EXISTS (
    SELECT 1
    FROM pg_catalog.pg_roles AS role_state
    JOIN pg_catalog.pg_authid AS auth_state ON auth_state.oid=role_state.oid
    WHERE role_state.rolname IN (
      'w2cpay_schema56_control_owner',
      'w2cpay_schema56_authorization_issuer',
      'w2cpay_schema56_authorization_consumer',
      'w2cpay_schema56_authorization_auditor'
    )
      AND (role_state.rolcanlogin OR role_state.rolinherit
           OR role_state.rolsuper OR role_state.rolcreatedb
           OR role_state.rolcreaterole OR role_state.rolreplication
           OR role_state.rolbypassrls OR auth_state.rolpassword IS NOT NULL)
  ) THEN
    RAISE EXCEPTION 'external authorization owner or capability became a LOGIN';
  END IF;

  IF (
    SELECT count(*)
    FROM pg_catalog.pg_auth_members AS membership
    JOIN pg_catalog.pg_roles AS granted ON granted.oid=membership.roleid
    JOIN pg_catalog.pg_roles AS member ON member.oid=membership.member
    WHERE (granted.rolname,member.rolname) IN (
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
    JOIN pg_catalog.pg_roles AS granted ON granted.oid=membership.roleid
    JOIN pg_catalog.pg_roles AS member ON member.oid=membership.member
    WHERE (granted.rolname LIKE 'w2cpay_schema56_%'
       OR member.rolname LIKE 'w2cpay_schema56_%')
      AND (granted.rolname,member.rolname) NOT IN (
        ('w2cpay_schema56_authorization_issuer',
         'w2cpay_schema56_authorization_issuer_login'),
        ('w2cpay_schema56_authorization_consumer',
         'w2cpay_schema56_authorization_consumer_login'),
        ('w2cpay_schema56_authorization_auditor',
         'w2cpay_schema56_authorization_auditor_login')
      )
  ) THEN
    RAISE EXCEPTION 'external authorization LOGIN membership is not exact 1:1';
  END IF;

  IF EXISTS (
    SELECT 1
    FROM pg_catalog.pg_shdepend AS dependency
    JOIN pg_catalog.pg_roles AS role_state
      ON role_state.oid=dependency.refobjid
    WHERE dependency.refclassid='pg_catalog.pg_authid'::regclass
      AND role_state.rolname IN (
        'w2cpay_schema56_authorization_issuer_login',
        'w2cpay_schema56_authorization_consumer_login',
        'w2cpay_schema56_authorization_auditor_login'
      )
      AND dependency.deptype IN ('a','o')
  ) THEN
    RAISE EXCEPTION 'external authorization LOGIN has direct ACL or ownership';
  END IF;
END
$assert_login_and_membership_posture$;

SET ROLE w2cpay_schema56_authorization_issuer_login;

INSERT INTO w2cpay_schema56_control.process_death_authorizations_v1 (
  request_facts_sha256, selector_sha256, stopped_receipt_sha256,
  manifest_sha256, request_id, nonce, requester_principal_sha256,
  requested_at_unix, expires_at_unix, authorization_id,
  security_approver_principal_sha256, security_approval_evidence_sha256,
  security_approved_at_unix, security_expires_at_unix,
  security_approval_facts_sha256, operations_approver_principal_sha256,
  operations_approval_evidence_sha256, operations_approved_at_unix,
  operations_expires_at_unix, operations_approval_facts_sha256,
  consumer_principal_sha256, external_authority_sha256, admission_closed
) VALUES (
  decode(repeat('01',32),'hex'), decode(repeat('02',32),'hex'),
  decode(repeat('03',32),'hex'), decode(repeat('04',32),'hex'),
  decode(repeat('05',32),'hex'), decode(repeat('06',32),'hex'),
  decode(repeat('07',32),'hex'), 2000000000, 2000000300,
  decode(repeat('08',32),'hex'), decode(repeat('09',32),'hex'),
  decode(repeat('0a',32),'hex'), 2000000010, 2000000290,
  decode(repeat('0b',32),'hex'), decode(repeat('0c',32),'hex'),
  decode(repeat('0d',32),'hex'), 2000000020, 2000000280,
  decode(repeat('0e',32),'hex'), decode(repeat('0f',32),'hex'),
  decode(repeat('10',32),'hex'), true
);

DO $issuer_negative$
BEGIN
  BEGIN
    PERFORM count(*)
    FROM w2cpay_schema56_control.process_death_authorizations_v1;
    RAISE EXCEPTION 'issuer unexpectedly read authorization rows';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  BEGIN
    UPDATE w2cpay_schema56_control.process_death_authorizations_v1
    SET consumed_at_unix=2000000100;
    RAISE EXCEPTION 'issuer unexpectedly mutated authorization rows';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
END
$issuer_negative$;

RESET ROLE;
SET ROLE w2cpay_schema56_authorization_consumer_login;

DO $consumer_boundary$
DECLARE
  consumed boolean;
BEGIN
  IF (SELECT count(*) FROM
      w2cpay_schema56_control.process_death_authorizations_v1) <> 1 THEN
    RAISE EXCEPTION 'consumer cannot read the authorization row';
  END IF;
  SELECT w2cpay_schema56_control.consume_process_death_authorization_v1(
    decode(repeat('05',32),'hex'), decode(repeat('01',32),'hex'),
    2000000100, decode(repeat('12',32),'hex')
  ) INTO consumed;
  IF consumed IS DISTINCT FROM true THEN
    RAISE EXCEPTION 'consumer could not use the fixed consume function';
  END IF;
  BEGIN
    INSERT INTO w2cpay_schema56_control.process_death_authorizations_v1
      (request_facts_sha256) VALUES (decode(repeat('13',32),'hex'));
    RAISE EXCEPTION 'consumer unexpectedly inserted an authorization row';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  BEGIN
    UPDATE w2cpay_schema56_control.process_death_authorizations_v1
    SET consumed_at_unix=2000000101;
    RAISE EXCEPTION 'consumer unexpectedly used direct UPDATE';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
END
$consumer_boundary$;

RESET ROLE;
SET ROLE w2cpay_schema56_authorization_auditor_login;

DO $auditor_boundary$
DECLARE
  consumed boolean;
BEGIN
  IF (SELECT count(*) FROM
      w2cpay_schema56_control.process_death_authorizations_v1
      WHERE consumed_at_unix=2000000100) <> 1 THEN
    RAISE EXCEPTION 'auditor cannot read consumed authorization truth';
  END IF;
  BEGIN
    SELECT w2cpay_schema56_control.consume_process_death_authorization_v1(
      decode(repeat('05',32),'hex'), decode(repeat('01',32),'hex'),
      2000000101, decode(repeat('14',32),'hex')
    ) INTO consumed;
    RAISE EXCEPTION 'auditor unexpectedly executed consume function';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  BEGIN
    UPDATE w2cpay_schema56_control.process_death_authorizations_v1
    SET consumed_at_unix=2000000101;
    RAISE EXCEPTION 'auditor unexpectedly mutated authorization rows';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
END
$auditor_boundary$;

RESET ROLE;

\set QUIET off
\echo 'SCHEMA56_EXTERNAL_AUTHORIZATION_LOGIN_SECURITY_OK|LOGINS=3|MEMBERSHIPS=3|ISSUER_BLIND_INSERT=1|CONSUMER_FUNCTION_ONLY=1|AUDITOR_READ_ONLY=1'
