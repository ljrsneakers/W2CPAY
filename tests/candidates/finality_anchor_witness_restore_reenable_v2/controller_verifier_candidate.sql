\set ON_ERROR_STOP on

DO $roles$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='w2cpay_witness_restore_v2_verifier') THEN
    CREATE ROLE w2cpay_witness_restore_v2_verifier LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='w2cpay_witness_restore_v2_key_rotator') THEN
    CREATE ROLE w2cpay_witness_restore_v2_key_rotator LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
  END IF;
END
$roles$;
ALTER ROLE w2cpay_witness_restore_v2_verifier SET default_transaction_read_only='on';
ALTER ROLE w2cpay_witness_restore_v2_verifier SET statement_timeout='8s';
ALTER ROLE w2cpay_witness_restore_v2_verifier SET lock_timeout='4s';
ALTER ROLE w2cpay_witness_restore_v2_key_rotator SET default_transaction_read_only='on';
ALTER ROLE w2cpay_witness_restore_v2_key_rotator SET statement_timeout='8s';
ALTER ROLE w2cpay_witness_restore_v2_key_rotator SET lock_timeout='4s';
DO $acl$
BEGIN
  EXECUTE format('REVOKE TEMPORARY ON DATABASE %I FROM w2cpay_witness_restore_v2_verifier',current_database());
  EXECUTE format('REVOKE TEMPORARY ON DATABASE %I FROM w2cpay_witness_restore_v2_key_rotator',current_database());
END
$acl$;

SET ROLE w2cpay_witness_restore_v2_owner;
SET search_path=w2cpay_finality_anchor_witness_restore_v2,pg_catalog;

ALTER TABLE restore_runtime_bindings
  DROP CONSTRAINT restore_runtime_bindings_deployment_root_id_principal_id_key;

CREATE TABLE controller_key_generations (
  deployment_root_id text NOT NULL,
  key_generation bigint NOT NULL CHECK (key_generation>0),
  controller_key_id text NOT NULL CHECK (controller_key_id ~ '^[a-z0-9][a-z0-9._:-]{2,127}$'),
  ed25519_public_key bytea NOT NULL CHECK (octet_length(ed25519_public_key)=32),
  active boolean NOT NULL,
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (deployment_root_id,key_generation),
  UNIQUE (deployment_root_id,controller_key_id)
);
CREATE UNIQUE INDEX controller_key_one_active_v2
  ON controller_key_generations(deployment_root_id) WHERE active;

CREATE TABLE verified_reconciliations (
  deployment_root_id text NOT NULL,
  principal_id text NOT NULL,
  external_incarnation bigint NOT NULL,
  controller_key_id text NOT NULL,
  controller_key_generation bigint NOT NULL,
  ed25519_public_key bytea NOT NULL CHECK (octet_length(ed25519_public_key)=32),
  attestation_sha256 text NOT NULL CHECK (attestation_sha256 ~ '^[0-9a-f]{64}$'),
  attestation_raw bytea NOT NULL CHECK (octet_length(attestation_raw) BETWEEN 2 AND 98304),
  manifest_sha256 text NOT NULL CHECK (manifest_sha256 ~ '^[0-9a-f]{64}$'),
  manifest_raw bytea NOT NULL CHECK (octet_length(manifest_raw) BETWEEN 2 AND 65536),
  verified_at_unix_micros bigint NOT NULL CHECK (verified_at_unix_micros>0),
  valid_through_unix_micros bigint NOT NULL,
  recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (deployment_root_id,principal_id,external_incarnation),
  UNIQUE (attestation_sha256),
  CHECK (valid_through_unix_micros>verified_at_unix_micros),
  CHECK (attestation_sha256=encode(sha256(attestation_raw),'hex')),
  CHECK (manifest_sha256=encode(sha256(manifest_raw),'hex')),
  FOREIGN KEY (deployment_root_id,controller_key_generation)
    REFERENCES controller_key_generations(deployment_root_id,key_generation) ON DELETE RESTRICT
);

INSERT INTO restore_runtime_bindings(database_role,deployment_root_id,principal_id,active)
SELECT 'w2cpay_witness_restore_v2_verifier',deployment_root_id,principal_id,true
FROM restore_runtime_bindings WHERE database_role='w2cpay_witness_restore_v2_controller';
INSERT INTO restore_runtime_bindings(database_role,deployment_root_id,principal_id,active)
SELECT 'w2cpay_witness_restore_v2_key_rotator',deployment_root_id,principal_id,true
FROM restore_runtime_bindings WHERE database_role='w2cpay_witness_restore_v2_controller';

-- Candidate public material only. No private controller key enters PostgreSQL.
INSERT INTO controller_key_generations(deployment_root_id,key_generation,controller_key_id,ed25519_public_key,active)
VALUES('deployment.candidate',1,'controller.candidate',decode(repeat('11',32),'hex'),true);

CREATE FUNCTION _assert_restore_service_acl_v2(p_expected_role name,p_allowed regprocedure[])
RETURNS void LANGUAGE plpgsql SECURITY DEFINER
SET search_path=pg_catalog,w2cpay_finality_anchor_witness_restore_v2 AS $fn$
DECLARE role_ok boolean;
DECLARE owner_ok boolean;
BEGIN
  SELECT rolcanlogin AND NOT rolsuper AND NOT rolcreaterole AND NOT rolcreatedb AND
         NOT rolreplication AND NOT rolbypassrls
    INTO role_ok FROM pg_roles WHERE rolname=p_expected_role;
  SELECT NOT rolcanlogin AND NOT rolsuper AND NOT rolcreaterole AND NOT rolcreatedb AND
         NOT rolreplication AND NOT rolbypassrls
    INTO owner_ok FROM pg_roles WHERE rolname='w2cpay_witness_restore_v2_owner';
  IF session_user<>p_expected_role OR role_ok IS DISTINCT FROM true OR
     owner_ok IS DISTINCT FROM true OR
     has_database_privilege(p_expected_role,current_database(),'TEMP') OR
     EXISTS (
       SELECT 1 FROM pg_auth_members m
       JOIN pg_roles granted ON granted.oid=m.roleid
       JOIN pg_roles member_role ON member_role.oid=m.member
       WHERE granted.rolname IN (p_expected_role,'w2cpay_witness_restore_v2_owner') OR
             member_role.rolname IN (p_expected_role,'w2cpay_witness_restore_v2_owner')
     ) OR
     EXISTS (
       SELECT 1 FROM pg_class c
       JOIN pg_namespace n ON n.oid=c.relnamespace
       WHERE n.nspname LIKE 'w2cpay\_%' ESCAPE '\' AND
             (has_table_privilege(p_expected_role,c.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER') OR
              has_any_column_privilege(p_expected_role,c.oid,'SELECT,INSERT,UPDATE,REFERENCES'))
     ) OR
     EXISTS (
       SELECT 1 FROM pg_namespace n
       WHERE n.nspname LIKE 'w2cpay\_%' ESCAPE '\' AND
             n.nspname<>'w2cpay_finality_anchor_witness_restore_v2' AND
             has_schema_privilege(p_expected_role,n.oid,'USAGE')
     ) OR
     EXISTS (
       SELECT 1 FROM pg_proc p
       JOIN pg_namespace n ON n.oid=p.pronamespace
       WHERE n.nspname='w2cpay_finality_anchor_witness_restore_v2' AND
             NOT (p.oid::regprocedure=ANY(p_allowed)) AND
             has_function_privilege(p_expected_role,p.oid,'EXECUTE')
     ) THEN
    RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='restore service ACL drift';
  END IF;
END
$fn$;

CREATE FUNCTION _assert_verifier_v2(p_deployment text,p_principal text)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER
SET search_path=pg_catalog,w2cpay_finality_anchor_witness_restore_v2 AS $fn$
DECLARE b restore_runtime_bindings%ROWTYPE;
BEGIN
  PERFORM _assert_restore_service_acl_v2(
    'w2cpay_witness_restore_v2_verifier',
    ARRAY[
      'w2cpay_finality_anchor_witness_restore_v2.load_current_controller_authority_v2(text,text,bigint,text,text,text,bytea)'::regprocedure,
      'w2cpay_finality_anchor_witness_restore_v2.record_verified_reconciliation_v2(text,text,bigint,text,bigint,bytea,text,bytea,text,bytea,bigint,bigint)'::regprocedure,
      'w2cpay_finality_anchor_witness_restore_v2.resolve_verified_reconciliation_v2(text,text,bigint,text,text,text,bytea)'::regprocedure
    ]);
  SELECT * INTO STRICT b FROM restore_runtime_bindings WHERE database_role=session_user FOR SHARE;
  IF session_user<>'w2cpay_witness_restore_v2_verifier' OR NOT b.active OR b.deployment_root_id<>p_deployment OR b.principal_id<>p_principal THEN
    RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='restore verifier binding mismatch';
  END IF;
END
$fn$;

CREATE FUNCTION load_current_controller_authority_v2(
  p_deployment text,p_principal text,p_incarnation bigint,p_key_id text,
  p_manifest_sha text,p_attestation_sha text,p_attestation_raw bytea)
RETURNS TABLE(controller_key_id text,controller_key_generation bigint,ed25519_public_key bytea,verified_at_unix_micros bigint)
LANGUAGE plpgsql SECURITY DEFINER
SET search_path=pg_catalog,w2cpay_finality_anchor_witness_restore_v2 AS $fn$
DECLARE r restore_roots%ROWTYPE; k controller_key_generations%ROWTYPE; j jsonb;
BEGIN
  PERFORM _assert_verifier_v2(p_deployment,p_principal);
  SELECT * INTO STRICT r FROM restore_roots WHERE deployment_root_id=p_deployment AND principal_id=p_principal FOR UPDATE;
  IF r.phase<>'DISABLED' OR r.external_incarnation<>p_incarnation THEN
    RAISE EXCEPTION USING ERRCODE='P2201',MESSAGE='restore root is not exact disabled incarnation';
  END IF;
  IF p_manifest_sha !~ '^[0-9a-f]{64}$' OR p_attestation_sha<>encode(sha256(p_attestation_raw),'hex') THEN
    RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='attestation comparator invalid';
  END IF;
  BEGIN j:=convert_from(p_attestation_raw,'UTF8')::jsonb; EXCEPTION WHEN OTHERS THEN RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='attestation JSON invalid'; END;
  IF j->>'schema'<>'w2cpay.finality-anchor-witness-restore-controller-attestation.v2' OR
     j->>'controller_key_id'<>p_key_id OR j->>'manifest_sha256'<>p_manifest_sha THEN
    RAISE EXCEPTION USING ERRCODE='P2201',MESSAGE='attestation identity mismatch';
  END IF;
  SELECT * INTO STRICT k FROM controller_key_generations
    WHERE deployment_root_id=p_deployment AND active FOR SHARE;
  IF k.controller_key_id<>p_key_id THEN
    RAISE EXCEPTION USING ERRCODE='P2201',MESSAGE='controller key is not current';
  END IF;
  RETURN QUERY SELECT k.controller_key_id,k.key_generation,k.ed25519_public_key,
    floor(extract(epoch FROM clock_timestamp())*1000000)::bigint;
END
$fn$;

CREATE FUNCTION record_verified_reconciliation_v2(
  p_deployment text,p_principal text,p_incarnation bigint,p_key_id text,p_key_generation bigint,p_public_key bytea,
  p_attestation_sha text,p_attestation_raw bytea,p_manifest_sha text,p_manifest_raw bytea,
  p_verified_at bigint,p_valid_through bigint)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER
SET search_path=pg_catalog,w2cpay_finality_anchor_witness_restore_v2 AS $fn$
DECLARE k controller_key_generations%ROWTYPE; recorded_digest text;
BEGIN
  PERFORM _assert_verifier_v2(p_deployment,p_principal);
  SELECT * INTO STRICT k FROM controller_key_generations
    WHERE deployment_root_id=p_deployment AND active FOR SHARE;
  IF k.key_generation<>p_key_generation OR k.controller_key_id<>p_key_id OR k.ed25519_public_key<>p_public_key OR
     p_attestation_sha<>encode(sha256(p_attestation_raw),'hex') OR
     p_manifest_sha<>encode(sha256(p_manifest_raw),'hex') OR
     p_verified_at<1 OR p_valid_through<=p_verified_at THEN
    RAISE EXCEPTION USING ERRCODE='P2201',MESSAGE='verified reconciliation comparator mismatch';
  END IF;
  recorded_digest:=record_reconciliation_v2(p_deployment,p_principal,p_incarnation,p_manifest_raw);
  IF recorded_digest<>p_manifest_sha THEN
    RAISE EXCEPTION USING ERRCODE='P2201',MESSAGE='recorded manifest digest mismatch';
  END IF;
  INSERT INTO verified_reconciliations(
    deployment_root_id,principal_id,external_incarnation,controller_key_id,controller_key_generation,
    ed25519_public_key,attestation_sha256,attestation_raw,manifest_sha256,manifest_raw,
    verified_at_unix_micros,valid_through_unix_micros)
  VALUES(p_deployment,p_principal,p_incarnation,p_key_id,p_key_generation,p_public_key,
    p_attestation_sha,p_attestation_raw,p_manifest_sha,p_manifest_raw,p_verified_at,p_valid_through);
  RETURN true;
END
$fn$;

CREATE FUNCTION resolve_verified_reconciliation_v2(
  p_deployment text,p_principal text,p_incarnation bigint,p_key_id text,
  p_manifest_sha text,p_attestation_sha text,p_attestation_raw bytea)
RETURNS TABLE(disposition text,controller_key_id text,controller_key_generation bigint,
  ed25519_public_key bytea,verified_at_unix_micros bigint,valid_through_unix_micros bigint)
LANGUAGE plpgsql SECURITY DEFINER
SET search_path=pg_catalog,w2cpay_finality_anchor_witness_restore_v2 AS $fn$
DECLARE v verified_reconciliations%ROWTYPE; by_sha verified_reconciliations%ROWTYPE;
BEGIN
  PERFORM _assert_verifier_v2(p_deployment,p_principal);
  IF p_incarnation<1 OR p_manifest_sha !~ '^[0-9a-f]{64}$' OR
     p_attestation_sha<>encode(sha256(p_attestation_raw),'hex') THEN
    RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='resolution comparator invalid';
  END IF;
  SELECT * INTO v FROM verified_reconciliations
    WHERE deployment_root_id=p_deployment AND principal_id=p_principal AND external_incarnation=p_incarnation
    FOR SHARE;
  IF NOT FOUND THEN
    SELECT * INTO by_sha FROM verified_reconciliations WHERE attestation_sha256=p_attestation_sha FOR SHARE;
    IF FOUND THEN
      RETURN QUERY SELECT 'CONFLICT'::text,''::text,0::bigint,''::bytea,0::bigint,0::bigint;
    ELSE
      RETURN QUERY SELECT 'MISSING'::text,''::text,0::bigint,''::bytea,0::bigint,0::bigint;
    END IF;
    RETURN;
  END IF;
  IF v.controller_key_id<>p_key_id OR v.manifest_sha256<>p_manifest_sha OR
     v.attestation_sha256<>p_attestation_sha OR v.attestation_raw<>p_attestation_raw THEN
    RETURN QUERY SELECT 'CONFLICT'::text,''::text,0::bigint,''::bytea,0::bigint,0::bigint;
    RETURN;
  END IF;
  RETURN QUERY SELECT 'EXACT'::text,v.controller_key_id,v.controller_key_generation,
    v.ed25519_public_key,v.verified_at_unix_micros,v.valid_through_unix_micros;
END
$fn$;

CREATE FUNCTION rotate_controller_key_v2(
  p_deployment text,p_principal text,
  p_expected_generation bigint,p_expected_key_id text,p_expected_public_key bytea,
  p_new_generation bigint,p_new_key_id text,p_new_public_key bytea)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER
SET search_path=pg_catalog,w2cpay_finality_anchor_witness_restore_v2 AS $fn$
DECLARE b restore_runtime_bindings%ROWTYPE; r restore_roots%ROWTYPE; current_key controller_key_generations%ROWTYPE;
BEGIN
  PERFORM _assert_restore_service_acl_v2(
    'w2cpay_witness_restore_v2_key_rotator',
    ARRAY['w2cpay_finality_anchor_witness_restore_v2.rotate_controller_key_v2(text,text,bigint,text,bytea,bigint,text,bytea)'::regprocedure]);
  SELECT * INTO STRICT b FROM restore_runtime_bindings WHERE database_role=session_user FOR SHARE;
  IF session_user<>'w2cpay_witness_restore_v2_key_rotator' OR NOT b.active OR
     b.deployment_root_id<>p_deployment OR b.principal_id<>p_principal THEN
    RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='restore key rotator binding mismatch';
  END IF;
  IF p_new_generation<=p_expected_generation OR p_new_key_id !~ '^[a-z0-9][a-z0-9._:-]{2,127}$' OR
     octet_length(p_expected_public_key)<>32 OR octet_length(p_new_public_key)<>32 THEN
    RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='controller key rotation comparator invalid';
  END IF;
  SELECT * INTO STRICT r FROM restore_roots
    WHERE deployment_root_id=p_deployment AND principal_id=p_principal FOR UPDATE;
  IF r.phase<>'DISABLED' THEN
    RAISE EXCEPTION USING ERRCODE='P2201',MESSAGE='controller key rotation requires disabled restore root';
  END IF;
  SELECT * INTO STRICT current_key FROM controller_key_generations
    WHERE deployment_root_id=p_deployment AND active FOR UPDATE;
  IF current_key.key_generation<>p_expected_generation OR current_key.controller_key_id<>p_expected_key_id OR
     current_key.ed25519_public_key<>p_expected_public_key THEN
    RAISE EXCEPTION USING ERRCODE='P2201',MESSAGE='controller key rotation current key conflict';
  END IF;
  UPDATE controller_key_generations SET active=false
    WHERE deployment_root_id=p_deployment AND key_generation=p_expected_generation;
  INSERT INTO controller_key_generations(deployment_root_id,key_generation,controller_key_id,ed25519_public_key,active)
    VALUES(p_deployment,p_new_generation,p_new_key_id,p_new_public_key,true);
  RETURN true;
END
$fn$;

REVOKE ALL ON ALL TABLES IN SCHEMA w2cpay_finality_anchor_witness_restore_v2 FROM PUBLIC,w2cpay_witness_restore_v2_controller,w2cpay_witness_restore_v2_verifier,w2cpay_witness_restore_v2_key_rotator;
REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA w2cpay_finality_anchor_witness_restore_v2 FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION record_reconciliation_v2(text,text,bigint,bytea) FROM w2cpay_witness_restore_v2_controller;
GRANT USAGE ON SCHEMA w2cpay_finality_anchor_witness_restore_v2 TO w2cpay_witness_restore_v2_verifier;
GRANT EXECUTE ON FUNCTION load_current_controller_authority_v2(text,text,bigint,text,text,text,bytea),
  record_verified_reconciliation_v2(text,text,bigint,text,bigint,bytea,text,bytea,text,bytea,bigint,bigint),
  resolve_verified_reconciliation_v2(text,text,bigint,text,text,text,bytea)
  TO w2cpay_witness_restore_v2_verifier;
GRANT USAGE ON SCHEMA w2cpay_finality_anchor_witness_restore_v2 TO w2cpay_witness_restore_v2_key_rotator;
GRANT EXECUTE ON FUNCTION rotate_controller_key_v2(text,text,bigint,text,bytea,bigint,text,bytea)
  TO w2cpay_witness_restore_v2_key_rotator;
RESET ROLE;
