\set ON_ERROR_STOP on

CREATE FUNCTION finality_protected_import_candidate.contract_current_floor_state_v5_v1()
RETURNS bytea LANGUAGE plpgsql STABLE AS $helper$
DECLARE value bytea;
BEGIN
	SELECT artifact.artifact_bytes INTO value
		FROM finality_protected_import_candidate.import_artifacts AS artifact
		JOIN finality_protected_import_candidate.import_journal AS journal USING(import_id)
		JOIN finality_protected_import_candidate.import_checkpoint AS checkpoint
		  ON checkpoint.singleton AND checkpoint.checkpoint_sha256=journal.checkpoint_sha256
	 WHERE artifact.artifact_name='FLOOR_STATE_V5';
	IF value IS NULL THEN
		value:=convert_to('floor_state_v5-genesis','UTF8');
	END IF;
	RETURN value;
END
$helper$;

CREATE FUNCTION finality_protected_import_candidate.contract_package_v1(label text)
RETURNS bytea LANGUAGE plpgsql AS $helper$
DECLARE
  fields text[] := ARRAY['independence_bundle','stage1_receipt','live_binding_receipt','signed_control_receipt',
    'network_provenance_receipt','second_routing_receipt','runtime_binding_receipt','egress_receipt','egress_network_receipt',
    'admission_manifest','handoff_receipt','composed_receipt_file','previous_floor_state_v5','floor_state_v5','anchor_prepare','anchor_checkpoint'];
  field text;
  raw bytea;
  document jsonb;
BEGIN
  document:=jsonb_build_object(
    'schema','w2cpay.finality-protected-import-package.v1',
    'verification_policy_version',1,
    'import_id','import-'||label,
    'import_nonce',translate(replace(rtrim(encode(
      digest(convert_to(label||'-nonce','UTF8'),'sha256'),'base64'),'='),E'\n',''),'+/','-_'),
    'operation','ACTIVATE_EXTERNAL_RECEIPT',
    'created_at',to_char(clock_timestamp()-interval '1 minute','YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
    'not_before',to_char(clock_timestamp()-interval '1 minute','YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
    'expires_at',to_char(clock_timestamp()+interval '30 minutes','YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
    'anchor_trust_store_sha256',encode(digest('anchor-trust-candidate','sha256'),'hex'),
    'handoff_trust_store_sha256',encode(digest('handoff-trust-candidate','sha256'),'hex'),
    'verifier_build_sha256',encode(digest('verifier-build-candidate','sha256'),'hex'),
    'importer_build_sha256',encode(digest('importer-build-candidate','sha256'),'hex'),
    'database_target_sha256',encode(digest('database-target-candidate','sha256'),'hex'));
  FOREACH field IN ARRAY fields LOOP
		IF field='previous_floor_state_v5' THEN
			raw:=finality_protected_import_candidate.contract_current_floor_state_v5_v1();
		ELSE
			raw := convert_to(field || '-' || label,'UTF8');
		END IF;
    document := document || jsonb_build_object(field,translate(replace(rtrim(encode(raw,'base64'),'='),E'\n',''),'+/','-_'),
      field || '_sha256',encode(digest(raw,'sha256'),'hex'));
  END LOOP;
  document:=document||jsonb_build_object('package_sha256',repeat('0',64));
  RETURN finality_protected_import_candidate.canonical_package_v1(document);
END
$helper$;

CREATE FUNCTION finality_protected_import_candidate.contract_package_sha256_v1(value bytea)
RETURNS text LANGUAGE sql IMMUTABLE STRICT AS $helper$
  SELECT convert_from(value,'UTF8')::jsonb->>'package_sha256'
$helper$;

CREATE FUNCTION finality_protected_import_candidate.contract_anchor_checkpoint_sha256_v1(value bytea)
RETURNS text LANGUAGE sql IMMUTABLE STRICT AS $helper$
  SELECT convert_from(value,'UTF8')::jsonb->>'anchor_checkpoint_sha256'
$helper$;

CREATE FUNCTION finality_protected_import_candidate.contract_package_nonce_sha256_v1(value bytea)
RETURNS text LANGUAGE sql IMMUTABLE STRICT AS $helper$
  SELECT encode(digest(decode(
    translate((convert_from(value,'UTF8')::jsonb->>'import_nonce'),'-_','+/')||'=',
    'base64'),'sha256'),'hex')
$helper$;

CREATE FUNCTION finality_protected_import_candidate.contract_package_with_nonce_v1(
  value bytea,nonce_source bytea)
RETURNS bytea LANGUAGE plpgsql IMMUTABLE STRICT AS $helper$
DECLARE document jsonb;
BEGIN
  document:=(convert_from(value,'UTF8')::jsonb-'package_sha256')||jsonb_build_object(
    'import_nonce',convert_from(nonce_source,'UTF8')::jsonb->>'import_nonce',
    'package_sha256',repeat('0',64));
  RETURN finality_protected_import_candidate.canonical_package_v1(document);
END
$helper$;

CREATE FUNCTION finality_protected_import_candidate.contract_package_mutation_v1(
  value bytea,mutation jsonb)
RETURNS bytea LANGUAGE sql IMMUTABLE STRICT AS $helper$
  SELECT finality_protected_import_candidate.canonical_package_v1(
    (convert_from(value,'UTF8')::jsonb-'package_sha256')||mutation||
    jsonb_build_object('package_sha256',repeat('0',64)))
$helper$;

CREATE FUNCTION finality_protected_import_candidate.contract_artifact_digests_v1(label text)
RETURNS jsonb LANGUAGE plpgsql AS $helper$
DECLARE
  fields text[] := ARRAY['independence_bundle','stage1_receipt','live_binding_receipt','signed_control_receipt',
    'network_provenance_receipt','second_routing_receipt','runtime_binding_receipt','egress_receipt','egress_network_receipt',
    'admission_manifest','handoff_receipt','composed_receipt_file','previous_floor_state_v5','floor_state_v5','anchor_prepare','anchor_checkpoint'];
  field text;
  document jsonb := '{}'::jsonb;
BEGIN
  FOREACH field IN ARRAY fields LOOP
		IF field='previous_floor_state_v5' THEN
			document:=document||jsonb_build_object(field||'_sha256',encode(digest(
				finality_protected_import_candidate.contract_current_floor_state_v5_v1(),'sha256'),'hex'));
		ELSE
			document := document || jsonb_build_object(field || '_sha256',encode(digest(convert_to(field || '-' || label,'UTF8'),'sha256'),'hex'));
		END IF;
  END LOOP;
  RETURN document;
END
$helper$;

INSERT INTO finality_protected_import_candidate.import_authority_config(
	verification_policy_version,database_target_sha256,importer_build_sha256,verifier_build_sha256,
	anchor_trust_store_sha256,handoff_trust_store_sha256,created_at)
VALUES(1,encode(digest('database-target-candidate','sha256'),'hex'),
  encode(digest('importer-build-candidate','sha256'),'hex'),
	encode(digest('verifier-build-candidate','sha256'),'hex'),
	encode(digest('anchor-trust-candidate','sha256'),'hex'),
	encode(digest('handoff-trust-candidate','sha256'),'hex'),clock_timestamp());

CREATE FUNCTION finality_protected_import_candidate.contract_authority_projection_v1()
RETURNS jsonb LANGUAGE sql STABLE AS $helper$
  SELECT jsonb_build_object(
    'database_target_sha256',database_target_sha256,
    'importer_build_sha256',importer_build_sha256,
    'verifier_build_sha256',verifier_build_sha256)
  FROM finality_protected_import_candidate.import_authority_config WHERE singleton
$helper$;

INSERT INTO finality_protected_import_candidate.import_checkpoint
	(witness_set_id,epoch,checkpoint_sha256,floor_sha256,floor_state_v5_sha256,minimum_bundle_sequence,
   current_bundle_sha256,rotation_sequence,current_rotation_sha256,
   revocation_sequence,current_revocation_sha256,revoked_targets,generation,updated_at)
VALUES ('witness-set-a',7,encode(digest('anchor-checkpoint-genesis','sha256'),'hex'),encode(digest('floor-7','sha256'),'hex'),
	encode(digest('floor_state_v5-genesis','sha256'),'hex'),7,
  encode(digest('bundle-7','sha256'),'hex'),0,repeat('0',64),1,
  encode(digest('revocation-1','sha256'),'hex'),jsonb_build_array(jsonb_build_object(
    'kind','VERIFIER_BUILD','value',encode(digest('revoked-verifier-build','sha256'),'hex'))),0,clock_timestamp());

CREATE FUNCTION finality_protected_import_candidate.contract_checkpoint_projection_v1()
RETURNS jsonb LANGUAGE sql STABLE AS $helper$
  SELECT jsonb_build_object(
    'witness_set_id',witness_set_id,
    'floor_sha256',encode(digest('floor-'||(epoch+1)::text,'sha256'),'hex'),
    'minimum_bundle_sequence',minimum_bundle_sequence+1,
    'current_bundle_sha256',encode(digest('bundle-'||(minimum_bundle_sequence+1)::text,'sha256'),'hex'),
    'rotation_sequence',rotation_sequence,'current_rotation_sha256',current_rotation_sha256,
    'revocation_sequence',revocation_sequence,'current_revocation_sha256',current_revocation_sha256,
    'revoked_targets_json',revoked_targets::text) ||
    finality_protected_import_candidate.contract_authority_projection_v1()
  FROM finality_protected_import_candidate.import_checkpoint WHERE singleton
$helper$;

-- Contract helpers are test-only implementation details, never importer API.
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA finality_protected_import_candidate FROM PUBLIC;

DO $test$
DECLARE
  package_a bytea := finality_protected_import_candidate.contract_package_v1('a');
  package_b bytea := finality_protected_import_candidate.contract_package_v1('b');
  package_c bytea := finality_protected_import_candidate.contract_package_v1('c');
  package_b_reused_nonce bytea;
  future_package bytea;
  sha_a text;
  sha_b text;
  sha_c text;
  projection_a bytea;
  projection_b bytea;
  projection_c bytea;
  projection_conflict bytea;
  future_projection bytea;
  tampered_package bytea;
  noncanonical_package bytea;
  result finality_protected_import_candidate.import_result_v1;
  state text;
  before_journal bigint;
  before_generation bigint;
  before_fence bigint;
  first_external_receipt_id uuid;
  original_timezone text;
BEGIN
  sha_a := finality_protected_import_candidate.contract_package_sha256_v1(package_a);
  sha_b := finality_protected_import_candidate.contract_package_sha256_v1(package_b);
  sha_c := finality_protected_import_candidate.contract_package_sha256_v1(package_c);
  package_b_reused_nonce:=finality_protected_import_candidate.contract_package_with_nonce_v1(
    package_b,package_a);
  IF sha_a=encode(digest(package_a,'sha256'),'hex') THEN
    RAISE EXCEPTION 'semantic package digest collapsed to raw-byte digest';
  END IF;
  projection_a := finality_protected_import_candidate.canonical_projection_v1(jsonb_build_object(
    'schema','w2cpay.finality-protected-import-database-projection.v1','verification_policy_version',1,
    'import_id','import-a','import_nonce_sha256',finality_protected_import_candidate.contract_package_nonce_sha256_v1(package_a),
    'package_sha256',sha_a,'projection_sha256',repeat('2',64),
    'previous_checkpoint_sha256',(SELECT checkpoint_sha256
      FROM finality_protected_import_candidate.import_checkpoint WHERE singleton),'checkpoint_sha256',
      finality_protected_import_candidate.contract_anchor_checkpoint_sha256_v1(package_a),
    'previous_epoch',7,'epoch',8,'valid_until',to_char(clock_timestamp()+interval '10 minutes','YYYY-MM-DD"T"HH24:MI:SS.US"Z"')) || finality_protected_import_candidate.contract_checkpoint_projection_v1() || finality_protected_import_candidate.contract_artifact_digests_v1('a'));

  SELECT * INTO result FROM finality_protected_import_candidate.import_external_receipt_v1('import-a',package_a,projection_a);
  first_external_receipt_id := result.external_receipt_id;
  IF result.disposition <> 'COMMITTED' OR NOT result.result_authorized OR result.package_sha256 <> sha_a OR
     result.previous_checkpoint_sha256 <> encode(digest('anchor-checkpoint-genesis','sha256'),'hex') OR result.checkpoint_sha256 <>
       finality_protected_import_candidate.contract_anchor_checkpoint_sha256_v1(package_a) OR
     first_external_receipt_id IS NULL THEN
    RAISE EXCEPTION 'first import result mismatch';
  END IF;
  IF (SELECT count(*) FROM finality_protected_import_candidate.import_journal) <> 1 OR
     (SELECT count(*) FROM finality_protected_import_candidate.import_results) <> 1 OR
	 (SELECT count(*) FROM finality_protected_import_candidate.import_artifacts) <> 18 OR
     (SELECT count(*) FROM finality_protected_import_candidate.external_receipt_projection) <> 1 OR
     (SELECT epoch FROM finality_protected_import_candidate.import_checkpoint WHERE singleton) <> 8 OR
     (SELECT generation FROM finality_protected_import_candidate.import_checkpoint WHERE singleton) <> 1 THEN
    RAISE EXCEPTION 'first import state mismatch';
  END IF;
  IF NOT EXISTS (
    SELECT 1 FROM finality_protected_import_candidate.import_artifacts
     WHERE import_id='import-a' AND artifact_name='CANONICAL_PACKAGE'
       AND artifact_sha256=encode(digest(package_a,'sha256'),'hex')
       AND semantic_sha256=sha_a AND artifact_bytes=package_a) THEN
    RAISE EXCEPTION 'raw and semantic package digests were not stored separately';
  END IF;

  noncanonical_package:=convert_to('{ '||substr(convert_from(package_a,'UTF8'),2),'UTF8');
  BEGIN
    PERFORM finality_protected_import_candidate.import_external_receipt_v1(
      'noncanonical-package-space',noncanonical_package,projection_a);
    RAISE EXCEPTION 'package whitespace accepted';
  EXCEPTION WHEN check_violation THEN
    GET STACKED DIAGNOSTICS state=RETURNED_SQLSTATE;
    IF state<>'23514' THEN RAISE; END IF;
  END;
  noncanonical_package:=convert_to(
    '{"schema":"w2cpay.finality-protected-import-package.v1",'||
    substr(convert_from(package_a,'UTF8'),2),'UTF8');
  BEGIN
    PERFORM finality_protected_import_candidate.import_external_receipt_v1(
      'noncanonical-package-duplicate',noncanonical_package,projection_a);
    RAISE EXCEPTION 'duplicate package member accepted';
  EXCEPTION WHEN check_violation THEN
    GET STACKED DIAGNOSTICS state=RETURNED_SQLSTATE;
    IF state<>'23514' THEN RAISE; END IF;
  END;
  IF (SELECT generation FROM finality_protected_import_candidate.shared_trust_fence WHERE singleton) <> 1 THEN
    RAISE EXCEPTION 'first import did not advance shared trust fence';
  END IF;

  SELECT * INTO result FROM finality_protected_import_candidate.import_external_receipt_v1('import-a',package_a,projection_a);
  IF result.result_authorized OR result.result_sha256 IS NULL OR result.external_receipt_id <> first_external_receipt_id THEN
    RAISE EXCEPTION 'idempotent readback mismatch';
  END IF;
  original_timezone:=current_setting('TimeZone');
  PERFORM set_config('TimeZone','Pacific/Honolulu',true);
  SELECT * INTO result FROM finality_protected_import_candidate.read_import_result_v1('import-a',sha_a);
  PERFORM set_config('TimeZone',original_timezone,true);
  IF result.result_sha256<>(SELECT result_sha256
      FROM finality_protected_import_candidate.import_results WHERE import_id='import-a') THEN
    RAISE EXCEPTION 'result digest changed across session timezone';
  END IF;
  BEGIN
    PERFORM finality_protected_import_candidate.read_import_result_v1('import-a',NULL);
    RAISE EXCEPTION 'NULL readback package digest accepted';
  EXCEPTION WHEN invalid_parameter_value THEN
    GET STACKED DIAGNOSTICS state=RETURNED_SQLSTATE;
    IF state<>'22023' THEN RAISE; END IF;
  END;

  projection_conflict := finality_protected_import_candidate.canonical_projection_v1(
    convert_from(projection_a,'UTF8')::jsonb ||
    jsonb_build_object('valid_until',to_char(clock_timestamp()+interval '20 minutes','YYYY-MM-DD"T"HH24:MI:SS.US"Z"')));
  BEGIN
    PERFORM finality_protected_import_candidate.import_external_receipt_v1(
      'import-a',package_a,projection_conflict);
    RAISE EXCEPTION 'same id and package with different projection accepted';
  EXCEPTION WHEN unique_violation THEN
    GET STACKED DIAGNOSTICS state = RETURNED_SQLSTATE;
    IF state <> '23505' THEN RAISE; END IF;
  END;
  IF (SELECT count(*) FROM finality_protected_import_candidate.import_journal) <> 1 OR
     (SELECT count(*) FROM finality_protected_import_candidate.import_results) <> 1 OR
     (SELECT count(*) FROM finality_protected_import_candidate.import_artifacts) <> 18 OR
     (SELECT count(*) FROM finality_protected_import_candidate.external_receipt_projection) <> 1 THEN
    RAISE EXCEPTION 'conflicting replay changed durable state';
  END IF;

  BEGIN
    ALTER TABLE finality_protected_import_candidate.import_results
      DISABLE TRIGGER import_results_immutable;
    DELETE FROM finality_protected_import_candidate.import_results WHERE import_id='import-a';
    PERFORM finality_protected_import_candidate.import_external_receipt_v1(
      'import-a',package_a,projection_a);
    RAISE EXCEPTION 'journal without result returned an idempotent result';
  EXCEPTION WHEN object_not_in_prerequisite_state THEN
    GET STACKED DIAGNOSTICS state = RETURNED_SQLSTATE;
    IF state <> '55000' THEN RAISE; END IF;
  END;
  IF (SELECT count(*) FROM finality_protected_import_candidate.import_results)<>1 OR
     (SELECT count(*) FROM finality_protected_import_candidate.import_journal)<>1 THEN
    RAISE EXCEPTION 'corruption simulation did not roll back exactly';
  END IF;

  tampered_package:=convert_to(replace(convert_from(package_a,'UTF8'),
    '"independence_bundle"','"independence_bundlf"'),'UTF8');
  BEGIN
    PERFORM finality_protected_import_candidate.import_external_receipt_v1(
      'tampered-package',tampered_package,projection_a);
    RAISE EXCEPTION 'package payload mutation retained old semantic digest';
  EXCEPTION WHEN check_violation THEN
    GET STACKED DIAGNOSTICS state = RETURNED_SQLSTATE;
    IF state <> '23514' THEN RAISE; END IF;
  END;

  BEGIN
    ALTER TABLE finality_protected_import_candidate.import_results
      DISABLE TRIGGER import_results_immutable;
    UPDATE finality_protected_import_candidate.import_results
       SET checkpoint_sha256=repeat('f',64) WHERE import_id='import-a';
    PERFORM finality_protected_import_candidate.read_import_result_v1('import-a',sha_a);
    RAISE EXCEPTION 'inconsistent readback result was returned';
  EXCEPTION WHEN object_not_in_prerequisite_state THEN
    GET STACKED DIAGNOSTICS state = RETURNED_SQLSTATE;
    IF state <> '55000' THEN RAISE; END IF;
  END;
  IF (SELECT checkpoint_sha256 FROM finality_protected_import_candidate.import_results
       WHERE import_id='import-a')<>
         finality_protected_import_candidate.contract_anchor_checkpoint_sha256_v1(package_a) THEN
    RAISE EXCEPTION 'readback corruption simulation did not roll back';
  END IF;

  BEGIN
    ALTER TABLE finality_protected_import_candidate.import_results
      DISABLE TRIGGER import_results_immutable;
    UPDATE finality_protected_import_candidate.import_results
       SET result_sha256=repeat('0',64) WHERE import_id='import-a';
    PERFORM finality_protected_import_candidate.read_import_result_v1('import-a',sha_a);
    RAISE EXCEPTION 'invalid result digest was returned';
  EXCEPTION WHEN object_not_in_prerequisite_state THEN
    GET STACKED DIAGNOSTICS state = RETURNED_SQLSTATE;
    IF state <> '55000' THEN RAISE; END IF;
  END;

  BEGIN
    ALTER TABLE finality_protected_import_candidate.external_receipt_projection
      DISABLE TRIGGER external_receipt_projection_immutable;
    UPDATE finality_protected_import_candidate.external_receipt_projection
       SET anchor_checkpoint_sha256=repeat('f',64)
     WHERE import_id='import-a';
    PERFORM finality_protected_import_candidate.read_import_result_v1('import-a',sha_a);
    RAISE EXCEPTION 'tampered external receipt projection was returned';
  EXCEPTION WHEN object_not_in_prerequisite_state THEN
    GET STACKED DIAGNOSTICS state = RETURNED_SQLSTATE;
    IF state <> '55000' THEN RAISE; END IF;
  END;
  IF (SELECT anchor_checkpoint_sha256
        FROM finality_protected_import_candidate.external_receipt_projection
       WHERE import_id='import-a') IS DISTINCT FROM
       finality_protected_import_candidate.contract_anchor_checkpoint_sha256_v1(package_a) THEN
    RAISE EXCEPTION 'external receipt corruption simulation did not roll back';
  END IF;

  BEGIN
    ALTER TABLE finality_protected_import_candidate.import_artifacts
      DISABLE TRIGGER import_artifacts_immutable;
    DELETE FROM finality_protected_import_candidate.import_artifacts
     WHERE import_id='import-a' AND artifact_name='ANCHOR_PREPARE';
    PERFORM finality_protected_import_candidate.read_import_result_v1('import-a',sha_a);
    RAISE EXCEPTION 'incomplete artifact set was returned';
  EXCEPTION WHEN object_not_in_prerequisite_state THEN
    GET STACKED DIAGNOSTICS state = RETURNED_SQLSTATE;
    IF state <> '55000' THEN RAISE; END IF;
  END;
  IF (SELECT count(*) FROM finality_protected_import_candidate.import_artifacts
       WHERE import_id='import-a') IS DISTINCT FROM 18::bigint THEN
    RAISE EXCEPTION 'artifact deletion simulation did not roll back';
  END IF;

  BEGIN
    ALTER TABLE finality_protected_import_candidate.import_results DISABLE TRIGGER ALL;
    ALTER TABLE finality_protected_import_candidate.external_receipt_projection DISABLE TRIGGER ALL;
    UPDATE finality_protected_import_candidate.external_receipt_projection
       SET external_receipt_id='11111111-1111-1111-1111-111111111111'::uuid
     WHERE import_id='import-a';
    UPDATE finality_protected_import_candidate.import_results
       SET external_receipt_id='11111111-1111-1111-1111-111111111111'::uuid
     WHERE import_id='import-a';
    PERFORM finality_protected_import_candidate.read_import_result_v1('import-a',sha_a);
    RAISE EXCEPTION 'non-deterministic external receipt id was returned';
  EXCEPTION WHEN object_not_in_prerequisite_state THEN
    GET STACKED DIAGNOSTICS state = RETURNED_SQLSTATE;
    IF state <> '55000' THEN RAISE; END IF;
  END;
  IF (SELECT external_receipt_id FROM finality_protected_import_candidate.import_results
       WHERE import_id='import-a') IS DISTINCT FROM first_external_receipt_id THEN
    RAISE EXCEPTION 'external receipt id corruption simulation did not roll back';
  END IF;

  BEGIN
    PERFORM finality_protected_import_candidate.import_external_receipt_v1('import-a',package_b,projection_a);
    RAISE EXCEPTION 'same id different package accepted';
  EXCEPTION WHEN unique_violation THEN
    GET STACKED DIAGNOSTICS state = RETURNED_SQLSTATE;
    IF state <> '23505' THEN RAISE; END IF;
  END;

  -- The first committed import advanced the protected floor state. Rebuild all
  -- later packages at the point of use so their previous-floor artifact is the
  -- exact current state instead of the genesis fixture captured in DECLARE.
  package_b := finality_protected_import_candidate.contract_package_v1('b');
  sha_b := finality_protected_import_candidate.contract_package_sha256_v1(package_b);
  package_b_reused_nonce := finality_protected_import_candidate.contract_package_with_nonce_v1(
    package_b,package_a);

  projection_b := finality_protected_import_candidate.canonical_projection_v1(jsonb_build_object(
    'schema','w2cpay.finality-protected-import-database-projection.v1','verification_policy_version',1,
    'import_id','import-b','import_nonce_sha256',finality_protected_import_candidate.contract_package_nonce_sha256_v1(package_a),
    'package_sha256',sha_a,'projection_sha256',repeat('4',64),
    'previous_checkpoint_sha256',finality_protected_import_candidate.contract_anchor_checkpoint_sha256_v1(package_a),
    'checkpoint_sha256',finality_protected_import_candidate.contract_anchor_checkpoint_sha256_v1(package_a),
    'previous_epoch',8,'epoch',9,'valid_until',to_char(clock_timestamp()+interval '10 minutes','YYYY-MM-DD"T"HH24:MI:SS.US"Z"')) || finality_protected_import_candidate.contract_checkpoint_projection_v1() || finality_protected_import_candidate.contract_artifact_digests_v1('a'));
  BEGIN
    PERFORM finality_protected_import_candidate.import_external_receipt_v1('import-b',package_a,projection_b);
    RAISE EXCEPTION 'different id same package accepted';
  EXCEPTION WHEN check_violation THEN
    GET STACKED DIAGNOSTICS state = RETURNED_SQLSTATE;
    IF state <> '23514' THEN RAISE; END IF;
  END;

  projection_b := finality_protected_import_candidate.canonical_projection_v1(jsonb_build_object(
    'schema','w2cpay.finality-protected-import-database-projection.v1','verification_policy_version',1,
    'import_id','import-b','import_nonce_sha256',finality_protected_import_candidate.contract_package_nonce_sha256_v1(package_a),
    'package_sha256',finality_protected_import_candidate.contract_package_sha256_v1(package_b_reused_nonce),'projection_sha256',repeat('4',64),
    'previous_checkpoint_sha256',finality_protected_import_candidate.contract_anchor_checkpoint_sha256_v1(package_a),
    'checkpoint_sha256',finality_protected_import_candidate.contract_anchor_checkpoint_sha256_v1(package_b_reused_nonce),
    'previous_epoch',8,'epoch',9,'valid_until',to_char(clock_timestamp()+interval '10 minutes','YYYY-MM-DD"T"HH24:MI:SS.US"Z"')) || finality_protected_import_candidate.contract_checkpoint_projection_v1() || finality_protected_import_candidate.contract_artifact_digests_v1('b'));
  BEGIN
    PERFORM finality_protected_import_candidate.import_external_receipt_v1('import-b',package_b_reused_nonce,projection_b);
    RAISE EXCEPTION 'repeated nonce accepted';
  EXCEPTION WHEN unique_violation THEN
    GET STACKED DIAGNOSTICS state = RETURNED_SQLSTATE;
    IF state <> '23505' THEN RAISE; END IF;
  END;

  projection_b := finality_protected_import_candidate.canonical_projection_v1(jsonb_build_object(
    'schema','w2cpay.finality-protected-import-database-projection.v1','verification_policy_version',1,
    'import_id','import-b','import_nonce_sha256',finality_protected_import_candidate.contract_package_nonce_sha256_v1(package_b),
    'package_sha256',sha_b,'projection_sha256',repeat('4',64),
    'previous_checkpoint_sha256',finality_protected_import_candidate.contract_anchor_checkpoint_sha256_v1(package_a),
    'checkpoint_sha256',finality_protected_import_candidate.contract_anchor_checkpoint_sha256_v1(package_b),
    'previous_epoch',8,'epoch',9,'valid_until',to_char(clock_timestamp()+interval '30 seconds','YYYY-MM-DD"T"HH24:MI:SS.US"Z"')) || finality_protected_import_candidate.contract_checkpoint_projection_v1() || finality_protected_import_candidate.contract_artifact_digests_v1('b'));
  BEGIN
    PERFORM finality_protected_import_candidate.import_external_receipt_v1('import-b',package_b,projection_b);
    RAISE EXCEPTION '30-second boundary accepted';
  EXCEPTION WHEN check_violation THEN
    GET STACKED DIAGNOSTICS state = RETURNED_SQLSTATE;
    IF state <> '23514' THEN RAISE; END IF;
  END;

  future_package:=finality_protected_import_candidate.contract_package_mutation_v1(
    package_b,jsonb_build_object('not_before',
      to_char(clock_timestamp()+interval '1 minute','YYYY-MM-DD"T"HH24:MI:SS.US"Z"')));
  future_projection:=finality_protected_import_candidate.canonical_projection_v1(jsonb_build_object(
    'schema','w2cpay.finality-protected-import-database-projection.v1','verification_policy_version',1,
    'import_id','import-b','import_nonce_sha256',finality_protected_import_candidate.contract_package_nonce_sha256_v1(future_package),
    'package_sha256',finality_protected_import_candidate.contract_package_sha256_v1(future_package),
    'projection_sha256',repeat('5',64),
    'previous_checkpoint_sha256',finality_protected_import_candidate.contract_anchor_checkpoint_sha256_v1(package_a),
    'checkpoint_sha256',finality_protected_import_candidate.contract_anchor_checkpoint_sha256_v1(future_package),
    'previous_epoch',8,'epoch',9,'valid_until',to_char(clock_timestamp()+interval '10 minutes','YYYY-MM-DD"T"HH24:MI:SS.US"Z"')) ||
    finality_protected_import_candidate.contract_checkpoint_projection_v1() ||
    finality_protected_import_candidate.contract_artifact_digests_v1('b'));
  SELECT count(*) INTO STRICT before_journal
    FROM finality_protected_import_candidate.import_journal;
  SELECT generation INTO STRICT before_generation
    FROM finality_protected_import_candidate.import_checkpoint WHERE singleton;
  SELECT generation INTO STRICT before_fence
    FROM finality_protected_import_candidate.shared_trust_fence WHERE singleton;
  BEGIN
    PERFORM finality_protected_import_candidate.import_external_receipt_v1(
      'import-b',future_package,future_projection);
    RAISE EXCEPTION 'future not-before accepted';
  EXCEPTION WHEN check_violation THEN
    GET STACKED DIAGNOSTICS state=RETURNED_SQLSTATE;
    IF state IS DISTINCT FROM '23514' THEN RAISE; END IF;
  END;
  IF (SELECT count(*) FROM finality_protected_import_candidate.import_journal)
       IS DISTINCT FROM before_journal OR
     (SELECT generation FROM finality_protected_import_candidate.import_checkpoint WHERE singleton)
       IS DISTINCT FROM before_generation OR
     (SELECT generation FROM finality_protected_import_candidate.shared_trust_fence WHERE singleton)
       IS DISTINCT FROM before_fence THEN
    RAISE EXCEPTION 'future not-before changed durable state';
  END IF;

  SELECT count(*) INTO before_journal FROM finality_protected_import_candidate.import_journal;
  SELECT generation INTO before_generation FROM finality_protected_import_candidate.import_checkpoint WHERE singleton;
  package_c := finality_protected_import_candidate.contract_package_v1('c');
  sha_c := finality_protected_import_candidate.contract_package_sha256_v1(package_c);
  projection_c := finality_protected_import_candidate.canonical_projection_v1(jsonb_build_object(
    'schema','w2cpay.finality-protected-import-database-projection.v1','verification_policy_version',1,
    'import_id','import-c','import_nonce_sha256',finality_protected_import_candidate.contract_package_nonce_sha256_v1(package_c),
    'package_sha256',sha_c,'projection_sha256',repeat('6',64),
    'previous_checkpoint_sha256',finality_protected_import_candidate.contract_anchor_checkpoint_sha256_v1(package_a),
    'checkpoint_sha256',finality_protected_import_candidate.contract_anchor_checkpoint_sha256_v1(package_c),
    'previous_epoch',8,'epoch',9,'valid_until',to_char(clock_timestamp()+interval '10 minutes','YYYY-MM-DD"T"HH24:MI:SS.US"Z"')) || finality_protected_import_candidate.contract_checkpoint_projection_v1() || finality_protected_import_candidate.contract_artifact_digests_v1('c'));
  BEGIN
    PERFORM finality_protected_import_candidate.import_external_receipt_v1('import-c',package_c,projection_c);
    RAISE EXCEPTION 'force caller rollback' USING ERRCODE = 'P0001';
  EXCEPTION WHEN SQLSTATE 'P0001' THEN NULL;
  END;
  IF (SELECT count(*) FROM finality_protected_import_candidate.import_journal) <> before_journal OR
     (SELECT count(*) FROM finality_protected_import_candidate.import_results) <> before_journal OR
	 (SELECT count(*) FROM finality_protected_import_candidate.import_artifacts) <> before_journal * 18 OR
     (SELECT count(*) FROM finality_protected_import_candidate.external_receipt_projection) <> before_journal OR
     (SELECT generation FROM finality_protected_import_candidate.import_checkpoint WHERE singleton) <> before_generation OR
     (SELECT checkpoint_sha256 FROM finality_protected_import_candidate.import_checkpoint WHERE singleton) <>
       finality_protected_import_candidate.contract_anchor_checkpoint_sha256_v1(package_a) THEN
    RAISE EXCEPTION 'caller rollback left partial state';
  END IF;
  IF (SELECT generation FROM finality_protected_import_candidate.shared_trust_fence WHERE singleton) <> before_generation THEN
    RAISE EXCEPTION 'caller rollback advanced shared trust fence';
  END IF;

  BEGIN
    UPDATE finality_protected_import_candidate.import_journal SET package_sha256=repeat('f',64) WHERE import_id='import-a';
    RAISE EXCEPTION 'journal mutation accepted';
  EXCEPTION WHEN check_violation THEN
    GET STACKED DIAGNOSTICS state = RETURNED_SQLSTATE;
    IF state <> '23514' THEN RAISE; END IF;
  END;
  BEGIN
    DELETE FROM finality_protected_import_candidate.import_artifacts WHERE import_id='import-a';
    RAISE EXCEPTION 'artifact deletion accepted';
  EXCEPTION WHEN check_violation THEN
    GET STACKED DIAGNOSTICS state = RETURNED_SQLSTATE;
    IF state <> '23514' THEN RAISE; END IF;
  END;
  BEGIN
    DELETE FROM finality_protected_import_candidate.import_results WHERE import_id='import-a';
    RAISE EXCEPTION 'result deletion accepted';
  EXCEPTION WHEN check_violation THEN
    GET STACKED DIAGNOSTICS state = RETURNED_SQLSTATE;
    IF state <> '23514' THEN RAISE; END IF;
  END;
  BEGIN
    DELETE FROM finality_protected_import_candidate.external_receipt_projection WHERE import_id='import-a';
    RAISE EXCEPTION 'external receipt projection deletion accepted';
  EXCEPTION WHEN check_violation THEN
    GET STACKED DIAGNOSTICS state = RETURNED_SQLSTATE;
    IF state <> '23514' THEN RAISE; END IF;
  END;
END
$test$;

SELECT 'DATABASE_CONTRACT_OK';
