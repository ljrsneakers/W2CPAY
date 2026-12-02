\set ON_ERROR_STOP on

DO $golden$
DECLARE
  raw bytea:=convert_to(rtrim(pg_read_file(
    '/workspace/tests/candidates/finality_protected_import/database_projection_v1.golden.json'),E'\r\n'),'UTF8');
  package_raw bytea:=convert_to(rtrim(pg_read_file(
    '/workspace/tests/candidates/finality_protected_import/package_v1.golden.json'),E'\r\n'),'UTF8');
BEGIN
  IF finality_protected_import_candidate.canonical_projection_v1(
       convert_from(raw,'UTF8')::jsonb)<>raw THEN
    RAISE EXCEPTION 'PostgreSQL projection ABI no longer matches the frozen golden bytes';
  END IF;
  IF finality_protected_import_candidate.canonical_package_v1(
       convert_from(package_raw,'UTF8')::jsonb)<>package_raw THEN
    RAISE EXCEPTION 'PostgreSQL package ABI no longer matches the frozen Go bytes';
  END IF;
END
$golden$;

CREATE FUNCTION finality_protected_import_candidate.contract_expect_raw_projection_rejection_v1(
  p_case text,
  p_package bytea,
  p_projection bytea
) RETURNS boolean LANGUAGE plpgsql AS $helper$
DECLARE
  checkpoint_before finality_protected_import_candidate.import_checkpoint%ROWTYPE;
  journal_before bigint;
  artifact_before bigint;
  receipt_before bigint;
  fence_before bigint;
  state text;
BEGIN
  SELECT * INTO checkpoint_before
    FROM finality_protected_import_candidate.import_checkpoint WHERE singleton;
  SELECT count(*) INTO journal_before FROM finality_protected_import_candidate.import_journal;
  SELECT count(*) INTO artifact_before FROM finality_protected_import_candidate.import_artifacts;
  SELECT count(*) INTO receipt_before FROM finality_protected_import_candidate.external_receipt_projection;
  SELECT generation INTO fence_before
    FROM finality_protected_import_candidate.shared_trust_fence WHERE singleton;

  BEGIN
    PERFORM finality_protected_import_candidate.import_external_receipt_v1(
      'import-projection-canonical-negative',p_package,p_projection);
    RAISE EXCEPTION 'noncanonical projection accepted: %',p_case;
  EXCEPTION WHEN check_violation THEN
    GET STACKED DIAGNOSTICS state=RETURNED_SQLSTATE;
    IF state<>'23514' THEN RAISE; END IF;
  END;

  IF (SELECT checkpoint_sha256 FROM finality_protected_import_candidate.import_checkpoint WHERE singleton)<>
       checkpoint_before.checkpoint_sha256 OR
     (SELECT generation FROM finality_protected_import_candidate.import_checkpoint WHERE singleton)<>
       checkpoint_before.generation OR
     (SELECT count(*) FROM finality_protected_import_candidate.import_journal)<>journal_before OR
     (SELECT count(*) FROM finality_protected_import_candidate.import_artifacts)<>artifact_before OR
     (SELECT count(*) FROM finality_protected_import_candidate.external_receipt_projection)<>receipt_before OR
     (SELECT generation FROM finality_protected_import_candidate.shared_trust_fence WHERE singleton)<>fence_before THEN
    RAISE EXCEPTION 'projection rejection changed durable state: %',p_case;
  END IF;
  RETURN true;
END
$helper$;

REVOKE ALL ON ALL FUNCTIONS IN SCHEMA finality_protected_import_candidate FROM PUBLIC;

DO $test$
DECLARE
  package_value bytea := finality_protected_import_candidate.contract_package_v1('projection-canonical-negative');
  package_sha text;
  projection_value jsonb;
  canonical bytea;
  canonical_text text;
  malformed text;
  revoked_encoded text;
  time_package bytea;
  time_projection bytea;
	large_artifact bytea;
	oversized_artifact_package bytea;
	oversized_artifact_projection bytea;
	oversized_artifact_digest text;
	oversized_artifact_encoded text;
  checkpoint_before finality_protected_import_candidate.import_checkpoint%ROWTYPE;
BEGIN
  SELECT * INTO checkpoint_before
    FROM finality_protected_import_candidate.import_checkpoint WHERE singleton;
  package_sha:=finality_protected_import_candidate.contract_package_sha256_v1(package_value);
  projection_value:=jsonb_build_object(
    'schema','w2cpay.finality-protected-import-database-projection.v1',
    'verification_policy_version',1,
    'import_id','import-projection-canonical-negative',
    'import_nonce_sha256',finality_protected_import_candidate.contract_package_nonce_sha256_v1(package_value),
    'package_sha256',package_sha,
    'projection_sha256',repeat('0',64),
    'previous_checkpoint_sha256',checkpoint_before.checkpoint_sha256,
    'checkpoint_sha256',finality_protected_import_candidate.contract_anchor_checkpoint_sha256_v1(package_value),
    'previous_epoch',checkpoint_before.epoch,
    'epoch',checkpoint_before.epoch+1,
    'valid_until',to_char(clock_timestamp()+interval '10 minutes','YYYY-MM-DD"T"HH24:MI:SS.US"Z"')) ||
    finality_protected_import_candidate.contract_checkpoint_projection_v1() ||
    finality_protected_import_candidate.contract_artifact_digests_v1('projection-canonical-negative');
  canonical:=finality_protected_import_candidate.canonical_projection_v1(projection_value);
  canonical_text:=convert_from(canonical,'UTF8');
	-- Read the exact nested string from the canonical bytes. The checkpoint's
	-- jsonb::text representation may contain insignificant spaces that the
	-- projection ABI deliberately removes.
	revoked_encoded:=to_jsonb(canonical_text::jsonb->>'revoked_targets_json')::text;

  PERFORM finality_protected_import_candidate.contract_expect_raw_projection_rejection_v1(
    'leading object whitespace',package_value,convert_to('{ '||substr(canonical_text,2),'UTF8'));

  PERFORM finality_protected_import_candidate.contract_expect_raw_projection_rejection_v1(
    'unknown member',package_value,convert_to('{"unknown":true,'||substr(canonical_text,2),'UTF8'));

  PERFORM finality_protected_import_candidate.contract_expect_raw_projection_rejection_v1(
    'duplicate member',package_value,convert_to(
      '{"schema":"w2cpay.finality-protected-import-database-projection.v1",'||substr(canonical_text,2),'UTF8'));

  PERFORM finality_protected_import_candidate.contract_expect_raw_projection_rejection_v1(
    'jsonb member reordering',package_value,
    convert_to((canonical_text::jsonb)::text,'UTF8'));

  malformed:=overlay(canonical_text placing
    CASE substr(canonical_text,length(canonical_text)-2,1) WHEN '0' THEN '1' ELSE '0' END
    from length(canonical_text)-2 for 1);
  PERFORM finality_protected_import_candidate.contract_expect_raw_projection_rejection_v1(
    'wrong projection digest',package_value,convert_to(malformed,'UTF8'));

  malformed:=regexp_replace(canonical_text,
    '"previous_epoch":[0-9]+','"previous_epoch":41.5');
  PERFORM finality_protected_import_candidate.contract_expect_raw_projection_rejection_v1(
    'fractional integer member',package_value,convert_to(malformed,'UTF8'));

  malformed:=regexp_replace(canonical_text,
    '"previous_epoch":[0-9]+','"previous_epoch":-1');
  PERFORM finality_protected_import_candidate.contract_expect_raw_projection_rejection_v1(
    'negative integer member',package_value,convert_to(malformed,'UTF8'));

  malformed:=regexp_replace(canonical_text,
    '"previous_epoch":[0-9]+','"previous_epoch":9223372036854775808');
  PERFORM finality_protected_import_candidate.contract_expect_raw_projection_rejection_v1(
    'integer member exceeds SQL range',package_value,convert_to(malformed,'UTF8'));

  malformed:=replace(canonical_text,
    '"verification_policy_version":1','"verification_policy_version":"1"');
  PERFORM finality_protected_import_candidate.contract_expect_raw_projection_rejection_v1(
    'numeric member encoded as string',package_value,convert_to(malformed,'UTF8'));

  malformed:=replace(canonical_text,
    '"schema":"w2cpay.finality-protected-import-database-projection.v1"','"schema":1');
  PERFORM finality_protected_import_candidate.contract_expect_raw_projection_rejection_v1(
    'string member encoded as number',package_value,convert_to(malformed,'UTF8'));

  PERFORM finality_protected_import_candidate.contract_expect_raw_projection_rejection_v1(
    'non-UTC validity timestamp',package_value,
    finality_protected_import_candidate.canonical_projection_v1(
      canonical_text::jsonb || jsonb_build_object('valid_until','2030-01-02T11:04:05.000000+08:00')));

  PERFORM finality_protected_import_candidate.contract_expect_raw_projection_rejection_v1(
    'invalid calendar timestamp',package_value,
    finality_protected_import_candidate.canonical_projection_v1(
      canonical_text::jsonb || jsonb_build_object('valid_until','2030-02-30T03:04:05.000000Z')));

  PERFORM finality_protected_import_candidate.contract_expect_raw_projection_rejection_v1(
    'invalid witness set identifier',package_value,
    finality_protected_import_candidate.canonical_projection_v1(
      canonical_text::jsonb || jsonb_build_object('witness_set_id','INVALID WITNESS')));

  PERFORM finality_protected_import_candidate.contract_expect_raw_projection_rejection_v1(
    'zero next checkpoint digest',package_value,
    finality_protected_import_candidate.canonical_projection_v1(
      canonical_text::jsonb || jsonb_build_object('checkpoint_sha256',repeat('0',64))));

  malformed:=replace(canonical_text,'"revoked_targets_json":'||revoked_encoded,
    '"revoked_targets_json":'||to_jsonb(E'[\n]'::text)::text);
  PERFORM finality_protected_import_candidate.contract_expect_raw_projection_rejection_v1(
    'noncanonical nested revoked-target whitespace',package_value,convert_to(malformed,'UTF8'));

  malformed:=replace(canonical_text,'"revoked_targets_json":'||revoked_encoded,
    '"revoked_targets_json":'||to_jsonb('[}'::text)::text);
  PERFORM finality_protected_import_candidate.contract_expect_raw_projection_rejection_v1(
    'malformed nested revoked-target JSON',package_value,convert_to(malformed,'UTF8'));

  malformed:=replace(canonical_text,'"revoked_targets_json":'||revoked_encoded,
    '"revoked_targets_json":'||to_jsonb((
      '[{"kind":"ROOT","foo":"'||repeat('d',64)||'"}]')::text)::text);
  PERFORM finality_protected_import_candidate.contract_expect_raw_projection_rejection_v1(
    'missing revoked-target value member',package_value,convert_to(malformed,'UTF8'));

  malformed:=replace(canonical_text,'"revoked_targets_json":'||revoked_encoded,
    '"revoked_targets_json":'||to_jsonb((
      '[{"value":"'||repeat('d',64)||'","kind":"ROOT"}]')::text)::text);
  PERFORM finality_protected_import_candidate.contract_expect_raw_projection_rejection_v1(
    'reordered nested revoked-target members',package_value,convert_to(malformed,'UTF8'));

  time_package:=finality_protected_import_candidate.contract_package_mutation_v1(
    package_value,jsonb_build_object(
      'created_at',to_char(clock_timestamp()-interval '10 minutes','YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
      'not_before',to_char(clock_timestamp()-interval '10 minutes','YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
      'expires_at',to_char(clock_timestamp()-interval '1 minute','YYYY-MM-DD"T"HH24:MI:SS.US"Z"')));
  time_projection:=finality_protected_import_candidate.canonical_projection_v1(
    projection_value||jsonb_build_object('package_sha256',
      finality_protected_import_candidate.contract_package_sha256_v1(time_package)));
  PERFORM finality_protected_import_candidate.contract_expect_raw_projection_rejection_v1(
    'expired package window',time_package,time_projection);

  time_package:=finality_protected_import_candidate.contract_package_mutation_v1(
    package_value,jsonb_build_object('expires_at',
      to_char(clock_timestamp()+interval '5 minutes','YYYY-MM-DD"T"HH24:MI:SS.US"Z"')));
  time_projection:=finality_protected_import_candidate.canonical_projection_v1(
    projection_value||jsonb_build_object('package_sha256',
      finality_protected_import_candidate.contract_package_sha256_v1(time_package)));
  PERFORM finality_protected_import_candidate.contract_expect_raw_projection_rejection_v1(
    'projection outlives package',time_package,time_projection);

  time_package:=finality_protected_import_candidate.contract_package_mutation_v1(
    package_value,jsonb_build_object('import_nonce',translate(replace(rtrim(encode(
      decode(repeat('00',32),'hex'),'base64'),'='),E'\n',''),'+/','-_')));
  time_projection:=finality_protected_import_candidate.canonical_projection_v1(
    projection_value||jsonb_build_object(
      'package_sha256',finality_protected_import_candidate.contract_package_sha256_v1(time_package),
      'import_nonce_sha256',encode(digest(decode(repeat('00',32),'hex'),'sha256'),'hex')));
  PERFORM finality_protected_import_candidate.contract_expect_raw_projection_rejection_v1(
    'all-zero package nonce',time_package,time_projection);

	large_artifact:=convert_to(repeat('a',1048577),'UTF8');
	oversized_artifact_digest:=encode(digest(large_artifact,'sha256'),'hex');
	oversized_artifact_encoded:=translate(replace(rtrim(encode(large_artifact,'base64'),'='),E'\n',''),'+/','-_');
	oversized_artifact_package:=finality_protected_import_candidate.contract_package_mutation_v1(
		package_value,jsonb_build_object(
			'anchor_checkpoint',oversized_artifact_encoded,
			'anchor_checkpoint_sha256',oversized_artifact_digest));
	oversized_artifact_projection:=finality_protected_import_candidate.canonical_projection_v1(
		projection_value||jsonb_build_object(
			'package_sha256',finality_protected_import_candidate.contract_package_sha256_v1(oversized_artifact_package),
			'checkpoint_sha256',oversized_artifact_digest,
			'anchor_checkpoint_sha256',oversized_artifact_digest));
	PERFORM finality_protected_import_candidate.contract_expect_raw_projection_rejection_v1(
		'oversized final artifact',oversized_artifact_package,oversized_artifact_projection);
END
$test$;

DO $invalid_import_id$
DECLARE
  journal_before bigint;
  fence_before bigint;
  state text;
BEGIN
  SELECT count(*) INTO journal_before FROM finality_protected_import_candidate.import_journal;
  SELECT generation INTO fence_before
    FROM finality_protected_import_candidate.shared_trust_fence WHERE singleton;
  BEGIN
    PERFORM finality_protected_import_candidate.import_external_receipt_v1(
      repeat('a',129),convert_to('{}','UTF8'),convert_to('{}','UTF8'));
    RAISE EXCEPTION 'oversized import id accepted';
  EXCEPTION WHEN invalid_parameter_value THEN
    GET STACKED DIAGNOSTICS state=RETURNED_SQLSTATE;
    IF state<>'22023' THEN RAISE; END IF;
  END;
  BEGIN
    PERFORM finality_protected_import_candidate.import_external_receipt_v1(
      'oversized-package',convert_to(repeat('x',8388609),'UTF8'),convert_to('{}','UTF8'));
    RAISE EXCEPTION 'oversized package accepted';
  EXCEPTION WHEN invalid_parameter_value THEN
    GET STACKED DIAGNOSTICS state=RETURNED_SQLSTATE;
    IF state<>'22023' THEN RAISE; END IF;
  END;
  BEGIN
    PERFORM finality_protected_import_candidate.import_external_receipt_v1(
      'oversized-projection',convert_to('{}','UTF8'),convert_to(repeat('x',262145),'UTF8'));
    RAISE EXCEPTION 'oversized projection accepted';
  EXCEPTION WHEN invalid_parameter_value THEN
    GET STACKED DIAGNOSTICS state=RETURNED_SQLSTATE;
    IF state<>'22023' THEN RAISE; END IF;
  END;
  IF (SELECT count(*) FROM finality_protected_import_candidate.import_journal)<>journal_before OR
     (SELECT generation FROM finality_protected_import_candidate.shared_trust_fence WHERE singleton)<>fence_before THEN
    RAISE EXCEPTION 'invalid import id changed durable state';
  END IF;
END
$invalid_import_id$;

SELECT 'DATABASE_PROJECTION_CANONICAL_OK';
