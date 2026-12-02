\set ON_ERROR_STOP on

CREATE EXTENSION IF NOT EXISTS pgcrypto;
DROP SCHEMA IF EXISTS finality_protected_import_candidate CASCADE;
CREATE SCHEMA finality_protected_import_candidate;
REVOKE ALL ON SCHEMA finality_protected_import_candidate FROM PUBLIC;

CREATE TABLE finality_protected_import_candidate.shared_trust_fence (
  singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
  generation bigint NOT NULL CHECK (generation >= 0),
  updated_at timestamptz NOT NULL
);
INSERT INTO finality_protected_import_candidate.shared_trust_fence(singleton,generation,updated_at)
VALUES(true,0,clock_timestamp());

CREATE TABLE finality_protected_import_candidate.import_authority_config (
  singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton),
  verification_policy_version bigint NOT NULL CHECK(verification_policy_version>0),
  database_target_sha256 text NOT NULL CHECK(database_target_sha256 ~ '^[0-9a-f]{64}$'),
  importer_build_sha256 text NOT NULL CHECK(importer_build_sha256 ~ '^[0-9a-f]{64}$'),
  verifier_build_sha256 text NOT NULL CHECK(verifier_build_sha256 ~ '^[0-9a-f]{64}$'),
	anchor_trust_store_sha256 text NOT NULL CHECK(anchor_trust_store_sha256 ~ '^[0-9a-f]{64}$' AND anchor_trust_store_sha256<>repeat('0',64)),
	handoff_trust_store_sha256 text NOT NULL CHECK(handoff_trust_store_sha256 ~ '^[0-9a-f]{64}$' AND handoff_trust_store_sha256<>repeat('0',64)),
  created_at timestamptz NOT NULL
);

CREATE TABLE finality_protected_import_candidate.import_checkpoint (
  singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
  witness_set_id text NOT NULL,
  epoch bigint NOT NULL CHECK (epoch >= 0),
  checkpoint_sha256 text NOT NULL CHECK (checkpoint_sha256 ~ '^[0-9a-f]{64}$'),
  floor_sha256 text NOT NULL CHECK (floor_sha256 ~ '^[0-9a-f]{64}$'),
	floor_state_v5_sha256 text NOT NULL CHECK (floor_state_v5_sha256 ~ '^[0-9a-f]{64}$' AND floor_state_v5_sha256<>repeat('0',64)),
  minimum_bundle_sequence bigint NOT NULL CHECK (minimum_bundle_sequence > 0),
  current_bundle_sha256 text NOT NULL CHECK (current_bundle_sha256 ~ '^[0-9a-f]{64}$'),
  rotation_sequence bigint NOT NULL CHECK (rotation_sequence >= 0),
  current_rotation_sha256 text NOT NULL CHECK (current_rotation_sha256 ~ '^[0-9a-f]{64}$'),
  revocation_sequence bigint NOT NULL CHECK (revocation_sequence >= 0),
  current_revocation_sha256 text NOT NULL CHECK (current_revocation_sha256 ~ '^[0-9a-f]{64}$'),
  revoked_targets jsonb NOT NULL CHECK (jsonb_typeof(revoked_targets)='array'),
  generation bigint NOT NULL CHECK (generation >= 0),
  updated_at timestamptz NOT NULL
);

CREATE TABLE finality_protected_import_candidate.import_journal (
  import_id text PRIMARY KEY,
  import_nonce_sha256 text NOT NULL UNIQUE CHECK (import_nonce_sha256 ~ '^[0-9a-f]{64}$' AND import_nonce_sha256 <> repeat('0',64)),
  package_sha256 text NOT NULL UNIQUE CHECK (package_sha256 ~ '^[0-9a-f]{64}$' AND package_sha256 <> repeat('0',64)),
  projection_sha256 text NOT NULL UNIQUE CHECK (projection_sha256 ~ '^[0-9a-f]{64}$' AND projection_sha256 <> repeat('0',64)),
  previous_checkpoint_sha256 text NOT NULL,
  checkpoint_sha256 text NOT NULL,
  previous_epoch bigint NOT NULL,
  epoch bigint NOT NULL CHECK (epoch > previous_epoch),
  canonical_package bytea NOT NULL,
  canonical_projection bytea NOT NULL,
  committed_at timestamptz NOT NULL
);
CREATE INDEX import_journal_previous_checkpoint_idx
  ON finality_protected_import_candidate.import_journal(previous_checkpoint_sha256);
CREATE INDEX import_journal_checkpoint_idx
  ON finality_protected_import_candidate.import_journal(checkpoint_sha256);

CREATE TABLE finality_protected_import_candidate.import_results (
  import_id text PRIMARY KEY REFERENCES finality_protected_import_candidate.import_journal(import_id),
  disposition text NOT NULL CHECK (disposition = 'COMMITTED'),
  package_sha256 text NOT NULL,
  previous_checkpoint_sha256 text NOT NULL,
  checkpoint_sha256 text NOT NULL,
  committed_at timestamptz NOT NULL,
  result_sha256 text NOT NULL UNIQUE CHECK (result_sha256 ~ '^[0-9a-f]{64}$')
);

CREATE TABLE finality_protected_import_candidate.import_artifacts (
  import_id text NOT NULL REFERENCES finality_protected_import_candidate.import_journal(import_id),
  artifact_name text NOT NULL CHECK (artifact_name ~ '^[A-Z0-9_]{1,64}$'),
  artifact_sha256 text NOT NULL CHECK (artifact_sha256 ~ '^[0-9a-f]{64}$' AND artifact_sha256 <> repeat('0',64)),
  semantic_sha256 text CHECK (semantic_sha256 IS NULL OR semantic_sha256 ~ '^[0-9a-f]{64}$'),
  artifact_bytes bytea NOT NULL,
  created_at timestamptz NOT NULL,
  PRIMARY KEY (import_id,artifact_name),
  UNIQUE (artifact_name,artifact_sha256)
);
CREATE INDEX import_artifacts_floor_state_history_idx
  ON finality_protected_import_candidate.import_artifacts(artifact_sha256)
  WHERE artifact_name IN ('PREVIOUS_FLOOR_STATE_V5','FLOOR_STATE_V5');

CREATE TABLE finality_protected_import_candidate.external_receipt_projection (
  external_receipt_id uuid PRIMARY KEY,
  import_id text NOT NULL UNIQUE REFERENCES finality_protected_import_candidate.import_journal(import_id),
  package_sha256 text NOT NULL UNIQUE,
  independence_bundle_sha256 text NOT NULL,
  stage1_receipt_sha256 text NOT NULL,
  egress_network_receipt_sha256 text NOT NULL,
  anchor_checkpoint_sha256 text NOT NULL,
  verification_policy_version bigint NOT NULL CHECK (verification_policy_version > 0),
  status text NOT NULL CHECK (status = 'PREVERIFIED'),
  valid_until timestamptz NOT NULL,
  created_at timestamptz NOT NULL
);
ALTER TABLE finality_protected_import_candidate.import_results
  ADD COLUMN external_receipt_id uuid NOT NULL;
ALTER TABLE finality_protected_import_candidate.import_results
  ADD CONSTRAINT import_results_external_receipt_fk FOREIGN KEY (external_receipt_id)
  REFERENCES finality_protected_import_candidate.external_receipt_projection(external_receipt_id);

CREATE FUNCTION finality_protected_import_candidate.reject_immutable_mutation_v1()
RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog
AS $immutable$
BEGIN
  RAISE EXCEPTION 'protected import record is immutable' USING ERRCODE = '23514';
END
$immutable$;
CREATE TRIGGER import_journal_immutable BEFORE UPDATE OR DELETE ON finality_protected_import_candidate.import_journal
FOR EACH ROW EXECUTE FUNCTION finality_protected_import_candidate.reject_immutable_mutation_v1();
CREATE TRIGGER import_artifacts_immutable BEFORE UPDATE OR DELETE ON finality_protected_import_candidate.import_artifacts
FOR EACH ROW EXECUTE FUNCTION finality_protected_import_candidate.reject_immutable_mutation_v1();
CREATE TRIGGER import_results_immutable BEFORE UPDATE OR DELETE ON finality_protected_import_candidate.import_results
FOR EACH ROW EXECUTE FUNCTION finality_protected_import_candidate.reject_immutable_mutation_v1();
CREATE TRIGGER external_receipt_projection_immutable BEFORE UPDATE OR DELETE ON finality_protected_import_candidate.external_receipt_projection
FOR EACH ROW EXECUTE FUNCTION finality_protected_import_candidate.reject_immutable_mutation_v1();
CREATE TRIGGER import_authority_config_immutable BEFORE UPDATE OR DELETE ON finality_protected_import_candidate.import_authority_config
FOR EACH ROW EXECUTE FUNCTION finality_protected_import_candidate.reject_immutable_mutation_v1();

CREATE TYPE finality_protected_import_candidate.import_result_v1 AS (
  disposition text,
  result_authorized boolean,
  package_sha256 text,
  previous_checkpoint_sha256 text,
  checkpoint_sha256 text,
  committed_at timestamptz,
  result_sha256 text
  ,external_receipt_id uuid
);

CREATE FUNCTION finality_protected_import_candidate.lock_shared_trust_fence_v1()
RETURNS bigint LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, finality_protected_import_candidate, pg_temp
AS $lock$
DECLARE value bigint;
BEGIN
  SELECT generation INTO value FROM finality_protected_import_candidate.shared_trust_fence
   WHERE singleton FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'shared trust fence absent' USING ERRCODE='55000'; END IF;
  RETURN value;
END
$lock$;

CREATE FUNCTION finality_protected_import_candidate.advance_shared_trust_fence_v1(p_import_id text,p_expected bigint,p_committed timestamptz)
RETURNS bigint LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, finality_protected_import_candidate, pg_temp
AS $advance$
DECLARE value bigint;
BEGIN
  UPDATE finality_protected_import_candidate.shared_trust_fence
     SET generation=p_expected+1,updated_at=p_committed
   WHERE singleton AND generation=p_expected RETURNING generation INTO value;
  IF NOT FOUND THEN RAISE EXCEPTION 'shared trust fence changed' USING ERRCODE='40001'; END IF;
  RETURN value;
END
$advance$;

CREATE FUNCTION finality_protected_import_candidate.contain_new_revocations_v1(
  p_import_id text,p_previous jsonb,p_next jsonb)
RETURNS bigint LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path=pg_catalog,pg_temp
AS $contain$
BEGIN
  IF p_previous IS DISTINCT FROM p_next THEN
    RAISE EXCEPTION 'revocation containment adapter absent' USING ERRCODE='55000';
  END IF;
  RETURN 0;
END
$contain$;

CREATE FUNCTION finality_protected_import_candidate.canonical_package_v1(p_value jsonb)
RETURNS bytea LANGUAGE plpgsql IMMUTABLE STRICT
SET search_path=pg_catalog
AS $canonical$
DECLARE
  fields text[]:=ARRAY[
    'schema','verification_policy_version','import_id','import_nonce','operation',
    'created_at','not_before','expires_at',
    'independence_bundle','independence_bundle_sha256','stage1_receipt','stage1_receipt_sha256',
    'live_binding_receipt','live_binding_receipt_sha256','signed_control_receipt','signed_control_receipt_sha256',
    'network_provenance_receipt','network_provenance_receipt_sha256',
    'second_routing_receipt','second_routing_receipt_sha256',
    'runtime_binding_receipt','runtime_binding_receipt_sha256','egress_receipt','egress_receipt_sha256',
    'egress_network_receipt','egress_network_receipt_sha256','admission_manifest','admission_manifest_sha256',
    'handoff_receipt','handoff_receipt_sha256','composed_receipt_file','composed_receipt_file_sha256',
    'previous_floor_state_v5','previous_floor_state_v5_sha256','floor_state_v5','floor_state_v5_sha256',
    'anchor_prepare','anchor_prepare_sha256','anchor_checkpoint','anchor_checkpoint_sha256',
    'anchor_trust_store_sha256','handoff_trust_store_sha256','verifier_build_sha256',
    'importer_build_sha256','database_target_sha256'];
  field text; body text:='{'; encoded_value text; package_digest text;
BEGIN
  IF (SELECT count(*) FROM jsonb_object_keys(p_value))<>array_length(fields,1)+1 OR
     NOT (p_value?'package_sha256') THEN
    RAISE EXCEPTION 'package members invalid' USING ERRCODE='23514';
  END IF;
  FOREACH field IN ARRAY fields LOOP
    IF NOT (p_value?field) OR p_value->field='null'::jsonb THEN
      RAISE EXCEPTION 'package member absent: %',field USING ERRCODE='23514';
    END IF;
    IF field='verification_policy_version' THEN
      IF jsonb_typeof(p_value->field)<>'number' OR
         (p_value->>field)!~'^[1-9][0-9]*$' OR length(p_value->>field)>19 OR
         (p_value->>field)::numeric>9223372036854775807 THEN
        RAISE EXCEPTION 'package policy version invalid' USING ERRCODE='23514';
      END IF;
    ELSIF jsonb_typeof(p_value->field)<>'string' THEN
      RAISE EXCEPTION 'package string member invalid: %',field USING ERRCODE='23514';
    END IF;
    encoded_value:=(p_value->field)::text;
    IF body<>'{' THEN body:=body||','; END IF;
    body:=body||to_jsonb(field)::text||':'||encoded_value;
  END LOOP;
  IF jsonb_typeof(p_value->'package_sha256')<>'string' THEN
    RAISE EXCEPTION 'package digest member invalid' USING ERRCODE='23514';
  END IF;
  package_digest:=encode(public.digest(
    convert_to('W2CPAY_FINALITY_PROTECTED_IMPORT_PACKAGE_V1','UTF8')||decode('00','hex')||
    convert_to(body||'}','UTF8'),'sha256'),'hex');
  RETURN convert_to(body||',"package_sha256":"'||package_digest||'"}','UTF8');
END
$canonical$;

CREATE FUNCTION finality_protected_import_candidate.canonical_projection_v1(p_value jsonb)
RETURNS bytea LANGUAGE plpgsql IMMUTABLE STRICT
SET search_path=pg_catalog
AS $canonical$
DECLARE
  fields text[]:=ARRAY[
    'schema','verification_policy_version','import_id','import_nonce_sha256','package_sha256',
    'database_target_sha256','importer_build_sha256','verifier_build_sha256',
    'previous_checkpoint_sha256','checkpoint_sha256','previous_epoch','epoch','witness_set_id','floor_sha256',
    'minimum_bundle_sequence','current_bundle_sha256','rotation_sequence','current_rotation_sha256',
    'revocation_sequence','current_revocation_sha256','revoked_targets_json',
    'independence_bundle_sha256','stage1_receipt_sha256','live_binding_receipt_sha256','network_provenance_receipt_sha256',
    'second_routing_receipt_sha256','signed_control_receipt_sha256','runtime_binding_receipt_sha256',
    'egress_receipt_sha256','egress_network_receipt_sha256','admission_manifest_sha256','handoff_receipt_sha256',
    'composed_receipt_file_sha256','previous_floor_state_v5_sha256','floor_state_v5_sha256',
    'anchor_prepare_sha256','anchor_checkpoint_sha256','valid_until'];
  numeric_fields text[]:=ARRAY['verification_policy_version','previous_epoch','epoch',
    'minimum_bundle_sequence','rotation_sequence','revocation_sequence'];
  field text; body text:='{'; encoded_value text; projection_digest text;
  revoked_value jsonb; revoked_target jsonb; revoked_text text:='[';
BEGIN
  IF (SELECT count(*) FROM jsonb_object_keys(p_value))<>array_length(fields,1)+1 OR
     NOT (p_value ? 'projection_sha256') THEN
    RAISE EXCEPTION 'projection members invalid' USING ERRCODE='23514';
  END IF;
  FOREACH field IN ARRAY fields LOOP
    IF NOT (p_value ? field) OR p_value->field='null'::jsonb THEN
      RAISE EXCEPTION 'projection member absent: %',field USING ERRCODE='23514';
    END IF;
    IF field=ANY(numeric_fields) THEN
      IF jsonb_typeof(p_value->field)<>'number' OR
         (p_value->>field) !~ '^(0|[1-9][0-9]*)$' OR
         length(p_value->>field)>19 OR
         (p_value->>field)::numeric>9223372036854775807 THEN
        RAISE EXCEPTION 'projection integer member invalid: %',field USING ERRCODE='23514';
      END IF;
    ELSIF jsonb_typeof(p_value->field)<>'string' THEN
      RAISE EXCEPTION 'projection string member invalid: %',field USING ERRCODE='23514';
    END IF;
    encoded_value:=(p_value->field)::text;
    IF field='revoked_targets_json' THEN
      BEGIN
        revoked_value:=(p_value->>field)::jsonb;
      EXCEPTION WHEN others THEN
        RAISE EXCEPTION 'revoked targets JSON invalid' USING ERRCODE='23514';
      END;
      IF jsonb_typeof(revoked_value)<>'array' THEN
        RAISE EXCEPTION 'revoked targets JSON is not an array' USING ERRCODE='23514';
      END IF;
      FOR revoked_target IN SELECT value FROM jsonb_array_elements(revoked_value) LOOP
        IF jsonb_typeof(revoked_target) IS DISTINCT FROM 'object' OR
           (SELECT count(*) FROM jsonb_object_keys(revoked_target))<>2 OR
           jsonb_typeof(revoked_target->'kind') IS DISTINCT FROM 'string' OR
           jsonb_typeof(revoked_target->'value') IS DISTINCT FROM 'string' THEN
          RAISE EXCEPTION 'revoked target shape invalid' USING ERRCODE='23514';
        END IF;
        IF revoked_text<>'[' THEN revoked_text:=revoked_text||','; END IF;
        revoked_text:=revoked_text||'{"kind":'||to_jsonb(revoked_target->>'kind')::text||
          ',"value":'||to_jsonb(revoked_target->>'value')::text||'}';
      END LOOP;
      revoked_text:=revoked_text||']';
      encoded_value:=to_jsonb(revoked_text)::text;
    END IF;
    IF body<>'{' THEN body:=body||','; END IF;
    body:=body||to_jsonb(field)::text||':'||encoded_value;
  END LOOP;
  IF jsonb_typeof(p_value->'projection_sha256')<>'string' OR
     (p_value->>'projection_sha256') !~ '^[0-9a-f]{64}$' THEN
    RAISE EXCEPTION 'projection digest member invalid' USING ERRCODE='23514';
  END IF;
  projection_digest:=encode(public.digest(
    convert_to('W2CPAY_FINALITY_PROTECTED_IMPORT_DATABASE_PROJECTION_V1','UTF8')||decode('00','hex')||
    convert_to(body||'}','UTF8'),'sha256'),'hex');
  RETURN convert_to(body||',"projection_sha256":"'||projection_digest||'"}','UTF8');
END
$canonical$;

CREATE FUNCTION finality_protected_import_candidate.result_digest_v1(
  p_import_id text,p_package_sha256 text,p_previous_checkpoint_sha256 text,
  p_checkpoint_sha256 text,p_committed_at timestamptz)
RETURNS text LANGUAGE sql IMMUTABLE STRICT
SET search_path=pg_catalog
AS $digest$
  SELECT encode(public.digest(
    convert_to('W2CPAY_FINALITY_PROTECTED_IMPORT_RESULT_V1','UTF8')||decode('00','hex')||
    convert_to(p_import_id,'UTF8')||decode('00','hex')||
    convert_to(p_package_sha256,'UTF8')||decode('00','hex')||
    convert_to(p_previous_checkpoint_sha256,'UTF8')||decode('00','hex')||
    convert_to(p_checkpoint_sha256,'UTF8')||decode('00','hex')||
    convert_to(to_char(p_committed_at AT TIME ZONE 'UTC',
      'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),'UTF8'),'sha256'),'hex')
$digest$;

CREATE FUNCTION finality_protected_import_candidate.canonical_timestamp_v1(p_value text)
RETURNS timestamptz LANGUAGE plpgsql IMMUTABLE STRICT
SET search_path=pg_catalog
AS $time$
DECLARE parsed timestamptz;
BEGIN
  IF p_value !~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}Z$' THEN
    RAISE EXCEPTION 'timestamp noncanonical' USING ERRCODE='23514';
  END IF;
  BEGIN parsed:=p_value::timestamptz;
  EXCEPTION WHEN others THEN
    RAISE EXCEPTION 'timestamp invalid' USING ERRCODE='23514';
  END;
  IF to_char(parsed AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"')<>p_value THEN
    RAISE EXCEPTION 'timestamp invalid' USING ERRCODE='23514';
  END IF;
  RETURN parsed;
END
$time$;

-- Replays and explicit readback must not trust a success-shaped result row by
-- itself.  Reconstruct the committed import from every durable projection and
-- artifact, and fail closed if any part of that reconstruction is absent or
-- inconsistent.  This is SECURITY INVOKER intentionally: it is an internal
-- helper called by the two SECURITY DEFINER entry points below.
CREATE FUNCTION finality_protected_import_candidate.assert_committed_import_consistent_v1(
  p_import_id text,
  p_package_sha256 text
) RETURNS finality_protected_import_candidate.import_result_v1
LANGUAGE plpgsql STABLE
SET search_path=pg_catalog,finality_protected_import_candidate
AS $consistent$
DECLARE
  journal finality_protected_import_candidate.import_journal%ROWTYPE;
  result_row finality_protected_import_candidate.import_results%ROWTYPE;
  external_row finality_protected_import_candidate.external_receipt_projection%ROWTYPE;
  artifact_row finality_protected_import_candidate.import_artifacts%ROWTYPE;
  package_document jsonb;
  projection jsonb;
  canonical_package bytea;
  canonical_projection bytea;
  valid_until_value timestamptz;
  deterministic_external_id uuid;
  artifact_count bigint;
  artifact_fields text[] := ARRAY['independence_bundle','stage1_receipt','live_binding_receipt','signed_control_receipt',
    'network_provenance_receipt','second_routing_receipt','runtime_binding_receipt','egress_receipt',
    'egress_network_receipt','admission_manifest','handoff_receipt','composed_receipt_file',
    'previous_floor_state_v5','floor_state_v5','anchor_prepare','anchor_checkpoint'];
  projection_fields text[] := ARRAY['independence_bundle_sha256','stage1_receipt_sha256','live_binding_receipt_sha256','signed_control_receipt_sha256',
    'network_provenance_receipt_sha256','second_routing_receipt_sha256','runtime_binding_receipt_sha256','egress_receipt_sha256',
    'egress_network_receipt_sha256','admission_manifest_sha256','handoff_receipt_sha256','composed_receipt_file_sha256',
    'previous_floor_state_v5_sha256','floor_state_v5_sha256','anchor_prepare_sha256','anchor_checkpoint_sha256'];
  expected_artifact_names text[] := ARRAY['CANONICAL_PACKAGE','DATABASE_PROJECTION','INDEPENDENCE_BUNDLE','STAGE1_RECEIPT',
    'LIVE_BINDING_RECEIPT','SIGNED_CONTROL_RECEIPT','NETWORK_PROVENANCE_RECEIPT','SECOND_ROUTING_RECEIPT',
    'RUNTIME_BINDING_RECEIPT','EGRESS_RECEIPT','EGRESS_NETWORK_RECEIPT','ADMISSION_MANIFEST',
    'HANDOFF_RECEIPT','COMPOSED_RECEIPT_FILE','PREVIOUS_FLOOR_STATE_V5','FLOOR_STATE_V5',
    'ANCHOR_PREPARE','ANCHOR_CHECKPOINT'];
  artifact_index integer;
  artifact_field text;
  projection_field text;
  encoded_artifact text;
  computed_artifact_sha256 text;
BEGIN
  IF p_import_id IS NULL OR p_import_id='' OR p_package_sha256 IS NULL OR
     p_package_sha256 !~ '^[0-9a-f]{64}$' THEN
    RAISE EXCEPTION 'invalid committed import consistency input' USING ERRCODE='22023';
  END IF;

  SELECT * INTO journal
    FROM finality_protected_import_candidate.import_journal WHERE import_id=p_import_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'committed import journal absent' USING ERRCODE='02000';
  END IF;
  IF journal.package_sha256 IS DISTINCT FROM p_package_sha256 THEN
    RAISE EXCEPTION 'committed import package conflict' USING ERRCODE='23505';
  END IF;

  BEGIN
    package_document:=convert_from(journal.canonical_package,'UTF8')::jsonb;
    projection:=convert_from(journal.canonical_projection,'UTF8')::jsonb;
    canonical_package:=finality_protected_import_candidate.canonical_package_v1(package_document);
    canonical_projection:=finality_protected_import_candidate.canonical_projection_v1(projection);
    valid_until_value:=finality_protected_import_candidate.canonical_timestamp_v1(
      projection->>'valid_until');
  EXCEPTION WHEN others THEN
    RAISE EXCEPTION 'committed canonical documents unreadable' USING ERRCODE='55000';
  END;
  IF journal.canonical_package IS DISTINCT FROM canonical_package OR
     journal.canonical_projection IS DISTINCT FROM canonical_projection OR
     package_document->>'schema' IS DISTINCT FROM 'w2cpay.finality-protected-import-package.v1' OR
     package_document->>'operation' IS DISTINCT FROM 'ACTIVATE_EXTERNAL_RECEIPT' OR
     package_document->>'import_id' IS DISTINCT FROM journal.import_id OR
     package_document->>'package_sha256' IS DISTINCT FROM journal.package_sha256 OR
     package_document->>'verification_policy_version' IS DISTINCT FROM projection->>'verification_policy_version' OR
     projection->>'schema' IS DISTINCT FROM 'w2cpay.finality-protected-import-database-projection.v1' OR
     projection->>'import_id' IS DISTINCT FROM journal.import_id OR
     projection->>'import_nonce_sha256' IS DISTINCT FROM journal.import_nonce_sha256 OR
     projection->>'package_sha256' IS DISTINCT FROM journal.package_sha256 OR
     projection->>'projection_sha256' IS DISTINCT FROM journal.projection_sha256 OR
     projection->>'previous_checkpoint_sha256' IS DISTINCT FROM journal.previous_checkpoint_sha256 OR
     projection->>'checkpoint_sha256' IS DISTINCT FROM journal.checkpoint_sha256 OR
     projection->>'anchor_checkpoint_sha256' IS DISTINCT FROM journal.checkpoint_sha256 OR
     (projection->>'previous_epoch')::bigint IS DISTINCT FROM journal.previous_epoch OR
     (projection->>'epoch')::bigint IS DISTINCT FROM journal.epoch THEN
    RAISE EXCEPTION 'committed canonical documents inconsistent' USING ERRCODE='55000';
  END IF;

  SELECT * INTO result_row
    FROM finality_protected_import_candidate.import_results WHERE import_id=p_import_id;
  deterministic_external_id:=md5(journal.package_sha256)::uuid;
  IF NOT FOUND OR result_row.disposition IS DISTINCT FROM 'COMMITTED' OR
     result_row.package_sha256 IS DISTINCT FROM journal.package_sha256 OR
     result_row.previous_checkpoint_sha256 IS DISTINCT FROM journal.previous_checkpoint_sha256 OR
     result_row.checkpoint_sha256 IS DISTINCT FROM journal.checkpoint_sha256 OR
     result_row.committed_at IS DISTINCT FROM journal.committed_at OR
     result_row.external_receipt_id IS DISTINCT FROM deterministic_external_id OR
     result_row.result_sha256 IS DISTINCT FROM finality_protected_import_candidate.result_digest_v1(
       result_row.import_id,result_row.package_sha256,result_row.previous_checkpoint_sha256,
       result_row.checkpoint_sha256,result_row.committed_at) THEN
    RAISE EXCEPTION 'committed import result absent or inconsistent' USING ERRCODE='55000';
  END IF;

  SELECT * INTO external_row
    FROM finality_protected_import_candidate.external_receipt_projection
    WHERE external_receipt_id=deterministic_external_id;
  IF NOT FOUND OR external_row.import_id IS DISTINCT FROM journal.import_id OR
     external_row.package_sha256 IS DISTINCT FROM journal.package_sha256 OR
     external_row.independence_bundle_sha256 IS DISTINCT FROM projection->>'independence_bundle_sha256' OR
     external_row.stage1_receipt_sha256 IS DISTINCT FROM projection->>'stage1_receipt_sha256' OR
     external_row.egress_network_receipt_sha256 IS DISTINCT FROM projection->>'egress_network_receipt_sha256' OR
     external_row.anchor_checkpoint_sha256 IS DISTINCT FROM projection->>'anchor_checkpoint_sha256' OR
     external_row.verification_policy_version IS DISTINCT FROM (projection->>'verification_policy_version')::bigint OR
     external_row.status IS DISTINCT FROM 'PREVERIFIED' OR
     external_row.valid_until IS DISTINCT FROM valid_until_value OR
     external_row.created_at IS DISTINCT FROM journal.committed_at THEN
    RAISE EXCEPTION 'committed external receipt absent or inconsistent' USING ERRCODE='55000';
  END IF;

  SELECT count(*) INTO artifact_count
    FROM finality_protected_import_candidate.import_artifacts WHERE import_id=p_import_id;
  IF artifact_count IS DISTINCT FROM array_length(expected_artifact_names,1)::bigint OR
     EXISTS (
       SELECT 1 FROM finality_protected_import_candidate.import_artifacts
       WHERE import_id=p_import_id AND NOT (artifact_name=ANY(expected_artifact_names))) THEN
    RAISE EXCEPTION 'committed artifact set inconsistent' USING ERRCODE='55000';
  END IF;

  SELECT * INTO artifact_row FROM finality_protected_import_candidate.import_artifacts
    WHERE import_id=p_import_id AND artifact_name='CANONICAL_PACKAGE';
  IF NOT FOUND OR artifact_row.artifact_bytes IS DISTINCT FROM journal.canonical_package OR
     artifact_row.artifact_sha256 IS DISTINCT FROM encode(public.digest(journal.canonical_package,'sha256'),'hex') OR
     artifact_row.semantic_sha256 IS DISTINCT FROM journal.package_sha256 OR
     artifact_row.created_at IS DISTINCT FROM journal.committed_at THEN
    RAISE EXCEPTION 'committed package artifact inconsistent' USING ERRCODE='55000';
  END IF;

  SELECT * INTO artifact_row FROM finality_protected_import_candidate.import_artifacts
    WHERE import_id=p_import_id AND artifact_name='DATABASE_PROJECTION';
  IF NOT FOUND OR artifact_row.artifact_bytes IS DISTINCT FROM journal.canonical_projection OR
     artifact_row.artifact_sha256 IS DISTINCT FROM encode(public.digest(journal.canonical_projection,'sha256'),'hex') OR
     artifact_row.semantic_sha256 IS DISTINCT FROM journal.projection_sha256 OR
     artifact_row.created_at IS DISTINCT FROM journal.committed_at THEN
    RAISE EXCEPTION 'committed database projection artifact inconsistent' USING ERRCODE='55000';
  END IF;

  FOR artifact_index IN 1..array_length(artifact_fields,1) LOOP
    artifact_field:=artifact_fields[artifact_index];
    projection_field:=projection_fields[artifact_index];
    encoded_artifact:=package_document->>artifact_field;
    SELECT * INTO artifact_row FROM finality_protected_import_candidate.import_artifacts
      WHERE import_id=p_import_id AND artifact_name=upper(artifact_field);
    IF NOT FOUND THEN
      RAISE EXCEPTION 'committed artifact absent: %',upper(artifact_field) USING ERRCODE='55000';
    END IF;
    computed_artifact_sha256:=encode(public.digest(artifact_row.artifact_bytes,'sha256'),'hex');
    IF encoded_artifact IS NULL OR
       translate(replace(rtrim(encode(artifact_row.artifact_bytes,'base64'),'='),E'\n',''),'+/','-_')
         IS DISTINCT FROM encoded_artifact OR
       artifact_row.artifact_sha256 IS DISTINCT FROM computed_artifact_sha256 OR
       artifact_row.artifact_sha256 IS DISTINCT FROM package_document->>(artifact_field||'_sha256') OR
       artifact_row.artifact_sha256 IS DISTINCT FROM projection->>projection_field OR
       artifact_row.semantic_sha256 IS NOT NULL OR
       artifact_row.created_at IS DISTINCT FROM journal.committed_at THEN
      RAISE EXCEPTION 'committed artifact inconsistent: %',upper(artifact_field) USING ERRCODE='55000';
    END IF;
  END LOOP;

  RETURN ROW(result_row.disposition,false,result_row.package_sha256,
    result_row.previous_checkpoint_sha256,result_row.checkpoint_sha256,
    result_row.committed_at,result_row.result_sha256,result_row.external_receipt_id)::
    finality_protected_import_candidate.import_result_v1;
END
$consistent$;

CREATE FUNCTION finality_protected_import_candidate.import_external_receipt_v1(
  p_import_id text,
  p_canonical_package bytea,
  p_canonical_projection bytea
) RETURNS finality_protected_import_candidate.import_result_v1
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, finality_protected_import_candidate, pg_temp
SET lock_timeout = '5s'
SET statement_timeout = '30s'
AS $body$
DECLARE
  projection jsonb;
  package_digest text;
  raw_package_digest text;
  package_text text;
  package_digest_suffix text;
  package_digest_payload text;
  canonical_package bytea;
  package_nonce_encoded text;
  package_nonce_padded text;
  package_nonce_bytes bytea;
  package_nonce_digest text;
  existing finality_protected_import_candidate.import_journal%ROWTYPE;
  checkpoint finality_protected_import_candidate.import_checkpoint%ROWTYPE;
  authority finality_protected_import_candidate.import_authority_config%ROWTYPE;
  fence_generation bigint;
  committed timestamptz;
  result_digest text;
  package_document jsonb;
  artifact_fields text[] := ARRAY['independence_bundle','stage1_receipt','live_binding_receipt','signed_control_receipt',
    'network_provenance_receipt','second_routing_receipt','runtime_binding_receipt','egress_receipt',
    'egress_network_receipt','admission_manifest','handoff_receipt','composed_receipt_file',
    'previous_floor_state_v5','floor_state_v5','anchor_prepare','anchor_checkpoint'];
  projection_fields text[] := ARRAY['independence_bundle_sha256','stage1_receipt_sha256','live_binding_receipt_sha256','signed_control_receipt_sha256',
    'network_provenance_receipt_sha256','second_routing_receipt_sha256','runtime_binding_receipt_sha256','egress_receipt_sha256',
    'egress_network_receipt_sha256','admission_manifest_sha256','handoff_receipt_sha256','composed_receipt_file_sha256',
    'previous_floor_state_v5_sha256','floor_state_v5_sha256','anchor_prepare_sha256','anchor_checkpoint_sha256'];
  artifact_field text;
  projection_field text;
  encoded_artifact text;
  padded_artifact text;
  artifact_bytes bytea;
  artifact_digest text;
  artifact_index integer;
  external_id uuid;
  next_revoked_targets jsonb;
  target jsonb;
  target_key text;
  previous_target_key text := '';
  valid_until_value timestamptz;
  package_created_at timestamptz;
  package_not_before timestamptz;
  package_expires_at timestamptz;
  validation_now timestamptz;
BEGIN
	IF current_setting('transaction_isolation') IS DISTINCT FROM 'read committed' THEN
		RAISE EXCEPTION 'protected import requires READ COMMITTED' USING ERRCODE='55000';
	END IF;
  IF p_import_id IS NULL OR
     p_import_id !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$' OR
     p_canonical_package IS NULL OR octet_length(p_canonical_package)=0 OR
     octet_length(p_canonical_package)>8388608 OR
     p_canonical_projection IS NULL OR octet_length(p_canonical_projection)=0 OR
     octet_length(p_canonical_projection)>262144 THEN
    RAISE EXCEPTION 'invalid import input' USING ERRCODE = '22023';
  END IF;
  BEGIN
    package_text:=convert_from(p_canonical_package,'UTF8');
    package_document:=package_text::jsonb;
  EXCEPTION WHEN others THEN
    RAISE EXCEPTION 'package is not UTF8 JSON' USING ERRCODE='22023';
  END;
  package_digest:=package_document->>'package_sha256';
  IF package_digest IS NULL OR package_digest !~ '^[0-9a-f]{64}$' OR
     package_digest=repeat('0',64) THEN
    RAISE EXCEPTION 'package semantic digest invalid' USING ERRCODE='23514';
  END IF;
  canonical_package:=finality_protected_import_candidate.canonical_package_v1(package_document);
  IF canonical_package<>p_canonical_package THEN
    RAISE EXCEPTION 'package bytes noncanonical or digest invalid' USING ERRCODE='23514';
  END IF;
  package_created_at:=finality_protected_import_candidate.canonical_timestamp_v1(
    package_document->>'created_at');
  package_not_before:=finality_protected_import_candidate.canonical_timestamp_v1(
    package_document->>'not_before');
  package_expires_at:=finality_protected_import_candidate.canonical_timestamp_v1(
    package_document->>'expires_at');
  package_digest_suffix:=',"package_sha256":"'||package_digest||'"}';
  IF length(package_text)<=length(package_digest_suffix) OR
     right(package_text,length(package_digest_suffix))<>package_digest_suffix THEN
    RAISE EXCEPTION 'package self-digest member noncanonical' USING ERRCODE='23514';
  END IF;
  package_digest_payload:=left(package_text,
    length(package_text)-length(package_digest_suffix))||'}';
  IF encode(public.digest(
       convert_to('W2CPAY_FINALITY_PROTECTED_IMPORT_PACKAGE_V1','UTF8')||decode('00','hex')||
       convert_to(package_digest_payload,'UTF8'),'sha256'),'hex')<>package_digest THEN
    RAISE EXCEPTION 'package semantic digest mismatch' USING ERRCODE='23514';
  END IF;
  package_nonce_encoded:=package_document->>'import_nonce';
  IF package_nonce_encoded IS NULL OR package_nonce_encoded='' OR
     package_nonce_encoded~'[=[:space:]]' THEN
    RAISE EXCEPTION 'package nonce encoding invalid' USING ERRCODE='23514';
  END IF;
  package_nonce_padded:=translate(package_nonce_encoded,'-_','+/')||
    repeat('=',(4-length(package_nonce_encoded)%4)%4);
  BEGIN
    package_nonce_bytes:=decode(package_nonce_padded,'base64');
  EXCEPTION WHEN others THEN
    RAISE EXCEPTION 'package nonce encoding invalid' USING ERRCODE='23514';
  END;
  IF length(package_nonce_bytes)<>32 OR package_nonce_bytes=decode(repeat('00',32),'hex') OR
     translate(replace(rtrim(encode(package_nonce_bytes,'base64'),'='),E'\n',''),'+/','-_')<>
       package_nonce_encoded THEN
    RAISE EXCEPTION 'package nonce encoding noncanonical' USING ERRCODE='23514';
  END IF;
  package_nonce_digest:=encode(public.digest(package_nonce_bytes,'sha256'),'hex');
  raw_package_digest:=encode(public.digest(p_canonical_package,'sha256'),'hex');
  IF NOT pg_try_advisory_xact_lock(hashtextextended('w2cpay.finality-protected-import.v1' || chr(31) || p_import_id, 0)) THEN
    RAISE EXCEPTION 'import lock busy' USING ERRCODE = '40001';
  END IF;

  fence_generation := finality_protected_import_candidate.lock_shared_trust_fence_v1();
  SELECT * INTO checkpoint FROM finality_protected_import_candidate.import_checkpoint WHERE singleton FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'checkpoint absent' USING ERRCODE = '55000'; END IF;
  SELECT * INTO authority FROM finality_protected_import_candidate.import_authority_config WHERE singleton FOR SHARE;
  IF NOT FOUND THEN RAISE EXCEPTION 'import authority absent' USING ERRCODE='55000'; END IF;
  validation_now:=clock_timestamp();
  SELECT * INTO existing FROM finality_protected_import_candidate.import_journal WHERE import_id = p_import_id;
  IF FOUND THEN
    IF existing.package_sha256 <> package_digest OR
       existing.canonical_package <> p_canonical_package OR
       existing.canonical_projection <> p_canonical_projection THEN
      RAISE EXCEPTION 'same import id with different request bytes' USING ERRCODE = '23505';
    END IF;
    RETURN finality_protected_import_candidate.assert_committed_import_consistent_v1(
      p_import_id,package_digest);
  END IF;

  BEGIN
    projection := convert_from(p_canonical_projection, 'UTF8')::jsonb;
  EXCEPTION WHEN others THEN
    RAISE EXCEPTION 'projection is not UTF8 JSON' USING ERRCODE = '22023';
  END;
  IF p_canonical_projection IS DISTINCT FROM
       finality_protected_import_candidate.canonical_projection_v1(projection) THEN
    RAISE EXCEPTION 'projection bytes noncanonical or digest invalid' USING ERRCODE='23514';
  END IF;
  BEGIN
    next_revoked_targets := (projection->>'revoked_targets_json')::jsonb;
  EXCEPTION WHEN others THEN
    RAISE EXCEPTION 'revoked targets JSON invalid' USING ERRCODE='23514';
  END;
  valid_until_value:=finality_protected_import_candidate.canonical_timestamp_v1(
    projection->>'valid_until');
  IF projection->>'schema' <> 'w2cpay.finality-protected-import-database-projection.v1' OR
     jsonb_typeof(package_document->'schema') IS DISTINCT FROM 'string' OR
     package_document->>'schema' IS DISTINCT FROM 'w2cpay.finality-protected-import-package.v1' OR
     jsonb_typeof(package_document->'verification_policy_version') IS DISTINCT FROM 'number' OR
     package_document->>'verification_policy_version' IS DISTINCT FROM projection->>'verification_policy_version' OR
     jsonb_typeof(package_document->'import_id') IS DISTINCT FROM 'string' OR
     package_document->>'import_id' IS DISTINCT FROM p_import_id OR
     jsonb_typeof(package_document->'operation') IS DISTINCT FROM 'string' OR
     package_document->>'operation' IS DISTINCT FROM 'ACTIVATE_EXTERNAL_RECEIPT' OR
	 package_document->>'anchor_trust_store_sha256' !~ '^[0-9a-f]{64}$' OR
	 package_document->>'anchor_trust_store_sha256'=repeat('0',64) OR
	 package_document->>'anchor_trust_store_sha256' IS DISTINCT FROM authority.anchor_trust_store_sha256 OR
	 package_document->>'handoff_trust_store_sha256' !~ '^[0-9a-f]{64}$' OR
	 package_document->>'handoff_trust_store_sha256'=repeat('0',64) OR
	 package_document->>'handoff_trust_store_sha256' IS DISTINCT FROM authority.handoff_trust_store_sha256 OR
     package_document->>'verifier_build_sha256' IS DISTINCT FROM authority.verifier_build_sha256 OR
     package_document->>'importer_build_sha256' IS DISTINCT FROM authority.importer_build_sha256 OR
     package_document->>'database_target_sha256' IS DISTINCT FROM authority.database_target_sha256 OR
     (projection->>'verification_policy_version')::bigint <> authority.verification_policy_version OR
     projection->>'database_target_sha256'<>authority.database_target_sha256 OR
     projection->>'importer_build_sha256'<>authority.importer_build_sha256 OR
     projection->>'verifier_build_sha256'<>authority.verifier_build_sha256 OR
     projection->>'import_id' <> p_import_id OR projection->>'package_sha256' <> package_digest OR
     projection->>'import_nonce_sha256'<>package_nonce_digest OR
     projection->>'witness_set_id' !~ '^[a-z0-9][a-z0-9._:-]{2,127}$' OR
     projection->>'import_nonce_sha256' !~ '^[0-9a-f]{64}$' OR
     projection->>'checkpoint_sha256' !~ '^[0-9a-f]{64}$' OR
     projection->>'checkpoint_sha256' IS DISTINCT FROM projection->>'anchor_checkpoint_sha256' OR
     projection->>'import_nonce_sha256'=repeat('0',64) OR
     projection->>'package_sha256'=repeat('0',64) OR
     projection->>'database_target_sha256'=repeat('0',64) OR
     projection->>'importer_build_sha256'=repeat('0',64) OR
     projection->>'verifier_build_sha256'=repeat('0',64) OR
     projection->>'previous_checkpoint_sha256'=repeat('0',64) OR
     projection->>'checkpoint_sha256'=repeat('0',64) OR
     projection->>'floor_sha256'=repeat('0',64) OR
     projection->>'current_bundle_sha256'=repeat('0',64) OR
     projection->>'previous_checkpoint_sha256' <> checkpoint.checkpoint_sha256 OR
	 projection->>'checkpoint_sha256'=checkpoint.checkpoint_sha256 OR
	 EXISTS (SELECT 1 FROM finality_protected_import_candidate.import_journal AS prior
		WHERE prior.checkpoint_sha256=projection->>'checkpoint_sha256' OR
		      prior.previous_checkpoint_sha256=projection->>'checkpoint_sha256') OR
	 projection->>'previous_floor_state_v5_sha256' IS DISTINCT FROM checkpoint.floor_state_v5_sha256 OR
	 projection->>'floor_state_v5_sha256'=checkpoint.floor_state_v5_sha256 OR
	 EXISTS (SELECT 1 FROM finality_protected_import_candidate.import_artifacts AS prior_state
		WHERE prior_state.artifact_name IN ('PREVIOUS_FLOOR_STATE_V5','FLOOR_STATE_V5') AND
		      prior_state.artifact_sha256=projection->>'floor_state_v5_sha256') OR
     (projection->>'previous_epoch')::bigint <> checkpoint.epoch OR
     (projection->>'epoch')::bigint <> checkpoint.epoch + 1 OR
     projection->>'witness_set_id' <> checkpoint.witness_set_id OR
     projection->>'floor_sha256' !~ '^[0-9a-f]{64}$' OR
     (projection->>'minimum_bundle_sequence')::bigint < checkpoint.minimum_bundle_sequence OR
     projection->>'current_bundle_sha256' !~ '^[0-9a-f]{64}$' OR
     (projection->>'rotation_sequence')::bigint < checkpoint.rotation_sequence OR
     projection->>'current_rotation_sha256' !~ '^[0-9a-f]{64}$' OR
     (projection->>'revocation_sequence')::bigint < checkpoint.revocation_sequence OR
     projection->>'current_revocation_sha256' !~ '^[0-9a-f]{64}$' OR
     ((projection->>'minimum_bundle_sequence')::bigint=checkpoint.minimum_bundle_sequence) <>
       (projection->>'current_bundle_sha256'=checkpoint.current_bundle_sha256) OR
     ((projection->>'rotation_sequence')::bigint=checkpoint.rotation_sequence) <>
       (projection->>'current_rotation_sha256'=checkpoint.current_rotation_sha256) OR
     ((projection->>'revocation_sequence')::bigint=checkpoint.revocation_sequence) <>
       (projection->>'current_revocation_sha256'=checkpoint.current_revocation_sha256) OR
     jsonb_typeof(next_revoked_targets)<>'array' OR jsonb_array_length(next_revoked_targets)>1024 OR
     NOT (next_revoked_targets @> checkpoint.revoked_targets) OR
     (next_revoked_targets<>checkpoint.revoked_targets AND
       (projection->>'revocation_sequence')::bigint<=checkpoint.revocation_sequence) OR
     next_revoked_targets @> jsonb_build_array(jsonb_build_object(
       'kind','VERIFIER_BUILD','value',projection->>'verifier_build_sha256')) OR
     next_revoked_targets @> jsonb_build_array(jsonb_build_object(
       'kind','VERIFIER_BUILD','value',projection->>'importer_build_sha256')) OR
     next_revoked_targets @> jsonb_build_array(jsonb_build_object(
       'kind','TRUST_BUNDLE','value',projection->>'current_bundle_sha256')) OR
     package_created_at>package_not_before OR package_expires_at<=package_not_before OR
     package_created_at<validation_now-interval '15 minutes' OR
     package_created_at>validation_now+interval '2 minutes' OR
     package_not_before>validation_now OR
     package_expires_at<=validation_now+interval '30 seconds' OR
     valid_until_value>package_expires_at OR
     valid_until_value<=validation_now+interval '30 seconds' THEN
    RAISE EXCEPTION 'projection binding invalid' USING ERRCODE = '23514';
  END IF;
  FOR target IN SELECT value FROM jsonb_array_elements(next_revoked_targets) LOOP
    IF jsonb_typeof(target) IS DISTINCT FROM 'object' OR
       (SELECT count(*) FROM jsonb_object_keys(target))<>2 OR
       target->>'kind' IS NULL OR target->>'value' IS NULL OR
       (target->>'kind') NOT IN ('ROOT_KEY','ROOT','TRUST_BUNDLE','VERIFIER_BUILD','OBSERVER_MANIFEST') OR
       ((target->>'kind')='ROOT_KEY' AND (target->>'value') !~ '^[a-z0-9][a-z0-9._:-]{2,127}$') OR
       ((target->>'kind')<>'ROOT_KEY' AND (target->>'value') !~ '^[0-9a-f]{64}$') THEN
      RAISE EXCEPTION 'revoked target invalid' USING ERRCODE='23514';
    END IF;
    target_key := (target->>'kind') || chr(31) || (target->>'value');
    IF previous_target_key<>'' AND
       previous_target_key COLLATE "C">=target_key COLLATE "C" THEN
      RAISE EXCEPTION 'revoked targets noncanonical' USING ERRCODE='23514';
    END IF;
    previous_target_key:=target_key;
  END LOOP;

  committed := clock_timestamp();
  INSERT INTO finality_protected_import_candidate.import_journal
    (import_id, import_nonce_sha256, package_sha256, projection_sha256,
     previous_checkpoint_sha256, checkpoint_sha256, previous_epoch, epoch,
     canonical_package, canonical_projection, committed_at)
  VALUES
    (p_import_id, projection->>'import_nonce_sha256', package_digest, projection->>'projection_sha256',
     checkpoint.checkpoint_sha256, projection->>'checkpoint_sha256', checkpoint.epoch,
     (projection->>'epoch')::bigint, p_canonical_package, p_canonical_projection, committed);

  INSERT INTO finality_protected_import_candidate.import_artifacts
    (import_id,artifact_name,artifact_sha256,semantic_sha256,artifact_bytes,created_at)
  VALUES
    (p_import_id,'CANONICAL_PACKAGE',raw_package_digest,package_digest,p_canonical_package,committed),
    (p_import_id,'DATABASE_PROJECTION',encode(public.digest(p_canonical_projection,'sha256'),'hex'),
      projection->>'projection_sha256',p_canonical_projection,committed);
  FOR artifact_index IN 1..array_length(artifact_fields,1) LOOP
    artifact_field := artifact_fields[artifact_index];
    projection_field := projection_fields[artifact_index];
    encoded_artifact := package_document->>artifact_field;
    IF encoded_artifact IS NULL OR encoded_artifact = '' OR encoded_artifact ~ '[=[:space:]]' THEN
      RAISE EXCEPTION 'artifact encoding invalid' USING ERRCODE = '23514';
    END IF;
    padded_artifact := translate(encoded_artifact,'-_','+/') || repeat('=',(4-length(encoded_artifact)%4)%4);
    BEGIN
      artifact_bytes := decode(padded_artifact,'base64');
    EXCEPTION WHEN others THEN
      RAISE EXCEPTION 'artifact encoding invalid' USING ERRCODE = '23514';
    END;
    IF translate(replace(rtrim(encode(artifact_bytes,'base64'),'='),E'\n',''),'+/','-_') <> encoded_artifact THEN
      RAISE EXCEPTION 'artifact encoding noncanonical' USING ERRCODE = '23514';
    END IF;
    IF length(artifact_bytes)>1048576 THEN
      RAISE EXCEPTION 'artifact exceeds canonical size limit' USING ERRCODE='23514';
    END IF;
    artifact_digest := encode(public.digest(artifact_bytes,'sha256'),'hex');
    IF package_document->>(artifact_field || '_sha256') <> artifact_digest OR
       (projection_field <> '' AND projection->>projection_field <> artifact_digest) THEN
      RAISE EXCEPTION 'artifact digest binding invalid' USING ERRCODE = '23514';
    END IF;
    INSERT INTO finality_protected_import_candidate.import_artifacts
      (import_id,artifact_name,artifact_sha256,semantic_sha256,artifact_bytes,created_at)
    VALUES (p_import_id,upper(artifact_field),artifact_digest,NULL,artifact_bytes,committed);
  END LOOP;

  PERFORM finality_protected_import_candidate.contain_new_revocations_v1(
    p_import_id,checkpoint.revoked_targets,next_revoked_targets);
  -- Artifact verification and revocation containment can block on external
  -- state. Re-evaluate the authoritative time margin immediately before any
  -- checkpoint/receipt promotion; an input that aged out during this function
  -- must roll the whole transaction back.
  validation_now:=clock_timestamp();
  IF package_expires_at<=validation_now+interval '30 seconds' OR
     valid_until_value<=validation_now+interval '30 seconds' THEN
    RAISE EXCEPTION 'protected import validity elapsed before promotion'
      USING ERRCODE='23514';
  END IF;
  UPDATE finality_protected_import_candidate.import_checkpoint
     SET epoch = (projection->>'epoch')::bigint,
         checkpoint_sha256 = projection->>'checkpoint_sha256',
         floor_sha256=projection->>'floor_sha256',
		 floor_state_v5_sha256=projection->>'floor_state_v5_sha256',
         minimum_bundle_sequence=(projection->>'minimum_bundle_sequence')::bigint,
         current_bundle_sha256=projection->>'current_bundle_sha256',
         rotation_sequence=(projection->>'rotation_sequence')::bigint,
         current_rotation_sha256=projection->>'current_rotation_sha256',
         revocation_sequence=(projection->>'revocation_sequence')::bigint,
         current_revocation_sha256=projection->>'current_revocation_sha256',
         revoked_targets=next_revoked_targets,
         generation = generation + 1, updated_at = committed
   WHERE singleton;
  PERFORM finality_protected_import_candidate.advance_shared_trust_fence_v1(p_import_id,fence_generation,committed);

  external_id := md5(package_digest)::uuid;
  INSERT INTO finality_protected_import_candidate.external_receipt_projection
    (external_receipt_id,import_id,package_sha256,independence_bundle_sha256,
     stage1_receipt_sha256,egress_network_receipt_sha256,anchor_checkpoint_sha256,
     verification_policy_version,status,valid_until,created_at)
  VALUES
    (external_id,p_import_id,package_digest,projection->>'independence_bundle_sha256',
     projection->>'stage1_receipt_sha256',projection->>'egress_network_receipt_sha256',
     projection->>'anchor_checkpoint_sha256',(projection->>'verification_policy_version')::bigint,
     'PREVERIFIED',valid_until_value,committed);

  result_digest := finality_protected_import_candidate.result_digest_v1(
    p_import_id,package_digest,checkpoint.checkpoint_sha256,
    projection->>'checkpoint_sha256',committed);
  INSERT INTO finality_protected_import_candidate.import_results
    (import_id,disposition,package_sha256,previous_checkpoint_sha256,checkpoint_sha256,
     committed_at,result_sha256,external_receipt_id) VALUES
    (p_import_id, 'COMMITTED', package_digest, checkpoint.checkpoint_sha256,
     projection->>'checkpoint_sha256', committed, result_digest, external_id);
  RETURN ROW('COMMITTED', true, package_digest, checkpoint.checkpoint_sha256,
    projection->>'checkpoint_sha256', committed, result_digest, external_id)::finality_protected_import_candidate.import_result_v1;
EXCEPTION
  WHEN unique_violation THEN
    RAISE EXCEPTION 'package, nonce, projection or result replay' USING ERRCODE = '23505';
END
$body$;

CREATE FUNCTION finality_protected_import_candidate.read_import_result_v1(
  p_import_id text,
  p_package_sha256 text
) RETURNS finality_protected_import_candidate.import_result_v1
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, finality_protected_import_candidate, pg_temp
AS $readback$
BEGIN
  IF p_import_id IS NULL OR p_import_id = '' OR p_package_sha256 IS NULL OR
     p_package_sha256 !~ '^[0-9a-f]{64}$' THEN
    RAISE EXCEPTION 'invalid readback input' USING ERRCODE = '22023';
  END IF;
  RETURN finality_protected_import_candidate.assert_committed_import_consistent_v1(
    p_import_id,p_package_sha256);
END
$readback$;

CREATE FUNCTION finality_protected_import_candidate.restore_anchor_preflight_v1(
  p_witness_set_id text,p_epoch bigint,p_checkpoint_sha256 text
) RETURNS text
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path=pg_catalog,finality_protected_import_candidate,pg_temp
AS $restore$
DECLARE checkpoint finality_protected_import_candidate.import_checkpoint%ROWTYPE;
BEGIN
  IF p_witness_set_id IS NULL OR p_witness_set_id='' OR p_epoch IS NULL OR p_epoch<0 OR
     p_checkpoint_sha256 IS NULL OR p_checkpoint_sha256 !~ '^[0-9a-f]{64}$' THEN
    RAISE EXCEPTION 'invalid independently held anchor checkpoint' USING ERRCODE='22023';
  END IF;
  SELECT * INTO STRICT checkpoint
    FROM finality_protected_import_candidate.import_checkpoint WHERE singleton FOR SHARE;
  IF checkpoint.witness_set_id IS DISTINCT FROM p_witness_set_id THEN
    RAISE EXCEPTION 'anchor witness set mismatch' USING ERRCODE='23514';
  END IF;
  IF checkpoint.epoch<p_epoch THEN
    RAISE EXCEPTION 'database checkpoint is behind independent anchor' USING ERRCODE='55000';
  ELSIF checkpoint.epoch>p_epoch THEN
    RAISE EXCEPTION 'independent anchor is behind database checkpoint' USING ERRCODE='55000';
  ELSIF checkpoint.checkpoint_sha256 IS DISTINCT FROM p_checkpoint_sha256 THEN
    RAISE EXCEPTION 'same-epoch checkpoint fork' USING ERRCODE='23514';
  END IF;
  RETURN 'MATCH';
END
$restore$;

REVOKE ALL ON ALL TABLES IN SCHEMA finality_protected_import_candidate FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA finality_protected_import_candidate FROM PUBLIC;
