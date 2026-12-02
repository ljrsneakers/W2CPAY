\set ON_ERROR_STOP on

BEGIN;

CREATE TABLE finality_protected_import_candidate.activation_fence_advances (
  import_id text PRIMARY KEY REFERENCES finality_protected_import_candidate.import_journal(import_id),
  generation_before bigint NOT NULL,
  generation_after bigint NOT NULL CHECK (generation_after=generation_before+1),
  committed_at timestamptz NOT NULL
);

CREATE FUNCTION finality_protected_import_candidate.advance_activation_fence_trigger_v1()
RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
SET search_path=pg_catalog,finality_activation_fence_candidate,pg_temp
AS $trigger$
BEGIN
  UPDATE finality_activation_fence_candidate.trust_fence
     SET generation=NEW.generation_after,updated_at=NEW.committed_at
   WHERE singleton AND generation=NEW.generation_before;
  IF NOT FOUND THEN RAISE EXCEPTION 'activation trust fence changed' USING ERRCODE='40001'; END IF;
  RETURN NEW;
END
$trigger$;
CREATE TRIGGER advance_activation_fence
AFTER INSERT ON finality_protected_import_candidate.activation_fence_advances
FOR EACH ROW EXECUTE FUNCTION finality_protected_import_candidate.advance_activation_fence_trigger_v1();

CREATE OR REPLACE FUNCTION finality_protected_import_candidate.lock_shared_trust_fence_v1()
RETURNS bigint LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path=pg_catalog,finality_activation_fence_candidate,pg_temp
AS $lock$
DECLARE value bigint;
BEGIN
  SELECT generation INTO value FROM finality_activation_fence_candidate.trust_fence WHERE singleton FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'activation trust fence absent' USING ERRCODE='55000'; END IF;
  RETURN value;
END
$lock$;

CREATE OR REPLACE FUNCTION finality_protected_import_candidate.advance_shared_trust_fence_v1(p_import_id text,p_expected bigint,p_committed timestamptz)
RETURNS bigint LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path=pg_catalog,finality_protected_import_candidate,finality_activation_fence_candidate,pg_temp
AS $advance$
DECLARE value bigint; fence_updated timestamptz; advance_at timestamptz;
BEGIN
  SELECT generation,updated_at INTO value,fence_updated FROM finality_activation_fence_candidate.trust_fence WHERE singleton;
  IF value<p_expected THEN RAISE EXCEPTION 'activation trust fence regressed' USING ERRCODE='40001'; END IF;
  advance_at:=greatest(p_committed,fence_updated+interval '1 microsecond');
  INSERT INTO finality_protected_import_candidate.activation_fence_advances
    (import_id,generation_before,generation_after,committed_at)
  SELECT import_id,value,value+1,advance_at
    FROM finality_protected_import_candidate.import_journal
   WHERE import_id=p_import_id;
  IF NOT FOUND THEN RAISE EXCEPTION 'import journal missing for fence advance' USING ERRCODE='55000'; END IF;
  SELECT generation INTO value FROM finality_activation_fence_candidate.trust_fence WHERE singleton;
  IF value< p_expected+1 THEN RAISE EXCEPTION 'activation fence advance mismatch' USING ERRCODE='40001'; END IF;
  RETURN value;
END
$advance$;

CREATE OR REPLACE FUNCTION finality_protected_import_candidate.contain_new_revocations_v1(
  p_import_id text,p_previous jsonb,p_next jsonb)
RETURNS bigint LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path=pg_catalog,finality_activation_fence_candidate,pg_temp
AS $contain$
DECLARE target jsonb; contained bigint:=0; target_id uuid;
BEGIN
  FOR target IN SELECT value FROM jsonb_array_elements(p_next) LOOP
    CONTINUE WHEN p_previous @> jsonb_build_array(target);
    IF target->>'kind'<>'VERIFIER_BUILD' THEN
      RAISE EXCEPTION 'revocation target containment mapping absent: %',target->>'kind' USING ERRCODE='23514';
    END IF;
    FOR target_id IN
      SELECT id FROM finality_activation_fence_candidate.external_receipts
       WHERE verifier_build_sha256=decode(target->>'value','hex') ORDER BY id
    LOOP
      PERFORM * FROM finality_activation_fence_candidate.invalidate_v1(
        'EXTERNAL_RECEIPT',target_id,md5(p_import_id||chr(31)||target::text||chr(31)||target_id::text)::uuid);
      contained:=contained+1;
    END LOOP;
  END LOOP;
  RETURN contained;
END
$contain$;

-- Receipt creation and revocation import share the activation trust fence.
-- If the receipt wins the lock, a following revocation contains it. If the
-- revocation wins, the insert waits and then observes the committed cumulative
-- revocation set before it can create a new activation receipt.
CREATE FUNCTION finality_protected_import_candidate.guard_activation_receipt_revocation_v1()
RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path=pg_catalog,finality_activation_fence_candidate,finality_protected_import_candidate,pg_temp
SET lock_timeout='5s'
SET statement_timeout='10s'
AS $guard$
DECLARE
  fence_generation bigint;
  revoked_targets jsonb;
BEGIN
  IF current_setting('transaction_isolation') IS DISTINCT FROM 'read committed' THEN
    RAISE EXCEPTION 'activation receipt creation requires READ COMMITTED'
      USING ERRCODE='55000';
  END IF;
  SELECT generation INTO STRICT fence_generation
    FROM finality_activation_fence_candidate.trust_fence
   WHERE singleton FOR SHARE;
  SELECT checkpoint.revoked_targets INTO STRICT revoked_targets
    FROM finality_protected_import_candidate.import_checkpoint AS checkpoint
   WHERE checkpoint.singleton;
  IF revoked_targets @> jsonb_build_array(jsonb_build_object(
       'kind','VERIFIER_BUILD','value',encode(NEW.verifier_build_sha256,'hex'))) THEN
    RAISE EXCEPTION 'activation receipt verifier build is revoked'
      USING ERRCODE='23514';
  END IF;
  RETURN NEW;
EXCEPTION WHEN no_data_found THEN
  RAISE EXCEPTION 'activation receipt trust state absent' USING ERRCODE='55000';
END
$guard$;

CREATE TRIGGER guard_activation_receipt_revocation
BEFORE INSERT ON finality_activation_fence_candidate.external_receipts
FOR EACH ROW EXECUTE FUNCTION finality_protected_import_candidate.guard_activation_receipt_revocation_v1();

-- The adapter becomes callable atomically with its admission guard. Audit rows
-- created before installation while holding the same lock order used at
-- runtime; otherwise an already-revoked receipt could survive deployment.
DO $installation_audit$
DECLARE
  fence_generation bigint;
  revoked_targets jsonb;
BEGIN
  SELECT generation INTO STRICT fence_generation
    FROM finality_activation_fence_candidate.trust_fence
   WHERE singleton FOR SHARE;
  SELECT checkpoint.revoked_targets INTO STRICT revoked_targets
    FROM finality_protected_import_candidate.import_checkpoint AS checkpoint
   WHERE checkpoint.singleton FOR SHARE;
  IF EXISTS (
    SELECT 1
      FROM finality_activation_fence_candidate.external_receipts AS receipt
     WHERE revoked_targets @> jsonb_build_array(jsonb_build_object(
       'kind','VERIFIER_BUILD','value',encode(receipt.verifier_build_sha256,'hex')))) THEN
    RAISE EXCEPTION 'activation adapter installation found a revoked receipt'
      USING ERRCODE='55000';
  END IF;
END
$installation_audit$;

CREATE TRIGGER activation_fence_advances_immutable
BEFORE UPDATE OR DELETE ON finality_protected_import_candidate.activation_fence_advances
FOR EACH ROW EXECUTE FUNCTION finality_protected_import_candidate.reject_immutable_mutation_v1();
REVOKE ALL ON TABLE finality_protected_import_candidate.activation_fence_advances FROM PUBLIC;
REVOKE ALL ON FUNCTION finality_protected_import_candidate.advance_activation_fence_trigger_v1() FROM PUBLIC;
REVOKE ALL ON FUNCTION finality_protected_import_candidate.lock_shared_trust_fence_v1() FROM PUBLIC;
REVOKE ALL ON FUNCTION finality_protected_import_candidate.advance_shared_trust_fence_v1(text,bigint,timestamptz) FROM PUBLIC;
REVOKE ALL ON FUNCTION finality_protected_import_candidate.contain_new_revocations_v1(text,jsonb,jsonb) FROM PUBLIC;
REVOKE ALL ON FUNCTION finality_protected_import_candidate.guard_activation_receipt_revocation_v1() FROM PUBLIC;

GRANT USAGE ON SCHEMA finality_activation_fence_candidate
  TO w2cpay_protected_import_owner_candidate;
GRANT SELECT ON TABLE finality_activation_fence_candidate.external_receipts
  TO w2cpay_protected_import_owner_candidate;
GRANT SELECT,UPDATE ON TABLE finality_activation_fence_candidate.trust_fence
  TO w2cpay_protected_import_owner_candidate;
GRANT EXECUTE ON FUNCTION finality_activation_fence_candidate.invalidate_v1(text,uuid,uuid)
  TO w2cpay_protected_import_owner_candidate;

ALTER TABLE finality_protected_import_candidate.activation_fence_advances
  OWNER TO w2cpay_protected_import_owner_candidate;
ALTER FUNCTION finality_protected_import_candidate.advance_activation_fence_trigger_v1()
  OWNER TO w2cpay_protected_import_owner_candidate;
ALTER FUNCTION finality_protected_import_candidate.guard_activation_receipt_revocation_v1()
  OWNER TO w2cpay_protected_import_owner_candidate;

DO $owner_audit$
DECLARE
  owner_oid oid:='w2cpay_protected_import_owner_candidate'::regrole;
  import_oid oid:='finality_protected_import_candidate.import_external_receipt_v1(text,bytea,bytea)'::regprocedure;
  read_oid oid:='finality_protected_import_candidate.read_import_result_v1(text,text)'::regprocedure;
BEGIN
  IF EXISTS (
    SELECT 1
      FROM pg_catalog.pg_proc AS routine
      JOIN pg_catalog.pg_namespace AS namespace ON namespace.oid=routine.pronamespace
     WHERE namespace.nspname='finality_protected_import_candidate'
       AND routine.prosecdef
       AND (routine.proowner IS DISTINCT FROM owner_oid OR NOT EXISTS (
         SELECT 1 FROM unnest(routine.proconfig) AS setting(value)
          WHERE setting.value LIKE 'search_path=%pg_temp' AND
                setting.value NOT LIKE '%public%' AND
                setting.value NOT LIKE '%$user%'))) THEN
    RAISE EXCEPTION 'protected adapter SECURITY DEFINER owner/config unsafe'
      USING ERRCODE='55000';
  END IF;
  IF EXISTS (
    SELECT 1
      FROM pg_catalog.pg_proc AS routine
      JOIN pg_catalog.pg_namespace AS namespace ON namespace.oid=routine.pronamespace
     WHERE namespace.nspname='finality_protected_import_candidate'
       AND (has_function_privilege('public',routine.oid,'EXECUTE') OR
            has_function_privilege('w2cpay_importer_candidate',routine.oid,'EXECUTE')
              IS DISTINCT FROM (routine.oid IN (import_oid,read_oid)))) THEN
    RAISE EXCEPTION 'protected adapter routine ACL set unsafe' USING ERRCODE='55000';
  END IF;
  IF (SELECT relowner FROM pg_catalog.pg_class
       WHERE oid='finality_protected_import_candidate.activation_fence_advances'::regclass)
       IS DISTINCT FROM owner_oid THEN
    RAISE EXCEPTION 'protected adapter relation owner unsafe' USING ERRCODE='55000';
  END IF;
END
$owner_audit$;

COMMIT;
