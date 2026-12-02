\set ON_ERROR_STOP on

-- Test-only deferred fault for the wire-level COMMIT-attempt/rollback case.
-- This file is installed only in a fresh disposable database by run.ps1.
CREATE TABLE w2cpay_finality_anchor_witness_intent_pg_v2.commit_rollback_faults_v2 (
  intent_id text PRIMARY KEY
);
REVOKE ALL ON w2cpay_finality_anchor_witness_intent_pg_v2.commit_rollback_faults_v2 FROM PUBLIC;

CREATE FUNCTION w2cpay_finality_anchor_witness_intent_pg_v2._commit_rollback_fault_v2()
RETURNS trigger
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, w2cpay_finality_anchor_witness_intent_pg_v2, pg_temp
AS $fn$
BEGIN
  IF EXISTS (
    SELECT 1
    FROM w2cpay_finality_anchor_witness_intent_pg_v2.commit_rollback_faults_v2
    WHERE intent_id = NEW.intent_id
  ) THEN
    RAISE EXCEPTION USING ERRCODE = 'P2999', MESSAGE = 'candidate deferred COMMIT rollback fault';
  END IF;
  RETURN NULL;
END
$fn$;
REVOKE ALL ON FUNCTION w2cpay_finality_anchor_witness_intent_pg_v2._commit_rollback_fault_v2() FROM PUBLIC;

CREATE CONSTRAINT TRIGGER candidate_commit_rollback_fault
AFTER INSERT ON w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents
DEFERRABLE INITIALLY DEFERRED
FOR EACH ROW EXECUTE FUNCTION w2cpay_finality_anchor_witness_intent_pg_v2._commit_rollback_fault_v2();

INSERT INTO w2cpay_finality_anchor_witness_intent_pg_v2.commit_rollback_faults_v2(intent_id)
VALUES ('intent.unknown-rollback');
