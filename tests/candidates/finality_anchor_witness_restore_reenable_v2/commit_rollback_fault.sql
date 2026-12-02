\set ON_ERROR_STOP on

-- Test-only deferred fault for the wire-level disable COMMIT-attempt/rollback
-- branch. Incarnation 5 is reserved by the integration test below.
SET ROLE w2cpay_witness_restore_v2_owner;
CREATE FUNCTION w2cpay_finality_anchor_witness_restore_v2._disable_commit_rollback_fault_v2()
RETURNS trigger LANGUAGE plpgsql
SET search_path=pg_catalog,w2cpay_finality_anchor_witness_restore_v2 AS $fn$
BEGIN
  IF NEW.external_incarnation=5 THEN
    RAISE EXCEPTION USING ERRCODE='P2299',MESSAGE='candidate deferred restore disable COMMIT rollback fault';
  END IF;
  RETURN NEW;
END
$fn$;
REVOKE ALL ON FUNCTION w2cpay_finality_anchor_witness_restore_v2._disable_commit_rollback_fault_v2() FROM PUBLIC;
CREATE CONSTRAINT TRIGGER candidate_disable_commit_rollback_fault
AFTER INSERT OR UPDATE ON w2cpay_finality_anchor_witness_restore_v2.restore_roots
DEFERRABLE INITIALLY DEFERRED
FOR EACH ROW EXECUTE FUNCTION w2cpay_finality_anchor_witness_restore_v2._disable_commit_rollback_fault_v2();
RESET ROLE;
