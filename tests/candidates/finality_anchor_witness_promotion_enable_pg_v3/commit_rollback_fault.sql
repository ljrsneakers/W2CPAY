\set ON_ERROR_STOP on

CREATE TABLE w2cpay_finality_anchor_witness_restore_v2.promotion_enable_commit_fault_v3 (
  singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
  enabled boolean NOT NULL
);
INSERT INTO w2cpay_finality_anchor_witness_restore_v2.promotion_enable_commit_fault_v3(singleton,enabled)
VALUES(true,false);
ALTER TABLE w2cpay_finality_anchor_witness_restore_v2.promotion_enable_commit_fault_v3
OWNER TO w2cpay_witness_restore_v2_owner;
REVOKE ALL ON w2cpay_finality_anchor_witness_restore_v2.promotion_enable_commit_fault_v3 FROM PUBLIC;

SET ROLE w2cpay_witness_restore_v2_owner;
CREATE FUNCTION w2cpay_finality_anchor_witness_restore_v2._promotion_enable_commit_fault_v3()
RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
SET search_path=pg_catalog,w2cpay_finality_anchor_witness_restore_v2 AS $fn$
BEGIN
  IF NEW.phase='ENABLED' AND EXISTS(
    SELECT 1 FROM w2cpay_finality_anchor_witness_restore_v2.promotion_enable_commit_fault_v3
    WHERE singleton AND enabled
  ) THEN
    RAISE EXCEPTION USING ERRCODE='P3299',MESSAGE='candidate deferred promotion enable COMMIT rollback fault';
  END IF;
  RETURN NEW;
END
$fn$;
REVOKE ALL ON FUNCTION w2cpay_finality_anchor_witness_restore_v2._promotion_enable_commit_fault_v3() FROM PUBLIC;
CREATE CONSTRAINT TRIGGER candidate_promotion_enable_commit_fault
AFTER UPDATE ON w2cpay_finality_anchor_witness_restore_v2.restore_roots
DEFERRABLE INITIALLY DEFERRED
FOR EACH ROW EXECUTE FUNCTION w2cpay_finality_anchor_witness_restore_v2._promotion_enable_commit_fault_v3();
RESET ROLE;
