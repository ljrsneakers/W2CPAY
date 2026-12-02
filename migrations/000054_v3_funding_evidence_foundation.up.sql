-- M54 V3 discovery-provenance foundation. No matcher write capability.
BEGIN;
SET ROLE w2cpay_table_owner;

DO $reject_unexpected_pre_m54_v2$
BEGIN
 IF EXISTS(SELECT 1 FROM payments.payment_allocations WHERE match_contract_version=2) THEN
  RAISE EXCEPTION USING ERRCODE='55000',
   MESSAGE='pre-M54 cumulative allocation exists despite disabled mutator';
 END IF;
END $reject_unexpected_pre_m54_v2$;

ALTER TABLE payments.payment_allocations
  ADD COLUMN discovery_evidence_contract_version smallint,
  ADD COLUMN discovery_provenance_transaction_id uuid,
  ADD COLUMN discovery_aggregation_id uuid,
  ADD COLUMN discovery_promotion_id uuid,
  ADD COLUMN activation_attestation_id uuid,
  ADD CONSTRAINT fk_allocation_v3_provenance
    FOREIGN KEY(discovery_provenance_transaction_id)
    REFERENCES chain.chain_discovery_transaction_provenance_v1(blockchain_transaction_id)
    ON DELETE RESTRICT,
  ADD CONSTRAINT fk_allocation_v3_promotion
    FOREIGN KEY(discovery_promotion_id)
    REFERENCES chain.chain_discovery_promotions_v1(id) ON DELETE RESTRICT,
  ADD CONSTRAINT fk_allocation_v3_activation
    FOREIGN KEY(activation_attestation_id)
    REFERENCES chain.chain_production_activation_attestations_v1(id) ON DELETE RESTRICT;

ALTER TABLE chain.chain_discovery_promotions_v1
  ADD CONSTRAINT uq_discovery_promotion_id_aggregation UNIQUE(id,aggregation_id),
  ADD CONSTRAINT uq_discovery_promotion_id_activation UNIQUE(id,activation_attestation_id);

ALTER TABLE chain.chain_discovery_transaction_provenance_v1
  ADD CONSTRAINT uq_discovery_provenance_activation_transaction
    UNIQUE(activation_attestation_id,blockchain_transaction_id);

ALTER TABLE payments.payment_allocations
  ADD CONSTRAINT fk_allocation_v3_provenance_aggregation
    FOREIGN KEY(discovery_aggregation_id,discovery_provenance_transaction_id)
    REFERENCES chain.chain_discovery_transaction_provenance_v1(aggregation_id,blockchain_transaction_id)
    ON DELETE RESTRICT,
  ADD CONSTRAINT fk_allocation_v3_promotion_aggregation
    FOREIGN KEY(discovery_promotion_id,discovery_aggregation_id)
    REFERENCES chain.chain_discovery_promotions_v1(id,aggregation_id) ON DELETE RESTRICT,
  ADD CONSTRAINT fk_allocation_v3_promotion_activation
    FOREIGN KEY(discovery_promotion_id,activation_attestation_id)
    REFERENCES chain.chain_discovery_promotions_v1(id,activation_attestation_id) ON DELETE RESTRICT,
  ADD CONSTRAINT fk_allocation_v3_provenance_activation
    FOREIGN KEY(activation_attestation_id,discovery_provenance_transaction_id)
    REFERENCES chain.chain_discovery_transaction_provenance_v1(activation_attestation_id,blockchain_transaction_id)
    ON DELETE RESTRICT;

ALTER TABLE payments.payment_allocations
  DROP CONSTRAINT ck_payment_allocation_v28_v2_evidence,
  ADD CONSTRAINT ck_payment_allocation_v28_v2_v3_evidence CHECK(
    (
      match_contract_version IS NULL
      AND reservation_id IS NULL AND discovery_batch_id IS NULL
      AND wallet_compliance_check_id IS NULL AND match_evidence_sha256 IS NULL
      AND confirmed_at IS NULL AND allocation_sequence IS NULL
      AND eligibility_class IS NULL AND idempotency_key_sha256 IS NULL
      AND cumulative_evidence_sha256 IS NULL
      AND discovery_evidence_contract_version IS NULL
      AND discovery_provenance_transaction_id IS NULL
      AND discovery_aggregation_id IS NULL AND discovery_promotion_id IS NULL
      AND activation_attestation_id IS NULL
    ) OR (
      match_contract_version=1
      AND reservation_id IS NOT NULL AND discovery_batch_id IS NOT NULL
      AND wallet_compliance_check_id IS NOT NULL
      AND octet_length(match_evidence_sha256)=32
      AND status='CONFIRMED' AND finality_decision_id IS NOT NULL
      AND confirmed_at IS NOT NULL AND confirmed_at>=created_at
      AND allocation_sequence IS NULL AND eligibility_class IS NULL
      AND idempotency_key_sha256 IS NULL AND cumulative_evidence_sha256 IS NULL
      AND discovery_evidence_contract_version IS NULL
      AND discovery_provenance_transaction_id IS NULL
      AND discovery_aggregation_id IS NULL AND discovery_promotion_id IS NULL
      AND activation_attestation_id IS NULL
    ) OR (
      match_contract_version=2 AND match_method='CUMULATIVE_ATOMIC'
      AND reservation_id IS NOT NULL AND wallet_compliance_check_id IS NOT NULL
      AND match_evidence_sha256 IS NULL AND status='CONFIRMED'
      AND finality_decision_id IS NOT NULL
      AND confirmed_at IS NOT NULL AND confirmed_at>=created_at
      AND allocation_sequence>=1
      AND eligibility_class IN('IN_WINDOW','LATE','POST_PAID','POST_CANCELLED')
      AND octet_length(idempotency_key_sha256)=32
      AND octet_length(cumulative_evidence_sha256)=32
      AND (
        (discovery_evidence_contract_version=2
         AND discovery_batch_id IS NOT NULL
         AND discovery_provenance_transaction_id IS NULL
         AND discovery_aggregation_id IS NULL AND discovery_promotion_id IS NULL
         AND activation_attestation_id IS NULL)
        OR
        (discovery_evidence_contract_version=3
         AND discovery_batch_id IS NULL
         AND discovery_provenance_transaction_id=blockchain_transaction_id
         AND discovery_aggregation_id IS NOT NULL
         AND discovery_promotion_id IS NOT NULL AND activation_attestation_id IS NOT NULL)
      )
    )
  );

COMMENT ON COLUMN payments.payment_allocations.discovery_evidence_contract_version
IS '2 binds historical dual-discovery batch; 3 binds safe-promotion provenance and exact activation; mutually exclusive';

-- Schema-54 evidence projections are disjoint: domain 33 is V2 and domain 34
-- below is V3. The earlier base payment_allocations domain intentionally still
-- covers every row as the authoritative relation-level recovery evidence.
CREATE OR REPLACE VIEW payments.cumulative_payment_allocation_evidence_v2
WITH(security_barrier=true) AS
SELECT id,invoice_id,blockchain_transaction_id,allocated_amount_atomic,
 reservation_id,discovery_batch_id,finality_decision_id,wallet_compliance_check_id,
 confirmed_at,allocation_sequence,eligibility_class,idempotency_key_sha256,
 cumulative_evidence_sha256,created_at
FROM payments.payment_allocations
WHERE match_contract_version=2
  AND discovery_evidence_contract_version IS DISTINCT FROM 3;

CREATE VIEW payments.v3_cumulative_allocation_evidence_v1
WITH(security_barrier=true) AS
SELECT a.id,a.invoice_id,a.blockchain_transaction_id,a.allocated_amount_atomic,
 a.reservation_id,a.finality_decision_id,a.wallet_compliance_check_id,a.confirmed_at,
 a.allocation_sequence,a.eligibility_class,a.idempotency_key_sha256,
 a.cumulative_evidence_sha256,a.discovery_provenance_transaction_id,
 a.discovery_aggregation_id,a.discovery_promotion_id,a.activation_attestation_id,a.created_at
FROM payments.payment_allocations a
WHERE a.match_contract_version=2 AND a.discovery_evidence_contract_version=3;
REVOKE ALL ON payments.v3_cumulative_allocation_evidence_v1 FROM PUBLIC;
GRANT SELECT ON payments.v3_cumulative_allocation_evidence_v1 TO w2cpay_backup;

DROP TRIGGER restore_manifest_v2_domains_immutable ON infra.restore_manifest_v2_domains;
DROP TRIGGER restore_manifest_v2_domains_no_truncate ON infra.restore_manifest_v2_domains;
INSERT INTO infra.restore_manifest_v2_domains
 (ordinal,domain_name,relation_name,included_from_schema_version)
VALUES(34,'v3_cumulative_allocation_evidence_v1',
 'payments.v3_cumulative_allocation_evidence_v1',54);
CREATE TRIGGER restore_manifest_v2_domains_immutable BEFORE UPDATE OR DELETE
 ON infra.restore_manifest_v2_domains FOR EACH ROW
 EXECUTE FUNCTION infra.reject_restore_manifest_v2_mutation();
CREATE TRIGGER restore_manifest_v2_domains_no_truncate BEFORE TRUNCATE
 ON infra.restore_manifest_v2_domains EXECUTE FUNCTION infra.reject_restore_manifest_v2_mutation();

ALTER TABLE infra.restore_manifest_v2_runs DROP CONSTRAINT restore_manifest_v2_runs_schema_version_check;
ALTER TABLE infra.restore_manifest_v2_runs ADD CONSTRAINT restore_manifest_v2_runs_schema_version_check
 CHECK(schema_version IN(47,48,49,50,51,52,53,54));
ALTER TABLE infra.restore_manifest_v2_roots DROP CONSTRAINT restore_manifest_v2_roots_domain_count_check;
ALTER TABLE infra.restore_manifest_v2_roots ADD CONSTRAINT restore_manifest_v2_roots_domain_count_check
 CHECK(domain_count IN(24,29,32,33,34));

DO $rewrite_marker$
DECLARE d text;
BEGIN
 SELECT pg_get_functiondef('infra.mark_restore_candidate_v2(uuid,text,character varying,timestamp with time zone,timestamp with time zone,bigint,bigint,integer,text,bytea,bytea)'::regprocedure) INTO d;
 IF d NOT LIKE '%result_version = 53%' OR d NOT LIKE '%schema 53 required%'
  OR d NOT LIKE '%p_max_rto, 53, p_chunk_size%' THEN
  RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='restore marker schema-53 contract drift';END IF;
 d:=replace(d,'result_version = 53','result_version = 54');
 d:=replace(d,'schema 53 required','schema 54 required');
 d:=replace(d,'p_max_rto, 53, p_chunk_size','p_max_rto, 54, p_chunk_size');
 EXECUTE d;
END $rewrite_marker$;

-- M52 mutator intentionally remains ungranted and always raises 55000.
-- These FKs establish identity topology only.  A future activating deferred
-- assertion must still revalidate canonical evidence digest, PROMOTED state,
-- exact non-revoked activation, independent finality and their time/config
-- correlation in one locked transaction; this migration authorizes none.
RESET ROLE;
COMMIT;
