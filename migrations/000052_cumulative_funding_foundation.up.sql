-- M52 cumulative-funding evidence foundation.
--
-- This migration is intentionally capability-disabled.  It introduces the
-- disjoint V2 allocation contract and restore coverage, but grants no runtime
-- function capable of creating a V2 allocation.  The executable command may
-- be added only with the complete V28/V29 validator and containment fixture.
BEGIN;

SET ROLE w2cpay_table_owner;

ALTER TABLE payments.payment_allocations
    ADD COLUMN allocation_sequence bigint,
    ADD COLUMN eligibility_class varchar(20),
    ADD COLUMN idempotency_key_sha256 bytea,
    ADD COLUMN cumulative_evidence_sha256 bytea;

ALTER TABLE payments.payment_allocations
    DROP CONSTRAINT ck_payment_allocation_v28_evidence,
    ADD CONSTRAINT ck_payment_allocation_v28_v2_evidence CHECK (
        (
            match_contract_version IS NULL
            AND reservation_id IS NULL
            AND discovery_batch_id IS NULL
            AND wallet_compliance_check_id IS NULL
            AND match_evidence_sha256 IS NULL
            AND confirmed_at IS NULL
            AND allocation_sequence IS NULL
            AND eligibility_class IS NULL
            AND idempotency_key_sha256 IS NULL
            AND cumulative_evidence_sha256 IS NULL
        )
        OR (
            match_contract_version = 1
            AND reservation_id IS NOT NULL
            AND discovery_batch_id IS NOT NULL
            AND wallet_compliance_check_id IS NOT NULL
            AND match_evidence_sha256 IS NOT NULL
            AND octet_length(match_evidence_sha256) = 32
            AND status = 'CONFIRMED'
            AND finality_decision_id IS NOT NULL
            AND confirmed_at IS NOT NULL
            AND confirmed_at >= created_at
            AND allocation_sequence IS NULL
            AND eligibility_class IS NULL
            AND idempotency_key_sha256 IS NULL
            AND cumulative_evidence_sha256 IS NULL
        )
        OR (
            match_contract_version = 2
            AND match_method = 'CUMULATIVE_ATOMIC'
            AND reservation_id IS NOT NULL
            AND discovery_batch_id IS NOT NULL
            AND wallet_compliance_check_id IS NOT NULL
            AND match_evidence_sha256 IS NULL
            AND status = 'CONFIRMED'
            AND finality_decision_id IS NOT NULL
            AND confirmed_at IS NOT NULL
            AND confirmed_at >= created_at
            AND allocation_sequence >= 1
            AND eligibility_class IN (
                'IN_WINDOW', 'LATE', 'POST_PAID', 'POST_CANCELLED'
            )
            AND octet_length(idempotency_key_sha256) = 32
            AND octet_length(cumulative_evidence_sha256) = 32
        )
    );

ALTER TABLE payments.payment_allocations
    DROP CONSTRAINT ck_payment_allocations_match_method,
    ADD CONSTRAINT ck_payment_allocations_match_method CHECK (
        match_method IN (
            'EXACT_AMOUNT', 'EXCLUSIVE_ADDRESS', 'MANUAL_VERIFIED',
            'CUMULATIVE_ATOMIC'
        )
    );

CREATE UNIQUE INDEX uq_payment_allocation_v2_sequence
    ON payments.payment_allocations(invoice_id, allocation_sequence)
    WHERE match_contract_version = 2;

CREATE UNIQUE INDEX uq_payment_allocation_v2_idempotency
    ON payments.payment_allocations(invoice_id, idempotency_key_sha256)
    WHERE match_contract_version = 2;

COMMENT ON COLUMN payments.payment_allocations.allocation_sequence IS
    'M52 per-invoice immutable sequence; NULL for legacy/V28 facts';
COMMENT ON COLUMN payments.payment_allocations.eligibility_class IS
    'M52 immutable block-time classification; late/post-paid facts require containment';
COMMENT ON COLUMN payments.payment_allocations.cumulative_evidence_sha256 IS
    'M52 canonical digest binding full V28/V29 eligibility and aggregate predecessor';

CREATE VIEW payments.cumulative_payment_allocation_evidence_v2
WITH (security_barrier=true) AS
SELECT
    id,
    invoice_id,
    blockchain_transaction_id,
    allocated_amount_atomic,
    reservation_id,
    discovery_batch_id,
    finality_decision_id,
    wallet_compliance_check_id,
    confirmed_at,
    allocation_sequence,
    eligibility_class,
    idempotency_key_sha256,
    cumulative_evidence_sha256,
    created_at
FROM payments.payment_allocations
WHERE match_contract_version = 2;

REVOKE ALL ON payments.cumulative_payment_allocation_evidence_v2 FROM PUBLIC;
GRANT SELECT ON payments.cumulative_payment_allocation_evidence_v2 TO w2cpay_backup;

-- The immutable domain catalog must version every new durable evidence field.
DROP TRIGGER restore_manifest_v2_domains_immutable
    ON infra.restore_manifest_v2_domains;
DROP TRIGGER restore_manifest_v2_domains_no_truncate
    ON infra.restore_manifest_v2_domains;

INSERT INTO infra.restore_manifest_v2_domains
    (ordinal, domain_name, relation_name, included_from_schema_version)
VALUES
    (33, 'cumulative_payment_allocation_evidence_v2',
     'payments.cumulative_payment_allocation_evidence_v2', 52);

CREATE TRIGGER restore_manifest_v2_domains_immutable
BEFORE UPDATE OR DELETE ON infra.restore_manifest_v2_domains
FOR EACH ROW EXECUTE FUNCTION infra.reject_restore_manifest_v2_mutation();
CREATE TRIGGER restore_manifest_v2_domains_no_truncate
BEFORE TRUNCATE ON infra.restore_manifest_v2_domains
EXECUTE FUNCTION infra.reject_restore_manifest_v2_mutation();

ALTER TABLE infra.restore_manifest_v2_runs
    DROP CONSTRAINT restore_manifest_v2_runs_schema_version_check;
ALTER TABLE infra.restore_manifest_v2_runs
    ADD CONSTRAINT restore_manifest_v2_runs_schema_version_check
    CHECK (schema_version IN (47, 48, 49, 50, 51, 52));

ALTER TABLE infra.restore_manifest_v2_roots
    DROP CONSTRAINT restore_manifest_v2_roots_domain_count_check;
ALTER TABLE infra.restore_manifest_v2_roots
    ADD CONSTRAINT restore_manifest_v2_roots_domain_count_check
    CHECK (domain_count IN (24, 29, 32, 33));

-- Replace only the schema-version constants in the already-audited marker.
DO $rewrite_marker$
DECLARE d text;
BEGIN
    SELECT pg_get_functiondef(
        'infra.mark_restore_candidate_v2(uuid,text,character varying,timestamp with time zone,timestamp with time zone,bigint,bigint,integer,text,bytea,bytea)'::regprocedure
    ) INTO d;
    IF d NOT LIKE '%result_version = 51%' OR d NOT LIKE '%schema 51 required%'
       OR d NOT LIKE '%p_max_rto, 51, p_chunk_size%' THEN
        RAISE EXCEPTION USING ERRCODE='55000',
            MESSAGE='restore marker schema-51 contract drift';
    END IF;
    d := replace(d, 'result_version = 51', 'result_version = 52');
    d := replace(d, 'schema 51 required', 'schema 52 required');
    d := replace(d, 'p_max_rto, 51, p_chunk_size',
                    'p_max_rto, 52, p_chunk_size');
    EXECUTE d;
END
$rewrite_marker$;

-- Explicit fail-closed capability marker.  Runtime must not integrate M52
-- until a later migration replaces this function and grants only EXECUTE.
CREATE FUNCTION payments.process_finalized_tron_cumulative_matches_v2(
    p_limit integer
)
RETURNS TABLE (
    scanned bigint,
    matched bigint,
    partial bigint,
    paid bigint,
    reviewed bigint,
    skipped bigint
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path=pg_catalog,payments,pg_temp
AS $function$
BEGIN
    RAISE EXCEPTION USING ERRCODE='55000',
        MESSAGE='M52 cumulative matcher capability is not activated';
END
$function$;

REVOKE ALL ON FUNCTION
    payments.process_finalized_tron_cumulative_matches_v2(integer)
FROM PUBLIC;

RESET ROLE;
COMMIT;
