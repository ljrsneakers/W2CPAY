-- M53 read-only cumulative candidate classifier.  This is an independently
-- testable prerequisite, not activation of the cumulative money command.
BEGIN;
SET ROLE w2cpay_table_owner;

CREATE FUNCTION payments.classify_cumulative_candidate_internal_v1(
    p_blockchain_transaction_id uuid
)
RETURNS TABLE(
    result_classification text,
    result_exact_candidates bigint,
    result_all_candidates bigint
)
LANGUAGE plpgsql
SECURITY DEFINER
STABLE
SET search_path=pg_catalog,payments,chain,wallet,pg_temp
SET timezone='UTC'
SET row_security=on
AS $function$
DECLARE
    t chain.blockchain_transactions%ROWTYPE;
    exact_count bigint;
    all_count bigint;
BEGIN
    IF p_blockchain_transaction_id IS NULL THEN
        RAISE EXCEPTION USING ERRCODE='22023', MESSAGE='transaction id required';
    END IF;

    SELECT * INTO t
    FROM chain.blockchain_transactions
    WHERE id=p_blockchain_transaction_id;

    IF NOT FOUND
       OR t.network<>'TRON'
       OR t.transaction_status<>'SUCCESS'
       OR t.confirmation_status<>'CONFIRMED'
       OR t.finality_status<>'SATISFIED'
       OR t.match_status<>'UNMATCHED'
       OR t.discovery_contract_version<>2
       OR t.token_contract<>'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t'
       OR NOT EXISTS (
          SELECT 1 FROM chain.chain_assets a
          WHERE a.id=t.chain_asset_id AND a.network='TRON'
            AND a.chain_id='mainnet' AND a.asset_code='USDT'
            AND a.token_standard='TRC20' AND a.decimals=6
            AND a.contract_address=t.token_contract
            AND a.contract_address_canonical=decode(
              '41a614f803b6fd780986a42c78ec9c7f77e6ded13c','hex')
            AND a.finality_policy='SOLIDIFIED' AND a.status='ACTIVE'
       ) THEN
        RETURN QUERY SELECT 'INELIGIBLE'::text,0::bigint,0::bigint;
        RETURN;
    END IF;

    -- This relation is intentionally only a candidate-set classifier.  The
    -- future mutating command must repeat the complete V28/V29 evidence checks
    -- after locks; candidate classification can never authorize allocation.
    WITH candidates AS (
      SELECT i.id,i.expected_amount_atomic
      FROM payments.invoices i
      JOIN payments.payment_intents pi
        ON pi.id=i.payment_intent_id AND pi.current_invoice_id=i.id
      JOIN payments.invoice_amount_reservations r
        ON r.invoice_id=i.id AND r.wallet_id=i.wallet_id
       AND r.chain_asset_id=i.chain_asset_id
       AND r.expected_amount_atomic=i.expected_amount_atomic
       AND r.released_at IS NULL
      JOIN wallet.wallets w
        ON w.id=i.wallet_id AND w.chain_asset_id=i.chain_asset_id
       AND w.address_canonical=i.payment_address_canonical
      WHERE i.chain_asset_id=t.chain_asset_id
        AND i.payment_address_canonical=t.to_address_canonical
        AND i.status IN('PENDING','PARTIAL','CONFIRMING')
        AND t.block_timestamp>=i.created_at
        AND t.block_timestamp<=i.expires_at
        AND w.status IN('ACTIVE','PAUSED')
        AND w.ownership_status IN('VERIFIED','EXEMPTED')
        AND w.compliance_status='CLEAR'
        AND w.compliance_valid_until>statement_timestamp()
    )
    SELECT count(*) FILTER(WHERE expected_amount_atomic=t.amount_atomic),count(*)
      INTO exact_count,all_count FROM candidates;

    RETURN QUERY SELECT
      CASE
        WHEN exact_count=1 THEN 'EXACT_UNIQUE'
        WHEN exact_count>1 THEN 'AMBIGUOUS_EXACT'
        WHEN all_count=1 THEN 'PARTIAL_UNIQUE'
        WHEN all_count>1 THEN 'AMBIGUOUS_PARTIAL'
        ELSE 'NO_CANDIDATE'
      END,
      exact_count,
      all_count;
END
$function$;

REVOKE ALL ON FUNCTION
  payments.classify_cumulative_candidate_internal_v1(uuid) FROM PUBLIC;

COMMENT ON FUNCTION payments.classify_cumulative_candidate_internal_v1(uuid)
IS 'Read-only M53 exact-first candidate classifier; never authorizes allocation';

ALTER TABLE infra.restore_manifest_v2_runs
  DROP CONSTRAINT restore_manifest_v2_runs_schema_version_check;
ALTER TABLE infra.restore_manifest_v2_runs
  ADD CONSTRAINT restore_manifest_v2_runs_schema_version_check
  CHECK(schema_version IN(47,48,49,50,51,52,53));

DO $rewrite_marker$
DECLARE d text;
BEGIN
 SELECT pg_get_functiondef(
  'infra.mark_restore_candidate_v2(uuid,text,character varying,timestamp with time zone,timestamp with time zone,bigint,bigint,integer,text,bytea,bytea)'::regprocedure
 ) INTO d;
 IF d NOT LIKE '%result_version = 52%'
    OR d NOT LIKE '%schema 52 required%'
    OR d NOT LIKE '%p_max_rto, 52, p_chunk_size%' THEN
   RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='restore marker schema-52 contract drift';
 END IF;
 d:=replace(d,'result_version = 52','result_version = 53');
 d:=replace(d,'schema 52 required','schema 53 required');
 d:=replace(d,'p_max_rto, 52, p_chunk_size','p_max_rto, 53, p_chunk_size');
 EXECUTE d;
END
$rewrite_marker$;

-- Domain count remains 33: M53 adds no durable relation or money fact.
-- The M52 mutating entry point remains ungranted and raises 55000.
RESET ROLE;
COMMIT;
