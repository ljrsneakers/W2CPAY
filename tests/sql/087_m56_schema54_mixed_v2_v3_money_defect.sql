\set ON_ERROR_STOP on
-- M56-G1 is a rollback-only P0 blocker witness. It proves that Schema54 cannot
-- commit even its V2/V1 exact control after M35 drifted the immutable outbox
-- payload away from M28's deferred assertion; V3 remains independently final
-- but unallocated throughout.
\set sql071_continue 1
\ir 071_m55_authoritative_full_funding_fixture.sql
\unset sql071_continue

DO $isolation_boundary$
BEGIN
 IF current_setting('transaction_isolation') <> 'read committed'
    OR current_setting('transaction_read_only') <> 'off' THEN
  RAISE EXCEPTION 'M56-G1 requires one writable READ COMMITTED transaction';
 END IF;
END
$isolation_boundary$;

CREATE ROLE sql087_watcher LOGIN;
CREATE ROLE sql087_matcher LOGIN;
GRANT w2cpay_watcher TO sql087_watcher;
GRANT w2cpay_matcher TO sql087_matcher;

-- Configuration-only setup. The V2 transaction itself is created exclusively
-- by the production watcher claim/commit boundary below.
SET ROLE w2cpay_table_owner;
-- SQL071's V3/finality endpoints are credential-bound.  V27 deliberately
-- rejects those for discovery, so the same independently activated provider
-- groups receive dedicated credential-free DISCOVERY endpoints.
INSERT INTO chain.chain_providers(
 id,provider_group_id,provider_code,display_name,provider_type,purpose,
 priority,status,config_version
) VALUES
 ('87000000-0000-7000-8000-000000000004',
  '49100000-0000-7000-8000-00000000000a','SQL087_V2_A','SQL087 V2 A',
  'TRON_HTTP_API','DISCOVERY',600,'ACTIVE',1),
 ('87000000-0000-7000-8000-000000000005',
  '49100000-0000-7000-8000-00000000000b','SQL087_V2_B','SQL087 V2 B',
  'TRON_HTTP_API','DISCOVERY',600,'ACTIVE',1);
INSERT INTO chain.chain_provider_endpoints(
 id,provider_id,endpoint_code,host,port,base_path,auth_scheme,priority,
 connect_timeout_ms,request_timeout_ms,max_response_bytes,max_redirects,
 status,config_version
) VALUES
 ('87000000-0000-7000-8000-000000000006',
  '87000000-0000-7000-8000-000000000004','SQL087_V2_A',
  'v2-a.sql087.invalid',443,'/','NONE',100,1000,5000,1048576,0,'ACTIVE',1),
 ('87000000-0000-7000-8000-000000000007',
  '87000000-0000-7000-8000-000000000005','SQL087_V2_B',
  'v2-b.sql087.invalid',443,'/','NONE',100,1000,5000,1048576,0,'ACTIVE',1);
INSERT INTO chain.chain_discovery_cohorts(
 id,chain_asset_id,scanner_name,
 source_a_provider_group_id,source_a_provider_group_config_version,
 source_b_provider_group_id,source_b_provider_group_config_version,
 independence_evidence_sha256,independence_checked_at,
 independence_valid_until,status,config_version
) VALUES(
 '87000000-0000-7000-8000-000000000001',
 '68000000-0000-7000-8000-000000000002','TRON_USDT_DUAL_RECEIPTS_V2',
 '49100000-0000-7000-8000-00000000000a',1,
 '49100000-0000-7000-8000-00000000000b',1,
 decode(repeat('87',32),'hex'),statement_timestamp()-interval '1 minute',
 statement_timestamp()+interval '1 day','ACTIVE',1
);
UPDATE chain.chain_scan_cursors
SET discovery_cohort_id='87000000-0000-7000-8000-000000000001',
    discovery_cohort_config_version=1,
    next_claim_at=clock_timestamp()
WHERE chain_asset_id='68000000-0000-7000-8000-000000000002'
  AND scanner_name='TRON_USDT_DUAL_RECEIPTS_V2';

-- M28 requires the wallet snapshot to identify the exact current compliance
-- row. SQL071 only needed a latest valid row for its V3 topology assertion.
UPDATE wallet.wallets AS wallet_state
SET compliance_status='CLEAR',
    compliance_checked_at=compliance.checked_at,
    compliance_valid_until=compliance.valid_until,
    updated_at=clock_timestamp()
FROM wallet.wallet_compliance_checks AS compliance
WHERE wallet_state.id='68000000-0000-7000-8000-000000000004'
  AND compliance.id='71000000-0000-7000-8000-00000000000b'
  AND compliance.wallet_id=wallet_state.id;

RESET ROLE;

DO $pre_v2_money_baseline$
DECLARE invoice_id_value uuid;
BEGIN
 SELECT invoice_id INTO STRICT invoice_id_value FROM sql071_authority_ids;
 IF NOT EXISTS(SELECT 1 FROM payments.invoices
   WHERE id=invoice_id_value AND status='PENDING' AND funding_outcome='NONE'
     AND received_amount_atomic=0 AND confirmed_amount_atomic=0
     AND received_payment_amount=0 AND confirmed_payment_amount=0)
    OR NOT EXISTS(
       SELECT 1
       FROM sql071_authority_ids ids
       JOIN chain.blockchain_transactions t ON t.id=ids.transaction_id
       WHERE ids.invoice_id=invoice_id_value
         AND t.discovery_contract_version=3
         AND t.transaction_status='SUCCESS'
         AND t.confirmation_status='CONFIRMED'
         AND t.finality_status='SATISFIED'
         AND t.match_status='UNMATCHED')
    OR EXISTS(SELECT 1 FROM payments.payment_allocations
              WHERE invoice_id=invoice_id_value)
    OR EXISTS(SELECT 1 FROM payments.invoice_status_history
              WHERE invoice_id=invoice_id_value
                AND (to_status IN('DETECTED','CONFIRMING','PAID')
                     OR reason_code LIKE 'V28_FINALIZED_EXACT_%'))
    OR EXISTS(SELECT 1 FROM infra.outbox_events
              WHERE aggregate_type='INVOICE' AND aggregate_id=invoice_id_value
                AND event_type IN('payment.detected','payment.confirming','payment.paid'))
    OR EXISTS(SELECT 1 FROM fulfillment.holds WHERE invoice_id=invoice_id_value)
 THEN RAISE EXCEPTION 'pre-V2 money baseline is not residue-free'; END IF;
END
$pre_v2_money_baseline$;

SET SESSION AUTHORIZATION sql087_watcher;
SELECT * FROM chain.claim_tron_discovery_window_v2(
 'TRON_USDT_DUAL_RECEIPTS_V2','87000000-0000-7000-8000-000000000010',120,1
) \gset v2_claim_
RESET SESSION AUTHORIZATION;

\set v2_txid 7777777777777777777777777777777777777777777777777777777777777777
\set v2_block_hash 0000000005d75c80bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
\set v2_parent_hash 0000000005d75c7faaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
CREATE TEMP TABLE sql087_v2_wire AS
SELECT
 jsonb_build_array(jsonb_build_object(
  'block_number',:'v2_claim_result_scan_from_block',
  'block_hash',:'v2_block_hash','parent_block_hash',:'v2_parent_hash',
  'block_timestamp',:'authoritative_block_timestamp',
  'transaction_count','1','receipt_count','1','page_count','1','complete',true,
  'raw_response_digest_sha256',repeat('a7',32)
 )) AS manifest_a,
 jsonb_build_array(jsonb_build_object(
  'txid',:'v2_txid','event_index','0',
  'block_number',:'v2_claim_result_scan_from_block',
  'block_hash',:'v2_block_hash',
  'block_timestamp',:'authoritative_block_timestamp','receipt_success',true,
  'transfer_topic','ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef',
  'token_contract','TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t',
  'token_contract_canonical','41a614f803b6fd780986a42c78ec9c7f77e6ded13c',
  'from_address','T333333333333333333333333333333333',
  'to_address',:'authoritative_payment_address',
  'from_address_canonical','413333333333333333333333333333333333333333',
  'to_address_canonical',:'authoritative_address_canonical',
  'amount_atomic',:'authoritative_expected_atomic',
  'raw_response_digest_sha256',repeat('a7',32)
 )) AS events_a,
 jsonb_build_array(jsonb_build_object(
  'block_number',:'v2_claim_result_scan_from_block',
  'block_hash',:'v2_block_hash','parent_block_hash',:'v2_parent_hash',
  'block_timestamp',:'authoritative_block_timestamp',
  'transaction_count','1','receipt_count','1','page_count','1','complete',true,
  'raw_response_digest_sha256',repeat('b7',32)
 )) AS manifest_b,
 jsonb_build_array(jsonb_build_object(
  'txid',:'v2_txid','event_index','0',
  'block_number',:'v2_claim_result_scan_from_block',
  'block_hash',:'v2_block_hash',
  'block_timestamp',:'authoritative_block_timestamp','receipt_success',true,
  'transfer_topic','ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef',
  'token_contract','TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t',
  'token_contract_canonical','41a614f803b6fd780986a42c78ec9c7f77e6ded13c',
  'from_address','T333333333333333333333333333333333',
  'to_address',:'authoritative_payment_address',
  'from_address_canonical','413333333333333333333333333333333333333333',
  'to_address_canonical',:'authoritative_address_canonical',
  'amount_atomic',:'authoritative_expected_atomic',
  'raw_response_digest_sha256',repeat('b7',32)
 )) AS events_b;
GRANT SELECT ON sql087_v2_wire TO sql087_watcher;

SET SESSION AUTHORIZATION sql087_watcher;
CREATE TEMP TABLE sql087_v2_commit AS
SELECT * FROM chain.commit_tron_discovery_window_v2(
 :'v2_claim_result_cursor_id','87000000-0000-7000-8000-000000000010',
 :'v2_claim_result_lease_generation','87000000-0000-7000-8000-000000000011',
 :'v2_claim_result_source_a_provider_group_id',
 :'v2_claim_result_source_a_provider_group_config_version',
 :'v2_claim_result_source_a_provider_id',
 :'v2_claim_result_source_a_provider_config_version',
 :'v2_claim_result_source_a_endpoint_id',
 :'v2_claim_result_source_a_endpoint_config_version',
 :'v2_claim_result_source_b_provider_group_id',
 :'v2_claim_result_source_b_provider_group_config_version',
 :'v2_claim_result_source_b_provider_id',
 :'v2_claim_result_source_b_provider_config_version',
 :'v2_claim_result_source_b_endpoint_id',
 :'v2_claim_result_source_b_endpoint_config_version',
 :'v2_claim_result_expected_network_identity',
 :'v2_claim_result_scan_from_block',:'v2_claim_result_scan_through_block',
 98000020,encode(int8send(98000020)||decode(repeat('c7',24),'hex'),'hex'),
 98000010,encode(int8send(98000010)||decode(repeat('d7',24),'hex'),'hex'),
 (SELECT manifest_a FROM sql087_v2_wire),(SELECT events_a FROM sql087_v2_wire),
 98000021,encode(int8send(98000021)||decode(repeat('c8',24),'hex'),'hex'),
 98000010,encode(int8send(98000010)||decode(repeat('d7',24),'hex'),'hex'),
 (SELECT manifest_b FROM sql087_v2_wire),(SELECT events_b FROM sql087_v2_wire)
);
RESET SESSION AUTHORIZATION;

SELECT CASE WHEN EXISTS(SELECT 1 FROM sql087_v2_commit
 WHERE result_status='COMMITTED' AND result_comparison_status='AGREED'
 AND result_union_event_count=1 AND result_shared_event_count=1
 AND result_source_a_only_event_count=0 AND result_source_b_only_event_count=0)
 THEN 1 ELSE 1/(length(current_user)-length(current_user)) END
 AS v2_shared_exact_commit_assertion;

-- The V27 insert queued a deferred assertion with its immutable UNMATCHED NEW
-- image. Flush that valid pre-allocation image before M28 later changes the
-- same transaction to ALLOCATED, then restore the production deferred mode.
SET CONSTRAINTS ALL IMMEDIATE;
SET CONSTRAINTS ALL DEFERRED;

SELECT id AS v2_tx_id FROM chain.blockchain_transactions
WHERE txid=:'v2_txid' AND event_index=0 \gset

SET SESSION AUTHORIZATION w2cpay_finality_sql071_a_login;
SELECT * FROM chain.claim_chain_finality_probes_v1(
 '87000000-0000-7000-8000-0000000000a1',120,1
) \gset v2_fa_
SELECT * FROM chain.ingest_chain_finality_attestation_v1(
 :'v2_fa_result_blockchain_transaction_id',:'v2_fa_result_policy_version',
 '87000000-0000-7000-8000-0000000000a1',:'v2_fa_result_lease_generation',
 'sql087-finality-a','PRESENT',:'v2_fa_result_expected_network_identity',
 98000030,encode(int8send(98000030)||decode(repeat('e7',24),'hex'),'hex'),
 98000020,encode(int8send(98000020)||decode(repeat('f7',24),'hex'),'hex'),
 :'v2_fa_result_block_number',:'v2_fa_result_block_hash',
 :'v2_fa_result_block_timestamp',:'v2_fa_result_txid',
 :'v2_fa_result_event_index',true,
 decode('ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef','hex'),
 :'v2_fa_result_token_contract',:'v2_fa_result_token_contract_canonical',
 :'v2_fa_result_from_address_canonical',:'v2_fa_result_to_address_canonical',
 :'v2_fa_result_amount_atomic',decode(repeat('e1',32),'hex'),
 decode(repeat('e2',32),'hex'),clock_timestamp()
) \gset v2_fai_
SELECT * FROM chain.complete_chain_finality_probe_v1(
 :'v2_fa_result_blockchain_transaction_id',:'v2_fa_result_policy_version',
 '87000000-0000-7000-8000-0000000000a1',:'v2_fa_result_lease_generation',
 'SUCCESS',NULL,10
);
RESET SESSION AUTHORIZATION;

SET SESSION AUTHORIZATION w2cpay_finality_sql071_b_login;
SELECT * FROM chain.claim_chain_finality_probes_v1(
 '87000000-0000-7000-8000-0000000000b1',120,1
) \gset v2_fb_
SELECT * FROM chain.ingest_chain_finality_attestation_v1(
 :'v2_fb_result_blockchain_transaction_id',:'v2_fb_result_policy_version',
 '87000000-0000-7000-8000-0000000000b1',:'v2_fb_result_lease_generation',
 'sql087-finality-b','PRESENT',:'v2_fb_result_expected_network_identity',
 98000031,encode(int8send(98000031)||decode(repeat('e8',24),'hex'),'hex'),
 98000021,encode(int8send(98000021)||decode(repeat('f8',24),'hex'),'hex'),
 :'v2_fb_result_block_number',:'v2_fb_result_block_hash',
 :'v2_fb_result_block_timestamp',:'v2_fb_result_txid',
 :'v2_fb_result_event_index',true,
 decode('ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef','hex'),
 :'v2_fb_result_token_contract',:'v2_fb_result_token_contract_canonical',
 :'v2_fb_result_from_address_canonical',:'v2_fb_result_to_address_canonical',
 :'v2_fb_result_amount_atomic',decode(repeat('f1',32),'hex'),
 decode(repeat('f2',32),'hex'),clock_timestamp()
) \gset v2_fbi_
SELECT * FROM chain.complete_chain_finality_probe_v1(
 :'v2_fb_result_blockchain_transaction_id',:'v2_fb_result_policy_version',
 '87000000-0000-7000-8000-0000000000b1',:'v2_fb_result_lease_generation',
 'SUCCESS',NULL,10
);
RESET SESSION AUTHORIZATION;

SET SESSION AUTHORIZATION sql087_matcher;
SELECT * FROM chain.process_pending_finality_for_matcher_v1(10) \gset v2_finality_
RESET SESSION AUTHORIZATION;

-- Finality also queues a valid UNMATCHED transaction image.  Flush it before
-- the exact matcher attempts the allocation and changes match_status.
SET CONSTRAINTS ALL IMMEDIATE;
SET CONSTRAINTS ALL DEFERRED;

-- Snapshot every invoice-scoped money surface immediately before the real M28
-- attempt.  Counts plus stable row digests prove the exception subtransaction
-- restores exact contents, not merely aggregate cardinality.
CREATE TEMP TABLE sql087_money_baseline AS
SELECT ids.invoice_id,
 (SELECT count(*) FROM payments.invoices i
   WHERE i.id=ids.invoice_id) AS invoice_count,
 (SELECT digest(convert_to(coalesce(string_agg(
    to_jsonb(i)::text,E'\n' ORDER BY i.id),''),'UTF8'),'sha256')
   FROM payments.invoices i WHERE i.id=ids.invoice_id) AS invoice_digest,
 (SELECT count(*) FROM payments.payment_allocations a
   WHERE a.invoice_id=ids.invoice_id) AS allocation_count,
 (SELECT digest(convert_to(coalesce(string_agg(
    to_jsonb(a)::text,E'\n' ORDER BY a.id),''),'UTF8'),'sha256')
   FROM payments.payment_allocations a WHERE a.invoice_id=ids.invoice_id)
   AS allocation_digest,
 (SELECT count(*) FROM payments.invoice_status_history h
   WHERE h.invoice_id=ids.invoice_id) AS history_count,
 (SELECT digest(convert_to(coalesce(string_agg(
    to_jsonb(h)::text,E'\n' ORDER BY h.id),''),'UTF8'),'sha256')
   FROM payments.invoice_status_history h WHERE h.invoice_id=ids.invoice_id)
   AS history_digest,
 (SELECT count(*) FROM infra.outbox_events o
   WHERE o.aggregate_type='INVOICE' AND o.aggregate_id=ids.invoice_id)
   AS outbox_count,
 (SELECT digest(convert_to(coalesce(string_agg(
    to_jsonb(o)::text,E'\n' ORDER BY o.id),''),'UTF8'),'sha256')
   FROM infra.outbox_events o
   WHERE o.aggregate_type='INVOICE' AND o.aggregate_id=ids.invoice_id)
   AS outbox_digest,
 (SELECT count(*) FROM fulfillment.holds h
   WHERE h.invoice_id=ids.invoice_id) AS hold_count,
 (SELECT digest(convert_to(coalesce(string_agg(
    to_jsonb(h)::text,E'\n' ORDER BY h.id),''),'UTF8'),'sha256')
   FROM fulfillment.holds h WHERE h.invoice_id=ids.invoice_id) AS hold_digest,
 (SELECT count(*) FROM payments.payment_reconciliation_findings f
   WHERE f.invoice_id=ids.invoice_id) AS finding_count,
 (SELECT digest(convert_to(coalesce(string_agg(
    to_jsonb(f)::text,E'\n' ORDER BY f.id),''),'UTF8'),'sha256')
   FROM payments.payment_reconciliation_findings f
   WHERE f.invoice_id=ids.invoice_id) AS finding_digest,
 (SELECT count(*) FROM payments.manual_review_cases c
   WHERE c.invoice_id=ids.invoice_id) AS review_case_count,
 (SELECT digest(convert_to(coalesce(string_agg(
    to_jsonb(c)::text,E'\n' ORDER BY c.id),''),'UTF8'),'sha256')
   FROM payments.manual_review_cases c WHERE c.invoice_id=ids.invoice_id)
   AS review_case_digest
FROM sql071_authority_ids ids;

CREATE TEMP TABLE sql087_v2_exact_attempt_outcome(
 constraint_sqlstate text NOT NULL,
 constraint_message text NOT NULL,
 match_scanned bigint NOT NULL,
 match_matched bigint NOT NULL,
 match_skipped bigint NOT NULL
) ON COMMIT DROP;
GRANT INSERT,SELECT ON sql087_v2_exact_attempt_outcome TO sql087_matcher;

-- Keep the production matcher and every deferred assertion real.  The inner
-- exception block is a PostgreSQL subtransaction: the expected deferred
-- check_violation rolls back every matcher write atomically while retaining
-- only the diagnostic row inserted by the handler.
SET SESSION AUTHORIZATION sql087_matcher;
DO $capture_v2_exact_noncommittable$
DECLARE
 matcher_result record;
 failure_state text;
 failure_message text;
BEGIN
 BEGIN
  SELECT * INTO STRICT matcher_result
  FROM payments.process_finalized_tron_exact_matches_v1(10);

  SET CONSTRAINTS ALL IMMEDIATE;
  RAISE EXCEPTION USING
   ERRCODE='P0001',
   MESSAGE='M28 exact matcher unexpectedly crossed the deferred constraint boundary';
 EXCEPTION WHEN check_violation THEN
  GET STACKED DIAGNOSTICS
   failure_state=RETURNED_SQLSTATE,
   failure_message=MESSAGE_TEXT;
 END;

 INSERT INTO sql087_v2_exact_attempt_outcome(
  constraint_sqlstate,constraint_message,
  match_scanned,match_matched,match_skipped
 ) VALUES(
  failure_state,failure_message,
  matcher_result.scanned,matcher_result.matched,matcher_result.skipped
 );
END
$capture_v2_exact_noncommittable$;
RESET SESSION AUTHORIZATION;

CREATE TEMP TABLE sql087_money_after_attempt AS
SELECT ids.invoice_id,
 (SELECT count(*) FROM payments.invoices i
   WHERE i.id=ids.invoice_id) AS invoice_count,
 (SELECT digest(convert_to(coalesce(string_agg(
    to_jsonb(i)::text,E'\n' ORDER BY i.id),''),'UTF8'),'sha256')
   FROM payments.invoices i WHERE i.id=ids.invoice_id) AS invoice_digest,
 (SELECT count(*) FROM payments.payment_allocations a
   WHERE a.invoice_id=ids.invoice_id) AS allocation_count,
 (SELECT digest(convert_to(coalesce(string_agg(
    to_jsonb(a)::text,E'\n' ORDER BY a.id),''),'UTF8'),'sha256')
   FROM payments.payment_allocations a WHERE a.invoice_id=ids.invoice_id)
   AS allocation_digest,
 (SELECT count(*) FROM payments.invoice_status_history h
   WHERE h.invoice_id=ids.invoice_id) AS history_count,
 (SELECT digest(convert_to(coalesce(string_agg(
    to_jsonb(h)::text,E'\n' ORDER BY h.id),''),'UTF8'),'sha256')
   FROM payments.invoice_status_history h WHERE h.invoice_id=ids.invoice_id)
   AS history_digest,
 (SELECT count(*) FROM infra.outbox_events o
   WHERE o.aggregate_type='INVOICE' AND o.aggregate_id=ids.invoice_id)
   AS outbox_count,
 (SELECT digest(convert_to(coalesce(string_agg(
    to_jsonb(o)::text,E'\n' ORDER BY o.id),''),'UTF8'),'sha256')
   FROM infra.outbox_events o
   WHERE o.aggregate_type='INVOICE' AND o.aggregate_id=ids.invoice_id)
   AS outbox_digest,
 (SELECT count(*) FROM fulfillment.holds h
   WHERE h.invoice_id=ids.invoice_id) AS hold_count,
 (SELECT digest(convert_to(coalesce(string_agg(
    to_jsonb(h)::text,E'\n' ORDER BY h.id),''),'UTF8'),'sha256')
   FROM fulfillment.holds h WHERE h.invoice_id=ids.invoice_id) AS hold_digest,
 (SELECT count(*) FROM payments.payment_reconciliation_findings f
   WHERE f.invoice_id=ids.invoice_id) AS finding_count,
 (SELECT digest(convert_to(coalesce(string_agg(
    to_jsonb(f)::text,E'\n' ORDER BY f.id),''),'UTF8'),'sha256')
   FROM payments.payment_reconciliation_findings f
   WHERE f.invoice_id=ids.invoice_id) AS finding_digest,
 (SELECT count(*) FROM payments.manual_review_cases c
   WHERE c.invoice_id=ids.invoice_id) AS review_case_count,
 (SELECT digest(convert_to(coalesce(string_agg(
    to_jsonb(c)::text,E'\n' ORDER BY c.id),''),'UTF8'),'sha256')
   FROM payments.manual_review_cases c WHERE c.invoice_id=ids.invoice_id)
   AS review_case_digest
FROM sql071_authority_ids ids;

CREATE TEMP TABLE sql087_observed AS SELECT
 :'invoice_id'::uuid AS invoice_id,
 :'v2_tx_id'::uuid AS v2_tx_id,
 :'finality_tx_id'::uuid AS v3_tx_id,
 :'v2_fai_result_status'::text AS finality_a_status,
 :'v2_fbi_result_status'::text AS finality_b_status,
 :'v2_finality_evaluated'::bigint AS finality_evaluated,
 :'v2_finality_satisfied'::bigint AS finality_satisfied,
 :'v2_finality_pending'::bigint AS finality_pending,
 :'v2_finality_conflict'::bigint AS finality_conflict,
 blocker.constraint_sqlstate,
 blocker.constraint_message,
 blocker.match_scanned,
 blocker.match_matched,
 blocker.match_skipped
FROM sql087_v2_exact_attempt_outcome AS blocker;

DO $money_defect_witness$
DECLARE
 r sql087_observed%ROWTYPE;
 v_expected numeric(78,0);
 v_fact_count bigint;
 v_fact_sum numeric;
 money_before sql087_money_baseline%ROWTYPE;
 money_after sql087_money_after_attempt%ROWTYPE;
BEGIN
 SELECT * INTO STRICT r FROM sql087_observed;
 SELECT * INTO STRICT money_before FROM sql087_money_baseline;
 SELECT * INTO STRICT money_after FROM sql087_money_after_attempt;
 SELECT expected_amount_atomic INTO STRICT v_expected
 FROM payments.invoices WHERE id=r.invoice_id;

 IF r.finality_a_status<>'INGESTED'
    OR r.finality_b_status<>'INGESTED'
    OR r.finality_evaluated<>1
    OR r.finality_satisfied<>1
     OR r.finality_pending<>0
     OR r.finality_conflict<>0
     OR r.match_scanned<>1
     OR r.match_matched<>1
     OR r.match_skipped<>0
     OR r.constraint_sqlstate<>'23514'
     OR r.constraint_message<>
        'V28 invoice transition is missing exact outbox event binding' THEN
  RAISE EXCEPTION 'V2 exact blocker diagnostics drifted: %', row_to_json(r);
 END IF;

 IF to_jsonb(money_after) IS DISTINCT FROM to_jsonb(money_before) THEN
  RAISE EXCEPTION 'M28 exception subtransaction did not restore exact money surfaces: before=%, after=%',
   row_to_json(money_before),row_to_json(money_after);
 END IF;

 IF NOT EXISTS(
  SELECT 1 FROM payments.invoices i
  WHERE i.id=r.invoice_id AND i.status='PENDING' AND i.funding_outcome='NONE'
    AND i.received_amount_atomic=0 AND i.confirmed_amount_atomic=0
    AND i.received_payment_amount=0 AND i.confirmed_payment_amount=0
    AND i.detected_at IS NULL AND i.paid_at IS NULL
 ) THEN RAISE EXCEPTION 'failed V2 exact attempt left invoice money residue'; END IF;

 IF EXISTS(SELECT 1 FROM payments.payment_allocations
           WHERE invoice_id=r.invoice_id)
    OR EXISTS(SELECT 1 FROM payments.invoice_status_history
              WHERE invoice_id=r.invoice_id
                AND (to_status IN('DETECTED','CONFIRMING','PAID')
                     OR reason_code LIKE 'V28_FINALIZED_EXACT_%'))
    OR EXISTS(SELECT 1 FROM infra.outbox_events
              WHERE aggregate_type='INVOICE' AND aggregate_id=r.invoice_id
                AND event_type IN(
                 'payment.detected','payment.confirming','payment.paid'))
    OR EXISTS(SELECT 1 FROM fulfillment.holds WHERE invoice_id=r.invoice_id)
    OR EXISTS(SELECT 1 FROM payments.payment_reconciliation_findings
              WHERE invoice_id=r.invoice_id)
    OR EXISTS(SELECT 1 FROM payments.manual_review_cases
              WHERE invoice_id=r.invoice_id) THEN
  RAISE EXCEPTION 'failed V2 exact attempt left downstream money residue';
 END IF;

 IF (SELECT count(*) FROM chain.blockchain_transactions t
     WHERE (t.id=r.v2_tx_id AND t.discovery_contract_version=2
            OR t.id=r.v3_tx_id AND t.discovery_contract_version=3)
       AND t.transaction_status='SUCCESS'
       AND t.confirmation_status='CONFIRMED'
       AND t.finality_status='SATISFIED'
       AND t.match_status='UNMATCHED')<>2 THEN
  RAISE EXCEPTION 'the two independently final facts did not remain UNMATCHED';
 END IF;

 SELECT count(*),coalesce(sum(t.amount_atomic),0)
 INTO v_fact_count,v_fact_sum
 FROM chain.blockchain_transactions t
 JOIN payments.invoices i ON i.id=r.invoice_id
 WHERE t.id IN(r.v2_tx_id,r.v3_tx_id)
   AND t.chain_asset_id=i.chain_asset_id
   AND t.to_address=i.payment_address
   AND t.to_address_canonical=i.payment_address_canonical
   AND t.amount_atomic=i.expected_amount_atomic
   AND t.block_timestamp BETWEEN i.created_at AND i.expires_at;

 IF v_fact_count<>2 OR v_fact_sum<>2*v_expected THEN
  RAISE EXCEPTION 'the two exact facts do not independently total twice expected';
 END IF;
END
$money_defect_witness$;

DO $payload_binding_root_cause$
DECLARE
 writer_definition text;
 assertion_definition text;
 assertion_payload text;
 payload_start integer;
 payload_end integer;
BEGIN
 writer_definition:=regexp_replace(pg_get_functiondef(
  'payments.record_v28_exact_transition_facts_v1(uuid,character varying,uuid,uuid,character varying,character varying)'::regprocedure
 ),E'\\s+','','g');
 assertion_definition:=regexp_replace(pg_get_functiondef(
  'payments.assert_v28_invoice_funding_v1()'::regprocedure
 ),E'\\s+','','g');

 payload_start:=strpos(assertion_definition,'v_expected_payload:=');
 payload_end:=strpos(assertion_definition,';SELECTcount(*)::integerINTOv_history_count');
 IF payload_start=0 OR payload_end<=payload_start THEN
  RAISE EXCEPTION 'M28 expected payload definition shape drifted';
 END IF;
 assertion_payload:=substring(
  assertion_definition FROM payload_start FOR payload_end-payload_start
 );

 IF strpos(writer_definition,
    '''status'',v_invoice.status,''funding_outcome'',v_invoice.funding_outcome,''invoice_version'',v_invoice.invoice_version')=0
    OR strpos(assertion_payload,
       '''status'',NEW.status,''invoice_version'',NEW.invoice_version')=0
    OR strpos(assertion_payload,'''funding_outcome''')<>0 THEN
  RAISE EXCEPTION 'M35 writer/M28 assertion payload drift root cause is absent';
 END IF;
END
$payload_binding_root_cause$;

DO $disabled_successor_capabilities$
DECLARE
 stub_returned boolean:=false;
 stub_message text;
 allocations_before bigint;
BEGIN
 SELECT count(*) INTO allocations_before FROM payments.payment_allocations;
 BEGIN
  PERFORM * FROM payments.process_finalized_tron_cumulative_matches_v2(1);
  stub_returned:=true;
 EXCEPTION WHEN SQLSTATE '55000' THEN
  GET STACKED DIAGNOSTICS stub_message=MESSAGE_TEXT;
 END;

 IF stub_returned
    OR stub_message<>'M52 cumulative matcher capability is not activated'
    OR (SELECT count(*) FROM payments.payment_allocations)<>allocations_before THEN
  RAISE EXCEPTION 'M52 disabled cumulative matcher contract drifted';
 END IF;

 IF to_regprocedure('payments.process_paid_reconciliation_v2(integer)') IS NOT NULL
    OR to_regprocedure('payments.process_paid_reconciliation_v2(uuid,integer)') IS NOT NULL
    OR EXISTS(
     SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
     WHERE n.nspname='payments' AND p.proname='process_paid_reconciliation_v2'
    ) THEN
  RAISE EXCEPTION 'M29 V2 unexpectedly exists';
 END IF;
END
$disabled_successor_capabilities$;

-- No deferred base-image assertion may be hidden by the outer rollback.
SET CONSTRAINTS ALL IMMEDIATE;

\echo 'M56_G1_RESULT|{"abi":"schema54_mixed_v2_v3_money_defect_blocked_by_v2_outbox_binding_v1","pure_v3_exact":"UNALLOCATED_INVOICE_NOT_PAID","v2_exact_control":"DEFERRED_CONSTRAINT_REJECTED","v2_exact_constraint_sqlstate":"23514","v2_exact_constraint_reason":"OUTBOX_PAYLOAD_BINDING_DRIFT","mixed_v2_v3_witness":"NOT_REACHED_V2_EXACT_NONCOMMITTABLE","post_attempt_money_residue":"ZERO","conclusion":"BLOCKED","v3_money_path":"UNWIRED","production_readiness":"NOT_PRODUCTION_READY"}'
ROLLBACK;
