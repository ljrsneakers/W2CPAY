\set ON_ERROR_STOP on
-- M56-G2 is a Schema55 commit regression for the narrow M28/M35 immutable
-- outbox binding repair.  It deliberately leaves the authoritative V3 fact
-- unallocated and proves only the existing V27/V28 V2 exact-money path.

-- This fixture performs two real COMMITs and must never be pointed at a
-- persistent environment.  The approved runner creates the database, binds a
-- RunId in its shared-object comment and supplies the same value below.
\if :{?m56_g2_run_id}
\else
\echo 'M56-G2 requires the approved disposable-runner sentinel'
\quit 4
\endif

SELECT CASE
 WHEN :'m56_g2_run_id' ~ '^[a-f0-9]{32}$'
  AND current_database()='w2cpay_m56_g2'
  AND shobj_description(
       (SELECT oid FROM pg_database WHERE datname=current_database()),
       'pg_database'
      )='w2cpay-m56-g2-disposable:'||:'m56_g2_run_id'
 THEN 1
 ELSE 1/(length(current_user)-length(current_user))
END AS disposable_runner_sentinel;

DO $empty_business_database$
BEGIN
 IF EXISTS(SELECT 1 FROM merchant.merchants)
    OR EXISTS(SELECT 1 FROM wallet.wallets)
    OR EXISTS(SELECT 1 FROM payments.payment_intents)
    OR EXISTS(SELECT 1 FROM payments.invoices)
    OR EXISTS(SELECT 1 FROM payments.payment_allocations)
    OR EXISTS(SELECT 1 FROM chain.blockchain_transactions)
    OR EXISTS(SELECT 1 FROM infra.outbox_events)
    OR EXISTS(SELECT 1 FROM chain.chain_production_activation_attestations_v1)
 THEN
  RAISE EXCEPTION 'M56-G2 refuses a non-empty business database';
 END IF;
END
$empty_business_database$;

DO $schema55_boundary$
DECLARE
 schema_version_value bigint;
 schema_dirty_value boolean;
BEGIN
 IF current_setting('server_version_num')::integer NOT BETWEEN 160000 AND 169999
 THEN
  RAISE EXCEPTION 'M56-G2 requires PostgreSQL 16';
 END IF;

 SELECT version,dirty
 INTO STRICT schema_version_value,schema_dirty_value
 FROM public.schema_migrations;

 IF schema_version_value<>55 OR schema_dirty_value THEN
  RAISE EXCEPTION 'M56-G2 requires exact clean Schema55';
 END IF;
END
$schema55_boundary$;

-- A positive settlement alone would not prove that the repaired deferred
-- assertion is still installed and authoritative.  Pin the trigger binding,
-- function security metadata, runtime ACL boundary and both immutable payload
-- fragments before constructing any funding fixture.
DO $repair_catalog_contract$
DECLARE
 assertion_signature constant regprocedure :=
  'payments.assert_v28_invoice_funding_v1()'::regprocedure;
 writer_signature constant regprocedure :=
  'payments.record_v28_exact_transition_facts_v1(uuid,character varying,uuid,uuid,character varying,character varying)'::regprocedure;
 assertion_definition text;
 writer_definition text;
 assertion_owner text;
 assertion_language name;
 assertion_return_type oid;
 assertion_security_definer boolean;
 assertion_volatility "char";
 assertion_strict boolean;
 assertion_leakproof boolean;
 assertion_parallel "char";
 assertion_config text[];
 assertion_acl text;
 writer_owner text;
 writer_acl text;
 trigger_definition text;
 trigger_enabled "char";
 trigger_deferrable boolean;
 trigger_initially_deferred boolean;
 trigger_function oid;
 runtime_role text;
BEGIN
 SELECT pg_get_functiondef(assertion_signature),
        pg_get_userbyid(p.proowner) AS owner_name,
        l.lanname AS language_name,
        p.prorettype,
        p.prosecdef,
        p.provolatile,
        p.proisstrict,
        p.proleakproof,
        p.proparallel,
        p.proconfig,
        p.proacl::text
 INTO STRICT
  assertion_definition,assertion_owner,assertion_language,
  assertion_return_type,assertion_security_definer,assertion_volatility,
  assertion_strict,assertion_leakproof,assertion_parallel,assertion_config,
  assertion_acl
 FROM pg_proc p
 JOIN pg_language l ON l.oid=p.prolang
 WHERE p.oid=assertion_signature::oid;

 SELECT pg_get_functiondef(writer_signature),pg_get_userbyid(p.proowner),
        p.proacl::text
 INTO STRICT writer_definition,writer_owner,writer_acl
 FROM pg_proc p
 WHERE p.oid=writer_signature::oid;

 SELECT pg_get_triggerdef(t.oid,true),t.tgenabled,t.tgdeferrable,
        t.tginitdeferred,t.tgfoid
 INTO STRICT trigger_definition,trigger_enabled,trigger_deferrable,
             trigger_initially_deferred,trigger_function
 FROM pg_trigger t
 WHERE t.tgrelid='payments.invoices'::regclass
   AND t.tgname='ct_assert_v28_invoice_funding'
   AND NOT t.tgisinternal;

 assertion_definition:=replace(assertion_definition,E'\r\n',E'\n');
 writer_definition:=replace(writer_definition,E'\r\n',E'\n');
 trigger_definition:=replace(trigger_definition,E'\r\n',E'\n');

 IF strpos(assertion_definition,E'\r')<>0
    OR strpos(writer_definition,E'\r')<>0
    OR strpos(trigger_definition,E'\r')<>0
    OR encode(digest(convert_to(assertion_definition,'UTF8'),'sha256'),'hex')
       <>'d1a596db6769fb622f45c0738364b3db92b6105601a61a48a37d963b9993862c'
    OR encode(digest(convert_to(writer_definition,'UTF8'),'sha256'),'hex')
       <>'8a01ee024245fbe218acb35b00de232064b06969c5b1f169a21d8dac3a590fb2'
    OR encode(digest(convert_to(trigger_definition,'UTF8'),'sha256'),'hex')
       <>'b3ab00c13b773f5d8cdc6e62aa08584274223601f5955c91c880f2a7fc92b389'
 THEN
  RAISE EXCEPTION 'Schema55 V28 function or trigger ABI digest drifted';
 END IF;

 assertion_definition:=regexp_replace(assertion_definition,E'\\s+','','g');
 writer_definition:=regexp_replace(writer_definition,E'\\s+','','g');

 IF assertion_owner<>'w2cpay_state_owner'
    OR assertion_language<>'plpgsql'
    OR assertion_return_type<>'trigger'::regtype
    OR NOT assertion_security_definer
    OR assertion_volatility<>'v'
    OR assertion_strict
    OR assertion_leakproof
    OR assertion_parallel<>'u'
    OR cardinality(assertion_config)<>4
    OR NOT assertion_config @> ARRAY[
      'search_path=pg_catalog, payments, chain, infra, pg_temp',
      'TimeZone=UTC',
      'row_security=on',
      'DateStyle=ISO, YMD'
    ]::text[]
    OR assertion_acl<>
      '{w2cpay_state_owner=X/w2cpay_state_owner,w2cpay_table_owner=X/w2cpay_state_owner}'
    OR writer_owner<>'w2cpay_state_owner'
    OR writer_acl<>'{w2cpay_state_owner=X/w2cpay_state_owner}'
 THEN
  RAISE EXCEPTION 'Schema55 V28 assertion security metadata drifted';
 END IF;

 IF strpos(assertion_definition,
      '''status'',NEW.status,''funding_outcome'',NEW.funding_outcome,''invoice_version'',NEW.invoice_version')=0
    OR strpos(assertion_definition,'outbox.payload=v_expected_payload')=0
    OR strpos(writer_definition,
      '''status'',v_invoice.status,''funding_outcome'',v_invoice.funding_outcome,''invoice_version'',v_invoice.invoice_version')=0
 THEN
  RAISE EXCEPTION 'Schema55 V28 exact outbox payload contract is absent';
 END IF;

 IF trigger_enabled<>'O'
    OR NOT trigger_deferrable
    OR NOT trigger_initially_deferred
    OR trigger_function<>assertion_signature::oid
 THEN
  RAISE EXCEPTION 'Schema55 V28 deferred invoice assertion trigger drifted';
 END IF;

 IF NOT has_function_privilege(
      'w2cpay_table_owner',assertion_signature,'EXECUTE')
 THEN
  RAISE EXCEPTION 'Schema55 table owner lost V28 assertion trigger capability';
 END IF;

 FOREACH runtime_role IN ARRAY ARRAY[
  'w2cpay_api','w2cpay_worker','w2cpay_watcher','w2cpay_auth',
  'w2cpay_bootstrap','w2cpay_rate_ingestor','w2cpay_finality_attestor',
  'w2cpay_readonly','w2cpay_backup','w2cpay_matcher'
 ] LOOP
  IF has_function_privilege(runtime_role,assertion_signature,'EXECUTE') THEN
   RAISE EXCEPTION 'runtime role % gained V28 assertion EXECUTE',runtime_role;
  END IF;
 END LOOP;

 IF has_schema_privilege('w2cpay_state_owner','payments','CREATE') THEN
  RAISE EXCEPTION 'Schema55 retained temporary state-owner CREATE capability';
 END IF;
END
$repair_catalog_contract$;

\set sql071_continue 1
\ir 071_m55_authoritative_full_funding_fixture.sql
\unset sql071_continue

DO $isolation_boundary$
BEGIN
 IF current_setting('transaction_isolation') <> 'read committed'
    OR current_setting('transaction_read_only') <> 'off' THEN
  RAISE EXCEPTION 'M56-G2 requires one writable READ COMMITTED transaction';
 END IF;
END
$isolation_boundary$;

-- Prove that the exact deferred assertion executes, rather than merely
-- existing in the catalog.  A forged funded image without the immutable V28
-- allocation graph must be rejected, and the exception subtransaction must
-- leave the authoritative invoice unchanged for the real matcher below.
GRANT SELECT ON sql071_authority_ids TO w2cpay_state_owner;
SET LOCAL ROLE w2cpay_state_owner;
DO $assertion_negative_witness$
DECLARE
 failure_state text;
 failure_message text;
BEGIN
 BEGIN
  UPDATE payments.invoices
  SET status='DETECTED',
      funding_outcome='EXACT',
      received_amount_atomic=expected_amount_atomic,
      confirmed_amount_atomic=expected_amount_atomic,
      received_payment_amount=expected_payment_amount,
      confirmed_payment_amount=expected_payment_amount,
      detected_at=clock_timestamp(),
      invoice_version=invoice_version+1,
      updated_at=clock_timestamp()
  WHERE id=(SELECT invoice_id FROM sql071_authority_ids);

  SET CONSTRAINTS ALL IMMEDIATE;
  RAISE EXCEPTION 'forged V28 invoice unexpectedly crossed deferred assertions';
 EXCEPTION WHEN check_violation THEN
  GET STACKED DIAGNOSTICS
   failure_state=RETURNED_SQLSTATE,
   failure_message=MESSAGE_TEXT;
 END;

 IF failure_state<>'23514'
    OR failure_message<>
      'funded invoice requires one full finalized exact V28 allocation'
    OR NOT EXISTS(
      SELECT 1
      FROM payments.invoices
      WHERE id=(SELECT invoice_id FROM sql071_authority_ids)
        AND status='PENDING'
        AND funding_outcome='NONE'
        AND received_amount_atomic=0
        AND confirmed_amount_atomic=0
        AND received_payment_amount=0
        AND confirmed_payment_amount=0
    )
 THEN
  RAISE EXCEPTION 'Schema55 V28 deferred negative witness drifted';
 END IF;
END
$assertion_negative_witness$;
RESET ROLE;
SET CONSTRAINTS ALL DEFERRED;

CREATE ROLE sql088_watcher LOGIN;
CREATE ROLE sql088_matcher LOGIN;
GRANT w2cpay_watcher TO sql088_watcher;
GRANT w2cpay_matcher TO sql088_matcher;

-- These are configuration facts only.  The V2 transfer itself must cross the
-- real V27 claim/commit boundary and its independently bound provider groups.
SET ROLE w2cpay_table_owner;
INSERT INTO chain.chain_providers(
 id,provider_group_id,provider_code,display_name,provider_type,purpose,
 priority,status,config_version
) VALUES
 ('88000000-0000-7000-8000-000000000004',
  '49100000-0000-7000-8000-00000000000a','SQL088_V2_A','SQL088 V2 A',
  'TRON_HTTP_API','DISCOVERY',600,'ACTIVE',1),
 ('88000000-0000-7000-8000-000000000005',
  '49100000-0000-7000-8000-00000000000b','SQL088_V2_B','SQL088 V2 B',
  'TRON_HTTP_API','DISCOVERY',600,'ACTIVE',1);
INSERT INTO chain.chain_provider_endpoints(
 id,provider_id,endpoint_code,host,port,base_path,auth_scheme,priority,
 connect_timeout_ms,request_timeout_ms,max_response_bytes,max_redirects,
 status,config_version
) VALUES
 ('88000000-0000-7000-8000-000000000006',
  '88000000-0000-7000-8000-000000000004','SQL088_V2_A',
  'v2-a.sql088.invalid',443,'/','NONE',100,1000,5000,1048576,0,'ACTIVE',1),
 ('88000000-0000-7000-8000-000000000007',
  '88000000-0000-7000-8000-000000000005','SQL088_V2_B',
  'v2-b.sql088.invalid',443,'/','NONE',100,1000,5000,1048576,0,'ACTIVE',1);
INSERT INTO chain.chain_discovery_cohorts(
 id,chain_asset_id,scanner_name,
 source_a_provider_group_id,source_a_provider_group_config_version,
 source_b_provider_group_id,source_b_provider_group_config_version,
 independence_evidence_sha256,independence_checked_at,
 independence_valid_until,status,config_version
) VALUES(
 '88000000-0000-7000-8000-000000000001',
 '68000000-0000-7000-8000-000000000002','TRON_USDT_DUAL_RECEIPTS_V2',
 '49100000-0000-7000-8000-00000000000a',1,
 '49100000-0000-7000-8000-00000000000b',1,
 decode(repeat('88',32),'hex'),statement_timestamp()-interval '1 minute',
 statement_timestamp()+interval '1 day','ACTIVE',1
);
UPDATE chain.chain_scan_cursors
SET discovery_cohort_id='88000000-0000-7000-8000-000000000001',
    discovery_cohort_config_version=1,
    next_claim_at=clock_timestamp()
WHERE chain_asset_id='68000000-0000-7000-8000-000000000002'
  AND scanner_name='TRON_USDT_DUAL_RECEIPTS_V2';

-- M28 binds the wallet row to the exact current compliance observation.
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
 IF NOT EXISTS(
      SELECT 1 FROM payments.invoices
      WHERE id=invoice_id_value AND status='PENDING'
        AND funding_outcome='NONE'
        AND received_amount_atomic=0 AND confirmed_amount_atomic=0
        AND received_payment_amount=0 AND confirmed_payment_amount=0
    )
    OR NOT EXISTS(
       SELECT 1
       FROM sql071_authority_ids ids
       JOIN chain.blockchain_transactions t ON t.id=ids.transaction_id
       WHERE ids.invoice_id=invoice_id_value
         AND t.discovery_contract_version=3
         AND t.transaction_status='SUCCESS'
         AND t.confirmation_status='CONFIRMED'
         AND t.finality_status='SATISFIED'
         AND t.match_status='UNMATCHED'
    )
    OR EXISTS(
       SELECT 1 FROM payments.payment_allocations
       WHERE invoice_id=invoice_id_value
    )
    OR EXISTS(
       SELECT 1 FROM payments.invoice_status_history
       WHERE invoice_id=invoice_id_value
         AND reason_code LIKE 'V28_FINALIZED_EXACT_%'
    )
    OR EXISTS(
       SELECT 1 FROM infra.outbox_events
       WHERE aggregate_type='INVOICE' AND aggregate_id=invoice_id_value
         AND event_type IN(
          'payment.detected','payment.confirming','payment.paid'
         )
    )
 THEN
  RAISE EXCEPTION 'pre-V2 money baseline is not residue-free';
 END IF;
END
$pre_v2_money_baseline$;

SET SESSION AUTHORIZATION sql088_watcher;
SELECT * FROM chain.claim_tron_discovery_window_v2(
 'TRON_USDT_DUAL_RECEIPTS_V2','88000000-0000-7000-8000-000000000010',120,1
) \gset v2_claim_
RESET SESSION AUTHORIZATION;

\set v2_txid 8888888888888888888888888888888888888888888888888888888888888888
\set v2_block_hash 0000000005d75c80bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
\set v2_parent_hash 0000000005d75c7faaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
CREATE TEMP TABLE sql088_v2_wire AS
SELECT
 jsonb_build_array(jsonb_build_object(
  'block_number',:'v2_claim_result_scan_from_block',
  'block_hash',:'v2_block_hash','parent_block_hash',:'v2_parent_hash',
  'block_timestamp',:'authoritative_block_timestamp',
  'transaction_count','1','receipt_count','1','page_count','1','complete',true,
  'raw_response_digest_sha256',repeat('a8',32)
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
  'raw_response_digest_sha256',repeat('a8',32)
 )) AS events_a,
 jsonb_build_array(jsonb_build_object(
  'block_number',:'v2_claim_result_scan_from_block',
  'block_hash',:'v2_block_hash','parent_block_hash',:'v2_parent_hash',
  'block_timestamp',:'authoritative_block_timestamp',
  'transaction_count','1','receipt_count','1','page_count','1','complete',true,
  'raw_response_digest_sha256',repeat('b8',32)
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
  'raw_response_digest_sha256',repeat('b8',32)
 )) AS events_b;
GRANT SELECT ON sql088_v2_wire TO sql088_watcher;

SET SESSION AUTHORIZATION sql088_watcher;
CREATE TEMP TABLE sql088_v2_commit AS
SELECT * FROM chain.commit_tron_discovery_window_v2(
 :'v2_claim_result_cursor_id','88000000-0000-7000-8000-000000000010',
 :'v2_claim_result_lease_generation','88000000-0000-7000-8000-000000000011',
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
 98000020,encode(int8send(98000020)||decode(repeat('c8',24),'hex'),'hex'),
 98000010,encode(int8send(98000010)||decode(repeat('d8',24),'hex'),'hex'),
 (SELECT manifest_a FROM sql088_v2_wire),(SELECT events_a FROM sql088_v2_wire),
 98000021,encode(int8send(98000021)||decode(repeat('c9',24),'hex'),'hex'),
 98000010,encode(int8send(98000010)||decode(repeat('d8',24),'hex'),'hex'),
 (SELECT manifest_b FROM sql088_v2_wire),(SELECT events_b FROM sql088_v2_wire)
);
RESET SESSION AUTHORIZATION;

SELECT CASE WHEN EXISTS(
 SELECT 1 FROM sql088_v2_commit
 WHERE result_status='COMMITTED' AND result_comparison_status='AGREED'
   AND result_union_event_count=1 AND result_shared_event_count=1
   AND result_source_a_only_event_count=0
   AND result_source_b_only_event_count=0
) THEN 1 ELSE 1/(length(current_user)-length(current_user)) END
AS v2_shared_exact_commit_assertion;

-- Flush the immutable UNMATCHED image queued by the V27 insert before finality
-- and matching deliberately advance the transaction's status.
SET CONSTRAINTS ALL IMMEDIATE;
SET CONSTRAINTS ALL DEFERRED;

SELECT id AS v2_tx_id
FROM chain.blockchain_transactions
WHERE txid=:'v2_txid' AND event_index=0 \gset

SET SESSION AUTHORIZATION w2cpay_finality_sql071_a_login;
SELECT * FROM chain.claim_chain_finality_probes_v1(
 '88000000-0000-7000-8000-0000000000a1',120,1
) \gset v2_fa_
SELECT * FROM chain.ingest_chain_finality_attestation_v1(
 :'v2_fa_result_blockchain_transaction_id',:'v2_fa_result_policy_version',
 '88000000-0000-7000-8000-0000000000a1',:'v2_fa_result_lease_generation',
 'sql088-finality-a','PRESENT',:'v2_fa_result_expected_network_identity',
 98000030,encode(int8send(98000030)||decode(repeat('e8',24),'hex'),'hex'),
 98000020,encode(int8send(98000020)||decode(repeat('f8',24),'hex'),'hex'),
 :'v2_fa_result_block_number',:'v2_fa_result_block_hash',
 :'v2_fa_result_block_timestamp',:'v2_fa_result_txid',
 :'v2_fa_result_event_index',true,
 decode('ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef','hex'),
 :'v2_fa_result_token_contract',:'v2_fa_result_token_contract_canonical',
 :'v2_fa_result_from_address_canonical',:'v2_fa_result_to_address_canonical',
 :'v2_fa_result_amount_atomic',decode(repeat('e3',32),'hex'),
 decode(repeat('e4',32),'hex'),clock_timestamp()
) \gset v2_fai_
SELECT * FROM chain.complete_chain_finality_probe_v1(
 :'v2_fa_result_blockchain_transaction_id',:'v2_fa_result_policy_version',
 '88000000-0000-7000-8000-0000000000a1',:'v2_fa_result_lease_generation',
 'SUCCESS',NULL,10
);
RESET SESSION AUTHORIZATION;

SET SESSION AUTHORIZATION w2cpay_finality_sql071_b_login;
SELECT * FROM chain.claim_chain_finality_probes_v1(
 '88000000-0000-7000-8000-0000000000b1',120,1
) \gset v2_fb_
SELECT * FROM chain.ingest_chain_finality_attestation_v1(
 :'v2_fb_result_blockchain_transaction_id',:'v2_fb_result_policy_version',
 '88000000-0000-7000-8000-0000000000b1',:'v2_fb_result_lease_generation',
 'sql088-finality-b','PRESENT',:'v2_fb_result_expected_network_identity',
 98000031,encode(int8send(98000031)||decode(repeat('e9',24),'hex'),'hex'),
 98000021,encode(int8send(98000021)||decode(repeat('f9',24),'hex'),'hex'),
 :'v2_fb_result_block_number',:'v2_fb_result_block_hash',
 :'v2_fb_result_block_timestamp',:'v2_fb_result_txid',
 :'v2_fb_result_event_index',true,
 decode('ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef','hex'),
 :'v2_fb_result_token_contract',:'v2_fb_result_token_contract_canonical',
 :'v2_fb_result_from_address_canonical',:'v2_fb_result_to_address_canonical',
 :'v2_fb_result_amount_atomic',decode(repeat('f3',32),'hex'),
 decode(repeat('f4',32),'hex'),clock_timestamp()
) \gset v2_fbi_
SELECT * FROM chain.complete_chain_finality_probe_v1(
 :'v2_fb_result_blockchain_transaction_id',:'v2_fb_result_policy_version',
 '88000000-0000-7000-8000-0000000000b1',:'v2_fb_result_lease_generation',
 'SUCCESS',NULL,10
);
RESET SESSION AUTHORIZATION;

SET SESSION AUTHORIZATION sql088_matcher;
SELECT * FROM chain.process_pending_finality_for_matcher_v1(10)
\gset v2_finality_
RESET SESSION AUTHORIZATION;

SELECT CASE WHEN
 :'v2_fai_result_status'='INGESTED'
 AND :'v2_fbi_result_status'='INGESTED'
 AND :'v2_finality_evaluated'::bigint=1
 AND :'v2_finality_satisfied'::bigint=1
 AND :'v2_finality_pending'::bigint=0
 AND :'v2_finality_conflict'::bigint=0
 THEN 1 ELSE 1/(length(current_user)-length(current_user)) END
AS v2_independent_finality_assertion;

-- Flush finality's valid UNMATCHED image before M28 changes match_status.
SET CONSTRAINTS ALL IMMEDIATE;
SET CONSTRAINTS ALL DEFERRED;

SET SESSION AUTHORIZATION sql088_matcher;
SELECT * FROM payments.process_finalized_tron_exact_matches_v1(10)
\gset exact_
RESET SESSION AUTHORIZATION;

CREATE TEMP TABLE sql088_commit_observed ON COMMIT PRESERVE ROWS AS
SELECT
 ids.intent_id,
 ids.invoice_id,
 ids.transaction_id AS v3_transaction_id,
 :'v2_tx_id'::uuid AS v2_transaction_id,
 :'exact_scanned'::bigint AS match_scanned,
 :'exact_matched'::bigint AS match_matched,
 :'exact_skipped'::bigint AS match_skipped
FROM sql071_authority_ids AS ids;

-- This is the repaired boundary.  Schema54 failed here with SQLSTATE 23514.
-- Schema55 must make every deferred immutable binding immediate successfully,
-- after which the transaction is genuinely committed rather than rolled back.
SET CONSTRAINTS ALL IMMEDIATE;
COMMIT;

-- A distinct post-COMMIT transaction proves durable visibility of every fact.
BEGIN ISOLATION LEVEL READ COMMITTED READ WRITE;
SET LOCAL TimeZone='UTC';
SET LOCAL DateStyle='ISO, YMD';

DO $post_commit_money_assertions$
DECLARE
 observed sql088_commit_observed%ROWTYPE;
 exact_history_count bigint;
 exact_outbox_count bigint;
 expected_snapshot jsonb;
 mixed_fact_count bigint;
 mixed_fact_sum numeric;
 invoice_expected_atomic numeric;
BEGIN
 SELECT * INTO STRICT observed FROM sql088_commit_observed;

 IF observed.match_scanned<>1
    OR observed.match_matched<>1
    OR observed.match_skipped<>0 THEN
  RAISE EXCEPTION 'Schema55 matcher result drifted: %',row_to_json(observed);
 END IF;

 IF NOT EXISTS(
  SELECT 1
  FROM payments.invoices i
  WHERE i.id=observed.invoice_id
    AND i.status='PAID'
    AND i.funding_outcome='EXACT'
    AND NOT i.review_required
    AND i.received_amount_atomic=i.expected_amount_atomic
    AND i.confirmed_amount_atomic=i.expected_amount_atomic
    AND i.received_payment_amount=i.expected_payment_amount
    AND i.confirmed_payment_amount=i.expected_payment_amount
    AND i.detected_at IS NOT NULL
    AND i.paid_at IS NOT NULL
    AND i.invoice_version=4
 ) THEN
  RAISE EXCEPTION 'committed invoice is not PAID/EXACT';
 END IF;

 IF NOT EXISTS(
  SELECT 1
  FROM payments.payment_allocations a
  JOIN payments.invoices i ON i.id=a.invoice_id
  JOIN chain.blockchain_transactions t
    ON t.id=a.blockchain_transaction_id
  WHERE a.invoice_id=observed.invoice_id
    AND a.blockchain_transaction_id=observed.v2_transaction_id
    AND a.match_contract_version=1
    AND a.match_method='EXACT_AMOUNT'
    AND a.status='CONFIRMED'
    AND a.allocated_amount_atomic=i.expected_amount_atomic
    AND a.allocated_amount_atomic=t.amount_atomic
    AND a.match_evidence_sha256 IS NOT NULL
    AND octet_length(a.match_evidence_sha256)=32
    AND a.confirmed_at=i.paid_at
    AND t.discovery_contract_version=2
    AND t.transaction_status='SUCCESS'
    AND t.confirmation_status='CONFIRMED'
    AND t.finality_status='SATISFIED'
    AND t.match_status='ALLOCATED'
 ) OR (
  SELECT count(*) FROM payments.payment_allocations
  WHERE invoice_id=observed.invoice_id
 )<>1 THEN
  RAISE EXCEPTION 'committed V1 allocation or V2 ALLOCATED fact drifted';
 END IF;

 SELECT pg_catalog.jsonb_build_object(
  'match_contract_version',1,
  'allocation_id',a.id::text,
  'blockchain_transaction_id',t.id::text,
  'finality_decision_id',a.finality_decision_id::text,
  'discovery_batch_id',a.discovery_batch_id::text,
  'wallet_compliance_check_id',a.wallet_compliance_check_id::text,
  'amount_atomic',t.amount_atomic::text,
  'txid',t.txid,
  'event_index',t.event_index,
  'block_number',t.block_number::text,
  'block_timestamp',t.block_timestamp::text,
  'delayed_detection',false
 )
 INTO STRICT expected_snapshot
 FROM payments.payment_allocations a
 JOIN chain.blockchain_transactions t ON t.id=a.blockchain_transaction_id
 WHERE a.invoice_id=observed.invoice_id;

 SELECT count(*) INTO exact_history_count
 FROM payments.invoice_status_history h
 WHERE h.invoice_id=observed.invoice_id
   AND h.cause_type='CHAIN_EVENT'
   AND h.actor_type='SYSTEM'
   AND h.actor_user_id IS NULL
   AND h.reason IS NULL
   AND h.snapshot=expected_snapshot
   AND (
    (h.from_status='PENDING' AND h.to_status='DETECTED'
     AND h.invoice_version=2
     AND h.reason_code='V28_FINALIZED_EXACT_DETECTED')
    OR
    (h.from_status='DETECTED' AND h.to_status='CONFIRMING'
     AND h.invoice_version=3
     AND h.reason_code='V28_FINALIZED_EXACT_CONFIRMING')
    OR
    (h.from_status='CONFIRMING' AND h.to_status='PAID'
     AND h.invoice_version=4
     AND h.reason_code='V28_FINALIZED_EXACT_PAID')
   );
 IF exact_history_count<>3 OR (
  SELECT count(*) FROM payments.invoice_status_history h
  WHERE h.invoice_id=observed.invoice_id
    AND h.reason_code LIKE 'V28_FINALIZED_EXACT_%'
 )<>3 THEN
  RAISE EXCEPTION 'the three committed exact immutable history rows drifted';
 END IF;

 SELECT count(*) INTO exact_outbox_count
 FROM infra.outbox_events o
 WHERE o.aggregate_type='INVOICE'
   AND o.aggregate_id=observed.invoice_id
   AND o.event_type IN(
    'payment.detected','payment.confirming','payment.paid'
   )
   AND o.payload ? 'funding_outcome'
   AND o.payload->>'funding_outcome'='EXACT'
   AND (
    (o.event_type='payment.detected'
     AND o.aggregate_version=2
     AND o.payload->>'status'='DETECTED'
     AND (o.payload->>'invoice_version')::bigint=2)
    OR
    (o.event_type='payment.confirming'
     AND o.aggregate_version=3
     AND o.payload->>'status'='CONFIRMING'
     AND (o.payload->>'invoice_version')::bigint=3)
    OR
    (o.event_type='payment.paid'
     AND o.aggregate_version=4
     AND o.payload->>'status'='PAID'
     AND (o.payload->>'invoice_version')::bigint=4)
   );
 IF exact_outbox_count<>3 OR (
  SELECT count(*) FROM infra.outbox_events o
  WHERE o.aggregate_type='INVOICE'
    AND o.aggregate_id=observed.invoice_id
    AND o.event_type IN(
     'payment.detected','payment.confirming','payment.paid'
    )
 )<>3 THEN
  RAISE EXCEPTION 'the three committed exact immutable outbox rows drifted';
 END IF;

 -- Reconstruct the complete paid payload from durable invoice, intent,
 -- allocation and transaction facts.  Equality rejects missing or extra keys.
 IF NOT EXISTS(
  SELECT 1
  FROM infra.outbox_events o
  JOIN payments.invoices i
    ON i.id=o.aggregate_id AND o.aggregate_type='INVOICE'
  JOIN payments.payment_intents pi ON pi.id=i.payment_intent_id
  JOIN payments.payment_allocations a ON a.invoice_id=i.id
  JOIN chain.blockchain_transactions t
    ON t.id=a.blockchain_transaction_id
  WHERE i.id=observed.invoice_id
    AND o.event_type='payment.paid'
    AND o.payload=pg_catalog.jsonb_build_object(
     'match_contract_version',1,
     'payment_id',pi.payment_id,
     'invoice_no',i.invoice_no,
     'order_id',pi.external_order_id,
     'status',i.status,
     'funding_outcome',i.funding_outcome,
     'invoice_version',i.invoice_version,
     'network',i.network,
     'asset',i.asset,
     'token_contract',i.token_contract,
     'address',i.payment_address,
     'expected_amount_atomic',i.expected_amount_atomic::text,
     'received_amount_atomic',i.received_amount_atomic::text,
     'txid',t.txid,
     'event_index',t.event_index,
     'block_number',t.block_number::text,
     'block_timestamp',t.block_timestamp::text,
     'paid_at',i.paid_at::text
    )
 ) THEN
  RAISE EXCEPTION 'committed payment.paid payload is not invoice-exact';
 END IF;

 IF NOT EXISTS(
  SELECT 1 FROM chain.blockchain_transactions t
  WHERE t.id=observed.v3_transaction_id
    AND t.discovery_contract_version=3
    AND t.transaction_status='SUCCESS'
    AND t.confirmation_status='CONFIRMED'
    AND t.finality_status='SATISFIED'
    AND t.match_status='UNMATCHED'
 ) OR EXISTS(
  SELECT 1 FROM payments.payment_allocations a
  WHERE a.blockchain_transaction_id=observed.v3_transaction_id
 ) THEN
  RAISE EXCEPTION 'authoritative V3 fact no longer remains independently UNMATCHED';
 END IF;

 SELECT count(*),coalesce(sum(t.amount_atomic),0),max(i.expected_amount_atomic)
 INTO mixed_fact_count,mixed_fact_sum,invoice_expected_atomic
 FROM chain.blockchain_transactions t
 JOIN payments.invoices i ON i.id=observed.invoice_id
 WHERE t.id IN(observed.v2_transaction_id,observed.v3_transaction_id)
   AND t.chain_asset_id=i.chain_asset_id
   AND t.to_address=i.payment_address
   AND t.to_address_canonical=i.payment_address_canonical
   AND t.amount_atomic=i.expected_amount_atomic
   AND t.block_timestamp BETWEEN i.created_at AND i.expires_at
   AND t.transaction_status='SUCCESS'
   AND t.confirmation_status='CONFIRMED'
   AND t.finality_status='SATISFIED';

 IF mixed_fact_count<>2
    OR mixed_fact_sum<>2*invoice_expected_atomic THEN
  RAISE EXCEPTION 'mixed V2/V3 two-exact-fact risk witness drifted';
 END IF;
END
$post_commit_money_assertions$;

SET SESSION AUTHORIZATION sql088_matcher;
SELECT * FROM payments.process_finalized_tron_exact_matches_v1(10)
\gset replay_
RESET SESSION AUTHORIZATION;

SELECT CASE WHEN
 :'replay_scanned'::bigint=0
 AND :'replay_matched'::bigint=0
 AND :'replay_skipped'::bigint=0
 THEN 1 ELSE 1/(length(current_user)-length(current_user)) END
AS exact_matcher_replay_idempotence_assertion;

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
    OR (SELECT count(*) FROM payments.payment_allocations)<>allocations_before
 THEN
  RAISE EXCEPTION 'M52 disabled cumulative matcher contract drifted';
 END IF;

 IF to_regprocedure(
      'payments.process_paid_reconciliation_v2(integer)'
    ) IS NOT NULL
    OR to_regprocedure(
      'payments.process_paid_reconciliation_v2(uuid,integer)'
    ) IS NOT NULL
    OR EXISTS(
     SELECT 1 FROM pg_proc p
     JOIN pg_namespace n ON n.oid=p.pronamespace
     WHERE n.nspname='payments'
       AND p.proname='process_paid_reconciliation_v2'
    )
 THEN
  RAISE EXCEPTION 'M29 V2 unexpectedly exists';
 END IF;
END
$disabled_successor_capabilities$;

SET CONSTRAINTS ALL IMMEDIATE;
COMMIT;

\echo 'M56_G2_RESULT|{"abi":"schema55_v28_outbox_funding_binding_repair_commit_v3","v2_exact_commit":"REPAIR_VERIFIED","matcher_replay":"IDEMPOTENT_0_0_0","v3_original_fact":"UNMATCHED","mixed_money_risk":"BLOCKED_TWO_EXACT_FACTS_2X_EXPECTED","m52_cumulative_matcher":"DISABLED_55000","m29_v2":"ABSENT","conclusion":"REPAIR_VERIFIED","production_wiring":"MIGRATION_PATH_PRESENT_RELEASE_BLOCKED","production_readiness":"NOT_PRODUCTION_READY"}'
