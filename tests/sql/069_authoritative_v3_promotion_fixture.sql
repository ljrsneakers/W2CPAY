\set ON_ERROR_STOP on
-- SQL069 validates the authoritative V3 promotion path against schema 54.
-- SQL049 opens the transaction and establishes the production Activation
-- exclusively through requester/reviewer/verifier capabilities.
\set sql049_continue 1
\ir 049_production_activation_attestation.sql

CREATE ROLE sql049_collector_a LOGIN;
CREATE ROLE sql049_collector_b LOGIN;
CREATE ROLE sql069_aggregator LOGIN;
CREATE ROLE sql069_promoter LOGIN;
GRANT w2cpay_discovery_collector TO sql049_collector_a,sql049_collector_b;
GRANT w2cpay_discovery_aggregator TO sql069_aggregator;
GRANT w2cpay_discovery_promoter TO sql069_promoter;

SET ROLE w2cpay_table_owner;
-- Infrastructure/configuration fixture only. No chain transaction, provenance,
-- Invoice, Allocation, observation, aggregation, or promotion fact is inserted.
INSERT INTO pricing.currencies(
 id,code,kind,name,display_decimals,calculation_decimals
) VALUES(
 '68000000-0000-7000-8000-000000000001','T68','CRYPTO','SQL069',6,6
);
INSERT INTO chain.chain_assets(
 id,currency_id,network,chain_id,asset_code,token_standard,
 contract_address,contract_address_canonical,decimals,finality_policy
) VALUES(
 '68000000-0000-7000-8000-000000000002',
 '68000000-0000-7000-8000-000000000001','TRON','mainnet','USDT','TRC20',
 'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t',
 decode('41a614f803b6fd780986a42c78ec9c7f77e6ded13c','hex'),6,'SOLIDIFIED'
);
INSERT INTO chain.chain_finality_policies(chain_asset_id)
VALUES('68000000-0000-7000-8000-000000000002');
INSERT INTO chain.chain_scan_cursors(
 chain_asset_id,scanner_name,start_block_number,next_block_number
) VALUES(
 '68000000-0000-7000-8000-000000000002',
 'TRON_USDT_DUAL_RECEIPTS_V2',98000000,98000000
);
INSERT INTO merchant.merchants(
 id,merchant_no,name,default_pricing_currency_id
) VALUES(
 '68000000-0000-7000-8000-000000000003','SQL069','SQL069',
 '68000000-0000-7000-8000-000000000001'
);
INSERT INTO wallet.wallets(
 id,merchant_id,chain_asset_id,network,asset,address,address_canonical,status
) VALUES(
 '68000000-0000-7000-8000-000000000004',
 '68000000-0000-7000-8000-000000000003',
 '68000000-0000-7000-8000-000000000002','TRON','USDT',
 'T111111111111111111111111111111111',
 decode('411111111111111111111111111111111111111111','hex'),'ACTIVE'
);
INSERT INTO chain.chain_providers(
 id,provider_group_id,provider_code,display_name,provider_type,purpose
) VALUES
('68000000-0000-7000-8000-00000000001a','49100000-0000-7000-8000-00000000000a','SQL069_A','A','TRON_HTTP_API','BOTH'),
('68000000-0000-7000-8000-00000000001b','49100000-0000-7000-8000-00000000000b','SQL069_B','B','TRON_HTTP_API','BOTH');
INSERT INTO chain.chain_provider_endpoints(
 id,provider_id,endpoint_code,host,auth_scheme,credential_secret_ref,
 credential_fingerprint_sha256
) VALUES
('68000000-0000-7000-8000-00000000002a','68000000-0000-7000-8000-00000000001a','SQL069_A','a.sql069.invalid','API_KEY_HEADER','vault://sql069/a',decode(repeat('32',32),'hex')),
('68000000-0000-7000-8000-00000000002b','68000000-0000-7000-8000-00000000001b','SQL069_B','b.sql069.invalid','API_KEY_HEADER','vault://sql069/b',decode(repeat('42',32),'hex'));
INSERT INTO chain.chain_discovery_aggregator_bindings_v3(
 login_role_name,aggregator_identity_sha256,deployment_control_sha256
) VALUES('sql069_aggregator',decode(repeat('81',32),'hex'),decode(repeat('82',32),'hex'));
INSERT INTO chain.chain_discovery_promoter_bindings_v1(
 login_role_name,promoter_identity_sha256,deployment_control_sha256
) VALUES('sql069_promoter',decode(repeat('83',32),'hex'),decode(repeat('84',32),'hex'));
RESET ROLE;

SET SESSION AUTHORIZATION sql049_collector_a;
SELECT result_window_id a_window,result_lease_generation a_generation,
 result_scan_from_block a_from,result_scan_through_block a_through
FROM chain.claim_tron_discovery_window_v3(
 'TRON_USDT_INDEPENDENT_V3','68000000-0000-7000-8000-0000000000a1',30,1
) \gset
RESET SESSION AUTHORIZATION;

SET SESSION AUTHORIZATION sql049_collector_b;
SELECT result_window_id b_window,result_lease_generation b_generation,
 result_scan_from_block b_from,result_scan_through_block b_through
FROM chain.claim_tron_discovery_window_v3(
 'TRON_USDT_INDEPENDENT_V3','68000000-0000-7000-8000-0000000000b1',30,1
) \gset
RESET SESSION AUTHORIZATION;

\set block_hash 0000000005d75c80aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
CREATE TEMP TABLE sql069_wire AS SELECT
 jsonb_build_object(
  'scan_from_block',:'a_from'::bigint,
  'scan_through_block',:'a_through'::bigint,
  'blocks',jsonb_build_array(jsonb_build_object(
   'number',:'a_from'::bigint,'hash',:'block_hash',
   'parent_hash',repeat('b',64),
   'timestamp',to_char(date_trunc('second',statement_timestamp()-interval '1 minute'),'YYYY-MM-DD"T"HH24:MI:SS"Z"')
  ))) manifest,
 jsonb_build_object('transfers',jsonb_build_array(jsonb_build_object(
  'block_number',:'a_from'::bigint,'txid',repeat('6',64),'event_index',0,
  'contract','TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t',
  'from','T222222222222222222222222222222222',
  'to','T111111111111111111111111111111111',
  'amount_atomic','1000000',
  'from_address_canonical','412222222222222222222222222222222222222222',
  'to_address_canonical','411111111111111111111111111111111111111111',
  'transaction_status','SUCCESS'
))) events;
GRANT SELECT ON sql069_wire TO sql049_collector_a,sql049_collector_b;

SET SESSION AUTHORIZATION sql049_collector_a;
SELECT * FROM chain.submit_tron_discovery_observation_v3(
 :'a_window','68000000-0000-7000-8000-0000000000a1',:'a_generation',
 (SELECT manifest FROM sql069_wire),(SELECT events FROM sql069_wire),statement_timestamp()
);
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION sql049_collector_b;
SELECT * FROM chain.submit_tron_discovery_observation_v3(
 :'b_window','68000000-0000-7000-8000-0000000000b1',:'b_generation',
 (SELECT manifest FROM sql069_wire),(SELECT events FROM sql069_wire),statement_timestamp()
);
RESET SESSION AUTHORIZATION;

SET SESSION AUTHORIZATION sql069_aggregator;
SELECT result_aggregation_id aggregation_id,result_lease_generation aggregation_generation
FROM chain.claim_tron_discovery_aggregation_v3(
 '68000000-0000-7000-8000-0000000000c1',30
) \gset
SELECT * FROM chain.commit_tron_discovery_aggregation_v3(
 :'aggregation_id','68000000-0000-7000-8000-0000000000c1',:'aggregation_generation'
);
RESET SESSION AUTHORIZATION;

SET SESSION AUTHORIZATION sql069_promoter;
SELECT result_promotion_id promotion_id,result_lease_generation promotion_generation
FROM chain.claim_tron_discovery_promotion_v1(
 '68000000-0000-7000-8000-0000000000d1',30
) \gset
SELECT * FROM chain.commit_tron_discovery_promotion_v1(
 :'promotion_id','68000000-0000-7000-8000-0000000000d1',:'promotion_generation'
);
RESET SESSION AUTHORIZATION;

DO $assert$
BEGIN
 IF (SELECT count(*) FROM information_schema.columns
     WHERE table_schema='payments' AND table_name='payment_allocations'
       AND column_name IN(
         'discovery_evidence_contract_version',
         'discovery_provenance_transaction_id',
         'discovery_aggregation_id',
         'discovery_promotion_id',
         'activation_attestation_id'
       )) <> 5 THEN
  RAISE EXCEPTION 'M54 allocation evidence columns are incomplete';
 END IF;
 IF NOT EXISTS(
  SELECT 1
  FROM chain.blockchain_transactions t
  JOIN chain.chain_discovery_transaction_provenance_v1 p
    ON p.blockchain_transaction_id=t.id
   AND p.activation_attribution='EXACT'
   AND p.canonical_evidence_sha256=t.canonical_evidence_digest_sha256
  JOIN chain.chain_discovery_promotions_v1 pr
    ON pr.aggregation_id=p.aggregation_id
   AND pr.status='PROMOTED'
   AND pr.activation_attestation_id=p.activation_attestation_id
  WHERE t.txid=repeat('6',64)
    AND t.discovery_contract_version=3
    AND t.raw_response_digest_sha256 IS NULL
    AND t.finality_status='PENDING'
    AND t.match_status='UNMATCHED'
 ) THEN RAISE EXCEPTION 'authoritative V3 promotion/provenance fixture failed'; END IF;
 IF EXISTS(SELECT 1 FROM payments.payment_allocations) THEN
  RAISE EXCEPTION 'read-only fixture changed allocations';
 END IF;
END
$assert$;

DO $assert_mutator_disabled$
BEGIN
 BEGIN
  PERFORM * FROM payments.process_finalized_tron_cumulative_matches_v2(1);
  RAISE EXCEPTION 'M52 mutator unexpectedly returned';
 EXCEPTION
  WHEN SQLSTATE '55000' THEN NULL;
 END;
 IF EXISTS(SELECT 1 FROM payments.payment_allocations) THEN
  RAISE EXCEPTION 'disabled mutator changed allocations';
 END IF;
END
$assert_mutator_disabled$;

ROLLBACK;
\echo 'SQL069 authoritative Activation to V3 promotion and M54 fail-closed fixture: PASS'
