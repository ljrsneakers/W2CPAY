\set ON_ERROR_STOP on
-- SQL071 validates the authoritative V3 promotion path against schema 54/55.
-- SQL049 opens the transaction and establishes the production Activation
-- exclusively through requester/reviewer/verifier capabilities.
\set sql049_continue 1
\ir 049_production_activation_attestation.sql

CREATE ROLE sql049_collector_a LOGIN;
CREATE ROLE sql049_collector_b LOGIN;
CREATE ROLE sql071_aggregator LOGIN;
CREATE ROLE sql071_promoter LOGIN;
CREATE ROLE w2cpay_finality_sql071_a_login LOGIN INHERIT;
CREATE ROLE w2cpay_finality_sql071_b_login LOGIN INHERIT;
CREATE ROLE sql071_finality_evaluator LOGIN INHERIT;
GRANT w2cpay_discovery_collector TO sql049_collector_a,sql049_collector_b;
GRANT w2cpay_discovery_aggregator TO sql071_aggregator;
GRANT w2cpay_discovery_promoter TO sql071_promoter;
GRANT w2cpay_finality_attestor TO
 w2cpay_finality_sql071_a_login,w2cpay_finality_sql071_b_login
 WITH ADMIN FALSE, INHERIT TRUE, SET FALSE;
GRANT w2cpay_watcher TO sql071_finality_evaluator;
-- M28 removed this entry point from the shared watcher capability because the
-- matcher normally invokes it under its owner boundary. This isolated fixture
-- grants only this function to the watcher-only evaluator LOGIN; no state-owner
-- membership or relation privilege is granted.
GRANT EXECUTE ON FUNCTION chain.evaluate_chain_finality_v1(uuid,bigint)
 TO sql071_finality_evaluator;

SET ROLE w2cpay_table_owner;
-- Infrastructure/configuration fixture only. No chain transaction, provenance,
-- Invoice, Allocation, observation, aggregation, or promotion fact is inserted.
INSERT INTO pricing.currencies(
 id,code,kind,name,display_decimals,calculation_decimals
) VALUES(
 '68000000-0000-7000-8000-000000000001','USDT','CRYPTO','SQL071',6,6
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
 id,merchant_no,name,default_pricing_currency_id,status,version
) VALUES(
 '68000000-0000-7000-8000-000000000003','SQL071','SQL071',
 '68000000-0000-7000-8000-000000000001','ACTIVE',1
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
UPDATE wallet.wallets SET health_status='HEALTHY',ownership_status='VERIFIED',
 ownership_verified_at=statement_timestamp()-interval '1 day',ownership_method='SIGNATURE',
 compliance_status='CLEAR',compliance_checked_at=statement_timestamp(),
 compliance_valid_until=statement_timestamp()+interval '1 day',daily_limit=1000000,
 minimum_amount=0.000001,maximum_amount=1000000,max_pending_count=100,current_pending_count=0
WHERE id='68000000-0000-7000-8000-000000000004';
INSERT INTO merchant.stores(id,merchant_id,store_no,name,domain,status,
 default_pricing_currency_id,matching_mode,invoice_ttl_seconds,late_payment_window_seconds,version)
VALUES('71000000-0000-7000-8000-000000000006','68000000-0000-7000-8000-000000000003',
 'SQL071','SQL071','sql071.invalid','ACTIVE','68000000-0000-7000-8000-000000000001',
 'SHARED_EXACT',900,86400,1);
INSERT INTO merchant.api_keys(id,issuance_id,merchant_id,store_id,key_id,
 secret_envelope_version,secret_ciphertext,secret_nonce,secret_key_version,
 secret_hash,secret_fingerprint,permissions,allowed_ips,status,version)
VALUES('71000000-0000-7000-8000-000000000007','71000000-0000-7000-8000-000000000008',
 '68000000-0000-7000-8000-000000000003','71000000-0000-7000-8000-000000000006',
 'w2c_pk_live_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',1,decode(repeat('41',71),'hex'),
 decode(repeat('42',12),'hex'),1,decode(repeat('43',32),'hex'),repeat('43',8),
 ARRAY['payment_intent.create']::text[],ARRAY[]::cidr[],'ACTIVE',1);
INSERT INTO wallet.store_wallets(store_id,wallet_id,status) VALUES(
 '71000000-0000-7000-8000-000000000006','68000000-0000-7000-8000-000000000004','ACTIVE');
INSERT INTO payments.store_amount_suffix_policies(id,store_id,chain_asset_id,
 config_version,suffix_min_atomic,suffix_max_atomic,suffix_step_atomic,
 soft_limit,hard_limit,status)
VALUES('71000000-0000-7000-8000-000000000009','71000000-0000-7000-8000-000000000006',
 '68000000-0000-7000-8000-000000000002',1,1,3,1,2,3,'ACTIVE');
INSERT INTO pricing.exchange_rate_pairs(id,pricing_currency_id,payment_chain_asset_id,
 min_rate,max_rate,max_quote_age_seconds,min_source_count,max_source_deviation_bps,
 max_total_markup_bps,quote_commit_margin_seconds,status,config_version)
VALUES('71000000-0000-7000-8000-00000000000a','68000000-0000-7000-8000-000000000001',
 '68000000-0000-7000-8000-000000000002',0.9,1.1,300,1,0,1000,5,'ACTIVE',1);
INSERT INTO chain.chain_providers(
 id,provider_group_id,provider_code,display_name,provider_type,purpose
) VALUES
('68000000-0000-7000-8000-00000000001a','49100000-0000-7000-8000-00000000000a','SQL071_A','A','TRON_HTTP_API','BOTH'),
('68000000-0000-7000-8000-00000000001b','49100000-0000-7000-8000-00000000000b','SQL071_B','B','TRON_HTTP_API','BOTH');
INSERT INTO chain.chain_provider_endpoints(
 id,provider_id,endpoint_code,host,auth_scheme,credential_secret_ref,
 credential_fingerprint_sha256
) VALUES
('68000000-0000-7000-8000-00000000002a','68000000-0000-7000-8000-00000000001a','SQL071_A','a.sql071.invalid','API_KEY_HEADER','vault://sql071/a',decode(repeat('32',32),'hex')),
('68000000-0000-7000-8000-00000000002b','68000000-0000-7000-8000-00000000001b','SQL071_B','b.sql071.invalid','API_KEY_HEADER','vault://sql071/b',decode(repeat('42',32),'hex'));
INSERT INTO chain.chain_discovery_aggregator_bindings_v3(
 login_role_name,aggregator_identity_sha256,deployment_control_sha256
) VALUES('sql071_aggregator',decode(repeat('81',32),'hex'),decode(repeat('82',32),'hex'));
INSERT INTO chain.chain_discovery_promoter_bindings_v1(
 login_role_name,promoter_identity_sha256,deployment_control_sha256
) VALUES('sql071_promoter',decode(repeat('83',32),'hex'),decode(repeat('84',32),'hex'));
INSERT INTO chain.chain_finality_attestor_principals(
 login_role_name,provider_group_id,provider_group_config_version,status
) VALUES
('w2cpay_finality_sql071_a_login','49100000-0000-7000-8000-00000000000a',1,'ACTIVE'),
('w2cpay_finality_sql071_b_login','49100000-0000-7000-8000-00000000000b',1,'ACTIVE');
INSERT INTO chain.chain_finality_collector_bindings(
 login_role_name,provider_group_id,provider_group_config_version,
 provider_manifest_id,provider_manifest_version,collector_identity_sha256,
 credential_fingerprint_sha256,deployment_control_sha256,status
) VALUES
('w2cpay_finality_sql071_a_login','49100000-0000-7000-8000-00000000000a',1,
 '49100000-0000-7000-8000-00000000003a',1,decode(repeat('91',32),'hex'),
 decode(repeat('32',32),'hex'),decode(repeat('93',32),'hex'),'ACTIVE'),
('w2cpay_finality_sql071_b_login','49100000-0000-7000-8000-00000000000b',1,
 '49100000-0000-7000-8000-00000000003b',1,decode(repeat('a1',32),'hex'),
 decode(repeat('42',32),'hex'),decode(repeat('a3',32),'hex'),'ACTIVE');
RESET ROLE;

-- Schema-54 exposes no compliance-ingestion capability; this is prerequisite
-- evidence setup under the table owner, matching the established SQL031 fixture.
SET ROLE w2cpay_table_owner;
INSERT INTO wallet.wallet_compliance_checks(id,wallet_id,check_type,result,
 provider,trust_domain,block_number,block_hash,evidence_hash,checked_at,valid_until)
VALUES('71000000-0000-7000-8000-00000000000b','68000000-0000-7000-8000-000000000004',
 'TETHER_BLACKLIST','CLEAR','SQL071_COMPLIANCE','compliance.sql071.invalid',98000000,
 '0000000005d75c80'||repeat('71',24),decode(repeat('75',32),'hex'),
 date_trunc('milliseconds',statement_timestamp()),
 date_trunc('milliseconds',statement_timestamp()+interval '1 day'));
RESET ROLE;

SELECT infra.uuid_v7() AS payment_lease_owner,infra.uuid_v7() AS intent_id,
 infra.uuid_v7() AS invoice_id,infra.uuid_v7() AS quote_id \gset
SELECT m.version AS merchant_version,s.version AS store_version,k.version AS api_key_version,
 m.status AS merchant_status,s.status AS store_status,k.status AS key_status,
 ('payment_intent.create'=ANY(k.permissions))::text AS key_permission
FROM merchant.merchants m JOIN merchant.stores s ON s.merchant_id=m.id
JOIN merchant.api_keys k ON k.store_id=s.id
WHERE m.id='68000000-0000-7000-8000-000000000003' \gset
\echo SQL071-versions merchant=:merchant_version/:merchant_status store=:store_version/:store_status key=:api_key_version/:key_status permission=:key_permission
SET SESSION AUTHORIZATION w2cpay_api;
SELECT result_status AS quote_status,result_rate_pair_id AS quote_pair_id,
 result_pair_config_version AS quote_pair_version,result_rate AS quote_rate,
 result_source_name AS quote_source,result_source_rates AS quote_sources,
 result_source_observed_at AS quote_observed,result_source_valid_until AS quote_valid,
 result_quote_expires_at AS quote_expires,
 result_platform_markup_bps AS quote_platform_markup,
 result_merchant_markup_bps AS quote_merchant_markup,
 result_store_markup_bps AS quote_store_markup,result_rounding_mode AS quote_rounding,
 result_calculated_payment_amount AS quote_payment_amount
FROM pricing.prepare_payment_intent_quote_candidate_v1(
 '68000000-0000-7000-8000-000000000003','71000000-0000-7000-8000-000000000006',
 :'merchant_version',:'store_version','USDT',1,'TRON','USDT') \gset
\echo SQL071-quote status=:quote_status
SELECT result_status AS payment_claim_status,
 result_lease_generation AS payment_claim_generation
FROM payments.claim_payment_intent_v1(
 '71000000-0000-7000-8000-000000000007','68000000-0000-7000-8000-000000000003',
 '71000000-0000-7000-8000-000000000006',:'api_key_version',:'merchant_version',:'store_version','ORDER-SQL071',
 decode(repeat('71',32),'hex'),repeat('7',64)::char(64),:'payment_lease_owner',60
) \gset
\echo SQL071-payment-claim status=:payment_claim_status generation-present=:{?payment_claim_generation}
SELECT result_status AS payment_create_status
FROM payments.create_payment_intent_v1(
 '71000000-0000-7000-8000-000000000007','68000000-0000-7000-8000-000000000003',
 '71000000-0000-7000-8000-000000000006',:'api_key_version',:'merchant_version',:'store_version','ORDER-SQL071',
 decode(repeat('71',32),'hex'),repeat('7',64)::char(64),:'payment_lease_owner',
 :'payment_claim_generation',:'intent_id','pi_01K07100000000000000000000',
 :'invoice_id','inv_01K07100000000000000000000',:'quote_id','q_01K07100000000000000000000',
 'USDT',1,'TRON','USDT','SQL071 authoritative order',NULL,NULL,0,'{}'::jsonb,
 '203.0.113.71'::inet,:'quote_pair_id',:'quote_pair_version',:'quote_rate',:'quote_source',
 :'quote_sources'::jsonb,:'quote_observed',:'quote_valid',:'quote_expires',
 :'quote_platform_markup',:'quote_merchant_markup',:'quote_store_markup',:'quote_rounding',
 :'quote_payment_amount',
 decode(repeat('72',32),'hex'),decode(repeat('73',32),'hex'),decode(repeat('74',12),'hex'),1
) \gset
\echo SQL071-payment-create status=:payment_create_status
SELECT CASE WHEN :'quote_status'='OK' AND :'payment_claim_status'='CLAIMED'
 AND :'payment_create_status'='CREATED' THEN 1
 ELSE 1/(length(current_user)-length(current_user)) END
 AS authoritative_payment_entrypoint_assertion;
RESET SESSION AUTHORIZATION;
SELECT i.expected_amount_atomic::text AS authoritative_expected_atomic,
 encode(i.payment_address_canonical,'hex') AS authoritative_address_canonical,
 i.payment_address AS authoritative_payment_address,
 i.created_at::text AS authoritative_invoice_created,i.expires_at::text AS authoritative_invoice_expires,
 to_char(date_trunc('milliseconds',i.created_at+interval '1 second'),'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"') AS authoritative_block_timestamp
FROM payments.invoices i WHERE i.id=:'invoice_id' \gset
-- The canonical on-chain timestamp is invoice.created_at + 1s; wait until it
-- is no longer future evidence before authoritative collectors observe it.
SELECT pg_sleep(1.1);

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
CREATE TEMP TABLE sql071_wire AS SELECT
 jsonb_build_object(
  'scan_from_block',:'a_from'::bigint,
  'scan_through_block',:'a_through'::bigint,
  'blocks',jsonb_build_array(jsonb_build_object(
   'number',:'a_from'::bigint,'hash',:'block_hash',
   'parent_hash',repeat('b',64),
   'timestamp',:'authoritative_block_timestamp'
  ))) manifest,
 jsonb_build_object('transfers',jsonb_build_array(jsonb_build_object(
  'block_number',:'a_from'::bigint,'txid',repeat('6',64),'event_index',0,
  'contract','TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t',
  'from','T222222222222222222222222222222222',
  'to',:'authoritative_payment_address',
  'amount_atomic',:'authoritative_expected_atomic',
  'from_address_canonical','412222222222222222222222222222222222222222',
  'to_address_canonical',:'authoritative_address_canonical',
  'transaction_status','SUCCESS'
))) events;
GRANT SELECT ON sql071_wire TO sql049_collector_a,sql049_collector_b;

SET SESSION AUTHORIZATION sql049_collector_a;
SELECT * FROM chain.submit_tron_discovery_observation_v3(
 :'a_window','68000000-0000-7000-8000-0000000000a1',:'a_generation',
 (SELECT manifest FROM sql071_wire),(SELECT events FROM sql071_wire),statement_timestamp()
);
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION sql049_collector_b;
SELECT * FROM chain.submit_tron_discovery_observation_v3(
 :'b_window','68000000-0000-7000-8000-0000000000b1',:'b_generation',
 (SELECT manifest FROM sql071_wire),(SELECT events FROM sql071_wire),statement_timestamp()
);
RESET SESSION AUTHORIZATION;

SET SESSION AUTHORIZATION sql071_aggregator;
SELECT result_aggregation_id aggregation_id,result_lease_generation aggregation_generation
FROM chain.claim_tron_discovery_aggregation_v3(
 '68000000-0000-7000-8000-0000000000c1',30
) \gset
SELECT * FROM chain.commit_tron_discovery_aggregation_v3(
 :'aggregation_id','68000000-0000-7000-8000-0000000000c1',:'aggregation_generation'
);
RESET SESSION AUTHORIZATION;

SET SESSION AUTHORIZATION sql071_promoter;
SELECT result_promotion_id promotion_id,result_lease_generation promotion_generation
FROM chain.claim_tron_discovery_promotion_v1(
 '68000000-0000-7000-8000-0000000000d1',30
) \gset
SELECT * FROM chain.commit_tron_discovery_promotion_v1(
 :'promotion_id','68000000-0000-7000-8000-0000000000d1',:'promotion_generation'
);
RESET SESSION AUTHORIZATION;

SELECT id AS finality_tx_id,block_timestamp AS finality_block_timestamp
FROM chain.blockchain_transactions WHERE txid=repeat('6',64) \gset

SET SESSION AUTHORIZATION w2cpay_finality_sql071_a_login;
SELECT * FROM chain.claim_chain_finality_probes_v1(
 '70000000-0000-7000-8000-0000000000a1',120,1
) \gset fa_
SELECT * FROM chain.ingest_chain_finality_attestation_v1(
 :'fa_result_blockchain_transaction_id',:'fa_result_policy_version',
 '70000000-0000-7000-8000-0000000000a1',:'fa_result_lease_generation',
 'sql071-finality-a','PRESENT',:'fa_result_expected_network_identity',
 98000010,encode(int8send(98000010)||decode(repeat('c1',24),'hex'),'hex'),
 98000005,encode(int8send(98000005)||decode(repeat('d1',24),'hex'),'hex'),
 :'fa_result_block_number',:'fa_result_block_hash',:'fa_result_block_timestamp',
 :'fa_result_txid',:'fa_result_event_index',true,
 decode('ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef','hex'),
 :'fa_result_token_contract',:'fa_result_token_contract_canonical',
 :'fa_result_from_address_canonical',:'fa_result_to_address_canonical',
 :'fa_result_amount_atomic',decode(repeat('51',32),'hex'),decode(repeat('52',32),'hex'),
 clock_timestamp()
) \gset fai_
SELECT * FROM chain.complete_chain_finality_probe_v1(
 :'fa_result_blockchain_transaction_id',:'fa_result_policy_version',
 '70000000-0000-7000-8000-0000000000a1',:'fa_result_lease_generation',
 'SUCCESS',NULL,10
);
RESET SESSION AUTHORIZATION;

SET SESSION AUTHORIZATION sql071_finality_evaluator;
SELECT * FROM chain.evaluate_chain_finality_v1(:'finality_tx_id',0) \gset fone_
RESET SESSION AUTHORIZATION;

SET SESSION AUTHORIZATION w2cpay_finality_sql071_b_login;
SELECT * FROM chain.claim_chain_finality_probes_v1(
 '70000000-0000-7000-8000-0000000000b1',120,1
) \gset fb_
SELECT * FROM chain.ingest_chain_finality_attestation_v1(
 :'fb_result_blockchain_transaction_id',:'fb_result_policy_version',
 '70000000-0000-7000-8000-0000000000b1',:'fb_result_lease_generation',
 'sql071-finality-b','PRESENT',:'fb_result_expected_network_identity',
 98000020,encode(int8send(98000020)||decode(repeat('c2',24),'hex'),'hex'),
 98000008,encode(int8send(98000008)||decode(repeat('d2',24),'hex'),'hex'),
 :'fb_result_block_number',:'fb_result_block_hash',:'fb_result_block_timestamp',
 :'fb_result_txid',:'fb_result_event_index',true,
 decode('ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef','hex'),
 :'fb_result_token_contract',:'fb_result_token_contract_canonical',
 :'fb_result_from_address_canonical',:'fb_result_to_address_canonical',
 :'fb_result_amount_atomic',decode(repeat('61',32),'hex'),decode(repeat('62',32),'hex'),
 clock_timestamp()
) \gset fbi_
SELECT * FROM chain.complete_chain_finality_probe_v1(
 :'fb_result_blockchain_transaction_id',:'fb_result_policy_version',
 '70000000-0000-7000-8000-0000000000b1',:'fb_result_lease_generation',
 'SUCCESS',NULL,10
);
RESET SESSION AUTHORIZATION;

SET SESSION AUTHORIZATION sql071_finality_evaluator;
SELECT * FROM chain.evaluate_chain_finality_v1(
 :'finality_tx_id',:'fone_result_decision_version'
) \gset ftwo_
RESET SESSION AUTHORIZATION;

\echo finality-statuses A=:fai_result_status one=:fone_result_decision_status B=:fbi_result_status two=:ftwo_result_decision_status
SELECT id,finality_status,confirmation_status,finality_decision_id,
 :'ftwo_result_decision_id'::uuid AS expected_decision,
 (SELECT count(*) FROM payments.payment_allocations) AS allocation_count
FROM chain.blockchain_transactions WHERE id=:'finality_tx_id';
SELECT CASE WHEN
 :'fai_result_status'='INGESTED' AND :'fbi_result_status'='INGESTED'
 AND :'fone_result_decision_status'='PENDING'
 AND :'ftwo_result_decision_status'='SATISFIED'
 AND EXISTS(SELECT 1 FROM chain.blockchain_transactions
  WHERE id=:'finality_tx_id' AND finality_status='SATISFIED'
    AND confirmation_status='CONFIRMED'
    AND finality_decision_id=:'ftwo_result_decision_id')
 AND NOT EXISTS(SELECT 1 FROM payments.payment_allocations)
 THEN 1 ELSE 1/(length(current_user)-length(current_user))
 END AS authoritative_finality_assertion;

CREATE TEMP TABLE sql071_authority_ids AS SELECT
 :'intent_id'::uuid AS intent_id,:'invoice_id'::uuid AS invoice_id,
 :'finality_tx_id'::uuid AS transaction_id,repeat('6',64)::varchar AS txid;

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
  JOIN chain.chain_finality_decisions d
    ON d.id=t.finality_decision_id AND d.blockchain_transaction_id=t.id
   AND d.status='SATISFIED'
  WHERE t.txid=repeat('6',64)
    AND t.discovery_contract_version=3
    AND t.raw_response_digest_sha256 IS NULL
    AND t.finality_status='SATISFIED'
    AND t.confirmation_status='CONFIRMED'
    AND t.match_status='UNMATCHED'
 ) THEN RAISE EXCEPTION 'authoritative V3 promotion/provenance fixture failed'; END IF;
 IF EXISTS(SELECT 1 FROM payments.payment_allocations) THEN
  RAISE EXCEPTION 'read-only fixture changed allocations';
 END IF;
 IF NOT EXISTS(
  SELECT 1
  FROM sql071_authority_ids ids
  JOIN payments.payment_intents pi ON pi.id=ids.intent_id
  JOIN payments.invoices i ON i.id=ids.invoice_id
   AND i.id=pi.current_invoice_id AND i.payment_intent_id=pi.id
  JOIN merchant.merchants m ON m.id=pi.merchant_id AND m.id=i.merchant_id
  JOIN merchant.stores s ON s.merchant_id=m.id AND s.status='ACTIVE'
   AND s.id=pi.store_id AND s.id=i.store_id
  JOIN wallet.wallets w ON w.id=i.wallet_id AND w.merchant_id=m.id
   AND w.status='ACTIVE' AND w.health_status='HEALTHY'
   AND w.ownership_status='VERIFIED'
   AND i.payment_address=w.address
   AND i.payment_address_canonical=w.address_canonical
  JOIN wallet.wallet_compliance_checks wc ON wc.wallet_id=w.id
   AND wc.result='CLEAR' AND wc.valid_until>statement_timestamp()
   AND NOT EXISTS(SELECT 1 FROM wallet.wallet_compliance_checks newer
    WHERE newer.wallet_id=w.id AND (newer.checked_at,newer.id)>(wc.checked_at,wc.id))
  JOIN wallet.store_wallets sw ON sw.store_id=s.id AND sw.wallet_id=w.id AND sw.status='ACTIVE'
  JOIN chain.chain_assets ca ON ca.id=i.chain_asset_id AND ca.id=w.chain_asset_id
   AND ca.network='TRON' AND ca.chain_id='mainnet' AND ca.asset_code='USDT'
   AND ca.token_standard='TRC20'
   AND ca.contract_address='TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t'
   AND ca.contract_address_canonical=decode('41a614f803b6fd780986a42c78ec9c7f77e6ded13c','hex')
   AND ca.decimals=6
  JOIN payments.invoice_amount_reservations r ON r.invoice_id=i.id
   AND r.store_id=s.id AND r.wallet_id=w.id AND r.chain_asset_id=ca.id
   AND r.expected_amount_atomic=i.expected_amount_atomic AND r.released_at IS NULL
   AND r.base_amount_atomic=i.base_amount_atomic AND r.suffix_scale=i.asset_decimals
   AND r.expires_at>=i.expires_at AND r.reuse_after>=i.matching_until
   AND r.reuse_after>=i.reuse_after
  JOIN payments.store_amount_suffix_policies sp ON sp.store_id=s.id
   AND sp.chain_asset_id=ca.id AND sp.config_version=r.suffix_config_version
   AND sp.status='ACTIVE'
   AND (r.expected_amount_atomic-r.base_amount_atomic)
       BETWEEN sp.suffix_min_atomic AND sp.suffix_max_atomic
   AND r.expected_amount_atomic=r.base_amount_atomic+sp.suffix_min_atomic
      +(r.suffix_units*sp.suffix_step_atomic)
  JOIN chain.blockchain_transactions t ON t.id=ids.transaction_id
   AND t.txid=ids.txid AND t.chain_asset_id=ca.id
   AND t.to_address=i.payment_address
   AND t.to_address_canonical=i.payment_address_canonical
   AND t.amount_atomic=i.expected_amount_atomic
   AND t.block_timestamp BETWEEN i.created_at AND i.expires_at
   AND t.finality_status='SATISFIED' AND t.confirmation_status='CONFIRMED'
  JOIN chain.chain_discovery_transaction_provenance_v1 p ON p.blockchain_transaction_id=t.id
   AND p.activation_attribution='EXACT'
  JOIN chain.chain_discovery_aggregations_v3 ag ON ag.id=p.aggregation_id AND ag.status='COMMITTED'
  JOIN chain.chain_discovery_promotions_v1 pr ON pr.aggregation_id=ag.id
   AND pr.status='PROMOTED' AND pr.activation_attestation_id=p.activation_attestation_id
  JOIN chain.chain_finality_decisions fd ON fd.id=t.finality_decision_id
   AND fd.blockchain_transaction_id=t.id AND fd.status='SATISFIED'
  WHERE m.status='ACTIVE' AND ca.status='ACTIVE' AND i.status='PENDING'
    AND i.network=ca.network AND i.asset=ca.asset_code
    AND i.token_contract=ca.contract_address AND i.asset_decimals=ca.decimals
 ) THEN RAISE EXCEPTION 'SQL071 authoritative invoice funding graph is incomplete'; END IF;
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

\if :{?sql071_continue}
\echo 'SQL071 authoritative PaymentIntent to V3 dual-provider finality funding fixture: CONTINUED'
\else
ROLLBACK;
\echo 'SQL071 authoritative PaymentIntent to V3 dual-provider finality funding fixture: PASS'
\endif
