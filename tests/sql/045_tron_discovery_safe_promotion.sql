\set ON_ERROR_STOP on
BEGIN;

DO $contract$ DECLARE d text; BEGIN
 PERFORM 'chain.claim_tron_discovery_promotion_v1(uuid,integer)'::regprocedure;
 PERFORM 'chain.commit_tron_discovery_promotion_v1(uuid,uuid,bigint)'::regprocedure;
 IF has_table_privilege('w2cpay_discovery_promoter','chain.blockchain_transactions','INSERT') OR has_table_privilege('w2cpay_discovery_promoter','payments.invoices','UPDATE') OR has_table_privilege('w2cpay_discovery_promoter','payments.payment_allocations','INSERT') THEN RAISE EXCEPTION 'promoter received direct money-state privilege'; END IF;
 d:=pg_get_functiondef('chain.commit_tron_discovery_promotion_v1(uuid,uuid,bigint)'::regprocedure);
 IF d NOT LIKE '%status=''COMMITTED''%' OR d NOT LIKE '%chain_provider_manifest_revocations%' OR d NOT LIKE '%raw_response_digest_sha256%NULL%' OR d NOT LIKE '%transaction_status''<>''SUCCESS%' OR d NOT LIKE '%status=''ACTIVE'' FOR UPDATE%' OR d LIKE '%payments.invoices%' OR d LIKE '%payment_allocations%' OR d LIKE '%webhook%' THEN RAISE EXCEPTION 'promotion safety contract missing'; END IF;
END $contract$;

DO $strict_timestamp_attacks$ BEGIN
 BEGIN PERFORM chain.parse_tron_discovery_timestamp_v3('2026-08-01 00:00:00+00'); RAISE EXCEPTION 'non-RFC3339 timestamp accepted'; EXCEPTION WHEN invalid_parameter_value THEN NULL; END;
 BEGIN PERFORM chain.parse_tron_discovery_timestamp_v3('2026-02-31T00:00:00Z'); RAISE EXCEPTION 'nonexistent calendar date accepted'; EXCEPTION WHEN datetime_field_overflow OR invalid_parameter_value THEN NULL; END;
 IF chain.parse_tron_discovery_timestamp_v3('2026-08-01T00:00:00.123Z')<>'2026-08-01 00:00:00.123+00'::timestamptz THEN RAISE EXCEPTION 'canonical timestamp changed'; END IF;
END $strict_timestamp_attacks$;

CREATE ROLE sql045_promoter LOGIN;
CREATE ROLE sql045_unbound LOGIN;
GRANT w2cpay_discovery_promoter TO sql045_promoter,sql045_unbound;

SET ROLE w2cpay_table_owner;
INSERT INTO chain.chain_discovery_promoter_bindings_v1(login_role_name,promoter_identity_sha256,deployment_control_sha256) VALUES('sql045_promoter',decode(repeat('91',32),'hex'),decode(repeat('92',32),'hex'));
INSERT INTO pricing.currencies(id,code,kind,name,display_decimals,calculation_decimals) VALUES('45000000-0000-7000-8000-000000000001','T45','CRYPTO','SQL045',6,6);
INSERT INTO chain.chain_assets(id,currency_id,network,chain_id,asset_code,token_standard,contract_address,contract_address_canonical,decimals,finality_policy) VALUES('45000000-0000-7000-8000-000000000002','45000000-0000-7000-8000-000000000001','TRON','mainnet','USDT','TRC20','TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t',decode('41a614f803b6fd780986a42c78ec9c7f77e6ded13c','hex'),6,'SOLIDIFIED');
INSERT INTO chain.chain_finality_policies(chain_asset_id) VALUES('45000000-0000-7000-8000-000000000002');
INSERT INTO chain.chain_scan_cursors(chain_asset_id,scanner_name,start_block_number,next_block_number) VALUES('45000000-0000-7000-8000-000000000002','TRON_USDT_DUAL_RECEIPTS_V2',95000000,95000000);
INSERT INTO merchant.merchants(id,merchant_no,name,default_pricing_currency_id) VALUES('45000000-0000-7000-8000-000000000003','SQL045','SQL045','45000000-0000-7000-8000-000000000001');
INSERT INTO wallet.wallets(id,merchant_id,chain_asset_id,network,asset,address,address_canonical,status) VALUES('45000000-0000-7000-8000-000000000004','45000000-0000-7000-8000-000000000003','45000000-0000-7000-8000-000000000002','TRON','USDT','T111111111111111111111111111111111',decode('411111111111111111111111111111111111111111','hex'),'ACTIVE');
INSERT INTO chain.chain_provider_groups(id,group_code,network,chain_id,operator_key,operator_name,trust_domain,assurance_type,expected_network_identity) VALUES
('45000000-0000-7000-8000-00000000000a','SQL045_A','TRON','mainnet','sql045-a','A','a.sql045.invalid','EXTERNAL_OPERATOR','TRON/mainnet#7000000/00000000006acfc007dc3ec1d8022c1388268ce7bbd836015558103ee4fb75b5'),
('45000000-0000-7000-8000-00000000000b','SQL045_B','TRON','mainnet','sql045-b','B','b.sql045.invalid','EXTERNAL_OPERATOR','TRON/mainnet#7000000/00000000006acfc007dc3ec1d8022c1388268ce7bbd836015558103ee4fb75b5');
INSERT INTO chain.chain_providers(id,provider_group_id,provider_code,display_name,provider_type,purpose) VALUES
('45000000-0000-7000-8000-00000000001a','45000000-0000-7000-8000-00000000000a','SQL045_A','A','TRON_HTTP_API','BOTH'),
('45000000-0000-7000-8000-00000000001b','45000000-0000-7000-8000-00000000000b','SQL045_B','B','TRON_HTTP_API','BOTH');
INSERT INTO chain.chain_provider_endpoints(id,provider_id,endpoint_code,host) VALUES
('45000000-0000-7000-8000-00000000002a','45000000-0000-7000-8000-00000000001a','SQL045_A','a.sql045.invalid'),
('45000000-0000-7000-8000-00000000002b','45000000-0000-7000-8000-00000000001b','SQL045_B','b.sql045.invalid');
INSERT INTO chain.chain_provider_manifests(id,provider_group_id,provider_group_config_version,manifest_version,operator_identity_sha256,trust_root_sha256,infrastructure_control_sha256,manifest_payload_sha256,approval_evidence_sha256,approved_at,valid_until) VALUES
('45000000-0000-7000-8000-00000000003a','45000000-0000-7000-8000-00000000000a',1,1,decode(repeat('11',32),'hex'),decode(repeat('12',32),'hex'),decode(repeat('13',32),'hex'),decode(repeat('14',32),'hex'),decode(repeat('15',32),'hex'),statement_timestamp()-interval '1 hour',statement_timestamp()+interval '1 day'),
('45000000-0000-7000-8000-00000000003b','45000000-0000-7000-8000-00000000000b',1,1,decode(repeat('21',32),'hex'),decode(repeat('22',32),'hex'),decode(repeat('23',32),'hex'),decode(repeat('24',32),'hex'),decode(repeat('25',32),'hex'),statement_timestamp()-interval '1 hour',statement_timestamp()+interval '1 day');

CREATE TEMP TABLE sql045_snapshot AS SELECT count(*)::bigint n,public.digest(string_agg(id::text||':'||version::text,',' ORDER BY id),'sha256') f FROM wallet.wallets WHERE chain_asset_id='45000000-0000-7000-8000-000000000002' AND status='ACTIVE';
INSERT INTO chain.chain_discovery_windows_v3(id,chain_asset_id,provider_group_id,provider_manifest_id,provider_group_config_version,provider_id,provider_config_version,endpoint_id,endpoint_config_version,collector_login_role,scan_from_block,scan_through_block,lease_owner,lease_expires_at,target_count,target_fingerprint_sha256,status)
SELECT '45000000-0000-7000-8000-00000000004a','45000000-0000-7000-8000-000000000002','45000000-0000-7000-8000-00000000000a','45000000-0000-7000-8000-00000000003a',1,'45000000-0000-7000-8000-00000000001a',1,'45000000-0000-7000-8000-00000000002a',1,'a',95000000,95000000,gen_random_uuid(),clock_timestamp()+interval '1 minute',n,f,'AGGREGATED' FROM sql045_snapshot
;
INSERT INTO chain.chain_discovery_windows_v3(id,chain_asset_id,provider_group_id,provider_manifest_id,provider_group_config_version,provider_id,provider_config_version,endpoint_id,endpoint_config_version,collector_login_role,scan_from_block,scan_through_block,lease_owner,lease_expires_at,target_count,target_fingerprint_sha256,status)
SELECT '45000000-0000-7000-8000-00000000004b','45000000-0000-7000-8000-000000000002','45000000-0000-7000-8000-00000000000b','45000000-0000-7000-8000-00000000003b',1,'45000000-0000-7000-8000-00000000001b',1,'45000000-0000-7000-8000-00000000002b',1,'b',95000000,95000000,gen_random_uuid(),clock_timestamp()+interval '1 minute',n,f,'AGGREGATED' FROM sql045_snapshot;
CREATE TEMP TABLE sql045_wire AS SELECT
 jsonb_build_object('scan_from_block',95000000,'scan_through_block',95000000,'blocks',jsonb_build_array(jsonb_build_object('number',95000000,'hash',encode(int8send(95000000)||decode(repeat('aa',24),'hex'),'hex'),'parent_hash',repeat('b',64),'timestamp',to_char(date_trunc('second',statement_timestamp()-interval '1 minute'),'YYYY-MM-DD"T"HH24:MI:SS"Z"')))) manifest,
 jsonb_build_object('transfers',jsonb_build_array(jsonb_build_object('block_number',95000000,'txid',repeat('c',64),'event_index',0,'contract','TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t','from','T222222222222222222222222222222222','to','T111111111111111111111111111111111','amount_atomic','1000000','from_address_canonical','412222222222222222222222222222222222222222','to_address_canonical','411111111111111111111111111111111111111111','transaction_status','SUCCESS'))) events;
INSERT INTO chain.chain_discovery_observations_v3(id,window_id,chain_asset_id,provider_group_id,provider_manifest_id,collector_login_role,scan_from_block,scan_through_block,manifest,events,payload_sha256,observed_at)
SELECT '45000000-0000-7000-8000-00000000005a','45000000-0000-7000-8000-00000000004a','45000000-0000-7000-8000-000000000002','45000000-0000-7000-8000-00000000000a','45000000-0000-7000-8000-00000000003a','a',95000000,95000000,manifest,events,decode(repeat('31',32),'hex'),statement_timestamp() FROM sql045_wire
;
INSERT INTO chain.chain_discovery_observations_v3(id,window_id,chain_asset_id,provider_group_id,provider_manifest_id,collector_login_role,scan_from_block,scan_through_block,manifest,events,payload_sha256,observed_at)
SELECT '45000000-0000-7000-8000-00000000005b','45000000-0000-7000-8000-00000000004b','45000000-0000-7000-8000-000000000002','45000000-0000-7000-8000-00000000000b','45000000-0000-7000-8000-00000000003b','b',95000000,95000000,manifest,events,decode(repeat('32',32),'hex'),statement_timestamp() FROM sql045_wire;
INSERT INTO chain.chain_discovery_aggregations_v3(id,chain_asset_id,scan_from_block,scan_through_block,source_a_observation_id,source_b_observation_id,lease_owner,lease_expires_at,status,result_sha256,committed_at) VALUES('45000000-0000-7000-8000-000000000006','45000000-0000-7000-8000-000000000002',95000000,95000000,'45000000-0000-7000-8000-00000000005a','45000000-0000-7000-8000-00000000005b',gen_random_uuid(),clock_timestamp(),'COMMITTED',decode(repeat('41',32),'hex'),clock_timestamp());
RESET ROLE;

SET SESSION AUTHORIZATION sql045_unbound;
DO $$ BEGIN BEGIN PERFORM chain.claim_tron_discovery_promotion_v1(gen_random_uuid(),30); RAISE EXCEPTION 'unbound promoter accepted'; EXCEPTION WHEN insufficient_privilege THEN NULL; END; END $$;
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION sql045_promoter;
SELECT result_promotion_id pid,result_lease_generation pgen FROM chain.claim_tron_discovery_promotion_v1('45000000-0000-7000-8000-0000000000aa',30) \gset
SELECT * FROM chain.commit_tron_discovery_promotion_v1(:'pid','45000000-0000-7000-8000-0000000000aa',:'pgen');
RESET SESSION AUTHORIZATION;

-- A deterministic malformed next-window fact is terminally BLOCKED.  The
-- commit subtransaction must leave neither a transaction nor provenance.
SET ROLE w2cpay_table_owner;
INSERT INTO chain.chain_discovery_windows_v3(id,chain_asset_id,provider_group_id,provider_manifest_id,provider_group_config_version,provider_id,provider_config_version,endpoint_id,endpoint_config_version,collector_login_role,scan_from_block,scan_through_block,lease_owner,lease_expires_at,target_count,target_fingerprint_sha256,status)
SELECT '45000000-0000-7000-8000-00000000007a','45000000-0000-7000-8000-000000000002','45000000-0000-7000-8000-00000000000a','45000000-0000-7000-8000-00000000003a',1,'45000000-0000-7000-8000-00000000001a',1,'45000000-0000-7000-8000-00000000002a',1,'a',95000001,95000001,gen_random_uuid(),clock_timestamp()+interval '1 minute',n,f,'AGGREGATED' FROM sql045_snapshot;
INSERT INTO chain.chain_discovery_windows_v3(id,chain_asset_id,provider_group_id,provider_manifest_id,provider_group_config_version,provider_id,provider_config_version,endpoint_id,endpoint_config_version,collector_login_role,scan_from_block,scan_through_block,lease_owner,lease_expires_at,target_count,target_fingerprint_sha256,status)
SELECT '45000000-0000-7000-8000-00000000007b','45000000-0000-7000-8000-000000000002','45000000-0000-7000-8000-00000000000b','45000000-0000-7000-8000-00000000003b',1,'45000000-0000-7000-8000-00000000001b',1,'45000000-0000-7000-8000-00000000002b',1,'b',95000001,95000001,gen_random_uuid(),clock_timestamp()+interval '1 minute',n,f,'AGGREGATED' FROM sql045_snapshot;
CREATE TEMP TABLE sql045_bad_wire AS SELECT
 jsonb_build_object('scan_from_block',95000001,'scan_through_block',95000001,'blocks',jsonb_build_array(jsonb_build_object('number',95000001,'hash',encode(int8send(95000001)||decode(repeat('dd',24),'hex'),'hex'),'parent_hash',encode(int8send(95000000)||decode(repeat('aa',24),'hex'),'hex'),'timestamp',to_char(date_trunc('second',statement_timestamp()-interval '30 seconds'),'YYYY-MM-DD"T"HH24:MI:SS"Z"')))) manifest,
 jsonb_build_object('transfers',jsonb_build_array(jsonb_build_object('block_number',95000001,'txid',repeat('e',64),'event_index',0,'contract','TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t','from','T222222222222222222222222222222222','to','T111111111111111111111111111111111','amount_atomic','1000000','from_address_canonical','412222222222222222222222222222222222222222','to_address_canonical','411111111111111111111111111111111111111111'))) events;
INSERT INTO chain.chain_discovery_observations_v3(id,window_id,chain_asset_id,provider_group_id,provider_manifest_id,collector_login_role,scan_from_block,scan_through_block,manifest,events,payload_sha256,observed_at)
SELECT '45000000-0000-7000-8000-00000000008a','45000000-0000-7000-8000-00000000007a','45000000-0000-7000-8000-000000000002','45000000-0000-7000-8000-00000000000a','45000000-0000-7000-8000-00000000003a','a',95000001,95000001,manifest,events,decode(repeat('51',32),'hex'),statement_timestamp() FROM sql045_bad_wire;
INSERT INTO chain.chain_discovery_observations_v3(id,window_id,chain_asset_id,provider_group_id,provider_manifest_id,collector_login_role,scan_from_block,scan_through_block,manifest,events,payload_sha256,observed_at)
SELECT '45000000-0000-7000-8000-00000000008b','45000000-0000-7000-8000-00000000007b','45000000-0000-7000-8000-000000000002','45000000-0000-7000-8000-00000000000b','45000000-0000-7000-8000-00000000003b','b',95000001,95000001,manifest,events,decode(repeat('52',32),'hex'),statement_timestamp() FROM sql045_bad_wire;
INSERT INTO chain.chain_discovery_aggregations_v3(id,chain_asset_id,scan_from_block,scan_through_block,source_a_observation_id,source_b_observation_id,lease_owner,lease_expires_at,status,result_sha256,committed_at) VALUES('45000000-0000-7000-8000-000000000009','45000000-0000-7000-8000-000000000002',95000001,95000001,'45000000-0000-7000-8000-00000000008a','45000000-0000-7000-8000-00000000008b',gen_random_uuid(),clock_timestamp(),'COMMITTED',decode(repeat('61',32),'hex'),clock_timestamp());
RESET ROLE;
SET SESSION AUTHORIZATION sql045_promoter;
SELECT result_promotion_id bad_pid,result_lease_generation bad_gen FROM chain.claim_tron_discovery_promotion_v1('45000000-0000-7000-8000-0000000000bb',30) \gset
CREATE TEMP TABLE sql045_blocked_result AS SELECT * FROM chain.commit_tron_discovery_promotion_v1(:'bad_pid','45000000-0000-7000-8000-0000000000bb',:'bad_gen');
RESET SESSION AUTHORIZATION;

DO $$ BEGIN
 IF NOT EXISTS(SELECT 1 FROM sql045_blocked_result WHERE result_status='BLOCKED' AND result_inserted_count=0 AND result_existing_count=0 AND result_promoted_through_block IS NULL) THEN RAISE EXCEPTION 'malformed promotion did not return canonical BLOCKED result'; END IF;
 IF EXISTS(SELECT 1 FROM chain.blockchain_transactions WHERE txid=repeat('e',64)) OR EXISTS(SELECT 1 FROM chain.chain_discovery_transaction_provenance_v1 p WHERE p.aggregation_id='45000000-0000-7000-8000-000000000009') THEN RAISE EXCEPTION 'BLOCKED promotion left partial chain facts'; END IF;
 IF NOT EXISTS(SELECT 1 FROM chain.chain_discovery_promotions_v1 WHERE aggregation_id='45000000-0000-7000-8000-000000000009' AND status='BLOCKED' AND blocked_reason_code='INVALID_OR_CONFLICTING_EVIDENCE' AND blocked_evidence_sha256 IS NOT NULL) THEN RAISE EXCEPTION 'BLOCKED evidence was not persisted'; END IF;
END $$;
SET SESSION AUTHORIZATION sql045_promoter;
DO $$ DECLARE r record; BEGIN SELECT * INTO r FROM chain.claim_tron_discovery_promotion_v1(gen_random_uuid(),30); IF FOUND THEN RAISE EXCEPTION 'terminal BLOCKED promotion was reclaimed'; END IF; END $$;
RESET SESSION AUTHORIZATION;

SET ROLE w2cpay_table_owner;
DO $$ BEGIN BEGIN UPDATE chain.chain_discovery_promotions_v1 SET status='LEASED' WHERE aggregation_id='45000000-0000-7000-8000-000000000006'; RAISE EXCEPTION 'inconsistent LEASED state accepted'; EXCEPTION WHEN check_violation THEN NULL; END; BEGIN UPDATE chain.chain_discovery_promotions_v1 SET status='PROMOTED',promoted_count=0 WHERE aggregation_id='45000000-0000-7000-8000-000000000009'; RAISE EXCEPTION 'inconsistent PROMOTED state accepted'; EXCEPTION WHEN check_violation THEN NULL; END; END $$;
RESET ROLE;

DO $$ BEGIN
 IF NOT EXISTS(SELECT 1 FROM chain.blockchain_transactions t JOIN chain.chain_discovery_transaction_provenance_v1 p ON p.blockchain_transaction_id=t.id WHERE t.txid=repeat('c',64) AND t.discovery_contract_version=3 AND t.raw_response_digest_sha256 IS NULL AND t.amount_atomic=1000000 AND t.match_status='UNMATCHED' AND t.finality_status='PENDING') THEN RAISE EXCEPTION 'canonical fact was not safely promoted'; END IF;
 IF (SELECT count(*) FROM chain.chain_finality_probe_states s JOIN chain.blockchain_transactions t ON t.id=s.blockchain_transaction_id WHERE t.txid=repeat('c',64) AND s.probe_status='READY') < 2 THEN RAISE EXCEPTION 'finality quorum probes were not initialized'; END IF;
 IF EXISTS(SELECT 1 FROM payments.payment_allocations) OR EXISTS(SELECT 1 FROM payments.invoices) THEN RAISE EXCEPTION 'promotion changed payment state'; END IF;
END $$;

ROLLBACK;
\echo 'SQL045 TRON discovery safe promotion: PASS'
