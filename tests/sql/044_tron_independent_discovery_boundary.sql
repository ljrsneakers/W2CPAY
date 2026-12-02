\set ON_ERROR_STOP on
BEGIN;

DO $contract$
DECLARE d text;
BEGIN
 PERFORM 'chain.claim_tron_discovery_window_v3(character varying,uuid,integer,integer)'::regprocedure;
 PERFORM 'chain.list_tron_discovery_targets_v3(uuid,uuid,bigint)'::regprocedure;
 PERFORM 'chain.submit_tron_discovery_observation_v3(uuid,uuid,bigint,jsonb,jsonb,timestamp with time zone)'::regprocedure;
 PERFORM 'chain.fail_tron_discovery_window_v3(uuid,uuid,bigint,character varying,bytea)'::regprocedure;
 PERFORM 'chain.claim_tron_discovery_aggregation_v3(uuid,integer)'::regprocedure;
 PERFORM 'chain.commit_tron_discovery_aggregation_v3(uuid,uuid,bigint)'::regprocedure;
 PERFORM 'chain.assert_tron_discovery_collector_runtime_v3(character varying)'::regprocedure;
 IF has_table_privilege('w2cpay_discovery_collector','chain.chain_discovery_observations_v3','INSERT')
 OR has_table_privilege('w2cpay_discovery_aggregator','chain.chain_discovery_observations_v3','SELECT')
 OR has_table_privilege('w2cpay_watcher','chain.chain_discovery_observations_v3','SELECT') THEN
  RAISE EXCEPTION 'runtime received direct discovery fact table access';
 END IF;
 d:=pg_get_functiondef('chain.submit_tron_discovery_observation_v3(uuid,uuid,bigint,jsonb,jsonb,timestamp with time zone)'::regprocedure);
 IF d NOT LIKE '%collector_login_role=session_user%' OR d NOT LIKE '%provider_group_id=b.provider_group_id%'
 OR d NOT LIKE '%jsonb_typeof(p_manifest)<>''object''%' OR d NOT LIKE '%p_manifest->''blocks''%'
 OR d NOT LIKE '%p_events->''transfers''%' OR d LIKE '%p_payload_sha256%' THEN
  RAISE EXCEPTION 'collector identity/canonical wire contract missing';
 END IF;
 d:=pg_get_functiondef('chain.claim_tron_discovery_window_v3(character varying,uuid,integer,integer)'::regprocedure);
 IF d NOT LIKE '%chain.chain_scan_cursors%' OR d LIKE '%coalesce(max(scan_through_block)+1,1)%'
 OR d NOT LIKE '%provider_group_id=b.provider_group_id%' THEN RAISE EXCEPTION 'trusted shared start/group fence missing'; END IF;
 d:=pg_get_functiondef('chain.commit_tron_discovery_aggregation_v3(uuid,uuid,bigint)'::regprocedure);
 IF d NOT LIKE '%chain_provider_manifest_revocations%' OR d NOT LIKE '%valid_until<=statement_timestamp()%'
 OR d NOT LIKE '%''QUARANTINED''%' OR d NOT LIKE '%ELSE NULL END%' THEN
  RAISE EXCEPTION 'aggregation TOCTOU/conflict fail-closed contract missing';
 END IF;
 IF NOT EXISTS(SELECT 1 FROM pg_trigger WHERE tgrelid='chain.chain_discovery_observations_v3'::regclass AND tgname='discovery_v3_observation_immutable' AND NOT tgisinternal)
 OR NOT EXISTS(SELECT 1 FROM pg_trigger WHERE tgrelid='chain.chain_discovery_collector_bindings_v3'::regclass AND tgname='discovery_v3_binding_history' AND NOT tgisinternal) THEN
  RAISE EXCEPTION 'immutable history trigger missing';
 END IF;
END $contract$;

SET ROLE w2cpay_table_owner;
INSERT INTO chain.chain_discovery_aggregator_bindings_v3(login_role_name,aggregator_identity_sha256,deployment_control_sha256)
VALUES('sql044_aggregator',decode(repeat('a1',32),'hex'),decode(repeat('a2',32),'hex'));
DO $immutable_aggregator_identity$
BEGIN
 BEGIN
  UPDATE chain.chain_discovery_aggregator_bindings_v3 SET login_role_name='forged' WHERE login_role_name='sql044_aggregator';
  RAISE EXCEPTION 'aggregator identity mutation accepted';
 EXCEPTION WHEN insufficient_privilege THEN NULL; END;
 BEGIN
  DELETE FROM chain.chain_discovery_aggregator_bindings_v3 WHERE login_role_name='sql044_aggregator';
  RAISE EXCEPTION 'aggregator identity deletion accepted';
 EXCEPTION WHEN insufficient_privilege THEN NULL; END;
END $immutable_aggregator_identity$;
RESET ROLE;

-- Execute the real V3 wire contract through three separate LOGIN identities.
CREATE ROLE sql044_collector_a LOGIN; CREATE ROLE sql044_collector_b LOGIN; CREATE ROLE sql044_aggregator_login LOGIN; CREATE ROLE sql044_unbound_aggregator LOGIN;
GRANT w2cpay_discovery_collector TO sql044_collector_a,sql044_collector_b;
GRANT w2cpay_discovery_aggregator TO sql044_aggregator_login;
GRANT w2cpay_discovery_aggregator TO sql044_unbound_aggregator;
SET ROLE w2cpay_table_owner;
INSERT INTO pricing.currencies(id,code,kind,name,display_decimals,calculation_decimals) VALUES('44000000-0000-7000-8000-000000000001','USDT','CRYPTO','Tether',6,6);
INSERT INTO chain.chain_assets(id,currency_id,network,chain_id,asset_code,token_standard,contract_address,contract_address_canonical,decimals,finality_policy)
VALUES('44000000-0000-7000-8000-000000000002','44000000-0000-7000-8000-000000000001','TRON','mainnet','USDT','TRC20','TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t',decode('41a614f803b6fd780986a42c78ec9c7f77e6ded13c','hex'),6,'SOLIDIFIED');
INSERT INTO chain.chain_scan_cursors(chain_asset_id,scanner_name,start_block_number,next_block_number) VALUES('44000000-0000-7000-8000-000000000002','TRON_USDT_DUAL_RECEIPTS_V2',90000000,90000000);
INSERT INTO chain.chain_provider_groups(id,group_code,network,chain_id,operator_key,operator_name,trust_domain,assurance_type,expected_network_identity) VALUES
('44000000-0000-7000-8000-00000000000a','SQL044_A','TRON','mainnet','sql044-a','SQL044 A','a.sql044.invalid','EXTERNAL_OPERATOR','TRON/mainnet#7000000/00000000006acfc007dc3ec1d8022c1388268ce7bbd836015558103ee4fb75b5'),
('44000000-0000-7000-8000-00000000000b','SQL044_B','TRON','mainnet','sql044-b','SQL044 B','b.sql044.invalid','EXTERNAL_OPERATOR','TRON/mainnet#7000000/00000000006acfc007dc3ec1d8022c1388268ce7bbd836015558103ee4fb75b5');
INSERT INTO chain.chain_providers(id,provider_group_id,provider_code,display_name,provider_type,purpose) VALUES
('44000000-0000-7000-8000-00000000001a','44000000-0000-7000-8000-00000000000a','SQL044_A','SQL044 A','TRON_HTTP_API','DISCOVERY'),
('44000000-0000-7000-8000-00000000001b','44000000-0000-7000-8000-00000000000b','SQL044_B','SQL044 B','TRON_HTTP_API','DISCOVERY');
INSERT INTO chain.chain_provider_endpoints(id,provider_id,endpoint_code,host) VALUES
('44000000-0000-7000-8000-00000000002a','44000000-0000-7000-8000-00000000001a','SQL044_A','a.sql044.invalid'),
('44000000-0000-7000-8000-00000000002b','44000000-0000-7000-8000-00000000001b','SQL044_B','b.sql044.invalid');
INSERT INTO chain.chain_provider_manifests(id,provider_group_id,provider_group_config_version,manifest_version,operator_identity_sha256,trust_root_sha256,infrastructure_control_sha256,manifest_payload_sha256,approval_evidence_sha256,approved_at,valid_until) VALUES
('44000000-0000-7000-8000-00000000003a','44000000-0000-7000-8000-00000000000a',1,1,decode(repeat('41',32),'hex'),decode(repeat('42',32),'hex'),decode(repeat('43',32),'hex'),decode(repeat('44',32),'hex'),decode(repeat('45',32),'hex'),statement_timestamp()-interval '1 hour',statement_timestamp()+interval '1 day'),
('44000000-0000-7000-8000-00000000003b','44000000-0000-7000-8000-00000000000b',1,1,decode(repeat('51',32),'hex'),decode(repeat('52',32),'hex'),decode(repeat('53',32),'hex'),decode(repeat('54',32),'hex'),decode(repeat('55',32),'hex'),statement_timestamp()-interval '1 hour',statement_timestamp()+interval '1 day');
INSERT INTO chain.chain_discovery_collector_bindings_v3(login_role_name,collector_slot,provider_group_id,provider_manifest_id,collector_identity_sha256,credential_fingerprint_sha256,deployment_control_sha256,status) VALUES
('sql044_collector_a','A','44000000-0000-7000-8000-00000000000a','44000000-0000-7000-8000-00000000003a',decode(repeat('61',32),'hex'),decode(repeat('62',32),'hex'),decode(repeat('63',32),'hex'),'ACTIVE'),
('sql044_collector_b','B','44000000-0000-7000-8000-00000000000b','44000000-0000-7000-8000-00000000003b',decode(repeat('71',32),'hex'),decode(repeat('72',32),'hex'),decode(repeat('73',32),'hex'),'ACTIVE');
INSERT INTO chain.chain_discovery_aggregator_bindings_v3(login_role_name,aggregator_identity_sha256,deployment_control_sha256) VALUES('sql044_aggregator_login',decode(repeat('81',32),'hex'),decode(repeat('82',32),'hex'));
RESET ROLE;

SET SESSION AUTHORIZATION sql044_collector_a;
SELECT result_window_id a_window,result_lease_generation a_generation,result_scan_from_block a_from,result_scan_through_block a_through FROM chain.claim_tron_discovery_window_v3('TRON_USDT_INDEPENDENT_V3','44000000-0000-7000-8000-0000000000a1',30,1) \gset
SELECT * FROM chain.assert_tron_discovery_collector_runtime_v3('A');
SELECT * FROM chain.submit_tron_discovery_observation_v3(:'a_window', '44000000-0000-7000-8000-0000000000a1', :'a_generation',jsonb_build_object('scan_from_block',:'a_from'::bigint,'scan_through_block',:'a_through'::bigint,'blocks',jsonb_build_array(jsonb_build_object('number',:'a_from'::bigint,'hash',repeat('a',64),'parent_hash',repeat('b',64),'timestamp','2026-08-01T00:00:00Z'))),jsonb_build_object('transfers','[]'::jsonb),statement_timestamp());
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION sql044_collector_b;
SELECT result_window_id b_window,result_lease_generation b_generation,result_scan_from_block b_from,result_scan_through_block b_through FROM chain.claim_tron_discovery_window_v3('TRON_USDT_INDEPENDENT_V3','44000000-0000-7000-8000-0000000000b1',30,1) \gset
SELECT * FROM chain.submit_tron_discovery_observation_v3(:'b_window','44000000-0000-7000-8000-0000000000b1',:'b_generation',jsonb_build_object('scan_from_block',:'b_from'::bigint,'scan_through_block',:'b_through'::bigint,'blocks',jsonb_build_array(jsonb_build_object('number',:'b_from'::bigint,'hash',repeat('a',64),'parent_hash',repeat('b',64),'timestamp','2026-08-01T00:00:00Z'))),jsonb_build_object('transfers','[]'::jsonb),statement_timestamp());
RESET SESSION AUTHORIZATION;

SET SESSION AUTHORIZATION sql044_collector_a;
DO $collector_cannot_impersonate_aggregator$ BEGIN BEGIN PERFORM chain.claim_tron_discovery_aggregation_v3(gen_random_uuid(),30); RAISE EXCEPTION 'collector impersonated aggregator'; EXCEPTION WHEN insufficient_privilege THEN NULL; END; END $collector_cannot_impersonate_aggregator$;
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION sql044_unbound_aggregator;
DO $unbound_aggregator_rejected$ BEGIN BEGIN PERFORM chain.claim_tron_discovery_aggregation_v3(gen_random_uuid(),30); RAISE EXCEPTION 'unbound role member impersonated aggregator'; EXCEPTION WHEN insufficient_privilege THEN NULL; END; END $unbound_aggregator_rejected$;
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION sql044_aggregator_login;
SELECT result_aggregation_id agg_id,result_lease_generation agg_gen FROM chain.claim_tron_discovery_aggregation_v3('44000000-0000-7000-8000-0000000000c1',5) \gset
RESET SESSION AUTHORIZATION;
SET ROLE w2cpay_table_owner; UPDATE chain.chain_discovery_aggregations_v3 SET lease_expires_at=clock_timestamp()-interval '1 second' WHERE id=:'agg_id'; RESET ROLE;
SET SESSION AUTHORIZATION sql044_aggregator_login;
SELECT result_aggregation_id reclaimed_id,result_lease_generation reclaimed_gen FROM chain.claim_tron_discovery_aggregation_v3('44000000-0000-7000-8000-0000000000c2',30) \gset
CREATE TEMP TABLE sql044_assertions(ok boolean NOT NULL CHECK(ok));
INSERT INTO sql044_assertions VALUES(:'reclaimed_id'::uuid=:'agg_id'::uuid AND :'reclaimed_gen'::bigint>:'agg_gen'::bigint);
SELECT * FROM chain.commit_tron_discovery_aggregation_v3(:'reclaimed_id','44000000-0000-7000-8000-0000000000c2',:'reclaimed_gen');
RESET SESSION AUTHORIZATION;

INSERT INTO sql044_assertions SELECT EXISTS(SELECT 1 FROM chain.chain_discovery_aggregations_v3 WHERE id=:'agg_id' AND status='COMMITTED');

CREATE TEMP TABLE sql044_context(window_id uuid,lease_owner uuid,generation bigint,scan_from bigint,scan_through bigint,aggregation_id uuid);
GRANT SELECT ON sql044_context TO sql044_collector_a,sql044_collector_b,sql044_aggregator_login;

-- Provider configuration is version-fenced between claim and submit.
SAVEPOINT provider_mutation;
SET SESSION AUTHORIZATION sql044_collector_a;
SELECT result_window_id pm_window,result_lease_generation pm_gen,result_scan_from_block pm_from,result_scan_through_block pm_through FROM chain.claim_tron_discovery_window_v3('TRON_USDT_INDEPENDENT_V3','44000000-0000-7000-8000-0000000000d1',30,1) \gset
RESET SESSION AUTHORIZATION;
INSERT INTO sql044_context VALUES(:'pm_window','44000000-0000-7000-8000-0000000000d1',:'pm_gen',:'pm_from',:'pm_through',NULL);
SET ROLE w2cpay_table_owner; UPDATE chain.chain_provider_endpoints SET config_version=config_version+1,updated_at=clock_timestamp() WHERE id='44000000-0000-7000-8000-00000000002a'; RESET ROLE;
SET SESSION AUTHORIZATION sql044_collector_a;
DO $provider_mutation_rejected$ DECLARE c record; BEGIN SELECT * INTO STRICT c FROM sql044_context LIMIT 1; BEGIN PERFORM chain.submit_tron_discovery_observation_v3(c.window_id,c.lease_owner,c.generation,jsonb_build_object('scan_from_block',c.scan_from,'scan_through_block',c.scan_through,'blocks',jsonb_build_array(jsonb_build_object('number',c.scan_from,'hash',repeat('a',64)))),jsonb_build_object('transfers','[]'::jsonb),statement_timestamp()); RAISE EXCEPTION 'provider mutation was accepted'; EXCEPTION WHEN object_not_in_prerequisite_state THEN NULL; END; END $provider_mutation_rejected$;
RESET SESSION AUTHORIZATION;
ROLLBACK TO SAVEPOINT provider_mutation;
TRUNCATE sql044_context;

-- A changed wallet target snapshot cannot be submitted.
SAVEPOINT target_mutation;
SET SESSION AUTHORIZATION sql044_collector_a;
SELECT result_window_id tm_window,result_lease_generation tm_gen,result_scan_from_block tm_from,result_scan_through_block tm_through FROM chain.claim_tron_discovery_window_v3('TRON_USDT_INDEPENDENT_V3','44000000-0000-7000-8000-0000000000d2',30,1) \gset
RESET SESSION AUTHORIZATION;
INSERT INTO sql044_context VALUES(:'tm_window','44000000-0000-7000-8000-0000000000d2',:'tm_gen',:'tm_from',:'tm_through',NULL);
SET ROLE w2cpay_table_owner; UPDATE chain.chain_discovery_windows_v3 SET target_count=target_count+1 WHERE id=:'tm_window'; RESET ROLE;
SET SESSION AUTHORIZATION sql044_collector_a;
DO $target_mutation_rejected$ DECLARE c record; BEGIN SELECT * INTO STRICT c FROM sql044_context LIMIT 1; BEGIN PERFORM chain.submit_tron_discovery_observation_v3(c.window_id,c.lease_owner,c.generation,jsonb_build_object('scan_from_block',c.scan_from,'scan_through_block',c.scan_through,'blocks',jsonb_build_array(jsonb_build_object('number',c.scan_from,'hash',repeat('a',64)))),jsonb_build_object('transfers','[]'::jsonb),statement_timestamp()); RAISE EXCEPTION 'target mutation was accepted'; EXCEPTION WHEN object_not_in_prerequisite_state THEN NULL; END; END $target_mutation_rejected$;
RESET SESSION AUTHORIZATION;
ROLLBACK TO SAVEPOINT target_mutation;
TRUNCATE sql044_context;

-- Failure backoff prevents an immediate lease reclaim.
SAVEPOINT backoff_fence;
SET SESSION AUTHORIZATION sql044_collector_a;
SELECT result_window_id bo_window,result_lease_generation bo_gen FROM chain.claim_tron_discovery_window_v3('TRON_USDT_INDEPENDENT_V3','44000000-0000-7000-8000-0000000000d3',30,1) \gset
SELECT * FROM chain.fail_tron_discovery_window_v3(:'bo_window','44000000-0000-7000-8000-0000000000d3',:'bo_gen','UPSTREAM_TIMEOUT',decode(repeat('ab',32),'hex'));
SELECT count(*) bo_count FROM chain.claim_tron_discovery_window_v3('TRON_USDT_INDEPENDENT_V3','44000000-0000-7000-8000-0000000000d4',30,1) \gset
RESET SESSION AUTHORIZATION;
INSERT INTO sql044_assertions VALUES(:'bo_count'::bigint=0);
ROLLBACK TO SAVEPOINT backoff_fence;

-- Revocation after aggregation claim is rechecked at commit (TOCTOU fence).
SAVEPOINT revocation_toctou;
SET ROLE w2cpay_table_owner;
INSERT INTO chain.chain_discovery_windows_v3(id,chain_asset_id,provider_group_id,provider_manifest_id,provider_group_config_version,provider_id,provider_config_version,endpoint_id,endpoint_config_version,collector_login_role,scan_from_block,scan_through_block,lease_owner,lease_expires_at,target_count,target_fingerprint_sha256,status) VALUES
('44000000-0000-7000-8000-00000000006a','44000000-0000-7000-8000-000000000002','44000000-0000-7000-8000-00000000000a','44000000-0000-7000-8000-00000000003a',1,'44000000-0000-7000-8000-00000000001a',1,'44000000-0000-7000-8000-00000000002a',1,'sql044_collector_a',90000002,90000002,gen_random_uuid(),clock_timestamp()+interval '1 minute',0,public.digest('','sha256'),'SUBMITTED'),
('44000000-0000-7000-8000-00000000006b','44000000-0000-7000-8000-000000000002','44000000-0000-7000-8000-00000000000b','44000000-0000-7000-8000-00000000003b',1,'44000000-0000-7000-8000-00000000001b',1,'44000000-0000-7000-8000-00000000002b',1,'sql044_collector_b',90000002,90000002,gen_random_uuid(),clock_timestamp()+interval '1 minute',0,public.digest('','sha256'),'SUBMITTED');
INSERT INTO chain.chain_discovery_observations_v3(id,window_id,chain_asset_id,provider_group_id,provider_manifest_id,collector_login_role,scan_from_block,scan_through_block,manifest,events,payload_sha256,observed_at) VALUES
('44000000-0000-7000-8000-00000000007a','44000000-0000-7000-8000-00000000006a','44000000-0000-7000-8000-000000000002','44000000-0000-7000-8000-00000000000a','44000000-0000-7000-8000-00000000003a','sql044_collector_a',90000002,90000002,'{"scan_from_block":90000002,"scan_through_block":90000002,"blocks":[{"number":90000002,"hash":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}]}'::jsonb,'{"transfers":[]}'::jsonb,decode(repeat('a1',32),'hex'),statement_timestamp()),
('44000000-0000-7000-8000-00000000007b','44000000-0000-7000-8000-00000000006b','44000000-0000-7000-8000-000000000002','44000000-0000-7000-8000-00000000000b','44000000-0000-7000-8000-00000000003b','sql044_collector_b',90000002,90000002,'{"scan_from_block":90000002,"scan_through_block":90000002,"blocks":[{"number":90000002,"hash":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}]}'::jsonb,'{"transfers":[]}'::jsonb,decode(repeat('a2',32),'hex'),statement_timestamp());
RESET ROLE;
SET SESSION AUTHORIZATION sql044_aggregator_login;
SELECT result_aggregation_id rv_agg,result_lease_generation rv_gen FROM chain.claim_tron_discovery_aggregation_v3('44000000-0000-7000-8000-0000000000d5',30) \gset
RESET SESSION AUTHORIZATION;
INSERT INTO sql044_context VALUES(NULL,NULL,:'rv_gen',NULL,NULL,:'rv_agg');
SET ROLE w2cpay_table_owner; INSERT INTO chain.chain_provider_manifest_revocations(provider_manifest_id,reason_code,evidence_sha256) VALUES('44000000-0000-7000-8000-00000000003a','SQL044_REVOKED',decode(repeat('af',32),'hex')); RESET ROLE;
SET SESSION AUTHORIZATION sql044_aggregator_login;
DO $revocation_toctou_rejected$ DECLARE c record; BEGIN SELECT * INTO STRICT c FROM sql044_context LIMIT 1; BEGIN PERFORM chain.commit_tron_discovery_aggregation_v3(c.aggregation_id,'44000000-0000-7000-8000-0000000000d5',c.generation); RAISE EXCEPTION 'revoked manifest committed'; EXCEPTION WHEN object_not_in_prerequisite_state THEN NULL; END; END $revocation_toctou_rejected$;
RESET SESSION AUTHORIZATION;
ROLLBACK TO SAVEPOINT revocation_toctou;
TRUNCATE sql044_context;

-- A deterministic disagreement is quarantined and never advances the range.
SET ROLE w2cpay_table_owner;
INSERT INTO chain.chain_discovery_windows_v3(id,chain_asset_id,provider_group_id,provider_manifest_id,provider_group_config_version,provider_id,provider_config_version,endpoint_id,endpoint_config_version,collector_login_role,scan_from_block,scan_through_block,lease_owner,lease_expires_at,target_count,target_fingerprint_sha256,status) VALUES
('44000000-0000-7000-8000-00000000004a','44000000-0000-7000-8000-000000000002','44000000-0000-7000-8000-00000000000a','44000000-0000-7000-8000-00000000003a',1,'44000000-0000-7000-8000-00000000001a',1,'44000000-0000-7000-8000-00000000002a',1,'sql044_collector_a',90000001,90000001,gen_random_uuid(),clock_timestamp()+interval '1 minute',0,public.digest('','sha256'),'SUBMITTED'),
('44000000-0000-7000-8000-00000000004b','44000000-0000-7000-8000-000000000002','44000000-0000-7000-8000-00000000000b','44000000-0000-7000-8000-00000000003b',1,'44000000-0000-7000-8000-00000000001b',1,'44000000-0000-7000-8000-00000000002b',1,'sql044_collector_b',90000001,90000001,gen_random_uuid(),clock_timestamp()+interval '1 minute',0,public.digest('','sha256'),'SUBMITTED');
INSERT INTO chain.chain_discovery_observations_v3(id,window_id,chain_asset_id,provider_group_id,provider_manifest_id,collector_login_role,scan_from_block,scan_through_block,manifest,events,payload_sha256,observed_at) VALUES
('44000000-0000-7000-8000-00000000005a','44000000-0000-7000-8000-00000000004a','44000000-0000-7000-8000-000000000002','44000000-0000-7000-8000-00000000000a','44000000-0000-7000-8000-00000000003a','sql044_collector_a',90000001,90000001,'{"scan_from_block":90000001,"scan_through_block":90000001,"blocks":[{"number":90000001,"hash":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}]}'::jsonb,'{"transfers":[]}'::jsonb,decode(repeat('91',32),'hex'),statement_timestamp()),
('44000000-0000-7000-8000-00000000005b','44000000-0000-7000-8000-00000000004b','44000000-0000-7000-8000-000000000002','44000000-0000-7000-8000-00000000000b','44000000-0000-7000-8000-00000000003b','sql044_collector_b',90000001,90000001,'{"scan_from_block":90000001,"scan_through_block":90000001,"blocks":[{"number":90000001,"hash":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}]}'::jsonb,'{"transfers":[]}'::jsonb,decode(repeat('92',32),'hex'),statement_timestamp());
RESET ROLE;
SET SESSION AUTHORIZATION sql044_aggregator_login;
SELECT result_aggregation_id conflict_id,result_lease_generation conflict_gen FROM chain.claim_tron_discovery_aggregation_v3('44000000-0000-7000-8000-0000000000c3',30) \gset
SELECT result_status conflict_status FROM chain.commit_tron_discovery_aggregation_v3(:'conflict_id','44000000-0000-7000-8000-0000000000c3',:'conflict_gen') \gset
RESET SESSION AUTHORIZATION;
INSERT INTO sql044_assertions VALUES(:'conflict_status'='CONFLICT');
INSERT INTO sql044_assertions SELECT count(*)=2 FROM chain.chain_discovery_windows_v3 WHERE id IN('44000000-0000-7000-8000-00000000004a','44000000-0000-7000-8000-00000000004b') AND status='QUARANTINED';

ROLLBACK;
\echo 'SQL044 TRON independent discovery boundary: PASS'
