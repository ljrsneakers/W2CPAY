\set ON_ERROR_STOP on
-- Reuse the audited activation/revocation/containment fixture, committed so the
-- V49 functions execute against real V41-V45 facts rather than mocked rows.
\set sql051_continue 1
\ir 051_activation_retroactive_impact.sql

BEGIN;
SET ROLE w2cpay_table_owner;

-- Close the revoked activation before this incident.  The new activation below
-- is therefore the only current activation, while the containment assessment
-- remains bound to the exact historical A/B activation cycle.
ALTER TABLE chain.chain_production_activation_attestations_v1 DISABLE TRIGGER activation_attestation_immutable;
UPDATE chain.chain_production_activation_attestations_v1
SET valid_from=statement_timestamp()-interval '2 hours',valid_until=statement_timestamp()-interval '2 minutes'
WHERE id=:'verifier_attestation';
ALTER TABLE chain.chain_production_activation_attestations_v1 ENABLE TRIGGER activation_attestation_immutable;

INSERT INTO chain.chain_providers(id,provider_group_id,provider_code,display_name,provider_type,purpose) VALUES
('58100000-0000-7000-8000-00000000001a','49100000-0000-7000-8000-00000000000a','SQL058_A','SQL058 A','TRON_HTTP_API','DISCOVERY'),
('58100000-0000-7000-8000-00000000001b','49100000-0000-7000-8000-00000000000b','SQL058_B','SQL058 B','TRON_HTTP_API','DISCOVERY');
INSERT INTO chain.chain_provider_endpoints(id,provider_id,endpoint_code,host) VALUES
('58100000-0000-7000-8000-00000000002a','58100000-0000-7000-8000-00000000001a','SQL058_A','a.sql058.invalid'),
('58100000-0000-7000-8000-00000000002b','58100000-0000-7000-8000-00000000001b','SQL058_B','b.sql058.invalid');
RESET ROLE;

-- A fresh, independently approved activation for the replay observations.
SET SESSION AUTHORIZATION sql049_requester;
SELECT result_request_id new_activation_request FROM chain.request_production_activation_v1(
 '49100000-0000-7000-8000-00000000000a','49100000-0000-7000-8000-00000000003a',
 '49100000-0000-7000-8000-00000000000b','49100000-0000-7000-8000-00000000003b',
 decode(repeat('a1',32),'hex'),decode(repeat('a2',32),'hex'),64500,64501,
 decode(repeat('a3',32),'hex'),decode(repeat('a4',32),'hex'),'us-east-2','eu-central-1',
 '198.51.100.58','203.0.113.58',decode(repeat('a5',32),'hex'),decode(repeat('a6',32),'hex'),
 decode(repeat('a7',32),'hex'),decode(repeat('a8',32),'hex'),decode(repeat('a9',32),'hex'),86400) \gset
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION sql049_security;
SELECT * FROM chain.decide_production_activation_v1(:'new_activation_request','APPROVE','SQL058 independent security approval',decode(repeat('b1',32),'hex'));
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION sql049_operations;
SELECT * FROM chain.decide_production_activation_v1(:'new_activation_request','APPROVE','SQL058 independent operations approval',decode(repeat('b2',32),'hex'));
RESET SESSION AUTHORIZATION;
SELECT id new_activation FROM chain.chain_production_activation_attestations_v1 WHERE request_id=:'new_activation_request' \gset

SET ROLE w2cpay_table_owner;
INSERT INTO pricing.currencies(id,code,kind,name,display_decimals,calculation_decimals) VALUES
('58100000-0000-7000-8000-000000000009','T58','CRYPTO','SQL058 fixture currency',6,6);
INSERT INTO chain.chain_assets(id,currency_id,network,chain_id,asset_code,token_standard,contract_address,contract_address_canonical,decimals,finality_policy) VALUES
('58100000-0000-7000-8000-00000000000a','58100000-0000-7000-8000-000000000009','TRON','mainnet','USDT','TRC20','TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t',decode('41a614f803b6fd780986a42c78ec9c7f77e6ded13c','hex'),6,'SOLIDIFIED');
RESET ROLE;
SELECT '58100000-0000-7000-8000-00000000000a'::uuid chain_asset \gset

SET ROLE w2cpay_table_owner;
-- Old evidence predates the BLOCKED instant; replay evidence is strictly newer.
INSERT INTO chain.chain_discovery_windows_v3(id,chain_asset_id,provider_group_id,provider_manifest_id,provider_group_config_version,provider_id,provider_config_version,endpoint_id,endpoint_config_version,collector_login_role,scan_from_block,scan_through_block,lease_owner,lease_expires_at,target_count,target_fingerprint_sha256,status) VALUES
('58100000-0000-7000-8000-00000000004a',:'chain_asset','49100000-0000-7000-8000-00000000000a','49100000-0000-7000-8000-00000000003a',1,'58100000-0000-7000-8000-00000000001a',1,'58100000-0000-7000-8000-00000000002a',1,'sql058-a',100,101,gen_random_uuid(),clock_timestamp(),0,public.digest('','sha256'),'AGGREGATED'),
('58100000-0000-7000-8000-00000000004b',:'chain_asset','49100000-0000-7000-8000-00000000000b','49100000-0000-7000-8000-00000000003b',1,'58100000-0000-7000-8000-00000000001b',1,'58100000-0000-7000-8000-00000000002b',1,'sql058-b',100,101,gen_random_uuid(),clock_timestamp(),0,public.digest('','sha256'),'AGGREGATED'),
('58100000-0000-7000-8000-00000000004c',:'chain_asset','49100000-0000-7000-8000-00000000000a','49100000-0000-7000-8000-00000000003a',1,'58100000-0000-7000-8000-00000000001a',1,'58100000-0000-7000-8000-00000000002a',1,'sql058-a',99,102,gen_random_uuid(),clock_timestamp(),0,public.digest('','sha256'),'AGGREGATED'),
('58100000-0000-7000-8000-00000000004d',:'chain_asset','49100000-0000-7000-8000-00000000000b','49100000-0000-7000-8000-00000000003b',1,'58100000-0000-7000-8000-00000000001b',1,'58100000-0000-7000-8000-00000000002b',1,'sql058-b',99,102,gen_random_uuid(),clock_timestamp(),0,public.digest('','sha256'),'AGGREGATED'),
('58100000-0000-7000-8000-00000000004e',:'chain_asset','49100000-0000-7000-8000-00000000000a','49100000-0000-7000-8000-00000000003a',1,'58100000-0000-7000-8000-00000000001a',1,'58100000-0000-7000-8000-00000000002a',1,'sql058-a',98,103,gen_random_uuid(),clock_timestamp(),0,public.digest('','sha256'),'AGGREGATED'),
('58100000-0000-7000-8000-00000000004f',:'chain_asset','49100000-0000-7000-8000-00000000000b','49100000-0000-7000-8000-00000000003b',1,'58100000-0000-7000-8000-00000000001b',1,'58100000-0000-7000-8000-00000000002b',1,'sql058-b',98,103,gen_random_uuid(),clock_timestamp(),0,public.digest('','sha256'),'AGGREGATED');
INSERT INTO chain.chain_discovery_observations_v3(id,window_id,chain_asset_id,provider_group_id,provider_manifest_id,collector_login_role,scan_from_block,scan_through_block,manifest,events,payload_sha256,observed_at,created_at)
SELECT v.id::uuid,v.win::uuid,:'chain_asset'::uuid,v.grp::uuid,v.man::uuid,v.login::name,v.lo,v.hi,jsonb_build_object('scan_from_block',v.lo,'scan_through_block',v.hi,'blocks','[]'::jsonb),'{"transfers":[]}'::jsonb,decode(repeat(v.h,32),'hex'),v.ts,v.ts FROM (VALUES
 ('58100000-0000-7000-8000-00000000005a','58100000-0000-7000-8000-00000000004a','49100000-0000-7000-8000-00000000000a','49100000-0000-7000-8000-00000000003a','sql058-a',100::bigint,101::bigint,'c1',statement_timestamp()-interval '4 minutes'),
 ('58100000-0000-7000-8000-00000000005b','58100000-0000-7000-8000-00000000004b','49100000-0000-7000-8000-00000000000b','49100000-0000-7000-8000-00000000003b','sql058-b',100::bigint,101::bigint,'c2',statement_timestamp()-interval '4 minutes'),
 ('58100000-0000-7000-8000-00000000005c','58100000-0000-7000-8000-00000000004c','49100000-0000-7000-8000-00000000000a','49100000-0000-7000-8000-00000000003a','sql058-a',99::bigint,102::bigint,'d1',statement_timestamp()),
 ('58100000-0000-7000-8000-00000000005d','58100000-0000-7000-8000-00000000004d','49100000-0000-7000-8000-00000000000b','49100000-0000-7000-8000-00000000003b','sql058-b',99::bigint,102::bigint,'d2',statement_timestamp()),
 ('58100000-0000-7000-8000-00000000005e','58100000-0000-7000-8000-00000000004e','49100000-0000-7000-8000-00000000000a','49100000-0000-7000-8000-00000000003a','sql058-a',98::bigint,103::bigint,'d3',statement_timestamp()),
 ('58100000-0000-7000-8000-00000000005f','58100000-0000-7000-8000-00000000004f','49100000-0000-7000-8000-00000000000b','49100000-0000-7000-8000-00000000003b','sql058-b',98::bigint,103::bigint,'d4',statement_timestamp())) v(id,win,grp,man,login,lo,hi,h,ts);
INSERT INTO chain.chain_discovery_aggregations_v3(id,chain_asset_id,scan_from_block,scan_through_block,source_a_observation_id,source_b_observation_id,lease_owner,lease_expires_at,status,result_sha256,committed_at) VALUES
('58100000-0000-7000-8000-000000000006',:'chain_asset',100,101,'58100000-0000-7000-8000-00000000005a','58100000-0000-7000-8000-00000000005b',gen_random_uuid(),clock_timestamp(),'COMMITTED',decode(repeat('e1',32),'hex'),statement_timestamp()-interval '4 minutes'),
('58100000-0000-7000-8000-000000000007',:'chain_asset',99,102,'58100000-0000-7000-8000-00000000005c','58100000-0000-7000-8000-00000000005d',gen_random_uuid(),clock_timestamp(),'COMMITTED',decode(repeat('e2',32),'hex'),statement_timestamp()),
('58100000-0000-7000-8000-00000000000c',:'chain_asset',98,103,'58100000-0000-7000-8000-00000000005e','58100000-0000-7000-8000-00000000005f',gen_random_uuid(),clock_timestamp(),'COMMITTED',decode(repeat('e3',32),'hex'),statement_timestamp());
INSERT INTO chain.chain_discovery_promotions_v1(id,aggregation_id,lease_owner,lease_expires_at,status,blocked_reason_code,blocked_evidence_sha256) VALUES
('58100000-0000-7000-8000-000000000008','58100000-0000-7000-8000-000000000006',gen_random_uuid(),statement_timestamp()-interval '3 minutes','BLOCKED','SQL058_CONFLICT',decode(repeat('ef',32),'hex'));

INSERT INTO auth.users(id,username,email,password_hash,two_factor_enabled) VALUES
('58100000-0000-7000-8000-000000000001','sql058_requester','requester@sql058.invalid',repeat('r',32),true),
('58100000-0000-7000-8000-000000000002','sql058_security','security@sql058.invalid',repeat('s',32),true),
('58100000-0000-7000-8000-000000000003','sql058_operations','operations@sql058.invalid',repeat('o',32),true),
('58100000-0000-7000-8000-000000000004','sql058_executor','executor@sql058.invalid',repeat('e',32),true);
RESET ROLE;
CREATE ROLE sql058_requester LOGIN;CREATE ROLE sql058_security LOGIN;CREATE ROLE sql058_operations LOGIN;CREATE ROLE sql058_executor LOGIN;
GRANT w2cpay_discovery_recovery_requester TO sql058_requester;GRANT w2cpay_discovery_recovery_security TO sql058_security;GRANT w2cpay_discovery_recovery_operations TO sql058_operations;GRANT w2cpay_discovery_recovery_executor TO sql058_executor;
SET ROLE w2cpay_table_owner;
INSERT INTO chain.chain_discovery_recovery_principals_v2(login_role_name,user_id,duty,actor_identity_sha256,operator_identity_sha256) VALUES
('sql058_requester','58100000-0000-7000-8000-000000000001','REQUESTER',decode(repeat('01',32),'hex'),decode(repeat('11',32),'hex')),
('sql058_security','58100000-0000-7000-8000-000000000002','SECURITY_REVIEWER',decode(repeat('02',32),'hex'),decode(repeat('12',32),'hex')),
('sql058_operations','58100000-0000-7000-8000-000000000003','OPERATIONS_APPROVER',decode(repeat('03',32),'hex'),decode(repeat('13',32),'hex')),
('sql058_executor','58100000-0000-7000-8000-000000000004','EXECUTOR',decode(repeat('04',32),'hex'),decode(repeat('14',32),'hex'));
RESET ROLE;

CREATE TEMP TABLE sql058_money_baseline AS SELECT
 infra.restore_table_fingerprint_v1('chain.blockchain_transactions') tx_fp,
 infra.restore_table_fingerprint_v1('payments.payment_allocations') allocation_fp,
 infra.restore_table_fingerprint_v1('payments.invoices') invoice_fp,
 infra.restore_table_fingerprint_v1('webhook.deliveries') webhook_fp,
 infra.restore_table_fingerprint_v1('fulfillment.holds') hold_fp;

SET SESSION AUTHORIZATION sql058_requester;
SELECT set_config('w2cpay.test.new_activation', :'new_activation', false),
       set_config('w2cpay.test.impact_assessment', :'impact_assessment_id', false),
       set_config('w2cpay.test.old_activation', :'verifier_attestation', false);
DO $$BEGIN
 BEGIN
  PERFORM * FROM chain.request_blocked_promotion_recovery_v2(
   '58100000-0000-7000-8000-000000000008','58100000-0000-7000-8000-000000000006',
   current_setting('w2cpay.test.new_activation')::uuid,current_setting('w2cpay.test.impact_assessment')::uuid,'SQL058 stale pre-block replay must fail',
   decode(repeat('20',32),'hex'),decode(repeat('30',32),'hex'),900);
  RAISE EXCEPTION 'pre-BLOCKED replay was accepted';
 EXCEPTION WHEN no_data_found THEN NULL;
 END;
 BEGIN
  PERFORM * FROM chain.request_blocked_promotion_recovery_v2(
   '58100000-0000-7000-8000-000000000008','58100000-0000-7000-8000-00000000000c',
   current_setting('w2cpay.test.old_activation')::uuid,current_setting('w2cpay.test.impact_assessment')::uuid,
   'SQL058 revoked historical activation must fail',decode(repeat('27',32),'hex'),decode(repeat('37',32),'hex'),900);
  RAISE EXCEPTION 'historical revoked activation was accepted';
 EXCEPTION WHEN object_not_in_prerequisite_state THEN NULL;
 END;
END$$;

SELECT result_request_id terminal_request FROM chain.request_blocked_promotion_recovery_v2(
 '58100000-0000-7000-8000-000000000008','58100000-0000-7000-8000-000000000007',
 :'new_activation',:'impact_assessment_id','SQL058 generation one terminal request',
 decode(repeat('25',32),'hex'),decode(repeat('35',32),'hex'),900) \gset
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION sql058_security;
SELECT * FROM chain.decide_blocked_promotion_recovery_v2(:'terminal_request','REJECT',
 'SQL058 generation one independent rejection',decode(repeat('26',32),'hex'),decode(repeat('36',32),'hex'));
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION sql058_requester;
SELECT result_request_id replay_terminal,result_generation replay_terminal_generation
FROM chain.request_blocked_promotion_recovery_v2(
 '58100000-0000-7000-8000-000000000008','58100000-0000-7000-8000-000000000007',
 :'new_activation',:'impact_assessment_id','SQL058 generation one terminal request',
 decode(repeat('25',32),'hex'),decode(repeat('35',32),'hex'),900) \gset
SELECT set_config('w2cpay.test.replay_terminal', :'replay_terminal', false),
       set_config('w2cpay.test.terminal_request', :'terminal_request', false),
       set_config('w2cpay.test.replay_terminal_generation', :'replay_terminal_generation', false);
DO $$BEGIN
 IF current_setting('w2cpay.test.replay_terminal')::uuid<>current_setting('w2cpay.test.terminal_request')::uuid OR current_setting('w2cpay.test.replay_terminal_generation')::bigint<>1 THEN
  RAISE EXCEPTION 'terminal idempotency replay escaped generation one';
 END IF;
END$$;
SELECT result_request_id recovery_request FROM chain.request_blocked_promotion_recovery_v2('58100000-0000-7000-8000-000000000008','58100000-0000-7000-8000-00000000000c',:'new_activation',:'impact_assessment_id','SQL058 fresh dual-source recovery request',decode(repeat('21',32),'hex'),decode(repeat('31',32),'hex'),900) \gset
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION sql058_security;SELECT * FROM chain.decide_blocked_promotion_recovery_v2(:'recovery_request','APPROVE','SQL058 independent security decision',decode(repeat('22',32),'hex'),decode(repeat('32',32),'hex'));RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION sql058_operations;SELECT * FROM chain.decide_blocked_promotion_recovery_v2(:'recovery_request','APPROVE','SQL058 independent operations decision',decode(repeat('23',32),'hex'),decode(repeat('33',32),'hex'));RESET SESSION AUTHORIZATION;
SELECT set_config('w2cpay.test.recovery_request', :'recovery_request', false);

DO $$DECLARE b sql058_money_baseline%ROWTYPE;BEGIN SELECT * INTO STRICT b FROM sql058_money_baseline;
 IF (SELECT status FROM chain.chain_discovery_recovery_requests_v2 WHERE id=current_setting('w2cpay.test.recovery_request')::uuid)<>'APPROVED' OR (SELECT status FROM chain.chain_discovery_promotions_v1 WHERE id='58100000-0000-7000-8000-000000000008')<>'BLOCKED' THEN RAISE EXCEPTION 'dual approval did not preserve the BLOCKED fact for executor';END IF;
 IF ROW(infra.restore_table_fingerprint_v1('chain.blockchain_transactions'),infra.restore_table_fingerprint_v1('payments.payment_allocations'),infra.restore_table_fingerprint_v1('payments.invoices'),infra.restore_table_fingerprint_v1('webhook.deliveries'),infra.restore_table_fingerprint_v1('fulfillment.holds')) IS DISTINCT FROM ROW(b.tx_fp,b.allocation_fp,b.invoice_fp,b.webhook_fp,b.hold_fp) THEN RAISE EXCEPTION 'recovery changed money, webhook, or fulfillment facts';END IF;
 IF (SELECT generation FROM chain.chain_discovery_recovery_requests_v2 WHERE id=current_setting('w2cpay.test.recovery_request')::uuid)<>2 OR
    (SELECT count(*) FROM chain.chain_discovery_recovery_executions_v2 WHERE request_id=current_setting('w2cpay.test.recovery_request')::uuid)<>0 OR
    EXISTS(SELECT 1 FROM chain.chain_discovery_recovery_decisions_v2 WHERE request_id=current_setting('w2cpay.test.recovery_request')::uuid AND generation<>2) THEN RAISE EXCEPTION 'generation two was not isolated';END IF;
END$$;

COMMIT;
\echo 'SQL058 blocked recovery V2 behavior: PASS'
