\set ON_ERROR_STOP on
BEGIN;
DO $$ DECLARE d text;BEGIN
 PERFORM 'chain.request_blocked_promotion_recovery_v1(uuid,character varying,text,character varying,bytea,bytea,integer)'::regprocedure;
 PERFORM 'chain.decide_blocked_promotion_recovery_v1(uuid,character varying,text,bytea)'::regprocedure;
 IF has_table_privilege('w2cpay_discovery_recovery_requester','chain.chain_discovery_promotions_v1','UPDATE') OR has_table_privilege('w2cpay_discovery_recovery_approver','payments.invoices','UPDATE') THEN RAISE EXCEPTION 'recovery runtime has direct money/state privilege';END IF;
 d:=pg_get_functiondef('chain.decide_blocked_promotion_recovery_v1(uuid,character varying,text,bytea)'::regprocedure);
 IF d LIKE '%payments.invoices%' OR d LIKE '%payment_allocations%' OR d LIKE '%webhook%' OR d NOT LIKE '%requester_user_id=principal.user_id%' OR d NOT LIKE '%status=''BLOCKED'' FOR UPDATE%' THEN RAISE EXCEPTION 'separation or payment isolation contract missing';END IF;
END $$;
SET ROLE w2cpay_table_owner;
INSERT INTO pricing.currencies(id,code,kind,name,display_decimals,calculation_decimals) VALUES('47100000-0000-7000-8000-000000000001','T47','CRYPTO','SQL047 Fixture',6,6);
INSERT INTO chain.chain_assets(id,currency_id,network,chain_id,asset_code,token_standard,contract_address,contract_address_canonical,decimals,finality_policy) VALUES('47100000-0000-7000-8000-000000000002','47100000-0000-7000-8000-000000000001','TRON','mainnet','USDT','TRC20','TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t',decode('41a614f803b6fd780986a42c78ec9c7f77e6ded13c','hex'),6,'SOLIDIFIED');
INSERT INTO chain.chain_provider_groups(id,group_code,network,chain_id,operator_key,operator_name,trust_domain,assurance_type,expected_network_identity) VALUES
('47100000-0000-7000-8000-00000000000a','SQL047_A','TRON','mainnet','sql047-a','SQL047 A','a.sql047.invalid','EXTERNAL_OPERATOR','TRON/mainnet#7000000/00000000006acfc007dc3ec1d8022c1388268ce7bbd836015558103ee4fb75b5'),
('47100000-0000-7000-8000-00000000000b','SQL047_B','TRON','mainnet','sql047-b','SQL047 B','b.sql047.invalid','EXTERNAL_OPERATOR','TRON/mainnet#7000000/00000000006acfc007dc3ec1d8022c1388268ce7bbd836015558103ee4fb75b5');
INSERT INTO chain.chain_providers(id,provider_group_id,provider_code,display_name,provider_type,purpose) VALUES
('47100000-0000-7000-8000-00000000001a','47100000-0000-7000-8000-00000000000a','SQL047_A','SQL047 A','TRON_HTTP_API','DISCOVERY'),
('47100000-0000-7000-8000-00000000001b','47100000-0000-7000-8000-00000000000b','SQL047_B','SQL047 B','TRON_HTTP_API','DISCOVERY');
INSERT INTO chain.chain_provider_endpoints(id,provider_id,endpoint_code,host) VALUES
('47100000-0000-7000-8000-00000000002a','47100000-0000-7000-8000-00000000001a','SQL047_A','a.sql047.invalid'),
('47100000-0000-7000-8000-00000000002b','47100000-0000-7000-8000-00000000001b','SQL047_B','b.sql047.invalid');
INSERT INTO chain.chain_provider_manifests(id,provider_group_id,provider_group_config_version,manifest_version,operator_identity_sha256,trust_root_sha256,infrastructure_control_sha256,manifest_payload_sha256,approval_evidence_sha256,approved_at,valid_until) VALUES
('47100000-0000-7000-8000-00000000003a','47100000-0000-7000-8000-00000000000a',1,1,decode(repeat('a1',32),'hex'),decode(repeat('a2',32),'hex'),decode(repeat('a3',32),'hex'),decode(repeat('a4',32),'hex'),decode(repeat('a5',32),'hex'),statement_timestamp()-interval '1 hour',statement_timestamp()+interval '1 day'),
('47100000-0000-7000-8000-00000000003b','47100000-0000-7000-8000-00000000000b',1,1,decode(repeat('b1',32),'hex'),decode(repeat('b2',32),'hex'),decode(repeat('b3',32),'hex'),decode(repeat('b4',32),'hex'),decode(repeat('b5',32),'hex'),statement_timestamp()-interval '1 hour',statement_timestamp()+interval '1 day');
INSERT INTO chain.chain_discovery_windows_v3(id,chain_asset_id,provider_group_id,provider_manifest_id,provider_group_config_version,provider_id,provider_config_version,endpoint_id,endpoint_config_version,collector_login_role,scan_from_block,scan_through_block,lease_owner,lease_expires_at,target_count,target_fingerprint_sha256,status) VALUES
('47100000-0000-7000-8000-00000000004a','47100000-0000-7000-8000-000000000002','47100000-0000-7000-8000-00000000000a','47100000-0000-7000-8000-00000000003a',1,'47100000-0000-7000-8000-00000000001a',1,'47100000-0000-7000-8000-00000000002a',1,'a',97000000,97000000,gen_random_uuid(),clock_timestamp()+interval '1 minute',0,public.digest('','sha256'),'AGGREGATED'),
('47100000-0000-7000-8000-00000000004b','47100000-0000-7000-8000-000000000002','47100000-0000-7000-8000-00000000000b','47100000-0000-7000-8000-00000000003b',1,'47100000-0000-7000-8000-00000000001b',1,'47100000-0000-7000-8000-00000000002b',1,'b',97000000,97000000,gen_random_uuid(),clock_timestamp()+interval '1 minute',0,public.digest('','sha256'),'AGGREGATED');
WITH wire AS(SELECT jsonb_build_object('scan_from_block',97000000,'scan_through_block',97000000,'blocks',jsonb_build_array(jsonb_build_object('number',97000000,'hash',encode(int8send(97000000)||decode(repeat('aa',24),'hex'),'hex'),'parent_hash',repeat('b',64),'timestamp','2026-08-01T00:00:00Z'))) m,'{"transfers":[]}'::jsonb e)
INSERT INTO chain.chain_discovery_observations_v3(id,window_id,chain_asset_id,provider_group_id,provider_manifest_id,collector_login_role,scan_from_block,scan_through_block,manifest,events,payload_sha256,observed_at)
SELECT '47100000-0000-7000-8000-00000000005a'::uuid,'47100000-0000-7000-8000-00000000004a'::uuid,'47100000-0000-7000-8000-000000000002'::uuid,'47100000-0000-7000-8000-00000000000a'::uuid,'47100000-0000-7000-8000-00000000003a'::uuid,'a'::name,97000000::bigint,97000000::bigint,m,e,decode(repeat('c1',32),'hex'),statement_timestamp() FROM wire
UNION ALL SELECT '47100000-0000-7000-8000-00000000005b'::uuid,'47100000-0000-7000-8000-00000000004b'::uuid,'47100000-0000-7000-8000-000000000002'::uuid,'47100000-0000-7000-8000-00000000000b'::uuid,'47100000-0000-7000-8000-00000000003b'::uuid,'b'::name,97000000::bigint,97000000::bigint,m,e,decode(repeat('c2',32),'hex'),statement_timestamp() FROM wire;
INSERT INTO chain.chain_discovery_aggregations_v3(id,chain_asset_id,scan_from_block,scan_through_block,source_a_observation_id,source_b_observation_id,lease_owner,lease_expires_at,status,result_sha256,committed_at) VALUES('47100000-0000-7000-8000-000000000006','47100000-0000-7000-8000-000000000002',97000000,97000000,'47100000-0000-7000-8000-00000000005a','47100000-0000-7000-8000-00000000005b',gen_random_uuid(),clock_timestamp(),'COMMITTED',decode(repeat('d1',32),'hex'),clock_timestamp());
INSERT INTO chain.chain_discovery_promotions_v1(id,aggregation_id,lease_owner,lease_expires_at,status,blocked_reason_code,blocked_evidence_sha256) VALUES('47000000-0000-7000-8000-000000000008','47100000-0000-7000-8000-000000000006',gen_random_uuid(),clock_timestamp(),'BLOCKED','SQL047_FIXTURE',decode(repeat('e1',32),'hex'));
RESET ROLE;
SELECT id blocked_promotion FROM chain.chain_discovery_promotions_v1 WHERE status='BLOCKED' ORDER BY created_at LIMIT 1 \gset
INSERT INTO auth.users(id,username,email,password_hash,role,two_factor_enabled) VALUES
('47000000-0000-7000-8000-000000000001','sql047_requester','requester@sql047.invalid',repeat('x',32),'Platform Operator',true),
('47000000-0000-7000-8000-000000000002','sql047_approver','approver@sql047.invalid',repeat('y',32),'Super Admin',true);
CREATE ROLE sql047_requester LOGIN;CREATE ROLE sql047_approver LOGIN;CREATE ROLE sql047_unbound LOGIN;
GRANT w2cpay_discovery_recovery_requester TO sql047_requester,sql047_unbound;GRANT w2cpay_discovery_recovery_approver TO sql047_approver;
SET ROLE w2cpay_table_owner;
INSERT INTO chain.chain_discovery_recovery_principals_v1(login_role_name,user_id,duty,identity_sha256,status) VALUES('sql047_requester','47000000-0000-7000-8000-000000000001','REQUESTER',decode(repeat('11',32),'hex'),'ACTIVE'),('sql047_approver','47000000-0000-7000-8000-000000000002','APPROVER',decode(repeat('12',32),'hex'),'ACTIVE');
RESET ROLE;
SET SESSION AUTHORIZATION sql047_unbound;
DO $$BEGIN BEGIN PERFORM chain.request_blocked_promotion_recovery_v1('47000000-0000-7000-8000-000000000008','RETRY','valid operational recovery reason','ticket:SQL047-UNBOUND',decode(repeat('21',32),'hex'),decode(repeat('22',32),'hex'),300);RAISE EXCEPTION 'unbound requester accepted';EXCEPTION WHEN no_data_found THEN NULL;END;END$$;
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION sql047_requester;
SELECT result_request_id retry_request FROM chain.request_blocked_promotion_recovery_v1(:'blocked_promotion','RETRY','validated corrected provider evidence','ticket:SQL047-RETRY-001',decode(repeat('31',32),'hex'),decode(repeat('32',32),'hex'),300) \gset
-- Exact replay is idempotent.
SELECT * FROM chain.request_blocked_promotion_recovery_v1(:'blocked_promotion','RETRY','validated corrected provider evidence','ticket:SQL047-RETRY-001',decode(repeat('31',32),'hex'),decode(repeat('32',32),'hex'),300);
DO $$BEGIN BEGIN PERFORM chain.request_blocked_promotion_recovery_v1('47000000-0000-7000-8000-000000000008','ABANDON','different request with reused idempotency','ticket:SQL047-DIFFERENT',decode(repeat('33',32),'hex'),decode(repeat('32',32),'hex'),300);RAISE EXCEPTION 'idempotency conflict accepted';EXCEPTION WHEN SQLSTATE 'W2E01' THEN NULL;END;END$$;
RESET SESSION AUTHORIZATION;
SET ROLE w2cpay_table_owner;UPDATE chain.chain_discovery_promotions_v1 SET blocked_evidence_sha256=decode(repeat('ff',32),'hex') WHERE id=:'blocked_promotion';RESET ROLE;
SET SESSION AUTHORIZATION sql047_approver;
\set ON_ERROR_ROLLBACK on
\set ON_ERROR_STOP off
SELECT * FROM chain.decide_blocked_promotion_recovery_v1(:'retry_request','APPROVE','independent approval after evidence review',decode(repeat('34',32),'hex'));
\set ON_ERROR_STOP on
\set ON_ERROR_ROLLBACK off
RESET SESSION AUTHORIZATION;
SET ROLE w2cpay_table_owner;UPDATE chain.chain_discovery_promotions_v1 SET blocked_evidence_sha256=(SELECT blocked_evidence_snapshot_sha256 FROM chain.chain_discovery_recovery_requests_v1 WHERE id=:'retry_request') WHERE id=:'blocked_promotion';RESET ROLE;
SET SESSION AUTHORIZATION sql047_approver;
SELECT * FROM chain.decide_blocked_promotion_recovery_v1(:'retry_request','APPROVE','independent approval after evidence review',decode(repeat('34',32),'hex'));
RESET SESSION AUTHORIZATION;
DO $$BEGIN IF NOT EXISTS(SELECT 1 FROM chain.chain_discovery_promotions_v1 WHERE id='47000000-0000-7000-8000-000000000008' AND status='LEASED' AND blocked_reason_code IS NULL) THEN RAISE EXCEPTION 'approved retry did not safely reset queue';END IF;IF EXISTS(SELECT 1 FROM payments.payment_allocations) THEN RAISE EXCEPTION 'recovery touched allocation state';END IF;END$$;

-- Recreate a BLOCKED fact to exercise expiry without waiting in real time.
SET ROLE w2cpay_table_owner;UPDATE chain.chain_discovery_promotions_v1 SET status='BLOCKED',blocked_reason_code='TEST_REBLOCKED',blocked_evidence_sha256=decode(repeat('41',32),'hex'),lease_expires_at=clock_timestamp() WHERE id=:'blocked_promotion';RESET ROLE;
SET SESSION AUTHORIZATION sql047_requester;
SELECT result_request_id expired_request FROM chain.request_blocked_promotion_recovery_v1(:'blocked_promotion','ABANDON','request intentionally expired in SQL test','case:SQL047-EXPIRE-001',decode(repeat('42',32),'hex'),decode(repeat('43',32),'hex'),300) \gset
RESET SESSION AUTHORIZATION;
SET ROLE w2cpay_table_owner;UPDATE chain.chain_discovery_recovery_requests_v1 SET created_at=statement_timestamp()-interval '10 minutes',expires_at=statement_timestamp()-interval '5 minutes' WHERE id=:'expired_request';RESET ROLE;
SET SESSION AUTHORIZATION sql047_approver;SELECT * FROM chain.decide_blocked_promotion_recovery_v1(:'expired_request','APPROVE','approval must not revive expired request',decode(repeat('44',32),'hex'));RESET SESSION AUTHORIZATION;
DO $$BEGIN IF NOT EXISTS(SELECT 1 FROM chain.chain_discovery_recovery_requests_v1 WHERE action='ABANDON' AND status='EXPIRED') OR NOT EXISTS(SELECT 1 FROM chain.chain_discovery_promotions_v1 WHERE id='47000000-0000-7000-8000-000000000008' AND status='BLOCKED') THEN RAISE EXCEPTION 'expired approval changed promotion';END IF;END$$;

DO $$BEGIN BEGIN UPDATE chain.chain_discovery_recovery_audit_v1 SET snapshot='{}' WHERE event_type='REQUESTED';RAISE EXCEPTION 'audit mutation accepted';EXCEPTION WHEN insufficient_privilege THEN NULL;END;BEGIN DELETE FROM chain.chain_discovery_recovery_approvals_v1 WHERE decision='APPROVE';RAISE EXCEPTION 'approval deletion accepted';EXCEPTION WHEN insufficient_privilege THEN NULL;END;END$$;
SET ROLE w2cpay_table_owner;
UPDATE chain.chain_discovery_recovery_principals_v1 SET status='DISABLED',updated_at=clock_timestamp()+interval '1 millisecond' WHERE login_role_name='sql047_requester';
DO $$BEGIN BEGIN UPDATE chain.chain_discovery_recovery_principals_v1 SET status='ACTIVE',updated_at=clock_timestamp()+interval '2 milliseconds' WHERE login_role_name='sql047_requester';RAISE EXCEPTION USING ERRCODE='P0001',MESSAGE='disabled principal reactivated';EXCEPTION WHEN check_violation THEN NULL;END;END$$;
UPDATE chain.chain_discovery_recovery_principals_v1 SET status='REVOKED',updated_at=clock_timestamp()+interval '3 milliseconds' WHERE login_role_name='sql047_requester';
DO $$BEGIN BEGIN UPDATE chain.chain_discovery_recovery_principals_v1 SET status='DISABLED',updated_at=clock_timestamp()+interval '4 milliseconds' WHERE login_role_name='sql047_requester';RAISE EXCEPTION USING ERRCODE='P0001',MESSAGE='revoked principal changed';EXCEPTION WHEN check_violation THEN NULL;END;BEGIN UPDATE chain.chain_discovery_recovery_principals_v1 SET user_id='47000000-0000-7000-8000-000000000002',status='REVOKED',updated_at=clock_timestamp()+interval '5 milliseconds' WHERE login_role_name='sql047_requester';RAISE EXCEPTION USING ERRCODE='P0001',MESSAGE='principal identity rebound';EXCEPTION WHEN insufficient_privilege THEN NULL;END;END$$;
RESET ROLE;
ROLLBACK;
\echo 'SQL047 blocked promotion recovery: PASS'

