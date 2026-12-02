\set ON_ERROR_STOP on
\set sql049_continue 1
\ir 049_production_activation_attestation.sql
\unset sql049_continue

-- Attach an exact, independently observed activation provenance fact to the
-- real paid transaction already allocated to invoice 601 in the V45 fixture.
SET ROLE w2cpay_table_owner;
INSERT INTO chain.chain_providers(id,provider_group_id,provider_code,display_name,provider_type,purpose,priority,status)
VALUES
 ('52000000-0000-7000-8000-00000000001a','49100000-0000-7000-8000-00000000000a','SQL052_A','SQL052 A','TRONGRID','DISCOVERY',100,'ACTIVE'),
 ('52000000-0000-7000-8000-00000000001b','49100000-0000-7000-8000-00000000000b','SQL052_B','SQL052 B','TRON_FULL_NODE','DISCOVERY',100,'ACTIVE');
INSERT INTO chain.chain_provider_endpoints(id,provider_id,endpoint_code,host,port,base_path,auth_scheme,priority,connect_timeout_ms,request_timeout_ms,max_response_bytes,max_redirects,status)
VALUES
 ('52000000-0000-7000-8000-00000000002a','52000000-0000-7000-8000-00000000001a','SQL052_A','a.sql052.invalid',443,'/','NONE',100,1000,3000,1048576,0,'ACTIVE'),
 ('52000000-0000-7000-8000-00000000002b','52000000-0000-7000-8000-00000000001b','SQL052_B','b.sql052.invalid',443,'/','NONE',100,1000,3000,1048576,0,'ACTIVE');
CREATE TEMP TABLE sql052_target AS
SELECT count(*)::bigint n,public.digest(convert_to(coalesce(string_agg(id::text||':'||version::text,',' ORDER BY id),''),'UTF8'),'sha256') f
FROM wallet.wallets WHERE chain_asset_id='28000000-0000-7000-8000-000000000004' AND status='ACTIVE';
INSERT INTO chain.chain_discovery_windows_v3(id,chain_asset_id,provider_group_id,provider_manifest_id,provider_group_config_version,provider_id,provider_config_version,endpoint_id,endpoint_config_version,collector_login_role,scan_from_block,scan_through_block,lease_owner,lease_expires_at,target_count,target_fingerprint_sha256,status,endpoint_auth_scheme)
SELECT '52000000-0000-7000-8000-00000000004a','28000000-0000-7000-8000-000000000004','49100000-0000-7000-8000-00000000000a','49100000-0000-7000-8000-00000000003a',1,'52000000-0000-7000-8000-00000000001a',1,'52000000-0000-7000-8000-00000000002a',1,'sql049_collector_a',1001,1001,gen_random_uuid(),clock_timestamp()+interval '1 minute',n,f,'AGGREGATED','NONE' FROM sql052_target;
INSERT INTO chain.chain_discovery_windows_v3(id,chain_asset_id,provider_group_id,provider_manifest_id,provider_group_config_version,provider_id,provider_config_version,endpoint_id,endpoint_config_version,collector_login_role,scan_from_block,scan_through_block,lease_owner,lease_expires_at,target_count,target_fingerprint_sha256,status,endpoint_auth_scheme)
SELECT '52000000-0000-7000-8000-00000000004b','28000000-0000-7000-8000-000000000004','49100000-0000-7000-8000-00000000000b','49100000-0000-7000-8000-00000000003b',1,'52000000-0000-7000-8000-00000000001b',1,'52000000-0000-7000-8000-00000000002b',1,'sql049_collector_b',1001,1001,gen_random_uuid(),clock_timestamp()+interval '1 minute',n,f,'AGGREGATED','NONE' FROM sql052_target;
CREATE TEMP TABLE sql052_wire AS SELECT jsonb_build_object('scan_from_block',1001,'scan_through_block',1001,'blocks','[]'::jsonb) manifest,jsonb_build_object('transfers','[]'::jsonb) events;
INSERT INTO chain.chain_discovery_observations_v3(id,window_id,chain_asset_id,provider_group_id,provider_manifest_id,collector_login_role,scan_from_block,scan_through_block,manifest,events,payload_sha256,observed_at)
SELECT '52000000-0000-7000-8000-00000000005a','52000000-0000-7000-8000-00000000004a','28000000-0000-7000-8000-000000000004','49100000-0000-7000-8000-00000000000a','49100000-0000-7000-8000-00000000003a','sql049_collector_a',1001,1001,manifest,events,decode(repeat('a1',32),'hex'),clock_timestamp() FROM sql052_wire;
INSERT INTO chain.chain_discovery_observations_v3(id,window_id,chain_asset_id,provider_group_id,provider_manifest_id,collector_login_role,scan_from_block,scan_through_block,manifest,events,payload_sha256,observed_at)
SELECT '52000000-0000-7000-8000-00000000005b','52000000-0000-7000-8000-00000000004b','28000000-0000-7000-8000-000000000004','49100000-0000-7000-8000-00000000000b','49100000-0000-7000-8000-00000000003b','sql049_collector_b',1001,1001,manifest,events,decode(repeat('b1',32),'hex'),clock_timestamp() FROM sql052_wire;
INSERT INTO chain.chain_discovery_aggregations_v3(id,chain_asset_id,scan_from_block,scan_through_block,source_a_observation_id,source_b_observation_id,lease_owner,lease_expires_at,status,result_sha256,committed_at)
VALUES('52000000-0000-7000-8000-000000000006','28000000-0000-7000-8000-000000000004',1001,1001,'52000000-0000-7000-8000-00000000005a','52000000-0000-7000-8000-00000000005b',gen_random_uuid(),clock_timestamp(),'COMMITTED',decode(repeat('c1',32),'hex'),clock_timestamp());
INSERT INTO chain.chain_discovery_transaction_provenance_v1(blockchain_transaction_id,aggregation_id,source_a_observation_id,source_b_observation_id,canonical_evidence_sha256)
VALUES('28000000-0000-7000-8000-000000000701','52000000-0000-7000-8000-000000000006','52000000-0000-7000-8000-00000000005a','52000000-0000-7000-8000-00000000005b',decode(repeat('d1',32),'hex'));

-- Give the real payment.paid outbox a delivery that containment must disable.
INSERT INTO webhook.endpoints(id,endpoint_no,merchant_id,store_id,url_normalized,host,status,is_default,activated_at,verified_at,verification_evidence_digest,verification_remote_ip)
SELECT '52000000-0000-7000-8000-000000000101','whep_01ARZ3NDEKTSV4RRFFQ69G5FAV',merchant_id,store_id,'https://callback.sql052.invalid/pay','callback.sql052.invalid','ACTIVE',true,clock_timestamp(),clock_timestamp(),decode(repeat('e1',32),'hex'),'198.51.100.52' FROM payments.invoices WHERE id='28000000-0000-7000-8000-000000000601';
INSERT INTO webhook.secret_versions(endpoint_id,secret_version,envelope_version,secret_ciphertext,secret_nonce,secret_key_version,status,valid_from,issuance_id)
VALUES('52000000-0000-7000-8000-000000000101',1,1,decode(repeat('11',48),'hex'),decode(repeat('12',12),'hex'),1,'CURRENT',clock_timestamp(),'52000000-0000-7000-8000-000000000102');
INSERT INTO webhook.events(id,event_id,source_outbox_event_id,merchant_id,store_id,invoice_id,invoice_version,event_type,payload_json,payload_bytes,created_at)
SELECT '52000000-0000-7000-8000-000000000103','evt_52000000000000000000000000000103',o.id,i.merchant_id,i.store_id,i.id,i.invoice_version,'payment.paid',o.payload,convert_to(o.payload::text,'UTF8'),o.created_at FROM infra.outbox_events o JOIN payments.invoices i ON i.id=o.aggregate_id WHERE i.id='28000000-0000-7000-8000-000000000601' AND o.event_type='payment.paid';
INSERT INTO webhook.deliveries(id,delivery_id,webhook_event_id,endpoint_id,endpoint_config_version,secret_version,callback_url_snapshot,status)
VALUES('52000000-0000-7000-8000-000000000104','whd_52000000000000000000000000000104','52000000-0000-7000-8000-000000000103','52000000-0000-7000-8000-000000000101',1,1,'https://callback.sql052.invalid/pay','PENDING');
RESET ROLE;

-- Revoke the activation through its runtime capability, then assess the exact
-- historical fact through the independent assessor/approver capabilities.
CREATE ROLE sql052_revoker LOGIN IN ROLE w2cpay_activation_revoker;
CREATE ROLE sql052_assessor LOGIN IN ROLE w2cpay_activation_impact_assessor;
CREATE ROLE sql052_approver LOGIN IN ROLE w2cpay_activation_impact_approver;
SET ROLE w2cpay_table_owner;
INSERT INTO auth.users(id,username,email,password_hash,two_factor_enabled) VALUES
 ('52000000-0000-7000-8000-000000000201','sql052_revoker','r@sql052.invalid',repeat('r',32),true),
 ('52000000-0000-7000-8000-000000000202','sql052_assessor','a@sql052.invalid',repeat('a',32),true),
 ('52000000-0000-7000-8000-000000000203','sql052_approver','p@sql052.invalid',repeat('p',32),true);
INSERT INTO chain.chain_activation_revoker_bindings_v1(login_role_name,user_id,identity_sha256) VALUES('sql052_revoker','52000000-0000-7000-8000-000000000201',decode(repeat('21',32),'hex'));
INSERT INTO chain.chain_activation_impact_principals_v1(login_role_name,user_id,duty,identity_sha256) VALUES
 ('sql052_assessor','52000000-0000-7000-8000-000000000202','ASSESSOR',decode(repeat('22',32),'hex')),
 ('sql052_approver','52000000-0000-7000-8000-000000000203','APPROVER',decode(repeat('23',32),'hex'));
RESET ROLE;
SET SESSION AUTHORIZATION sql052_revoker;
SELECT result_revocation_id FROM chain.revoke_production_activation_v1(:'verifier_attestation','sql052 exact provenance revocation',decode(repeat('24',32),'hex'),decode(repeat('25',32),'hex')) \gset
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION sql052_assessor;
SELECT assessment_id FROM chain.create_revoked_activation_impact_assessment_v1(:'verifier_attestation',1001,1001,'sql052 exact impact evidence',decode(repeat('26',32),'hex'),decode(repeat('27',32),'hex')) \gset
RESET SESSION AUTHORIZATION;
SELECT 1/(CASE WHEN EXISTS(SELECT 1 FROM chain.chain_activation_impacted_transactions_v1 WHERE assessment_id=:'assessment_id' AND blockchain_transaction_id='28000000-0000-7000-8000-000000000701' AND actionable) THEN 1 ELSE 0 END) AS exact_transaction_actionable;
SELECT 1/(CASE WHEN EXISTS(SELECT 1 FROM chain.chain_activation_impacted_invoices_v1 WHERE assessment_id=:'assessment_id' AND invoice_id='28000000-0000-7000-8000-000000000601' AND containment_action='HOLD_REQUIRED') THEN 1 ELSE 0 END) AS paid_invoice_hold_required;
SET SESSION AUTHORIZATION sql052_approver;
SELECT * FROM chain.approve_revoked_activation_impact_v1(:'assessment_id','APPROVE','sql052 independent containment',decode(repeat('28',32),'hex'),decode(repeat('29',32),'hex'));
RESET SESSION AUTHORIZATION;

-- Non-payment lifecycle events for the same held invoice remain operable.
SET ROLE w2cpay_table_owner;
INSERT INTO infra.outbox_events(id,event_id,aggregate_type,aggregate_id,aggregate_version,event_type,payload,state)
VALUES
 ('52000000-0000-7000-8000-000000000301','evt_52000000000000000000000000000301','INVOICE','28000000-0000-7000-8000-000000000601',5,'payment.manual_review','{}','PENDING'),
 ('52000000-0000-7000-8000-000000000302','evt_52000000000000000000000000000302','INVOICE','28000000-0000-7000-8000-000000000601',6,'payment.refunded','{}','PENDING');
UPDATE infra.outbox_events SET state='FAILED',last_error_code='SQL052_EXPECTED' WHERE id IN('52000000-0000-7000-8000-000000000301','52000000-0000-7000-8000-000000000302');
INSERT INTO webhook.events(id,event_id,source_outbox_event_id,merchant_id,store_id,invoice_id,invoice_version,event_type,payload_json,payload_bytes,created_at)
SELECT '52000000-0000-7000-8000-000000000311','evt_52000000000000000000000000000311',o.id,i.merchant_id,i.store_id,i.id,5,o.event_type,o.payload,convert_to(o.payload::text,'UTF8'),o.created_at FROM infra.outbox_events o JOIN payments.invoices i ON i.id=o.aggregate_id WHERE o.id='52000000-0000-7000-8000-000000000301';
INSERT INTO webhook.deliveries(id,delivery_id,webhook_event_id,endpoint_id,endpoint_config_version,secret_version,callback_url_snapshot,status)
VALUES('52000000-0000-7000-8000-000000000312','whd_52000000000000000000000000000312','52000000-0000-7000-8000-000000000311','52000000-0000-7000-8000-000000000101',1,1,'https://callback.sql052.invalid/pay','PENDING');
UPDATE webhook.deliveries SET status='RETRYING',attempt_count=1,last_error_code='SQL052_EXPECTED' WHERE id='52000000-0000-7000-8000-000000000312';
RESET ROLE;

DO $$DECLARE paid_outbox uuid;BEGIN
 SELECT id INTO STRICT paid_outbox FROM infra.outbox_events WHERE aggregate_id='28000000-0000-7000-8000-000000000601' AND event_type='payment.paid';
 IF (SELECT state FROM infra.outbox_events WHERE id=paid_outbox)<>'DEAD' OR (SELECT status FROM webhook.deliveries WHERE id='52000000-0000-7000-8000-000000000104')<>'DISABLED' THEN RAISE EXCEPTION 'containment did not kill paid delivery/outbox';END IF;
 BEGIN UPDATE infra.outbox_events SET state='PENDING' WHERE id=paid_outbox;RAISE EXCEPTION 'paid outbox resurrected';EXCEPTION WHEN check_violation THEN NULL;END;
 BEGIN UPDATE webhook.deliveries SET status='PENDING' WHERE id='52000000-0000-7000-8000-000000000104';RAISE EXCEPTION 'paid delivery resurrected';EXCEPTION WHEN check_violation THEN NULL;END;
 BEGIN UPDATE infra.outbox_events SET event_type='payment.manual_review' WHERE id=paid_outbox;RAISE EXCEPTION 'OLD paid outbox identity moved out';EXCEPTION WHEN check_violation THEN NULL;END;
 BEGIN UPDATE webhook.deliveries SET webhook_event_id='52000000-0000-7000-8000-000000000311' WHERE id='52000000-0000-7000-8000-000000000104';RAISE EXCEPTION 'OLD paid delivery identity moved out';EXCEPTION WHEN check_violation THEN NULL;END;
 BEGIN UPDATE webhook.deliveries SET webhook_event_id='52000000-0000-7000-8000-000000000103',status='DISABLED' WHERE id='52000000-0000-7000-8000-000000000312';RAISE EXCEPTION 'NEW paid delivery identity moved in';EXCEPTION WHEN check_violation THEN NULL;END;
END$$;

DO $$BEGIN
 IF (SELECT count(*) FROM infra.outbox_events WHERE id IN('52000000-0000-7000-8000-000000000301','52000000-0000-7000-8000-000000000302') AND state='FAILED')<>2 THEN RAISE EXCEPTION 'manual_review/refunded were falsely fenced';END IF;
 IF (SELECT status FROM webhook.deliveries WHERE id='52000000-0000-7000-8000-000000000312')<>'RETRYING' THEN RAISE EXCEPTION 'manual_review delivery was falsely fenced';END IF;
 BEGIN UPDATE infra.outbox_events SET aggregate_id='28000000-0000-7000-8000-000000000601',event_type='payment.paid',state='DEAD' WHERE id='52000000-0000-7000-8000-000000000301';RAISE EXCEPTION 'NEW paid outbox identity moved in';EXCEPTION WHEN check_violation THEN NULL;END;
END$$;
ROLLBACK;
\echo 'SQL052 activation containment fence: PASS'
