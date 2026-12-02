\set ON_ERROR_STOP on
BEGIN;

DO $contract$
DECLARE fn regprocedure; def text;
BEGIN
 FOREACH fn IN ARRAY ARRAY[
  'chain.claim_chain_finality_probes_v1(uuid,integer,integer)'::regprocedure,
  'chain.ingest_chain_finality_attestation_v1(uuid,integer,uuid,bigint,character varying,character varying,character varying,bigint,character varying,bigint,character varying,bigint,character varying,timestamp with time zone,character varying,integer,boolean,bytea,character varying,bytea,bytea,bytea,numeric,bytea,bytea,timestamp with time zone)'::regprocedure,
  'chain.complete_chain_finality_probe_v1(uuid,integer,uuid,bigint,character varying,character varying,integer)'::regprocedure
 ] LOOP
  SELECT pg_get_functiondef(fn) INTO def;
  IF def NOT LIKE '%PERFORM chain.assert_finality_runtime_identity_v1()%' THEN
   RAISE EXCEPTION 'runtime identity gate missing: %',fn;
  END IF;
 END LOOP;
 IF pg_get_functiondef('chain.assert_chain_finality_decision_v1()'::regprocedure)
    NOT LIKE '%PERFORM chain.assert_finality_manifest_quorum_v1(v_decision.id)%' THEN
  RAISE EXCEPTION 'decision manifest quorum gate missing';
 END IF;
 IF has_table_privilege('w2cpay_finality_attestor','chain.chain_provider_manifests','SELECT')
  OR has_table_privilege('w2cpay_finality_attestor','chain.chain_finality_collector_bindings','INSERT')
  OR has_table_privilege('w2cpay_watcher','chain.chain_provider_manifests','SELECT')
  OR has_function_privilege('public','chain.assert_finality_runtime_identity_v1()','EXECUTE') THEN
  RAISE EXCEPTION 'runtime provider identity capability is too broad';
 END IF;
END $contract$;

SET ROLE w2cpay_table_owner;
INSERT INTO chain.chain_provider_groups(id,group_code,network,chain_id,operator_key,
 operator_name,trust_domain,assurance_type,expected_network_identity)
VALUES
 ('36000000-0000-7000-8000-000000000001','V36_A','TRON','mainnet','claimed-a','Claimed A','a.invalid','EXTERNAL_OPERATOR','TRON/mainnet#7000000/00000000006acfc007dc3ec1d8022c1388268ce7bbd836015558103ee4fb75b5'),
 ('36000000-0000-7000-8000-000000000002','V36_B','TRON','mainnet','claimed-b','Claimed B','b.invalid','EXTERNAL_OPERATOR','TRON/mainnet#7000000/00000000006acfc007dc3ec1d8022c1388268ce7bbd836015558103ee4fb75b5');

INSERT INTO chain.chain_provider_manifests(provider_group_id,provider_group_config_version,
 manifest_version,operator_identity_sha256,trust_root_sha256,infrastructure_control_sha256,
 manifest_payload_sha256,approval_evidence_sha256,approved_at,valid_until)
VALUES('36000000-0000-7000-8000-000000000001',1,1,decode(repeat('01',32),'hex'),
 decode(repeat('02',32),'hex'),decode(repeat('03',32),'hex'),decode(repeat('04',32),'hex'),
 decode(repeat('05',32),'hex'),statement_timestamp()-interval '1 hour',statement_timestamp()+interval '1 day');

DO $same_operator_rejected$
BEGIN
 BEGIN
  INSERT INTO chain.chain_provider_manifests(provider_group_id,provider_group_config_version,
   manifest_version,operator_identity_sha256,trust_root_sha256,infrastructure_control_sha256,
   manifest_payload_sha256,approval_evidence_sha256,approved_at,valid_until)
  VALUES('36000000-0000-7000-8000-000000000002',1,1,decode(repeat('01',32),'hex'),
   decode(repeat('12',32),'hex'),decode(repeat('13',32),'hex'),decode(repeat('14',32),'hex'),
   decode(repeat('15',32),'hex'),statement_timestamp()-interval '1 hour',statement_timestamp()+interval '1 day');
  RAISE EXCEPTION 'same independently-approved operator identity accepted twice';
 EXCEPTION WHEN unique_violation THEN NULL; END;
END $same_operator_rejected$;

INSERT INTO chain.chain_provider_manifests(provider_group_id,provider_group_config_version,
 manifest_version,operator_identity_sha256,trust_root_sha256,infrastructure_control_sha256,
 manifest_payload_sha256,approval_evidence_sha256,approved_at,valid_until)
VALUES('36000000-0000-7000-8000-000000000002',1,1,decode(repeat('11',32),'hex'),
 decode(repeat('12',32),'hex'),decode(repeat('13',32),'hex'),decode(repeat('14',32),'hex'),
 decode(repeat('15',32),'hex'),statement_timestamp()-interval '1 hour',statement_timestamp()+interval '1 day');

-- Model the binding referenced by old attestations without provisioning a
-- real LOGIN in this disposable transaction. Rebinding that login to the
-- second manifest must not retroactively manufacture independent evidence.
RESET ROLE;
SET session_replication_role=replica;
SET ROLE w2cpay_table_owner;
INSERT INTO chain.chain_finality_attestor_principals(login_role_name,provider_group_id,
 provider_group_config_version,status)
VALUES('w2cpay_finality_v36a_login','36000000-0000-7000-8000-000000000001',1,'ACTIVE');
INSERT INTO chain.chain_finality_collector_bindings(login_role_name,provider_group_id,
 provider_group_config_version,provider_manifest_id,provider_manifest_version,
 collector_identity_sha256,credential_fingerprint_sha256,deployment_control_sha256,status)
SELECT 'w2cpay_finality_v36a_login','36000000-0000-7000-8000-000000000001',1,id,1,
 decode(repeat('21',32),'hex'),decode(repeat('22',32),'hex'),decode(repeat('23',32),'hex'),'ACTIVE'
FROM chain.chain_provider_manifests WHERE provider_group_id='36000000-0000-7000-8000-000000000001';
RESET ROLE;
SET session_replication_role=origin;
SET ROLE w2cpay_table_owner;

DO $historical_rebinding_attack$
DECLARE target_manifest uuid;
BEGIN
 SELECT id INTO STRICT target_manifest FROM chain.chain_provider_manifests
  WHERE provider_group_id='36000000-0000-7000-8000-000000000002';
 BEGIN
  UPDATE chain.chain_finality_collector_bindings
   SET provider_group_id='36000000-0000-7000-8000-000000000002',provider_manifest_id=target_manifest,
       collector_identity_sha256=decode(repeat('31',32),'hex'),
       credential_fingerprint_sha256=decode(repeat('32',32),'hex'),
       deployment_control_sha256=decode(repeat('33',32),'hex'),updated_at=clock_timestamp()
  WHERE login_role_name='w2cpay_finality_v36a_login';
  RAISE EXCEPTION 'historical collector identity was rebound';
 EXCEPTION WHEN insufficient_privilege THEN NULL; END;
END $historical_rebinding_attack$;

UPDATE chain.chain_finality_collector_bindings SET status='REVOKED',updated_at=clock_timestamp()+interval '1 second'
 WHERE login_role_name='w2cpay_finality_v36a_login';
DO $revival_attack$
BEGIN
 BEGIN
  UPDATE chain.chain_finality_collector_bindings SET status='ACTIVE',updated_at=clock_timestamp()+interval '2 seconds'
   WHERE login_role_name='w2cpay_finality_v36a_login';
  RAISE EXCEPTION 'revoked collector binding was reactivated';
 EXCEPTION WHEN check_violation THEN NULL; END;
END $revival_attack$;

DO $immutable_manifest$
BEGIN
 BEGIN
  UPDATE chain.chain_provider_manifests SET valid_until=valid_until+interval '1 day';
  RAISE EXCEPTION 'manifest mutation accepted';
 EXCEPTION WHEN insufficient_privilege THEN NULL; END;
END $immutable_manifest$;
RESET ROLE;

ROLLBACK;
\echo 'SQL043 TRON provider manifest boundary: PASS'
