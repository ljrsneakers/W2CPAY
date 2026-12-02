\set ON_ERROR_STOP on
BEGIN;
CREATE TEMP TABLE sql049_payment_baseline AS
SELECT
 (SELECT count(*) FROM payments.invoices) AS invoice_count,
 (SELECT public.digest(convert_to(coalesce(string_agg(concat_ws('|',i.id,i.invoice_no,i.status,i.funding_outcome,i.received_amount_atomic,i.confirmed_amount_atomic,i.invoice_version,coalesce(extract(epoch FROM i.paid_at)::text,'null'),extract(epoch FROM i.created_at)::text,extract(epoch FROM i.updated_at)::text),E'\n' ORDER BY i.id),''),'UTF8'),'sha256') FROM payments.invoices i) AS invoice_digest,
 (SELECT count(*) FROM payments.payment_allocations) AS allocation_count,
 (SELECT public.digest(convert_to(coalesce(string_agg(concat_ws('|',a.id,a.invoice_id,a.blockchain_transaction_id,a.allocated_amount_atomic,a.match_method,a.status,extract(epoch FROM a.created_at)::text,extract(epoch FROM a.updated_at)::text),E'\n' ORDER BY a.id),''),'UTF8'),'sha256') FROM payments.payment_allocations a) AS allocation_digest;
DO $$DECLARE d text;BEGIN d:=pg_get_functiondef('chain.claim_tron_discovery_window_v3(character varying,uuid,integer,integer)'::regprocedure);IF d NOT LIKE '%assert_independent_discovery_activation_v1%' OR d NOT LIKE '%credential_fingerprint_sha256=b.credential_fingerprint_sha256%' OR d LIKE '%W2CPAY_DISCOVERY_PRODUCTION_GATE%' THEN RAISE EXCEPTION 'database activation/fingerprint gate missing or environment-controlled';END IF;IF has_table_privilege('w2cpay_activation_requester','payments.invoices','UPDATE') OR has_table_privilege('w2cpay_activation_operations_approver','chain.chain_production_activation_attestations_v1','INSERT') THEN RAISE EXCEPTION 'activation runtimes have direct state privilege';END IF;END$$;
SET ROLE w2cpay_table_owner;
INSERT INTO chain.chain_provider_groups(id,group_code,network,chain_id,operator_key,operator_name,trust_domain,assurance_type,expected_network_identity) VALUES
('49100000-0000-7000-8000-00000000000a','SQL049_A','TRON','mainnet','sql049-a','A','a.sql049.invalid','EXTERNAL_OPERATOR','TRON/mainnet#7000000/00000000006acfc007dc3ec1d8022c1388268ce7bbd836015558103ee4fb75b5'),
('49100000-0000-7000-8000-00000000000b','SQL049_B','TRON','mainnet','sql049-b','B','b.sql049.invalid','EXTERNAL_OPERATOR','TRON/mainnet#7000000/00000000006acfc007dc3ec1d8022c1388268ce7bbd836015558103ee4fb75b5');
INSERT INTO chain.chain_provider_manifests(id,provider_group_id,provider_group_config_version,manifest_version,operator_identity_sha256,trust_root_sha256,infrastructure_control_sha256,manifest_payload_sha256,approval_evidence_sha256,approved_at,valid_until) VALUES
('49100000-0000-7000-8000-00000000003a','49100000-0000-7000-8000-00000000000a',1,1,decode(repeat('11',32),'hex'),decode(repeat('12',32),'hex'),decode(repeat('13',32),'hex'),decode(repeat('14',32),'hex'),decode(repeat('15',32),'hex'),statement_timestamp()-interval '1 hour',statement_timestamp()+interval '10 days'),
('49100000-0000-7000-8000-00000000003b','49100000-0000-7000-8000-00000000000b',1,1,decode(repeat('21',32),'hex'),decode(repeat('22',32),'hex'),decode(repeat('23',32),'hex'),decode(repeat('24',32),'hex'),decode(repeat('25',32),'hex'),statement_timestamp()-interval '1 hour',statement_timestamp()+interval '10 days');
INSERT INTO chain.chain_discovery_collector_bindings_v3(login_role_name,collector_slot,provider_group_id,provider_manifest_id,collector_identity_sha256,credential_fingerprint_sha256,deployment_control_sha256,status) VALUES
('sql049_collector_a','A','49100000-0000-7000-8000-00000000000a','49100000-0000-7000-8000-00000000003a',decode(repeat('31',32),'hex'),decode(repeat('32',32),'hex'),decode(repeat('33',32),'hex'),'ACTIVE'),
('sql049_collector_b','B','49100000-0000-7000-8000-00000000000b','49100000-0000-7000-8000-00000000003b',decode(repeat('41',32),'hex'),decode(repeat('42',32),'hex'),decode(repeat('43',32),'hex'),'ACTIVE');
DO $$BEGIN BEGIN PERFORM chain.assert_independent_discovery_activation_v1('49100000-0000-7000-8000-00000000000a','49100000-0000-7000-8000-00000000003a');RAISE EXCEPTION USING ERRCODE='P0001',MESSAGE='unattested discovery accepted';EXCEPTION WHEN object_not_in_prerequisite_state THEN NULL;END;END$$;
INSERT INTO auth.users(id,username,email,password_hash,two_factor_enabled) VALUES('49100000-0000-7000-8000-000000000001','sql049_requester','requester@sql049.invalid',repeat('x',32),true),('49100000-0000-7000-8000-000000000002','sql049_security','security@sql049.invalid',repeat('y',32),true),('49100000-0000-7000-8000-000000000003','sql049_operations','operations@sql049.invalid',repeat('z',32),true);
RESET ROLE;
CREATE ROLE sql049_requester LOGIN;CREATE ROLE sql049_security LOGIN;CREATE ROLE sql049_operations LOGIN;
GRANT w2cpay_activation_requester,w2cpay_activation_security_reviewer TO sql049_requester;GRANT w2cpay_activation_security_reviewer TO sql049_security;GRANT w2cpay_activation_operations_approver TO sql049_operations;
SET ROLE w2cpay_table_owner;INSERT INTO chain.chain_activation_principals_v1(login_role_name,user_id,duty,identity_sha256) VALUES('sql049_requester','49100000-0000-7000-8000-000000000001','REQUESTER',decode(repeat('51',32),'hex')),('sql049_security','49100000-0000-7000-8000-000000000002','SECURITY_REVIEWER',decode(repeat('52',32),'hex')),('sql049_operations','49100000-0000-7000-8000-000000000003','OPERATIONS_APPROVER',decode(repeat('53',32),'hex'));RESET ROLE;
SET SESSION AUTHORIZATION sql049_requester;
DO $$BEGIN BEGIN PERFORM chain.request_production_activation_v1('49100000-0000-7000-8000-00000000000a','49100000-0000-7000-8000-00000000003a','49100000-0000-7000-8000-00000000000b','49100000-0000-7000-8000-00000000003b',decode(repeat('61',32),'hex'),decode(repeat('62',32),'hex'),64500,64500,decode(repeat('63',32),'hex'),decode(repeat('64',32),'hex'),'us-east-1','eu-west-1','198.51.100.10','203.0.113.10',decode(repeat('65',32),'hex'),decode(repeat('66',32),'hex'),decode(repeat('67',32),'hex'),decode(repeat('68',32),'hex'),decode(repeat('69',32),'hex'),86400);RAISE EXCEPTION USING ERRCODE='P0001',MESSAGE='same ASN accepted';EXCEPTION WHEN invalid_parameter_value THEN NULL;END;END$$;
SELECT result_request_id activation_request FROM chain.request_production_activation_v1('49100000-0000-7000-8000-00000000000a','49100000-0000-7000-8000-00000000003a','49100000-0000-7000-8000-00000000000b','49100000-0000-7000-8000-00000000003b',decode(repeat('61',32),'hex'),decode(repeat('62',32),'hex'),64500,64501,decode(repeat('63',32),'hex'),decode(repeat('64',32),'hex'),'us-east-1','eu-west-1','198.51.100.10','203.0.113.10',decode(repeat('65',32),'hex'),decode(repeat('66',32),'hex'),decode(repeat('67',32),'hex'),decode(repeat('68',32),'hex'),decode(repeat('69',32),'hex'),86400) \gset
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION sql049_security;SELECT * FROM chain.decide_production_activation_v1(:'activation_request','APPROVE','security reviewed independent evidence',decode(repeat('72',32),'hex'));RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION sql049_operations;SELECT * FROM chain.decide_production_activation_v1(:'activation_request','APPROVE','operations approved production evidence',decode(repeat('73',32),'hex'));RESET SESSION AUTHORIZATION;
SELECT a.id verifier_attestation,r.request_fingerprint_sha256 verifier_fingerprint,r.test_report_sha256 verifier_report FROM chain.chain_production_activation_attestations_v1 a JOIN chain.chain_activation_requests_v1 r ON r.id=a.request_id WHERE r.id=:'activation_request' \gset
CREATE ROLE sql049_verifier LOGIN;GRANT w2cpay_activation_verifier TO sql049_verifier;
SET ROLE w2cpay_table_owner;INSERT INTO chain.chain_activation_verifier_bindings_v1(login_role_name,verifier_identity_sha256,deployment_control_sha256) VALUES('sql049_verifier',decode(repeat('91',32),'hex'),decode(repeat('92',32),'hex'));RESET ROLE;
DO $$BEGIN IF has_table_privilege('sql049_verifier','chain.chain_production_activation_attestations_v1','SELECT') OR has_table_privilege('sql049_verifier','chain.chain_activation_requests_v1','SELECT') OR has_table_privilege('sql049_verifier','payments.invoices','UPDATE') THEN RAISE EXCEPTION 'verifier has direct table capability';END IF;END$$;
SET SESSION AUTHORIZATION sql049_verifier;SELECT * FROM chain.verify_production_activation_v1(:'verifier_attestation',decode(substring(:'verifier_fingerprint' from 3),'hex'),decode(substring(:'verifier_report' from 3),'hex'));RESET SESSION AUTHORIZATION;
\set ON_ERROR_ROLLBACK on
\set ON_ERROR_STOP off
SET SESSION AUTHORIZATION sql049_verifier;SELECT * FROM chain.verify_production_activation_v1(:'verifier_attestation',decode(repeat('ff',32),'hex'),decode(substring(:'verifier_report' from 3),'hex'));RESET SESSION AUTHORIZATION;
\set ON_ERROR_STOP on
\set ON_ERROR_ROLLBACK off
DO $$DECLARE aid uuid;b sql049_payment_baseline%ROWTYPE;ic bigint;idg bytea;ac bigint;adg bytea;BEGIN SELECT a.id INTO STRICT aid FROM chain.chain_production_activation_attestations_v1 a JOIN chain.chain_activation_requests_v1 r ON r.id=a.request_id WHERE r.requester_user_id='49100000-0000-7000-8000-000000000001';IF chain.assert_independent_discovery_activation_v1('49100000-0000-7000-8000-00000000000a','49100000-0000-7000-8000-00000000003a')<>aid THEN RAISE EXCEPTION 'activation assertion mismatch';END IF;
 SELECT * INTO STRICT b FROM sql049_payment_baseline;
 SELECT count(*),public.digest(convert_to(coalesce(string_agg(concat_ws('|',i.id,i.invoice_no,i.status,i.funding_outcome,i.received_amount_atomic,i.confirmed_amount_atomic,i.invoice_version,coalesce(extract(epoch FROM i.paid_at)::text,'null'),extract(epoch FROM i.created_at)::text,extract(epoch FROM i.updated_at)::text),E'\n' ORDER BY i.id),''),'UTF8'),'sha256') INTO ic,idg FROM payments.invoices i;
 SELECT count(*),public.digest(convert_to(coalesce(string_agg(concat_ws('|',a.id,a.invoice_id,a.blockchain_transaction_id,a.allocated_amount_atomic,a.match_method,a.status,extract(epoch FROM a.created_at)::text,extract(epoch FROM a.updated_at)::text),E'\n' ORDER BY a.id),''),'UTF8'),'sha256') INTO ac,adg FROM payments.payment_allocations a;
 IF ROW(ic,idg,ac,adg) IS DISTINCT FROM ROW(b.invoice_count,b.invoice_digest,b.allocation_count,b.allocation_digest) THEN RAISE EXCEPTION 'activation changed invoice/allocation facts';END IF;
 BEGIN UPDATE chain.chain_production_activation_attestations_v1 SET valid_until=clock_timestamp() WHERE id=aid;RAISE EXCEPTION USING ERRCODE='P0001',MESSAGE='attestation mutation accepted';EXCEPTION WHEN insufficient_privilege THEN NULL;END;END$$;
\if :{?sql049_continue}
\else
SAVEPOINT sql049_revoked;SET ROLE w2cpay_table_owner;INSERT INTO chain.chain_provider_manifest_revocations(provider_manifest_id,reason_code,evidence_sha256) VALUES('49100000-0000-7000-8000-00000000003a','SQL049_REVOKED',decode(repeat('fe',32),'hex'));RESET ROLE;
\set ON_ERROR_ROLLBACK on
\set ON_ERROR_STOP off
SET SESSION AUTHORIZATION sql049_verifier;SELECT * FROM chain.verify_production_activation_v1(:'verifier_attestation',decode(substring(:'verifier_fingerprint' from 3),'hex'),decode(substring(:'verifier_report' from 3),'hex'));RESET SESSION AUTHORIZATION;
\set ON_ERROR_STOP on
\set ON_ERROR_ROLLBACK off
ROLLBACK TO SAVEPOINT sql049_revoked;
SET ROLE w2cpay_table_owner;ALTER TABLE chain.chain_production_activation_attestations_v1 DISABLE TRIGGER activation_attestation_immutable;UPDATE chain.chain_production_activation_attestations_v1 SET valid_from=statement_timestamp()-interval '2 hours',valid_until=statement_timestamp()-interval '1 hour' WHERE id=:'verifier_attestation';ALTER TABLE chain.chain_production_activation_attestations_v1 ENABLE TRIGGER activation_attestation_immutable;RESET ROLE;
\set ON_ERROR_ROLLBACK on
\set ON_ERROR_STOP off
SET SESSION AUTHORIZATION sql049_verifier;SELECT * FROM chain.verify_production_activation_v1(:'verifier_attestation',decode(substring(:'verifier_fingerprint' from 3),'hex'),decode(substring(:'verifier_report' from 3),'hex'));RESET SESSION AUTHORIZATION;
\set ON_ERROR_STOP on
\set ON_ERROR_ROLLBACK off
SET ROLE w2cpay_table_owner;UPDATE chain.chain_activation_verifier_bindings_v1 SET status='REVOKED',updated_at=clock_timestamp()+interval '1 millisecond' WHERE login_role_name='sql049_verifier';RESET ROLE;
\set ON_ERROR_ROLLBACK on
\set ON_ERROR_STOP off
SET SESSION AUTHORIZATION sql049_verifier;SELECT * FROM chain.verify_production_activation_v1(:'verifier_attestation',decode(substring(:'verifier_fingerprint' from 3),'hex'),decode(substring(:'verifier_report' from 3),'hex'));RESET SESSION AUTHORIZATION;
\set ON_ERROR_STOP on
\set ON_ERROR_ROLLBACK off
\endif
\if :{?sql049_continue}
\else
ROLLBACK;
\endif
\echo 'SQL049 production activation attestation: PASS'
