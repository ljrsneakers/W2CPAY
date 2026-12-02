\set ON_ERROR_STOP on
\set sql050_continue 1
\ir 050_activation_revocation_health.sql
\set ON_ERROR_ROLLBACK off
CREATE ROLE sql051_assessor LOGIN IN ROLE w2cpay_activation_impact_assessor;
CREATE ROLE sql051_approver LOGIN IN ROLE w2cpay_activation_impact_approver;
SET ROLE w2cpay_table_owner;
INSERT INTO auth.users(id,username,email,password_hash,two_factor_enabled) VALUES
('00000000-0000-7000-8000-000000005101','sql051_assessor','sql051a@example.invalid',repeat('a',32),true),
('00000000-0000-7000-8000-000000005102','sql051_approver','sql051p@example.invalid',repeat('p',32),true);
INSERT INTO chain.chain_activation_impact_principals_v1(login_role_name,user_id,duty,identity_sha256) VALUES
('sql051_assessor','00000000-0000-7000-8000-000000005101','ASSESSOR',decode(repeat('51',32),'hex')),
('sql051_approver','00000000-0000-7000-8000-000000005102','APPROVER',decode(repeat('52',32),'hex'));
RESET ROLE;
SET SESSION AUTHORIZATION sql051_assessor;
SELECT * FROM chain.preview_revoked_activation_impact_v1(:'verifier_attestation',0,1000000);
SELECT assessment_id AS impact_assessment_id FROM chain.create_revoked_activation_impact_assessment_v1(:'verifier_attestation',0,1000000,'independent retrospective impact evidence',decode(repeat('53',32),'hex'),decode(repeat('54',32),'hex')) \gset
SELECT assessment_id AS replay_assessment_id FROM chain.create_revoked_activation_impact_assessment_v1(:'verifier_attestation',0,1000000,'independent retrospective impact evidence',decode(repeat('53',32),'hex'),decode(repeat('54',32),'hex')) \gset
RESET SESSION AUTHORIZATION;
SELECT 1/(CASE WHEN :'impact_assessment_id'=:'replay_assessment_id' THEN 1 ELSE 0 END) AS replay_identity_ok;
SET SESSION AUTHORIZATION sql051_approver;
SELECT * FROM chain.approve_revoked_activation_impact_v1(:'impact_assessment_id','APPROVE','independent containment approval evidence',decode(repeat('55',32),'hex'),decode(repeat('56',32),'hex'));
SELECT * FROM chain.production_activation_impact_status_v1(:'verifier_attestation');
RESET SESSION AUTHORIZATION;
DO $$DECLARE d text;BEGIN
 SELECT pg_get_functiondef('chain.assert_activation_pair_for_money_path_v1(uuid,uuid,uuid,uuid)'::regprocedure) INTO d;
 IF d NOT LIKE '%cnt <> 1%' AND d NOT LIKE '%cnt<>1%' THEN RAISE EXCEPTION 'overlapping activation is not fail closed';END IF;
 IF EXISTS(SELECT 1 FROM chain.chain_discovery_transaction_provenance_v1 WHERE activation_attribution='AMBIGUOUS' AND activation_attestation_id IS NOT NULL) THEN RAISE EXCEPTION 'historical ambiguous attribution was fabricated';END IF;
 IF EXISTS(SELECT 1 FROM chain.chain_activation_impacted_invoices_v1 ii JOIN chain.chain_activation_impacted_transactions_v1 it ON it.assessment_id=ii.assessment_id AND it.blockchain_transaction_id=ii.blockchain_transaction_id WHERE NOT it.actionable) THEN RAISE EXCEPTION 'ambiguous candidate reached containment';END IF;
END$$;
\if :{?sql051_continue}
COMMIT;
\else
ROLLBACK;
\endif
\echo 'SQL051 activation retrospective impact: PASS'
