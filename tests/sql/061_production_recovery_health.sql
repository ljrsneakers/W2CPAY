\set ON_ERROR_STOP on

CREATE ROLE sql061_exporter LOGIN IN ROLE w2cpay_restore_exporter;
SET SESSION AUTHORIZATION sql061_exporter;
SELECT 1/(CASE WHEN result_status='READY' AND result_blocked_promotions=0 AND result_active_requests=0 AND result_approved_unexecuted=0 AND result_expired_nonterminal=0 AND result_abandoned_unprogressed=0 THEN 1 ELSE 0 END) AS empty_ready_ok FROM chain.production_recovery_health_v1();
RESET SESSION AUTHORIZATION;

\ir 058_blocked_promotion_recovery_v2_behavior.sql
SET SESSION AUTHORIZATION sql061_exporter;
SELECT 1/(CASE WHEN result_status='BLOCKED' AND result_blocked_promotions=1 AND result_active_requests=1 AND result_approved_unexecuted=1 AND result_expired_nonterminal=0 THEN 1 ELSE 0 END) AS approved_blocked_ok FROM chain.production_recovery_health_v1();
RESET SESSION AUTHORIZATION;

SET SESSION AUTHORIZATION sql058_executor;
SELECT * FROM chain.execute_blocked_promotion_recovery_v2(:'recovery_request',decode(repeat('24',32),'hex'),decode(repeat('34',32),'hex'));
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION sql061_exporter;
SELECT 1/(CASE WHEN result_status='BLOCKED' AND result_blocked_promotions=0 AND result_active_requests=0 AND result_approved_unexecuted=0 AND result_expired_nonterminal=0 AND result_abandoned_unprogressed=1 THEN 1 ELSE 0 END) AS abandoned_replay_not_promoted_ok FROM chain.production_recovery_health_v1();
RESET SESSION AUTHORIZATION;

BEGIN;
SET ROLE w2cpay_table_owner;
INSERT INTO chain.chain_discovery_recovery_requests_v2(id,blocked_promotion_id,blocked_aggregation_id,replay_aggregation_id,activation_attestation_id,blocked_anchor_sha256,replay_anchor_sha256,containment_assessment_id,generation,requester_user_id,requester_login_role,reason,evidence_sha256,idempotency_key_sha256,request_fingerprint_sha256,status,expires_at,created_at)
SELECT '61000000-0000-7000-8000-000000000001',r.blocked_promotion_id,r.blocked_aggregation_id,
 (SELECT a.id FROM chain.chain_discovery_aggregations_v3 a WHERE NOT EXISTS(SELECT 1 FROM chain.chain_discovery_recovery_requests_v2 x WHERE x.replay_aggregation_id=a.id) ORDER BY a.id LIMIT 1),
 r.activation_attestation_id,r.blocked_anchor_sha256,r.replay_anchor_sha256,r.containment_assessment_id,r.generation+1,r.requester_user_id,r.requester_login_role,'SQL061 deliberately expired nonterminal health fixture',decode(repeat('41',32),'hex'),decode(repeat('42',32),'hex'),decode(repeat('43',32),'hex'),'APPROVED',statement_timestamp()-interval '5 minutes',statement_timestamp()-interval '10 minutes'
FROM chain.chain_discovery_recovery_requests_v2 r WHERE r.id=:'recovery_request'::uuid;
RESET ROLE;
SET SESSION AUTHORIZATION sql061_exporter;
SELECT 1/(CASE WHEN result_status='BLOCKED' AND result_expired_nonterminal=1 AND result_abandoned_unprogressed=1 THEN 1 ELSE 0 END) AS expired_fail_closed_ok FROM chain.production_recovery_health_v1();
RESET SESSION AUTHORIZATION;
ROLLBACK;

DO $$BEGIN
 IF has_function_privilege('public','chain.production_recovery_health_v1()','EXECUTE') OR has_function_privilege('w2cpay_api','chain.production_recovery_health_v1()','EXECUTE') THEN RAISE EXCEPTION 'recovery health leaked to runtime/public';END IF;
 IF NOT has_function_privilege('w2cpay_restore_exporter','chain.production_recovery_health_v1()','EXECUTE') THEN RAISE EXCEPTION 'restore exporter lacks recovery health';END IF;
END$$;
\echo 'SQL061 production recovery health PASS'
