\set ON_ERROR_STOP on
BEGIN;

DO $$DECLARE d text;BEGIN
 IF EXISTS(SELECT 1 FROM pg_roles WHERE rolname IN('w2cpay_discovery_recovery_requester','w2cpay_discovery_recovery_security','w2cpay_discovery_recovery_operations','w2cpay_discovery_recovery_executor') AND (rolcanlogin OR rolinherit OR rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls)) THEN RAISE EXCEPTION 'recovery capability role posture is unsafe';END IF;
 d:=pg_get_functiondef('chain.request_blocked_promotion_recovery_v1(uuid,character varying,text,character varying,bytea,bytea,integer)'::regprocedure);
 IF d NOT LIKE '%legacy blocked recovery is disabled%' THEN RAISE EXCEPTION 'legacy request remains open';END IF;
 d:=pg_get_functiondef('chain.decide_blocked_promotion_recovery_v1(uuid,character varying,text,bytea)'::regprocedure);
 IF d NOT LIKE '%legacy blocked recovery decision is disabled%' THEN RAISE EXCEPTION 'legacy decision remains open';END IF;
 IF has_function_privilege('w2cpay_discovery_recovery_requester','chain.request_blocked_promotion_recovery_v1(uuid,character varying,text,character varying,bytea,bytea,integer)','EXECUTE') OR has_function_privilege('w2cpay_discovery_recovery_approver','chain.decide_blocked_promotion_recovery_v1(uuid,character varying,text,bytea)','EXECUTE') THEN RAISE EXCEPTION 'legacy recovery capability remains granted';END IF;
 IF has_function_privilege('public','chain.assert_blocked_recovery_readiness_v2(uuid)','EXECUTE') OR has_function_privilege('public','chain.execute_blocked_promotion_recovery_v2(uuid,bytea,bytea)','EXECUTE') THEN RAISE EXCEPTION 'security definer helper/entry is public';END IF;
 IF NOT has_function_privilege('w2cpay_discovery_recovery_security','chain.decide_blocked_promotion_recovery_v2(uuid,character varying,text,bytea,bytea)','EXECUTE') OR NOT has_function_privilege('w2cpay_discovery_recovery_operations','chain.decide_blocked_promotion_recovery_v2(uuid,character varying,text,bytea,bytea)','EXECUTE') OR NOT has_function_privilege('w2cpay_discovery_recovery_executor','chain.execute_blocked_promotion_recovery_v2(uuid,bytea,bytea)','EXECUTE') THEN RAISE EXCEPTION 'narrow v2 grants missing';END IF;
END$$;

DO $$DECLARE def text;BEGIN
 def:=pg_get_functiondef('chain.request_blocked_promotion_recovery_v2(uuid,uuid,uuid,uuid,text,bytea,bytea,integer)'::regprocedure);
 IF def NOT LIKE '%pg_advisory_xact_lock%' OR def NOT LIKE '%coalesce(max(generation)%' OR def NOT LIKE '%p_containment IS NULL%' OR def NOT LIKE '%chain_production_activation_attestations_v1%' THEN RAISE EXCEPTION 'request lacks lock, generation, mandatory containment, or incident activation binding';END IF;
 def:=pg_get_functiondef('chain.execute_blocked_promotion_recovery_v2(uuid,bytea,bytea)'::regprocedure);
 IF def LIKE '%status = ''LEASED''%' OR def LIKE '%blocked_evidence_sha256 = NULL%' OR def NOT LIKE '%assert_blocked_recovery_readiness_v2%' OR def NOT LIKE '%recovery_v2_request_id%' THEN RAISE EXCEPTION 'execute can resurrect/erase BLOCKED or lacks current readiness/link';END IF;
 def:=pg_get_functiondef('chain.assert_blocked_recovery_readiness_v2(uuid)'::regprocedure);
 IF def NOT LIKE '%ACKNOWLEDGED_EXTERNAL_ACTION_REQUIRED%' OR def NOT LIKE '%status=''CONFLICT''%' OR def NOT LIKE '%chain_production_activation_revocations_v1%' OR def NOT LIKE '%status=''CONTAINED''%' THEN RAISE EXCEPTION 'readiness omits fulfillment, conflict, revocation, or containment recheck';END IF;
END$$;

DO $$DECLARE n int;BEGIN
 SELECT count(*) INTO n FROM pg_trigger WHERE tgrelid IN('chain.chain_discovery_recovery_requests_v2'::regclass,'chain.chain_discovery_recovery_decisions_v2'::regclass,'chain.chain_discovery_recovery_executions_v2'::regclass,'chain.chain_discovery_recovery_audit_v2'::regclass) AND tgenabled<>'D' AND (tgtype&32)=32;
 IF n<>4 THEN RAISE EXCEPTION 'all recovery evidence tables require no-TRUNCATE triggers, got %',n;END IF;
 IF NOT EXISTS(SELECT 1 FROM pg_class c JOIN pg_index i ON i.indexrelid=c.oid WHERE c.relname='uq_discovery_recovery_v2_active_incident' AND i.indisunique AND i.indpred IS NOT NULL) THEN RAISE EXCEPTION 'active-incident partial unique index missing';END IF;
 IF EXISTS(SELECT 1 FROM pg_constraint WHERE conrelid='chain.chain_discovery_recovery_requests_v2'::regclass AND contype='u' AND pg_get_constraintdef(oid) LIKE '%blocked_promotion_id%') THEN RAISE EXCEPTION 'terminal incident is globally unique and cannot start a fresh generation';END IF;
END$$;

DO $$BEGIN
 BEGIN PERFORM * FROM chain.request_blocked_promotion_recovery_v1(gen_random_uuid(),'RETRY','legacy retry must remain permanently disabled','ticket:legacy',digest('a','sha256'),digest('b','sha256'),300);RAISE EXCEPTION 'legacy request unexpectedly ran';EXCEPTION WHEN SQLSTATE '55000' THEN NULL;END;
 BEGIN PERFORM * FROM chain.decide_blocked_promotion_recovery_v1(gen_random_uuid(),'APPROVE','legacy decision must remain disabled',digest('c','sha256'));RAISE EXCEPTION 'legacy decision unexpectedly ran';EXCEPTION WHEN SQLSTATE '55000' THEN NULL;END;
END$$;

ROLLBACK;
\echo 'Blocked promotion recovery V2 security tests passed.'
