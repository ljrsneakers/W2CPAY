\set ON_ERROR_STOP on
BEGIN;
DO $t$
BEGIN
 IF to_regprocedure('webhook.create_endpoint_v2(uuid,character varying,uuid,uuid,text,character varying,text,boolean,text,uuid,bytea,bytea,integer,uuid,uuid,character varying,bytea,bytea,bytea,bytea,inet,character varying)') IS NULL
 OR to_regprocedure('webhook.admin_request_endpoint_verification_v2(uuid,character varying,uuid,uuid,bigint,bytea,bytea,bytea,bytea,integer,integer,uuid,uuid,text,character varying,bytea,bytea,bytea,bytea,inet,character varying)') IS NULL
 OR to_regprocedure('webhook.resolve_verified_endpoint_v2(uuid,uuid,character varying,uuid,bigint)') IS NULL THEN
  RAISE EXCEPTION 'V33 endpoint contracts missing';END IF;
 IF has_function_privilege('w2cpay_api','webhook.request_endpoint_verification_v2(uuid,character varying,uuid,uuid,bigint,bytea,bytea,bytea,bytea,integer,integer)','EXECUTE')
 OR NOT has_function_privilege('w2cpay_api','webhook.admin_request_endpoint_verification_v2(uuid,character varying,uuid,uuid,bigint,bytea,bytea,bytea,bytea,integer,integer,uuid,uuid,text,character varying,bytea,bytea,bytea,bytea,inet,character varying)','EXECUTE') THEN
  RAISE EXCEPTION 'verification privilege boundary unsafe';END IF;
 IF EXISTS(SELECT 1 FROM information_schema.role_table_grants WHERE grantee IN('w2cpay_api','w2cpay_api_login') AND table_schema='webhook') THEN
  RAISE EXCEPTION 'API has webhook table grants';END IF;
 IF NOT EXISTS(SELECT 1 FROM pg_constraint WHERE conrelid='webhook.verification_attempts'::regclass AND conname='ck_webhook_verification_challenge_envelope'
  AND pg_get_constraintdef(oid) LIKE '%octet_length(challenge_ciphertext) = 48%') THEN RAISE EXCEPTION 'challenge envelope is not exact AES-GCM shape';END IF;
 IF NOT EXISTS(SELECT 1 FROM auth.admin_step_up_actions WHERE action_code='webhook.endpoint.verify' AND resource_type='WEBHOOK_ENDPOINT' AND status='ACTIVE') THEN
  RAISE EXCEPTION 'verification step-up action missing';END IF;
 IF NOT has_function_privilege('w2cpay_api','webhook.resolve_endpoint_step_up_v1(character varying,character varying,character varying,boolean,uuid[])','EXECUTE') THEN
  RAISE EXCEPTION 'step-up endpoint resolver unavailable';END IF;
END $t$;
ROLLBACK;
\echo 'SQL039 webhook endpoint administrator boundary: PASS'
