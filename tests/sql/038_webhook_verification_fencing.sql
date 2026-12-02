\set ON_ERROR_STOP on
BEGIN;

DO $test$
DECLARE p text;
BEGIN
 IF has_function_privilege('w2cpay_api','webhook.request_endpoint_verification_v1(uuid,character varying,uuid,uuid,bigint,bytea,bytea,integer)','EXECUTE') THEN RAISE EXCEPTION 'legacy request remains executable';END IF;
 IF has_function_privilege('w2cpay_worker','webhook.complete_endpoint_verification_v1(uuid,uuid,bigint,bytea,bytea,bytea,inet,inet)','EXECUTE') THEN RAISE EXCEPTION 'unfenced completion remains executable';END IF;
 IF NOT has_function_privilege('w2cpay_worker','webhook.claim_endpoint_verification_v2(uuid,integer)','EXECUTE')
  OR NOT has_function_privilege('w2cpay_worker','webhook.complete_endpoint_verification_v2(uuid,uuid,bigint,uuid,bigint,bytea,bytea,bytea,inet,inet)','EXECUTE')
  OR NOT has_function_privilege('w2cpay_worker','webhook.fail_endpoint_verification_v2(uuid,uuid,bigint,uuid,bigint,character varying)','EXECUTE') THEN RAISE EXCEPTION 'worker V2 grants missing';END IF;
 FOREACH p IN ARRAY ARRAY['webhook.claim_endpoint_verification_v2(uuid,integer)','webhook.complete_endpoint_verification_v2(uuid,uuid,bigint,uuid,bigint,bytea,bytea,bytea,inet,inet)','webhook.fail_endpoint_verification_v2(uuid,uuid,bigint,uuid,bigint,character varying)'] LOOP
  IF NOT EXISTS(SELECT 1 FROM pg_proc f WHERE f.oid=p::regprocedure AND f.prosecdef AND f.proconfig @> ARRAY['search_path=pg_catalog, webhook, pg_temp']) THEN RAISE EXCEPTION 'unsafe function boundary %',p;END IF;
 END LOOP;
 IF has_table_privilege('w2cpay_worker','webhook.verification_attempts','SELECT,INSERT,UPDATE,DELETE') THEN RAISE EXCEPTION 'worker has direct verification table access';END IF;
END $test$;

SET LOCAL session_replication_role=replica;
INSERT INTO webhook.endpoints(id,endpoint_no,merchant_id,store_id,url_normalized,host,status,is_default,config_version)
VALUES('018f0000-0000-7000-8000-000000000101','whep_01K00000000000000000000000','018f0000-0000-7000-8000-000000000102','018f0000-0000-7000-8000-000000000103','https://merchant.example/hook','merchant.example','PENDING_VERIFY',false,1);
INSERT INTO webhook.verification_attempts(id,endpoint_id,endpoint_config_version,url_digest,challenge_digest,
 challenge_ciphertext,challenge_nonce,challenge_key_version,status,expires_at)
VALUES('018f0000-0000-7000-8000-000000000104','018f0000-0000-7000-8000-000000000101',1,
 digest(convert_to('https://merchant.example/hook','UTF8'),'sha256'),digest(convert_to('challenge','UTF8'),'sha256'),
 decode(repeat('11',32),'hex'),decode(repeat('22',12),'hex'),1,'PENDING',clock_timestamp()+interval '5 minutes');
SET LOCAL session_replication_role=origin;

SET LOCAL ROLE w2cpay_worker;
SELECT * FROM webhook.claim_endpoint_verification_v2('018f0000-0000-7000-8000-000000000105',30) \gset claimed_
SELECT (:'claimed_lease_owner'='018f0000-0000-7000-8000-000000000105' AND :'claimed_lease_generation'::bigint=1) AS claim_ok \gset
\if :claim_ok
\else
 SELECT 1/0;
\endif
SELECT webhook.complete_endpoint_verification_v2(:'claimed_attempt_id',:'claimed_endpoint_id',:'claimed_endpoint_config_version',
 '018f0000-0000-7000-8000-000000000106',1,digest(convert_to('https://merchant.example/hook','UTF8'),'sha256'),digest(convert_to('challenge','UTF8'),'sha256'),
 digest(convert_to('evidence','UTF8'),'sha256'),'8.8.8.8','8.8.8.8') AS wrong_owner \gset
\if :wrong_owner
 SELECT 1/0;
\endif
SELECT webhook.complete_endpoint_verification_v2(:'claimed_attempt_id',:'claimed_endpoint_id',:'claimed_endpoint_config_version',
 :'claimed_lease_owner',2,digest(convert_to('https://merchant.example/hook','UTF8'),'sha256'),digest(convert_to('challenge','UTF8'),'sha256'),
 digest(convert_to('evidence','UTF8'),'sha256'),'8.8.8.8','8.8.8.8') AS wrong_generation \gset
\if :wrong_generation
 SELECT 1/0;
\endif
SELECT webhook.complete_endpoint_verification_v2(:'claimed_attempt_id',:'claimed_endpoint_id',:'claimed_endpoint_config_version',
 :'claimed_lease_owner',:'claimed_lease_generation',digest(convert_to('https://merchant.example/hook','UTF8'),'sha256'),digest(convert_to('challenge','UTF8'),'sha256'),
 digest(convert_to('evidence','UTF8'),'sha256'),'8.8.8.8','8.8.8.8') AS completed \gset
\if :completed
\else
 SELECT 1/0;
\endif

RESET ROLE;
ROLLBACK;
\echo 'SQL 038 webhook verification fencing: PASS'
