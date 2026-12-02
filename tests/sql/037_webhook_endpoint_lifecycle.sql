\set ON_ERROR_STOP on
BEGIN;

DO $contract$
DECLARE v_function regprocedure;
BEGIN
 FOREACH v_function IN ARRAY ARRAY[
  'webhook.create_endpoint_v1(uuid,character varying,uuid,uuid,text,character varying,bytea,bytea,integer,uuid,uuid,text,inet,character varying,character varying)'::regprocedure,
  'webhook.request_endpoint_verification_v1(uuid,character varying,uuid,uuid,bigint,bytea,bytea,integer)'::regprocedure,
  'webhook.activate_endpoint_v1(character varying,uuid,uuid,bigint,uuid,uuid,uuid,text,inet,character varying,character varying)'::regprocedure,
  'webhook.rotate_endpoint_secret_v1(character varying,uuid,uuid,bigint,bytea,bytea,integer,integer,uuid,uuid,text,inet,character varying,character varying)'::regprocedure,
  'webhook.disable_endpoint_v1(character varying,uuid,uuid,bigint,uuid,uuid,text,inet,character varying,character varying)'::regprocedure
 ] LOOP
  IF NOT has_function_privilege('w2cpay_api',v_function,'EXECUTE')
     OR has_function_privilege('public',v_function,'EXECUTE') THEN
   RAISE EXCEPTION 'endpoint function ACL drift: %',v_function;
  END IF;
 END LOOP;
 IF NOT has_function_privilege('w2cpay_worker',
   'webhook.complete_endpoint_verification_v1(uuid,uuid,bigint,bytea,bytea,bytea,inet,inet)','EXECUTE')
   OR has_function_privilege('w2cpay_api',
   'webhook.complete_endpoint_verification_v1(uuid,uuid,bigint,bytea,bytea,bytea,inet,inet)','EXECUTE') THEN
  RAISE EXCEPTION 'verification completion role boundary drift';
 END IF;
 IF webhook.is_public_ip_v1('127.0.0.1') OR webhook.is_public_ip_v1('169.254.169.254')
    OR webhook.is_public_ip_v1('10.1.2.3') OR webhook.is_public_ip_v1('::1')
    OR NOT webhook.is_public_ip_v1('8.8.8.8') THEN
  RAISE EXCEPTION 'public IP classifier drift';
 END IF;
END $contract$;

CREATE TEMP TABLE fixture(merchant_id uuid,store_id uuid,user_id uuid,mfa_id uuid,
 endpoint_id uuid,attempt_id uuid);
INSERT INTO pricing.currencies(code,kind,name,symbol,display_decimals,calculation_decimals)
VALUES('TSTFIAT','FIAT','Test Currency','T',2,8) ON CONFLICT(code) DO NOTHING;
INSERT INTO merchant.merchants(merchant_no,name,default_pricing_currency_id)
SELECT 'M_SQL037','SQL037 Merchant',id FROM pricing.currencies WHERE code='TSTFIAT'
ON CONFLICT(merchant_no) DO NOTHING;
INSERT INTO merchant.stores(merchant_id,store_no,name,domain,default_pricing_currency_id)
SELECT merchant.id,'S_SQL037','SQL037 Store','sql037.example.test',currency.id
FROM merchant.merchants merchant CROSS JOIN pricing.currencies currency
WHERE merchant.merchant_no='M_SQL037' AND currency.code='TSTFIAT'
ON CONFLICT(merchant_id,store_no) DO NOTHING;
UPDATE merchant.merchants SET status='ACTIVE' WHERE merchant_no='M_SQL037';
UPDATE merchant.stores SET status='ACTIVE' WHERE store_no='S_SQL037'
  AND merchant_id=(SELECT id FROM merchant.merchants WHERE merchant_no='M_SQL037');
INSERT INTO fixture
SELECT merchant.id,store.id,infra.uuid_v7(),infra.uuid_v7(),infra.uuid_v7(),infra.uuid_v7()
FROM merchant.merchants merchant JOIN merchant.stores store ON store.merchant_id=merchant.id
WHERE merchant.merchant_no='M_SQL037' AND store.store_no='S_SQL037';

INSERT INTO auth.users(id,username,email,password_hash,two_factor_enabled)
SELECT user_id,'whlifecycle','whlifecycle@example.test',repeat('x',32),true FROM fixture;
INSERT INTO auth.mfa_challenges(id,user_id,purpose,action_code,status,expires_at,consumed_at)
SELECT mfa_id,user_id,'STEP_UP','webhook.endpoint.create','CONSUMED',clock_timestamp()+interval '1 hour',clock_timestamp()
FROM fixture;

SELECT * FROM webhook.create_endpoint_v1(
 (SELECT endpoint_id FROM fixture),'whep_01K00000000000000000000000',
 (SELECT merchant_id FROM fixture),(SELECT store_id FROM fixture),
 'https://hooks.example.test/w2c','hooks.example.test',decode(repeat('11',48),'hex'),
 decode(repeat('22',12),'hex'),1,(SELECT user_id FROM fixture),(SELECT mfa_id FROM fixture),
 'SQL lifecycle test','203.0.113.10','sql037','sql037');

SELECT * FROM webhook.request_endpoint_verification_v1(
 (SELECT attempt_id FROM fixture),'whep_01K00000000000000000000000',
 (SELECT merchant_id FROM fixture),(SELECT store_id FROM fixture),1,
 digest(convert_to('https://hooks.example.test/w2c','UTF8'),'sha256'),
 digest(convert_to('challenge','UTF8'),'sha256'),300);

-- The verifier must reject private/metadata destinations and leave the attempt pending.
DO $private_rejected$
DECLARE v_ok boolean;
BEGIN
 SELECT webhook.complete_endpoint_verification_v1(f.attempt_id,f.endpoint_id,1,
   digest(convert_to('https://hooks.example.test/w2c','UTF8'),'sha256'),
   digest(convert_to('challenge','UTF8'),'sha256'),digest(convert_to('evidence','UTF8'),'sha256'),
   '169.254.169.254','169.254.169.254') INTO v_ok FROM fixture f;
 IF v_ok OR (SELECT status FROM webhook.verification_attempts WHERE id=(SELECT attempt_id FROM fixture))<>'PENDING'
 THEN RAISE EXCEPTION 'private verification was accepted'; END IF;
END $private_rejected$;

SELECT webhook.complete_endpoint_verification_v1(f.attempt_id,f.endpoint_id,1,
 digest(convert_to('https://hooks.example.test/w2c','UTF8'),'sha256'),
 digest(convert_to('challenge','UTF8'),'sha256'),digest(convert_to('evidence','UTF8'),'sha256'),
 '8.8.8.8','8.8.8.8') FROM fixture f;

SELECT * FROM webhook.activate_endpoint_v1('whep_01K00000000000000000000000',
 (SELECT merchant_id FROM fixture),(SELECT store_id FROM fixture),1,(SELECT attempt_id FROM fixture),
 (SELECT user_id FROM fixture),(SELECT mfa_id FROM fixture),'verified activation','203.0.113.10','sql037','sql037');

DO $activated$
BEGIN
 IF NOT EXISTS(SELECT 1 FROM webhook.endpoints WHERE id=(SELECT endpoint_id FROM fixture)
   AND status='ACTIVE' AND config_version=2 AND verified_at IS NOT NULL)
   OR NOT EXISTS(SELECT 1 FROM webhook.verification_attempts WHERE id=(SELECT attempt_id FROM fixture)
   AND status='CONSUMED' AND consumed_at IS NOT NULL) THEN
  RAISE EXCEPTION 'verified activation was not atomically consumed';
 END IF;
 IF EXISTS(SELECT 1 FROM webhook.secret_versions WHERE endpoint_id=(SELECT endpoint_id FROM fixture)
   AND (octet_length(secret_ciphertext)<>48 OR octet_length(secret_nonce)<>12)) THEN
  RAISE EXCEPTION 'secret envelope shape drift'; END IF;
END $activated$;

SELECT * FROM webhook.rotate_endpoint_secret_v1('whep_01K00000000000000000000000',
 (SELECT merchant_id FROM fixture),(SELECT store_id FROM fixture),2,
 decode(repeat('33',48),'hex'),decode(repeat('44',12),'hex'),1,300,
 (SELECT user_id FROM fixture),(SELECT mfa_id FROM fixture),'rotate test','203.0.113.10','sql037','sql037');

SELECT * FROM webhook.disable_endpoint_v1('whep_01K00000000000000000000000',
 (SELECT merchant_id FROM fixture),(SELECT store_id FROM fixture),3,
 (SELECT user_id FROM fixture),(SELECT mfa_id FROM fixture),'disable test','203.0.113.10','sql037','sql037');

DO $final$
BEGIN
 IF NOT EXISTS(SELECT 1 FROM webhook.endpoints WHERE id=(SELECT endpoint_id FROM fixture)
   AND status='DISABLED' AND config_version=4)
   OR EXISTS(SELECT 1 FROM webhook.secret_versions WHERE endpoint_id=(SELECT endpoint_id FROM fixture)
   AND status<>'REVOKED') THEN RAISE EXCEPTION 'disable did not revoke lifecycle state'; END IF;
 IF NOT EXISTS(SELECT 1 FROM audit.audit_logs WHERE resource_id=(SELECT endpoint_id FROM fixture)
   AND action='webhook.endpoint.disable') THEN RAISE EXCEPTION 'endpoint audit missing'; END IF;
 IF NOT EXISTS(SELECT 1 FROM information_schema.columns WHERE table_schema='payments'
   AND table_name='payment_intents' AND column_name='webhook_endpoint_id') THEN
   RAISE EXCEPTION 'PaymentIntent endpoint binding missing'; END IF;
END $final$;

ROLLBACK;
\echo 'SQL037 webhook endpoint lifecycle security: PASS'
