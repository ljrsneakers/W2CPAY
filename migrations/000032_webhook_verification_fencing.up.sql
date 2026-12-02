-- Durable encrypted endpoint-verification jobs with lease-generation fencing.
BEGIN;
SET ROLE w2cpay_table_owner;

ALTER TABLE webhook.verification_attempts
  ADD COLUMN challenge_ciphertext bytea,
  ADD COLUMN challenge_nonce bytea,
  ADD COLUMN challenge_key_version integer,
  ADD COLUMN lease_owner uuid,
  ADD COLUMN lease_generation bigint NOT NULL DEFAULT 0,
  ADD COLUMN locked_until timestamptz,
  ADD COLUMN failure_code varchar(64),
  ADD COLUMN failed_at timestamptz,
  ADD CONSTRAINT ck_webhook_verification_challenge_envelope CHECK (
    challenge_ciphertext IS NOT NULL
    AND octet_length(challenge_ciphertext) BETWEEN 32 AND 272
    AND challenge_nonce IS NOT NULL AND octet_length(challenge_nonce)=12
    AND challenge_key_version >= 1),
  ADD CONSTRAINT ck_webhook_verification_lease CHECK (
    lease_generation >= 0 AND (
      (lease_owner IS NULL AND locked_until IS NULL)
      OR (status='PENDING' AND lease_owner IS NOT NULL AND locked_until IS NOT NULL))),
  ADD CONSTRAINT ck_webhook_verification_failure CHECK (
    (status='FAILED' AND failure_code IS NOT NULL AND failed_at IS NOT NULL)
    OR (status<>'FAILED' AND failure_code IS NULL AND failed_at IS NULL));

ALTER TABLE webhook.verification_attempts DROP CONSTRAINT ck_webhook_verification_lifecycle;
ALTER TABLE webhook.verification_attempts ADD CONSTRAINT ck_webhook_verification_lifecycle CHECK (
  (status='PENDING' AND evidence_digest IS NULL AND resolved_ip IS NULL
    AND remote_ip IS NULL AND verified_at IS NULL AND consumed_at IS NULL)
  OR (status='VERIFIED' AND evidence_digest IS NOT NULL AND resolved_ip IS NOT NULL
    AND remote_ip IS NOT NULL AND verified_at IS NOT NULL AND consumed_at IS NULL
    AND lease_owner IS NULL AND locked_until IS NULL)
  OR (status='FAILED' AND evidence_digest IS NULL AND resolved_ip IS NULL
    AND remote_ip IS NULL AND verified_at IS NULL AND consumed_at IS NULL
    AND lease_owner IS NULL AND locked_until IS NULL)
  OR (status='CONSUMED' AND evidence_digest IS NOT NULL AND resolved_ip IS NOT NULL
    AND remote_ip IS NOT NULL AND verified_at IS NOT NULL AND consumed_at IS NOT NULL
    AND lease_owner IS NULL AND locked_until IS NULL));

CREATE INDEX ix_webhook_verification_claim_v2
 ON webhook.verification_attempts(created_at,id)
 WHERE status='PENDING';

CREATE FUNCTION webhook.request_endpoint_verification_v2(
 p_attempt_id uuid,p_endpoint_no varchar,p_merchant_id uuid,p_store_id uuid,
 p_expected_config_version bigint,p_url_digest bytea,p_challenge_digest bytea,
 p_challenge_ciphertext bytea,p_challenge_nonce bytea,p_challenge_key_version integer,
 p_ttl_seconds integer
) RETURNS TABLE(result_endpoint_id uuid,result_url text,result_host varchar,result_expires_at timestamptz)
LANGUAGE plpgsql SECURITY DEFINER
SET search_path=pg_catalog,webhook,pg_temp AS $function$
DECLARE v_endpoint webhook.endpoints%ROWTYPE;v_now timestamptz:=clock_timestamp();
BEGIN
 IF NOT pg_catalog.pg_has_role(session_user,'w2cpay_api','MEMBER') THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='API runtime role required';END IF;
 IF p_attempt_id IS NULL OR octet_length(p_url_digest)<>32 OR octet_length(p_challenge_digest)<>32
   OR octet_length(p_challenge_ciphertext) NOT BETWEEN 32 AND 272
   OR octet_length(p_challenge_nonce)<>12 OR p_challenge_key_version<1
   OR p_ttl_seconds NOT BETWEEN 30 AND 600 THEN RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid encrypted verification request';END IF;
 SELECT * INTO v_endpoint FROM webhook.endpoints WHERE endpoint_no=p_endpoint_no
  AND merchant_id=p_merchant_id AND store_id=p_store_id FOR SHARE;
 IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='endpoint context rejected';END IF;
 IF v_endpoint.status IS DISTINCT FROM 'PENDING_VERIFY' THEN RAISE EXCEPTION USING ERRCODE='W2S01',MESSAGE='endpoint is not pending verification';END IF;
 IF v_endpoint.config_version IS DISTINCT FROM p_expected_config_version THEN RAISE EXCEPTION USING ERRCODE='W2V01',MESSAGE='endpoint version conflict';END IF;
 IF public.digest(convert_to(v_endpoint.url_normalized,'UTF8'),'sha256') IS DISTINCT FROM p_url_digest THEN RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='verification URL digest mismatch';END IF;
 INSERT INTO webhook.verification_attempts(id,endpoint_id,endpoint_config_version,url_digest,
  challenge_digest,challenge_ciphertext,challenge_nonce,challenge_key_version,status,expires_at,created_at)
 VALUES(p_attempt_id,v_endpoint.id,v_endpoint.config_version,p_url_digest,p_challenge_digest,
  p_challenge_ciphertext,p_challenge_nonce,p_challenge_key_version,'PENDING',v_now+make_interval(secs=>p_ttl_seconds),v_now);
 RETURN QUERY SELECT v_endpoint.id,v_endpoint.url_normalized,v_endpoint.host,v_now+make_interval(secs=>p_ttl_seconds);
END $function$;

CREATE FUNCTION webhook.claim_endpoint_verification_v2(p_owner uuid,p_lease_seconds integer)
RETURNS TABLE(attempt_id uuid,endpoint_id uuid,endpoint_config_version bigint,url_normalized text,
 url_digest bytea,challenge_digest bytea,challenge_ciphertext bytea,challenge_nonce bytea,
 challenge_key_version integer,lease_owner uuid,lease_generation bigint)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,webhook,pg_temp AS $function$
DECLARE v_now timestamptz:=clock_timestamp();v_attempt webhook.verification_attempts%ROWTYPE;v_url text;
BEGIN
 IF NOT pg_catalog.pg_has_role(session_user,'w2cpay_worker','MEMBER') THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='worker runtime role required';END IF;
 IF p_owner IS NULL OR p_lease_seconds NOT BETWEEN 1 AND 60 THEN RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid verification lease';END IF;
 SELECT attempt.* INTO v_attempt
 FROM webhook.verification_attempts attempt
 WHERE attempt.status='PENDING' AND attempt.expires_at>v_now
  AND (attempt.locked_until IS NULL OR attempt.locked_until<=v_now)
  AND EXISTS(SELECT 1 FROM webhook.endpoints endpoint WHERE endpoint.id=attempt.endpoint_id
   AND endpoint.status='PENDING_VERIFY' AND endpoint.config_version=attempt.endpoint_config_version
   AND public.digest(convert_to(endpoint.url_normalized,'UTF8'),'sha256')=attempt.url_digest)
 ORDER BY attempt.created_at,attempt.id FOR UPDATE SKIP LOCKED LIMIT 1;
 IF NOT FOUND THEN RETURN;END IF;
 SELECT endpoint.url_normalized INTO STRICT v_url FROM webhook.endpoints endpoint WHERE endpoint.id=v_attempt.endpoint_id;
 UPDATE webhook.verification_attempts AS attempt SET lease_owner=p_owner,lease_generation=attempt.lease_generation+1,
  locked_until=v_now+make_interval(secs=>p_lease_seconds) WHERE id=v_attempt.id
 RETURNING attempt.lease_generation INTO v_attempt.lease_generation;
 RETURN QUERY SELECT v_attempt.id,v_attempt.endpoint_id,v_attempt.endpoint_config_version,v_url,
  v_attempt.url_digest,v_attempt.challenge_digest,v_attempt.challenge_ciphertext,v_attempt.challenge_nonce,
  v_attempt.challenge_key_version,p_owner,v_attempt.lease_generation;
END $function$;

CREATE FUNCTION webhook.complete_endpoint_verification_v2(
 p_attempt_id uuid,p_endpoint_id uuid,p_endpoint_config_version bigint,p_owner uuid,p_lease_generation bigint,
 p_url_digest bytea,p_challenge_digest bytea,p_evidence_digest bytea,p_resolved_ip inet,p_remote_ip inet)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,webhook,pg_temp AS $function$
DECLARE v_now timestamptz:=clock_timestamp();
BEGIN
 IF NOT pg_catalog.pg_has_role(session_user,'w2cpay_worker','MEMBER') THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='worker runtime role required';END IF;
 IF p_owner IS NULL OR p_lease_generation<1 OR octet_length(p_url_digest)<>32
  OR octet_length(p_challenge_digest)<>32 OR octet_length(p_evidence_digest)<>32
  OR p_resolved_ip IS NULL OR p_remote_ip IS NULL OR p_resolved_ip IS DISTINCT FROM p_remote_ip
  OR NOT webhook.is_public_ip_v1(p_resolved_ip) OR NOT webhook.is_public_ip_v1(p_remote_ip) THEN RETURN false;END IF;
 UPDATE webhook.verification_attempts attempt SET status='VERIFIED',evidence_digest=p_evidence_digest,
  resolved_ip=p_resolved_ip,remote_ip=p_remote_ip,verified_at=v_now,lease_owner=NULL,locked_until=NULL
 WHERE attempt.id=p_attempt_id AND attempt.endpoint_id=p_endpoint_id
  AND attempt.endpoint_config_version=p_endpoint_config_version AND attempt.url_digest=p_url_digest
  AND attempt.challenge_digest=p_challenge_digest AND attempt.status='PENDING'
  AND attempt.expires_at>v_now AND attempt.lease_owner=p_owner
  AND attempt.lease_generation=p_lease_generation AND attempt.locked_until>v_now
  AND EXISTS(SELECT 1 FROM webhook.endpoints endpoint WHERE endpoint.id=attempt.endpoint_id
   AND endpoint.status='PENDING_VERIFY' AND endpoint.config_version=attempt.endpoint_config_version
   AND public.digest(convert_to(endpoint.url_normalized,'UTF8'),'sha256')=attempt.url_digest);
 RETURN FOUND;
END $function$;

CREATE FUNCTION webhook.fail_endpoint_verification_v2(p_attempt_id uuid,p_endpoint_id uuid,
 p_endpoint_config_version bigint,p_owner uuid,p_lease_generation bigint,p_failure_code varchar)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,webhook,pg_temp AS $function$
DECLARE v_now timestamptz:=clock_timestamp();
BEGIN
 IF NOT pg_catalog.pg_has_role(session_user,'w2cpay_worker','MEMBER') THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='worker runtime role required';END IF;
 IF p_owner IS NULL OR p_lease_generation<1 OR p_failure_code IS NULL OR p_failure_code!~'^[A-Z0-9_]{3,64}$' THEN RETURN false;END IF;
 UPDATE webhook.verification_attempts SET status='FAILED',failure_code=p_failure_code,failed_at=v_now,
  lease_owner=NULL,locked_until=NULL WHERE id=p_attempt_id AND endpoint_id=p_endpoint_id
  AND endpoint_config_version=p_endpoint_config_version AND status='PENDING' AND expires_at>v_now
  AND lease_owner=p_owner AND lease_generation=p_lease_generation AND locked_until>v_now;
 RETURN FOUND;
END $function$;

REVOKE ALL ON FUNCTION webhook.request_endpoint_verification_v1(uuid,varchar,uuid,uuid,bigint,bytea,bytea,integer) FROM PUBLIC,w2cpay_api;
REVOKE ALL ON FUNCTION webhook.complete_endpoint_verification_v1(uuid,uuid,bigint,bytea,bytea,bytea,inet,inet) FROM PUBLIC,w2cpay_worker;
REVOKE ALL ON FUNCTION webhook.request_endpoint_verification_v2(uuid,varchar,uuid,uuid,bigint,bytea,bytea,bytea,bytea,integer,integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION webhook.claim_endpoint_verification_v2(uuid,integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION webhook.complete_endpoint_verification_v2(uuid,uuid,bigint,uuid,bigint,bytea,bytea,bytea,inet,inet) FROM PUBLIC;
REVOKE ALL ON FUNCTION webhook.fail_endpoint_verification_v2(uuid,uuid,bigint,uuid,bigint,varchar) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION webhook.request_endpoint_verification_v2(uuid,varchar,uuid,uuid,bigint,bytea,bytea,bytea,bytea,integer,integer) TO w2cpay_api;
GRANT EXECUTE ON FUNCTION webhook.claim_endpoint_verification_v2(uuid,integer),webhook.complete_endpoint_verification_v2(uuid,uuid,bigint,uuid,bigint,bytea,bytea,bytea,inet,inet),webhook.fail_endpoint_verification_v2(uuid,uuid,bigint,uuid,bigint,varchar) TO w2cpay_worker;

RESET ROLE;
COMMIT;
