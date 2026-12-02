-- Administrable webhook endpoints, secret rotation and per-PaymentIntent binding.
-- Plaintext webhook secrets are generated/encrypted by the API and never cross
-- this database boundary.

BEGIN;

SET ROLE w2cpay_table_owner;

ALTER TABLE webhook.endpoints
    ADD COLUMN verified_at timestamptz,
    ADD COLUMN verification_evidence_digest bytea,
    ADD COLUMN verification_remote_ip inet,
    ADD CONSTRAINT uq_webhook_endpoint_scope UNIQUE (id, store_id, merchant_id),
    ADD CONSTRAINT ck_webhook_endpoint_verification_digest CHECK (
        verification_evidence_digest IS NULL
        OR octet_length(verification_evidence_digest) = 32
    );

ALTER TABLE webhook.endpoints
    DROP CONSTRAINT ck_webhook_endpoint_lifecycle,
    ADD CONSTRAINT ck_webhook_endpoint_lifecycle CHECK (
        (status = 'PENDING_VERIFY'
            AND activated_at IS NULL AND disabled_at IS NULL)
        OR (status = 'ACTIVE'
            AND activated_at IS NOT NULL
            AND verified_at IS NOT NULL
            AND verification_evidence_digest IS NOT NULL
            AND verification_remote_ip IS NOT NULL
            AND disabled_at IS NULL)
        OR (status = 'DISABLED'
            AND NOT is_default AND disabled_at IS NOT NULL)
    );

ALTER TABLE payments.payment_intents
    ADD COLUMN webhook_endpoint_id uuid,
    ADD CONSTRAINT fk_payment_intent_webhook_endpoint
        FOREIGN KEY (webhook_endpoint_id, store_id, merchant_id)
        REFERENCES webhook.endpoints(id, store_id, merchant_id)
        ON DELETE RESTRICT;

CREATE INDEX ix_payment_intents_webhook_endpoint
    ON payments.payment_intents(webhook_endpoint_id)
    WHERE webhook_endpoint_id IS NOT NULL;

CREATE TABLE webhook.verification_attempts (
    id uuid PRIMARY KEY,
    endpoint_id uuid NOT NULL REFERENCES webhook.endpoints(id) ON DELETE RESTRICT,
    endpoint_config_version bigint NOT NULL,
    url_digest bytea NOT NULL,
    challenge_digest bytea NOT NULL,
    status varchar(16) NOT NULL DEFAULT 'PENDING',
    evidence_digest bytea,
    resolved_ip inet,
    remote_ip inet,
    expires_at timestamptz NOT NULL,
    verified_at timestamptz,
    consumed_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT ck_webhook_verification_digests CHECK (
        octet_length(url_digest)=32 AND octet_length(challenge_digest)=32
        AND (evidence_digest IS NULL OR octet_length(evidence_digest)=32)
    ),
    CONSTRAINT ck_webhook_verification_status CHECK (
        status IN ('PENDING','VERIFIED','FAILED','CONSUMED')
    ),
    CONSTRAINT ck_webhook_verification_lifecycle CHECK (
        (status='PENDING' AND evidence_digest IS NULL AND resolved_ip IS NULL
          AND remote_ip IS NULL AND verified_at IS NULL AND consumed_at IS NULL)
        OR (status='VERIFIED' AND evidence_digest IS NOT NULL AND resolved_ip IS NOT NULL
          AND remote_ip IS NOT NULL AND verified_at IS NOT NULL AND consumed_at IS NULL)
        OR (status='FAILED' AND consumed_at IS NULL)
        OR (status='CONSUMED' AND evidence_digest IS NOT NULL AND resolved_ip IS NOT NULL
          AND remote_ip IS NOT NULL AND verified_at IS NOT NULL AND consumed_at IS NOT NULL)
    ),
    CONSTRAINT ck_webhook_verification_expiry CHECK (expires_at > created_at)
);
CREATE INDEX ix_webhook_verification_pending
  ON webhook.verification_attempts(endpoint_id,expires_at) WHERE status IN ('PENDING','VERIFIED');

CREATE FUNCTION webhook.is_public_ip_v1(p_ip inet) RETURNS boolean
LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE
SET search_path=pg_catalog,pg_temp AS $function$
 SELECT masklen(p_ip)=CASE family(p_ip) WHEN 4 THEN 32 ELSE 128 END AND CASE family(p_ip)
  WHEN 4 THEN NOT (
    p_ip <<= inet '0.0.0.0/8' OR p_ip <<= inet '10.0.0.0/8'
    OR p_ip <<= inet '100.64.0.0/10' OR p_ip <<= inet '127.0.0.0/8'
    OR p_ip <<= inet '169.254.0.0/16' OR p_ip <<= inet '172.16.0.0/12'
    OR p_ip <<= inet '192.0.0.0/24' OR p_ip <<= inet '192.0.2.0/24'
    OR p_ip <<= inet '192.168.0.0/16' OR p_ip <<= inet '198.18.0.0/15'
    OR p_ip <<= inet '198.51.100.0/24' OR p_ip <<= inet '203.0.113.0/24'
    OR p_ip <<= inet '224.0.0.0/4' OR p_ip <<= inet '240.0.0.0/4')
  WHEN 6 THEN NOT (
    p_ip <<= inet '::/128' OR p_ip <<= inet '::1/128'
    OR p_ip <<= inet '::ffff:0:0/96' OR p_ip <<= inet '64:ff9b:1::/48'
    OR p_ip <<= inet '100::/64' OR p_ip <<= inet '2001:db8::/32'
    OR p_ip <<= inet 'fc00::/7' OR p_ip <<= inet 'fe80::/10'
    OR p_ip <<= inet 'ff00::/8') ELSE false END
$function$;

CREATE FUNCTION webhook.request_endpoint_verification_v1(
  p_attempt_id uuid,p_endpoint_no varchar,p_merchant_id uuid,p_store_id uuid,
  p_expected_config_version bigint,p_url_digest bytea,p_challenge_digest bytea,
  p_ttl_seconds integer
) RETURNS TABLE(result_endpoint_id uuid,result_url text,result_host varchar,result_expires_at timestamptz)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,webhook,pg_temp AS $function$
DECLARE v_endpoint webhook.endpoints%ROWTYPE; v_now timestamptz:=clock_timestamp();
BEGIN
 IF NOT pg_catalog.pg_has_role(session_user,'w2cpay_api','MEMBER') THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='API runtime role required'; END IF;
 IF p_attempt_id IS NULL OR octet_length(p_url_digest)<>32 OR octet_length(p_challenge_digest)<>32
    OR p_ttl_seconds NOT BETWEEN 30 AND 600 THEN RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid verification request'; END IF;
 SELECT * INTO v_endpoint FROM webhook.endpoints WHERE endpoint_no=p_endpoint_no
   AND merchant_id=p_merchant_id AND store_id=p_store_id FOR SHARE;
 IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='endpoint context rejected'; END IF;
 IF v_endpoint.status IS DISTINCT FROM 'PENDING_VERIFY' THEN RAISE EXCEPTION USING ERRCODE='W2S01',MESSAGE='endpoint is not pending verification'; END IF;
 IF v_endpoint.config_version IS DISTINCT FROM p_expected_config_version THEN RAISE EXCEPTION USING ERRCODE='W2V01',MESSAGE='endpoint version conflict'; END IF;
 IF public.digest(convert_to(v_endpoint.url_normalized,'UTF8'),'sha256') IS DISTINCT FROM p_url_digest THEN
   RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='verification URL digest mismatch'; END IF;
 INSERT INTO webhook.verification_attempts(id,endpoint_id,endpoint_config_version,url_digest,
   challenge_digest,status,expires_at,created_at)
 VALUES(p_attempt_id,v_endpoint.id,v_endpoint.config_version,p_url_digest,p_challenge_digest,
   'PENDING',v_now+make_interval(secs=>p_ttl_seconds),v_now);
 RETURN QUERY SELECT v_endpoint.id,v_endpoint.url_normalized,v_endpoint.host,v_now+make_interval(secs=>p_ttl_seconds);
END $function$;

CREATE FUNCTION webhook.complete_endpoint_verification_v1(
  p_attempt_id uuid,p_endpoint_id uuid,p_endpoint_config_version bigint,
  p_url_digest bytea,p_challenge_digest bytea,p_evidence_digest bytea,
  p_resolved_ip inet,p_remote_ip inet
) RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER
SET search_path=pg_catalog,webhook,pg_temp AS $function$
DECLARE v_now timestamptz:=clock_timestamp();
BEGIN
 IF NOT pg_catalog.pg_has_role(session_user,'w2cpay_worker','MEMBER') THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='worker runtime role required'; END IF;
 IF octet_length(p_url_digest)<>32 OR octet_length(p_challenge_digest)<>32
    OR octet_length(p_evidence_digest)<>32 OR p_resolved_ip IS NULL OR p_remote_ip IS NULL
    OR p_resolved_ip IS DISTINCT FROM p_remote_ip
    OR NOT webhook.is_public_ip_v1(p_resolved_ip)
    OR NOT webhook.is_public_ip_v1(p_remote_ip) THEN RETURN false; END IF;
 UPDATE webhook.verification_attempts AS attempt SET status='VERIFIED',evidence_digest=p_evidence_digest,
   resolved_ip=p_resolved_ip,remote_ip=p_remote_ip,verified_at=v_now
 WHERE attempt.id=p_attempt_id AND attempt.endpoint_id=p_endpoint_id
   AND attempt.endpoint_config_version=p_endpoint_config_version
   AND attempt.url_digest=p_url_digest AND attempt.challenge_digest=p_challenge_digest
   AND attempt.status='PENDING' AND attempt.expires_at>v_now
   AND EXISTS (SELECT 1 FROM webhook.endpoints endpoint WHERE endpoint.id=attempt.endpoint_id
     AND endpoint.config_version=attempt.endpoint_config_version
     AND public.digest(convert_to(endpoint.url_normalized,'UTF8'),'sha256')=attempt.url_digest
     AND endpoint.status='PENDING_VERIFY');
 RETURN FOUND;
END $function$;

CREATE FUNCTION webhook.create_endpoint_v1(
    p_endpoint_id uuid,
    p_endpoint_no varchar,
    p_merchant_id uuid,
    p_store_id uuid,
    p_url_normalized text,
    p_host varchar,
    p_secret_ciphertext bytea,
    p_secret_nonce bytea,
    p_secret_key_version integer,
    p_actor_user_id uuid,
    p_mfa_step_up_id uuid,
    p_reason text,
    p_request_ip inet,
    p_user_agent varchar,
    p_request_id varchar
)
RETURNS TABLE(result_status text, result_endpoint_id uuid, result_config_version bigint)
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, webhook, merchant, audit, pg_temp
AS $function$
DECLARE
    v_now timestamptz := clock_timestamp();
    v_merchant_status varchar;
    v_store_status varchar;
BEGIN
    IF NOT pg_catalog.pg_has_role(session_user, 'w2cpay_api', 'MEMBER') THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'API runtime role required';
    END IF;
    IF p_endpoint_id IS NULL OR p_actor_user_id IS NULL OR p_mfa_step_up_id IS NULL
       OR p_reason IS NULL OR char_length(btrim(p_reason)) NOT BETWEEN 3 AND 1000
       OR p_secret_ciphertext IS NULL OR octet_length(p_secret_ciphertext) <> 48
       OR p_secret_nonce IS NULL OR octet_length(p_secret_nonce) <> 12
       OR p_secret_key_version IS NULL OR p_secret_key_version < 1 THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid endpoint creation evidence';
    END IF;
    SELECT status INTO v_merchant_status FROM merchant.merchants
      WHERE id = p_merchant_id FOR SHARE;
    SELECT status INTO v_store_status FROM merchant.stores
      WHERE id = p_store_id AND merchant_id = p_merchant_id FOR SHARE;
    IF v_merchant_status IS DISTINCT FROM 'ACTIVE' OR v_store_status IS DISTINCT FROM 'ACTIVE' THEN
        RAISE EXCEPTION USING ERRCODE = 'W2R01', MESSAGE = 'webhook endpoint parents must be active';
    END IF;

    INSERT INTO webhook.endpoints (
        id, endpoint_no, merchant_id, store_id, url_normalized, host,
        status, is_default, config_version, created_at, updated_at
    ) VALUES (
        p_endpoint_id, p_endpoint_no, p_merchant_id, p_store_id,
        p_url_normalized, p_host, 'PENDING_VERIFY', false, 1, v_now, v_now
    );
    INSERT INTO webhook.secret_versions (
        endpoint_id, secret_version, envelope_version, secret_ciphertext,
        secret_nonce, secret_key_version, status, valid_from, created_at
    ) VALUES (
        p_endpoint_id, 1, 1, p_secret_ciphertext, p_secret_nonce,
        p_secret_key_version, 'CURRENT', v_now, v_now
    );
    INSERT INTO audit.audit_logs (
        user_id, merchant_id, store_id, action, resource_type, resource_id,
        old_data, new_data, reason, mfa_step_up_id, ip_address, user_agent,
        request_id, created_at
    ) VALUES (
        p_actor_user_id, p_merchant_id, p_store_id, 'webhook.endpoint.create',
        'WEBHOOK_ENDPOINT', p_endpoint_id, NULL,
        jsonb_build_object('endpoint_no', p_endpoint_no, 'url', p_url_normalized,
            'host', p_host, 'status', 'PENDING_VERIFY', 'config_version', 1,
            'secret_version', 1, 'secret_key_version', p_secret_key_version),
        btrim(p_reason), p_mfa_step_up_id, p_request_ip, p_user_agent,
        p_request_id, v_now
    );
    RETURN QUERY SELECT 'CREATED'::text, p_endpoint_id, 1::bigint;
END
$function$;

CREATE FUNCTION webhook.activate_endpoint_v1(
    p_endpoint_no varchar, p_merchant_id uuid, p_store_id uuid,
    p_expected_config_version bigint, p_verification_attempt_id uuid,
    p_actor_user_id uuid, p_mfa_step_up_id uuid, p_reason text,
    p_request_ip inet, p_user_agent varchar, p_request_id varchar
)
RETURNS TABLE(result_status text, result_endpoint_id uuid, result_config_version bigint)
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, webhook, audit, pg_temp
AS $function$
DECLARE v_now timestamptz := clock_timestamp(); v_endpoint webhook.endpoints%ROWTYPE; v_attempt webhook.verification_attempts%ROWTYPE;
BEGIN
    IF NOT pg_catalog.pg_has_role(session_user, 'w2cpay_api', 'MEMBER') THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'API runtime role required';
    END IF;
    IF p_actor_user_id IS NULL OR p_mfa_step_up_id IS NULL
       OR p_reason IS NULL OR char_length(btrim(p_reason)) NOT BETWEEN 3 AND 1000
       OR p_verification_attempt_id IS NULL THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'fresh endpoint verification evidence required';
    END IF;
    PERFORM 1 FROM merchant.merchants WHERE id = p_merchant_id FOR SHARE;
    PERFORM 1 FROM merchant.stores WHERE id = p_store_id AND merchant_id = p_merchant_id FOR SHARE;
    SELECT * INTO v_endpoint FROM webhook.endpoints
      WHERE endpoint_no = p_endpoint_no AND merchant_id = p_merchant_id AND store_id = p_store_id
      FOR UPDATE;
    IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'endpoint context rejected'; END IF;
    IF v_endpoint.status IS DISTINCT FROM 'PENDING_VERIFY' THEN
        RAISE EXCEPTION USING ERRCODE = 'W2S01', MESSAGE = 'endpoint is not pending verification';
    END IF;
    IF v_endpoint.config_version IS DISTINCT FROM p_expected_config_version THEN
        RAISE EXCEPTION USING ERRCODE = 'W2V01', MESSAGE = 'endpoint version conflict';
    END IF;
    SELECT * INTO v_attempt FROM webhook.verification_attempts
      WHERE id=p_verification_attempt_id AND endpoint_id=v_endpoint.id
        AND endpoint_config_version=v_endpoint.config_version
        AND status='VERIFIED' AND expires_at>v_now
        AND verified_at>=v_now-interval '10 minutes'
        AND url_digest=public.digest(convert_to(v_endpoint.url_normalized,'UTF8'),'sha256')
      FOR UPDATE;
    IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='W2E01',MESSAGE='fresh bound verification evidence required'; END IF;
    -- Serialize defaults. Previous active endpoints remain available for an
    -- explicit endpoint_no; only their default flag is demoted.
    PERFORM 1 FROM webhook.endpoints WHERE store_id = p_store_id FOR UPDATE;
    UPDATE webhook.endpoints SET is_default = false,
        config_version = config_version + 1, updated_at = v_now
      WHERE store_id = p_store_id AND status = 'ACTIVE' AND is_default;
    UPDATE webhook.endpoints SET status = 'ACTIVE', is_default = true,
        verified_at = v_attempt.verified_at,
        verification_evidence_digest = v_attempt.evidence_digest,
        verification_remote_ip = v_attempt.remote_ip,
        activated_at = v_now, disabled_at = NULL,
        config_version = config_version + 1, updated_at = v_now
      WHERE id = v_endpoint.id AND config_version = p_expected_config_version;
    IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE = 'W2V01', MESSAGE = 'endpoint version conflict'; END IF;
    INSERT INTO audit.audit_logs (user_id,merchant_id,store_id,action,resource_type,
      resource_id,old_data,new_data,reason,mfa_step_up_id,ip_address,user_agent,request_id,created_at)
    VALUES (p_actor_user_id,p_merchant_id,p_store_id,'webhook.endpoint.activate','WEBHOOK_ENDPOINT',
      v_endpoint.id,jsonb_build_object('status',v_endpoint.status,'config_version',v_endpoint.config_version),
      jsonb_build_object('status','ACTIVE','config_version',p_expected_config_version+1,
        'verified_at',v_attempt.verified_at,'verification_evidence_digest',encode(v_attempt.evidence_digest,'hex'),
        'verification_remote_ip',host(v_attempt.remote_ip)),btrim(p_reason),p_mfa_step_up_id,
      p_request_ip,p_user_agent,p_request_id,v_now);
    UPDATE webhook.verification_attempts SET status='CONSUMED',consumed_at=v_now
      WHERE id=v_attempt.id AND status='VERIFIED';
    RETURN QUERY SELECT 'ACTIVATED'::text,v_endpoint.id,p_expected_config_version+1;
END
$function$;

CREATE FUNCTION webhook.rotate_endpoint_secret_v1(
    p_endpoint_no varchar, p_merchant_id uuid, p_store_id uuid,
    p_expected_config_version bigint, p_secret_ciphertext bytea,
    p_secret_nonce bytea, p_secret_key_version integer,
    p_grace_seconds integer, p_actor_user_id uuid, p_mfa_step_up_id uuid,
    p_reason text, p_request_ip inet, p_user_agent varchar, p_request_id varchar
)
RETURNS TABLE(result_status text, result_endpoint_id uuid, result_config_version bigint, result_secret_version integer)
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, webhook, audit, pg_temp
AS $function$
DECLARE v_now timestamptz := clock_timestamp(); v_endpoint webhook.endpoints%ROWTYPE; v_old_secret integer; v_new_secret integer;
BEGIN
    IF NOT pg_catalog.pg_has_role(session_user, 'w2cpay_api', 'MEMBER') THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='API runtime role required'; END IF;
    IF p_actor_user_id IS NULL OR p_mfa_step_up_id IS NULL OR p_reason IS NULL
       OR char_length(btrim(p_reason)) NOT BETWEEN 3 AND 1000
       OR octet_length(p_secret_ciphertext) <> 48 OR octet_length(p_secret_nonce) <> 12
       OR p_secret_key_version < 1 OR p_grace_seconds NOT BETWEEN 60 AND 86400 THEN
      RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid secret rotation evidence'; END IF;
    PERFORM 1 FROM merchant.merchants WHERE id=p_merchant_id FOR SHARE;
    PERFORM 1 FROM merchant.stores WHERE id=p_store_id AND merchant_id=p_merchant_id FOR SHARE;
    SELECT * INTO v_endpoint FROM webhook.endpoints WHERE endpoint_no=p_endpoint_no
      AND merchant_id=p_merchant_id AND store_id=p_store_id FOR UPDATE;
    IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='endpoint context rejected'; END IF;
    IF v_endpoint.status IS DISTINCT FROM 'ACTIVE' THEN RAISE EXCEPTION USING ERRCODE='W2S01',MESSAGE='endpoint is not active'; END IF;
    IF v_endpoint.config_version IS DISTINCT FROM p_expected_config_version THEN RAISE EXCEPTION USING ERRCODE='W2V01',MESSAGE='endpoint version conflict'; END IF;
    SELECT secret_version INTO v_old_secret FROM webhook.secret_versions
      WHERE endpoint_id=v_endpoint.id AND status='CURRENT' FOR UPDATE;
    IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='current endpoint secret missing'; END IF;
    SELECT coalesce(max(secret_version),0)+1 INTO v_new_secret FROM webhook.secret_versions WHERE endpoint_id=v_endpoint.id;
    UPDATE webhook.secret_versions SET status='GRACE',grace_until=v_now+make_interval(secs=>p_grace_seconds)
      WHERE endpoint_id=v_endpoint.id AND secret_version=v_old_secret AND status='CURRENT';
    INSERT INTO webhook.secret_versions(endpoint_id,secret_version,envelope_version,secret_ciphertext,
      secret_nonce,secret_key_version,status,valid_from,created_at)
    VALUES(v_endpoint.id,v_new_secret,1,p_secret_ciphertext,p_secret_nonce,p_secret_key_version,'CURRENT',v_now,v_now);
    UPDATE webhook.endpoints SET config_version=config_version+1,updated_at=v_now
      WHERE id=v_endpoint.id AND config_version=p_expected_config_version;
    INSERT INTO audit.audit_logs(user_id,merchant_id,store_id,action,resource_type,resource_id,
      old_data,new_data,reason,mfa_step_up_id,ip_address,user_agent,request_id,created_at)
    VALUES(p_actor_user_id,p_merchant_id,p_store_id,'webhook.endpoint.secret.rotate','WEBHOOK_ENDPOINT',v_endpoint.id,
      jsonb_build_object('config_version',p_expected_config_version,'secret_version',v_old_secret),
      jsonb_build_object('config_version',p_expected_config_version+1,'secret_version',v_new_secret,
        'secret_key_version',p_secret_key_version,'grace_seconds',p_grace_seconds),btrim(p_reason),
      p_mfa_step_up_id,p_request_ip,p_user_agent,p_request_id,v_now);
    RETURN QUERY SELECT 'ROTATED'::text,v_endpoint.id,p_expected_config_version+1,v_new_secret;
END
$function$;

CREATE FUNCTION webhook.disable_endpoint_v1(
    p_endpoint_no varchar,p_merchant_id uuid,p_store_id uuid,p_expected_config_version bigint,
    p_actor_user_id uuid,p_mfa_step_up_id uuid,p_reason text,p_request_ip inet,
    p_user_agent varchar,p_request_id varchar
)
RETURNS TABLE(result_status text,result_endpoint_id uuid,result_config_version bigint)
LANGUAGE plpgsql SECURITY DEFINER
SET search_path=pg_catalog,webhook,audit,pg_temp
AS $function$
DECLARE v_now timestamptz:=clock_timestamp(); v_endpoint webhook.endpoints%ROWTYPE;
BEGIN
    IF NOT pg_catalog.pg_has_role(session_user,'w2cpay_api','MEMBER') THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='API runtime role required'; END IF;
    IF p_actor_user_id IS NULL OR p_mfa_step_up_id IS NULL OR p_reason IS NULL
       OR char_length(btrim(p_reason)) NOT BETWEEN 3 AND 1000 THEN RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='disable reason required'; END IF;
    PERFORM 1 FROM merchant.merchants WHERE id=p_merchant_id FOR SHARE;
    PERFORM 1 FROM merchant.stores WHERE id=p_store_id AND merchant_id=p_merchant_id FOR SHARE;
    SELECT * INTO v_endpoint FROM webhook.endpoints WHERE endpoint_no=p_endpoint_no
      AND merchant_id=p_merchant_id AND store_id=p_store_id FOR UPDATE;
    IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='endpoint context rejected'; END IF;
    IF v_endpoint.status NOT IN ('PENDING_VERIFY','ACTIVE') THEN RAISE EXCEPTION USING ERRCODE='W2S01',MESSAGE='endpoint cannot be disabled'; END IF;
    IF v_endpoint.config_version IS DISTINCT FROM p_expected_config_version THEN RAISE EXCEPTION USING ERRCODE='W2V01',MESSAGE='endpoint version conflict'; END IF;
    UPDATE webhook.endpoints SET status='DISABLED',is_default=false,disabled_at=v_now,
      config_version=config_version+1,updated_at=v_now WHERE id=v_endpoint.id AND config_version=p_expected_config_version;
    UPDATE webhook.secret_versions SET status='REVOKED',grace_until=NULL,revoked_at=v_now
      WHERE endpoint_id=v_endpoint.id AND status IN ('CURRENT','GRACE');
    UPDATE webhook.deliveries SET status='DISABLED',lease_owner=NULL,locked_until=NULL,
      last_error_code='ENDPOINT_DISABLED',updated_at=v_now
      WHERE endpoint_id=v_endpoint.id AND status IN ('PENDING','RETRYING');
    INSERT INTO audit.audit_logs(user_id,merchant_id,store_id,action,resource_type,resource_id,
      old_data,new_data,reason,mfa_step_up_id,ip_address,user_agent,request_id,created_at)
    VALUES(p_actor_user_id,p_merchant_id,p_store_id,'webhook.endpoint.disable','WEBHOOK_ENDPOINT',v_endpoint.id,
      jsonb_build_object('status',v_endpoint.status,'config_version',v_endpoint.config_version),
      jsonb_build_object('status','DISABLED','config_version',p_expected_config_version+1),btrim(p_reason),
      p_mfa_step_up_id,p_request_ip,p_user_agent,p_request_id,v_now);
    RETURN QUERY SELECT 'DISABLED'::text,v_endpoint.id,p_expected_config_version+1;
END
$function$;

-- Patch the reviewed TxB implementation in place. Exact anchors and occurrence
-- counts make migration drift fail closed instead of silently weakening binding.
GRANT CREATE ON SCHEMA payments TO w2cpay_state_owner;
RESET ROLE;
SET ROLE w2cpay_state_owner;
DO $patch_payment_intent_binding$
DECLARE v_oid oid; v_definition text; v_old text; v_new text;
BEGIN
    SELECT p.oid INTO STRICT v_oid FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
      WHERE n.nspname='payments' AND p.proname='create_payment_intent_unverified_v1';
    SELECT pg_get_functiondef(v_oid) INTO v_definition;
    -- The reviewed function body may retain CRLF when its source migration was
    -- loaded from Windows. Normalize only CRLF; reject every other CR before
    -- the four exact cardinality-one source patches below.
    v_definition := replace(v_definition, E'\r\n', E'\n');
    IF position(E'\r' IN v_definition) > 0 THEN
      RAISE EXCEPTION 'unexpected PaymentIntent line endings'; END IF;
    v_old := E'    v_effective_expires_in integer;\nBEGIN';
    v_new := E'    v_effective_expires_in integer;\n    v_webhook_endpoint_id uuid;\nBEGIN';
    IF (length(v_definition)-length(replace(v_definition,v_old,'')))/length(v_old) <> 1 THEN
      RAISE EXCEPTION 'unexpected PaymentIntent declaration shape'; END IF;
    v_definition := replace(v_definition,v_old,v_new);
    IF position(v_old IN v_definition) > 0
       OR (length(v_definition)-length(replace(v_definition,v_new,'')))/length(v_new) <> 1 THEN
      RAISE EXCEPTION 'unexpected PaymentIntent declaration rewrite'; END IF;
    v_old := E'    -- The Webhook endpoint aggregate is intentionally not invented in this\n    -- phase. Until an owned ACTIVE endpoint can be verified, non-NULL input\n    -- has a stable fail-closed result and is never silently ignored.\n    IF p_webhook_endpoint_no IS NOT NULL THEN\n        RETURN QUERY\n        SELECT\n            \'WEBHOOK_ENDPOINT_NOT_ALLOWED\'::text,\n            false,\n            empty_projection.*\n        FROM payments.empty_payment_intent_creation_projection_v1()\n            AS empty_projection;\n        RETURN;\n    END IF;';
    v_new := E'    IF p_webhook_endpoint_no IS NOT NULL THEN\n        SELECT endpoint.id INTO v_webhook_endpoint_id\n        FROM webhook.endpoints AS endpoint\n        WHERE endpoint.endpoint_no = p_webhook_endpoint_no\n          AND endpoint.merchant_id = p_expected_merchant_id\n          AND endpoint.store_id = p_expected_store_id\n          AND endpoint.status = \'ACTIVE\'\n          AND endpoint.verified_at IS NOT NULL\n        FOR SHARE;\n        IF NOT FOUND THEN\n            RETURN QUERY SELECT \'WEBHOOK_ENDPOINT_NOT_ALLOWED\'::text, false, empty_projection.*\n            FROM payments.empty_payment_intent_creation_projection_v1() AS empty_projection;\n            RETURN;\n        END IF;\n    END IF;';
    IF (length(v_definition)-length(replace(v_definition,v_old,'')))/length(v_old) <> 1 THEN
      RAISE EXCEPTION 'unexpected PaymentIntent webhook guard shape'; END IF;
    v_definition := replace(v_definition,v_old,v_new);
    IF position(v_old IN v_definition) > 0
       OR (length(v_definition)-length(replace(v_definition,v_new,'')))/length(v_new) <> 1 THEN
      RAISE EXCEPTION 'unexpected PaymentIntent webhook guard rewrite'; END IF;
    v_old := E'        description,\n        return_url,\n        metadata,';
    v_new := E'        description,\n        return_url,\n        webhook_endpoint_id,\n        metadata,';
    IF (length(v_definition)-length(replace(v_definition,v_old,'')))/length(v_old) <> 1 THEN
      RAISE EXCEPTION 'unexpected PaymentIntent insert columns'; END IF;
    v_definition := replace(v_definition,v_old,v_new);
    IF position(v_old IN v_definition) > 0
       OR (length(v_definition)-length(replace(v_definition,v_new,'')))/length(v_new) <> 1 THEN
      RAISE EXCEPTION 'unexpected PaymentIntent insert columns rewrite'; END IF;
    v_old := E'        p_description,\n        v_effective_return_url,\n        p_metadata,';
    v_new := E'        p_description,\n        v_effective_return_url,\n        v_webhook_endpoint_id,\n        p_metadata,';
    IF (length(v_definition)-length(replace(v_definition,v_old,'')))/length(v_old) <> 1 THEN
      RAISE EXCEPTION 'unexpected PaymentIntent insert values'; END IF;
    v_definition := replace(v_definition,v_old,v_new);
    IF position(v_old IN v_definition) > 0
       OR (length(v_definition)-length(replace(v_definition,v_new,'')))/length(v_new) <> 1 THEN
      RAISE EXCEPTION 'unexpected PaymentIntent insert values rewrite'; END IF;
    EXECUTE v_definition;
END
$patch_payment_intent_binding$;

-- Bind event materialization to the endpoint selected by the PaymentIntent;
-- NULL retains the Store default behavior.
RESET ROLE;
SET ROLE w2cpay_table_owner;
REVOKE CREATE ON SCHEMA payments FROM w2cpay_state_owner;
DO $patch_webhook_materializer$
DECLARE v_oid oid; v_definition text; v_old text; v_new text;
BEGIN
    SELECT p.oid INTO STRICT v_oid FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
      WHERE n.nspname='webhook' AND p.proname='materialize_outbox_events_v1';
    SELECT pg_get_functiondef(v_oid) INTO v_definition;
    -- Function bodies loaded from a Windows checkout may retain CRLF inside
    -- pg_proc.prosrc. Normalize only line endings before the exact, cardinality-
    -- one source-shape check; every materializer predicate remains mandatory.
    v_definition := replace(v_definition, E'\r\n', E'\n');
    IF position(E'\r' IN v_definition) > 0 THEN
      RAISE EXCEPTION 'unexpected webhook materializer line endings'; END IF;
    v_old := E'        JOIN webhook.endpoints AS endpoint\n          ON endpoint.store_id = invoice.store_id\n         AND endpoint.merchant_id = invoice.merchant_id\n         AND endpoint.status = \'ACTIVE\'\n         AND endpoint.is_default\n         AND endpoint.activated_at <= outbox.created_at';
    v_new := E'        JOIN payments.payment_intents AS intent\n          ON intent.id = invoice.payment_intent_id\n         AND intent.store_id = invoice.store_id\n         AND intent.merchant_id = invoice.merchant_id\n        JOIN webhook.endpoints AS endpoint\n          ON endpoint.store_id = invoice.store_id\n         AND endpoint.merchant_id = invoice.merchant_id\n         AND endpoint.status = \'ACTIVE\'\n         AND endpoint.id = COALESCE(intent.webhook_endpoint_id, endpoint.id)\n         AND (intent.webhook_endpoint_id IS NOT NULL OR endpoint.is_default)\n         AND endpoint.activated_at <= outbox.created_at';
    IF (length(v_definition)-length(replace(v_definition,v_old,'')))/length(v_old) <> 1 THEN
      RAISE EXCEPTION 'unexpected webhook materializer shape'; END IF;
    v_definition := replace(v_definition,v_old,v_new);
    IF position(v_old IN v_definition) > 0
       OR (length(v_definition)-length(replace(v_definition,v_new,'')))/length(v_new) <> 1 THEN
      RAISE EXCEPTION 'unexpected webhook materializer rewrite'; END IF;
    EXECUTE v_definition;
END
$patch_webhook_materializer$;

REVOKE ALL ON FUNCTION webhook.create_endpoint_v1(uuid,varchar,uuid,uuid,text,varchar,bytea,bytea,integer,uuid,uuid,text,inet,varchar,varchar) FROM PUBLIC;
REVOKE ALL ON FUNCTION webhook.request_endpoint_verification_v1(uuid,varchar,uuid,uuid,bigint,bytea,bytea,integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION webhook.complete_endpoint_verification_v1(uuid,uuid,bigint,bytea,bytea,bytea,inet,inet) FROM PUBLIC;
REVOKE ALL ON FUNCTION webhook.is_public_ip_v1(inet) FROM PUBLIC;
REVOKE ALL ON FUNCTION webhook.activate_endpoint_v1(varchar,uuid,uuid,bigint,uuid,uuid,uuid,text,inet,varchar,varchar) FROM PUBLIC;
REVOKE ALL ON FUNCTION webhook.rotate_endpoint_secret_v1(varchar,uuid,uuid,bigint,bytea,bytea,integer,integer,uuid,uuid,text,inet,varchar,varchar) FROM PUBLIC;
REVOKE ALL ON FUNCTION webhook.disable_endpoint_v1(varchar,uuid,uuid,bigint,uuid,uuid,text,inet,varchar,varchar) FROM PUBLIC;
GRANT USAGE ON SCHEMA webhook TO w2cpay_api;
GRANT EXECUTE ON FUNCTION webhook.create_endpoint_v1(uuid,varchar,uuid,uuid,text,varchar,bytea,bytea,integer,uuid,uuid,text,inet,varchar,varchar) TO w2cpay_api;
GRANT EXECUTE ON FUNCTION webhook.request_endpoint_verification_v1(uuid,varchar,uuid,uuid,bigint,bytea,bytea,integer) TO w2cpay_api;
GRANT EXECUTE ON FUNCTION webhook.complete_endpoint_verification_v1(uuid,uuid,bigint,bytea,bytea,bytea,inet,inet) TO w2cpay_worker;
GRANT EXECUTE ON FUNCTION webhook.activate_endpoint_v1(varchar,uuid,uuid,bigint,uuid,uuid,uuid,text,inet,varchar,varchar) TO w2cpay_api;
GRANT EXECUTE ON FUNCTION webhook.rotate_endpoint_secret_v1(varchar,uuid,uuid,bigint,bytea,bytea,integer,integer,uuid,uuid,text,inet,varchar,varchar) TO w2cpay_api;
GRANT EXECUTE ON FUNCTION webhook.disable_endpoint_v1(varchar,uuid,uuid,bigint,uuid,uuid,text,inet,varchar,varchar) TO w2cpay_api;

RESET ROLE;
COMMIT;
