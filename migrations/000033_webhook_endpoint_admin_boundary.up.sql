-- Fail-closed administrator boundary for Webhook endpoint lifecycle commands.
BEGIN;
SET ROLE w2cpay_table_owner;

ALTER TABLE webhook.endpoints ADD COLUMN description text NOT NULL DEFAULT '';
ALTER TABLE webhook.secret_versions ADD COLUMN issuance_id uuid;
UPDATE webhook.secret_versions SET issuance_id=infra.uuid_v7() WHERE issuance_id IS NULL;
ALTER TABLE webhook.secret_versions ALTER COLUMN issuance_id SET NOT NULL,
 ADD CONSTRAINT uq_webhook_secret_issuance UNIQUE(issuance_id),
 ADD CONSTRAINT ck_webhook_secret_issuance CHECK(issuance_id<>endpoint_id);

-- A verification challenge is exactly 32 random bytes; AES-GCM adds a 16 byte tag.
ALTER TABLE webhook.verification_attempts DROP CONSTRAINT ck_webhook_verification_challenge_envelope;
ALTER TABLE webhook.verification_attempts ADD CONSTRAINT ck_webhook_verification_challenge_envelope CHECK(
 octet_length(challenge_digest)=32 AND octet_length(challenge_ciphertext)=48
 AND octet_length(challenge_nonce)=12 AND challenge_key_version>=1);

INSERT INTO auth.admin_step_up_actions(action_code,resource_type,permission_code,scope_policy,http_method,route_template,collection_resource_id,status)
VALUES
 ('webhook.endpoint.create','STORE','store.write','PLATFORM_OR_RESOURCE_MERCHANT','POST','/api/admin/v1/merchants/{merchant_no}/stores/{store_no}/webhook-endpoints',NULL,'ACTIVE'),
 ('webhook.endpoint.verify','WEBHOOK_ENDPOINT','store.write','PLATFORM_OR_RESOURCE_MERCHANT','POST','/api/admin/v1/merchants/{merchant_no}/stores/{store_no}/webhook-endpoints/{endpoint_no}/actions/request-verification',NULL,'ACTIVE'),
 ('webhook.endpoint.activate','WEBHOOK_ENDPOINT','store.write','PLATFORM_OR_RESOURCE_MERCHANT','POST','/api/admin/v1/merchants/{merchant_no}/stores/{store_no}/webhook-endpoints/{endpoint_no}/actions/activate',NULL,'ACTIVE'),
 ('webhook.endpoint.rotate_secret','WEBHOOK_ENDPOINT','store.write','PLATFORM_OR_RESOURCE_MERCHANT','POST','/api/admin/v1/merchants/{merchant_no}/stores/{store_no}/webhook-endpoints/{endpoint_no}/actions/rotate-secret',NULL,'ACTIVE'),
 ('webhook.endpoint.disable','WEBHOOK_ENDPOINT','store.write','PLATFORM_OR_RESOURCE_MERCHANT','POST','/api/admin/v1/merchants/{merchant_no}/stores/{store_no}/webhook-endpoints/{endpoint_no}/actions/disable',NULL,'ACTIVE')
ON CONFLICT(action_code,resource_type) DO UPDATE SET permission_code=excluded.permission_code,scope_policy=excluded.scope_policy,
 http_method=excluded.http_method,route_template=excluded.route_template,status='ACTIVE',updated_at=statement_timestamp();

ALTER TABLE auth.admin_step_up_grants DROP CONSTRAINT ck_admin_step_up_grants_registry;
ALTER TABLE auth.admin_step_up_grants ADD CONSTRAINT ck_admin_step_up_grants_registry CHECK(
 (action_code='invoice.resolve_no_valid_payment' AND resource_type='INVOICE')
 OR (action_code='merchant.create' AND resource_type='MERCHANT_COLLECTION')
 OR (action_code IN('store.create','merchant.update_configuration','merchant.activate') AND resource_type='MERCHANT')
 OR (action_code IN('store.update_configuration','store.activate','api_key.create','webhook.endpoint.create') AND resource_type='STORE')
 OR (action_code='api_key.revoke' AND resource_type='API_KEY')
 OR (action_code IN('webhook.endpoint.verify','webhook.endpoint.activate','webhook.endpoint.rotate_secret','webhook.endpoint.disable') AND resource_type='WEBHOOK_ENDPOINT'));
ALTER TABLE infra.admin_command_idempotency DROP CONSTRAINT ck_admin_command_idempotency_resource;
ALTER TABLE infra.admin_command_idempotency ADD CONSTRAINT ck_admin_command_idempotency_resource CHECK(resource_type IN('MERCHANT','STORE','API_KEY','WEBHOOK_ENDPOINT'));

ALTER FUNCTION infra.is_valid_admin_tenant_response_snapshot(varchar,jsonb) RENAME TO is_valid_admin_tenant_response_snapshot_v20;
CREATE FUNCTION infra.is_valid_admin_tenant_response_snapshot(p_resource_type varchar,p_payload jsonb) RETURNS boolean
LANGUAGE sql IMMUTABLE STRICT SET search_path=pg_catalog,infra,pg_temp AS $f$
 SELECT CASE WHEN p_resource_type<>'WEBHOOK_ENDPOINT' THEN infra.is_valid_admin_tenant_response_snapshot_v20(p_resource_type,p_payload)
 ELSE jsonb_typeof(p_payload)='object' AND pg_column_size(p_payload)<=16384
  AND p_payload ?& ARRAY['id','endpoint_no','merchant_id','store_id','url','description','status','is_default','secret_version','version','created_at','updated_at']
  AND NOT EXISTS(SELECT 1 FROM jsonb_object_keys(p_payload) k WHERE k<>ALL(ARRAY['id','endpoint_no','merchant_id','store_id','url','description','status','is_default','secret_version','version','created_at','updated_at']))
  AND (p_payload->>'id')~'^[0-9a-f-]{36}$' AND (p_payload->>'merchant_id')~'^[0-9a-f-]{36}$' AND (p_payload->>'store_id')~'^[0-9a-f-]{36}$'
  AND (p_payload->>'endpoint_no')~'^whep_[0-9A-HJKMNP-TV-Z]{26}$'
  AND p_payload->>'status' IN('PENDING_VERIFY','ACTIVE','DISABLED')
  AND jsonb_typeof(p_payload->'is_default')='boolean'
  AND (p_payload->>'secret_version')~'^[1-9][0-9]*$' AND (p_payload->>'version')~'^[1-9][0-9]*$' END
$f$;
ALTER TABLE infra.admin_command_response_snapshots DROP CONSTRAINT ck_admin_command_response_snapshots_resource,
 DROP CONSTRAINT ck_admin_command_response_snapshots_payload;
ALTER TABLE infra.admin_command_response_snapshots ADD CONSTRAINT ck_admin_command_response_snapshots_resource CHECK(resource_type IN('MERCHANT','STORE','API_KEY','WEBHOOK_ENDPOINT')),
 ADD CONSTRAINT ck_admin_command_response_snapshots_payload CHECK(infra.is_valid_admin_tenant_response_snapshot(resource_type,response_payload));

CREATE FUNCTION webhook.endpoint_projection_v2(p_id uuid) RETURNS jsonb LANGUAGE sql STABLE SECURITY DEFINER
SET search_path=pg_catalog,webhook,pg_temp AS $f$
 SELECT jsonb_build_object('id',e.id,'endpoint_no',e.endpoint_no,'merchant_id',e.merchant_id,'store_id',e.store_id,
 'url',e.url_normalized,'description',e.description,'status',e.status,'is_default',e.is_default,
 'secret_version',s.secret_version,'version',e.config_version,'created_at',e.created_at,'updated_at',e.updated_at)
 FROM webhook.endpoints e JOIN LATERAL(SELECT secret_version FROM webhook.secret_versions x WHERE x.endpoint_id=e.id ORDER BY x.secret_version DESC LIMIT 1)s ON true WHERE e.id=p_id
$f$;

CREATE FUNCTION webhook.resolve_endpoint_v2(p_merchant uuid,p_store uuid,p_no varchar)
RETURNS TABLE(id uuid,endpoint_no varchar,merchant_id uuid,store_id uuid,url text,description text,status varchar,is_default boolean,secret_version integer,version bigint,created_at timestamptz,updated_at timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,webhook,pg_temp AS $f$
 SELECT e.id,e.endpoint_no,e.merchant_id,e.store_id,e.url_normalized,e.description,e.status,e.is_default,s.secret_version,e.config_version,e.created_at,e.updated_at
 FROM webhook.endpoints e JOIN LATERAL(SELECT secret_version FROM webhook.secret_versions x WHERE x.endpoint_id=e.id ORDER BY x.secret_version DESC LIMIT 1)s ON true
 WHERE e.merchant_id=p_merchant AND e.store_id=p_store AND e.endpoint_no=p_no
$f$;
CREATE FUNCTION webhook.resolve_endpoint_step_up_v1(p_merchant_no varchar,p_store_no varchar,p_endpoint_no varchar,p_platform boolean,p_merchant_ids uuid[])
RETURNS TABLE(resource_id uuid,merchant_id uuid) LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,merchant,webhook,pg_temp AS $f$
 SELECT e.id,m.id FROM merchant.merchants m JOIN merchant.stores s ON s.merchant_id=m.id
 JOIN webhook.endpoints e ON e.merchant_id=m.id AND e.store_id=s.id
 WHERE m.merchant_no=p_merchant_no AND s.store_no=p_store_no AND e.endpoint_no=p_endpoint_no
 AND (p_platform OR m.id=ANY(coalesce(p_merchant_ids,ARRAY[]::uuid[])))
$f$;

CREATE TABLE webhook.admin_verification_snapshots(
 receipt_id uuid PRIMARY KEY REFERENCES infra.admin_command_idempotency(id) ON DELETE RESTRICT,
 attempt_id uuid NOT NULL UNIQUE REFERENCES webhook.verification_attempts(id) ON DELETE RESTRICT,
 endpoint_id uuid NOT NULL REFERENCES webhook.endpoints(id) ON DELETE RESTRICT,
 endpoint_no varchar(40) NOT NULL,endpoint_config_version bigint NOT NULL,url_normalized text NOT NULL,host varchar(253) NOT NULL,
 expires_at timestamptz NOT NULL,created_at timestamptz NOT NULL DEFAULT statement_timestamp());
REVOKE ALL ON webhook.admin_verification_snapshots FROM PUBLIC,w2cpay_api,w2cpay_worker;

CREATE FUNCTION webhook.admin_request_endpoint_verification_v2(
 p_attempt uuid,p_endpoint_no varchar,p_merchant uuid,p_store uuid,p_expected bigint,p_url_digest bytea,p_challenge_digest bytea,
 p_cipher bytea,p_nonce bytea,p_keyver integer,p_ttl integer,p_actor uuid,p_session uuid,p_reason text,p_request_id varchar,
 p_proof bytea,p_raw bytea,p_idem bytea,p_binding bytea,p_ip inet,p_user_agent varchar)
RETURNS TABLE(outcome text,replayed boolean,attempt_id uuid,endpoint_id uuid,endpoint_no varchar,endpoint_config_version bigint,url_normalized text,host varchar,expires_at timestamptz)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,auth,merchant,webhook,infra,audit,public,pg_temp SET row_security=on AS $f$
DECLARE n timestamptz:=statement_timestamp();zero bytea:=decode(repeat('00',32),'hex');e webhook.endpoints%ROWTYPE;r infra.admin_command_idempotency%ROWTYPE;
 route text;request_hash bytea;consume_status text;challenge uuid;grant_id uuid;ignored timestamptz;expiry timestamptz;s webhook.admin_verification_snapshots%ROWTYPE;
BEGIN
 IF session_user<>'w2cpay_api_login' OR NOT pg_has_role(session_user,'w2cpay_api','MEMBER') OR p_attempt IS NULL OR p_actor IS NULL OR p_session IS NULL OR p_ip IS NULL
  OR octet_length(p_proof)<>32 OR p_proof=zero OR octet_length(p_binding)<>32 OR p_binding=zero OR octet_length(p_raw)<>32 OR p_raw=zero OR octet_length(p_idem)<>32 OR p_idem=zero
  OR octet_length(p_url_digest)<>32 OR octet_length(p_challenge_digest)<>32 OR octet_length(p_cipher)<>48 OR octet_length(p_nonce)<>12 OR p_keyver<1 OR p_ttl NOT BETWEEN 30 AND 600
  THEN RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid administrator verification command';END IF;
 SELECT * INTO e FROM webhook.endpoints WHERE endpoint_no=p_endpoint_no AND merchant_id=p_merchant AND store_id=p_store;
 IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='endpoint context rejected';END IF;
 route:='/api/admin/v1/merchants/'||p_merchant||'/stores/'||p_store||'/webhook-endpoints/'||p_endpoint_no||'/actions/request-verification';
 PERFORM 1 FROM auth.admin_step_up_actions a WHERE a.action_code='webhook.endpoint.verify' AND a.resource_type='WEBHOOK_ENDPOINT' AND a.permission_code='store.write' AND a.status='ACTIVE' FOR SHARE;
 IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='action disabled';END IF;
 request_hash:=auth.build_admin_step_up_request_hash('webhook.endpoint.verify','WEBHOOK_ENDPOINT',e.id,p_raw);
 PERFORM pg_advisory_xact_lock(hashtextextended('W2CPAY_WEBHOOK_VERIFY_V2|'||p_merchant||'|'||route||'|'||encode(p_idem,'hex'),0));
 SELECT * INTO r FROM infra.admin_command_idempotency x WHERE x.scope_type='MERCHANT' AND x.scope_id=p_merchant AND x.route_scope=route AND x.idempotency_key_hash=p_idem FOR SHARE;
 IF FOUND THEN
  IF r.actor_user_id<>p_actor OR r.request_fingerprint<>p_raw THEN RAISE EXCEPTION USING ERRCODE='W2E01',MESSAGE='idempotency conflict';END IF;
  IF r.state<>'COMPLETED' OR NOT auth.authorize_admin_tenant_command(p_actor,p_session,'store.write',p_merchant,false)
   OR NOT auth.validate_admin_tenant_replay_grant(r.admin_step_up_grant_id,p_proof,p_binding,p_actor,p_session,'webhook.endpoint.verify','WEBHOOK_ENDPOINT',e.id,request_hash,p_ip)
   THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='replay rejected';END IF;
  SELECT * INTO STRICT s FROM webhook.admin_verification_snapshots WHERE receipt_id=r.id;
  RETURN QUERY SELECT 'REPLAYED',true,s.attempt_id,s.endpoint_id,s.endpoint_no,s.endpoint_config_version,s.url_normalized,s.host,s.expires_at;RETURN;
 END IF;
 SELECT c.result_status,c.result_challenge_id,c.result_grant_id,c.result_consumed_at INTO consume_status,challenge,grant_id,ignored
 FROM auth.consume_admin_step_up_grant(p_proof,p_binding,p_actor,p_session,'webhook.endpoint.verify','WEBHOOK_ENDPOINT',e.id,request_hash,p_ip)c;
 IF consume_status<>'AUTHORIZED' OR NOT auth.authorize_admin_tenant_command(p_actor,p_session,'store.write',p_merchant,false) THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='authorization rejected';END IF;
 INSERT INTO infra.admin_command_idempotency(scope_type,scope_id,route_scope,idempotency_key_hash,request_fingerprint,actor_user_id,admin_step_up_grant_id,resource_type,state,expires_at)
 VALUES('MERCHANT',p_merchant,route,p_idem,p_raw,p_actor,grant_id,'WEBHOOK_ENDPOINT','PROCESSING',n+interval '30 days') RETURNING * INTO r;
 SELECT result_expires_at INTO expiry FROM webhook.request_endpoint_verification_v2(p_attempt,p_endpoint_no,p_merchant,p_store,p_expected,p_url_digest,p_challenge_digest,p_cipher,p_nonce,p_keyver,p_ttl);
 INSERT INTO webhook.admin_verification_snapshots(receipt_id,attempt_id,endpoint_id,endpoint_no,endpoint_config_version,url_normalized,host,expires_at)
 VALUES(r.id,p_attempt,e.id,e.endpoint_no,e.config_version,e.url_normalized,e.host,expiry) RETURNING * INTO s;
 INSERT INTO audit.audit_logs(user_id,merchant_id,store_id,action,resource_type,resource_id,new_data,reason,mfa_step_up_id,admin_step_up_grant_id,ip_address,user_agent,request_id,created_at)
 VALUES(p_actor,p_merchant,p_store,'webhook.endpoint.verify','WEBHOOK_ENDPOINT',e.id,jsonb_build_object('attempt_id',p_attempt,'endpoint_config_version',e.config_version,'expires_at',expiry),p_reason,challenge,grant_id,p_ip,p_user_agent,p_request_id,n);
 UPDATE infra.admin_command_idempotency SET state='COMPLETED',resource_id=e.id,response_status=202,completed_at=n WHERE id=r.id AND state='PROCESSING';
 RETURN QUERY SELECT 'REQUESTED',false,s.attempt_id,s.endpoint_id,s.endpoint_no,s.endpoint_config_version,s.url_normalized,s.host,s.expires_at;
END $f$;

CREATE FUNCTION webhook.resolve_verified_endpoint_v2(p_merchant uuid,p_store uuid,p_endpoint_no varchar,p_attempt uuid,p_expected bigint)
RETURNS TABLE(verification_id uuid,endpoint_no varchar,verification_proof_hash bytea,verified_url_hash bytea,verified_endpoint_version bigint,verified_at timestamptz,verification_expires_at timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,webhook,pg_temp AS $f$
 SELECT v.id,e.endpoint_no,v.evidence_digest,v.url_digest,v.endpoint_config_version,v.verified_at,v.expires_at FROM webhook.verification_attempts v
 JOIN webhook.endpoints e ON e.id=v.endpoint_id WHERE v.id=p_attempt AND e.endpoint_no=p_endpoint_no AND e.merchant_id=p_merchant AND e.store_id=p_store
 AND e.status='PENDING_VERIFY' AND e.config_version=p_expected AND v.endpoint_config_version=p_expected AND v.status='VERIFIED' AND v.verified_at<=statement_timestamp() AND v.expires_at>statement_timestamp()
$f$;

-- One implementation owns proof consumption, idempotency, locks, mutation, audit and snapshot.
CREATE FUNCTION webhook.admin_endpoint_command_v2(
 p_action varchar,p_endpoint_id uuid,p_endpoint_no varchar,p_merchant uuid,p_store uuid,p_url text,p_host varchar,p_description text,p_default boolean,
 p_expected bigint,p_grace integer,p_verification uuid,p_verification_proof bytea,p_verified_url bytea,p_verified_version bigint,p_verified_at timestamptz,p_verification_expires timestamptz,
 p_issuance uuid,p_secret_version integer,p_cipher bytea,p_nonce bytea,p_key_version integer,p_actor uuid,p_session uuid,p_reason text,p_request_id varchar,
 p_proof bytea,p_raw bytea,p_idem bytea,p_binding bytea,p_ip inet,p_user_agent varchar)
RETURNS TABLE(outcome text,replayed boolean,issuance_id uuid,id uuid,endpoint_no varchar,merchant_id uuid,store_id uuid,url text,description text,status varchar,is_default boolean,secret_version integer,version bigint,created_at timestamptz,updated_at timestamptz)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,auth,merchant,webhook,infra,audit,public,pg_temp SET row_security=on AS $f$
DECLARE n timestamptz:=statement_timestamp(); zero bytea:=decode(repeat('00',32),'hex'); typ varchar; permission varchar:='store.write'; route text; resource uuid;
 request_hash bytea; receipt infra.admin_command_idempotency%ROWTYPE; grant_id uuid; challenge_id uuid; consume_status text; ignored timestamptz;
 e webhook.endpoints%ROWTYPE; snap jsonb; oldj jsonb; newj jsonb; response_code integer:=200; result text; current_secret integer;
BEGIN
 IF session_user<>'w2cpay_api_login' OR NOT pg_has_role(session_user,'w2cpay_api','MEMBER') THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='API runtime role required';END IF;
 IF p_action NOT IN('webhook.endpoint.create','webhook.endpoint.activate','webhook.endpoint.rotate_secret','webhook.endpoint.disable')
  OR p_actor IS NULL OR p_session IS NULL OR p_request_id IS NULL OR p_ip IS NULL OR p_user_agent IS NULL OR char_length(p_user_agent)>512
  OR octet_length(p_proof)<>32 OR p_proof=zero OR octet_length(p_binding)<>32 OR p_binding=zero OR octet_length(p_raw)<>32 OR p_raw=zero OR octet_length(p_idem)<>32 OR p_idem=zero
  OR p_merchant IS NULL OR p_store IS NULL OR p_endpoint_no IS NULL THEN RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid administrator endpoint command';END IF;
 IF p_action='webhook.endpoint.create' THEN typ:='STORE';resource:=p_store;response_code:=201;route:='/api/admin/v1/merchants/'||p_merchant||'/stores/'||p_store||'/webhook-endpoints';
  IF p_endpoint_id IS NULL OR p_issuance IS NULL OR p_expected IS NOT NULL OR p_url IS NULL OR p_host IS NULL OR octet_length(p_cipher)<>48 OR octet_length(p_nonce)<>12 OR p_key_version<1 THEN RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid create';END IF;
 ELSE typ:='WEBHOOK_ENDPOINT'; SELECT * INTO e FROM webhook.endpoints WHERE endpoint_no=p_endpoint_no AND merchant_id=p_merchant AND store_id=p_store; IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='endpoint context rejected';END IF;resource:=e.id;
  route:='/api/admin/v1/merchants/'||p_merchant||'/stores/'||p_store||'/webhook-endpoints/'||p_endpoint_no||'/actions/'||CASE p_action WHEN 'webhook.endpoint.activate' THEN 'activate' WHEN 'webhook.endpoint.rotate_secret' THEN 'rotate-secret' ELSE 'disable' END;
 END IF;
 PERFORM 1 FROM auth.admin_step_up_actions a WHERE a.action_code=p_action AND a.resource_type=typ AND a.permission_code=permission AND a.status='ACTIVE' FOR SHARE; IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='action disabled';END IF;
 request_hash:=auth.build_admin_step_up_request_hash(p_action,typ,resource,p_raw); IF request_hash IS NULL THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='request binding rejected';END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended('W2CPAY_WEBHOOK_ADMIN_V2|'||p_merchant||'|'||route||'|'||encode(p_idem,'hex'),0));
 SELECT * INTO receipt FROM infra.admin_command_idempotency r WHERE r.scope_type='MERCHANT' AND r.scope_id=p_merchant AND r.route_scope=route AND r.idempotency_key_hash=p_idem FOR SHARE;
 IF FOUND THEN
  IF receipt.actor_user_id<>p_actor OR receipt.request_fingerprint<>p_raw THEN RAISE EXCEPTION USING ERRCODE='W2E01',MESSAGE='idempotency conflict';END IF;
  IF receipt.state<>'COMPLETED' OR NOT auth.authorize_admin_tenant_command(p_actor,p_session,permission,p_merchant,false)
   OR NOT auth.validate_admin_tenant_replay_grant(receipt.admin_step_up_grant_id,p_proof,p_binding,p_actor,p_session,p_action,typ,resource,request_hash,p_ip) THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='replay rejected';END IF;
  SELECT response_payload INTO STRICT snap FROM infra.admin_command_response_snapshots WHERE receipt_id=receipt.id AND resource_type='WEBHOOK_ENDPOINT';
  RETURN QUERY SELECT 'REPLAYED',true,NULL::uuid,(snap->>'id')::uuid,snap->>'endpoint_no',(snap->>'merchant_id')::uuid,(snap->>'store_id')::uuid,snap->>'url',snap->>'description',snap->>'status',(snap->>'is_default')::boolean,(snap->>'secret_version')::integer,(snap->>'version')::bigint,(snap->>'created_at')::timestamptz,(snap->>'updated_at')::timestamptz;RETURN;
 END IF;
 SELECT c.result_status,c.result_challenge_id,c.result_grant_id,c.result_consumed_at INTO consume_status,challenge_id,grant_id,ignored FROM auth.consume_admin_step_up_grant(p_proof,p_binding,p_actor,p_session,p_action,typ,resource,request_hash,p_ip)c;
 IF consume_status<>'AUTHORIZED' OR NOT auth.authorize_admin_tenant_command(p_actor,p_session,permission,p_merchant,false) THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='administrator authorization rejected';END IF;
 INSERT INTO infra.admin_command_idempotency(scope_type,scope_id,route_scope,idempotency_key_hash,request_fingerprint,actor_user_id,admin_step_up_grant_id,resource_type,state,expires_at)
 VALUES('MERCHANT',p_merchant,route,p_idem,p_raw,p_actor,grant_id,'WEBHOOK_ENDPOINT','PROCESSING',n+interval '30 days') RETURNING * INTO receipt;
 PERFORM 1 FROM merchant.merchants m WHERE m.id=p_merchant AND m.status='ACTIVE' FOR SHARE;IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='W2R01',MESSAGE='merchant inactive';END IF;
 PERFORM 1 FROM merchant.stores s WHERE s.id=p_store AND s.merchant_id=p_merchant AND s.status='ACTIVE' FOR SHARE;IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='W2R01',MESSAGE='store inactive';END IF;
 IF p_action='webhook.endpoint.create' THEN
  INSERT INTO webhook.endpoints(id,endpoint_no,merchant_id,store_id,url_normalized,host,description,status,is_default,config_version,created_at,updated_at)
   VALUES(p_endpoint_id,p_endpoint_no,p_merchant,p_store,p_url,p_host,coalesce(p_description,''),'PENDING_VERIFY',false,1,n,n);
  INSERT INTO webhook.secret_versions(endpoint_id,secret_version,issuance_id,secret_ciphertext,secret_nonce,secret_key_version,status,valid_from,created_at)
   VALUES(p_endpoint_id,1,p_issuance,p_cipher,p_nonce,p_key_version,'CURRENT',n,n); resource:=p_endpoint_id;result:='CREATED';
 ELSE
  SELECT * INTO e FROM webhook.endpoints WHERE id=resource AND merchant_id=p_merchant AND store_id=p_store FOR UPDATE;
  IF e.config_version<>p_expected THEN RAISE EXCEPTION USING ERRCODE='W2V01',MESSAGE='endpoint version conflict';END IF; oldj:=webhook.endpoint_projection_v2(resource);
  IF p_action='webhook.endpoint.activate' THEN
   PERFORM 1 FROM webhook.verification_attempts v WHERE v.id=p_verification AND v.endpoint_id=resource AND v.endpoint_config_version=p_verified_version
    AND v.endpoint_config_version=p_expected AND v.status='VERIFIED' AND v.evidence_digest=p_verification_proof AND v.url_digest=p_verified_url
    AND v.verified_at=p_verified_at AND v.expires_at=p_verification_expires AND v.verified_at<=n AND v.expires_at>n FOR UPDATE;
   IF NOT FOUND OR e.status<>'PENDING_VERIFY' THEN RAISE EXCEPTION USING ERRCODE='W2S01',MESSAGE='verified evidence rejected';END IF;
   PERFORM 1 FROM webhook.endpoints x WHERE x.store_id=p_store AND x.merchant_id=p_merchant ORDER BY x.id::text FOR UPDATE;
   UPDATE webhook.endpoints SET is_default=false,updated_at=n WHERE store_id=p_store AND merchant_id=p_merchant AND status='ACTIVE' AND is_default AND id<>resource;
   UPDATE webhook.verification_attempts SET status='CONSUMED',consumed_at=n WHERE id=p_verification AND status='VERIFIED';
   UPDATE webhook.endpoints SET status='ACTIVE',is_default=true,activated_at=n,verified_at=p_verified_at,verification_evidence_digest=p_verification_proof,
    verification_remote_ip=(SELECT remote_ip FROM webhook.verification_attempts WHERE id=p_verification),config_version=config_version+1,updated_at=n WHERE id=resource;
   result:='ACTIVATED';
  ELSIF p_action='webhook.endpoint.rotate_secret' THEN
   IF e.status<>'ACTIVE' OR p_issuance IS NULL OR p_secret_version IS NULL OR octet_length(p_cipher)<>48 OR octet_length(p_nonce)<>12 OR p_key_version<1 THEN RAISE EXCEPTION USING ERRCODE='W2S01',MESSAGE='rotation rejected';END IF;
   SELECT secret_version INTO STRICT current_secret FROM webhook.secret_versions WHERE endpoint_id=resource AND status='CURRENT' FOR UPDATE;
   IF p_secret_version<>current_secret+1 THEN RAISE EXCEPTION USING ERRCODE='W2V01',MESSAGE='secret version conflict';END IF;
   IF p_grace NOT BETWEEN 60 AND 86400 THEN RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid secret grace';END IF;
   UPDATE webhook.secret_versions SET status='GRACE',grace_until=n+make_interval(secs=>p_grace) WHERE endpoint_id=resource AND status='CURRENT';
   INSERT INTO webhook.secret_versions(endpoint_id,secret_version,issuance_id,secret_ciphertext,secret_nonce,secret_key_version,status,valid_from,created_at)
    VALUES(resource,p_secret_version,p_issuance,p_cipher,p_nonce,p_key_version,'CURRENT',n,n);
   UPDATE webhook.endpoints SET config_version=config_version+1,updated_at=n WHERE id=resource;result:='ROTATED';
  ELSE
   IF e.status NOT IN('ACTIVE','PENDING_VERIFY') THEN RAISE EXCEPTION USING ERRCODE='W2S01',MESSAGE='disable rejected';END IF;
   UPDATE webhook.endpoints SET status='DISABLED',is_default=false,disabled_at=n,config_version=config_version+1,updated_at=n WHERE id=resource;
   UPDATE webhook.secret_versions SET status='REVOKED',grace_until=NULL,revoked_at=n WHERE endpoint_id=resource AND status IN('CURRENT','GRACE');
   UPDATE webhook.deliveries SET status='DISABLED',lease_owner=NULL,locked_until=NULL,last_error_code='ENDPOINT_DISABLED',updated_at=n WHERE endpoint_id=resource AND status IN('PENDING','RETRYING');result:='DISABLED';
  END IF;
 END IF;
 newj:=webhook.endpoint_projection_v2(resource);
 INSERT INTO audit.audit_logs(user_id,merchant_id,store_id,action,resource_type,resource_id,old_data,new_data,reason,mfa_step_up_id,admin_step_up_grant_id,ip_address,user_agent,request_id,created_at)
 VALUES(p_actor,p_merchant,p_store,p_action,'WEBHOOK_ENDPOINT',resource,oldj,newj,p_reason,challenge_id,grant_id,p_ip,p_user_agent,p_request_id,n);
 UPDATE infra.admin_command_idempotency SET state='COMPLETED',resource_id=resource,response_status=response_code,completed_at=n WHERE id=receipt.id AND state='PROCESSING';
 INSERT INTO infra.admin_command_response_snapshots(receipt_id,resource_type,response_payload,created_at)VALUES(receipt.id,'WEBHOOK_ENDPOINT',newj,n);
 RETURN QUERY SELECT result,false,CASE WHEN result IN('CREATED','ROTATED') THEN p_issuance ELSE NULL END,(newj->>'id')::uuid,newj->>'endpoint_no',(newj->>'merchant_id')::uuid,(newj->>'store_id')::uuid,newj->>'url',newj->>'description',newj->>'status',(newj->>'is_default')::boolean,(newj->>'secret_version')::integer,(newj->>'version')::bigint,(newj->>'created_at')::timestamptz,(newj->>'updated_at')::timestamptz;
END $f$;

-- Thin SQL signatures only marshal typed input into the single reviewed command boundary.
CREATE FUNCTION webhook.create_endpoint_v2(uuid,varchar,uuid,uuid,text,varchar,text,boolean,text,uuid,bytea,bytea,integer,uuid,uuid,varchar,bytea,bytea,bytea,bytea,inet,varchar)
RETURNS TABLE(outcome text,replayed boolean,issuance_id uuid,id uuid,endpoint_no varchar,merchant_id uuid,store_id uuid,url text,description text,status varchar,is_default boolean,secret_version integer,version bigint,created_at timestamptz,updated_at timestamptz)
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,webhook,pg_temp AS $f$ SELECT * FROM webhook.admin_endpoint_command_v2('webhook.endpoint.create',$1,$2,$3,$4,$5,$6,$7,$8,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,$10,1,$11,$12,$13,$14,$15,$9,$16,$17,$18,$19,$20,$21,$22)$f$;
CREATE FUNCTION webhook.activate_endpoint_v2(varchar,uuid,uuid,bigint,uuid,bytea,bytea,bigint,timestamptz,timestamptz,uuid,uuid,text,varchar,bytea,bytea,bytea,bytea,inet,varchar)
RETURNS TABLE(outcome text,replayed boolean,issuance_id uuid,id uuid,endpoint_no varchar,merchant_id uuid,store_id uuid,url text,description text,status varchar,is_default boolean,secret_version integer,version bigint,created_at timestamptz,updated_at timestamptz)
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,webhook,pg_temp AS $f$ SELECT * FROM webhook.admin_endpoint_command_v2('webhook.endpoint.activate',NULL,$1,$2,$3,NULL,NULL,NULL,NULL,$4,NULL,$5,$6,$7,$8,$9,$10,NULL,NULL,NULL,NULL,NULL,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20)$f$;
CREATE FUNCTION webhook.rotate_endpoint_secret_v2(varchar,uuid,uuid,bigint,integer,uuid,integer,bytea,bytea,integer,uuid,uuid,text,varchar,bytea,bytea,bytea,bytea,inet,varchar)
RETURNS TABLE(outcome text,replayed boolean,issuance_id uuid,id uuid,endpoint_no varchar,merchant_id uuid,store_id uuid,url text,description text,status varchar,is_default boolean,secret_version integer,version bigint,created_at timestamptz,updated_at timestamptz)
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,webhook,pg_temp AS $f$ SELECT * FROM webhook.admin_endpoint_command_v2('webhook.endpoint.rotate_secret',NULL,$1,$2,$3,NULL,NULL,NULL,NULL,$4,$5,NULL,NULL,NULL,NULL,NULL,NULL,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20)$f$;
CREATE FUNCTION webhook.disable_endpoint_v2(varchar,uuid,uuid,bigint,uuid,uuid,text,varchar,bytea,bytea,bytea,bytea,inet,varchar)
RETURNS TABLE(outcome text,replayed boolean,issuance_id uuid,id uuid,endpoint_no varchar,merchant_id uuid,store_id uuid,url text,description text,status varchar,is_default boolean,secret_version integer,version bigint,created_at timestamptz,updated_at timestamptz)
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,webhook,pg_temp AS $f$ SELECT * FROM webhook.admin_endpoint_command_v2('webhook.endpoint.disable',NULL,$1,$2,$3,NULL,NULL,NULL,NULL,$4,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)$f$;

REVOKE ALL ON FUNCTION webhook.endpoint_projection_v2(uuid),webhook.resolve_endpoint_v2(uuid,uuid,varchar),webhook.resolve_endpoint_step_up_v1(varchar,varchar,varchar,boolean,uuid[]),webhook.admin_endpoint_command_v2(varchar,uuid,varchar,uuid,uuid,text,varchar,text,boolean,bigint,integer,uuid,bytea,bytea,bigint,timestamptz,timestamptz,uuid,integer,bytea,bytea,integer,uuid,uuid,text,varchar,bytea,bytea,bytea,bytea,inet,varchar) FROM PUBLIC;
REVOKE ALL ON FUNCTION webhook.admin_request_endpoint_verification_v2(uuid,varchar,uuid,uuid,bigint,bytea,bytea,bytea,bytea,integer,integer,uuid,uuid,text,varchar,bytea,bytea,bytea,bytea,inet,varchar),webhook.resolve_verified_endpoint_v2(uuid,uuid,varchar,uuid,bigint) FROM PUBLIC;
REVOKE ALL ON FUNCTION webhook.create_endpoint_v2(uuid,varchar,uuid,uuid,text,varchar,text,boolean,text,uuid,bytea,bytea,integer,uuid,uuid,varchar,bytea,bytea,bytea,bytea,inet,varchar),webhook.activate_endpoint_v2(varchar,uuid,uuid,bigint,uuid,bytea,bytea,bigint,timestamptz,timestamptz,uuid,uuid,text,varchar,bytea,bytea,bytea,bytea,inet,varchar),webhook.rotate_endpoint_secret_v2(varchar,uuid,uuid,bigint,integer,uuid,integer,bytea,bytea,integer,uuid,uuid,text,varchar,bytea,bytea,bytea,bytea,inet,varchar),webhook.disable_endpoint_v2(varchar,uuid,uuid,bigint,uuid,uuid,text,varchar,bytea,bytea,bytea,bytea,inet,varchar) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION webhook.resolve_endpoint_v2(uuid,uuid,varchar),webhook.resolve_endpoint_step_up_v1(varchar,varchar,varchar,boolean,uuid[]),webhook.create_endpoint_v2(uuid,varchar,uuid,uuid,text,varchar,text,boolean,text,uuid,bytea,bytea,integer,uuid,uuid,varchar,bytea,bytea,bytea,bytea,inet,varchar),webhook.activate_endpoint_v2(varchar,uuid,uuid,bigint,uuid,bytea,bytea,bigint,timestamptz,timestamptz,uuid,uuid,text,varchar,bytea,bytea,bytea,bytea,inet,varchar),webhook.rotate_endpoint_secret_v2(varchar,uuid,uuid,bigint,integer,uuid,integer,bytea,bytea,integer,uuid,uuid,text,varchar,bytea,bytea,bytea,bytea,inet,varchar),webhook.disable_endpoint_v2(varchar,uuid,uuid,bigint,uuid,uuid,text,varchar,bytea,bytea,bytea,bytea,inet,varchar) TO w2cpay_api;
REVOKE EXECUTE ON FUNCTION webhook.request_endpoint_verification_v2(uuid,varchar,uuid,uuid,bigint,bytea,bytea,bytea,bytea,integer,integer) FROM w2cpay_api;
GRANT EXECUTE ON FUNCTION webhook.admin_request_endpoint_verification_v2(uuid,varchar,uuid,uuid,bigint,bytea,bytea,bytea,bytea,integer,integer,uuid,uuid,text,varchar,bytea,bytea,bytea,bytea,inet,varchar),webhook.resolve_verified_endpoint_v2(uuid,uuid,varchar,uuid,bigint) TO w2cpay_api;
REVOKE EXECUTE ON FUNCTION webhook.create_endpoint_v1(uuid,varchar,uuid,uuid,text,varchar,bytea,bytea,integer,uuid,uuid,text,inet,varchar,varchar),webhook.activate_endpoint_v1(varchar,uuid,uuid,bigint,uuid,uuid,uuid,text,inet,varchar,varchar),webhook.rotate_endpoint_secret_v1(varchar,uuid,uuid,bigint,bytea,bytea,integer,integer,uuid,uuid,text,inet,varchar,varchar),webhook.disable_endpoint_v1(varchar,uuid,uuid,bigint,uuid,uuid,text,inet,varchar,varchar) FROM w2cpay_api;
RESET ROLE;
COMMIT;

