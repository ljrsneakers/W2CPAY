-- A successful on-chain payment is not evidence that a merchant fulfilled an order.
-- This boundary records only the merchant's durable acknowledgement of a paid event.
BEGIN;

CREATE SCHEMA fulfillment AUTHORIZATION w2cpay_table_owner;
SET ROLE w2cpay_table_owner;
REVOKE ALL ON SCHEMA fulfillment FROM PUBLIC;

CREATE TABLE fulfillment.holds (
    id uuid PRIMARY KEY DEFAULT infra.uuid_v7(),
    ack_id varchar(70) NOT NULL UNIQUE,
    invoice_id uuid NOT NULL UNIQUE REFERENCES payments.invoices(id) ON DELETE RESTRICT,
    merchant_id uuid NOT NULL REFERENCES merchant.merchants(id) ON DELETE RESTRICT,
    store_id uuid NOT NULL,
    webhook_event_id uuid UNIQUE REFERENCES webhook.events(id) ON DELETE RESTRICT,
    webhook_delivery_id uuid UNIQUE REFERENCES webhook.deliveries(id) ON DELETE RESTRICT,
    event_id varchar(40),
    delivery_id varchar(40),
    invoice_version bigint NOT NULL,
    state varchar(24) NOT NULL DEFAULT 'HOLD_PENDING',
    ack_deadline timestamptz NOT NULL,
    acknowledged_at timestamptz,
    manual_review_at timestamptz,
    acknowledged_by_api_key_id uuid REFERENCES merchant.api_keys(id) ON DELETE RESTRICT,
    processing_result varchar(24),
    merchant_order_status varchar(64),
    idempotency_key_hash bytea,
    request_fingerprint bytea,
    version bigint NOT NULL DEFAULT 1,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CONSTRAINT fk_fulfillment_store FOREIGN KEY (store_id, merchant_id)
        REFERENCES merchant.stores(id, merchant_id) ON DELETE RESTRICT,
    CONSTRAINT uq_fulfillment_event_public UNIQUE(store_id,event_id),
    CONSTRAINT uq_fulfillment_delivery_public UNIQUE(store_id,delivery_id),
    CONSTRAINT ck_fulfillment_ack_id CHECK (ack_id ~ '^fack_[0-9a-f]{64}$'),
    CONSTRAINT ck_fulfillment_version CHECK (invoice_version >= 1 AND version >= 1),
    CONSTRAINT ck_fulfillment_result CHECK (
        processing_result IS NULL OR processing_result IN ('ACCEPTED','REJECTED','DUPLICATE')
    ),
    CONSTRAINT ck_fulfillment_order_status CHECK (
        merchant_order_status IS NULL OR (
            char_length(merchant_order_status) BETWEEN 1 AND 64
            AND merchant_order_status ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]*$'
        )
    ),
    CONSTRAINT ck_fulfillment_lifecycle CHECK (
        (state='HOLD_PENDING' AND acknowledged_at IS NULL AND manual_review_at IS NULL
            AND acknowledged_by_api_key_id IS NULL AND processing_result IS NULL
            AND merchant_order_status IS NULL AND idempotency_key_hash IS NULL
            AND request_fingerprint IS NULL)
        OR
        (state='ACKNOWLEDGED' AND acknowledged_at IS NOT NULL AND manual_review_at IS NULL
            AND acknowledged_by_api_key_id IS NOT NULL AND processing_result IS NOT NULL
            AND merchant_order_status IS NOT NULL AND octet_length(idempotency_key_hash)=32
            AND octet_length(request_fingerprint)=32)
        OR
        (state='MANUAL_REVIEW' AND manual_review_at IS NOT NULL AND (
            (acknowledged_at IS NULL AND acknowledged_by_api_key_id IS NULL
             AND processing_result IS NULL AND merchant_order_status IS NULL
             AND idempotency_key_hash IS NULL AND request_fingerprint IS NULL)
            OR
            (acknowledged_at IS NOT NULL AND acknowledged_by_api_key_id IS NOT NULL
             AND processing_result IS NOT NULL AND merchant_order_status IS NOT NULL
             AND octet_length(idempotency_key_hash)=32 AND octet_length(request_fingerprint)=32)
        ))
    ),
    CONSTRAINT ck_fulfillment_times CHECK (
        ack_deadline > created_at AND updated_at >= created_at
        AND (acknowledged_at IS NULL OR acknowledged_at >= created_at)
        AND (manual_review_at IS NULL OR manual_review_at >= created_at)
    )
);

CREATE UNIQUE INDEX uq_fulfillment_store_idempotency
    ON fulfillment.holds(store_id,idempotency_key_hash)
    WHERE idempotency_key_hash IS NOT NULL;
CREATE INDEX ix_fulfillment_timeout
    ON fulfillment.holds(ack_deadline,id) WHERE state='HOLD_PENDING';

CREATE FUNCTION fulfillment.create_paid_hold_v1()
RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
SET search_path=pg_catalog,fulfillment,webhook,payments,audit,public,pg_temp AS $f$
DECLARE h fulfillment.holds%ROWTYPE;
BEGIN
 IF TG_OP='UPDATE' AND OLD.status IS NOT DISTINCT FROM NEW.status THEN RETURN NEW; END IF;
 IF NEW.status <> 'PAID' THEN RETURN NEW; END IF;
 INSERT INTO fulfillment.holds(ack_id,invoice_id,merchant_id,store_id,invoice_version,ack_deadline)
 VALUES('fack_'||encode(public.gen_random_bytes(32),'hex'),NEW.id,NEW.merchant_id,NEW.store_id,
   NEW.invoice_version,statement_timestamp()+interval '24 hours')
 ON CONFLICT (invoice_id) DO NOTHING RETURNING * INTO h;
 IF FOUND THEN
  INSERT INTO audit.audit_logs(merchant_id,store_id,action,resource_type,resource_id,new_data,created_at)
  VALUES(h.merchant_id,h.store_id,'fulfillment.hold.created','FULFILLMENT_HOLD',h.id,
    jsonb_build_object('ack_id',h.ack_id,'invoice_id',h.invoice_id,
      'invoice_version',h.invoice_version,'state',h.state,
      'ack_deadline',h.ack_deadline),statement_timestamp());
 END IF;
 RETURN NEW;
END $f$;

CREATE TRIGGER trg_invoice_create_fulfillment_hold
AFTER INSERT OR UPDATE OF status ON payments.invoices FOR EACH ROW
EXECUTE FUNCTION fulfillment.create_paid_hold_v1();

CREATE FUNCTION fulfillment.bind_paid_delivery_v1()
RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
SET search_path=pg_catalog,fulfillment,webhook,payments,pg_temp AS $f$
DECLARE e webhook.events%ROWTYPE; h fulfillment.holds%ROWTYPE;
BEGIN
 SELECT * INTO STRICT e FROM webhook.events WHERE id=NEW.webhook_event_id;
 IF e.event_type<>'payment.paid' THEN RETURN NEW; END IF;
 SELECT * INTO h FROM fulfillment.holds WHERE invoice_id=e.invoice_id FOR UPDATE;
 IF NOT FOUND OR h.store_id<>e.store_id OR h.merchant_id<>e.merchant_id
   OR h.invoice_version<>e.invoice_version THEN
   RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='paid fulfillment hold binding rejected';
 END IF;
 IF h.webhook_delivery_id IS NULL THEN
  UPDATE fulfillment.holds SET webhook_event_id=e.id,webhook_delivery_id=NEW.id,
   event_id=e.event_id,delivery_id=NEW.delivery_id,updated_at=statement_timestamp()
  WHERE id=h.id;
 ELSIF h.webhook_delivery_id<>NEW.id THEN
  RAISE EXCEPTION USING ERRCODE='23505',MESSAGE='paid fulfillment hold already bound';
 END IF;
 RETURN NEW;
END $f$;

CREATE TRIGGER trg_webhook_delivery_bind_fulfillment_hold
AFTER INSERT ON webhook.deliveries FOR EACH ROW EXECUTE FUNCTION fulfillment.bind_paid_delivery_v1();

CREATE FUNCTION fulfillment.sync_invoice_manual_review_v1()
RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
SET search_path=pg_catalog,fulfillment,audit,pg_temp AS $f$
DECLARE h fulfillment.holds%ROWTYPE; n timestamptz:=statement_timestamp();
BEGIN
 IF NEW.status='MANUAL_REVIEW' AND OLD.status='PAID' THEN
  UPDATE fulfillment.holds SET state='MANUAL_REVIEW',manual_review_at=n,
   version=version+1,updated_at=n WHERE invoice_id=NEW.id AND state IN('HOLD_PENDING','ACKNOWLEDGED')
   RETURNING * INTO h;
  IF FOUND THEN
   INSERT INTO audit.audit_logs(merchant_id,store_id,action,resource_type,resource_id,old_data,new_data,reason,created_at)
   VALUES(h.merchant_id,h.store_id,'fulfillment.invoice_manual_review','FULFILLMENT_HOLD',h.id,
    jsonb_build_object('invoice_status',OLD.status),jsonb_build_object('state','MANUAL_REVIEW','invoice_status',NEW.status),
    'paid invoice moved to manual review',n);
  END IF;
 END IF;
 RETURN NEW;
END $f$;
CREATE TRIGGER trg_invoice_sync_fulfillment_manual_review
AFTER UPDATE OF status ON payments.invoices FOR EACH ROW EXECUTE FUNCTION fulfillment.sync_invoice_manual_review_v1();

-- Existing paid invoices must receive a hold during the migration. Source IDs
-- stay NULL until the corresponding paid delivery is materialized.
INSERT INTO fulfillment.holds(ack_id,invoice_id,merchant_id,store_id,invoice_version,ack_deadline,created_at,updated_at)
SELECT 'fack_'||encode(public.gen_random_bytes(32),'hex'),i.id,i.merchant_id,i.store_id,i.invoice_version,
 statement_timestamp()+interval '24 hours',statement_timestamp(),statement_timestamp()
FROM payments.invoices i WHERE i.status='PAID'
ON CONFLICT(invoice_id) DO NOTHING;

UPDATE fulfillment.holds h SET webhook_event_id=s.webhook_event_id,
 webhook_delivery_id=s.webhook_delivery_id,event_id=s.event_id,delivery_id=s.delivery_id,
 updated_at=statement_timestamp()
FROM (
 SELECT DISTINCT ON(e.invoice_id) e.invoice_id,e.id AS webhook_event_id,
  d.id AS webhook_delivery_id,e.event_id,d.delivery_id
 FROM webhook.events e JOIN webhook.deliveries d ON d.webhook_event_id=e.id
 WHERE e.event_type='payment.paid'
 ORDER BY e.invoice_id,d.created_at,d.id
) s WHERE h.invoice_id=s.invoice_id AND h.webhook_delivery_id IS NULL;

CREATE FUNCTION fulfillment.acknowledge_v1(
 p_api_key_id uuid,p_merchant_id uuid,p_store_id uuid,p_expected_api_key_version bigint,
 p_expected_merchant_version bigint,p_expected_store_version bigint,
 p_idempotency_key_hash bytea,p_request_fingerprint bytea,
 p_invoice_no varchar,p_delivery_id varchar,p_event_id varchar,p_invoice_version bigint,
 p_processing_result varchar,p_merchant_order_status varchar,p_client_ip inet)
RETURNS TABLE(disposition text,ack_no varchar,invoice_no varchar,delivery_id varchar,event_id varchar,
 invoice_version bigint,status varchar,processing_result varchar,acknowledged_at timestamptz)
LANGUAGE plpgsql SECURITY DEFINER
SET search_path=pg_catalog,fulfillment,merchant,payments,webhook,audit,public,pg_temp
SET row_security=on AS $f$
DECLARE n timestamptz:=statement_timestamp(); k merchant.api_keys%ROWTYPE;
 m merchant.merchants%ROWTYPE; s merchant.stores%ROWTYPE;
 i payments.invoices%ROWTYPE; h fulfillment.holds%ROWTYPE; other uuid;
BEGIN
 IF session_user<>'w2cpay_api_login' OR NOT pg_has_role(session_user,'w2cpay_api','MEMBER')
   OR p_api_key_id IS NULL OR p_merchant_id IS NULL OR p_store_id IS NULL
   OR p_expected_api_key_version<1 OR p_expected_merchant_version<1 OR p_expected_store_version<1
   OR p_invoice_no IS NULL OR p_delivery_id IS NULL OR p_event_id IS NULL
   OR p_invoice_version<1 OR p_processing_result NOT IN('ACCEPTED','REJECTED','DUPLICATE')
   OR p_merchant_order_status IS NULL OR char_length(p_merchant_order_status) NOT BETWEEN 1 AND 64
   OR p_merchant_order_status !~ '^[A-Za-z0-9][A-Za-z0-9_.:-]*$'
   OR octet_length(p_idempotency_key_hash)<>32 OR octet_length(p_request_fingerprint)<>32
   OR p_client_ip IS NULL OR family(p_client_ip) NOT IN(4,6)
   OR (family(p_client_ip)=4 AND masklen(p_client_ip)<>32)
   OR (family(p_client_ip)=6 AND masklen(p_client_ip)<>128) THEN
   RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid fulfillment acknowledgement';
 END IF;
 SELECT * INTO m FROM merchant.merchants WHERE id=p_merchant_id AND status='ACTIVE'
   AND version=p_expected_merchant_version FOR SHARE;
 IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='merchant context rejected'; END IF;
 SELECT * INTO s FROM merchant.stores WHERE id=p_store_id AND merchant_id=m.id AND status='ACTIVE'
   AND version=p_expected_store_version FOR SHARE;
 IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='store context rejected'; END IF;
 SELECT * INTO k FROM merchant.api_keys WHERE id=p_api_key_id AND merchant_id=m.id AND store_id=s.id
   AND version=p_expected_api_key_version AND status='ACTIVE'
   AND (expires_at IS NULL OR expires_at>n) AND 'fulfillment.ack'=ANY(permissions) FOR SHARE;
 IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='API key context rejected'; END IF;
 SELECT * INTO i FROM payments.invoices WHERE invoice_no=p_invoice_no AND store_id=k.store_id
   AND merchant_id=k.merchant_id;
 IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='invoice context rejected'; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended('W2CPAY_FULFILLMENT_ACK|'||k.store_id||'|'||encode(p_idempotency_key_hash,'hex'),0));
 SELECT id INTO other FROM fulfillment.holds WHERE store_id=k.store_id
   AND idempotency_key_hash=p_idempotency_key_hash AND invoice_id<>i.id;
 IF FOUND THEN RAISE EXCEPTION USING ERRCODE='W2E01',MESSAGE='idempotency conflict'; END IF;
 SELECT * INTO h FROM fulfillment.holds WHERE invoice_id=i.id FOR UPDATE;
 IF NOT FOUND OR h.store_id<>k.store_id OR h.merchant_id<>k.merchant_id
   OR h.delivery_id<>p_delivery_id OR h.event_id<>p_event_id
   OR h.invoice_version<>p_invoice_version THEN
   RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='fulfillment source binding rejected';
 END IF;
 IF h.state IN('ACKNOWLEDGED','MANUAL_REVIEW') AND h.acknowledged_at IS NOT NULL THEN
   IF h.acknowledged_by_api_key_id<>p_api_key_id OR h.idempotency_key_hash<>p_idempotency_key_hash
      OR h.request_fingerprint<>p_request_fingerprint OR h.processing_result<>p_processing_result
      OR h.merchant_order_status<>p_merchant_order_status THEN
     RAISE EXCEPTION USING ERRCODE='W2E01',MESSAGE='acknowledgement conflict';
   END IF;
   RETURN QUERY SELECT 'REPLAYED',h.ack_id,i.invoice_no,h.delivery_id,h.event_id,h.invoice_version,
     h.state,h.processing_result,h.acknowledged_at; RETURN;
 END IF;
 IF h.state<>'HOLD_PENDING' OR h.ack_deadline<=n THEN
   RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='fulfillment hold requires manual review';
 END IF;
 -- The receiver may ACK while its webhook HTTP response is still in flight.
 PERFORM 1 FROM webhook.deliveries d WHERE d.id=h.webhook_delivery_id
   AND d.delivery_id=p_delivery_id AND d.webhook_event_id=h.webhook_event_id
   AND d.status IN('PROCESSING','DELIVERED');
 IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='delivery is not in an acknowledgeable state'; END IF;
 UPDATE fulfillment.holds SET state=CASE WHEN p_processing_result='REJECTED' THEN 'MANUAL_REVIEW' ELSE 'ACKNOWLEDGED' END,
   acknowledged_at=n,manual_review_at=CASE WHEN p_processing_result='REJECTED' THEN n ELSE NULL END,
   acknowledged_by_api_key_id=p_api_key_id,processing_result=p_processing_result,
   merchant_order_status=p_merchant_order_status,idempotency_key_hash=p_idempotency_key_hash,
   request_fingerprint=p_request_fingerprint,version=version+1,updated_at=n WHERE id=h.id RETURNING * INTO h;
 INSERT INTO audit.audit_logs(merchant_id,store_id,action,resource_type,resource_id,old_data,new_data,ip_address,created_at)
 VALUES(h.merchant_id,h.store_id,'fulfillment.acknowledged','FULFILLMENT_HOLD',h.id,
  jsonb_build_object('state','HOLD_PENDING'),jsonb_build_object('state',h.state,'ack_id',h.ack_id,
   'api_key_id',p_api_key_id,'processing_result',h.processing_result,'merchant_order_status',h.merchant_order_status,
   'event_id',h.event_id,'delivery_id',h.delivery_id),p_client_ip,n);
 IF p_processing_result='REJECTED' THEN
   INSERT INTO infra.outbox_events(event_id,aggregate_type,aggregate_id,aggregate_version,event_type,payload,available_at)
   VALUES('evt_'||replace(infra.uuid_v7()::text,'-',''),'INVOICE',h.invoice_id,h.invoice_version,
     'fulfillment.manual_review',jsonb_build_object('ack_id',h.ack_id,'invoice_id',h.invoice_id,
      'event_id',h.event_id,'delivery_id',h.delivery_id,'reason','MERCHANT_REJECTED',
      'processing_result',h.processing_result,'merchant_order_status',h.merchant_order_status),n);
   INSERT INTO audit.audit_logs(merchant_id,store_id,action,resource_type,resource_id,old_data,new_data,
     reason,ip_address,created_at)
   VALUES(h.merchant_id,h.store_id,'fulfillment.rejected','FULFILLMENT_HOLD',h.id,
     jsonb_build_object('state','HOLD_PENDING'),
     jsonb_build_object('state','MANUAL_REVIEW','processing_result','REJECTED'),
     'merchant rejected paid event processing',p_client_ip,n);
 END IF;
 RETURN QUERY SELECT 'CREATED',h.ack_id,i.invoice_no,h.delivery_id,h.event_id,h.invoice_version,
   h.state,h.processing_result,h.acknowledged_at;
END $f$;

CREATE FUNCTION fulfillment.process_hold_timeouts_v1(p_limit integer)
RETURNS TABLE(examined integer,escalated integer,alerted integer,skipped integer)
LANGUAGE plpgsql SECURITY DEFINER
SET search_path=pg_catalog,fulfillment,infra,audit,public,pg_temp AS $f$
DECLARE n timestamptz:=statement_timestamp(); r fulfillment.holds%ROWTYPE;
 ex integer:=0; esc integer:=0; al integer:=0;
BEGIN
 IF session_user<>'w2cpay_worker_login' OR NOT pg_has_role(session_user,'w2cpay_worker','MEMBER')
    OR p_limit NOT BETWEEN 1 AND 1000 THEN
   RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='worker boundary rejected';
 END IF;
 FOR r IN SELECT * FROM fulfillment.holds WHERE state='HOLD_PENDING' AND ack_deadline<=n
   ORDER BY ack_deadline,id FOR UPDATE SKIP LOCKED LIMIT p_limit LOOP
   ex:=ex+1;
   UPDATE fulfillment.holds SET state='MANUAL_REVIEW',manual_review_at=n,version=version+1,updated_at=n WHERE id=r.id;
   esc:=esc+1;
   INSERT INTO infra.outbox_events(event_id,aggregate_type,aggregate_id,aggregate_version,event_type,payload,available_at)
   VALUES('evt_'||replace(infra.uuid_v7()::text,'-',''),'INVOICE',r.invoice_id,r.invoice_version,
     'fulfillment.manual_review',jsonb_build_object('ack_id',r.ack_id,'invoice_id',r.invoice_id,
      'event_id',r.event_id,'delivery_id',r.delivery_id,'reason','ACK_TIMEOUT'),n);
   al:=al+1;
   INSERT INTO audit.audit_logs(merchant_id,store_id,action,resource_type,resource_id,old_data,new_data,reason,created_at)
   VALUES(r.merchant_id,r.store_id,'fulfillment.timeout','FULFILLMENT_HOLD',r.id,
    jsonb_build_object('state','HOLD_PENDING'),jsonb_build_object('state','MANUAL_REVIEW'),
    'merchant acknowledgement deadline elapsed',n);
 END LOOP;
 RETURN QUERY SELECT ex,esc,al,GREATEST(ex-esc,0);
END $f$;

REVOKE ALL ON ALL TABLES IN SCHEMA fulfillment FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA fulfillment FROM PUBLIC;
GRANT USAGE ON SCHEMA fulfillment TO w2cpay_api,w2cpay_worker,w2cpay_readonly,w2cpay_backup;
GRANT EXECUTE ON FUNCTION fulfillment.acknowledge_v1(uuid,uuid,uuid,bigint,bigint,bigint,bytea,bytea,varchar,varchar,varchar,bigint,varchar,varchar,inet) TO w2cpay_api;
GRANT EXECUTE ON FUNCTION fulfillment.process_hold_timeouts_v1(integer) TO w2cpay_worker;
GRANT SELECT ON fulfillment.holds TO w2cpay_readonly,w2cpay_backup;

-- Canonical, closed permission vocabulary. Arrays are sorted to make request
-- fingerprints and administrative snapshots deterministic.
ALTER TABLE merchant.api_keys DROP CONSTRAINT ck_api_keys_permissions;
ALTER TABLE merchant.api_keys ADD CONSTRAINT ck_api_keys_permissions CHECK (
 permissions IN (ARRAY['fulfillment.ack']::text[],ARRAY['payment_intent.create']::text[],
                 ARRAY['fulfillment.ack','payment_intent.create']::text[])
);

-- V20 owns the administrator command. Patch only its closed permission guard;
-- fail the migration if the expected audited definition is not present.
GRANT CREATE ON SCHEMA merchant TO w2cpay_state_owner;
RESET ROLE;
SET ROLE w2cpay_state_owner;
DO $patch_admin_api_key$
DECLARE d text; old text := $old$OR p_permissions IS DISTINCT FROM
              ARRAY['payment_intent.create']::text[]$old$;
 new text := $new$OR p_permissions NOT IN (
              ARRAY['fulfillment.ack']::text[],
              ARRAY['payment_intent.create']::text[],
              ARRAY['fulfillment.ack','payment_intent.create']::text[]
           )$new$;
BEGIN
 SELECT pg_get_functiondef('merchant.execute_admin_api_key_command(varchar,uuid,uuid,bytea,bytea,bytea,bytea,varchar,varchar,uuid,uuid,uuid,uuid,varchar,bytea,bytea,integer,integer,bytea,varchar,text[],cidr[],timestamptz,bigint,text,inet,varchar,varchar)'::regprocedure) INTO d;
 d:=replace(d,E'\r\n',E'\n');
 old:=replace(old,E'\r\n',E'\n');new:=replace(new,E'\r\n',E'\n');
 IF strpos(d,E'\r')<>0 THEN RAISE EXCEPTION 'V34 V20 permission guard contains bare CR';END IF;
 IF strpos(d,old)=0 THEN RAISE EXCEPTION 'V34 expected V20 permission guard not found'; END IF;
 EXECUTE replace(d,old,new);
END $patch_admin_api_key$;

RESET ROLE;
SET ROLE w2cpay_table_owner;
REVOKE CREATE ON SCHEMA merchant FROM w2cpay_state_owner;
RESET ROLE;
COMMIT;
