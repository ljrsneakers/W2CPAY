\set ON_ERROR_STOP on
BEGIN;

DO $producer_contract$
DECLARE definition text;
BEGIN
 SELECT pg_get_functiondef(
   'payments.record_v28_exact_transition_facts_v1(uuid,character varying,uuid,uuid,character varying,character varying)'::regprocedure
 ) INTO definition;
 IF definition NOT LIKE '%''funding_outcome'', v_invoice.funding_outcome%'
    OR definition NOT LIKE '%''invoice_version'', v_invoice.invoice_version%' THEN
   RAISE EXCEPTION 'immutable payment fact omits receiver-required fields';
 END IF;
 IF pg_get_functiondef('webhook.materialize_outbox_events_v1(integer)'::regprocedure)
      NOT LIKE '%''data'', v_row.payload%'
    OR pg_get_functiondef('webhook.materialize_outbox_events_v1(integer)'::regprocedure)
      LIKE '%''delivery_id''%' THEN
   RAISE EXCEPTION 'webhook envelope/delivery separation drift';
 END IF;
END $producer_contract$;

-- Minimal isolated wire fixture. Foreign-key parents irrelevant to the
-- materializer are deliberately bypassed under replica mode; all rows the
-- materializer itself reads are real and constraints remain enforced.
SET session_replication_role=replica;
SET ROLE w2cpay_table_owner;
INSERT INTO merchant.merchants(id,merchant_no,name,status,timezone,
 default_pricing_currency_id,version)
VALUES('35000000-0000-7000-8000-000000000001','m_v35_wire','V35 Wire','ACTIVE','UTC',
 '35000000-0000-7000-8000-000000000099',1);
INSERT INTO merchant.stores(id,merchant_id,store_no,name,domain,status,
 default_pricing_currency_id,version)
VALUES('35000000-0000-7000-8000-000000000002','35000000-0000-7000-8000-000000000001',
 's_v35_wire','V35 Wire Store','v35-wire.example.invalid','ACTIVE',
 '35000000-0000-7000-8000-000000000099',1);
INSERT INTO payments.payment_intents(id,payment_id,merchant_id,store_id,
 external_order_id,pricing_currency_id,pricing_currency_code,pricing_amount,
 request_fingerprint,webhook_endpoint_id)
VALUES('35000000-0000-7000-8000-000000000003','pi_35WIRE000000000000000000000000',
 '35000000-0000-7000-8000-000000000001','35000000-0000-7000-8000-000000000002',
 'ORDER-V35-WIRE','35000000-0000-7000-8000-000000000099','USD',1,
 repeat('a',64),'35000000-0000-7000-8000-000000000005');
INSERT INTO payments.invoices(id,invoice_no,payment_intent_id,attempt_no,
 merchant_id,store_id,wallet_id,chain_asset_id,network,asset,token_contract,
 asset_decimals,base_payment_amount,expected_payment_amount,base_amount_atomic,
 expected_amount_atomic,payment_address,payment_address_canonical,
 exchange_rate_quote_id,exchange_rate,rate_source,quote_valid_until_at_creation,
 status,funding_outcome,invoice_version,checkout_token_hash,
 checkout_token_ciphertext,checkout_token_nonce,checkout_token_key_version,
 created_at,expires_at,matching_until,reuse_after)
VALUES('35000000-0000-7000-8000-000000000004','inv_35WIRE00000000000000000000000',
 '35000000-0000-7000-8000-000000000003',1,
 '35000000-0000-7000-8000-000000000001','35000000-0000-7000-8000-000000000002',
 '35000000-0000-7000-8000-000000000098','35000000-0000-7000-8000-000000000097',
 'TRON','USDT','TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t',6,1,1,1000000,1000000,
 'T111111111111111111111111111111111',decode('411111111111111111111111111111111111111111','hex'),
 '35000000-0000-7000-8000-000000000096',1,'V35_TEST',clock_timestamp()+interval '5 minutes',
 'PAID','EXACT',7,decode(repeat('11',32),'hex'),decode(repeat('22',16),'hex'),
 decode(repeat('33',12),'hex'),1,clock_timestamp(),clock_timestamp()+interval '15 minutes',
 clock_timestamp()+interval '1 day',clock_timestamp()+interval '2 days');
INSERT INTO webhook.endpoints(id,endpoint_no,merchant_id,store_id,url_normalized,
 host,status,is_default,config_version,activated_at,verified_at,
 verification_evidence_digest,verification_remote_ip)
VALUES('35000000-0000-7000-8000-000000000005','whep_01K35000000000000000000000',
 '35000000-0000-7000-8000-000000000001','35000000-0000-7000-8000-000000000002',
 'https://v35-wire.example.invalid/hook','v35-wire.example.invalid','ACTIVE',true,1,
 clock_timestamp()-interval '1 minute',clock_timestamp()-interval '1 minute',
 decode(repeat('66',32),'hex'),'203.0.113.35');
INSERT INTO webhook.secret_versions(endpoint_id,secret_version,envelope_version,
 secret_ciphertext,secret_nonce,secret_key_version,status,valid_from,issuance_id)
VALUES('35000000-0000-7000-8000-000000000005',1,1,decode(repeat('44',48),'hex'),
 decode(repeat('55',12),'hex'),1,'CURRENT',clock_timestamp()-interval '1 minute',
 '35000000-0000-7000-8000-000000000006');
INSERT INTO infra.outbox_events(event_id,aggregate_type,aggregate_id,
 aggregate_version,event_type,payload,available_at)
VALUES('evt_35000000000000000000000000000000','INVOICE','35000000-0000-7000-8000-000000000004',
 7,'payment.paid',jsonb_build_object(
   'invoice_no','inv_35WIRE00000000000000000000000','invoice_version',7,
   'status','PAID','funding_outcome','EXACT'),clock_timestamp());
INSERT INTO fulfillment.holds(ack_id,invoice_id,merchant_id,store_id,
 invoice_version,ack_deadline)
VALUES('fack_'||repeat('77',32),'35000000-0000-7000-8000-000000000004',
 '35000000-0000-7000-8000-000000000001','35000000-0000-7000-8000-000000000002',
 7,clock_timestamp()+interval '24 hours');
RESET ROLE;
SET session_replication_role=origin;

SET ROLE w2cpay_worker;
SELECT * FROM webhook.materialize_outbox_events_v1(500);
RESET ROLE;

DO $wire_contract$
DECLARE body jsonb;
BEGIN
 SELECT payload_json INTO STRICT body FROM webhook.events
 WHERE event_id='evt_35000000000000000000000000000000';
 IF (SELECT array_agg(key ORDER BY key) FROM jsonb_object_keys(body) key)
      <> ARRAY['created_at','data','id','type']::text[]
    OR body->>'id'<>'evt_35000000000000000000000000000000'
    OR body->>'type'<>'payment.paid'
    OR body#>>'{data,status}'<>'PAID'
    OR body#>>'{data,funding_outcome}'<>'EXACT'
    OR (body#>>'{data,invoice_version}')::bigint<>7
    OR body ? 'delivery_id' OR body->'data' ? 'delivery_id' THEN
   RAISE EXCEPTION 'materialized payment.paid wire body drift: %',body;
 END IF;
 IF NOT EXISTS(
   SELECT 1 FROM webhook.deliveries d JOIN webhook.events e ON e.id=d.webhook_event_id
   WHERE e.event_id='evt_35000000000000000000000000000000'
     AND d.delivery_id~'^whd_[0-9a-f]{32}$') THEN
   RAISE EXCEPTION 'delivery identity is not isolated in Delivery/Header state';
 END IF;
END $wire_contract$;

ROLLBACK;
\echo 'SQL042 paid webhook wire contract: PASS'
