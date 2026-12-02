\set ON_ERROR_STOP on
BEGIN;
\ir ../../docs/examples/webhook-receiver/postgres/001_receiver_schema.sql

-- Keep the scenario table compact while exercising the production 11-argument
-- function. Test order IDs are deterministically unique per invoice.
CREATE FUNCTION receiver_example.ingest_webhook_v1(
    p_delivery_id varchar,
    p_event_id varchar,
    p_invoice_no varchar,
    p_invoice_version bigint,
    p_event_type varchar,
    p_payment_status varchar,
    p_funding_outcome varchar,
    p_payload_sha256 bytea,
    p_payload_octets integer,
    p_verified_at timestamptz
) RETURNS TABLE(processing_result varchar, reason varchar, fulfillment_state varchar)
LANGUAGE sql AS $wrapper$
  SELECT * FROM receiver_example.ingest_webhook_v1(
    p_delivery_id,p_event_id,p_invoice_no,p_invoice_version,p_event_type,
    p_payment_status,p_funding_outcome,p_payload_sha256,p_payload_octets,
    p_verified_at,'ORDER-'||p_invoice_no);
$wrapper$;

DO $contract$
DECLARE
  def text:=pg_get_functiondef(
    'receiver_example.ingest_webhook_v1(character varying,character varying,character varying,bigint,character varying,character varying,character varying,bytea,integer,timestamp with time zone,character varying)'::regprocedure);
  required text;
BEGIN
  FOREACH required IN ARRAY ARRAY[
    'pg_advisory_xact_lock(hashtextextended(p_invoice_no, 928517))',
    'p_event_type=''payment.paid''',
    'state=''BLOCKED''',
    'p_invoice_version NOT BETWEEN 1 AND 9007199254740991',
    'p_payload_octets NOT BETWEEN 2 AND 131072',
    'p_event_type !~ ''^payment\.[a-z_]{1,56}$''',
    'p_delivery_id !~ ''^whd_[0-9a-f]{32}$''',
    'p_event_id !~ ''^evt_[0-9a-f]{32}$''',
    'p_invoice_no !~ ''^inv_[0-9A-HJKMNP-TV-Z]{26}$''',
    'p_order_id ~ ''[[:cntrl:]]''',
    'p_payment_status<>''PAID'' OR p_funding_outcome<>''EXACT''',
    'result:=''REJECTED''; result_reason:=''STALE_VERSION''',
    'p_invoice_version>=projection.invoice_version',
    'source_order_id',
    'fulfillment_commands.claim_attempt_no=0',
    'INSERT INTO receiver_example.ack_outbox'
  ] LOOP
    IF strpos(def,required)=0 THEN
      RAISE EXCEPTION 'receiver contract drift, missing fragment: %',required;
    END IF;
  END LOOP;
  IF NOT EXISTS (SELECT 1 FROM pg_constraint
      WHERE conrelid='receiver_example.webhook_inbox'::regclass AND contype='p')
     OR NOT EXISTS (SELECT 1 FROM pg_constraint
      WHERE conrelid='receiver_example.event_ledger'::regclass AND contype='p')
     OR NOT EXISTS (SELECT 1 FROM pg_constraint
      WHERE conrelid='receiver_example.fulfillment_commands'::regclass AND contype='p') THEN
    RAISE EXCEPTION 'receiver uniqueness boundary drift';
  END IF;
  def:=pg_get_functiondef(
    'receiver_example.complete_fulfillment_v1(character varying,character varying,character varying,bigint,integer)'::regprocedure);
  IF strpos(def,'c.state=''CLAIMED''')=0
     OR strpos(def,'c.claim_attempt_no=p_claim_attempt_no')=0
     OR strpos(def,'c.source_order_id=p_order_id')=0
     OR strpos(def,'c.source_event_id=p_event_id')=0
     OR strpos(def,'c.source_invoice_version=p_invoice_version')=0 THEN
    RAISE EXCEPTION 'strict completion compare-and-set contract drift';
  END IF;
  def:=pg_get_functiondef(
    'receiver_example.fail_fulfillment_v1(character varying,character varying,character varying,bigint,integer,character varying)'::regprocedure);
  IF strpos(def,'c.state=''CLAIMED''')=0
     OR strpos(def,'c.claim_attempt_no=p_claim_attempt_no')=0
     OR strpos(def,'c.source_order_id=p_order_id')=0
     OR strpos(def,'c.source_event_id=p_event_id')=0
     OR strpos(def,'c.source_invoice_version=p_invoice_version')=0
     OR strpos(def,'failure_reason=p_failure_reason')=0 THEN
    RAISE EXCEPTION 'strict failure compare-and-set contract drift';
  END IF;
END $contract$;

DO $test$
DECLARE r record; n integer; h bytea:=decode(repeat('ab',32),'hex');
BEGIN
  SELECT * INTO r FROM receiver_example.ingest_webhook_v1(
    'whd_00000000000000000000000000000001','evt_00000000000000000000000000000001',
    'inv_01ARZ3NDEKTSV4RRFFQ69G5FAV',1,'payment.paid','PAID','EXACT',h,200,statement_timestamp());
  IF r.processing_result<>'ACCEPTED' OR r.fulfillment_state<>'READY' THEN
    RAISE EXCEPTION 'paid event did not create READY exactly once: %',row_to_json(r);
  END IF;

  SELECT * INTO r FROM receiver_example.ingest_webhook_v1(
    'whd_00000000000000000000000000000001','evt_00000000000000000000000000000001',
    'inv_01ARZ3NDEKTSV4RRFFQ69G5FAV',1,'payment.paid','PAID','EXACT',h,200,statement_timestamp());
  IF r.processing_result<>'DUPLICATE' THEN RAISE EXCEPTION 'delivery replay accepted'; END IF;
  SELECT count(*) INTO n FROM receiver_example.fulfillment_commands
    WHERE invoice_no='inv_01ARZ3NDEKTSV4RRFFQ69G5FAV';
  IF n<>1 THEN RAISE EXCEPTION 'duplicate fulfillment command count %',n; END IF;

  SELECT * INTO r FROM receiver_example.ingest_webhook_v1(
    'whd_00000000000000000000000000000002','evt_00000000000000000000000000000001',
    'inv_01ARZ3NDEKTSV4RRFFQ69G5FAV',1,'payment.paid','PAID','EXACT',h,200,statement_timestamp());
  IF r.processing_result<>'DUPLICATE' THEN RAISE EXCEPTION 'event replay accepted'; END IF;

  SELECT * INTO r FROM receiver_example.ingest_webhook_v1(
    'whd_00000000000000000000000000000003','evt_00000000000000000000000000000003',
    'inv_01ARZ3NDEKTSV4RRFFQ69G5FAV',2,'payment.manual_review','MANUAL_REVIEW','EXACT',h,200,statement_timestamp());
  IF r.processing_result<>'ACCEPTED' OR r.fulfillment_state<>'BLOCKED' THEN
    RAISE EXCEPTION 'manual review did not block READY command: %',row_to_json(r);
  END IF;
  SELECT count(*) INTO n FROM receiver_example.claim_fulfillment_v1('inv_01ARZ3NDEKTSV4RRFFQ69G5FAV');
  IF n<>0 THEN RAISE EXCEPTION 'manual-review invoice remained claimable'; END IF;

  SELECT * INTO r FROM receiver_example.ingest_webhook_v1(
    'whd_00000000000000000000000000000004','evt_00000000000000000000000000000004',
    'inv_01ARZ3NDEKTSV4RRFFQ69G5FAW',1,'payment.overpaid','OVERPAID','OVERPAID',h,200,statement_timestamp());
  IF r.fulfillment_state<>'NONE' THEN RAISE EXCEPTION 'overpaid created fulfillment eligibility'; END IF;

  SELECT * INTO r FROM receiver_example.ingest_webhook_v1(
    'whd_00000000000000000000000000000005','evt_00000000000000000000000000000005',
    'inv_01ARZ3NDEKTSV4RRFFQ69G5FAX',2,'payment.manual_review','MANUAL_REVIEW','EXACT',h,200,statement_timestamp());
  SELECT * INTO r FROM receiver_example.ingest_webhook_v1(
    'whd_00000000000000000000000000000006','evt_00000000000000000000000000000006',
    'inv_01ARZ3NDEKTSV4RRFFQ69G5FAX',1,'payment.paid','PAID','EXACT',h,200,statement_timestamp());
  IF r.processing_result<>'REJECTED' OR r.reason<>'STALE_VERSION'
     OR r.fulfillment_state<>'NONE' THEN
    RAISE EXCEPTION 'stale paid event became eligible: %',row_to_json(r);
  END IF;

  SELECT * INTO r FROM receiver_example.ingest_webhook_v1(
    'whd_00000000000000000000000000000008','evt_00000000000000000000000000000008',
    'inv_01ARZ3NDEKTSV4RRFFQ69G5FAY',1,'payment.paid','PENDING','EXACT',h,200,statement_timestamp());
  IF r.processing_result<>'REJECTED' OR r.reason<>'INVALID_PAID_FACTS'
     OR r.fulfillment_state<>'NONE' THEN
    RAISE EXCEPTION 'forged paid facts became eligible: %',row_to_json(r);
  END IF;

  SELECT * INTO r FROM receiver_example.ingest_webhook_v1(
    'whd_00000000000000000000000000000009','evt_00000000000000000000000000000009',
    'inv_01ARZ3NDEKTSV4RRFFQ69G5FAZ',9007199254740991,'payment.overpaid',
    'OVERPAID','OVERPAID',h,131072,statement_timestamp());
  IF r.processing_result<>'ACCEPTED' OR r.fulfillment_state<>'NONE' THEN
    RAISE EXCEPTION 'safe-integer/body upper boundary rejected: %',row_to_json(r);
  END IF;

  BEGIN
    PERFORM receiver_example.ingest_webhook_v1(
      'whd_0000000000000000000000000000000a','evt_0000000000000000000000000000000a',
      'inv_01ARZ3NDEKTSV4RRFFQ69G5FB0',9007199254740992,'payment.overpaid',
      'OVERPAID','OVERPAID',h,200,statement_timestamp());
    RAISE EXCEPTION 'unsafe invoice version was accepted';
  EXCEPTION WHEN invalid_parameter_value THEN NULL;
  END;

  BEGIN
    PERFORM receiver_example.ingest_webhook_v1(
      'whd_0000000000000000000000000000000b','evt_0000000000000000000000000000000b',
      'inv_01ARZ3NDEKTSV4RRFFQ69G5FB1',1,'payment.overpaid',
      'OVERPAID','OVERPAID',h,131073,statement_timestamp());
    RAISE EXCEPTION 'oversized payload was accepted';
  EXCEPTION WHEN invalid_parameter_value THEN NULL;
  END;

  SELECT * INTO r FROM receiver_example.ingest_webhook_v1(
    'whd_0000000000000000000000000000000f','evt_0000000000000000000000000000000f',
    'inv_01ARZ3NDEKTSV4RRFFQ69G5FB2',1,'payment.overpaid',
    'OVERPAID','OVERPAID',h,2,statement_timestamp());
  IF r.processing_result<>'ACCEPTED' OR r.fulfillment_state<>'NONE' THEN
    RAISE EXCEPTION 'minimum body boundary rejected: %',row_to_json(r);
  END IF;

  BEGIN
    PERFORM receiver_example.ingest_webhook_v1(
      'whd_00000000000000000000000000000010','evt_00000000000000000000000000000010',
      'inv_01ARZ3NDEKTSV4RRFFQ69G5FB3',1,'payment.overpaid',
      'OVERPAID','OVERPAID',h,1,statement_timestamp());
    RAISE EXCEPTION 'undersized payload was accepted';
  EXCEPTION WHEN invalid_parameter_value THEN NULL;
  END;

  BEGIN
    PERFORM receiver_example.ingest_webhook_v1(
      'dlv_00000000000000000000000000000011','evt_00000000000000000000000000000011',
      'inv_01ARZ3NDEKTSV4RRFFQ69G5FB4',1,'payment.overpaid',
      'OVERPAID','OVERPAID',h,200,statement_timestamp());
    RAISE EXCEPTION 'legacy synthetic delivery ID was accepted';
  EXCEPTION WHEN invalid_parameter_value THEN NULL;
  END;

  BEGIN
    PERFORM receiver_example.ingest_webhook_v1(
      'whd_00000000000000000000000000000012',NULL,
      'inv_01ARZ3NDEKTSV4RRFFQ69G5FB5',1,'payment.overpaid',
      'OVERPAID','OVERPAID',h,200,statement_timestamp());
    RAISE EXCEPTION 'NULL event ID was accepted';
  EXCEPTION WHEN invalid_parameter_value THEN NULL;
  END;

  BEGIN
    PERFORM receiver_example.ingest_webhook_v1(
      'whd_00000000000000000000000000000013','evt_00000000000000000000000000000013',
      'inv_01ARZ3NDEKTSV4RRFFQ69G5FB6',1,'payment.'||repeat('a',57),
      'OVERPAID','OVERPAID',h,200,statement_timestamp());
    RAISE EXCEPTION 'oversized event type was accepted';
  EXCEPTION WHEN invalid_parameter_value THEN NULL;
  END;

  IF (SELECT count(*) FROM receiver_example.ack_outbox)<>4
     OR EXISTS (SELECT 1 FROM receiver_example.ack_outbox a
                JOIN receiver_example.webhook_inbox i USING(delivery_id)
                WHERE i.event_type<>'payment.paid')
     OR EXISTS (SELECT 1 FROM receiver_example.ack_outbox
                WHERE merchant_order_status NOT IN ('PROCESSING','COMPLETED','FAILED','ON_HOLD')
                   OR merchant_order_status<>'ON_HOLD') THEN
    RAISE EXCEPTION 'paid-only ACK outbox contract drift';
  END IF;

  -- A later authoritative paid generation may re-arm a command that was
  -- blocked before it was claimed; a CLAIMED command is never reopened.
  SELECT * INTO r FROM receiver_example.ingest_webhook_v1(
    'whd_0000000000000000000000000000000d','evt_0000000000000000000000000000000d',
    'inv_01ARZ3NDEKTSV4RRFFQ69G5FAV',3,'payment.paid','PAID','EXACT',h,200,statement_timestamp());
  IF r.processing_result<>'ACCEPTED' OR r.fulfillment_state<>'READY' THEN
    RAISE EXCEPTION 'higher paid generation did not re-arm blocked command: %',row_to_json(r);
  END IF;
  SELECT count(*) INTO n FROM receiver_example.fulfillment_commands
    WHERE invoice_no='inv_01ARZ3NDEKTSV4RRFFQ69G5FAV'
      AND source_event_id='evt_0000000000000000000000000000000d'
      AND source_invoice_version=3 AND state='READY';
  IF n<>1 THEN RAISE EXCEPTION 'blocked command re-arm identity drift'; END IF;

  SELECT * INTO r FROM receiver_example.ingest_webhook_v1(
    'whd_00000000000000000000000000000014','evt_00000000000000000000000000000014',
    'inv_01ARZ3NDEKTSV4RRFFQ69G5FB7',1,'payment.paid','PAID','EXACT',h,200,statement_timestamp());
  SELECT * INTO r FROM receiver_example.claim_fulfillment_v1(
    'inv_01ARZ3NDEKTSV4RRFFQ69G5FB7');
  IF NOT FOUND OR r.claim_attempt_no<>1 THEN
    RAISE EXCEPTION 'claim fixture did not return exact first claim identity';
  END IF;
  SELECT * INTO r FROM receiver_example.ingest_webhook_v1(
    'whd_00000000000000000000000000000015','evt_00000000000000000000000000000015',
    'inv_01ARZ3NDEKTSV4RRFFQ69G5FB7',2,'payment.manual_review','MANUAL_REVIEW','EXACT',h,200,statement_timestamp());
  IF r.fulfillment_state<>'CLAIMED' THEN RAISE EXCEPTION 'risk event rewrote claimed fact'; END IF;
  SELECT * INTO r FROM receiver_example.ingest_webhook_v1(
    'whd_00000000000000000000000000000016','evt_00000000000000000000000000000016',
    'inv_01ARZ3NDEKTSV4RRFFQ69G5FB7',3,'payment.paid','PAID','EXACT',h,200,statement_timestamp());
  IF r.fulfillment_state<>'CLAIMED' OR EXISTS (
      SELECT 1 FROM receiver_example.fulfillment_commands
      WHERE invoice_no='inv_01ARZ3NDEKTSV4RRFFQ69G5FB7'
        AND (source_event_id<>'evt_00000000000000000000000000000014'
             OR source_invoice_version<>1 OR claim_attempt_no<>1)) THEN
    RAISE EXCEPTION 'claimed command was illegally reopened';
  END IF;

  -- Completion is possible only with the exact five-part source binding and
  -- the claim attempt returned by claim_fulfillment_v1.
  SELECT * INTO r FROM receiver_example.ingest_webhook_v1(
    'whd_00000000000000000000000000000020','evt_00000000000000000000000000000020',
    'inv_01ARZ3NDEKTSV4RRFFQ69G5FBC',1,'payment.paid','PAID','EXACT',h,200,statement_timestamp());
  SELECT * INTO r FROM receiver_example.claim_fulfillment_v1(
    'inv_01ARZ3NDEKTSV4RRFFQ69G5FBC');
  IF NOT FOUND OR r.claim_attempt_no<>1 THEN RAISE EXCEPTION 'completion fixture claim failed'; END IF;

  SELECT count(*) INTO n FROM receiver_example.complete_fulfillment_v1(
    'inv_01ARZ3NDEKTSV4RRFFQ69G5FBC','WRONG-ORDER',
    'evt_00000000000000000000000000000020',1,1);
  IF n<>0 THEN RAISE EXCEPTION 'wrong order completed fulfillment'; END IF;
  SELECT count(*) INTO n FROM receiver_example.complete_fulfillment_v1(
    'inv_01ARZ3NDEKTSV4RRFFQ69G5FBC','ORDER-inv_01ARZ3NDEKTSV4RRFFQ69G5FBC',
    'evt_00000000000000000000000000000021',1,1);
  IF n<>0 THEN RAISE EXCEPTION 'wrong event completed fulfillment'; END IF;
  SELECT count(*) INTO n FROM receiver_example.complete_fulfillment_v1(
    'inv_01ARZ3NDEKTSV4RRFFQ69G5FBC','ORDER-inv_01ARZ3NDEKTSV4RRFFQ69G5FBC',
    'evt_00000000000000000000000000000020',2,1);
  IF n<>0 THEN RAISE EXCEPTION 'wrong version completed fulfillment'; END IF;
  SELECT count(*) INTO n FROM receiver_example.complete_fulfillment_v1(
    'inv_01ARZ3NDEKTSV4RRFFQ69G5FBC','ORDER-inv_01ARZ3NDEKTSV4RRFFQ69G5FBC',
    'evt_00000000000000000000000000000020',1,2);
  IF n<>0 THEN RAISE EXCEPTION 'stale claim attempt completed fulfillment'; END IF;
  IF (SELECT state FROM receiver_example.fulfillment_commands
      WHERE invoice_no='inv_01ARZ3NDEKTSV4RRFFQ69G5FBC')<>'CLAIMED' THEN
    RAISE EXCEPTION 'wrong completion identity mutated claimed command';
  END IF;
  SELECT count(*) INTO n FROM receiver_example.complete_fulfillment_v1(
    'inv_01ARZ3NDEKTSV4RRFFQ69G5FBC','ORDER-inv_01ARZ3NDEKTSV4RRFFQ69G5FBC',
    'evt_00000000000000000000000000000020',1,1);
  IF n<>1 THEN RAISE EXCEPTION 'exact claim identity did not complete'; END IF;
  SELECT count(*) INTO n FROM receiver_example.complete_fulfillment_v1(
    'inv_01ARZ3NDEKTSV4RRFFQ69G5FBC','ORDER-inv_01ARZ3NDEKTSV4RRFFQ69G5FBC',
    'evt_00000000000000000000000000000020',1,1);
  IF n<>0 THEN RAISE EXCEPTION 'completion replay mutated terminal command'; END IF;
  SELECT * INTO r FROM receiver_example.ingest_webhook_v1(
    'whd_00000000000000000000000000000021','evt_00000000000000000000000000000021',
    'inv_01ARZ3NDEKTSV4RRFFQ69G5FBC',2,'payment.paid','PAID','EXACT',h,200,statement_timestamp());
  IF r.fulfillment_state<>'COMPLETED' OR EXISTS (
      SELECT 1 FROM receiver_example.fulfillment_commands
      WHERE invoice_no='inv_01ARZ3NDEKTSV4RRFFQ69G5FBC'
        AND (source_event_id<>'evt_00000000000000000000000000000020'
             OR source_invoice_version<>1 OR claim_attempt_no<>1)) THEN
    RAISE EXCEPTION 'completed/ever-claimed command was illegally reopened';
  END IF;

  -- Failure has the same exact claim binding and is terminal.
  SELECT * INTO r FROM receiver_example.ingest_webhook_v1(
    'whd_00000000000000000000000000000022','evt_00000000000000000000000000000022',
    'inv_01ARZ3NDEKTSV4RRFFQ69G5FBD',1,'payment.paid','PAID','EXACT',h,200,statement_timestamp());
  SELECT * INTO r FROM receiver_example.claim_fulfillment_v1(
    'inv_01ARZ3NDEKTSV4RRFFQ69G5FBD');
  IF NOT FOUND OR r.claim_attempt_no<>1 THEN RAISE EXCEPTION 'failure fixture claim failed'; END IF;
  SELECT count(*) INTO n FROM receiver_example.fail_fulfillment_v1(
    'inv_01ARZ3NDEKTSV4RRFFQ69G5FBD','ORDER-inv_01ARZ3NDEKTSV4RRFFQ69G5FBD',
    'evt_00000000000000000000000000000022',1,2,'wrong attempt');
  IF n<>0 OR (SELECT state FROM receiver_example.fulfillment_commands
      WHERE invoice_no='inv_01ARZ3NDEKTSV4RRFFQ69G5FBD')<>'CLAIMED' THEN
    RAISE EXCEPTION 'stale failure attempt mutated command';
  END IF;
  SELECT count(*) INTO n FROM receiver_example.fail_fulfillment_v1(
    'inv_01ARZ3NDEKTSV4RRFFQ69G5FBD','ORDER-inv_01ARZ3NDEKTSV4RRFFQ69G5FBD',
    'evt_00000000000000000000000000000022',1,1,'merchant fulfillment failed');
  IF n<>1 THEN RAISE EXCEPTION 'exact claim identity did not fail command'; END IF;
  SELECT * INTO r FROM receiver_example.ingest_webhook_v1(
    'whd_00000000000000000000000000000023','evt_00000000000000000000000000000023',
    'inv_01ARZ3NDEKTSV4RRFFQ69G5FBD',2,'payment.paid','PAID','EXACT',h,200,statement_timestamp());
  IF r.fulfillment_state<>'FAILED' OR EXISTS (
      SELECT 1 FROM receiver_example.fulfillment_commands
      WHERE invoice_no='inv_01ARZ3NDEKTSV4RRFFQ69G5FBD'
        AND (source_event_id<>'evt_00000000000000000000000000000022'
             OR source_invoice_version<>1 OR claim_attempt_no<>1
             OR failure_reason<>'merchant fulfillment failed')) THEN
    RAISE EXCEPTION 'failed/ever-claimed command was illegally reopened';
  END IF;
END $test$;

DO $conflicts$
DECLARE r record; h bytea:=decode(repeat('ab',32),'hex'); h2 bytea:=decode(repeat('cd',32),'hex');
BEGIN
  BEGIN
    PERFORM receiver_example.ingest_webhook_v1(
      'whd_00000000000000000000000000000001','evt_0000000000000000000000000000000c',
      'inv_01ARZ3NDEKTSV4RRFFQ69G5FAV',1,'payment.paid','PAID','EXACT',h,200,statement_timestamp());
    RAISE EXCEPTION 'changed delivery replay was accepted';
  EXCEPTION WHEN unique_violation THEN NULL;
  END;
  BEGIN
    PERFORM receiver_example.ingest_webhook_v1(
      'whd_0000000000000000000000000000000e','evt_00000000000000000000000000000001',
      'inv_01ARZ3NDEKTSV4RRFFQ69G5FAV',1,'payment.paid','PAID','EXACT',h2,200,statement_timestamp());
    RAISE EXCEPTION 'changed event replay was accepted';
  EXCEPTION WHEN unique_violation THEN NULL;
  END;
  SELECT * INTO r FROM receiver_example.ingest_webhook_v1(
    'whd_00000000000000000000000000000007','evt_00000000000000000000000000000007',
    'inv_01ARZ3NDEKTSV4RRFFQ69G5FAW',1,'payment.paid','PAID','EXACT',h,200,statement_timestamp());
  IF r.processing_result<>'REJECTED' OR r.reason<>'VERSION_CONFLICT' THEN
    RAISE EXCEPTION 'same-version conflicting event was accepted: %',row_to_json(r);
  END IF;
END $conflicts$;

DO $binding_and_containment$
DECLARE
  r record;
  n integer;
  h bytea:=decode(repeat('ab',32),'hex');
  original_order varchar:='ORDER-inv_01ARZ3NDEKTSV4RRFFQ69G5FB8';
BEGIN
  -- An authenticated payload cannot retarget an existing invoice to another
  -- merchant order, and one merchant order cannot bind a second invoice.
  SELECT * INTO r FROM receiver_example.ingest_webhook_v1(
    'whd_00000000000000000000000000000017','evt_00000000000000000000000000000017',
    'inv_01ARZ3NDEKTSV4RRFFQ69G5FB8',1,'payment.overpaid',
    'OVERPAID','OVERPAID',h,200,statement_timestamp());
  BEGIN
    PERFORM receiver_example.ingest_webhook_v1(
      'whd_00000000000000000000000000000018','evt_00000000000000000000000000000018',
      'inv_01ARZ3NDEKTSV4RRFFQ69G5FB8',2,'payment.overpaid',
      'OVERPAID','OVERPAID',h,200,statement_timestamp(),'ORDER-RETARGETED');
    RAISE EXCEPTION 'invoice/order retarget was accepted';
  EXCEPTION WHEN unique_violation THEN NULL;
  END;
  BEGIN
    PERFORM receiver_example.ingest_webhook_v1(
      'whd_00000000000000000000000000000019','evt_00000000000000000000000000000019',
      'inv_01ARZ3NDEKTSV4RRFFQ69G5FB9',1,'payment.overpaid',
      'OVERPAID','OVERPAID',h,200,statement_timestamp(),original_order);
    RAISE EXCEPTION 'merchant order was rebound to a second invoice';
  EXCEPTION WHEN unique_violation THEN NULL;
  END;
  IF (SELECT order_id FROM receiver_example.invoice_projection
      WHERE invoice_no='inv_01ARZ3NDEKTSV4RRFFQ69G5FB8')<>original_order THEN
    RAISE EXCEPTION 'immutable invoice/order projection changed';
  END IF;

  -- A higher contradictory PAID generation is durable risk evidence and must
  -- block a READY command without changing the authoritative projection.
  SELECT * INTO r FROM receiver_example.ingest_webhook_v1(
    'whd_0000000000000000000000000000001a','evt_0000000000000000000000000000001a',
    'inv_01ARZ3NDEKTSV4RRFFQ69G5FBA',1,'payment.paid',
    'PAID','EXACT',h,200,statement_timestamp());
  SELECT * INTO r FROM receiver_example.ingest_webhook_v1(
    'whd_0000000000000000000000000000001b','evt_0000000000000000000000000000001b',
    'inv_01ARZ3NDEKTSV4RRFFQ69G5FBA',2,'payment.paid',
    'PENDING','EXACT',h,200,statement_timestamp());
  IF r.processing_result<>'REJECTED' OR r.reason<>'INVALID_PAID_FACTS'
     OR r.fulfillment_state<>'BLOCKED' THEN
    RAISE EXCEPTION 'higher contradictory paid did not contain READY: %',row_to_json(r);
  END IF;
  IF EXISTS (SELECT 1 FROM receiver_example.invoice_projection
      WHERE invoice_no='inv_01ARZ3NDEKTSV4RRFFQ69G5FBA'
        AND (invoice_version<>1 OR payment_status<>'PAID' OR funding_outcome<>'EXACT')) THEN
    RAISE EXCEPTION 'rejected paid mutated authoritative projection';
  END IF;

  -- A lower stale contradiction is recorded but cannot mutate a newer READY
  -- command. A same-version fork, however, closes that command immediately.
  SELECT * INTO r FROM receiver_example.ingest_webhook_v1(
    'whd_0000000000000000000000000000001c','evt_0000000000000000000000000000001c',
    'inv_01ARZ3NDEKTSV4RRFFQ69G5FBB',2,'payment.paid',
    'PAID','EXACT',h,200,statement_timestamp());
  SELECT * INTO r FROM receiver_example.ingest_webhook_v1(
    'whd_0000000000000000000000000000001d','evt_0000000000000000000000000000001d',
    'inv_01ARZ3NDEKTSV4RRFFQ69G5FBB',1,'payment.paid',
    'PENDING','EXACT',h,200,statement_timestamp());
  IF r.fulfillment_state<>'READY' THEN
    RAISE EXCEPTION 'lower stale contradiction blocked current READY';
  END IF;
  SELECT * INTO r FROM receiver_example.ingest_webhook_v1(
    'whd_0000000000000000000000000000001e','evt_0000000000000000000000000000001e',
    'inv_01ARZ3NDEKTSV4RRFFQ69G5FBB',2,'payment.paid',
    'PAID','EXACT',h,200,statement_timestamp());
  IF r.reason<>'VERSION_CONFLICT' OR r.fulfillment_state<>'BLOCKED' THEN
    RAISE EXCEPTION 'same-version paid fork did not contain READY: %',row_to_json(r);
  END IF;

  SELECT count(*) INTO n FROM receiver_example.fulfillment_commands c
    JOIN receiver_example.invoice_projection p USING(invoice_no)
    WHERE c.source_order_id<>p.order_id;
  IF n<>0 THEN RAISE EXCEPTION 'worker order binding drift'; END IF;
END $binding_and_containment$;

ROLLBACK;
\echo 'SQL041 merchant webhook receiver reference: PASS'
