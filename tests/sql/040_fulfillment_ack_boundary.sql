\set ON_ERROR_STOP on
BEGIN;

DO $contract$
DECLARE ack_fn regprocedure := 'fulfillment.acknowledge_v1(uuid,uuid,uuid,bigint,bigint,bigint,bytea,bytea,character varying,character varying,character varying,bigint,character varying,character varying,inet)'::regprocedure;
 timeout_fn regprocedure := 'fulfillment.process_hold_timeouts_v1(integer)'::regprocedure;
 ack_def text; timeout_def text; trigger_def text;
BEGIN
 IF NOT has_function_privilege('w2cpay_api',ack_fn,'EXECUTE')
    OR has_function_privilege('public',ack_fn,'EXECUTE')
    OR has_function_privilege('w2cpay_worker',ack_fn,'EXECUTE') THEN
  RAISE EXCEPTION 'fulfillment ACK execute boundary drift';
 END IF;
 IF NOT has_function_privilege('w2cpay_worker',timeout_fn,'EXECUTE')
    OR has_function_privilege('public',timeout_fn,'EXECUTE')
    OR has_function_privilege('w2cpay_api',timeout_fn,'EXECUTE') THEN
  RAISE EXCEPTION 'fulfillment timeout execute boundary drift';
 END IF;
 IF has_table_privilege('w2cpay_api','fulfillment.holds','SELECT')
    OR has_table_privilege('w2cpay_api','fulfillment.holds','INSERT')
    OR has_table_privilege('w2cpay_worker','fulfillment.holds','SELECT')
    OR has_table_privilege('w2cpay_worker','fulfillment.holds','UPDATE') THEN
  RAISE EXCEPTION 'runtime has forbidden fulfillment table capability';
 END IF;
 IF NOT (SELECT prosecdef FROM pg_proc WHERE oid=ack_fn)
    OR NOT (SELECT prosecdef FROM pg_proc WHERE oid=timeout_fn) THEN
  RAISE EXCEPTION 'fulfillment functions are not SECURITY DEFINER';
 END IF;
 SELECT pg_get_functiondef(ack_fn),pg_get_functiondef(timeout_fn) INTO ack_def,timeout_def;
 IF ack_def NOT LIKE '%session_user<>''w2cpay_api_login''%'
    OR ack_def NOT LIKE '%''fulfillment.ack''=ANY(permissions)%'
    OR ack_def NOT LIKE '%version=p_expected_api_key_version%'
    OR ack_def NOT LIKE '%version=p_expected_merchant_version%'
    OR ack_def NOT LIKE '%version=p_expected_store_version%'
    OR ack_def NOT LIKE '%p_client_ip%'
    OR ack_def NOT LIKE '%h.delivery_id<>p_delivery_id%'
    OR ack_def NOT LIKE '%h.event_id<>p_event_id%'
    OR ack_def NOT LIKE '%h.invoice_version<>p_invoice_version%'
    OR ack_def NOT LIKE '%idempotency conflict%'
    OR ack_def NOT LIKE '%p_processing_result=''REJECTED'' THEN ''MANUAL_REVIEW''%'
    OR ack_def NOT LIKE '%''reason'',''MERCHANT_REJECTED''%'
    OR ack_def NOT LIKE '%''fulfillment.manual_review''%'
    OR ack_def LIKE '%FULFILLED%' THEN
  RAISE EXCEPTION 'ACK identity/binding/idempotency semantics drift';
 END IF;
 IF timeout_def NOT LIKE '%session_user<>''w2cpay_worker_login''%'
    OR timeout_def NOT LIKE '%state=''MANUAL_REVIEW''%'
    OR timeout_def NOT LIKE '%fulfillment.manual_review%'
    OR timeout_def NOT LIKE '%''INVOICE'',r.invoice_id,r.invoice_version%'
    OR timeout_def LIKE '%FULFILLED%' THEN
  RAISE EXCEPTION 'timeout escalation semantics drift';
 END IF;
 SELECT pg_get_triggerdef(oid) INTO trigger_def FROM pg_trigger
  WHERE tgrelid='payments.invoices'::regclass AND tgname='trg_invoice_create_fulfillment_hold' AND NOT tgisinternal;
 IF trigger_def IS NULL THEN RAISE EXCEPTION 'paid transaction hold trigger missing'; END IF;
 IF pg_get_functiondef('fulfillment.create_paid_hold_v1()'::regprocedure) NOT LIKE '%NEW.status <> ''PAID''%'
    OR pg_get_functiondef('fulfillment.create_paid_hold_v1()'::regprocedure) LIKE '%OVERPAID%' THEN
  RAISE EXCEPTION 'OVERPAID must not create a fulfillment hold';
 END IF;
 IF NOT EXISTS(SELECT 1 FROM pg_trigger WHERE tgrelid='payments.invoices'::regclass
   AND tgname='trg_invoice_sync_fulfillment_manual_review' AND NOT tgisinternal) THEN
  RAISE EXCEPTION 'invoice manual-review synchronization missing';
 END IF;
 IF NOT EXISTS(SELECT 1 FROM pg_constraint WHERE conrelid='merchant.api_keys'::regclass
   AND conname='ck_api_keys_permissions' AND pg_get_constraintdef(oid) LIKE '%fulfillment.ack%') THEN
  RAISE EXCEPTION 'closed API permission vocabulary missing fulfillment.ack';
 END IF;
 IF EXISTS(SELECT 1 FROM merchant.api_keys WHERE permissions NOT IN(
    ARRAY['fulfillment.ack']::text[],ARRAY['payment_intent.create']::text[],
    ARRAY['fulfillment.ack','payment_intent.create']::text[])) THEN
  RAISE EXCEPTION 'noncanonical API permission set retained';
 END IF;
 IF pg_get_functiondef('merchant.execute_admin_api_key_command(character varying,uuid,uuid,bytea,bytea,bytea,bytea,character varying,character varying,uuid,uuid,uuid,uuid,character varying,bytea,bytea,integer,integer,bytea,character varying,text[],cidr[],timestamp with time zone,bigint,text,inet,character varying,character varying)'::regprocedure)
    NOT LIKE '%ARRAY[''fulfillment.ack'',''payment_intent.create'']::text[]%' THEN
  RAISE EXCEPTION 'administrator API-key permission guard not upgraded';
 END IF;
END $contract$;

-- Structural negative test: an OVERPAID row cannot satisfy the paid-only
-- trigger predicate. This remains database-owned and cannot be bypassed by API.
DO $overpaid_negative$
DECLARE def text:=pg_get_functiondef('fulfillment.create_paid_hold_v1()'::regprocedure);
BEGIN
 IF position('NEW.status <> ''PAID''' IN def)=0 THEN
  RAISE EXCEPTION 'paid-only predicate absent';
 END IF;
END $overpaid_negative$;

ROLLBACK;
\echo 'SQL040 fulfillment acknowledgement boundary: PASS'
