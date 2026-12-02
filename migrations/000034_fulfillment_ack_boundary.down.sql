BEGIN;
SET ROLE w2cpay_table_owner;
GRANT CREATE ON SCHEMA merchant TO w2cpay_state_owner;
RESET ROLE;
SET ROLE w2cpay_state_owner;

DO $restore_admin_api_key$
DECLARE d text; old text := $old$OR p_permissions NOT IN (
              ARRAY['fulfillment.ack']::text[],
              ARRAY['payment_intent.create']::text[],
              ARRAY['fulfillment.ack','payment_intent.create']::text[]
           )$old$;
 new text := $new$OR p_permissions IS DISTINCT FROM
              ARRAY['payment_intent.create']::text[]$new$;
BEGIN
 SELECT pg_get_functiondef('merchant.execute_admin_api_key_command(varchar,uuid,uuid,bytea,bytea,bytea,bytea,varchar,varchar,uuid,uuid,uuid,uuid,varchar,bytea,bytea,integer,integer,bytea,varchar,text[],cidr[],timestamptz,bigint,text,inet,varchar,varchar)'::regprocedure) INTO d;
 IF strpos(d,old)=0 THEN RAISE EXCEPTION 'V34 permission guard drift'; END IF;
 EXECUTE replace(d,old,new);
END $restore_admin_api_key$;

RESET ROLE;
SET ROLE w2cpay_table_owner;
REVOKE CREATE ON SCHEMA merchant FROM w2cpay_state_owner;
ALTER TABLE merchant.api_keys DROP CONSTRAINT ck_api_keys_permissions;
ALTER TABLE merchant.api_keys ADD CONSTRAINT ck_api_keys_permissions CHECK (
 permissions=ARRAY['payment_intent.create']::text[]
);

DROP TRIGGER trg_invoice_sync_fulfillment_manual_review ON payments.invoices;
DROP FUNCTION fulfillment.sync_invoice_manual_review_v1();
DROP TRIGGER trg_webhook_delivery_bind_fulfillment_hold ON webhook.deliveries;
DROP FUNCTION fulfillment.bind_paid_delivery_v1();
DROP TRIGGER trg_invoice_create_fulfillment_hold ON payments.invoices;
DROP FUNCTION fulfillment.create_paid_hold_v1();
DROP FUNCTION fulfillment.acknowledge_v1(uuid,uuid,uuid,bigint,bigint,bigint,bytea,bytea,varchar,varchar,varchar,bigint,varchar,varchar,inet);
DROP FUNCTION fulfillment.process_hold_timeouts_v1(integer);
DROP TABLE fulfillment.holds;
DROP SCHEMA fulfillment;
RESET ROLE;
COMMIT;
