BEGIN;
SET ROLE w2cpay_table_owner;

DO $guard$
BEGIN
  IF EXISTS (SELECT 1 FROM payments.payment_intents WHERE webhook_endpoint_id IS NOT NULL)
     OR EXISTS (SELECT 1 FROM webhook.endpoints WHERE status <> 'PENDING_VERIFY' OR config_version <> 1)
  THEN RAISE EXCEPTION 'migration 31 rollback refused: lifecycle data exists'; END IF;
END
$guard$;

GRANT CREATE ON SCHEMA payments TO w2cpay_state_owner;
RESET ROLE;
SET ROLE w2cpay_state_owner;
DO $restore_payment_intent$
DECLARE v_oid oid; v_definition text; v_old text; v_new text;
BEGIN
 SELECT p.oid INTO STRICT v_oid FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
 WHERE n.nspname='payments' AND p.proname='create_payment_intent_unverified_v1';
 SELECT pg_get_functiondef(v_oid) INTO v_definition;
 v_old:=E'    v_effective_expires_in integer;\n    v_webhook_endpoint_id uuid;\nBEGIN';
 v_new:=E'    v_effective_expires_in integer;\nBEGIN';
 IF (length(v_definition)-length(replace(v_definition,v_old,'')))/length(v_old)<>1 THEN RAISE EXCEPTION 'unexpected PaymentIntent declaration shape'; END IF;
 v_definition:=replace(v_definition,v_old,v_new);
 v_old:=E'    IF p_webhook_endpoint_no IS NOT NULL THEN\n        SELECT endpoint.id INTO v_webhook_endpoint_id\n        FROM webhook.endpoints AS endpoint\n        WHERE endpoint.endpoint_no = p_webhook_endpoint_no\n          AND endpoint.merchant_id = p_expected_merchant_id\n          AND endpoint.store_id = p_expected_store_id\n          AND endpoint.status = \'ACTIVE\'\n          AND endpoint.verified_at IS NOT NULL\n        FOR SHARE;\n        IF NOT FOUND THEN\n            RETURN QUERY SELECT \'WEBHOOK_ENDPOINT_NOT_ALLOWED\'::text, false, empty_projection.*\n            FROM payments.empty_payment_intent_creation_projection_v1() AS empty_projection;\n            RETURN;\n        END IF;\n    END IF;';
 v_new:=E'    -- The Webhook endpoint aggregate is intentionally not invented in this\n    -- phase. Until an owned ACTIVE endpoint can be verified, non-NULL input\n    -- has a stable fail-closed result and is never silently ignored.\n    IF p_webhook_endpoint_no IS NOT NULL THEN\n        RETURN QUERY\n        SELECT\n            \'WEBHOOK_ENDPOINT_NOT_ALLOWED\'::text,\n            false,\n            empty_projection.*\n        FROM payments.empty_payment_intent_creation_projection_v1()\n            AS empty_projection;\n        RETURN;\n    END IF;';
 IF (length(v_definition)-length(replace(v_definition,v_old,'')))/length(v_old)<>1 THEN RAISE EXCEPTION 'unexpected PaymentIntent webhook shape'; END IF;
 v_definition:=replace(v_definition,v_old,v_new);
 v_definition:=replace(v_definition,E'        return_url,\n        webhook_endpoint_id,\n        metadata,',E'        return_url,\n        metadata,');
 EXECUTE replace(v_definition,E'        v_effective_return_url,\n        v_webhook_endpoint_id,\n        p_metadata,',E'        v_effective_return_url,\n        p_metadata,');
END $restore_payment_intent$;

RESET ROLE;
SET ROLE w2cpay_table_owner;
REVOKE CREATE ON SCHEMA payments FROM w2cpay_state_owner;
DO $restore_materializer$
DECLARE v_oid oid; v_definition text; v_old text; v_new text;
BEGIN
 SELECT p.oid INTO STRICT v_oid FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
 WHERE n.nspname='webhook' AND p.proname='materialize_outbox_events_v1';
 SELECT pg_get_functiondef(v_oid) INTO v_definition;
 v_old:=E'        JOIN payments.payment_intents AS intent\n          ON intent.id = invoice.payment_intent_id\n         AND intent.store_id = invoice.store_id\n         AND intent.merchant_id = invoice.merchant_id\n        JOIN webhook.endpoints AS endpoint\n          ON endpoint.store_id = invoice.store_id\n         AND endpoint.merchant_id = invoice.merchant_id\n         AND endpoint.status = \'ACTIVE\'\n         AND endpoint.id = COALESCE(intent.webhook_endpoint_id, endpoint.id)\n         AND (intent.webhook_endpoint_id IS NOT NULL OR endpoint.is_default)\n         AND endpoint.activated_at <= outbox.created_at';
 v_new:=E'        JOIN webhook.endpoints AS endpoint\n          ON endpoint.store_id = invoice.store_id\n         AND endpoint.merchant_id = invoice.merchant_id\n         AND endpoint.status = \'ACTIVE\'\n         AND endpoint.is_default\n         AND endpoint.activated_at <= outbox.created_at';
 IF (length(v_definition)-length(replace(v_definition,v_old,'')))/length(v_old)<>1 THEN RAISE EXCEPTION 'unexpected materializer shape'; END IF;
 EXECUTE replace(v_definition,v_old,v_new);
END $restore_materializer$;

DROP FUNCTION webhook.disable_endpoint_v1(varchar,uuid,uuid,bigint,uuid,uuid,text,inet,varchar,varchar);
DROP FUNCTION webhook.rotate_endpoint_secret_v1(varchar,uuid,uuid,bigint,bytea,bytea,integer,integer,uuid,uuid,text,inet,varchar,varchar);
DROP FUNCTION webhook.activate_endpoint_v1(varchar,uuid,uuid,bigint,uuid,uuid,uuid,text,inet,varchar,varchar);
DROP FUNCTION webhook.complete_endpoint_verification_v1(uuid,uuid,bigint,bytea,bytea,bytea,inet,inet);
DROP FUNCTION webhook.request_endpoint_verification_v1(uuid,varchar,uuid,uuid,bigint,bytea,bytea,integer);
DROP FUNCTION webhook.is_public_ip_v1(inet);
DROP TABLE webhook.verification_attempts;
DROP FUNCTION webhook.create_endpoint_v1(uuid,varchar,uuid,uuid,text,varchar,bytea,bytea,integer,uuid,uuid,text,inet,varchar,varchar);
ALTER TABLE payments.payment_intents DROP CONSTRAINT fk_payment_intent_webhook_endpoint;
DROP INDEX payments.ix_payment_intents_webhook_endpoint;
ALTER TABLE payments.payment_intents DROP COLUMN webhook_endpoint_id;
ALTER TABLE webhook.endpoints DROP CONSTRAINT ck_webhook_endpoint_lifecycle,
  DROP CONSTRAINT ck_webhook_endpoint_verification_digest,
  DROP CONSTRAINT uq_webhook_endpoint_scope,
  DROP COLUMN verification_remote_ip,
  DROP COLUMN verification_evidence_digest,
  DROP COLUMN verified_at,
  ADD CONSTRAINT ck_webhook_endpoint_lifecycle CHECK (
    (status='PENDING_VERIFY' AND activated_at IS NULL AND disabled_at IS NULL)
    OR (status='ACTIVE' AND is_default AND activated_at IS NOT NULL AND disabled_at IS NULL)
    OR (status='DISABLED' AND NOT is_default AND disabled_at IS NOT NULL)
  );

RESET ROLE;
COMMIT;
