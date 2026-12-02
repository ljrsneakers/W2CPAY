BEGIN;

SET ROLE w2cpay_table_owner;

DO $refuse_webhook_evidence_loss$
BEGIN
    IF EXISTS (SELECT 1 FROM webhook.events LIMIT 1)
       OR EXISTS (SELECT 1 FROM webhook.deliveries LIMIT 1)
       OR EXISTS (SELECT 1 FROM webhook.delivery_attempts LIMIT 1)
       OR EXISTS (SELECT 1 FROM webhook.endpoints LIMIT 1)
       OR EXISTS (SELECT 1 FROM webhook.secret_versions LIMIT 1) THEN
        RAISE EXCEPTION USING ERRCODE = '55000',
            MESSAGE = 'V30 webhook evidence exists; refusing destructive rollback';
    END IF;
END
$refuse_webhook_evidence_loss$;

DROP SCHEMA webhook CASCADE;

GRANT SELECT ON infra.outbox_events TO w2cpay_worker;
GRANT UPDATE (
    state, attempt_count, available_at, locked_by, locked_until,
    last_error_code, published_at
) ON infra.outbox_events TO w2cpay_worker;

RESET ROLE;
COMMIT;
