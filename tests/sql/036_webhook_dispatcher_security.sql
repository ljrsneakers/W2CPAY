\set ON_ERROR_STOP on

BEGIN;

DO $contract$
DECLARE
    v_function regprocedure;
BEGIN
    FOREACH v_function IN ARRAY ARRAY[
        'webhook.materialize_outbox_events_v1(integer)'::regprocedure,
        'webhook.claim_deliveries_v1(uuid,integer,integer)'::regprocedure,
        'webhook.renew_delivery_lease_v1(uuid,uuid,bigint,integer)'::regprocedure,
        'webhook.complete_delivery_v1(uuid,character varying,uuid,integer,uuid,bigint,integer,bytea,text,inet,inet)'::regprocedure,
        'webhook.fail_delivery_v1(uuid,character varying,uuid,integer,uuid,bigint,boolean,character varying,integer,bytea,text,inet,inet)'::regprocedure
    ] LOOP
        IF NOT has_function_privilege('w2cpay_worker', v_function, 'EXECUTE')
           OR has_function_privilege('public', v_function, 'EXECUTE') THEN
            RAISE EXCEPTION 'worker/public function ACL drift: %', v_function;
        END IF;
        IF NOT (SELECT prosecdef FROM pg_proc WHERE oid = v_function)
           OR NOT EXISTS (
               SELECT 1 FROM pg_proc AS function_state
               CROSS JOIN LATERAL unnest(function_state.proconfig) AS setting(value)
               WHERE function_state.oid = v_function
                 AND setting.value LIKE 'search_path=pg_catalog, webhook,%'
           ) THEN
            RAISE EXCEPTION 'function security boundary drift: %', v_function;
        END IF;
    END LOOP;

    IF has_function_privilege(
        'w2cpay_worker',
        'webhook.requeue_dead_delivery_v1(uuid,character varying)',
        'EXECUTE'
    ) THEN
        RAISE EXCEPTION 'worker may manually resurrect dead delivery';
    END IF;

    IF has_table_privilege('w2cpay_worker', 'infra.outbox_events', 'SELECT')
       OR has_table_privilege('w2cpay_worker', 'infra.outbox_events', 'UPDATE')
       OR has_table_privilege('w2cpay_worker', 'webhook.endpoints', 'SELECT')
       OR has_table_privilege('w2cpay_worker', 'webhook.secret_versions', 'SELECT')
       OR has_table_privilege('w2cpay_worker', 'webhook.events', 'SELECT')
       OR has_table_privilege('w2cpay_worker', 'webhook.deliveries', 'UPDATE')
       OR has_table_privilege('w2cpay_worker', 'webhook.delivery_attempts', 'INSERT') THEN
        RAISE EXCEPTION 'worker has forbidden direct table capability';
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM pg_indexes
        WHERE schemaname = 'webhook'
          AND indexname = 'uq_webhook_default_active_endpoint'
    ) OR NOT EXISTS (
        SELECT 1 FROM pg_indexes
        WHERE schemaname = 'webhook'
          AND indexname = 'uq_webhook_current_secret'
    ) THEN
        RAISE EXCEPTION 'active endpoint/current secret uniqueness missing';
    END IF;
END
$contract$;

-- SQL034 leaves several invoice outbox events. Bind one default endpoint to
-- that Store without modifying any payment truth.
SELECT invoice.merchant_id, invoice.store_id,
       min(outbox.created_at) - interval '1 second' AS active_from
FROM payments.invoices AS invoice
JOIN infra.outbox_events AS outbox
  ON outbox.aggregate_type = 'INVOICE' AND outbox.aggregate_id = invoice.id
WHERE outbox.state IN ('PENDING', 'FAILED')
GROUP BY invoice.merchant_id, invoice.store_id
ORDER BY invoice.store_id
LIMIT 1
\gset fixture_

SET ROLE w2cpay_table_owner;

INSERT INTO webhook.endpoints (
    id, endpoint_no, merchant_id, store_id, url_normalized, host,
    status, is_default, config_version, activated_at
) VALUES (
    '30000000-0000-7000-8000-000000000001',
    'whep_01K00000000000000000000000',
    :'fixture_merchant_id', :'fixture_store_id',
    'https://merchant.example.test/w2cpay', 'merchant.example.test',
    'ACTIVE', true, 1, :'fixture_active_from'
);

INSERT INTO webhook.secret_versions (
    endpoint_id, secret_version, envelope_version, secret_ciphertext,
    secret_nonce, secret_key_version, status, valid_from
) VALUES (
    '30000000-0000-7000-8000-000000000001', 1, 1,
    decode(repeat('a1', 48), 'hex'), decode(repeat('b2', 12), 'hex'),
    7, 'CURRENT', clock_timestamp()
);

RESET ROLE;

SET ROLE w2cpay_worker;
CREATE TEMP TABLE test_materialized AS
SELECT materialized_count
FROM webhook.materialize_outbox_events_v1(100)
;
RESET ROLE;

DO $materialized_truth$
BEGIN
    IF (SELECT materialized_count FROM test_materialized) < 3 THEN
        RAISE EXCEPTION 'expected at least three materialized deliveries';
    END IF;
    IF EXISTS (
        SELECT 1 FROM webhook.events AS event
        WHERE event.payload_bytes <> convert_to(event.payload_json::text, 'UTF8')
           OR event.payload_json ->> 'id' <> event.event_id
           OR event.payload_json ->> 'type' <> event.event_type
    ) THEN
        RAISE EXCEPTION 'canonical payload bytes drift';
    END IF;
    IF EXISTS (
        SELECT 1
        FROM webhook.events AS event
        JOIN infra.outbox_events AS outbox ON outbox.id = event.source_outbox_event_id
        WHERE outbox.state <> 'PUBLISHED'
           OR outbox.published_at IS NULL
           OR event.event_id <> outbox.event_id
    ) THEN
        RAISE EXCEPTION 'outbox materialization binding drift';
    END IF;
END
$materialized_truth$;

-- One 2xx completion, including stable delivery ID, endpoint AAD and exact
-- attempt row binding.
CREATE TEMP TABLE test_success_claim AS
SELECT * FROM webhook.claim_deliveries_v1(
    '30000000-0000-7000-8000-000000000010', 60, 1
);

DO $claim_truth$
BEGIN
    IF (SELECT delivery_id FROM test_success_claim) !~ '^whd_[0-9a-f]{32}$'
       OR (SELECT webhook_endpoint_id FROM test_success_claim) <>
          '30000000-0000-7000-8000-000000000001'::uuid
       OR (SELECT attempt_count FROM test_success_claim) <> 1
       OR (SELECT lease_generation FROM test_success_claim) <> 1
       OR (SELECT protocol_signature_version FROM test_success_claim) <> 'v1'
       OR octet_length((SELECT secret_nonce FROM test_success_claim)) <> 12
       OR octet_length((SELECT secret_ciphertext FROM test_success_claim)) <> 48
       OR (SELECT secret_version FROM test_success_claim) <> 1 THEN
        RAISE EXCEPTION 'claim projection/fence drift';
    END IF;
END
$claim_truth$;

CREATE TEMP TABLE test_wrong_public AS
SELECT * FROM webhook.complete_delivery_v1(
    (SELECT delivery_uuid FROM test_success_claim),
    'whd_00000000000000000000000000000000',
    (SELECT outbox_event_id FROM test_success_claim),
    (SELECT attempt_count FROM test_success_claim),
    (SELECT lease_owner FROM test_success_claim),
    (SELECT lease_generation FROM test_success_claim), 204,
    NULL, NULL, NULL, NULL
);
CREATE TEMP TABLE test_wrong_outbox AS
SELECT * FROM webhook.complete_delivery_v1(
    (SELECT delivery_uuid FROM test_success_claim),
    (SELECT delivery_id FROM test_success_claim),
    '30000000-0000-7000-8000-000000000099',
    (SELECT attempt_count FROM test_success_claim),
    (SELECT lease_owner FROM test_success_claim),
    (SELECT lease_generation FROM test_success_claim), 204,
    NULL, NULL, NULL, NULL
);
CREATE TEMP TABLE test_wrong_attempt AS
SELECT * FROM webhook.complete_delivery_v1(
    (SELECT delivery_uuid FROM test_success_claim),
    (SELECT delivery_id FROM test_success_claim),
    (SELECT outbox_event_id FROM test_success_claim),
    (SELECT attempt_count + 1 FROM test_success_claim),
    (SELECT lease_owner FROM test_success_claim),
    (SELECT lease_generation FROM test_success_claim), 204,
    NULL, NULL, NULL, NULL
);

DO $composite_fence_truth$
BEGIN
    IF (SELECT result_status FROM test_wrong_public) <> 'STALE_LEASE'
       OR (SELECT result_status FROM test_wrong_outbox) <> 'STALE_LEASE'
       OR (SELECT result_status FROM test_wrong_attempt) <> 'STALE_LEASE'
       OR (SELECT status FROM webhook.deliveries
           WHERE id = (SELECT delivery_uuid FROM test_success_claim)) <> 'PROCESSING'
    THEN
        RAISE EXCEPTION 'composite completion fence drift';
    END IF;
END
$composite_fence_truth$;

CREATE TEMP TABLE test_completion AS
SELECT * FROM webhook.complete_delivery_v1(
    (SELECT delivery_uuid FROM test_success_claim),
    (SELECT delivery_id FROM test_success_claim),
    (SELECT outbox_event_id FROM test_success_claim),
    (SELECT attempt_count FROM test_success_claim),
    (SELECT lease_owner FROM test_success_claim),
    (SELECT lease_generation FROM test_success_claim), 204,
    decode(repeat('c3', 32), 'hex'), 'ok',
    '203.0.113.10', '203.0.113.10'
);

DO $completion_truth$
BEGIN
    IF (SELECT result_status FROM test_completion) <> 'DELIVERED'
       OR NOT EXISTS (
           SELECT 1
           FROM webhook.deliveries AS delivery
           JOIN webhook.delivery_attempts AS attempt
             ON attempt.delivery_id = delivery.id
            AND attempt.attempt_no = delivery.attempt_count
           WHERE delivery.id = (SELECT delivery_uuid FROM test_success_claim)
             AND delivery.status = 'DELIVERED'
             AND delivery.last_http_status = 204
             AND attempt.outcome = 'SUCCEEDED'
             AND attempt.response_body_digest = decode(repeat('c3', 32), 'hex')
       ) THEN
        RAISE EXCEPTION 'successful delivery persistence drift';
    END IF;
END
$completion_truth$;

-- Exercise every authoritative retry delay. The test advances next_attempt_at
-- only after verifying the delay; production callers cannot do this DML.
DO $retry_schedule$
DECLARE
    v_owner uuid := '30000000-0000-7000-8000-000000000020';
    v_claim record;
    v_fail record;
    v_before timestamptz;
    v_expected interval;
    v_target uuid;
    i integer;
BEGIN
    SELECT id INTO STRICT v_target
    FROM webhook.deliveries
    WHERE status = 'PENDING'
    ORDER BY created_at, id
    LIMIT 1;
    UPDATE webhook.deliveries
    SET status = 'DISABLED', next_attempt_at = clock_timestamp()
    WHERE status = 'PENDING' AND id <> v_target;

    FOR i IN 1..8 LOOP
        SELECT * INTO STRICT v_claim
        FROM webhook.claim_deliveries_v1(v_owner, 60, 1);

        v_before := clock_timestamp();
        SELECT * INTO STRICT v_fail
        FROM webhook.fail_delivery_v1(
            v_claim.delivery_uuid, v_claim.delivery_id,
            v_claim.outbox_event_id, v_claim.attempt_count,
            v_owner, v_claim.lease_generation,
            true, 'HTTP_503', 503, decode(repeat('d4', 32), 'hex'),
            'unavailable', '203.0.113.20', '203.0.113.20'
        );

        v_expected := CASE i
            WHEN 1 THEN interval '0 seconds'
            WHEN 2 THEN interval '1 minute'
            WHEN 3 THEN interval '5 minutes'
            WHEN 4 THEN interval '15 minutes'
            WHEN 5 THEN interval '1 hour'
            WHEN 6 THEN interval '6 hours'
            WHEN 7 THEN interval '24 hours'
            ELSE NULL
        END;

        IF i <= 7 THEN
            IF v_fail.result_status <> 'RETRYING'
               OR v_fail.next_attempt_at < v_before + v_expected
               OR v_fail.next_attempt_at > clock_timestamp() + v_expected + interval '2 seconds' THEN
                RAISE EXCEPTION 'retry schedule drift at attempt %', i;
            END IF;
            UPDATE webhook.deliveries
            SET next_attempt_at = clock_timestamp()
            WHERE id = v_claim.delivery_uuid;
        ELSIF v_fail.result_status <> 'DEAD_LETTER'
              OR v_fail.next_attempt_at IS NOT NULL THEN
            RAISE EXCEPTION 'eighth failure must be terminal';
        END IF;
    END LOOP;
END
$retry_schedule$;

-- Fencing: a wrong generation cannot renew or complete the live attempt.
UPDATE webhook.deliveries
SET status = 'PENDING', next_attempt_at = clock_timestamp()
WHERE id = (
    SELECT id FROM webhook.deliveries
    WHERE status = 'DISABLED'
    ORDER BY created_at, id
    LIMIT 1
);

CREATE TEMP TABLE test_fence_claim AS
SELECT * FROM webhook.claim_deliveries_v1(
    '30000000-0000-7000-8000-000000000030', 60, 1
);
CREATE TEMP TABLE test_stale AS
SELECT * FROM webhook.renew_delivery_lease_v1(
    (SELECT delivery_uuid FROM test_fence_claim),
    (SELECT lease_owner FROM test_fence_claim),
    (SELECT lease_generation + 1 FROM test_fence_claim), 60
);
CREATE TEMP TABLE test_renewed AS
SELECT * FROM webhook.renew_delivery_lease_v1(
    (SELECT delivery_uuid FROM test_fence_claim),
    (SELECT lease_owner FROM test_fence_claim),
    (SELECT lease_generation FROM test_fence_claim), 60
);

DO $fence_truth$
BEGIN
    IF (SELECT result_status FROM test_stale) <> 'STALE_LEASE'
       OR (SELECT result_status FROM test_renewed) <> 'RENEWED' THEN
        RAISE EXCEPTION 'lease fence/renewal drift';
    END IF;
END
$fence_truth$;

DO $immutable_event$
BEGIN
    BEGIN
        UPDATE webhook.events SET event_type = 'tampered' WHERE true;
        RAISE EXCEPTION 'immutable webhook event accepted update';
    EXCEPTION WHEN SQLSTATE '55000' THEN NULL;
    END;
END
$immutable_event$;

ROLLBACK;

\echo 'SQL036 webhook dispatcher security tests passed'
