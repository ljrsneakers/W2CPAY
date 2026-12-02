\set ON_ERROR_STOP on

-- Read-only Schema54/55 inventory. This script deliberately classifies the
-- immutable payload itself and never infers a historical PAID fact from the
-- current, possibly later-mutated Invoice row.
BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;

WITH contract AS (
    SELECT
        ARRAY[
            'address', 'asset', 'block_number', 'block_timestamp',
            'event_index', 'expected_amount_atomic', 'invoice_no',
            'invoice_version', 'match_contract_version', 'network',
            'order_id', 'paid_at', 'payment_id',
            'received_amount_atomic', 'status', 'token_contract', 'txid'
        ]::text[] AS pre_m35_keys,
        ARRAY[
            'address', 'asset', 'block_number', 'block_timestamp',
            'event_index', 'expected_amount_atomic', 'funding_outcome',
            'invoice_no', 'invoice_version', 'match_contract_version',
            'network', 'order_id', 'paid_at', 'payment_id',
            'received_amount_atomic', 'status', 'token_contract', 'txid'
        ]::text[] AS m35_keys
),
paid_outbox AS (
    SELECT
        outbox.*,
        ARRAY(
            SELECT object_key.key
            FROM pg_catalog.jsonb_object_keys(outbox.payload) AS object_key(key)
            ORDER BY object_key.key
        ) AS payload_keys,
        ARRAY_REMOVE(ARRAY[
            CASE WHEN pg_catalog.jsonb_typeof(outbox.payload -> 'match_contract_version')
                      <> 'number' THEN 'match_contract_version' END,
            CASE WHEN pg_catalog.jsonb_typeof(outbox.payload -> 'payment_id')
                      <> 'string' THEN 'payment_id' END,
            CASE WHEN pg_catalog.jsonb_typeof(outbox.payload -> 'invoice_no')
                      <> 'string' THEN 'invoice_no' END,
            CASE WHEN pg_catalog.jsonb_typeof(outbox.payload -> 'order_id')
                      <> 'string' THEN 'order_id' END,
            CASE WHEN pg_catalog.jsonb_typeof(outbox.payload -> 'status')
                      <> 'string' THEN 'status' END,
            CASE WHEN outbox.payload ? 'funding_outcome'
                      AND pg_catalog.jsonb_typeof(outbox.payload -> 'funding_outcome')
                          <> 'string' THEN 'funding_outcome' END,
            CASE WHEN pg_catalog.jsonb_typeof(outbox.payload -> 'invoice_version')
                      <> 'number' THEN 'invoice_version' END,
            CASE WHEN pg_catalog.jsonb_typeof(outbox.payload -> 'network')
                      <> 'string' THEN 'network' END,
            CASE WHEN pg_catalog.jsonb_typeof(outbox.payload -> 'asset')
                      <> 'string' THEN 'asset' END,
            CASE WHEN pg_catalog.jsonb_typeof(outbox.payload -> 'token_contract')
                      <> 'string' THEN 'token_contract' END,
            CASE WHEN pg_catalog.jsonb_typeof(outbox.payload -> 'address')
                      <> 'string' THEN 'address' END,
            CASE WHEN pg_catalog.jsonb_typeof(outbox.payload -> 'expected_amount_atomic')
                      <> 'string' THEN 'expected_amount_atomic' END,
            CASE WHEN pg_catalog.jsonb_typeof(outbox.payload -> 'received_amount_atomic')
                      <> 'string' THEN 'received_amount_atomic' END,
            CASE WHEN pg_catalog.jsonb_typeof(outbox.payload -> 'txid')
                      <> 'string' THEN 'txid' END,
            CASE WHEN pg_catalog.jsonb_typeof(outbox.payload -> 'event_index')
                      <> 'number' THEN 'event_index' END,
            CASE WHEN pg_catalog.jsonb_typeof(outbox.payload -> 'block_number')
                      <> 'string' THEN 'block_number' END,
            CASE WHEN pg_catalog.jsonb_typeof(outbox.payload -> 'block_timestamp')
                      <> 'string' THEN 'block_timestamp' END,
            CASE WHEN pg_catalog.jsonb_typeof(outbox.payload -> 'paid_at')
                      <> 'string' THEN 'paid_at' END
        ], NULL) AS type_errors
    FROM infra.outbox_events AS outbox
    WHERE outbox.aggregate_type = 'INVOICE'
      AND outbox.event_type = 'payment.paid'
),
webhook_counts AS (
    SELECT event.source_outbox_event_id, count(*)::integer AS event_count
    FROM webhook.events AS event
    GROUP BY event.source_outbox_event_id
),
inventory AS (
    SELECT
        outbox.id AS outbox_id,
        outbox.event_id,
        outbox.aggregate_id AS invoice_id,
        outbox.aggregate_version AS invoice_version,
        outbox.state AS outbox_state,
        outbox.created_at AS outbox_created_at,
        outbox.payload_keys,
        outbox.type_errors,
        ARRAY(
            SELECT extra.key
            FROM (
                SELECT object_key.key
                FROM pg_catalog.jsonb_object_keys(outbox.payload) AS object_key(key)
                EXCEPT
                SELECT required_key.key
                FROM pg_catalog.unnest(contract.m35_keys) AS required_key(key)
            ) AS extra
            ORDER BY extra.key
        ) AS extra_keys_vs_m35,
        ARRAY(
            SELECT required_key.key
            FROM pg_catalog.unnest(contract.m35_keys) AS required_key(key)
            WHERE NOT (outbox.payload ? required_key.key)
            ORDER BY required_key.key
        ) AS missing_keys_vs_m35,
        CASE
            WHEN outbox.payload_keys = contract.pre_m35_keys
             AND pg_catalog.cardinality(outbox.type_errors) = 0
             AND outbox.payload ->> 'match_contract_version' = '1'
             AND outbox.payload ->> 'status' = 'PAID'
                THEN 'PRE_M35_EXACT'
            WHEN outbox.payload_keys = contract.m35_keys
             AND pg_catalog.cardinality(outbox.type_errors) = 0
             AND outbox.payload ->> 'match_contract_version' = '1'
             AND outbox.payload ->> 'status' = 'PAID'
             AND outbox.payload ->> 'funding_outcome' = 'EXACT'
                THEN 'M35_PATCHED_EXACT'
            WHEN outbox.payload ? 'funding_outcome'
                THEN 'UNKNOWN_PATCHED_LIKE'
            ELSE 'UNKNOWN_PRE_M35_LIKE'
        END AS payload_shape,
        coalesce(webhook_count.event_count, 0) AS webhook_event_count,
        CASE
            WHEN coalesce(webhook_count.event_count, 0) = 0
             AND outbox.state = 'PUBLISHED'
                THEN 'REJECT_PUBLISHED_WITHOUT_WEBHOOK_EVENT'
            WHEN coalesce(webhook_count.event_count, 0) = 0
                THEN 'UNMATERIALIZED'
            WHEN webhook_count.event_count <> 1
                THEN 'REJECT_WEBHOOK_CARDINALITY'
            WHEN event.event_id IS DISTINCT FROM outbox.event_id
              OR event.event_type IS DISTINCT FROM outbox.event_type
              OR event.invoice_id IS DISTINCT FROM outbox.aggregate_id
              OR event.invoice_version IS DISTINCT FROM outbox.aggregate_version
              OR event.created_at IS DISTINCT FROM outbox.created_at
                THEN 'REJECT_WEBHOOK_METADATA_MISMATCH'
            WHEN event.payload_json IS DISTINCT FROM pg_catalog.jsonb_build_object(
                'id', outbox.event_id,
                'type', outbox.event_type,
                'created_at', pg_catalog.to_char(
                    outbox.created_at AT TIME ZONE 'UTC',
                    'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'
                ),
                'data', outbox.payload
            )
                THEN 'REJECT_WEBHOOK_BODY_MISMATCH'
            WHEN event.payload_bytes IS DISTINCT FROM
                 pg_catalog.convert_to(event.payload_json::text, 'UTF8')
                THEN 'REJECT_WEBHOOK_STORED_BYTES_MISMATCH'
            WHEN event.payload_bytes IS DISTINCT FROM pg_catalog.convert_to(
                pg_catalog.jsonb_build_object(
                    'id', outbox.event_id,
                    'type', outbox.event_type,
                    'created_at', pg_catalog.to_char(
                        outbox.created_at AT TIME ZONE 'UTC',
                        'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'
                    ),
                    'data', outbox.payload
                )::text,
                'UTF8'
            )
                THEN 'REJECT_WEBHOOK_EXPECTED_BYTES_MISMATCH'
            ELSE 'MATERIALIZED_EXACT'
        END AS materialization_status
    FROM paid_outbox AS outbox
    CROSS JOIN contract
    LEFT JOIN webhook_counts AS webhook_count
      ON webhook_count.source_outbox_event_id = outbox.id
    LEFT JOIN webhook.events AS event
      ON event.source_outbox_event_id = outbox.id
)
SELECT
    inventory.*,
    (
        inventory.payload_shape LIKE 'UNKNOWN%'
        OR inventory.materialization_status LIKE 'REJECT_%'
    ) AS hard_reject,
    (inventory.payload_shape = 'PRE_M35_EXACT') AS requires_legacy_branch
FROM inventory
ORDER BY outbox_created_at, outbox_id;

ROLLBACK;
