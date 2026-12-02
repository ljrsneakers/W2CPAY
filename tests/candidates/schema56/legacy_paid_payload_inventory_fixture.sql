\set ON_ERROR_STOP on

-- Disposable, test-only fixture for legacy_paid_payload_inventory.sql.
-- It intentionally models only the columns consumed by the read-only inventory.
CREATE SCHEMA infra;
CREATE SCHEMA webhook;

CREATE TABLE infra.outbox_events (
    id uuid PRIMARY KEY,
    event_id varchar(40) NOT NULL UNIQUE,
    aggregate_type varchar(32) NOT NULL,
    aggregate_id uuid NOT NULL,
    aggregate_version bigint NOT NULL,
    event_type varchar(96) NOT NULL,
    payload jsonb NOT NULL,
    state varchar(20) NOT NULL,
    created_at timestamptz NOT NULL
);

CREATE TABLE webhook.events (
    id uuid PRIMARY KEY,
    event_id varchar(40) NOT NULL UNIQUE,
    source_outbox_event_id uuid NOT NULL UNIQUE
        REFERENCES infra.outbox_events(id) ON DELETE RESTRICT,
    invoice_id uuid NOT NULL,
    invoice_version bigint NOT NULL,
    event_type varchar(96) NOT NULL,
    payload_json jsonb NOT NULL,
    payload_bytes bytea NOT NULL,
    created_at timestamptz NOT NULL
);

CREATE TEMP TABLE fixture_payloads (
    fixture_name text PRIMARY KEY,
    payload jsonb NOT NULL
);

INSERT INTO fixture_payloads (fixture_name, payload)
VALUES
(
    'PRE_M35',
    jsonb_build_object(
        'match_contract_version', 1,
        'payment_id', 'pi_01K00000000000000000000000',
        'invoice_no', 'inv_01K00000000000000000000000',
        'order_id', 'ORDER-PRE-M35',
        'status', 'PAID',
        'invoice_version', 2,
        'network', 'TRON',
        'asset', 'USDT',
        'token_contract', 'TXLAQ63XG1NAZCKPJJDJTYPZFKDWVJTHP',
        'address', 'TJRABPRWBZ8VNLGNCJY5BIHUVH1R7KQJXN',
        'expected_amount_atomic', '100000001',
        'received_amount_atomic', '100000001',
        'txid', repeat('11', 32),
        'event_index', 0,
        'block_number', '73100001',
        'block_timestamp', '2026-08-04T01:02:03.000004Z',
        'paid_at', '2026-08-04T01:03:04.000005Z'
    )
),
(
    'M35',
    jsonb_build_object(
        'match_contract_version', 1,
        'payment_id', 'pi_01K00000000000000000000001',
        'invoice_no', 'inv_01K00000000000000000000001',
        'order_id', 'ORDER-M35',
        'status', 'PAID',
        'funding_outcome', 'EXACT',
        'invoice_version', 3,
        'network', 'TRON',
        'asset', 'USDT',
        'token_contract', 'TXLAQ63XG1NAZCKPJJDJTYPZFKDWVJTHP',
        'address', 'TJRABPRWBZ8VNLGNCJY5BIHUVH1R7KQJXN',
        'expected_amount_atomic', '200000002',
        'received_amount_atomic', '200000002',
        'txid', repeat('22', 32),
        'event_index', 1,
        'block_number', '73100002',
        'block_timestamp', '2026-08-04T02:02:03.000004Z',
        'paid_at', '2026-08-04T02:03:04.000005Z'
    )
);

INSERT INTO infra.outbox_events (
    id, event_id, aggregate_type, aggregate_id, aggregate_version,
    event_type, payload, state, created_at
)
SELECT
    fixture.id,
    fixture.event_id,
    'INVOICE',
    fixture.invoice_id,
    fixture.invoice_version,
    'payment.paid',
    CASE fixture.payload_variant
        WHEN 'PRE' THEN pre.payload
        WHEN 'M35' THEN m35.payload
        WHEN 'UNKNOWN_EXTRA' THEN m35.payload || '{"unexpected":"unsafe"}'::jsonb
        WHEN 'BAD_TYPE' THEN jsonb_set(pre.payload, '{event_index}', '"not-a-number"'::jsonb)
    END,
    fixture.state,
    fixture.created_at
FROM (
    VALUES
        (
            '56000000-0000-7000-8000-000000000101'::uuid,
            'evt_56000000000000000000000000000101'::text,
            '56000000-0000-7000-8000-000000000201'::uuid,
            2::bigint, 'PRE'::text, 'PUBLISHED'::text,
            '2026-08-04T03:00:00.000001Z'::timestamptz
        ),
        (
            '56000000-0000-7000-8000-000000000102'::uuid,
            'evt_56000000000000000000000000000102'::text,
            '56000000-0000-7000-8000-000000000202'::uuid,
            3::bigint, 'M35'::text, 'PUBLISHED'::text,
            '2026-08-04T03:00:00.000002Z'::timestamptz
        ),
        (
            '56000000-0000-7000-8000-000000000103'::uuid,
            'evt_56000000000000000000000000000103'::text,
            '56000000-0000-7000-8000-000000000203'::uuid,
            4::bigint, 'UNKNOWN_EXTRA'::text, 'PENDING'::text,
            '2026-08-04T03:00:00.000003Z'::timestamptz
        ),
        (
            '56000000-0000-7000-8000-000000000104'::uuid,
            'evt_56000000000000000000000000000104'::text,
            '56000000-0000-7000-8000-000000000204'::uuid,
            5::bigint, 'BAD_TYPE'::text, 'PENDING'::text,
            '2026-08-04T03:00:00.000004Z'::timestamptz
        ),
        (
            '56000000-0000-7000-8000-000000000105'::uuid,
            'evt_56000000000000000000000000000105'::text,
            '56000000-0000-7000-8000-000000000205'::uuid,
            6::bigint, 'M35'::text, 'PUBLISHED'::text,
            '2026-08-04T03:00:00.000005Z'::timestamptz
        )
) AS fixture (
    id, event_id, invoice_id, invoice_version, payload_variant, state, created_at
)
CROSS JOIN LATERAL (
    SELECT payload FROM fixture_payloads WHERE fixture_name = 'PRE_M35'
) AS pre
CROSS JOIN LATERAL (
    SELECT payload FROM fixture_payloads WHERE fixture_name = 'M35'
) AS m35;

-- Only the two valid PUBLISHED rows are materialized. The fifth row is
-- deliberately PUBLISHED without a webhook event.
INSERT INTO webhook.events (
    id, event_id, source_outbox_event_id, invoice_id, invoice_version,
    event_type, payload_json, payload_bytes, created_at
)
SELECT
    CASE outbox.event_id
        WHEN 'evt_56000000000000000000000000000101'
            THEN '56000000-0000-7000-8000-000000000301'::uuid
        ELSE '56000000-0000-7000-8000-000000000302'::uuid
    END,
    outbox.event_id,
    outbox.id,
    outbox.aggregate_id,
    outbox.aggregate_version,
    outbox.event_type,
    envelope.payload_json,
    convert_to(envelope.payload_json::text, 'UTF8'),
    outbox.created_at
FROM infra.outbox_events AS outbox
CROSS JOIN LATERAL (
    SELECT jsonb_build_object(
        'id', outbox.event_id,
        'type', outbox.event_type,
        'created_at', to_char(
            outbox.created_at AT TIME ZONE 'UTC',
            'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'
        ),
        'data', outbox.payload
    ) AS payload_json
) AS envelope
WHERE outbox.event_id IN (
    'evt_56000000000000000000000000000101',
    'evt_56000000000000000000000000000102'
);

DROP TABLE fixture_payloads;
