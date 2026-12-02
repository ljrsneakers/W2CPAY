\set ON_ERROR_STOP on

BEGIN ISOLATION LEVEL SERIALIZABLE READ ONLY;

WITH constants AS (
    SELECT
      'pi_01ARZ3NDEKTSV4RRFFQ69G5FAV'::text AS payment_id,
      'inv_01ARZ3NDEKTSV4RRFFQ69G5FAW'::text AS invoice_no,
      'TRON'::text AS network,
      'mainnet'::text AS chain_id,
      'USDT'::text AS asset,
      'TRC20'::text AS token_standard,
      'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t'::text AS token_contract,
      pg_catalog.decode('41a614f803b6fd780986a42c78ec9c7f77e6ded13c', 'hex') AS token_contract_raw,
      6::smallint AS asset_decimals,
      'TLa2f6VPqDgRE67v1736s7bJ8Ray5wYjU7'::text AS to_address,
      pg_catalog.decode('4174472e7d35395a6b5add427eecb7f4b62ad2b071', 'hex') AS to_address_raw,
      'SUCCESS'::text AS transaction_status,
      'CONFIRMED'::text AS confirmation_status,
      'SATISFIED'::text AS finality_status,
      'SOLIDIFIED'::text AS finality_policy,
      2::smallint AS independent_finality_source_count,
      pg_catalog.decode(repeat('ab', 32), 'hex') AS txid,
      3::integer AS event_index,
      '130.0007'::text AS amount,
      '130000700'::text AS amount_atomic,
      12345678::bigint AS block_number,
      pg_catalog.decode(
        '0000000000bc614e08090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f',
        'hex'
      ) AS block_hash,
      1785251980123000::bigint AS block_timestamp_micros,
      1785251980456789::bigint AS confirmed_at_micros,
      2::smallint AS match_contract_version,
      7::bigint AS allocation_sequence,
      'IN_WINDOW'::text AS eligibility_class
),
item_fields AS (
    SELECT fields.ordinal, fields.value
    FROM constants AS c
    CROSS JOIN LATERAL (
      VALUES
        (1,  pg_catalog.convert_to('W2CPAY_SCHEMA56_PUBLIC_TRANSACTION_ITEM_V1', 'UTF8') || pg_catalog.decode('00', 'hex')),
        (2,  pg_catalog.convert_to(c.payment_id, 'UTF8')),
        (3,  pg_catalog.convert_to(c.invoice_no, 'UTF8')),
        (4,  pg_catalog.convert_to(c.network, 'UTF8')),
        (5,  pg_catalog.convert_to(c.chain_id, 'UTF8')),
        (6,  pg_catalog.convert_to(c.asset, 'UTF8')),
        (7,  pg_catalog.convert_to(c.token_standard, 'UTF8')),
        (8,  pg_catalog.int2send(c.asset_decimals)),
        (9,  pg_catalog.convert_to(c.token_contract, 'UTF8')),
        (10, c.token_contract_raw),
        (11, pg_catalog.convert_to(c.to_address, 'UTF8')),
        (12, c.to_address_raw),
        (13, pg_catalog.convert_to(c.transaction_status, 'UTF8')),
        (14, pg_catalog.convert_to(c.confirmation_status, 'UTF8')),
        (15, pg_catalog.convert_to(c.finality_status, 'UTF8')),
        (16, pg_catalog.convert_to(c.finality_policy, 'UTF8')),
        (17, pg_catalog.int2send(c.independent_finality_source_count)),
        (18, c.txid),
        (19, pg_catalog.int4send(c.event_index)),
        (20, pg_catalog.convert_to(c.amount, 'UTF8')),
        (21, pg_catalog.convert_to(c.amount_atomic, 'UTF8')),
        (22, pg_catalog.int8send(c.block_number)),
        (23, c.block_hash),
        (24, pg_catalog.int8send(c.block_timestamp_micros)),
        (25, pg_catalog.int8send(c.confirmed_at_micros)),
        (26, pg_catalog.int2send(c.match_contract_version)),
        (27, pg_catalog.int8send(c.allocation_sequence)),
        (28, pg_catalog.convert_to(c.eligibility_class, 'UTF8'))
    ) AS fields(ordinal, value)
),
item_actual AS (
    SELECT pg_catalog.string_agg(
      pg_catalog.int4send(pg_catalog.octet_length(value)) || value,
      ''::bytea ORDER BY ordinal
    ) AS preimage
    FROM item_fields
),
item_digest AS (
    SELECT preimage, public.digest(preimage, 'sha256') AS sha256
    FROM item_actual
),
set_fields AS (
    SELECT fields.ordinal, fields.value
    FROM constants AS c
    CROSS JOIN item_digest AS item
    CROSS JOIN LATERAL (
      VALUES
        (1, pg_catalog.convert_to('W2CPAY_SCHEMA56_PUBLIC_TRANSACTION_SET_V1', 'UTF8') || pg_catalog.decode('00', 'hex')),
        (2, pg_catalog.convert_to(c.payment_id, 'UTF8')),
        (3, pg_catalog.convert_to(c.invoice_no, 'UTF8')),
        (4, pg_catalog.int8send(9007199254740991::bigint)),
        (5, pg_catalog.convert_to('DELTA', 'UTF8')),
        (6, pg_catalog.int4send(1)),
        (7, item.sha256)
    ) AS fields(ordinal, value)
),
set_actual AS (
    SELECT pg_catalog.string_agg(
      pg_catalog.int4send(pg_catalog.octet_length(value)) || value,
      ''::bytea ORDER BY ordinal
    ) AS preimage
    FROM set_fields
),
complete_set_fields AS (
    SELECT fields.ordinal, fields.value
    FROM constants AS c
    CROSS JOIN item_digest AS item
    CROSS JOIN LATERAL (
      VALUES
        (1, pg_catalog.convert_to('W2CPAY_SCHEMA56_PUBLIC_TRANSACTION_SET_V1', 'UTF8') || pg_catalog.decode('00', 'hex')),
        (2, pg_catalog.convert_to(c.payment_id, 'UTF8')),
        (3, pg_catalog.convert_to(c.invoice_no, 'UTF8')),
        (4, pg_catalog.int8send(9007199254740991::bigint)),
        (5, pg_catalog.convert_to('COMPLETE', 'UTF8')),
        (6, pg_catalog.int4send(1)),
        (7, item.sha256)
    ) AS fields(ordinal, value)
),
complete_set_actual AS (
    SELECT pg_catalog.string_agg(
      pg_catalog.int4send(pg_catalog.octet_length(value)) || value,
      ''::bytea ORDER BY ordinal
    ) AS preimage
    FROM complete_set_fields
),
membership_input(input_ordinal, network, txid, event_index) AS (
    VALUES
      (1, 'TRON'::text, pg_catalog.decode(repeat('22', 32), 'hex'), 1),
      (2, 'TRON'::text, pg_catalog.decode(repeat('11', 32), 'hex'), 2),
      (3, 'TRON'::text, pg_catalog.decode(repeat('11', 32), 'hex'), 1)
),
membership_checks AS (
    SELECT
      pg_catalog.array_agg(
        pg_catalog.encode(txid, 'hex') || ':' || event_index::text
        ORDER BY network, txid, event_index
      ) = ARRAY[
        repeat('11', 32) || ':1',
        repeat('11', 32) || ':2',
        repeat('22', 32) || ':1'
      ]::text[] AS canonical_order,
      pg_catalog.count(*) = pg_catalog.count(DISTINCT (network, txid, event_index)) AS unique_events
    FROM membership_input
),
duplicate_membership AS (
    SELECT network, txid, event_index FROM membership_input
    UNION ALL
    SELECT network, txid, event_index FROM membership_input WHERE input_ordinal = 1
),
duplicate_check AS (
    SELECT pg_catalog.count(*) > pg_catalog.count(DISTINCT (network, txid, event_index)) AS rejected
    FROM duplicate_membership
),
scope_cases(scope, member_count, expected_valid) AS (
    VALUES
      ('COMPLETE'::text, 0, true),
      ('COMPLETE'::text, 1, true),
      ('DELTA'::text, 1, true),
      ('DELTA'::text, 0, false),
      ('complete'::text, 1, false),
      ('UNKNOWN'::text, 1, false)
),
scope_check AS (
    SELECT pg_catalog.bool_and(
      (
        scope IN ('COMPLETE', 'DELTA')
        AND (scope <> 'DELTA' OR member_count > 0)
      ) = expected_valid
    ) AS valid
    FROM scope_cases
),
public_v2 AS (
    SELECT pg_catalog.jsonb_build_object(
      'network', c.network,
      'chain_id', c.chain_id,
      'asset', c.asset,
      'token_standard', c.token_standard,
      'token_contract', c.token_contract,
      'asset_decimals', c.asset_decimals,
      'to_address', c.to_address,
      'transaction_status', c.transaction_status,
      'confirmation_status', c.confirmation_status,
      'finality_status', c.finality_status,
      'finality_policy', c.finality_policy,
      'independent_finality_source_count', c.independent_finality_source_count,
      'txid', pg_catalog.encode(c.txid, 'hex'),
      'event_index', c.event_index,
      'amount', c.amount,
      'amount_atomic', c.amount_atomic,
      'block_number', c.block_number::text,
      'block_hash', pg_catalog.encode(c.block_hash, 'hex'),
      'block_timestamp', '2026-07-28T15:19:40.123000Z'::text,
      'confirmed_at', '2026-07-28T15:19:40.456789Z'::text,
      'match_contract_version', c.match_contract_version,
      'allocation_sequence', c.allocation_sequence::text,
      'eligibility_class', c.eligibility_class
    ) AS payload
    FROM constants AS c
),
public_v1 AS (
    SELECT pg_catalog.jsonb_build_object(
      'network', c.network,
      'chain_id', c.chain_id,
      'asset', c.asset,
      'token_standard', c.token_standard,
      'token_contract', c.token_contract,
      'asset_decimals', c.asset_decimals,
      'to_address', c.to_address,
      'transaction_status', c.transaction_status,
      'confirmation_status', c.confirmation_status,
      'finality_status', c.finality_status,
      'finality_policy', c.finality_policy,
      'independent_finality_source_count', c.independent_finality_source_count,
      'txid', pg_catalog.encode(c.txid, 'hex'),
      'event_index', c.event_index,
      'amount', c.amount,
      'amount_atomic', c.amount_atomic,
      'block_number', c.block_number::text,
      'block_hash', pg_catalog.encode(c.block_hash, 'hex'),
      'block_timestamp', '2026-07-28T15:19:40.123000Z'::text,
      'confirmed_at', '2026-07-28T15:19:40.456789Z'::text,
      'match_contract_version', 1,
      'allocation_sequence', NULL,
      'eligibility_class', NULL
    ) AS payload
    FROM constants AS c
),
expected_public_keys AS (
    SELECT ARRAY[
      'allocation_sequence',
      'amount',
      'amount_atomic',
      'asset',
      'asset_decimals',
      'block_hash',
      'block_number',
      'block_timestamp',
      'chain_id',
      'confirmation_status',
      'confirmed_at',
      'eligibility_class',
      'event_index',
      'finality_policy',
      'finality_status',
      'independent_finality_source_count',
      'match_contract_version',
      'network',
      'to_address',
      'token_contract',
      'token_standard',
      'transaction_status',
      'txid'
    ]::text[] AS keys
),
v2_keys AS (
    SELECT pg_catalog.array_agg(key ORDER BY key) AS keys
    FROM public_v2
    CROSS JOIN LATERAL pg_catalog.jsonb_object_keys(payload) AS key
),
v1_keys AS (
    SELECT pg_catalog.array_agg(key ORDER BY key) AS keys
    FROM public_v1
    CROSS JOIN LATERAL pg_catalog.jsonb_object_keys(payload) AS key
),
checks AS (
    SELECT
      (SELECT pg_catalog.count(*) = 28 FROM item_fields)
      AND (SELECT pg_catalog.bool_and(value IS NOT NULL) FROM item_fields)
      AND (SELECT value FROM item_fields WHERE ordinal = 1) =
          pg_catalog.convert_to('W2CPAY_SCHEMA56_PUBLIC_TRANSACTION_ITEM_V1', 'UTF8') || pg_catalog.decode('00', 'hex')
      AND pg_catalog.octet_length(item.preimage) = 511
      AND pg_catalog.encode(item.sha256, 'hex') =
          '93e877254f0d3b3aba48736eeca7d9f6ccad657890aa779d3ea2e36b41c13e7f'
      AND (SELECT pg_catalog.count(*) = 7 FROM set_fields)
      AND (SELECT value FROM set_fields WHERE ordinal = 1) =
          pg_catalog.convert_to('W2CPAY_SCHEMA56_PUBLIC_TRANSACTION_SET_V1', 'UTF8') || pg_catalog.decode('00', 'hex')
      AND pg_catalog.octet_length(delta_set.preimage) = 178
      AND pg_catalog.encode(public.digest(delta_set.preimage, 'sha256'), 'hex') =
          '6204317dffd2a62120b939975a632715376fb73cf6766a83912208fdcc6d463d'
      AND public.digest(delta_set.preimage, 'sha256') <>
          public.digest(complete_set.preimage, 'sha256')
      AND membership.canonical_order
      AND membership.unique_events
      AND duplicate.rejected
      AND scope.valid
      AND v2_keys.keys = expected.keys
      AND v1_keys.keys = expected.keys
      AND pg_catalog.cardinality(v2_keys.keys) = 23
      AND pg_catalog.cardinality(v1_keys.keys) = 23
      AND NOT (v2.payload ? 'payment_id')
      AND NOT (v2.payload ? 'invoice_no')
      AND pg_catalog.jsonb_typeof(v2.payload -> 'asset_decimals') = 'number'
      AND pg_catalog.jsonb_typeof(v2.payload -> 'independent_finality_source_count') = 'number'
      AND pg_catalog.jsonb_typeof(v2.payload -> 'event_index') = 'number'
      AND pg_catalog.jsonb_typeof(v2.payload -> 'match_contract_version') = 'number'
      AND pg_catalog.jsonb_typeof(v2.payload -> 'amount') = 'string'
      AND pg_catalog.jsonb_typeof(v2.payload -> 'amount_atomic') = 'string'
      AND pg_catalog.jsonb_typeof(v2.payload -> 'block_number') = 'string'
      AND pg_catalog.jsonb_typeof(v2.payload -> 'allocation_sequence') = 'string'
      AND v2.payload ->> 'allocation_sequence' = '7'
      AND v2.payload ->> 'eligibility_class' = 'IN_WINDOW'
      AND pg_catalog.jsonb_typeof(v1.payload -> 'allocation_sequence') = 'null'
      AND pg_catalog.jsonb_typeof(v1.payload -> 'eligibility_class') = 'null'
      AND v1.payload -> 'allocation_sequence' = 'null'::jsonb
      AND v1.payload -> 'eligibility_class' = 'null'::jsonb
      AND v1.payload ->> 'match_contract_version' = '1'
      AS valid
    FROM item_digest AS item
    CROSS JOIN set_actual AS delta_set
    CROSS JOIN complete_set_actual AS complete_set
    CROSS JOIN membership_checks AS membership
    CROSS JOIN duplicate_check AS duplicate
    CROSS JOIN scope_check AS scope
    CROSS JOIN public_v2 AS v2
    CROSS JOIN public_v1 AS v1
    CROSS JOIN expected_public_keys AS expected
    CROSS JOIN v2_keys
    CROSS JOIN v1_keys
)
SELECT 'SCHEMA56_PUBLIC_TRANSACTION_PROJECTION_GOLDEN_OK|' ||
       (1 / CASE WHEN valid THEN 1 ELSE 0 END)::text
FROM checks;

ROLLBACK;
