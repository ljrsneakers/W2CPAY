\set ON_ERROR_STOP on

BEGIN ISOLATION LEVEL SERIALIZABLE READ ONLY;

-- This fixture independently spells the allocation and transaction bytes in
-- PostgreSQL. It deliberately does not consume a digest emitted by Go.
WITH allocation_fields(kind, ordinal, value) AS (
    VALUES
      ('v3', 1,  pg_catalog.convert_to('W2CPAY_SCHEMA56_ALLOCATION_PROJECTION_V1', 'UTF8') || pg_catalog.decode('00', 'hex')),
      ('v3', 2,  pg_catalog.uuid_send('018f1234-5678-7abc-8def-0123456789ac'::uuid)),
      ('v3', 3,  pg_catalog.uuid_send('018f1234-5678-7abc-8def-0123456789ab'::uuid)),
      ('v3', 4,  pg_catalog.uuid_send('018f1234-5678-7abc-8def-0123456789ad'::uuid)),
      ('v3', 5,  pg_catalog.convert_to('TRON', 'UTF8')),
      ('v3', 6,  pg_catalog.decode(repeat('11', 32), 'hex')),
      ('v3', 7,  pg_catalog.int4send(3)),
      ('v3', 8,  pg_catalog.convert_to('1000000', 'UTF8')),
      ('v3', 9,  pg_catalog.convert_to('CUMULATIVE_ATOMIC', 'UTF8')),
      ('v3', 10, pg_catalog.convert_to('CONFIRMED', 'UTF8')),
      ('v3', 11, pg_catalog.int2send(2::smallint)),
      ('v3', 12, pg_catalog.uuid_send('018f1234-5678-7abc-8def-0123456789ae'::uuid)),
      ('v3', 13, NULL::bytea),
      ('v3', 14, pg_catalog.uuid_send('018f1234-5678-7abc-8def-0123456789af'::uuid)),
      ('v3', 15, pg_catalog.uuid_send('018f1234-5678-7abc-8def-0123456789b0'::uuid)),
      ('v3', 16, NULL::bytea),
      ('v3', 17, pg_catalog.int8send(1700000000123456::bigint)),
      ('v3', 18, pg_catalog.int8send(7::bigint)),
      ('v3', 19, pg_catalog.convert_to('IN_WINDOW', 'UTF8')),
      ('v3', 20, pg_catalog.decode('000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f', 'hex')),
      ('v3', 21, pg_catalog.decode('202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f', 'hex')),
      ('v3', 22, pg_catalog.int2send(3::smallint)),
      ('v3', 23, pg_catalog.uuid_send('018f1234-5678-7abc-8def-0123456789ad'::uuid)),
      ('v3', 24, pg_catalog.uuid_send('018f1234-5678-7abc-8def-0123456789b2'::uuid)),
      ('v3', 25, pg_catalog.uuid_send('018f1234-5678-7abc-8def-0123456789b3'::uuid)),
      ('v3', 26, pg_catalog.uuid_send('018f1234-5678-7abc-8def-0123456789b4'::uuid)),
      ('v3', 27, pg_catalog.int8send(1700000000000000::bigint)),

      ('v1', 1,  pg_catalog.convert_to('W2CPAY_SCHEMA56_ALLOCATION_PROJECTION_V1', 'UTF8') || pg_catalog.decode('00', 'hex')),
      ('v1', 2,  pg_catalog.uuid_send('018f1234-5678-7abc-8def-0123456789b5'::uuid)),
      ('v1', 3,  pg_catalog.uuid_send('018f1234-5678-7abc-8def-0123456789ab'::uuid)),
      ('v1', 4,  pg_catalog.uuid_send('018f1234-5678-7abc-8def-0123456789b6'::uuid)),
      ('v1', 5,  pg_catalog.convert_to('TRON', 'UTF8')),
      ('v1', 6,  pg_catalog.decode(repeat('22', 32), 'hex')),
      ('v1', 7,  pg_catalog.int4send(4)),
      ('v1', 8,  pg_catalog.convert_to('1000000', 'UTF8')),
      ('v1', 9,  pg_catalog.convert_to('EXACT_AMOUNT', 'UTF8')),
      ('v1', 10, pg_catalog.convert_to('CONFIRMED', 'UTF8')),
      ('v1', 11, pg_catalog.int2send(1::smallint)),
      ('v1', 12, pg_catalog.uuid_send('018f1234-5678-7abc-8def-0123456789ae'::uuid)),
      ('v1', 13, pg_catalog.uuid_send('018f1234-5678-7abc-8def-0123456789b7'::uuid)),
      ('v1', 14, pg_catalog.uuid_send('018f1234-5678-7abc-8def-0123456789af'::uuid)),
      ('v1', 15, pg_catalog.uuid_send('018f1234-5678-7abc-8def-0123456789b0'::uuid)),
      ('v1', 16, pg_catalog.decode('404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f', 'hex')),
      ('v1', 17, pg_catalog.int8send(1700000000123456::bigint)),
      ('v1', 18, NULL::bytea),
      ('v1', 19, NULL::bytea),
      ('v1', 20, NULL::bytea),
      ('v1', 21, NULL::bytea),
      ('v1', 22, NULL::bytea),
      ('v1', 23, NULL::bytea),
      ('v1', 24, NULL::bytea),
      ('v1', 25, NULL::bytea),
      ('v1', 26, NULL::bytea),
      ('v1', 27, pg_catalog.int8send(1700000000000000::bigint))
),
allocation_rows AS (
    SELECT kind,
           pg_catalog.string_agg(
             CASE WHEN value IS NULL
                  THEN pg_catalog.decode('ffffffff', 'hex')
                  ELSE pg_catalog.int4send(pg_catalog.octet_length(value)) || value
             END,
             ''::bytea ORDER BY ordinal
           ) AS preimage
    FROM allocation_fields
    GROUP BY kind
),
allocation_digests AS (
    SELECT kind, preimage, public.digest(preimage, 'sha256') AS sha256
    FROM allocation_rows
),
allocation_identity(kind, network, txid, event_index, allocation_id) AS (
    VALUES
      ('v3', 'TRON', pg_catalog.decode(repeat('11', 32), 'hex'), 3, '018f1234-5678-7abc-8def-0123456789ac'::uuid),
      ('v1', 'TRON', pg_catalog.decode(repeat('22', 32), 'hex'), 4, '018f1234-5678-7abc-8def-0123456789b5'::uuid)
),
set_names(set_name) AS (
    VALUES ('single'), ('mixed'), ('empty')
),
set_inclusions(set_name, kind) AS (
    VALUES
      ('single', 'v3'),
      ('mixed',  'v3'),
      ('mixed',  'v1')
),
allocation_sets AS (
    SELECT names.set_name,
           pg_catalog.int4send(pg_catalog.octet_length(domain.value)) || domain.value ||
           pg_catalog.int4send(16) || pg_catalog.uuid_send('018f1234-5678-7abc-8def-0123456789ab'::uuid) ||
           pg_catalog.int4send(4) || pg_catalog.int4send(pg_catalog.count(allocation.sha256)::integer) ||
           COALESCE(
             pg_catalog.string_agg(
               pg_catalog.int4send(32) || allocation.sha256,
               ''::bytea ORDER BY
                 pg_catalog.convert_to(identity.network, 'UTF8'),
                 identity.txid,
                 identity.event_index,
                 pg_catalog.uuid_send(identity.allocation_id)
             ) FILTER (WHERE allocation.sha256 IS NOT NULL),
             ''::bytea
           ) AS preimage
    FROM set_names AS names
    LEFT JOIN set_inclusions AS inclusion USING (set_name)
    LEFT JOIN allocation_identity AS identity USING (kind)
    LEFT JOIN allocation_digests AS allocation USING (kind)
    CROSS JOIN LATERAL (
      SELECT pg_catalog.convert_to('W2CPAY_SCHEMA56_ALLOCATION_SET_PROJECTION_V1', 'UTF8') ||
             pg_catalog.decode('00', 'hex') AS value
    ) AS domain
    GROUP BY names.set_name, domain.value
),
allocation_set_digests AS (
    SELECT set_name, preimage, public.digest(preimage, 'sha256') AS sha256
    FROM allocation_sets
),
fact_specs(fact_name, allocation_kind, block_number, block_hash, block_timestamp) AS (
    VALUES
      ('v3',         'v3', 65432100::bigint, repeat('33', 32), 1700000000100000::bigint),
      ('v1',         'v1', 65432101::bigint, repeat('44', 32), 1700000000110000::bigint),
      ('v3_mutated', 'v3', 65432100::bigint, repeat('34', 32), 1700000000100000::bigint)
),
fact_fields(fact_name, ordinal, value) AS (
    SELECT spec.fact_name, fields.ordinal, fields.value
    FROM fact_specs AS spec
    JOIN allocation_digests AS allocation ON allocation.kind = spec.allocation_kind
    CROSS JOIN LATERAL (
      VALUES
        (1,  pg_catalog.convert_to('W2CPAY_SCHEMA56_TRANSACTION_FACT_PROJECTION_V1', 'UTF8') || pg_catalog.decode('00', 'hex')),
        (2,  pg_catalog.uuid_send('018f1234-5678-7abc-8def-0123456789ab'::uuid)),
        (3,  CASE spec.allocation_kind
               WHEN 'v3' THEN pg_catalog.uuid_send('018f1234-5678-7abc-8def-0123456789ac'::uuid)
               ELSE pg_catalog.uuid_send('018f1234-5678-7abc-8def-0123456789b5'::uuid)
             END),
        (4,  allocation.sha256),
        (5,  pg_catalog.int2send((CASE spec.allocation_kind WHEN 'v3' THEN 2 ELSE 1 END)::smallint)),
        (6,  pg_catalog.convert_to('TRON', 'UTF8')),
        (7,  pg_catalog.decode(repeat(CASE spec.allocation_kind WHEN 'v3' THEN '11' ELSE '22' END, 32), 'hex')),
        (8,  pg_catalog.int4send(CASE spec.allocation_kind WHEN 'v3' THEN 3 ELSE 4 END)),
        (9,  pg_catalog.convert_to('1000000', 'UTF8')),
        (10, pg_catalog.int8send(spec.block_number)),
        (11, pg_catalog.decode(spec.block_hash, 'hex')),
        (12, pg_catalog.int8send(spec.block_timestamp)),
        (13, pg_catalog.int8send(1700000000123456::bigint)),
        (14, CASE spec.allocation_kind WHEN 'v3' THEN pg_catalog.int8send(7::bigint) ELSE NULL::bytea END),
        (15, CASE spec.allocation_kind WHEN 'v3' THEN pg_catalog.convert_to('IN_WINDOW', 'UTF8') ELSE NULL::bytea END)
    ) AS fields(ordinal, value)
),
fact_rows AS (
    SELECT fact_name,
           pg_catalog.string_agg(
             CASE WHEN value IS NULL
                  THEN pg_catalog.decode('ffffffff', 'hex')
                  ELSE pg_catalog.int4send(pg_catalog.octet_length(value)) || value
             END,
             ''::bytea ORDER BY ordinal
           ) AS preimage
    FROM fact_fields
    GROUP BY fact_name
),
fact_digests AS (
    SELECT fact_name, preimage, public.digest(preimage, 'sha256') AS sha256
    FROM fact_rows
),
transaction_set_names(set_name) AS (
    VALUES ('single'), ('mixed'), ('empty')
),
transaction_set_inclusions(set_name, fact_name, allocation_kind) AS (
    VALUES
      ('single', 'v3', 'v3'),
      ('mixed',  'v3', 'v3'),
      ('mixed',  'v1', 'v1')
),
transaction_sets AS (
    SELECT names.set_name,
           pg_catalog.int4send(pg_catalog.octet_length(domain.value)) || domain.value ||
           pg_catalog.int4send(16) || pg_catalog.uuid_send('018f1234-5678-7abc-8def-0123456789ab'::uuid) ||
           pg_catalog.int4send(32) || allocation_set.sha256 ||
           pg_catalog.int4send(4) || pg_catalog.int4send(pg_catalog.count(fact.sha256)::integer) ||
           COALESCE(
             pg_catalog.string_agg(
               pg_catalog.int4send(32) || fact.sha256,
               ''::bytea ORDER BY
                 pg_catalog.convert_to(identity.network, 'UTF8'),
                 identity.txid,
                 identity.event_index,
                 pg_catalog.uuid_send(identity.allocation_id)
             ) FILTER (WHERE fact.sha256 IS NOT NULL),
             ''::bytea
           ) ||
           pg_catalog.int4send(pg_catalog.octet_length(total.amount)) || total.amount ||
           pg_catalog.int4send(pg_catalog.octet_length(total.amount)) || total.amount AS preimage
    FROM transaction_set_names AS names
    LEFT JOIN transaction_set_inclusions AS inclusion USING (set_name)
    LEFT JOIN fact_digests AS fact USING (fact_name)
    LEFT JOIN allocation_identity AS identity ON identity.kind = inclusion.allocation_kind
    JOIN allocation_set_digests AS allocation_set USING (set_name)
    CROSS JOIN LATERAL (
      SELECT pg_catalog.convert_to('W2CPAY_SCHEMA56_TRANSACTION_SET_PROJECTION_V1', 'UTF8') ||
             pg_catalog.decode('00', 'hex') AS value
    ) AS domain
    CROSS JOIN LATERAL (
      SELECT pg_catalog.convert_to(
        CASE names.set_name
          WHEN 'single' THEN '1000000'
          WHEN 'mixed' THEN '2000000'
          ELSE '0'
        END,
        'UTF8'
      ) AS amount
    ) AS total
    GROUP BY names.set_name, allocation_set.sha256, domain.value, total.amount
),
transaction_set_digests AS (
    SELECT set_name, preimage, public.digest(preimage, 'sha256') AS sha256
    FROM transaction_sets
),
mixed_order AS (
    SELECT pg_catalog.string_agg(
             inclusion.fact_name,
             ',' ORDER BY
               pg_catalog.convert_to(identity.network, 'UTF8'),
               identity.txid,
               identity.event_index,
               pg_catalog.uuid_send(identity.allocation_id)
           ) AS fact_names
    FROM transaction_set_inclusions AS inclusion
    JOIN allocation_identity AS identity ON identity.kind = inclusion.allocation_kind
    WHERE inclusion.set_name = 'mixed'
),
duplicate_fact_probe(allocation_id) AS (
    VALUES
      ('018f1234-5678-7abc-8def-0123456789ac'::uuid),
      ('018f1234-5678-7abc-8def-0123456789ac'::uuid)
),
duplicate_check AS (
    SELECT pg_catalog.count(*) <> pg_catalog.count(DISTINCT allocation_id) AS rejected
    FROM duplicate_fact_probe
),
checks AS (
    SELECT
      (SELECT pg_catalog.octet_length(preimage) = 483
              AND pg_catalog.encode(sha256, 'hex') =
                  'd63b81897623e6076bdc8dcfa44c6361aa2ef57adf163f28e52bdffc440e9eb4'
       FROM allocation_digests WHERE kind = 'v3')
      AND
      (SELECT pg_catalog.encode(sha256, 'hex') =
                  'b96948d8d1f727daa442e1b038020e018bc992cc20be0897dff64befdc3d1714'
       FROM allocation_set_digests WHERE set_name = 'single')
      AND
      (SELECT pg_catalog.encode(sha256, 'hex') =
                  'b5236bb17040857e5dd27745cb4597bd0c3929a4bc26fd98f7fde8374e293e36'
       FROM allocation_set_digests WHERE set_name = 'empty')
      AND
      (SELECT pg_catalog.octet_length(preimage) = 293
              AND pg_catalog.encode(sha256, 'hex') =
                  '85a9eca350e810f7d767ca0124618840a107ba45c6bb2e8976b07e3a216024c2'
       FROM fact_digests WHERE fact_name = 'v3')
      AND
      (SELECT pg_catalog.octet_length(preimage) = 276
              AND pg_catalog.encode(sha256, 'hex') =
                  'abd3b7c3e48b007720b6a0d0874d859aad4c33134496aa14c2c96d7b7bf97f08'
       FROM fact_digests WHERE fact_name = 'v1')
      AND
      (SELECT pg_catalog.octet_length(preimage) = 172
              AND pg_catalog.encode(sha256, 'hex') =
                  '3f0c8795a610bc486641fa77601a6f2ffc784a3d9b79bc0c13ecf13db3adbbcc'
       FROM transaction_set_digests WHERE set_name = 'single')
      AND
      (SELECT pg_catalog.octet_length(preimage) = 208
              AND pg_catalog.encode(sha256, 'hex') =
                  'fa566a8327ee80d6644110e3579584600f683c3dc635b552f0a8fd3fb647b8e7'
       FROM transaction_set_digests WHERE set_name = 'mixed')
      AND
      (SELECT pg_catalog.octet_length(preimage) = 124
              AND pg_catalog.encode(sha256, 'hex') =
                  'c294b5deabff74f2b47da5a97463d04febc623d57ef6720d5f6aea7b0389efd6'
       FROM transaction_set_digests WHERE set_name = 'empty')
      AND (SELECT fact_names = 'v3,v1' FROM mixed_order)
      AND
      (SELECT good.sha256 <> mutated.sha256
       FROM fact_digests AS good
       JOIN fact_digests AS mutated ON mutated.fact_name = 'v3_mutated'
       WHERE good.fact_name = 'v3')
      AND (SELECT rejected FROM duplicate_check)
      AS valid
)
SELECT 'SCHEMA56_TRANSACTION_PROJECTION_GOLDEN_OK|' ||
       (1 / CASE WHEN valid THEN 1 ELSE 0 END)::text
FROM checks;

ROLLBACK;
