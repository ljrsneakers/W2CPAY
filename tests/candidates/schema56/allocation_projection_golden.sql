\set ON_ERROR_STOP on

BEGIN ISOLATION LEVEL SERIALIZABLE READ ONLY;

WITH row_fields(ordinal, value) AS (
    VALUES
      (1,  pg_catalog.convert_to('W2CPAY_SCHEMA56_ALLOCATION_PROJECTION_V1', 'UTF8') || pg_catalog.decode('00', 'hex')),
      (2,  pg_catalog.uuid_send('018f1234-5678-7abc-8def-0123456789ac'::uuid)),
      (3,  pg_catalog.uuid_send('018f1234-5678-7abc-8def-0123456789ab'::uuid)),
      (4,  pg_catalog.uuid_send('018f1234-5678-7abc-8def-0123456789ad'::uuid)),
      (5,  pg_catalog.convert_to('TRON', 'UTF8')),
      (6,  pg_catalog.decode(repeat('11', 32), 'hex')),
      (7,  pg_catalog.int4send(3)),
      (8,  pg_catalog.convert_to('1000000', 'UTF8')),
      (9,  pg_catalog.convert_to('CUMULATIVE_ATOMIC', 'UTF8')),
      (10, pg_catalog.convert_to('CONFIRMED', 'UTF8')),
      (11, pg_catalog.int2send(2::smallint)),
      (12, pg_catalog.uuid_send('018f1234-5678-7abc-8def-0123456789ae'::uuid)),
      (13, NULL::bytea),
      (14, pg_catalog.uuid_send('018f1234-5678-7abc-8def-0123456789af'::uuid)),
      (15, pg_catalog.uuid_send('018f1234-5678-7abc-8def-0123456789b0'::uuid)),
      (16, NULL::bytea),
      (17, pg_catalog.int8send(1700000000123456::bigint)),
      (18, pg_catalog.int8send(7::bigint)),
      (19, pg_catalog.convert_to('IN_WINDOW', 'UTF8')),
      (20, pg_catalog.decode('000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f', 'hex')),
      (21, pg_catalog.decode('202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f', 'hex')),
      (22, pg_catalog.int2send(3::smallint)),
      (23, pg_catalog.uuid_send('018f1234-5678-7abc-8def-0123456789ad'::uuid)),
      (24, pg_catalog.uuid_send('018f1234-5678-7abc-8def-0123456789b2'::uuid)),
      (25, pg_catalog.uuid_send('018f1234-5678-7abc-8def-0123456789b3'::uuid)),
      (26, pg_catalog.uuid_send('018f1234-5678-7abc-8def-0123456789b4'::uuid)),
      (27, pg_catalog.int8send(1700000000000000::bigint))
),
row_actual AS (
    SELECT pg_catalog.string_agg(
        CASE WHEN value IS NULL
             THEN pg_catalog.decode('ffffffff', 'hex')
             ELSE pg_catalog.int4send(pg_catalog.octet_length(value)) || value
        END,
        ''::bytea ORDER BY ordinal
    ) AS preimage
    FROM row_fields
),
row_expected AS (
    SELECT pg_catalog.decode(
      '000000295732435041595f534348454d4135365f414c4c4f434154494f4e5f50524f4a454354494f4e5f56310000000010018f123456787abc8def0123456789ac00000010018f123456787abc8def0123456789ab00000010018f123456787abc8def0123456789ad0000000454524f4e000000201111111111111111111111111111111111111111111111111111111111111111000000040000000300000007313030303030300000001143554d554c41544956455f41544f4d494300000009434f4e4649524d454400000002000200000010018f123456787abc8def0123456789aeffffffff00000010018f123456787abc8def0123456789af00000010018f123456787abc8def0123456789b0ffffffff0000000800060a241820224000000008000000000000000700000009494e5f57494e444f5700000020000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f00000020202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f00000002000300000010018f123456787abc8def0123456789ad00000010018f123456787abc8def0123456789b200000010018f123456787abc8def0123456789b300000010018f123456787abc8def0123456789b40000000800060a24181e4000',
      'hex'
    ) AS preimage
),
row_digest AS (
    SELECT actual.preimage,
           public.digest(actual.preimage, 'sha256') AS sha256
    FROM row_actual AS actual
),
set_fields(ordinal, value) AS (
    SELECT 1, pg_catalog.convert_to('W2CPAY_SCHEMA56_ALLOCATION_SET_PROJECTION_V1', 'UTF8') || pg_catalog.decode('00', 'hex')
    UNION ALL SELECT 2, pg_catalog.uuid_send('018f1234-5678-7abc-8def-0123456789ab'::uuid)
    UNION ALL SELECT 3, pg_catalog.int4send(1)
    UNION ALL SELECT 4, sha256 FROM row_digest
),
set_actual AS (
    SELECT pg_catalog.string_agg(
        pg_catalog.int4send(pg_catalog.octet_length(value)) || value,
        ''::bytea ORDER BY ordinal
    ) AS preimage
    FROM set_fields
),
set_expected AS (
    SELECT pg_catalog.decode(
      '0000002d5732435041595f534348454d4135365f414c4c4f434154494f4e5f5345545f50524f4a454354494f4e5f56310000000010018f123456787abc8def0123456789ab000000040000000100000020d63b81897623e6076bdc8dcfa44c6361aa2ef57adf163f28e52bdffc440e9eb4',
      'hex'
    ) AS preimage
),
empty_fields(ordinal, value) AS (
    VALUES
      (1, pg_catalog.convert_to('W2CPAY_SCHEMA56_ALLOCATION_SET_PROJECTION_V1', 'UTF8') || pg_catalog.decode('00', 'hex')),
      (2, pg_catalog.uuid_send('018f1234-5678-7abc-8def-0123456789ab'::uuid)),
      (3, pg_catalog.int4send(0))
),
empty_actual AS (
    SELECT pg_catalog.string_agg(
        pg_catalog.int4send(pg_catalog.octet_length(value)) || value,
        ''::bytea ORDER BY ordinal
    ) AS preimage
    FROM empty_fields
),
checks AS (
    SELECT
      pg_catalog.octet_length(row_digest.preimage) = 483
      AND row_digest.preimage = row_expected.preimage
      AND pg_catalog.encode(row_digest.sha256, 'hex') =
          'd63b81897623e6076bdc8dcfa44c6361aa2ef57adf163f28e52bdffc440e9eb4'
      AND pg_catalog.octet_length(set_actual.preimage) = 113
      AND set_actual.preimage = set_expected.preimage
      AND pg_catalog.encode(public.digest(set_actual.preimage, 'sha256'), 'hex') =
          'b96948d8d1f727daa442e1b038020e018bc992cc20be0897dff64befdc3d1714'
      AND pg_catalog.octet_length(empty_actual.preimage) = 77
      AND pg_catalog.encode(public.digest(empty_actual.preimage, 'sha256'), 'hex') =
          'b5236bb17040857e5dd27745cb4597bd0c3929a4bc26fd98f7fde8374e293e36'
      AS valid
    FROM row_digest, row_expected, set_actual, set_expected, empty_actual
)
SELECT 'SCHEMA56_ALLOCATION_PROJECTION_GOLDEN_OK|' ||
       (1 / CASE WHEN valid THEN 1 ELSE 0 END)::text
FROM checks;

ROLLBACK;
