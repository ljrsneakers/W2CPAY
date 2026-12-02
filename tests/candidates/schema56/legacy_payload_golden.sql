\set ON_ERROR_STOP on

BEGIN ISOLATION LEVEL SERIALIZABLE READ ONLY;

WITH base_fields(payload_name, ordinal, value) AS (
    VALUES
      ('V28_ORIGINAL', 1, pg_catalog.convert_to('W2CPAY_LEGACY_V28_PAYMENT_PAID_PAYLOAD_ORIGINAL_V1', 'UTF8') || pg_catalog.decode('00', 'hex')),
      ('V28_ORIGINAL', 2, pg_catalog.int2send(1::smallint)),
      ('V28_ORIGINAL', 3, pg_catalog.convert_to('pi_01K00000000000000000000000', 'UTF8')),
      ('V28_ORIGINAL', 4, pg_catalog.convert_to('inv_01K00000000000000000000000', 'UTF8')),
      ('V28_ORIGINAL', 5, pg_catalog.convert_to('ORDER-20260804-0001', 'UTF8')),
      ('V28_ORIGINAL', 6, pg_catalog.convert_to('PAID', 'UTF8')),
      ('V28_ORIGINAL', 7, pg_catalog.int8send(4::bigint)),
      ('V28_ORIGINAL', 8, pg_catalog.convert_to('TRON', 'UTF8')),
      ('V28_ORIGINAL', 9, pg_catalog.convert_to('USDT', 'UTF8')),
      ('V28_ORIGINAL', 10, pg_catalog.convert_to('TXLAQ63Xg1NAzckPwKHvzw7CSEmLMEqcdj', 'UTF8')),
      ('V28_ORIGINAL', 11, pg_catalog.convert_to('TJRabPrwbZy45sbavfcjinPJC18kjpRTv8', 'UTF8')),
      ('V28_ORIGINAL', 12, pg_catalog.convert_to('130000700', 'UTF8')),
      ('V28_ORIGINAL', 13, pg_catalog.convert_to('130000700', 'UTF8')),
      ('V28_ORIGINAL', 14, pg_catalog.decode(repeat('11', 32), 'hex')),
      ('V28_ORIGINAL', 15, pg_catalog.int4send(3)),
      ('V28_ORIGINAL', 16, pg_catalog.int8send(123456789::bigint)),
      ('V28_ORIGINAL', 17, pg_catalog.int8send(1700000000123456::bigint)),
      ('V28_ORIGINAL', 18, pg_catalog.int8send(1700000060123456::bigint)),

      ('V28_FUNDING', 1, pg_catalog.convert_to('W2CPAY_LEGACY_V28_PAYMENT_PAID_PAYLOAD_FUNDING_FACT_V1', 'UTF8') || pg_catalog.decode('00', 'hex')),
      ('V28_FUNDING', 2, pg_catalog.int2send(1::smallint)),
      ('V28_FUNDING', 3, pg_catalog.convert_to('pi_01K00000000000000000000000', 'UTF8')),
      ('V28_FUNDING', 4, pg_catalog.convert_to('inv_01K00000000000000000000000', 'UTF8')),
      ('V28_FUNDING', 5, pg_catalog.convert_to('ORDER-20260804-0001', 'UTF8')),
      ('V28_FUNDING', 6, pg_catalog.convert_to('PAID', 'UTF8')),
      ('V28_FUNDING', 7, pg_catalog.convert_to('EXACT', 'UTF8')),
      ('V28_FUNDING', 8, pg_catalog.int8send(4::bigint)),
      ('V28_FUNDING', 9, pg_catalog.convert_to('TRON', 'UTF8')),
      ('V28_FUNDING', 10, pg_catalog.convert_to('USDT', 'UTF8')),
      ('V28_FUNDING', 11, pg_catalog.convert_to('TXLAQ63Xg1NAzckPwKHvzw7CSEmLMEqcdj', 'UTF8')),
      ('V28_FUNDING', 12, pg_catalog.convert_to('TJRabPrwbZy45sbavfcjinPJC18kjpRTv8', 'UTF8')),
      ('V28_FUNDING', 13, pg_catalog.convert_to('130000700', 'UTF8')),
      ('V28_FUNDING', 14, pg_catalog.convert_to('130000700', 'UTF8')),
      ('V28_FUNDING', 15, pg_catalog.decode(repeat('11', 32), 'hex')),
      ('V28_FUNDING', 16, pg_catalog.int4send(3)),
      ('V28_FUNDING', 17, pg_catalog.int8send(123456789::bigint)),
      ('V28_FUNDING', 18, pg_catalog.int8send(1700000000123456::bigint)),
      ('V28_FUNDING', 19, pg_catalog.int8send(1700000060123456::bigint)),

      ('V29_MANUAL_REVIEW', 1, pg_catalog.convert_to('W2CPAY_SCHEMA56_LEGACY_V29_MANUAL_REVIEW_PAYLOAD_V1', 'UTF8') || pg_catalog.decode('00', 'hex')),
      ('V29_MANUAL_REVIEW', 2, pg_catalog.int4send(1)),
      ('V29_MANUAL_REVIEW', 3, pg_catalog.decode('01', 'hex')),
      ('V29_MANUAL_REVIEW', 4, pg_catalog.convert_to('pi_01K00000000000000000000000', 'UTF8')),
      ('V29_MANUAL_REVIEW', 5, pg_catalog.convert_to('inv_01K00000000000000000000000', 'UTF8')),
      ('V29_MANUAL_REVIEW', 6, pg_catalog.convert_to('W2C-20260804-0001', 'UTF8')),
      ('V29_MANUAL_REVIEW', 7, pg_catalog.convert_to('MANUAL_REVIEW', 'UTF8')),
      ('V29_MANUAL_REVIEW', 8, pg_catalog.int8send(7::bigint)),
      ('V29_MANUAL_REVIEW', 9, pg_catalog.convert_to('TRON', 'UTF8')),
      ('V29_MANUAL_REVIEW', 10, pg_catalog.convert_to('USDT', 'UTF8')),
      ('V29_MANUAL_REVIEW', 11, pg_catalog.convert_to('TXLAQ63Xg1NAzckPwKHvzw7CSEmLMEqcdj', 'UTF8')),
      ('V29_MANUAL_REVIEW', 12, pg_catalog.convert_to('TJRabPrwbZy45sbavfcjinPJC18kjpRTv8', 'UTF8')),
      ('V29_MANUAL_REVIEW', 13, pg_catalog.convert_to('100000000', 'UTF8')),
      ('V29_MANUAL_REVIEW', 14, pg_catalog.convert_to('100000000', 'UTF8')),
      ('V29_MANUAL_REVIEW', 15, pg_catalog.convert_to('100000000', 'UTF8')),
      ('V29_MANUAL_REVIEW', 16, pg_catalog.int8send(1785823628123456::bigint)),
      ('V29_MANUAL_REVIEW', 17, pg_catalog.decode('01', 'hex')),
      ('V29_MANUAL_REVIEW', 18, pg_catalog.convert_to('pfr_018f123456787abc8def0123456789ac', 'UTF8')),
      ('V29_MANUAL_REVIEW', 19, pg_catalog.convert_to('ADDITIONAL_EXACT_TRANSFER', 'UTF8')),
      ('V29_MANUAL_REVIEW', 20, pg_catalog.convert_to('V29_ADDITIONAL_EXACT_TRANSFER', 'UTF8')),
      ('V29_MANUAL_REVIEW', 21, pg_catalog.uuid_send('018f1234-5678-7abc-8def-0123456789ad'::uuid)),
      ('V29_MANUAL_REVIEW', 22, pg_catalog.int8send(6::bigint)),
      ('V29_MANUAL_REVIEW', 23, pg_catalog.convert_to('PENDING', 'UTF8')),
      ('V29_MANUAL_REVIEW', 24, pg_catalog.int8send(1785823680654321::bigint)),
      ('V29_MANUAL_REVIEW', 25, pg_catalog.decode('00', 'hex')),
      ('V29_MANUAL_REVIEW', 26, pg_catalog.convert_to('NO_DELIVERY_ATTEMPT_OBSERVED', 'UTF8')),
      ('V29_MANUAL_REVIEW', 27, pg_catalog.decode('000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f', 'hex')),
      ('V29_MANUAL_REVIEW', 28, pg_catalog.convert_to('case_018f123456787abc8def0123456789ae', 'UTF8'))
),
published_fields(payload_name, ordinal, value, is_null) AS (
    SELECT
        'V29_MANUAL_REVIEW_PUBLISHED',
        ordinal,
        CASE ordinal
            WHEN 23 THEN pg_catalog.convert_to('PUBLISHED', 'UTF8')
            WHEN 24 THEN ''::bytea
            WHEN 25 THEN pg_catalog.decode('01', 'hex')
            WHEN 26 THEN pg_catalog.convert_to('REMOTE_DELIVERY_CANNOT_BE_EXCLUDED', 'UTF8')
            ELSE value
        END,
        ordinal = 24
    FROM base_fields
    WHERE payload_name = 'V29_MANUAL_REVIEW'
),
fields(payload_name, ordinal, value, is_null) AS (
    SELECT payload_name, ordinal, value, false FROM base_fields
    UNION ALL
    SELECT * FROM published_fields
),
preimages AS (
    SELECT payload_name,
           count(*)::integer AS field_count,
           pg_catalog.string_agg(
               CASE WHEN is_null
                    THEN pg_catalog.decode('ffffffff', 'hex')
                    ELSE pg_catalog.int4send(pg_catalog.octet_length(value)) || value
               END,
               ''::bytea ORDER BY ordinal
           ) AS preimage
    FROM fields
    GROUP BY payload_name
),
checks AS (
    SELECT
      (SELECT field_count = 18
              AND pg_catalog.octet_length(preimage) = 369
              AND pg_catalog.encode(public.digest(preimage, 'sha256'), 'hex') =
                  '3257329f5840efe2f07497ffd96533f1a6e59c24d79a43a803cefd2d3645f586'
       FROM preimages WHERE payload_name = 'V28_ORIGINAL')
      AND
      (SELECT field_count = 19
              AND pg_catalog.octet_length(preimage) = 382
              AND pg_catalog.encode(public.digest(preimage, 'sha256'), 'hex') =
                  '8d7dc3f697286569f003f5c6d344d6c22eaec065c986f226c3fac18a50f72fc2'
       FROM preimages WHERE payload_name = 'V28_FUNDING')
      AND
      (SELECT field_count = 28
              AND pg_catalog.octet_length(preimage) = 605
              AND pg_catalog.encode(public.digest(preimage, 'sha256'), 'hex') =
                  'f755bf7983f594b1eb3d8f18512a72d60c0d2815083ae3695a3f2f6fa3ba80e2'
       FROM preimages WHERE payload_name = 'V29_MANUAL_REVIEW')
      AND
      (SELECT field_count = 28
              AND pg_catalog.octet_length(preimage) = 605
              AND pg_catalog.encode(public.digest(preimage, 'sha256'), 'hex') =
                  'f42393b9ab7c7320e7b77368e453f7380a589cee8e3c5a91ef5a660b22f44e0c'
       FROM preimages WHERE payload_name = 'V29_MANUAL_REVIEW_PUBLISHED') AS valid
)
SELECT 'SCHEMA56_LEGACY_PAYLOAD_GOLDEN_OK|' ||
       (1 / CASE WHEN valid THEN 1 ELSE 0 END)::text
FROM checks;

ROLLBACK;
