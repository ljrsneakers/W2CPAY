\set ON_ERROR_STOP on
BEGIN;

-- Pure cross-language golden vector. No business facts or persistent functions.
CREATE TEMP TABLE sql072_fields(
 ordinal integer PRIMARY KEY CHECK(ordinal BETWEEN 1 AND 18),
 field_name text UNIQUE NOT NULL,
 field_value text NOT NULL
) ON COMMIT DROP;
INSERT INTO sql072_fields VALUES
(1,'invoice','55000000-0000-7000-8000-000000000001'),
(2,'intent','55000000-0000-7000-8000-000000000002'),
(3,'reservation','55000000-0000-7000-8000-000000000003'),
(4,'wallet','55000000-0000-7000-8000-000000000004'),
(5,'compliance','55000000-0000-7000-8000-000000000005'),
(6,'transaction','55000000-0000-7000-8000-000000000006'),
(7,'provenance','55000000-0000-7000-8000-000000000007'),
(8,'aggregation','55000000-0000-7000-8000-000000000008'),
(9,'promotion','55000000-0000-7000-8000-000000000009'),
(10,'activation','55000000-0000-7000-8000-00000000000a'),
(11,'finality','55000000-0000-7000-8000-00000000000b'),
(12,'policy','55000000-0000-7000-8000-00000000000c'),
(13,'expected','100'),(14,'prior_received','60'),(15,'allocated','40'),
(16,'sequence','2'),(17,'eligibility_class','IN_WINDOW'),
(18,'assertion_clock','2026-08-02T12:00:00Z');

CREATE TEMP TABLE sql072_result AS
WITH RECURSIVE encoded(ordinal,payload) AS(
 SELECT 0,(convert_to('W2CPAY/M55/V3-FUNDING-EVIDENCE','UTF8')||decode('00','hex'))::bytea
 UNION ALL
 SELECT f.ordinal,e.payload||int8send(octet_length(convert_to(f.field_value,'UTF8')))
        ||convert_to(f.field_value,'UTF8')
 FROM encoded e JOIN sql072_fields f ON f.ordinal=e.ordinal+1
)
SELECT digest(payload,'sha256') AS golden_digest FROM encoded WHERE ordinal=18;

CREATE TEMP TABLE sql072_tamper AS
WITH RECURSIVE variants(tampered_ordinal,ordinal,payload) AS(
 SELECT t.ordinal,0,
  (convert_to('W2CPAY/M55/V3-FUNDING-EVIDENCE','UTF8')||decode('00','hex'))::bytea
 FROM sql072_fields t
 UNION ALL
 SELECT v.tampered_ordinal,f.ordinal,
  v.payload||int8send(octet_length(convert_to(
   CASE WHEN f.ordinal=v.tampered_ordinal THEN f.field_value||'x' ELSE f.field_value END,'UTF8')))
  ||convert_to(CASE WHEN f.ordinal=v.tampered_ordinal THEN f.field_value||'x' ELSE f.field_value END,'UTF8')
 FROM variants v JOIN sql072_fields f ON f.ordinal=v.ordinal+1
)
SELECT tampered_ordinal,digest(payload,'sha256') AS tampered_digest
FROM variants WHERE ordinal=18;

DO $assert$
DECLARE expected constant bytea:=decode('b89dbdf66037c12ab569e8779c9836bd403d43473696986604083b4764fb2857','hex');
BEGIN
 IF (SELECT count(*) FROM sql072_fields)<>18 THEN
  RAISE EXCEPTION 'SQL072 field count/order is incomplete';
 END IF;
 IF (SELECT golden_digest FROM sql072_result)<>expected THEN
  RAISE EXCEPTION 'SQL072 Go/SQL golden digest mismatch: got %',
   encode((SELECT golden_digest FROM sql072_result),'hex');
 END IF;
 IF (SELECT count(*) FROM sql072_tamper)<>18 OR EXISTS(
  SELECT 1 FROM sql072_tamper WHERE tampered_digest=expected
 ) THEN RAISE EXCEPTION 'SQL072 per-field tamper detection failed'; END IF;
END $assert$;

ROLLBACK;
\echo 'SQL072 M55 typed digest Go/SQL golden vector: PASS'
