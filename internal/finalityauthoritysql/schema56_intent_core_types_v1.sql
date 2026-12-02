-- Schema56 source unit: shared authority identifier and digest domains.
-- It must be installed after schema56_authority_identity_foundation_v1.sql in
-- the same migration transaction. It creates no runtime grant or data row.

SET LOCAL search_path = pg_catalog;
SET LOCAL check_function_bodies = on;
SET LOCAL ROLE w2cpay_fa_intent_owner;

CREATE DOMAIN w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 AS text
  CHECK (
    pg_catalog.length(VALUE) BETWEEN 3 AND 128
    AND VALUE ~ '^[a-z0-9][a-z0-9._:-]+$'
  );

CREATE DOMAIN w2cpay_finality_anchor_witness_intent_pg_v2.digest64_v2 AS text
  CHECK (VALUE ~ '^[0-9a-f]{64}$');

CREATE DOMAIN w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 AS text
  CHECK (
    VALUE ~ '^[0-9a-f]{64}$'
    AND VALUE <> pg_catalog.repeat('0', 64)
  );

REVOKE ALL ON DOMAIN
  w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2,
  w2cpay_finality_anchor_witness_intent_pg_v2.digest64_v2,
  w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2
FROM PUBLIC;

GRANT USAGE ON SCHEMA w2cpay_finality_anchor_witness_intent_pg_v2
TO w2cpay_fa_workflow_owner;

GRANT USAGE ON DOMAIN
  w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2,
  w2cpay_finality_anchor_witness_intent_pg_v2.digest64_v2,
  w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2
TO w2cpay_fa_workflow_owner;
