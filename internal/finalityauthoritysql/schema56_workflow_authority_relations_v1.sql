-- Schema56 source unit: owner-only workflow authority relations.
-- It must be installed after schema56_intent_core_types_v1.sql in the same
-- migration transaction. No LOGIN role receives schema or relation access.

SET LOCAL search_path = pg_catalog;
SET LOCAL check_function_bodies = on;
SET LOCAL ROLE w2cpay_fa_workflow_owner;

CREATE TABLE w2cpay_finality_anchor_witness_workflow_authority_pg_v2.runtime_bindings (
  database_role name PRIMARY KEY,
  business_root_id w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 NOT NULL UNIQUE,
  runtime_mode text NOT NULL CHECK (runtime_mode = 'WORKFLOW_AUTHORITY'),
  active boolean NOT NULL DEFAULT true
);

CREATE TABLE w2cpay_finality_anchor_witness_workflow_authority_pg_v2.finality_journal_projections (
  business_root_id w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 NOT NULL,
  aggregate_id w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 NOT NULL,
  aggregate_version bigint NOT NULL CHECK (aggregate_version BETWEEN 1 AND 9223372036854775807),
  aggregate_state_sha256 w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  PRIMARY KEY (business_root_id, aggregate_id)
);

CREATE TABLE w2cpay_finality_anchor_witness_workflow_authority_pg_v2.workflow_effect_receipts (
  effect_id w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 PRIMARY KEY,
  business_root_id w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 NOT NULL,
  intent_id w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 NOT NULL UNIQUE,
  durable_intent_sha256 w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  mutation_request_sha256 w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  payload_sha256 w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  record_sha256 w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  stored_consumption_outcome_sha256 w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  consumed_fence_sha256 w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  target_aggregate_id w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 NOT NULL,
  previous_aggregate_version bigint NOT NULL CHECK (previous_aggregate_version >= 1),
  previous_aggregate_state_sha256 w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  applied_aggregate_version bigint NOT NULL,
  applied_aggregate_state_sha256 w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  applied_at timestamp with time zone NOT NULL,
  receipt_raw bytea NOT NULL CHECK (pg_catalog.octet_length(receipt_raw) BETWEEN 2 AND 32768),
  receipt_sha256 w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  UNIQUE (business_root_id, target_aggregate_id, applied_aggregate_version),
  UNIQUE (effect_id, receipt_sha256),
  CHECK (applied_aggregate_version = previous_aggregate_version + 1),
  CHECK (applied_at >= '0001-01-01 00:00:00+00'::timestamp with time zone),
  CHECK (applied_at < '10000-01-01 00:00:00+00'::timestamp with time zone),
  CHECK (
    receipt_sha256 = pg_catalog.encode(public.digest(receipt_raw, 'sha256'), 'hex')
  )
);

CREATE TABLE w2cpay_finality_anchor_witness_workflow_authority_pg_v2.consumer_outbox_acks (
  outbox_id w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 PRIMARY KEY,
  effect_id w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL UNIQUE,
  receipt_sha256 w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  acknowledged_at timestamp with time zone NOT NULL,
  FOREIGN KEY (effect_id, receipt_sha256)
    REFERENCES w2cpay_finality_anchor_witness_workflow_authority_pg_v2.workflow_effect_receipts (
      effect_id,
      receipt_sha256
    )
    ON DELETE RESTRICT,
  CHECK (acknowledged_at >= '0001-01-01 00:00:00+00'::timestamp with time zone),
  CHECK (acknowledged_at < '10000-01-01 00:00:00+00'::timestamp with time zone)
);

CREATE FUNCTION
w2cpay_finality_anchor_witness_workflow_authority_pg_v2._deny_permanent_fact_change_v1()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
BEGIN
  RAISE EXCEPTION USING ERRCODE = 'P2302',
    MESSAGE = 'workflow authority permanent fact is immutable';
END
$function$;

CREATE TRIGGER immutable_workflow_effect_receipts
BEFORE UPDATE OR DELETE
ON w2cpay_finality_anchor_witness_workflow_authority_pg_v2.workflow_effect_receipts
FOR EACH ROW
EXECUTE FUNCTION w2cpay_finality_anchor_witness_workflow_authority_pg_v2._deny_permanent_fact_change_v1();

CREATE TRIGGER no_truncate_workflow_effect_receipts
BEFORE TRUNCATE
ON w2cpay_finality_anchor_witness_workflow_authority_pg_v2.workflow_effect_receipts
FOR EACH STATEMENT
EXECUTE FUNCTION w2cpay_finality_anchor_witness_workflow_authority_pg_v2._deny_permanent_fact_change_v1();

CREATE TRIGGER immutable_consumer_outbox_acks
BEFORE UPDATE OR DELETE
ON w2cpay_finality_anchor_witness_workflow_authority_pg_v2.consumer_outbox_acks
FOR EACH ROW
EXECUTE FUNCTION w2cpay_finality_anchor_witness_workflow_authority_pg_v2._deny_permanent_fact_change_v1();

CREATE TRIGGER no_truncate_consumer_outbox_acks
BEFORE TRUNCATE
ON w2cpay_finality_anchor_witness_workflow_authority_pg_v2.consumer_outbox_acks
FOR EACH STATEMENT
EXECUTE FUNCTION w2cpay_finality_anchor_witness_workflow_authority_pg_v2._deny_permanent_fact_change_v1();

REVOKE ALL ON TABLE
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2.runtime_bindings,
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2.finality_journal_projections,
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2.workflow_effect_receipts,
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2.consumer_outbox_acks
FROM PUBLIC;

REVOKE ALL ON FUNCTION
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2._deny_permanent_fact_change_v1()
FROM PUBLIC;
