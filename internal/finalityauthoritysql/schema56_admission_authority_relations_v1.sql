-- Schema56 source unit: owner-only consumption admission authority relations.
-- It must be installed after schema56_intent_authority_relations_v1.sql in the
-- same migration transaction. It creates no fixture row or runtime grant.

SET LOCAL search_path = pg_catalog;
SET LOCAL check_function_bodies = on;

SET LOCAL ROLE w2cpay_fa_intent_owner;

GRANT USAGE ON SCHEMA w2cpay_finality_anchor_witness_intent_pg_v2
TO w2cpay_fa_admission_owner;

GRANT USAGE ON DOMAIN
  w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2,
  w2cpay_finality_anchor_witness_intent_pg_v2.digest64_v2,
  w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2
TO w2cpay_fa_admission_owner;

GRANT REFERENCES ON TABLE
  w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents
TO w2cpay_fa_admission_owner;

-- The Admission runtime facade validates and locks the immutable Intent facts
-- before it composes the exact ledger mutation. These are read-only owner
-- dependencies; the Admission owner receives no Intent write privilege.
GRANT SELECT ON TABLE
  w2cpay_finality_anchor_witness_intent_pg_v2.policy_roots,
  w2cpay_finality_anchor_witness_intent_pg_v2.endpoint_manifests,
  w2cpay_finality_anchor_witness_intent_pg_v2.effect_authorizations,
  w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents
TO w2cpay_fa_admission_owner;

GRANT EXECUTE ON FUNCTION
  w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(bytea)
TO w2cpay_fa_admission_owner;

SET LOCAL ROLE w2cpay_fa_admission_owner;

CREATE TABLE w2cpay_finality_anchor_witness_admission_pg_v2.runtime_bindings (
  database_role name PRIMARY KEY,
  principal_id
    w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 NOT NULL,
  runtime_mode text NOT NULL CHECK (runtime_mode = 'ADMISSION'),
  active boolean NOT NULL DEFAULT true,
  UNIQUE (principal_id, runtime_mode)
);

CREATE TABLE w2cpay_finality_anchor_witness_admission_pg_v2.consumption_journals (
  intent_id
    w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 PRIMARY KEY,
  durable_intent_sha256
    w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  locked_intent_sha256
    w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  effect_id
    w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL UNIQUE,
  principal_id
    w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 NOT NULL,
  state_namespace
    w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 NOT NULL,
  operation text NOT NULL CHECK (operation IN ('prepare', 'finalize')),
  idempotency_key
    w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 NOT NULL,
  mutation_request_sha256
    w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  endpoint_policy_sha256
    w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  policy_revision bigint NOT NULL
    CHECK (policy_revision BETWEEN 1 AND 9223372036854775807),
  record_raw bytea NOT NULL
    CHECK (pg_catalog.octet_length(record_raw) BETWEEN 2 AND 262144),
  record_sha256
    w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  verified_at timestamp with time zone NOT NULL,
  valid_through timestamp with time zone NOT NULL,
  admitted_at timestamp with time zone NOT NULL,
  outcome_sha256
    w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  UNIQUE (principal_id, idempotency_key),
  UNIQUE (intent_id, state_namespace, record_sha256),
  UNIQUE (intent_id, effect_id, record_sha256, policy_revision),
  UNIQUE (intent_id, effect_id, record_sha256, outcome_sha256),
  FOREIGN KEY (intent_id, effect_id, principal_id, idempotency_key)
    REFERENCES w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents (
      intent_id,
      effect_id,
      principal_id,
      idempotency_key
    )
    ON DELETE RESTRICT,
  CHECK (
    record_sha256 =
      w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(record_raw)
  ),
  CHECK (verified_at <= admitted_at AND admitted_at < valid_through)
);

CREATE TABLE
w2cpay_finality_anchor_witness_admission_pg_v2.effect_consumption_tombstones (
  effect_id
    w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 PRIMARY KEY,
  intent_id
    w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 NOT NULL UNIQUE,
  record_sha256
    w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  outcome_sha256
    w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  FOREIGN KEY (intent_id, effect_id, record_sha256, outcome_sha256)
    REFERENCES w2cpay_finality_anchor_witness_admission_pg_v2.consumption_journals (
      intent_id,
      effect_id,
      record_sha256,
      outcome_sha256
    )
    ON DELETE RESTRICT
);

CREATE TABLE
w2cpay_finality_anchor_witness_admission_pg_v2.state_transition_associations (
  intent_id
    w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 PRIMARY KEY,
  state_namespace
    w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 NOT NULL,
  before_state_raw bytea NOT NULL
    CHECK (pg_catalog.octet_length(before_state_raw) BETWEEN 2 AND 262144),
  before_state_sha256
    w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  after_state_raw bytea NOT NULL
    CHECK (pg_catalog.octet_length(after_state_raw) BETWEEN 2 AND 262144),
  after_state_sha256
    w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  record_sha256
    w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  UNIQUE (state_namespace, after_state_sha256),
  UNIQUE (intent_id, before_state_sha256, after_state_sha256, record_sha256),
  FOREIGN KEY (intent_id, state_namespace, record_sha256)
    REFERENCES w2cpay_finality_anchor_witness_admission_pg_v2.consumption_journals (
      intent_id,
      state_namespace,
      record_sha256
    )
    ON DELETE RESTRICT,
  CHECK (
    before_state_sha256 =
      w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(before_state_raw)
  ),
  CHECK (
    after_state_sha256 =
      w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(after_state_raw)
  )
);

CREATE TABLE w2cpay_finality_anchor_witness_admission_pg_v2.consumer_outbox (
  outbox_id
    w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 PRIMARY KEY,
  intent_id
    w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 NOT NULL UNIQUE,
  effect_id
    w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL UNIQUE,
  record_sha256
    w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  policy_revision bigint NOT NULL
    CHECK (policy_revision BETWEEN 1 AND 9223372036854775807),
  before_state_sha256
    w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  after_state_sha256
    w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  payload_raw bytea NOT NULL
    CHECK (pg_catalog.octet_length(payload_raw) BETWEEN 2 AND 262144),
  payload_sha256
    w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  FOREIGN KEY (intent_id, effect_id, record_sha256, policy_revision)
    REFERENCES w2cpay_finality_anchor_witness_admission_pg_v2.consumption_journals (
      intent_id,
      effect_id,
      record_sha256,
      policy_revision
    )
    ON DELETE RESTRICT,
  FOREIGN KEY (intent_id, before_state_sha256, after_state_sha256, record_sha256)
    REFERENCES
      w2cpay_finality_anchor_witness_admission_pg_v2.state_transition_associations (
        intent_id,
        before_state_sha256,
        after_state_sha256,
        record_sha256
      )
    ON DELETE RESTRICT,
  CHECK (
    payload_sha256 =
      w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(payload_raw)
  )
);

CREATE TABLE
w2cpay_finality_anchor_witness_admission_pg_v2.effect_consumer_authorities (
  effect_id
    w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 PRIMARY KEY,
  intent_id
    w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 NOT NULL UNIQUE,
  outbox_id
    w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 NOT NULL UNIQUE,
  payload_raw bytea NOT NULL
    CHECK (pg_catalog.octet_length(payload_raw) BETWEEN 2 AND 262144),
  payload_sha256
    w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  FOREIGN KEY (intent_id, effect_id)
    REFERENCES w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents (
      intent_id,
      effect_id
    )
    ON DELETE RESTRICT,
  CHECK (
    payload_sha256 =
      w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(payload_raw)
  )
);

CREATE TYPE
w2cpay_finality_anchor_witness_admission_pg_v2.stored_consumption_snapshot_v2 AS (
  schema_name text,
  intent_id text,
  durable_intent_sha256 text,
  intent_sha256 text,
  effect_id text,
  principal_id text,
  state_namespace text,
  operation text,
  idempotency_key text,
  mutation_request_sha256 text,
  endpoint_policy_sha256 text,
  policy_revision bigint,
  record_raw bytea,
  record_sha256 text,
  before_state_raw bytea,
  before_state_sha256 text,
  after_state_raw bytea,
  after_state_sha256 text,
  outbox_id text,
  outbox_intent_id text,
  outbox_effect_id text,
  outbox_record_sha256 text,
  outbox_policy_revision bigint,
  outbox_before_state_sha256 text,
  outbox_after_state_sha256 text,
  outbox_payload_raw bytea,
  outbox_payload_sha256 text,
  verified_at text,
  valid_through text,
  admitted_at text,
  outcome_sha256 text
);

CREATE FUNCTION w2cpay_finality_anchor_witness_admission_pg_v2._deny_fact_change_v2()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SET search_path = pg_catalog
AS $function$
BEGIN
  RAISE EXCEPTION USING ERRCODE = '55000',
    MESSAGE = 'authoritative consumption fact is immutable';
END
$function$;

CREATE TRIGGER immutable_consumption_journals
BEFORE UPDATE OR DELETE
ON w2cpay_finality_anchor_witness_admission_pg_v2.consumption_journals
FOR EACH ROW
EXECUTE FUNCTION w2cpay_finality_anchor_witness_admission_pg_v2._deny_fact_change_v2();
CREATE TRIGGER no_truncate_consumption_journals
BEFORE TRUNCATE
ON w2cpay_finality_anchor_witness_admission_pg_v2.consumption_journals
FOR EACH STATEMENT
EXECUTE FUNCTION w2cpay_finality_anchor_witness_admission_pg_v2._deny_fact_change_v2();

CREATE TRIGGER immutable_effect_consumption_tombstones
BEFORE UPDATE OR DELETE
ON w2cpay_finality_anchor_witness_admission_pg_v2.effect_consumption_tombstones
FOR EACH ROW
EXECUTE FUNCTION w2cpay_finality_anchor_witness_admission_pg_v2._deny_fact_change_v2();
CREATE TRIGGER no_truncate_effect_consumption_tombstones
BEFORE TRUNCATE
ON w2cpay_finality_anchor_witness_admission_pg_v2.effect_consumption_tombstones
FOR EACH STATEMENT
EXECUTE FUNCTION w2cpay_finality_anchor_witness_admission_pg_v2._deny_fact_change_v2();

CREATE TRIGGER immutable_state_transition_associations
BEFORE UPDATE OR DELETE
ON w2cpay_finality_anchor_witness_admission_pg_v2.state_transition_associations
FOR EACH ROW
EXECUTE FUNCTION w2cpay_finality_anchor_witness_admission_pg_v2._deny_fact_change_v2();
CREATE TRIGGER no_truncate_state_transition_associations
BEFORE TRUNCATE
ON w2cpay_finality_anchor_witness_admission_pg_v2.state_transition_associations
FOR EACH STATEMENT
EXECUTE FUNCTION w2cpay_finality_anchor_witness_admission_pg_v2._deny_fact_change_v2();

CREATE TRIGGER immutable_consumer_outbox
BEFORE UPDATE OR DELETE
ON w2cpay_finality_anchor_witness_admission_pg_v2.consumer_outbox
FOR EACH ROW
EXECUTE FUNCTION w2cpay_finality_anchor_witness_admission_pg_v2._deny_fact_change_v2();
CREATE TRIGGER no_truncate_consumer_outbox
BEFORE TRUNCATE
ON w2cpay_finality_anchor_witness_admission_pg_v2.consumer_outbox
FOR EACH STATEMENT
EXECUTE FUNCTION w2cpay_finality_anchor_witness_admission_pg_v2._deny_fact_change_v2();

CREATE TRIGGER immutable_effect_consumer_authorities
BEFORE UPDATE OR DELETE
ON w2cpay_finality_anchor_witness_admission_pg_v2.effect_consumer_authorities
FOR EACH ROW
EXECUTE FUNCTION w2cpay_finality_anchor_witness_admission_pg_v2._deny_fact_change_v2();
CREATE TRIGGER no_truncate_effect_consumer_authorities
BEFORE TRUNCATE
ON w2cpay_finality_anchor_witness_admission_pg_v2.effect_consumer_authorities
FOR EACH STATEMENT
EXECUTE FUNCTION w2cpay_finality_anchor_witness_admission_pg_v2._deny_fact_change_v2();

REVOKE ALL ON TABLE
  w2cpay_finality_anchor_witness_admission_pg_v2.runtime_bindings,
  w2cpay_finality_anchor_witness_admission_pg_v2.consumption_journals,
  w2cpay_finality_anchor_witness_admission_pg_v2.effect_consumption_tombstones,
  w2cpay_finality_anchor_witness_admission_pg_v2.state_transition_associations,
  w2cpay_finality_anchor_witness_admission_pg_v2.consumer_outbox,
  w2cpay_finality_anchor_witness_admission_pg_v2.effect_consumer_authorities
FROM PUBLIC;

REVOKE ALL ON TYPE
  w2cpay_finality_anchor_witness_admission_pg_v2.stored_consumption_snapshot_v2
FROM PUBLIC;

REVOKE ALL ON FUNCTION
  w2cpay_finality_anchor_witness_admission_pg_v2._deny_fact_change_v2()
FROM PUBLIC;
