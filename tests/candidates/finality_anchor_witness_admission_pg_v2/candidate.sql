\set ON_ERROR_STOP on

-- ISOLATED, NON-PRODUCTION CANDIDATE ONLY.
-- Load witness-intent-pg-v2 first. This file creates authoritative admission
-- fact relations and an owner-only complete-join loader; it grants no runtime
-- authority and contains no dispatch-fence terminal path.

DO $precondition$
BEGIN
  IF to_regnamespace('w2cpay_finality_anchor_witness_intent_pg_v2') IS NULL OR
     to_regnamespace('w2cpay_finality_anchor_witness_dispatch_fence_pg_v2') IS NULL OR
     to_regrole('w2cpay_fa_witness_dispatch_fence_pg_v2_consumer_a') IS NULL OR
     to_regrole('w2cpay_fa_witness_dispatch_fence_pg_v2_consumer_b') IS NULL THEN
    RAISE EXCEPTION 'witness intent and dispatch-fence PG v2 candidates must be loaded first';
  END IF;
END
$precondition$;

DO $roles$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles
                 WHERE rolname = 'w2cpay_fa_witness_admission_pg_v2_owner') THEN
    CREATE ROLE w2cpay_fa_witness_admission_pg_v2_owner
      NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles
                 WHERE rolname = 'w2cpay_fa_witness_admission_pg_v2_runtime_a') THEN
    CREATE ROLE w2cpay_fa_witness_admission_pg_v2_runtime_a
      LOGIN PASSWORD 'candidate-admission-runtime-a-only'
      NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
  END IF;
END
$roles$;

ALTER ROLE w2cpay_fa_witness_admission_pg_v2_owner
  NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
ALTER ROLE w2cpay_fa_witness_admission_pg_v2_runtime_a
  LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;

DROP SCHEMA IF EXISTS w2cpay_finality_anchor_witness_admission_pg_v2 CASCADE;
CREATE SCHEMA w2cpay_finality_anchor_witness_admission_pg_v2
  AUTHORIZATION w2cpay_fa_witness_admission_pg_v2_owner;
REVOKE ALL ON SCHEMA w2cpay_finality_anchor_witness_admission_pg_v2 FROM PUBLIC;

SET ROLE w2cpay_fa_witness_admission_pg_v2_owner;
SET search_path = pg_catalog;

ALTER DEFAULT PRIVILEGES IN SCHEMA w2cpay_finality_anchor_witness_admission_pg_v2
  REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
ALTER DEFAULT PRIVILEGES IN SCHEMA w2cpay_finality_anchor_witness_admission_pg_v2
  REVOKE ALL ON TABLES FROM PUBLIC;

CREATE TABLE w2cpay_finality_anchor_witness_admission_pg_v2.runtime_bindings (
  database_role name PRIMARY KEY,
  principal_id text NOT NULL CHECK (principal_id ~ '^[a-z0-9][a-z0-9._:-]{2,127}$'),
  runtime_mode text NOT NULL CHECK (runtime_mode='ADMISSION'),
  active boolean NOT NULL DEFAULT true,
  UNIQUE(principal_id,runtime_mode)
);
INSERT INTO w2cpay_finality_anchor_witness_admission_pg_v2.runtime_bindings(
  database_role,principal_id,runtime_mode
) VALUES ('w2cpay_fa_witness_admission_pg_v2_runtime_a','principal.candidate','ADMISSION');

-- The base owner supplies the row-lock barrier. The admission owner may read
-- the locked rows for exact comparison but cannot mutate base intent state.
RESET ROLE;
SET ROLE w2cpay_fa_witness_intent_pg_v2_owner;

-- Set-once recovery evidence required before local admission. The base durable
-- row remains immutable except for the protected NULL -> exact Record pin.
ALTER TABLE w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents
  ADD COLUMN IF NOT EXISTS observed_record_raw bytea,
  ADD COLUMN IF NOT EXISTS observed_record_sha256 text;
ALTER TABLE w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents
  DROP CONSTRAINT IF EXISTS durable_intents_observed_record_v2;
ALTER TABLE w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents
  ADD CONSTRAINT durable_intents_observed_record_v2 CHECK (
    (observed_record_raw IS NULL AND observed_record_sha256 IS NULL) OR
    (observed_record_raw IS NOT NULL AND octet_length(observed_record_raw) BETWEEN 2 AND 262144 AND
     observed_record_sha256 = w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(observed_record_raw))
  );

CREATE OR REPLACE FUNCTION w2cpay_finality_anchor_witness_intent_pg_v2._durable_intent_pin_guard_v2()
RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $fn$
BEGIN
  IF current_setting('w2cpay.witness_admission_pin_v2',true) IS DISTINCT FROM 'on' OR
     OLD.observed_record_raw IS NOT NULL OR OLD.observed_record_sha256 IS NOT NULL OR
     NEW.observed_record_raw IS NULL OR NEW.observed_record_sha256 IS NULL OR
     (to_jsonb(NEW)-'observed_record_raw'-'observed_record_sha256') IS DISTINCT FROM
     (to_jsonb(OLD)-'observed_record_raw'-'observed_record_sha256') THEN
    RAISE EXCEPTION USING ERRCODE='P2202',MESSAGE='durable intent mutation is not an exact set-once Record pin';
  END IF;
  RETURN NEW;
END
$fn$;
REVOKE ALL ON FUNCTION
  w2cpay_finality_anchor_witness_intent_pg_v2._durable_intent_pin_guard_v2()
  FROM PUBLIC;
DROP TRIGGER IF EXISTS immutable_durable_intents ON w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents;
CREATE TRIGGER immutable_durable_intents BEFORE UPDATE OR DELETE ON
  w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents
  FOR EACH ROW EXECUTE FUNCTION w2cpay_finality_anchor_witness_intent_pg_v2._durable_intent_pin_guard_v2();

CREATE OR REPLACE FUNCTION w2cpay_finality_anchor_witness_intent_pg_v2._pin_observed_record_v2(
  expected_intent_id text,expected_effect_id text,expected_principal text,expected_idempotency_key text,
  requested_record_raw bytea,requested_record_sha256 text
) RETURNS text LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE by_intent w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents%ROWTYPE;
DECLARE by_effect w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents%ROWTYPE;
DECLARE by_request w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents%ROWTYPE;
BEGIN
  PERFORM w2cpay_finality_anchor_witness_intent_pg_v2._lock_creation_v2(
    expected_intent_id,expected_effect_id,expected_principal,expected_idempotency_key);
  SELECT * INTO STRICT by_intent FROM w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents
    WHERE intent_id=expected_intent_id FOR UPDATE;
  SELECT * INTO STRICT by_effect FROM w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents
    WHERE effect_id=expected_effect_id FOR UPDATE;
  SELECT * INTO STRICT by_request FROM w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents
    WHERE principal_id=expected_principal AND idempotency_key=expected_idempotency_key FOR UPDATE;
  IF by_effect.intent_id IS DISTINCT FROM by_intent.intent_id OR
     by_request.intent_id IS DISTINCT FROM by_intent.intent_id OR
     requested_record_sha256 IS DISTINCT FROM w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(requested_record_raw) THEN
    RAISE EXCEPTION USING ERRCODE='P2201',MESSAGE='observed Record pin comparator mismatch';
  END IF;
  IF by_intent.observed_record_raw IS NOT NULL THEN
    IF by_intent.observed_record_raw IS DISTINCT FROM requested_record_raw OR
       by_intent.observed_record_sha256 IS DISTINCT FROM requested_record_sha256 THEN
      RAISE EXCEPTION USING ERRCODE='P2201',MESSAGE='observed Record pin replacement forbidden';
    END IF;
    RETURN 'EXACT_EXISTING';
  END IF;
  PERFORM set_config('w2cpay.witness_admission_pin_v2','on',true);
  UPDATE w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents
    SET observed_record_raw=requested_record_raw,observed_record_sha256=requested_record_sha256
    WHERE intent_id=expected_intent_id;
  RETURN 'PINNED_NEW';
END
$fn$;
REVOKE ALL ON FUNCTION w2cpay_finality_anchor_witness_intent_pg_v2._pin_observed_record_v2(text,text,text,text,bytea,text) FROM PUBLIC;

CREATE OR REPLACE FUNCTION
  w2cpay_finality_anchor_witness_intent_pg_v2._lock_admission_consumption_rows_v2(
    expected_principal text, expected_effect_id text, expected_intent_id text,
    expected_idempotency_key text
  ) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $fn$
DECLARE root w2cpay_finality_anchor_witness_intent_pg_v2.policy_roots%ROWTYPE;
DECLARE effect w2cpay_finality_anchor_witness_intent_pg_v2.effect_authorizations%ROWTYPE;
DECLARE by_intent w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents%ROWTYPE;
DECLARE by_effect w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents%ROWTYPE;
DECLARE by_request w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents%ROWTYPE;
BEGIN
  SELECT * INTO root FROM w2cpay_finality_anchor_witness_intent_pg_v2.policy_roots
    WHERE principal_id = expected_principal FOR SHARE;
  SELECT * INTO effect FROM w2cpay_finality_anchor_witness_intent_pg_v2.effect_authorizations
    WHERE effect_id = expected_effect_id FOR SHARE;
  SELECT * INTO by_intent FROM w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents
    WHERE intent_id = expected_intent_id FOR SHARE;
  SELECT * INTO by_effect FROM w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents
    WHERE effect_id = expected_effect_id FOR SHARE;
  SELECT * INTO by_request FROM w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents
    WHERE principal_id = expected_principal AND idempotency_key = expected_idempotency_key FOR SHARE;
  IF root.principal_id IS NULL OR effect.effect_id IS NULL OR by_intent.intent_id IS NULL OR
     by_effect.intent_id IS DISTINCT FROM by_intent.intent_id OR
     by_request.intent_id IS DISTINCT FROM by_intent.intent_id THEN
    RAISE EXCEPTION USING ERRCODE = 'P2201', MESSAGE = 'admission authority rows unavailable';
  END IF;
  RETURN true;
END
$fn$;
REVOKE ALL ON FUNCTION
  w2cpay_finality_anchor_witness_intent_pg_v2._lock_admission_consumption_rows_v2(text,text,text,text)
  FROM PUBLIC;
GRANT USAGE ON SCHEMA w2cpay_finality_anchor_witness_intent_pg_v2
  TO w2cpay_fa_witness_admission_pg_v2_owner;
GRANT EXECUTE ON FUNCTION
  w2cpay_finality_anchor_witness_intent_pg_v2._lock_creation_v2(text,text,text,text),
  w2cpay_finality_anchor_witness_intent_pg_v2._lock_admission_consumption_rows_v2(text,text,text,text),
  w2cpay_finality_anchor_witness_intent_pg_v2._pin_observed_record_v2(text,text,text,text,bytea,text)
  TO w2cpay_fa_witness_admission_pg_v2_owner;
GRANT SELECT ON
  w2cpay_finality_anchor_witness_intent_pg_v2.policy_roots,
  w2cpay_finality_anchor_witness_intent_pg_v2.effect_authorizations,
  w2cpay_finality_anchor_witness_intent_pg_v2.endpoint_manifests,
  w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents
  TO w2cpay_fa_witness_admission_pg_v2_owner;
GRANT REFERENCES ON w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents
  TO w2cpay_fa_witness_admission_pg_v2_owner;
RESET ROLE;
SET ROLE w2cpay_fa_witness_admission_pg_v2_owner;

CREATE TABLE w2cpay_finality_anchor_witness_admission_pg_v2.consumption_journals (
  intent_id w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 PRIMARY KEY,
  durable_intent_sha256 w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  locked_intent_sha256 w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  effect_id w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL UNIQUE,
  principal_id w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 NOT NULL,
  state_namespace w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 NOT NULL,
  operation text NOT NULL CHECK (operation IN ('prepare', 'finalize')),
  idempotency_key w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 NOT NULL,
  mutation_request_sha256 w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  endpoint_policy_sha256 w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  policy_revision bigint NOT NULL CHECK (policy_revision BETWEEN 1 AND 9223372036854775807),
  record_raw bytea NOT NULL CHECK (octet_length(record_raw) BETWEEN 2 AND 262144),
  record_sha256 w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  verified_at timestamptz NOT NULL,
  valid_through timestamptz NOT NULL,
  admitted_at timestamptz NOT NULL,
  outcome_sha256 w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  UNIQUE (principal_id, idempotency_key),
  FOREIGN KEY (intent_id)
    REFERENCES w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents(intent_id) ON DELETE RESTRICT,
  FOREIGN KEY (effect_id)
    REFERENCES w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents(effect_id) ON DELETE RESTRICT,
  FOREIGN KEY (principal_id, idempotency_key)
    REFERENCES w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents(principal_id, idempotency_key)
    ON DELETE RESTRICT,
  CHECK (record_sha256 = encode(sha256(record_raw), 'hex')),
  CHECK (verified_at <= admitted_at AND admitted_at < valid_through)
);

CREATE TABLE w2cpay_finality_anchor_witness_admission_pg_v2.effect_consumption_tombstones (
  effect_id w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 PRIMARY KEY,
  intent_id w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 NOT NULL UNIQUE,
  record_sha256 w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  outcome_sha256 w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  FOREIGN KEY (intent_id) REFERENCES
    w2cpay_finality_anchor_witness_admission_pg_v2.consumption_journals(intent_id) ON DELETE RESTRICT,
  FOREIGN KEY (effect_id) REFERENCES
    w2cpay_finality_anchor_witness_admission_pg_v2.consumption_journals(effect_id) ON DELETE RESTRICT
);

CREATE TABLE w2cpay_finality_anchor_witness_admission_pg_v2.state_transition_associations (
  intent_id w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 PRIMARY KEY,
  state_namespace w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 NOT NULL,
  before_state_raw bytea NOT NULL CHECK (octet_length(before_state_raw) BETWEEN 2 AND 262144),
  before_state_sha256 w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  after_state_raw bytea NOT NULL CHECK (octet_length(after_state_raw) BETWEEN 2 AND 262144),
  after_state_sha256 w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  record_sha256 w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  FOREIGN KEY (intent_id) REFERENCES
    w2cpay_finality_anchor_witness_admission_pg_v2.consumption_journals(intent_id) ON DELETE RESTRICT,
  CHECK (before_state_sha256 = encode(sha256(before_state_raw), 'hex')),
  CHECK (after_state_sha256 = encode(sha256(after_state_raw), 'hex')),
  UNIQUE (state_namespace, after_state_sha256)
);

CREATE TABLE w2cpay_finality_anchor_witness_admission_pg_v2.consumer_outbox (
  outbox_id w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 PRIMARY KEY,
  intent_id w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 NOT NULL UNIQUE,
  effect_id w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL UNIQUE,
  record_sha256 w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  policy_revision bigint NOT NULL CHECK (policy_revision BETWEEN 1 AND 9223372036854775807),
  before_state_sha256 w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  after_state_sha256 w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  payload_raw bytea NOT NULL CHECK (octet_length(payload_raw) BETWEEN 2 AND 262144),
  payload_sha256 w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  FOREIGN KEY (intent_id) REFERENCES
    w2cpay_finality_anchor_witness_admission_pg_v2.consumption_journals(intent_id) ON DELETE RESTRICT,
  FOREIGN KEY (effect_id) REFERENCES
    w2cpay_finality_anchor_witness_admission_pg_v2.consumption_journals(effect_id) ON DELETE RESTRICT,
  CHECK (payload_sha256 = encode(sha256(payload_raw), 'hex'))
);

-- Protected business-effect authority. A future provisioning boundary must
-- create this immutable row before dispatch. Admission callers and the Go
-- adapter cannot choose an outbox identity or payload at consume time.
CREATE TABLE w2cpay_finality_anchor_witness_admission_pg_v2.effect_consumer_authorities (
  effect_id w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 PRIMARY KEY,
  intent_id w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 NOT NULL UNIQUE,
  outbox_id w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 NOT NULL UNIQUE,
  payload_raw bytea NOT NULL CHECK (octet_length(payload_raw) BETWEEN 2 AND 262144),
  payload_sha256 w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  FOREIGN KEY (intent_id) REFERENCES
    w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents(intent_id) ON DELETE RESTRICT,
  FOREIGN KEY (effect_id) REFERENCES
    w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents(effect_id) ON DELETE RESTRICT,
  CHECK (payload_sha256 = encode(sha256(payload_raw), 'hex'))
);

CREATE FUNCTION w2cpay_finality_anchor_witness_admission_pg_v2._deny_fact_change_v2()
RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog AS $fn$
BEGIN
  RAISE EXCEPTION USING ERRCODE = '55000', MESSAGE = 'authoritative consumption fact is immutable';
END
$fn$;

CREATE TRIGGER immutable_consumption_journals BEFORE UPDATE OR DELETE ON
  w2cpay_finality_anchor_witness_admission_pg_v2.consumption_journals
  FOR EACH ROW EXECUTE FUNCTION w2cpay_finality_anchor_witness_admission_pg_v2._deny_fact_change_v2();
CREATE TRIGGER immutable_effect_consumption_tombstones BEFORE UPDATE OR DELETE ON
  w2cpay_finality_anchor_witness_admission_pg_v2.effect_consumption_tombstones
  FOR EACH ROW EXECUTE FUNCTION w2cpay_finality_anchor_witness_admission_pg_v2._deny_fact_change_v2();
CREATE TRIGGER immutable_state_transition_associations BEFORE UPDATE OR DELETE ON
  w2cpay_finality_anchor_witness_admission_pg_v2.state_transition_associations
  FOR EACH ROW EXECUTE FUNCTION w2cpay_finality_anchor_witness_admission_pg_v2._deny_fact_change_v2();
CREATE TRIGGER immutable_consumer_outbox BEFORE UPDATE OR DELETE ON
  w2cpay_finality_anchor_witness_admission_pg_v2.consumer_outbox
  FOR EACH ROW EXECUTE FUNCTION w2cpay_finality_anchor_witness_admission_pg_v2._deny_fact_change_v2();
CREATE TRIGGER immutable_effect_consumer_authorities BEFORE UPDATE OR DELETE ON
  w2cpay_finality_anchor_witness_admission_pg_v2.effect_consumer_authorities
  FOR EACH ROW EXECUTE FUNCTION w2cpay_finality_anchor_witness_admission_pg_v2._deny_fact_change_v2();

CREATE TYPE w2cpay_finality_anchor_witness_admission_pg_v2.stored_consumption_snapshot_v2 AS (
  schema_name text, intent_id text, durable_intent_sha256 text, intent_sha256 text,
  effect_id text, principal_id text, state_namespace text, operation text,
  idempotency_key text, mutation_request_sha256 text, endpoint_policy_sha256 text,
  policy_revision bigint, record_raw bytea, record_sha256 text,
  before_state_raw bytea, before_state_sha256 text, after_state_raw bytea,
  after_state_sha256 text, outbox_id text, outbox_intent_id text, outbox_effect_id text,
  outbox_record_sha256 text, outbox_policy_revision bigint,
  outbox_before_state_sha256 text, outbox_after_state_sha256 text,
  outbox_payload_raw bytea, outbox_payload_sha256 text,
  verified_at text, valid_through text, admitted_at text, outcome_sha256 text
);

CREATE FUNCTION w2cpay_finality_anchor_witness_admission_pg_v2._load_exact_stored_consumption_v2(
  expected_intent_id text, expected_durable_intent_sha256 text, expected_intent_sha256 text,
  expected_effect_id text, expected_principal_id text, expected_state_namespace text,
  expected_operation text, expected_idempotency_key text, expected_mutation_request_sha256 text,
  expected_endpoint_policy_sha256 text, expected_policy_revision bigint,
  expected_record_sha256 text, expected_outcome_sha256 text
) RETURNS SETOF w2cpay_finality_anchor_witness_admission_pg_v2.stored_consumption_snapshot_v2
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $fn$
DECLARE journal w2cpay_finality_anchor_witness_admission_pg_v2.consumption_journals%ROWTYPE;
DECLARE tombstone w2cpay_finality_anchor_witness_admission_pg_v2.effect_consumption_tombstones%ROWTYPE;
DECLARE transition w2cpay_finality_anchor_witness_admission_pg_v2.state_transition_associations%ROWTYPE;
DECLARE outbox w2cpay_finality_anchor_witness_admission_pg_v2.consumer_outbox%ROWTYPE;
BEGIN
  SELECT * INTO STRICT journal FROM
    w2cpay_finality_anchor_witness_admission_pg_v2.consumption_journals
    WHERE intent_id = expected_intent_id FOR SHARE;
  SELECT * INTO STRICT tombstone FROM
    w2cpay_finality_anchor_witness_admission_pg_v2.effect_consumption_tombstones
    WHERE effect_id = expected_effect_id FOR SHARE;
  SELECT * INTO STRICT transition FROM
    w2cpay_finality_anchor_witness_admission_pg_v2.state_transition_associations
    WHERE intent_id = expected_intent_id FOR SHARE;
  SELECT * INTO STRICT outbox FROM
    w2cpay_finality_anchor_witness_admission_pg_v2.consumer_outbox
    WHERE intent_id = expected_intent_id FOR SHARE;

  IF journal.durable_intent_sha256 IS DISTINCT FROM expected_durable_intent_sha256 OR
     journal.locked_intent_sha256 IS DISTINCT FROM expected_intent_sha256 OR
     journal.effect_id IS DISTINCT FROM expected_effect_id OR
     journal.principal_id IS DISTINCT FROM expected_principal_id OR
     journal.state_namespace IS DISTINCT FROM expected_state_namespace OR
     journal.operation IS DISTINCT FROM expected_operation OR
     journal.idempotency_key IS DISTINCT FROM expected_idempotency_key OR
     journal.mutation_request_sha256 IS DISTINCT FROM expected_mutation_request_sha256 OR
     journal.endpoint_policy_sha256 IS DISTINCT FROM expected_endpoint_policy_sha256 OR
     journal.policy_revision IS DISTINCT FROM expected_policy_revision OR
     journal.record_sha256 IS DISTINCT FROM expected_record_sha256 OR
     journal.outcome_sha256 IS DISTINCT FROM expected_outcome_sha256 OR
     tombstone.intent_id IS DISTINCT FROM journal.intent_id OR
     tombstone.record_sha256 IS DISTINCT FROM journal.record_sha256 OR
     tombstone.outcome_sha256 IS DISTINCT FROM journal.outcome_sha256 OR
     transition.state_namespace IS DISTINCT FROM journal.state_namespace OR
     transition.record_sha256 IS DISTINCT FROM journal.record_sha256 OR
     outbox.effect_id IS DISTINCT FROM journal.effect_id OR
     outbox.record_sha256 IS DISTINCT FROM journal.record_sha256 OR
     outbox.policy_revision IS DISTINCT FROM journal.policy_revision OR
     outbox.before_state_sha256 IS DISTINCT FROM transition.before_state_sha256 OR
     outbox.after_state_sha256 IS DISTINCT FROM transition.after_state_sha256 THEN
    RAISE EXCEPTION USING ERRCODE = 'P2201', MESSAGE = 'authoritative consumption join mismatch';
  END IF;

  RETURN QUERY SELECT
    'w2cpay.finality-anchor-witness-consumption.v2'::text, journal.intent_id::text,
    journal.durable_intent_sha256::text, journal.locked_intent_sha256::text, journal.effect_id::text,
    journal.principal_id::text, journal.state_namespace::text, journal.operation, journal.idempotency_key::text,
    journal.mutation_request_sha256::text, journal.endpoint_policy_sha256::text, journal.policy_revision,
    journal.record_raw, journal.record_sha256::text, transition.before_state_raw,
    transition.before_state_sha256::text, transition.after_state_raw, transition.after_state_sha256::text,
    outbox.outbox_id::text, outbox.intent_id::text, outbox.effect_id::text, outbox.record_sha256::text,
    outbox.policy_revision, outbox.before_state_sha256::text, outbox.after_state_sha256::text,
    outbox.payload_raw, outbox.payload_sha256::text,
    to_char(journal.verified_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
    to_char(journal.valid_through AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
    to_char(journal.admitted_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
    journal.outcome_sha256::text;
END
$fn$;

-- This owner-only primitive is the transaction-local persistence boundary.
-- Its inputs must already be produced by the sealed Go admission verifier.
-- The protected clock is sampled once after all authority locks and the four
-- facts are inserted atomically. No runtime role receives EXECUTE yet.
CREATE FUNCTION w2cpay_finality_anchor_witness_admission_pg_v2._consume_verified_v2(
  requested_intent_id text, requested_durable_intent_sha256 text,
  requested_locked_intent_sha256 text, requested_effect_id text,
  requested_principal_id text, requested_state_namespace text,
  requested_operation text, requested_idempotency_key text,
  requested_mutation_request_sha256 text, requested_endpoint_policy_sha256 text,
  requested_policy_revision bigint, requested_record_raw bytea,
  requested_record_sha256 text, requested_before_state_raw bytea,
  requested_before_state_sha256 text, requested_after_state_raw bytea,
  requested_after_state_sha256 text,
  requested_verified_at timestamptz, requested_valid_through timestamptz
) RETURNS TABLE(admitted_at timestamptz, outcome_sha256 text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $fn$
DECLARE root w2cpay_finality_anchor_witness_intent_pg_v2.policy_roots%ROWTYPE;
DECLARE effect w2cpay_finality_anchor_witness_intent_pg_v2.effect_authorizations%ROWTYPE;
DECLARE intent w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents%ROWTYPE;
DECLARE consumer w2cpay_finality_anchor_witness_admission_pg_v2.effect_consumer_authorities%ROWTYPE;
DECLARE consume_at timestamptz;
DECLARE verified_text text;
DECLARE valid_through_text text;
DECLARE admitted_text text;
DECLARE fields_raw bytea;
DECLARE computed_outcome text;
BEGIN
  PERFORM w2cpay_finality_anchor_witness_intent_pg_v2._lock_creation_v2(
    requested_intent_id, requested_effect_id, requested_principal_id, requested_idempotency_key
  );
  PERFORM w2cpay_finality_anchor_witness_intent_pg_v2._lock_admission_consumption_rows_v2(
    requested_principal_id, requested_effect_id, requested_intent_id, requested_idempotency_key
  );
  SELECT * INTO STRICT root FROM w2cpay_finality_anchor_witness_intent_pg_v2.policy_roots
    WHERE principal_id = requested_principal_id;
  SELECT * INTO STRICT effect FROM w2cpay_finality_anchor_witness_intent_pg_v2.effect_authorizations
    WHERE effect_id = requested_effect_id;
  SELECT * INTO STRICT intent FROM w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents
    WHERE intent_id = requested_intent_id;
  SELECT * INTO STRICT consumer
    FROM w2cpay_finality_anchor_witness_admission_pg_v2.effect_consumer_authorities
    WHERE effect_id = requested_effect_id FOR SHARE;

  IF root.active IS NOT TRUE OR effect.active IS NOT TRUE OR
     root.current_policy_revision IS DISTINCT FROM requested_policy_revision OR
     root.current_witness_policy_sha256 IS DISTINCT FROM requested_endpoint_policy_sha256 OR
     effect.principal_id IS DISTINCT FROM requested_principal_id OR
     effect.intent_id IS DISTINCT FROM requested_intent_id OR
     effect.idempotency_key IS DISTINCT FROM requested_idempotency_key OR
     effect.state_namespace IS DISTINCT FROM requested_state_namespace OR
     effect.operation IS DISTINCT FROM requested_operation OR
     effect.mutation_request_sha256 IS DISTINCT FROM requested_mutation_request_sha256 OR
     effect.policy_revision IS DISTINCT FROM requested_policy_revision OR
     intent.effect_id IS DISTINCT FROM requested_effect_id OR
     intent.principal_id IS DISTINCT FROM requested_principal_id OR
     intent.state_namespace IS DISTINCT FROM requested_state_namespace OR
     intent.operation IS DISTINCT FROM requested_operation OR
     intent.idempotency_key IS DISTINCT FROM requested_idempotency_key OR
     intent.mutation_request_sha256 IS DISTINCT FROM requested_mutation_request_sha256 OR
     intent.policy_revision IS DISTINCT FROM requested_policy_revision OR
     intent.canonical_intent_sha256 IS DISTINCT FROM requested_durable_intent_sha256 OR
     intent.observed_record_raw IS DISTINCT FROM requested_record_raw OR
     intent.observed_record_sha256 IS DISTINCT FROM requested_record_sha256 OR
     consumer.intent_id IS DISTINCT FROM requested_intent_id OR
     consumer.payload_sha256 IS DISTINCT FROM encode(sha256(consumer.payload_raw), 'hex') OR
     intent.phase IS DISTINCT FROM 'RESOLVE_ONLY' THEN
    RAISE EXCEPTION USING ERRCODE = 'P2201', MESSAGE = 'admission authority mismatch';
  END IF;
  IF requested_record_sha256 IS DISTINCT FROM encode(sha256(requested_record_raw), 'hex') OR
     requested_before_state_sha256 IS DISTINCT FROM encode(sha256(requested_before_state_raw), 'hex') OR
     requested_after_state_sha256 IS DISTINCT FROM encode(sha256(requested_after_state_raw), 'hex') THEN
    RAISE EXCEPTION USING ERRCODE = 'P2202', MESSAGE = 'admission raw digest mismatch';
  END IF;

  consume_at := clock_timestamp();
  IF consume_at < requested_verified_at OR consume_at >= requested_valid_through THEN
    RAISE EXCEPTION USING ERRCODE = 'P2201', MESSAGE = 'admission validity interval closed';
  END IF;
  verified_text := to_char(requested_verified_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"');
  valid_through_text := to_char(requested_valid_through AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"');
  admitted_text := to_char(consume_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"');
  fields_raw := convert_to(
    '{"Schema":' || to_json('w2cpay.finality-anchor-witness-consumption.v2'::text)::text ||
    ',"IntentID":' || to_json(requested_intent_id)::text ||
    ',"DurableIntentSHA256":' || to_json(requested_durable_intent_sha256)::text ||
    ',"IntentSHA256":' || to_json(requested_locked_intent_sha256)::text ||
    ',"EffectID":' || to_json(requested_effect_id)::text ||
    ',"PrincipalID":' || to_json(requested_principal_id)::text ||
    ',"StateNamespace":' || to_json(requested_state_namespace)::text ||
    ',"Operation":' || to_json(requested_operation)::text ||
    ',"IdempotencyKey":' || to_json(requested_idempotency_key)::text ||
    ',"MutationRequestSHA256":' || to_json(requested_mutation_request_sha256)::text ||
    ',"WitnessEndpointPolicySHA256":' || to_json(requested_endpoint_policy_sha256)::text ||
    ',"WitnessPolicyRevision":' || requested_policy_revision::text ||
    ',"RecordRaw":null,"RecordSHA256":' || to_json(requested_record_sha256)::text ||
    ',"BeforeStateRaw":null,"BeforeStateSHA256":' || to_json(requested_before_state_sha256)::text ||
    ',"AfterStateRaw":null,"AfterStateSHA256":' || to_json(requested_after_state_sha256)::text ||
    ',"OutboxID":' || to_json(consumer.outbox_id)::text ||
    ',"OutboxIntentID":' || to_json(requested_intent_id)::text ||
    ',"OutboxEffectID":' || to_json(requested_effect_id)::text ||
    ',"OutboxRecordSHA256":' || to_json(requested_record_sha256)::text ||
    ',"OutboxPolicyRevision":' || requested_policy_revision::text ||
    ',"OutboxBeforeStateSHA256":' || to_json(requested_before_state_sha256)::text ||
    ',"OutboxAfterStateSHA256":' || to_json(requested_after_state_sha256)::text ||
    ',"OutboxPayloadRaw":null,"OutboxPayloadSHA256":' || to_json(consumer.payload_sha256)::text ||
    ',"VerifiedAt":' || to_json(verified_text)::text ||
    ',"ValidThrough":' || to_json(valid_through_text)::text ||
    ',"AdmittedAt":' || to_json(admitted_text)::text ||
    ',"OutcomeSHA256":""}', 'UTF8'
  );
  computed_outcome := encode(sha256(
    convert_to('W2CPAY_FINALITY_ANCHOR_WITNESS_ADMISSION_V2', 'UTF8') ||
    int8send(octet_length(convert_to('W2CPAY_FINALITY_ANCHOR_WITNESS_STORED_CONSUMPTION_V2', 'UTF8'))) ||
    convert_to('W2CPAY_FINALITY_ANCHOR_WITNESS_STORED_CONSUMPTION_V2', 'UTF8') ||
    int8send(octet_length(fields_raw)) || fields_raw ||
    int8send(octet_length(requested_record_raw)) || requested_record_raw ||
    int8send(octet_length(requested_before_state_raw)) || requested_before_state_raw ||
    int8send(octet_length(requested_after_state_raw)) || requested_after_state_raw ||
    int8send(octet_length(consumer.payload_raw)) || consumer.payload_raw
  ), 'hex');

  INSERT INTO w2cpay_finality_anchor_witness_admission_pg_v2.consumption_journals(
    intent_id, durable_intent_sha256, locked_intent_sha256, effect_id, principal_id,
    state_namespace, operation, idempotency_key, mutation_request_sha256,
    endpoint_policy_sha256, policy_revision, record_raw, record_sha256,
    verified_at, valid_through, admitted_at, outcome_sha256
  ) VALUES (
    requested_intent_id, requested_durable_intent_sha256, requested_locked_intent_sha256,
    requested_effect_id, requested_principal_id, requested_state_namespace,
    requested_operation, requested_idempotency_key, requested_mutation_request_sha256,
    requested_endpoint_policy_sha256, requested_policy_revision, requested_record_raw,
    requested_record_sha256, requested_verified_at, requested_valid_through,
    consume_at, computed_outcome
  );
  INSERT INTO w2cpay_finality_anchor_witness_admission_pg_v2.effect_consumption_tombstones(
    effect_id, intent_id, record_sha256, outcome_sha256
  ) VALUES (requested_effect_id, requested_intent_id, requested_record_sha256, computed_outcome);
  INSERT INTO w2cpay_finality_anchor_witness_admission_pg_v2.state_transition_associations(
    intent_id, state_namespace, before_state_raw, before_state_sha256,
    after_state_raw, after_state_sha256, record_sha256
  ) VALUES (
    requested_intent_id, requested_state_namespace, requested_before_state_raw,
    requested_before_state_sha256, requested_after_state_raw,
    requested_after_state_sha256, requested_record_sha256
  );
  INSERT INTO w2cpay_finality_anchor_witness_admission_pg_v2.consumer_outbox(
    outbox_id, intent_id, effect_id, record_sha256, policy_revision,
    before_state_sha256, after_state_sha256, payload_raw, payload_sha256
  ) VALUES (
    consumer.outbox_id, requested_intent_id, requested_effect_id, requested_record_sha256,
    requested_policy_revision, requested_before_state_sha256, requested_after_state_sha256,
    consumer.payload_raw, consumer.payload_sha256
  );
  RETURN QUERY SELECT consume_at, computed_outcome;
END
$fn$;

REVOKE ALL ON ALL TABLES IN SCHEMA w2cpay_finality_anchor_witness_admission_pg_v2 FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA w2cpay_finality_anchor_witness_admission_pg_v2 FROM PUBLIC;

RESET ROLE;

-- Narrow nested bridge into the already-installed fence candidate. Runtime
-- logins cannot call the admission owner loader directly; the fence owner
-- rechecks runtime identity, stable barriers and exact expectation first.
SET ROLE w2cpay_fa_witness_intent_pg_v2_owner;
GRANT EXECUTE ON FUNCTION
  w2cpay_finality_anchor_witness_intent_pg_v2._lock_creation_v2(text,text,text,text),
  w2cpay_finality_anchor_witness_intent_pg_v2._lock_dispatch_durable_rows_v2(text,text,text,text)
  TO w2cpay_fa_witness_dispatch_fence_pg_v2_owner;
RESET ROLE;

SET ROLE w2cpay_fa_witness_admission_pg_v2_owner;
GRANT USAGE ON SCHEMA w2cpay_finality_anchor_witness_admission_pg_v2
  TO w2cpay_fa_witness_dispatch_fence_pg_v2_owner;
REVOKE USAGE ON SCHEMA w2cpay_finality_anchor_witness_admission_pg_v2 FROM
  w2cpay_fa_witness_dispatch_fence_pg_v2_dispatcher_a,
  w2cpay_fa_witness_dispatch_fence_pg_v2_dispatcher_b,
  w2cpay_fa_witness_dispatch_fence_pg_v2_consumer_a,
  w2cpay_fa_witness_dispatch_fence_pg_v2_consumer_b;
GRANT EXECUTE ON FUNCTION
  w2cpay_finality_anchor_witness_admission_pg_v2._load_exact_stored_consumption_v2(
    text,text,text,text,text,text,text,text,text,text,bigint,text,text
  ) TO w2cpay_fa_witness_dispatch_fence_pg_v2_owner;
RESET ROLE;

SET ROLE w2cpay_fa_witness_dispatch_fence_pg_v2_owner;

CREATE OR REPLACE FUNCTION
  w2cpay_finality_anchor_witness_dispatch_fence_pg_v2._protected_fence_transition_v2()
RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog AS $fn$
BEGIN
  IF current_setting('w2cpay.witness_dispatch_fence_pg_v2_consume', true) IS DISTINCT FROM 'on' OR
     OLD.phase IS DISTINCT FROM 'ARMED' OR NEW.phase IS DISTINCT FROM 'CONSUMED' OR
     NEW.armed_fence_sha256 IS DISTINCT FROM OLD.armed_fence_sha256 OR
     NEW.armed_fence_raw IS DISTINCT FROM OLD.armed_fence_raw OR
     NEW.fence_spec_sha256 IS DISTINCT FROM OLD.fence_spec_sha256 OR
     NEW.fence_spec_raw IS DISTINCT FROM OLD.fence_spec_raw OR
     NEW.intent_id IS DISTINCT FROM OLD.intent_id OR NEW.effect_id IS DISTINCT FROM OLD.effect_id OR
     NEW.principal_id IS DISTINCT FROM OLD.principal_id OR
     NEW.idempotency_key IS DISTINCT FROM OLD.idempotency_key OR
     NEW.durable_intent_sha256 IS DISTINCT FROM OLD.durable_intent_sha256 OR
     NEW.mutation_request_sha256 IS DISTINCT FROM OLD.mutation_request_sha256 OR
     NEW.endpoint_manifest_sha256 IS DISTINCT FROM OLD.endpoint_manifest_sha256 OR
     NEW.policy_revision IS DISTINCT FROM OLD.policy_revision OR
     NEW.current_witness_policy_sha256 IS DISTINCT FROM OLD.current_witness_policy_sha256 OR
     NEW.consumed_fence_raw IS NULL OR NEW.consumed_fence_sha256 IS NULL OR
     NEW.consumed_record_sha256 IS NULL OR NEW.stored_consumption_outcome_sha256 IS NULL OR
     NEW.consumed_at IS NULL THEN
    RAISE EXCEPTION USING ERRCODE = 'P2102', MESSAGE = 'invalid protected fence transition';
  END IF;
  RETURN NEW;
END
$fn$;

DROP TRIGGER immutable_dispatch_fences ON
  w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.dispatch_fences;
CREATE TRIGGER protected_dispatch_fence_transition
  BEFORE UPDATE OR DELETE ON w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.dispatch_fences
  FOR EACH ROW EXECUTE FUNCTION
    w2cpay_finality_anchor_witness_dispatch_fence_pg_v2._protected_fence_transition_v2();

CREATE FUNCTION w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.load_exact_stored_consumption_v2(
  claimed_principal text, claimed_mode text, expected_intent_id text,
  expected_durable_intent_sha256 text, expected_intent_sha256 text, expected_effect_id text,
  expected_principal_id text, expected_state_namespace text, expected_operation text,
  expected_idempotency_key text, expected_mutation_request_sha256 text,
  expected_endpoint_policy_sha256 text, expected_policy_revision bigint,
  expected_record_sha256 text, expected_outcome_sha256 text
) RETURNS SETOF w2cpay_finality_anchor_witness_admission_pg_v2.stored_consumption_snapshot_v2
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $fn$
BEGIN
  PERFORM w2cpay_finality_anchor_witness_dispatch_fence_pg_v2._assert_fence_runtime_v2(
    claimed_principal, claimed_mode
  );
  IF claimed_principal IS DISTINCT FROM expected_principal_id THEN
    RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'consumption principal mismatch';
  END IF;
  PERFORM w2cpay_finality_anchor_witness_intent_pg_v2._lock_creation_v2(
    expected_intent_id, expected_effect_id, expected_principal_id, expected_idempotency_key
  );
  PERFORM w2cpay_finality_anchor_witness_intent_pg_v2._lock_dispatch_durable_rows_v2(
    expected_intent_id, expected_effect_id, expected_principal_id, expected_idempotency_key
  );
  RETURN QUERY SELECT * FROM
    w2cpay_finality_anchor_witness_admission_pg_v2._load_exact_stored_consumption_v2(
      expected_intent_id, expected_durable_intent_sha256, expected_intent_sha256,
      expected_effect_id, expected_principal_id, expected_state_namespace,
      expected_operation, expected_idempotency_key, expected_mutation_request_sha256,
      expected_endpoint_policy_sha256, expected_policy_revision,
      expected_record_sha256, expected_outcome_sha256
    );
END
$fn$;

CREATE FUNCTION w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.load_fence_for_consumption_v2(
  claimed_principal text, claimed_mode text, expected_intent_id text,
  expected_durable_intent_sha256 text, expected_intent_sha256 text, expected_effect_id text,
  expected_principal_id text, expected_state_namespace text, expected_operation text,
  expected_idempotency_key text, expected_mutation_request_sha256 text,
  expected_endpoint_policy_sha256 text, expected_policy_revision bigint,
  expected_record_sha256 text, expected_outcome_sha256 text
) RETURNS TABLE(phase text, armed_fence_raw bytea, consumed_fence_raw bytea)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $fn$
DECLARE fence w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.dispatch_fences%ROWTYPE;
BEGIN
  PERFORM * FROM w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.load_exact_stored_consumption_v2(
    claimed_principal, claimed_mode, expected_intent_id, expected_durable_intent_sha256,
    expected_intent_sha256, expected_effect_id, expected_principal_id, expected_state_namespace,
    expected_operation, expected_idempotency_key, expected_mutation_request_sha256,
    expected_endpoint_policy_sha256, expected_policy_revision, expected_record_sha256,
    expected_outcome_sha256
  );
  SELECT * INTO STRICT fence FROM
    w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.dispatch_fences
    WHERE intent_id = expected_intent_id FOR UPDATE;
  IF fence.effect_id IS DISTINCT FROM expected_effect_id OR
     fence.principal_id IS DISTINCT FROM expected_principal_id OR
     fence.idempotency_key IS DISTINCT FROM expected_idempotency_key OR
     fence.durable_intent_sha256 IS DISTINCT FROM expected_durable_intent_sha256 OR
     fence.mutation_request_sha256 IS DISTINCT FROM expected_mutation_request_sha256 OR
     fence.current_witness_policy_sha256 IS DISTINCT FROM expected_endpoint_policy_sha256 OR
     fence.policy_revision IS DISTINCT FROM expected_policy_revision THEN
    RAISE EXCEPTION USING ERRCODE = 'P2101', MESSAGE = 'consumption fence mismatch';
  END IF;
  RETURN QUERY SELECT fence.phase, fence.armed_fence_raw, fence.consumed_fence_raw;
END
$fn$;

CREATE FUNCTION w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.consume_armed_fence_v2(
  claimed_principal text, claimed_mode text, expected_intent_id text,
  expected_durable_intent_sha256 text, expected_intent_sha256 text, expected_effect_id text,
  expected_principal_id text, expected_state_namespace text, expected_operation text,
  expected_idempotency_key text, expected_mutation_request_sha256 text,
  expected_endpoint_policy_sha256 text, expected_policy_revision bigint,
  expected_record_sha256 text, expected_outcome_sha256 text,
  requested_consumed_fence_raw bytea, requested_consumed_fence_sha256 text
) RETURNS bytea
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $fn$
DECLARE fence w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.dispatch_fences%ROWTYPE;
DECLARE document jsonb;
DECLARE canonical_consumed_raw bytea;
BEGIN
  PERFORM * FROM w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.load_exact_stored_consumption_v2(
    claimed_principal, claimed_mode, expected_intent_id, expected_durable_intent_sha256,
    expected_intent_sha256, expected_effect_id, expected_principal_id, expected_state_namespace,
    expected_operation, expected_idempotency_key, expected_mutation_request_sha256,
    expected_endpoint_policy_sha256, expected_policy_revision, expected_record_sha256,
    expected_outcome_sha256
  );
  SELECT * INTO STRICT fence FROM
    w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.dispatch_fences
    WHERE intent_id = expected_intent_id FOR UPDATE;
  IF fence.phase IS DISTINCT FROM 'ARMED' OR
     requested_consumed_fence_sha256 IS DISTINCT FROM encode(sha256(requested_consumed_fence_raw), 'hex') THEN
    RAISE EXCEPTION USING ERRCODE = 'P2101', MESSAGE = 'fence is not exact ARMED';
  END IF;
  document := convert_from(requested_consumed_fence_raw, 'UTF8')::jsonb;
  canonical_consumed_raw := convert_to(
    '{"schema":' || to_json('w2cpay.finality-anchor-witness-dispatch-fence-consumption.v2'::text)::text ||
    ',"fence_identity_sha256":' || to_json(fence.armed_fence_sha256::text)::text ||
    ',"record_sha256":' || to_json(expected_record_sha256)::text ||
    ',"stored_consumption_outcome_sha256":' || to_json(expected_outcome_sha256)::text || '}',
    'UTF8'
  );
  IF document IS DISTINCT FROM jsonb_build_object(
    'schema', 'w2cpay.finality-anchor-witness-dispatch-fence-consumption.v2',
    'fence_identity_sha256', fence.armed_fence_sha256,
    'record_sha256', expected_record_sha256,
    'stored_consumption_outcome_sha256', expected_outcome_sha256
  ) OR requested_consumed_fence_raw IS DISTINCT FROM canonical_consumed_raw THEN
    RAISE EXCEPTION USING ERRCODE = 'P2102', MESSAGE = 'consumed fence document mismatch';
  END IF;
  PERFORM set_config('w2cpay.witness_dispatch_fence_pg_v2_consume', 'on', true);
  UPDATE w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.dispatch_fences
  SET phase = 'CONSUMED', consumed_fence_raw = requested_consumed_fence_raw,
      consumed_fence_sha256 = requested_consumed_fence_sha256,
      consumed_record_sha256 = expected_record_sha256,
      stored_consumption_outcome_sha256 = expected_outcome_sha256,
      consumed_at = clock_timestamp()
  WHERE armed_fence_sha256 = fence.armed_fence_sha256 AND phase = 'ARMED';
  IF NOT FOUND THEN
    RAISE EXCEPTION USING ERRCODE = 'P2101', MESSAGE = 'fence consume conflict';
  END IF;
  PERFORM set_config('w2cpay.witness_dispatch_fence_pg_v2_consume', 'off', true);
  RETURN requested_consumed_fence_raw;
END
$fn$;

REVOKE ALL ON FUNCTION
  w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.load_exact_stored_consumption_v2(
    text,text,text,text,text,text,text,text,text,text,text,text,bigint,text,text
  ),
  w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.load_fence_for_consumption_v2(
    text,text,text,text,text,text,text,text,text,text,text,text,bigint,text,text
  ),
  w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.consume_armed_fence_v2(
    text,text,text,text,text,text,text,text,text,text,text,text,bigint,text,text,bytea,text
  ) FROM PUBLIC,
    w2cpay_fa_witness_dispatch_fence_pg_v2_dispatcher_a,
    w2cpay_fa_witness_dispatch_fence_pg_v2_dispatcher_b,
    w2cpay_fa_witness_dispatch_fence_pg_v2_consumer_a,
    w2cpay_fa_witness_dispatch_fence_pg_v2_consumer_b;
GRANT EXECUTE ON FUNCTION
  w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.load_exact_stored_consumption_v2(
    text,text,text,text,text,text,text,text,text,text,text,text,bigint,text,text
  ),
  w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.load_fence_for_consumption_v2(
    text,text,text,text,text,text,text,text,text,text,text,text,bigint,text,text
  ),
  w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.consume_armed_fence_v2(
    text,text,text,text,text,text,text,text,text,text,text,text,bigint,text,text,bytea,text
  ) TO w2cpay_fa_witness_dispatch_fence_pg_v2_consumer_a,
       w2cpay_fa_witness_dispatch_fence_pg_v2_consumer_b;

UPDATE w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.fence_runtime_bindings
SET active = true
WHERE runtime_mode = 'FENCE_CONSUMPTION' AND database_role IN (
  'w2cpay_fa_witness_dispatch_fence_pg_v2_consumer_a',
  'w2cpay_fa_witness_dispatch_fence_pg_v2_consumer_b'
);

RESET ROLE;
