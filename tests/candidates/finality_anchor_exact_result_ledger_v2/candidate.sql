\set ON_ERROR_STOP on

-- ISOLATED CANDIDATE ONLY. This schema is not a production migration and
-- grants no W2CPAY Store, Workflow, payment, or deployment authority.

DO $roles$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'w2cpay_fa_exact_v2_owner') THEN
    CREATE ROLE w2cpay_fa_exact_v2_owner NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'w2cpay_fa_exact_v2_mutator') THEN
    CREATE ROLE w2cpay_fa_exact_v2_mutator NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'w2cpay_fa_exact_v2_resolver') THEN
    CREATE ROLE w2cpay_fa_exact_v2_resolver NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'w2cpay_fa_exact_v2_archiver') THEN
    CREATE ROLE w2cpay_fa_exact_v2_archiver NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'w2cpay_fa_exact_v2_verifier') THEN
    CREATE ROLE w2cpay_fa_exact_v2_verifier NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
  END IF;
END
$roles$;

DROP SCHEMA IF EXISTS finality_anchor_exact_result_ledger_v2_candidate CASCADE;
CREATE SCHEMA finality_anchor_exact_result_ledger_v2_candidate
  AUTHORIZATION w2cpay_fa_exact_v2_owner;

REVOKE ALL ON SCHEMA finality_anchor_exact_result_ledger_v2_candidate FROM PUBLIC;
GRANT USAGE ON SCHEMA finality_anchor_exact_result_ledger_v2_candidate TO
  w2cpay_fa_exact_v2_mutator,
  w2cpay_fa_exact_v2_resolver,
  w2cpay_fa_exact_v2_archiver,
  w2cpay_fa_exact_v2_verifier;

SET ROLE w2cpay_fa_exact_v2_owner;
SET search_path = finality_anchor_exact_result_ledger_v2_candidate, pg_catalog;

CREATE DOMAIN digest64 AS text
  CHECK (VALUE ~ '^[0-9a-f]{64}$');
CREATE DOMAIN nonzero_digest64 AS text
  CHECK (VALUE ~ '^[0-9a-f]{64}$' AND VALUE <> repeat('0', 64));
CREATE DOMAIN ledger_identifier AS text
  CHECK (length(VALUE) BETWEEN 3 AND 128 AND VALUE ~ '^[a-z0-9][a-z0-9._:-]+$');
CREATE TYPE mutation_operation AS ENUM ('prepare', 'finalize');
CREATE TYPE ledger_reply AS (
  http_status integer,
  outcome text,
  response_raw bytea,
  response_sha256 digest64,
  signed_receipt_raw bytea,
  signed_receipt_sha256 digest64
);
CREATE TYPE verifier_inputs AS (
  result_id bigint,
  historical_trust_store_raw bytea,
  before_checkpoint_raw bytea,
  before_prepare_raw bytea,
  request_raw bytea,
  evidence_raw bytea,
  artifact_raw bytea,
  response_raw bytea,
  signed_receipt_raw bytea,
  policy_generation bigint,
  minimum_anchor_trust_sequence bigint,
  policy_floor_sha256 nonzero_digest64
);

CREATE SEQUENCE result_id_seq AS bigint MINVALUE 1 NO CYCLE;

-- This is the stable row locked after the per-key advisory barrier. State is
-- append-only in state_versions; no mutable head can point at a partial write.
CREATE TABLE state_namespaces (
  state_namespace ledger_identifier PRIMARY KEY,
  created_at timestamptz NOT NULL DEFAULT statement_timestamp()
);

CREATE TABLE trust_policies (
  state_namespace ledger_identifier PRIMARY KEY REFERENCES state_namespaces(state_namespace),
  policy_generation bigint NOT NULL CHECK (policy_generation > 0),
  minimum_anchor_trust_sequence bigint NOT NULL CHECK (minimum_anchor_trust_sequence > 0),
  policy_floor_sha256 nonzero_digest64 NOT NULL,
  updated_at timestamptz NOT NULL DEFAULT statement_timestamp()
);

CREATE TABLE verifier_authorizations (
  actor_role name PRIMARY KEY,
  state_namespace ledger_identifier NOT NULL REFERENCES state_namespaces(state_namespace),
  active boolean NOT NULL,
  CHECK (actor_role <> 'w2cpay_fa_exact_v2_owner'::name)
);

-- actor_role is protected session context. Public mutation/resolve functions
-- never accept principal_id, principal binding, generation, or namespace as
-- caller body parameters.
CREATE TABLE principal_authorizations (
  actor_role name PRIMARY KEY,
  principal_id ledger_identifier NOT NULL UNIQUE,
  principal_binding_sha256 nonzero_digest64 NOT NULL UNIQUE,
  authorization_generation bigint NOT NULL CHECK (authorization_generation > 0),
  state_namespace ledger_identifier NOT NULL REFERENCES state_namespaces(state_namespace),
  active boolean NOT NULL,
  may_mutate boolean NOT NULL,
  may_resolve boolean NOT NULL,
  may_tombstone boolean NOT NULL,
  CHECK (actor_role <> 'w2cpay_fa_exact_v2_owner'::name)
);

CREATE TABLE idempotency_keys (
  principal_id ledger_identifier NOT NULL,
  idempotency_key ledger_identifier NOT NULL,
  result_id bigint NOT NULL CHECK (result_id > 0),
  principal_binding_sha256 nonzero_digest64 NOT NULL,
  authorization_generation bigint NOT NULL CHECK (authorization_generation > 0),
  state_namespace ledger_identifier NOT NULL,
  request_id ledger_identifier NOT NULL,
  operation mutation_operation NOT NULL,
  mutation_request_sha256 nonzero_digest64 NOT NULL,
  request_raw bytea NOT NULL CHECK (octet_length(request_raw) BETWEEN 2 AND 262144),
  evidence_schema ledger_identifier NOT NULL,
  evidence_sha256 nonzero_digest64 NOT NULL,
  evidence_raw bytea NOT NULL CHECK (octet_length(evidence_raw) BETWEEN 2 AND 262144),
  reserved_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (principal_id, idempotency_key),
  UNIQUE (principal_binding_sha256, idempotency_key),
  UNIQUE (principal_id, idempotency_key, result_id),
  UNIQUE (result_id),
  FOREIGN KEY (state_namespace) REFERENCES state_namespaces(state_namespace)
);

-- One immutable row is simultaneously the exact result, artifact record, and
-- transition log. The read-only views below expose those projections without
-- permitting independently committed fragments.
CREATE TABLE atomic_results (
  result_id bigint PRIMARY KEY CHECK (result_id > 0),
  principal_id ledger_identifier NOT NULL,
  idempotency_key ledger_identifier NOT NULL,
  state_namespace ledger_identifier NOT NULL,
  operation mutation_operation NOT NULL,
  transition_operation ledger_identifier NOT NULL CHECK (
    transition_operation IN ('commit-bundle', 'commit-rotation', 'commit-revocation', 'commit-recovery')
  ),
  mutation_request_sha256 nonzero_digest64 NOT NULL,
  artifact_type ledger_identifier NOT NULL,
  artifact_sha256 nonzero_digest64 NOT NULL,
  artifact_raw bytea NOT NULL CHECK (octet_length(artifact_raw) BETWEEN 2 AND 262144),
  mutation_response_sha256 nonzero_digest64 NOT NULL,
  response_raw bytea NOT NULL CHECK (octet_length(response_raw) BETWEEN 2 AND 262144),
  signed_receipt_sha256 nonzero_digest64 NOT NULL,
  signed_receipt_raw bytea NOT NULL CHECK (octet_length(signed_receipt_raw) BETWEEN 2 AND 262144),
  historical_trust_store_sha256 nonzero_digest64 NOT NULL,
  historical_trust_store_raw bytea NOT NULL CHECK (octet_length(historical_trust_store_raw) BETWEEN 2 AND 262144),
  before_checkpoint_raw bytea NOT NULL CHECK (octet_length(before_checkpoint_raw) BETWEEN 2 AND 262144),
  before_prepare_sha256 digest64 NOT NULL,
  before_prepare_raw bytea NOT NULL CHECK (octet_length(before_prepare_raw) BETWEEN 0 AND 262144),
  before_state_sequence bigint NOT NULL CHECK (before_state_sequence > 0),
  after_state_sequence bigint NOT NULL CHECK (
    after_state_sequence > 1 AND after_state_sequence = before_state_sequence + 1
  ),
  before_current_checkpoint_sha256 nonzero_digest64 NOT NULL,
  before_pending_prepare_sha256 digest64 NOT NULL,
  before_pending_state_sha256 digest64 NOT NULL,
  before_pending_transition_operation text NOT NULL,
  after_current_checkpoint_sha256 nonzero_digest64 NOT NULL,
  after_pending_prepare_sha256 digest64 NOT NULL,
  after_pending_state_sha256 digest64 NOT NULL,
  after_pending_transition_operation text NOT NULL,
  original_authorization_generation bigint NOT NULL CHECK (original_authorization_generation > 0),
  original_trust_policy_generation bigint NOT NULL CHECK (original_trust_policy_generation > 0),
  original_minimum_anchor_trust_sequence bigint NOT NULL CHECK (original_minimum_anchor_trust_sequence > 0),
  completed_at_canonical text NOT NULL CHECK (
    completed_at_canonical ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}Z$'
  ),
  committed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  UNIQUE (principal_id, idempotency_key),
  UNIQUE (state_namespace, after_state_sequence),
  UNIQUE (state_namespace, after_state_sequence, result_id),
  CHECK (
    (before_pending_prepare_sha256 = repeat('0', 64) AND
     before_pending_state_sha256 = repeat('0', 64) AND
     before_pending_transition_operation = '')
    OR
    (before_pending_prepare_sha256 <> repeat('0', 64) AND
     before_pending_state_sha256 <> repeat('0', 64) AND
     before_pending_transition_operation IN
       ('commit-bundle', 'commit-rotation', 'commit-revocation', 'commit-recovery'))
  ),
  CHECK (
    (after_pending_prepare_sha256 = repeat('0', 64) AND
     after_pending_state_sha256 = repeat('0', 64) AND
     after_pending_transition_operation = '')
    OR
    (after_pending_prepare_sha256 <> repeat('0', 64) AND
     after_pending_state_sha256 <> repeat('0', 64) AND
     after_pending_transition_operation IN
       ('commit-bundle', 'commit-rotation', 'commit-revocation', 'commit-recovery'))
  ),
  CHECK (
    (operation = 'prepare' AND
     artifact_type = 'w2cpay.finality-floor-anchor-prepare.v1' AND
     before_pending_prepare_sha256 = repeat('0', 64) AND
     before_prepare_sha256 = repeat('0', 64) AND octet_length(before_prepare_raw) = 0 AND
     after_current_checkpoint_sha256 = before_current_checkpoint_sha256 AND
     after_pending_prepare_sha256 = artifact_sha256 AND
     after_pending_state_sha256 <> repeat('0', 64) AND
     after_pending_transition_operation = transition_operation)
    OR
    (operation = 'finalize' AND
     artifact_type = 'w2cpay.finality-floor-anchor-checkpoint.v1' AND
     before_pending_prepare_sha256 <> repeat('0', 64) AND
     before_prepare_sha256 = before_pending_prepare_sha256 AND octet_length(before_prepare_raw) > 0 AND
     before_pending_transition_operation = transition_operation AND
     after_current_checkpoint_sha256 = artifact_sha256 AND
     after_pending_prepare_sha256 = repeat('0', 64) AND
     after_pending_state_sha256 = repeat('0', 64) AND
     after_pending_transition_operation = '')
  )
);

CREATE TABLE state_versions (
  state_namespace ledger_identifier NOT NULL,
  state_sequence bigint NOT NULL CHECK (state_sequence > 0),
  previous_state_sequence bigint NOT NULL CHECK (
    (state_sequence = 1 AND previous_state_sequence = 0) OR
    (state_sequence > 1 AND previous_state_sequence = state_sequence - 1)
  ),
  current_checkpoint_sha256 nonzero_digest64 NOT NULL,
  pending_prepare_sha256 digest64 NOT NULL,
  pending_state_sha256 digest64 NOT NULL,
  pending_transition_operation text NOT NULL,
  result_id bigint,
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (state_namespace, state_sequence),
  UNIQUE (state_namespace, state_sequence, result_id),
  UNIQUE (result_id),
  FOREIGN KEY (state_namespace) REFERENCES state_namespaces(state_namespace),
  CHECK (
    (state_sequence = 1 AND result_id IS NULL)
    OR (state_sequence > 1 AND result_id IS NOT NULL)
  ),
  CHECK (
    (pending_prepare_sha256 = repeat('0', 64) AND
     pending_state_sha256 = repeat('0', 64) AND
     pending_transition_operation = '')
    OR
    (pending_prepare_sha256 <> repeat('0', 64) AND
     pending_state_sha256 <> repeat('0', 64) AND
     pending_transition_operation IN
       ('commit-bundle', 'commit-rotation', 'commit-revocation', 'commit-recovery'))
  )
);

CREATE TABLE current_result_verifications (
  result_id bigint NOT NULL REFERENCES atomic_results(result_id),
  state_namespace ledger_identifier NOT NULL REFERENCES state_namespaces(state_namespace),
  policy_generation bigint NOT NULL CHECK (policy_generation > 0),
  minimum_anchor_trust_sequence bigint NOT NULL CHECK (minimum_anchor_trust_sequence > 0),
  policy_floor_sha256 nonzero_digest64 NOT NULL,
  verification_source text NOT NULL CHECK (verification_source IN ('mutation-preverified','current-policy-reverified')),
  verification_evidence_sha256 nonzero_digest64 NOT NULL,
  verification_evidence_raw bytea NOT NULL CHECK (octet_length(verification_evidence_raw) BETWEEN 2 AND 262144),
  verifier_actor name NOT NULL,
  verified_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (result_id, policy_generation),
  UNIQUE (result_id, policy_generation, policy_floor_sha256)
);

CREATE TABLE result_tombstones (
  principal_id ledger_identifier NOT NULL,
  idempotency_key ledger_identifier NOT NULL,
  result_id bigint NOT NULL CHECK (result_id > 0),
  operation mutation_operation NOT NULL,
  mutation_request_sha256 nonzero_digest64 NOT NULL,
  artifact_sha256 nonzero_digest64 NOT NULL,
  mutation_response_sha256 nonzero_digest64 NOT NULL,
  signed_receipt_sha256 nonzero_digest64 NOT NULL,
  completed_at_canonical text NOT NULL,
  tombstone_reason_sha256 nonzero_digest64 NOT NULL,
  tombstoned_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (principal_id, idempotency_key),
  UNIQUE (result_id),
  FOREIGN KEY (principal_id, idempotency_key, result_id)
    REFERENCES idempotency_keys(principal_id, idempotency_key, result_id),
  FOREIGN KEY (result_id) REFERENCES atomic_results(result_id)
);

-- Deferred cycles make every committed slot point to its exact result, and
-- every committed non-genesis state version point back to the same result.
ALTER TABLE idempotency_keys ADD CONSTRAINT idempotency_key_result_fk
  FOREIGN KEY (result_id) REFERENCES atomic_results(result_id)
  DEFERRABLE INITIALLY DEFERRED;
ALTER TABLE atomic_results ADD CONSTRAINT atomic_result_idempotency_key_fk
  FOREIGN KEY (principal_id, idempotency_key, result_id)
  REFERENCES idempotency_keys(principal_id, idempotency_key, result_id)
  DEFERRABLE INITIALLY DEFERRED;
ALTER TABLE atomic_results ADD CONSTRAINT atomic_result_state_version_fk
  FOREIGN KEY (state_namespace, after_state_sequence, result_id)
  REFERENCES state_versions(state_namespace, state_sequence, result_id)
  DEFERRABLE INITIALLY DEFERRED;
ALTER TABLE atomic_results ADD CONSTRAINT atomic_result_before_state_version_fk
  FOREIGN KEY (state_namespace, before_state_sequence)
  REFERENCES state_versions(state_namespace, state_sequence);
ALTER TABLE state_versions ADD CONSTRAINT state_version_atomic_result_fk
  FOREIGN KEY (state_namespace, state_sequence, result_id)
  REFERENCES atomic_results(state_namespace, after_state_sequence, result_id)
  DEFERRABLE INITIALLY DEFERRED;

CREATE VIEW transition_log WITH (security_barrier = true) AS
SELECT result_id, principal_id, idempotency_key, state_namespace, operation,
       transition_operation, mutation_request_sha256,
       before_state_sequence, after_state_sequence,
       before_current_checkpoint_sha256, before_pending_prepare_sha256,
       before_pending_state_sha256, before_pending_transition_operation,
       after_current_checkpoint_sha256, after_pending_prepare_sha256,
       after_pending_state_sha256, after_pending_transition_operation,
       mutation_response_sha256, completed_at_canonical, committed_at
FROM atomic_results;

CREATE VIEW artifact_records WITH (security_barrier = true) AS
SELECT result_id, principal_id, idempotency_key, operation, artifact_type,
       artifact_sha256, artifact_raw, signed_receipt_sha256, signed_receipt_raw
FROM atomic_results;

CREATE FUNCTION _deny_mutation() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog
AS $fn$
BEGIN
  RAISE EXCEPTION USING
    ERRCODE = '55000',
    MESSAGE = format('%I.%I is immutable', TG_TABLE_SCHEMA, TG_TABLE_NAME);
END
$fn$;

CREATE TRIGGER immutable_state_namespaces
  BEFORE UPDATE OR DELETE ON state_namespaces
  FOR EACH ROW EXECUTE FUNCTION _deny_mutation();
CREATE TRIGGER no_delete_trust_policies
  BEFORE DELETE ON trust_policies
  FOR EACH ROW EXECUTE FUNCTION _deny_mutation();
CREATE TRIGGER no_delete_verifier_authorizations
  BEFORE DELETE ON verifier_authorizations
  FOR EACH ROW EXECUTE FUNCTION _deny_mutation();
CREATE TRIGGER no_delete_principal_authorizations
  BEFORE DELETE ON principal_authorizations
  FOR EACH ROW EXECUTE FUNCTION _deny_mutation();
CREATE TRIGGER immutable_idempotency_keys
  BEFORE UPDATE OR DELETE ON idempotency_keys
  FOR EACH ROW EXECUTE FUNCTION _deny_mutation();
CREATE TRIGGER immutable_atomic_results
  BEFORE UPDATE OR DELETE ON atomic_results
  FOR EACH ROW EXECUTE FUNCTION _deny_mutation();
CREATE TRIGGER immutable_state_versions
  BEFORE UPDATE OR DELETE ON state_versions
  FOR EACH ROW EXECUTE FUNCTION _deny_mutation();
CREATE TRIGGER immutable_result_tombstones
  BEFORE UPDATE OR DELETE ON result_tombstones
  FOR EACH ROW EXECUTE FUNCTION _deny_mutation();
CREATE TRIGGER immutable_current_result_verifications
  BEFORE UPDATE OR DELETE ON current_result_verifications
  FOR EACH ROW EXECUTE FUNCTION _deny_mutation();

CREATE FUNCTION _sha256(raw bytea) RETURNS text
LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE
SET search_path = pg_catalog
RETURN encode(sha256(raw), 'hex');

CREATE FUNCTION _base64url(raw bytea) RETURNS text
LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE
SET search_path = pg_catalog
RETURN replace(replace(replace(replace(encode(raw, 'base64'), E'\n', ''), '+', '-'), '/', '_'), '=', '');

CREATE FUNCTION _valid_identifier(value text) RETURNS boolean
LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE
SET search_path = pg_catalog
RETURN length(value) BETWEEN 3 AND 128 AND value ~ '^[a-z0-9][a-z0-9._:-]+$';

CREATE FUNCTION _valid_digest(value text, allow_zero boolean DEFAULT false) RETURNS boolean
LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE
SET search_path = pg_catalog
RETURN value ~ '^[0-9a-f]{64}$' AND (allow_zero OR value <> repeat('0', 64));

CREATE FUNCTION _json_object(raw bytea, label text) RETURNS jsonb
LANGUAGE plpgsql IMMUTABLE STRICT
SET search_path = pg_catalog
AS $fn$
DECLARE value jsonb;
BEGIN
  IF octet_length(raw) NOT BETWEEN 2 AND 262144 THEN
    RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = label || ' size is invalid';
  END IF;
  BEGIN
    value := convert_from(raw, 'UTF8')::jsonb;
  EXCEPTION WHEN OTHERS THEN
    RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = label || ' JSON is invalid';
  END;
  IF jsonb_typeof(value) IS DISTINCT FROM 'object' THEN
    RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = label || ' must be a JSON object';
  END IF;
  RETURN value;
END
$fn$;

-- PostgreSQL 16 does not expose a direct object-key-count builtin. Keep exact-key-set
-- validation behind one owner-owned helper and fail closed before expanding
-- keys when the caller supplies SQL NULL or a non-object JSON value.
CREATE FUNCTION _jsonb_object_key_count(value jsonb) RETURNS bigint
LANGUAGE plpgsql IMMUTABLE
SET search_path = pg_catalog
AS $fn$
DECLARE key_count bigint;
BEGIN
  IF jsonb_typeof(value) IS DISTINCT FROM 'object' THEN
    RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'value must be a JSON object';
  END IF;
  SELECT count(*) INTO STRICT key_count
    FROM pg_catalog.jsonb_object_keys(value);
  RETURN key_count;
END
$fn$;

CREATE FUNCTION _positive_bigint(value jsonb, key_name text) RETURNS bigint
LANGUAGE plpgsql IMMUTABLE STRICT
SET search_path = pg_catalog
AS $fn$
DECLARE raw text; number_value numeric;
BEGIN
  raw := value ->> key_name;
  IF raw IS NULL OR raw !~ '^[1-9][0-9]{0,19}$' THEN
    RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = key_name || ' is not a canonical positive integer';
  END IF;
  number_value := raw::numeric;
  IF number_value > 9223372036854775807 THEN
    RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = key_name || ' exceeds candidate bigint range';
  END IF;
  RETURN number_value::bigint;
END
$fn$;

CREATE FUNCTION _actor_role() RETURNS name
LANGUAGE plpgsql STABLE
SECURITY DEFINER
SET search_path = pg_catalog
AS $fn$
DECLARE selected_role text;
BEGIN
  selected_role := current_setting('role', true);
  IF selected_role IS NULL OR selected_role = '' OR selected_role = 'none' THEN
    RETURN session_user::name;
  END IF;
  RETURN selected_role::name;
END
$fn$;

CREATE FUNCTION _assert_transaction_context(require_write boolean) RETURNS void
LANGUAGE plpgsql VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog
AS $fn$
BEGIN
  IF current_setting('transaction_isolation') IS DISTINCT FROM 'read committed' THEN
    RAISE EXCEPTION USING ERRCODE = '25000', MESSAGE = 'exact-result ledger requires READ COMMITTED';
  END IF;
  IF require_write AND current_setting('transaction_read_only')::boolean THEN
    RAISE EXCEPTION USING ERRCODE = '25006', MESSAGE = 'exact-result mutation requires a read-write transaction';
  END IF;
  PERFORM set_config('lock_timeout', '5s', true);
  PERFORM set_config('statement_timeout', '15s', true);
  PERFORM set_config('idle_in_transaction_session_timeout', '15s', true);
END
$fn$;

CREATE FUNCTION _key_barrier(principal ledger_identifier, key_value ledger_identifier) RETURNS void
LANGUAGE sql VOLATILE STRICT
SECURITY DEFINER
SET search_path = pg_catalog
AS $fn$
  SELECT pg_advisory_xact_lock(
    hashtextextended(
      length(principal::text)::text || ':' || principal::text || '|' ||
      length(key_value::text)::text || ':' || key_value::text,
      246813579::bigint
    )
  )
$fn$;

CREATE FUNCTION _request_digest(operation mutation_operation, request_raw bytea) RETURNS text
LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE
SET search_path = pg_catalog
AS $fn$
  SELECT encode(sha256(
    convert_to('W2CPAY_FINALITY_ANCHOR_MUTATION_REQUEST_V2', 'UTF8') ||
    decode('00', 'hex') || convert_to(operation::text, 'UTF8') ||
    decode('00', 'hex') || request_raw
  ), 'hex')
$fn$;

CREATE FUNCTION _empty_reply(status_value integer, outcome_value text) RETURNS ledger_reply
LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE
SET search_path = pg_catalog
RETURN ROW(status_value, outcome_value, ''::bytea, repeat('0', 64), ''::bytea, repeat('0', 64))::finality_anchor_exact_result_ledger_v2_candidate.ledger_reply;

CREATE FUNCTION _assert_string_fields(value jsonb, keys text[], label text) RETURNS void
LANGUAGE plpgsql IMMUTABLE STRICT
SET search_path = pg_catalog
AS $fn$
DECLARE key_name text;
BEGIN
  FOREACH key_name IN ARRAY keys LOOP
    IF jsonb_typeof(value -> key_name) IS DISTINCT FROM 'string' THEN
      RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = label || '.' || key_name || ' must be a string';
    END IF;
  END LOOP;
END
$fn$;

CREATE FUNCTION _assert_stored_result_integrity(target_result_id bigint) RETURNS void
LANGUAGE plpgsql VOLATILE STRICT
SECURITY DEFINER
SET search_path = finality_anchor_exact_result_ledger_v2_candidate, pg_catalog
AS $fn$
DECLARE
  result_row atomic_results%ROWTYPE;
  slot_row idempotency_keys%ROWTYPE;
  state_row state_versions%ROWTYPE;
  response_json jsonb;
  receipt_json jsonb;
BEGIN
  SELECT * INTO STRICT result_row FROM atomic_results WHERE result_id = target_result_id;
  SELECT * INTO STRICT slot_row
    FROM idempotency_keys
   WHERE principal_id = result_row.principal_id
     AND idempotency_key = result_row.idempotency_key
     AND result_id = result_row.result_id;
  SELECT * INTO STRICT state_row
    FROM state_versions
   WHERE state_namespace = result_row.state_namespace
     AND state_sequence = result_row.after_state_sequence
     AND result_id = result_row.result_id;

  IF _sha256(result_row.artifact_raw) IS DISTINCT FROM result_row.artifact_sha256 OR
     _sha256(result_row.response_raw) IS DISTINCT FROM result_row.mutation_response_sha256 OR
     _sha256(result_row.signed_receipt_raw) IS DISTINCT FROM result_row.signed_receipt_sha256 OR
     _sha256(result_row.historical_trust_store_raw) IS DISTINCT FROM result_row.historical_trust_store_sha256 OR
     _sha256(result_row.before_checkpoint_raw) IS DISTINCT FROM result_row.before_current_checkpoint_sha256 OR
     (result_row.operation='prepare' AND
       (octet_length(result_row.before_prepare_raw) IS DISTINCT FROM 0 OR
        result_row.before_prepare_sha256 IS DISTINCT FROM repeat('0',64))) OR
     (result_row.operation='finalize' AND
       _sha256(result_row.before_prepare_raw) IS DISTINCT FROM result_row.before_prepare_sha256) OR
     slot_row.mutation_request_sha256 IS DISTINCT FROM result_row.mutation_request_sha256 OR
     slot_row.operation IS DISTINCT FROM result_row.operation OR
     slot_row.state_namespace IS DISTINCT FROM result_row.state_namespace OR
     state_row.current_checkpoint_sha256 IS DISTINCT FROM result_row.after_current_checkpoint_sha256 OR
     state_row.pending_prepare_sha256 IS DISTINCT FROM result_row.after_pending_prepare_sha256 OR
     state_row.pending_state_sha256 IS DISTINCT FROM result_row.after_pending_state_sha256 OR
     state_row.pending_transition_operation IS DISTINCT FROM result_row.after_pending_transition_operation THEN
    RAISE EXCEPTION USING ERRCODE = 'XX001', MESSAGE = 'stored exact-result tuple integrity failure';
  END IF;

  response_json := _json_object(result_row.response_raw, 'stored response');
  receipt_json := _json_object(result_row.signed_receipt_raw, 'stored receipt');
  IF response_json ->> 'mutation_request_sha256' IS DISTINCT FROM result_row.mutation_request_sha256 OR
     response_json ->> 'artifact_sha256' IS DISTINCT FROM result_row.artifact_sha256 OR
     response_json ->> 'artifact_type' IS DISTINCT FROM result_row.artifact_type OR
     response_json ->> 'artifact_base64' IS DISTINCT FROM _base64url(result_row.artifact_raw) OR
     response_json ->> 'current_checkpoint_sha256' IS DISTINCT FROM result_row.after_current_checkpoint_sha256 OR
     response_json ->> 'pending_prepare_sha256' IS DISTINCT FROM result_row.after_pending_prepare_sha256 OR
     receipt_json ->> 'mutation_request_sha256' IS DISTINCT FROM result_row.mutation_request_sha256 OR
     receipt_json ->> 'anchor_trust_store_sha256' IS DISTINCT FROM result_row.historical_trust_store_sha256 OR
     receipt_json ->> 'artifact_sha256' IS DISTINCT FROM result_row.artifact_sha256 OR
     receipt_json ->> 'before_current_checkpoint_sha256' IS DISTINCT FROM result_row.before_current_checkpoint_sha256 OR
     receipt_json ->> 'before_pending_prepare_sha256' IS DISTINCT FROM result_row.before_pending_prepare_sha256 OR
     receipt_json ->> 'before_pending_state_sha256' IS DISTINCT FROM result_row.before_pending_state_sha256 OR
     receipt_json ->> 'before_pending_transition_operation' IS DISTINCT FROM result_row.before_pending_transition_operation OR
     receipt_json ->> 'after_current_checkpoint_sha256' IS DISTINCT FROM result_row.after_current_checkpoint_sha256 OR
     receipt_json ->> 'after_pending_prepare_sha256' IS DISTINCT FROM result_row.after_pending_prepare_sha256 OR
     receipt_json ->> 'after_pending_state_sha256' IS DISTINCT FROM result_row.after_pending_state_sha256 OR
     receipt_json ->> 'after_pending_transition_operation' IS DISTINCT FROM result_row.after_pending_transition_operation THEN
    RAISE EXCEPTION USING ERRCODE = 'XX001', MESSAGE = 'stored exact-result raw/scalar binding failure';
  END IF;
END
$fn$;

CREATE FUNCTION _completed_reply(target_result_id bigint, outcome_value text) RETURNS ledger_reply
LANGUAGE plpgsql VOLATILE STRICT
SECURITY DEFINER
SET search_path = finality_anchor_exact_result_ledger_v2_candidate, pg_catalog
AS $fn$
DECLARE result_row atomic_results%ROWTYPE;
BEGIN
  PERFORM _assert_stored_result_integrity(target_result_id);
  SELECT * INTO STRICT result_row FROM atomic_results WHERE result_id = target_result_id;
  RETURN ROW(
    200, outcome_value, result_row.response_raw, result_row.mutation_response_sha256,
    result_row.signed_receipt_raw, result_row.signed_receipt_sha256
  )::ledger_reply;
END
$fn$;

CREATE FUNCTION _assert_current_policy_replay(target_result_id bigint) RETURNS void
LANGUAGE plpgsql VOLATILE STRICT
SECURITY DEFINER
SET search_path = finality_anchor_exact_result_ledger_v2_candidate, pg_catalog
AS $fn$
DECLARE
  result_row atomic_results%ROWTYPE;
  policy_row trust_policies%ROWTYPE;
  current_sequence bigint;
  is_ancestor boolean;
BEGIN
  SELECT * INTO STRICT result_row FROM atomic_results WHERE result_id=target_result_id;
  PERFORM 1 FROM state_namespaces
   WHERE state_namespace=result_row.state_namespace
   FOR SHARE;
  IF NOT FOUND THEN
    RAISE EXCEPTION USING ERRCODE='XX001', MESSAGE='result state namespace is missing';
  END IF;
  SELECT state_sequence INTO STRICT current_sequence
    FROM state_versions
   WHERE state_namespace=result_row.state_namespace
   ORDER BY state_sequence DESC LIMIT 1;
  WITH RECURSIVE lineage(state_sequence, previous_state_sequence) AS (
    SELECT state_sequence, previous_state_sequence
      FROM state_versions
     WHERE state_namespace=result_row.state_namespace
       AND state_sequence=current_sequence
    UNION ALL
    SELECT parent_state.state_sequence, parent_state.previous_state_sequence
      FROM state_versions parent_state
      JOIN lineage child ON parent_state.state_sequence=child.previous_state_sequence
     WHERE parent_state.state_namespace=result_row.state_namespace
       AND child.previous_state_sequence > 0
  )
  SELECT EXISTS(SELECT 1 FROM lineage WHERE state_sequence=result_row.after_state_sequence)
    INTO is_ancestor;
  IF NOT is_ancestor THEN
    RAISE EXCEPTION USING ERRCODE='XX001', MESSAGE='exact result after-state is not an append-only ancestor of current state';
  END IF;
  SELECT * INTO STRICT policy_row
    FROM trust_policies
   WHERE state_namespace=result_row.state_namespace
   FOR SHARE;
  IF NOT EXISTS (
    SELECT 1 FROM current_result_verifications verification
     WHERE verification.result_id=result_row.result_id
       AND verification.state_namespace=result_row.state_namespace
       AND verification.policy_generation=policy_row.policy_generation
       AND verification.minimum_anchor_trust_sequence=policy_row.minimum_anchor_trust_sequence
       AND verification.policy_floor_sha256=policy_row.policy_floor_sha256
  ) THEN
    RAISE EXCEPTION USING ERRCODE='42501', MESSAGE='exact result lacks protected verification under the current trust policy';
  END IF;
END
$fn$;

CREATE FUNCTION _verified_replay_reply(target_result_id bigint, outcome_value text) RETURNS ledger_reply
LANGUAGE plpgsql VOLATILE STRICT
SECURITY DEFINER
SET search_path = finality_anchor_exact_result_ledger_v2_candidate, pg_catalog
AS $fn$
BEGIN
  PERFORM _assert_current_policy_replay(target_result_id);
  RETURN _completed_reply(target_result_id, outcome_value);
END
$fn$;

CREATE FUNCTION _commit_exact_result(
  expected_operation mutation_operation,
  request_raw_value bytea,
  evidence_raw_value bytea,
  artifact_raw_value bytea,
  response_raw_value bytea,
  receipt_raw_value bytea,
  historical_trust_raw_value bytea,
  before_checkpoint_raw_value bytea,
  before_prepare_raw_value bytea
) RETURNS ledger_reply
LANGUAGE plpgsql VOLATILE
SECURITY DEFINER
SET search_path = finality_anchor_exact_result_ledger_v2_candidate, pg_catalog
AS $fn$
DECLARE
  actor name;
  authorization_row principal_authorizations%ROWTYPE;
  trust_policy trust_policies%ROWTYPE;
  request_json jsonb;
  evidence_json jsonb;
  artifact_json jsonb;
  response_json jsonb;
  receipt_json jsonb;
  slot_row idempotency_keys%ROWTYPE;
  state_row state_versions%ROWTYPE;
  previous_prepare_result atomic_results%ROWTYPE;
  existing_slot boolean := false;
  key_value text;
  request_id_value text;
  state_namespace_value text;
  principal_binding_value text;
  expected_state_sequence_value bigint;
  expected_checkpoint_value text;
  expected_pending_prepare_value text;
  evidence_schema_value text;
  evidence_digest_value text;
  request_digest_value text;
  artifact_digest_value text;
  response_digest_value text;
  receipt_digest_value text;
  artifact_type_value text;
  transition_operation_value text;
  completed_at_value text;
  result_id_value bigint;
  after_state_sequence_value bigint;
  after_current_checkpoint_value text;
  after_pending_prepare_value text;
  after_pending_state_value text;
  after_pending_transition_value text;
  zero_digest constant text := repeat('0', 64);
BEGIN
  PERFORM _assert_transaction_context(true);
  IF request_raw_value IS NULL OR evidence_raw_value IS NULL OR artifact_raw_value IS NULL OR
     response_raw_value IS NULL OR receipt_raw_value IS NULL OR historical_trust_raw_value IS NULL OR
     before_checkpoint_raw_value IS NULL OR before_prepare_raw_value IS NULL THEN
    RAISE EXCEPTION USING ERRCODE = '22004', MESSAGE = 'exact-result raw inputs cannot be NULL';
  END IF;

  actor := _actor_role();
  SELECT * INTO authorization_row
    FROM principal_authorizations
   WHERE actor_role = actor
   FOR SHARE;
  IF NOT FOUND OR NOT authorization_row.active OR NOT authorization_row.may_mutate THEN
    RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'current protected principal is not authorized to mutate';
  END IF;

  request_json := _json_object(request_raw_value, 'mutation request');
  IF _jsonb_object_key_count(request_json) IS DISTINCT FROM 12 OR NOT request_json ?& ARRAY[
       'schema','request_id','idempotency_key','operation','state_namespace',
       'principal_binding_sha256','expected_state_sequence','expected_checkpoint_sha256',
       'expected_pending_prepare_sha256','evidence_schema','evidence_sha256','evidence'
     ] THEN
    RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'mutation request has an invalid exact field set';
  END IF;
  PERFORM _assert_string_fields(request_json, ARRAY[
    'schema','request_id','idempotency_key','operation','state_namespace',
    'principal_binding_sha256','expected_checkpoint_sha256',
    'expected_pending_prepare_sha256','evidence_schema','evidence_sha256'
  ], 'mutation request');
  IF jsonb_typeof(request_json -> 'expected_state_sequence') IS DISTINCT FROM 'number' OR
     jsonb_typeof(request_json -> 'evidence') IS DISTINCT FROM 'object' THEN
    RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'mutation request numeric/evidence type is invalid';
  END IF;

  key_value := request_json ->> 'idempotency_key';
  request_id_value := request_json ->> 'request_id';
  state_namespace_value := request_json ->> 'state_namespace';
  principal_binding_value := request_json ->> 'principal_binding_sha256';
  expected_state_sequence_value := _positive_bigint(request_json, 'expected_state_sequence');
  expected_checkpoint_value := request_json ->> 'expected_checkpoint_sha256';
  expected_pending_prepare_value := request_json ->> 'expected_pending_prepare_sha256';
  evidence_schema_value := request_json ->> 'evidence_schema';
  evidence_digest_value := request_json ->> 'evidence_sha256';

  IF request_json ->> 'schema' IS DISTINCT FROM 'w2cpay.finality-anchor-mutation-request.v2' OR
     request_json ->> 'operation' IS DISTINCT FROM expected_operation::text OR
     NOT _valid_identifier(key_value) OR NOT _valid_identifier(request_id_value) OR
     state_namespace_value IS DISTINCT FROM authorization_row.state_namespace OR
     principal_binding_value IS DISTINCT FROM authorization_row.principal_binding_sha256 OR
     NOT _valid_digest(expected_checkpoint_value, false) OR
     NOT _valid_digest(expected_pending_prepare_value, true) OR
     NOT _valid_digest(evidence_digest_value, false) OR
     NOT _valid_identifier(evidence_schema_value) THEN
    RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'mutation request protected binding is invalid';
  END IF;

  evidence_json := _json_object(evidence_raw_value, 'mutation evidence');
  IF request_json -> 'evidence' IS DISTINCT FROM evidence_json OR
     _sha256(evidence_raw_value) IS DISTINCT FROM evidence_digest_value THEN
    RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'evidence raw/digest binding is invalid';
  END IF;
  request_digest_value := _request_digest(expected_operation, request_raw_value);

  -- Every mutation and Resolve takes this same stable barrier before looking at
  -- the immutable slot. Hash collisions only add serialization, never alias keys.
  PERFORM _key_barrier(authorization_row.principal_id, key_value::ledger_identifier);

  SELECT * INTO slot_row
    FROM idempotency_keys
   WHERE principal_id = authorization_row.principal_id
     AND idempotency_key = key_value
   FOR UPDATE;
  existing_slot := FOUND;
  IF existing_slot THEN
    IF slot_row.principal_binding_sha256 IS DISTINCT FROM authorization_row.principal_binding_sha256 OR
       slot_row.state_namespace IS DISTINCT FROM state_namespace_value OR
       slot_row.request_id IS DISTINCT FROM request_id_value OR
       slot_row.operation IS DISTINCT FROM expected_operation OR
       slot_row.mutation_request_sha256 IS DISTINCT FROM request_digest_value OR
       slot_row.request_raw IS DISTINCT FROM request_raw_value OR
       slot_row.evidence_schema IS DISTINCT FROM evidence_schema_value OR
       slot_row.evidence_sha256 IS DISTINCT FROM evidence_digest_value OR
       slot_row.evidence_raw IS DISTINCT FROM evidence_raw_value THEN
      RETURN _empty_reply(409, 'CONFLICT');
    END IF;
    IF authorization_row.authorization_generation < slot_row.authorization_generation THEN
      RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'current authorization generation is below the stored result floor';
    END IF;
    IF EXISTS (
      SELECT 1 FROM result_tombstones
       WHERE principal_id = slot_row.principal_id AND idempotency_key = slot_row.idempotency_key
    ) THEN
      RETURN _empty_reply(410, 'GONE');
    END IF;
    IF NOT EXISTS (SELECT 1 FROM atomic_results WHERE result_id = slot_row.result_id) THEN
      RAISE EXCEPTION USING ERRCODE = 'XX001', MESSAGE = 'committed idempotency slot has no exact result';
    END IF;
    RETURN _verified_replay_reply(slot_row.result_id, 'EXACT_REPLAY');
  END IF;

  result_id_value := nextval('result_id_seq');
  INSERT INTO idempotency_keys(
    principal_id, idempotency_key, result_id, principal_binding_sha256,
    authorization_generation, state_namespace, request_id, operation,
    mutation_request_sha256, request_raw, evidence_schema, evidence_sha256, evidence_raw
  ) VALUES (
    authorization_row.principal_id, key_value, result_id_value,
    authorization_row.principal_binding_sha256, authorization_row.authorization_generation,
    state_namespace_value, request_id_value, expected_operation, request_digest_value,
    request_raw_value, evidence_schema_value, evidence_digest_value, evidence_raw_value
  );

  -- Stable lock order is key barrier -> immutable slot -> namespace row.
  PERFORM 1 FROM state_namespaces
   WHERE state_namespace = state_namespace_value
   FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION USING ERRCODE = 'XX001', MESSAGE = 'authorized state namespace is missing';
  END IF;
  SELECT * INTO STRICT state_row
    FROM state_versions
   WHERE state_namespace = state_namespace_value
   ORDER BY state_sequence DESC
   LIMIT 1;
  SELECT * INTO STRICT trust_policy
    FROM trust_policies
   WHERE state_namespace = state_namespace_value
   FOR SHARE;

  IF expected_state_sequence_value IS DISTINCT FROM state_row.state_sequence OR
     expected_checkpoint_value IS DISTINCT FROM state_row.current_checkpoint_sha256 OR
     expected_pending_prepare_value IS DISTINCT FROM state_row.pending_prepare_sha256 THEN
    RAISE EXCEPTION USING ERRCODE = '40001', MESSAGE = 'STATE_CAS_CONFLICT';
  END IF;
  IF state_row.state_sequence = 9223372036854775807 THEN
    RAISE EXCEPTION USING ERRCODE = '22003', MESSAGE = 'state sequence exhausted';
  END IF;
  after_state_sequence_value := state_row.state_sequence + 1;

  artifact_json := _json_object(artifact_raw_value, 'signed artifact');
  response_json := _json_object(response_raw_value, 'mutation response');
  receipt_json := _json_object(receipt_raw_value, 'signed result receipt');
  artifact_digest_value := _sha256(artifact_raw_value);
  response_digest_value := _sha256(response_raw_value);
  receipt_digest_value := _sha256(receipt_raw_value);

  IF _jsonb_object_key_count(response_json) IS DISTINCT FROM 12 OR NOT response_json ?& ARRAY[
       'schema','request_id','idempotency_key','operation','mutation_request_sha256','status',
       'artifact_type','artifact_sha256','artifact_base64','witness_state_sequence',
       'current_checkpoint_sha256','pending_prepare_sha256'
     ] THEN
    RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'mutation response has an invalid exact field set';
  END IF;
  PERFORM _assert_string_fields(response_json, ARRAY[
    'schema','request_id','idempotency_key','operation','mutation_request_sha256','status',
    'artifact_type','artifact_sha256','artifact_base64','current_checkpoint_sha256','pending_prepare_sha256'
  ], 'mutation response');
  IF jsonb_typeof(response_json -> 'witness_state_sequence') IS DISTINCT FROM 'number' OR
     _positive_bigint(response_json, 'witness_state_sequence') IS DISTINCT FROM after_state_sequence_value THEN
    RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'response witness state sequence is invalid';
  END IF;
  artifact_type_value := response_json ->> 'artifact_type';
  IF response_json ->> 'schema' IS DISTINCT FROM 'w2cpay.finality-anchor-mutation-response.v2' OR
     response_json ->> 'request_id' IS DISTINCT FROM request_id_value OR
     response_json ->> 'idempotency_key' IS DISTINCT FROM key_value OR
     response_json ->> 'operation' IS DISTINCT FROM expected_operation::text OR
     response_json ->> 'mutation_request_sha256' IS DISTINCT FROM request_digest_value OR
     response_json ->> 'status' IS DISTINCT FROM 'OK' OR
     response_json ->> 'artifact_sha256' IS DISTINCT FROM artifact_digest_value OR
     response_json ->> 'artifact_base64' IS DISTINCT FROM _base64url(artifact_raw_value) THEN
    RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'response request/artifact raw binding is invalid';
  END IF;

  IF _jsonb_object_key_count(receipt_json) IS DISTINCT FROM 29 OR NOT receipt_json ?& ARRAY[
       'schema','verification_policy_version','witness_set_id','anchor_trust_store_sha256',
       'anchor_trust_sequence','state_namespace','principal_binding_sha256','authorization_generation',
       'request_id','idempotency_key','mutation_operation','transition_operation',
       'mutation_request_sha256','request_evidence_schema','request_evidence_sha256',
       'artifact_type','artifact_sha256','before_state_sequence','after_state_sequence',
       'before_current_checkpoint_sha256','before_pending_prepare_sha256',
       'before_pending_state_sha256','before_pending_transition_operation',
       'after_current_checkpoint_sha256','after_pending_prepare_sha256',
       'after_pending_state_sha256','after_pending_transition_operation','completed_at','signatures'
     ] THEN
    RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'signed result receipt has an invalid exact field set';
  END IF;
  PERFORM _assert_string_fields(receipt_json, ARRAY[
    'schema','witness_set_id','anchor_trust_store_sha256','state_namespace',
    'principal_binding_sha256','request_id','idempotency_key','mutation_operation',
    'transition_operation','mutation_request_sha256','request_evidence_schema',
    'request_evidence_sha256','artifact_type','artifact_sha256',
    'before_current_checkpoint_sha256','before_pending_prepare_sha256',
    'before_pending_state_sha256','before_pending_transition_operation',
    'after_current_checkpoint_sha256','after_pending_prepare_sha256',
    'after_pending_state_sha256','after_pending_transition_operation','completed_at'
  ], 'signed result receipt');
  IF jsonb_typeof(receipt_json -> 'verification_policy_version') IS DISTINCT FROM 'number' OR
     _positive_bigint(receipt_json, 'verification_policy_version') IS DISTINCT FROM 2 OR
     jsonb_typeof(receipt_json -> 'anchor_trust_sequence') IS DISTINCT FROM 'number' OR
     _positive_bigint(receipt_json, 'anchor_trust_sequence') < 1 OR
     jsonb_typeof(receipt_json -> 'authorization_generation') IS DISTINCT FROM 'number' OR
     _positive_bigint(receipt_json, 'authorization_generation') IS DISTINCT FROM authorization_row.authorization_generation OR
     jsonb_typeof(receipt_json -> 'before_state_sequence') IS DISTINCT FROM 'number' OR
     _positive_bigint(receipt_json, 'before_state_sequence') IS DISTINCT FROM state_row.state_sequence OR
     jsonb_typeof(receipt_json -> 'after_state_sequence') IS DISTINCT FROM 'number' OR
     _positive_bigint(receipt_json, 'after_state_sequence') IS DISTINCT FROM after_state_sequence_value OR
     jsonb_typeof(receipt_json -> 'signatures') IS DISTINCT FROM 'array' OR
     jsonb_array_length(receipt_json -> 'signatures') < 1 THEN
    RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'signed result receipt numeric/signature shape is invalid';
  END IF;
  transition_operation_value := receipt_json ->> 'transition_operation';
  completed_at_value := receipt_json ->> 'completed_at';
  IF receipt_json ->> 'schema' IS DISTINCT FROM 'w2cpay.finality-anchor-signed-result-receipt.v2' OR
     receipt_json ->> 'state_namespace' IS DISTINCT FROM state_namespace_value OR
     receipt_json ->> 'principal_binding_sha256' IS DISTINCT FROM authorization_row.principal_binding_sha256 OR
     receipt_json ->> 'request_id' IS DISTINCT FROM request_id_value OR
     receipt_json ->> 'idempotency_key' IS DISTINCT FROM key_value OR
     receipt_json ->> 'mutation_operation' IS DISTINCT FROM expected_operation::text OR
     receipt_json ->> 'mutation_request_sha256' IS DISTINCT FROM request_digest_value OR
     receipt_json ->> 'request_evidence_schema' IS DISTINCT FROM evidence_schema_value OR
     receipt_json ->> 'request_evidence_sha256' IS DISTINCT FROM evidence_digest_value OR
     receipt_json ->> 'artifact_type' IS DISTINCT FROM artifact_type_value OR
     receipt_json ->> 'artifact_sha256' IS DISTINCT FROM artifact_digest_value OR
     receipt_json ->> 'before_current_checkpoint_sha256' IS DISTINCT FROM state_row.current_checkpoint_sha256 OR
     receipt_json ->> 'before_pending_prepare_sha256' IS DISTINCT FROM state_row.pending_prepare_sha256 OR
     receipt_json ->> 'before_pending_state_sha256' IS DISTINCT FROM state_row.pending_state_sha256 OR
     receipt_json ->> 'before_pending_transition_operation' IS DISTINCT FROM state_row.pending_transition_operation OR
     NOT _valid_identifier(receipt_json ->> 'witness_set_id') OR
     NOT _valid_digest(receipt_json ->> 'anchor_trust_store_sha256', false) OR
     transition_operation_value NOT IN
       ('commit-bundle', 'commit-rotation', 'commit-revocation', 'commit-recovery') THEN
    RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'signed result receipt request/state binding is invalid';
  END IF;
  IF _sha256(historical_trust_raw_value) IS DISTINCT FROM receipt_json ->> 'anchor_trust_store_sha256' OR
     _sha256(before_checkpoint_raw_value) IS DISTINCT FROM state_row.current_checkpoint_sha256 OR
     _positive_bigint(receipt_json, 'anchor_trust_sequence') < trust_policy.minimum_anchor_trust_sequence THEN
    RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'historical verifier input chain/current trust floor binding is invalid';
  END IF;
  IF completed_at_value !~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}Z$' THEN
    RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'receipt completion time is noncanonical';
  END IF;
  BEGIN
    IF to_char(completed_at_value::timestamptz AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')
         IS DISTINCT FROM completed_at_value OR
       completed_at_value::timestamptz > clock_timestamp() + interval '5 minutes' THEN
      RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'receipt completion time is invalid';
    END IF;
  EXCEPTION WHEN invalid_datetime_format OR datetime_field_overflow THEN
    RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'receipt completion time is invalid';
  END;

  IF expected_operation = 'prepare' THEN
    IF evidence_schema_value IS DISTINCT FROM 'w2cpay.finality-anchor-prepare-evidence.v2' OR
       _jsonb_object_key_count(evidence_json) IS DISTINCT FROM 8 OR NOT evidence_json ?& ARRAY[
         'schema','current_epoch','current_floor_sha256','next_epoch','next_floor_sha256',
         'handoff_receipt_sha256','pending_state_sha256','transition_operation'
       ] THEN
      RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'prepare evidence shape is invalid';
    END IF;
    PERFORM _assert_string_fields(evidence_json, ARRAY[
      'schema','current_floor_sha256','next_floor_sha256','handoff_receipt_sha256',
      'pending_state_sha256','transition_operation'
    ], 'prepare evidence');
    IF jsonb_typeof(evidence_json -> 'current_epoch') IS DISTINCT FROM 'number' OR
       jsonb_typeof(evidence_json -> 'next_epoch') IS DISTINCT FROM 'number' OR
       _positive_bigint(evidence_json, 'next_epoch') IS DISTINCT FROM _positive_bigint(evidence_json, 'current_epoch') + 1 OR
       evidence_json ->> 'schema' IS DISTINCT FROM evidence_schema_value OR
       evidence_json ->> 'transition_operation' IS DISTINCT FROM transition_operation_value OR
       NOT _valid_digest(evidence_json ->> 'current_floor_sha256', false) OR
       NOT _valid_digest(evidence_json ->> 'next_floor_sha256', false) OR
       NOT _valid_digest(evidence_json ->> 'handoff_receipt_sha256', false) OR
       NOT _valid_digest(evidence_json ->> 'pending_state_sha256', false) THEN
      RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'prepare evidence binding is invalid';
    END IF;
    IF state_row.pending_prepare_sha256 IS DISTINCT FROM zero_digest OR
       state_row.pending_state_sha256 IS DISTINCT FROM zero_digest OR
       state_row.pending_transition_operation IS DISTINCT FROM '' OR
       expected_pending_prepare_value IS DISTINCT FROM zero_digest OR
       octet_length(before_prepare_raw_value) IS DISTINCT FROM 0 THEN
      RAISE EXCEPTION USING ERRCODE = '40001', MESSAGE = 'PREPARE_STATE_CAS_CONFLICT';
    END IF;
    IF artifact_type_value IS DISTINCT FROM 'w2cpay.finality-floor-anchor-prepare.v1' OR
       _jsonb_object_key_count(artifact_json) IS DISTINCT FROM 14 OR NOT artifact_json ?& ARRAY[
         'schema','verification_policy_version','witness_set_id','current_checkpoint_sha256',
         'current_epoch','current_floor_sha256','next_epoch','next_floor_sha256',
         'handoff_receipt_sha256','operation','nonce','issued_at','expires_at','signatures'
       ] THEN
      RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'Prepare artifact shape is invalid';
    END IF;
    PERFORM _assert_string_fields(artifact_json, ARRAY[
      'schema','witness_set_id','current_checkpoint_sha256','current_floor_sha256',
      'next_floor_sha256','handoff_receipt_sha256','operation','nonce','issued_at','expires_at'
    ], 'Prepare artifact');
    IF jsonb_typeof(artifact_json -> 'verification_policy_version') IS DISTINCT FROM 'number' OR
       _positive_bigint(artifact_json, 'verification_policy_version') IS DISTINCT FROM 1 OR
       jsonb_typeof(artifact_json -> 'current_epoch') IS DISTINCT FROM 'number' OR
       jsonb_typeof(artifact_json -> 'next_epoch') IS DISTINCT FROM 'number' OR
       artifact_json ->> 'witness_set_id' IS DISTINCT FROM receipt_json ->> 'witness_set_id' THEN
      RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'Prepare artifact policy/witness binding is invalid';
    END IF;
    IF artifact_json ->> 'schema' IS DISTINCT FROM artifact_type_value OR
       artifact_json ->> 'current_checkpoint_sha256' IS DISTINCT FROM state_row.current_checkpoint_sha256 OR
       artifact_json ->> 'current_epoch' IS DISTINCT FROM evidence_json ->> 'current_epoch' OR
       artifact_json ->> 'current_floor_sha256' IS DISTINCT FROM evidence_json ->> 'current_floor_sha256' OR
       artifact_json ->> 'next_epoch' IS DISTINCT FROM evidence_json ->> 'next_epoch' OR
       artifact_json ->> 'next_floor_sha256' IS DISTINCT FROM evidence_json ->> 'next_floor_sha256' OR
       artifact_json ->> 'handoff_receipt_sha256' IS DISTINCT FROM evidence_json ->> 'handoff_receipt_sha256' OR
       artifact_json ->> 'operation' IS DISTINCT FROM transition_operation_value OR
       jsonb_typeof(artifact_json -> 'signatures') IS DISTINCT FROM 'array' OR
       jsonb_array_length(artifact_json -> 'signatures') < 1 THEN
      RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'Prepare artifact/evidence binding is invalid';
    END IF;
    after_current_checkpoint_value := state_row.current_checkpoint_sha256;
    after_pending_prepare_value := artifact_digest_value;
    after_pending_state_value := evidence_json ->> 'pending_state_sha256';
    after_pending_transition_value := transition_operation_value;
  ELSE
    IF evidence_schema_value IS DISTINCT FROM 'w2cpay.finality-anchor-finalize-evidence.v2' OR
       _jsonb_object_key_count(evidence_json) IS DISTINCT FROM 5 OR NOT evidence_json ?& ARRAY[
         'schema','expected_prepare_sha256','pending_state_sha256','next_epoch','next_floor_sha256'
       ] THEN
      RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'finalize evidence shape is invalid';
    END IF;
    PERFORM _assert_string_fields(evidence_json, ARRAY[
      'schema','expected_prepare_sha256','pending_state_sha256','next_floor_sha256'
    ], 'finalize evidence');
    IF jsonb_typeof(evidence_json -> 'next_epoch') IS DISTINCT FROM 'number' OR
       _positive_bigint(evidence_json, 'next_epoch') < 2 THEN
      RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'finalize evidence next_epoch is outside the exact ABI range';
    END IF;
    IF evidence_json ->> 'schema' IS DISTINCT FROM evidence_schema_value OR
       evidence_json ->> 'expected_prepare_sha256' IS DISTINCT FROM state_row.pending_prepare_sha256 OR
       evidence_json ->> 'pending_state_sha256' IS DISTINCT FROM state_row.pending_state_sha256 OR
       NOT _valid_digest(evidence_json ->> 'next_floor_sha256', false) OR
       state_row.pending_prepare_sha256 IS DISTINCT FROM expected_pending_prepare_value OR
       state_row.pending_prepare_sha256 = zero_digest OR
       state_row.pending_state_sha256 = zero_digest OR
       state_row.pending_transition_operation IS DISTINCT FROM transition_operation_value OR
       _sha256(before_prepare_raw_value) IS DISTINCT FROM state_row.pending_prepare_sha256 THEN
      RAISE EXCEPTION USING ERRCODE = '40001', MESSAGE = 'FINALIZE_STATE_CAS_CONFLICT';
    END IF;
    SELECT * INTO previous_prepare_result
      FROM atomic_results
     WHERE state_namespace = state_namespace_value
       AND artifact_sha256 = state_row.pending_prepare_sha256
       AND operation = 'prepare';
    IF NOT FOUND OR previous_prepare_result.transition_operation IS DISTINCT FROM transition_operation_value THEN
      RAISE EXCEPTION USING ERRCODE = 'XX001', MESSAGE = 'pending Prepare transition provenance is missing';
    END IF;
    IF previous_prepare_result.artifact_raw IS DISTINCT FROM before_prepare_raw_value THEN
      RAISE EXCEPTION USING ERRCODE = 'XX001', MESSAGE = 'historical Prepare bytes differ from pending result';
    END IF;
    IF artifact_type_value IS DISTINCT FROM 'w2cpay.finality-floor-anchor-checkpoint.v1' OR
       _jsonb_object_key_count(artifact_json) IS DISTINCT FROM 10 OR NOT artifact_json ?& ARRAY[
         'schema','verification_policy_version','witness_set_id','epoch','floor_sha256',
         'previous_checkpoint_sha256','prepare_sha256','issued_at','expires_at','signatures'
       ] THEN
      RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'Checkpoint artifact shape is invalid';
    END IF;
    PERFORM _assert_string_fields(artifact_json, ARRAY[
      'schema','witness_set_id','floor_sha256','previous_checkpoint_sha256',
      'prepare_sha256','issued_at','expires_at'
    ], 'Checkpoint artifact');
    IF jsonb_typeof(artifact_json -> 'verification_policy_version') IS DISTINCT FROM 'number' OR
       _positive_bigint(artifact_json, 'verification_policy_version') IS DISTINCT FROM 1 OR
       jsonb_typeof(artifact_json -> 'epoch') IS DISTINCT FROM 'number' OR
       _positive_bigint(artifact_json, 'epoch') < 2 OR
       artifact_json ->> 'witness_set_id' IS DISTINCT FROM receipt_json ->> 'witness_set_id' THEN
      RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'Checkpoint artifact policy/witness binding is invalid';
    END IF;
    IF artifact_json ->> 'schema' IS DISTINCT FROM artifact_type_value OR
       artifact_json ->> 'previous_checkpoint_sha256' IS DISTINCT FROM state_row.current_checkpoint_sha256 OR
       artifact_json ->> 'prepare_sha256' IS DISTINCT FROM state_row.pending_prepare_sha256 OR
       _positive_bigint(artifact_json, 'epoch') IS DISTINCT FROM
         _positive_bigint(evidence_json, 'next_epoch') OR
       artifact_json ->> 'floor_sha256' IS DISTINCT FROM evidence_json ->> 'next_floor_sha256' OR
       jsonb_typeof(artifact_json -> 'signatures') IS DISTINCT FROM 'array' OR
       jsonb_array_length(artifact_json -> 'signatures') < 1 THEN
      RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'Checkpoint artifact/evidence binding is invalid';
    END IF;
    after_current_checkpoint_value := artifact_digest_value;
    after_pending_prepare_value := zero_digest;
    after_pending_state_value := zero_digest;
    after_pending_transition_value := '';
  END IF;

  IF response_json ->> 'current_checkpoint_sha256' IS DISTINCT FROM after_current_checkpoint_value OR
     response_json ->> 'pending_prepare_sha256' IS DISTINCT FROM after_pending_prepare_value OR
     receipt_json ->> 'after_current_checkpoint_sha256' IS DISTINCT FROM after_current_checkpoint_value OR
     receipt_json ->> 'after_pending_prepare_sha256' IS DISTINCT FROM after_pending_prepare_value OR
     receipt_json ->> 'after_pending_state_sha256' IS DISTINCT FROM after_pending_state_value OR
     receipt_json ->> 'after_pending_transition_operation' IS DISTINCT FROM after_pending_transition_value THEN
    RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'response/receipt after-state binding is invalid';
  END IF;

  INSERT INTO atomic_results(
    result_id, principal_id, idempotency_key, state_namespace, operation,
    transition_operation, mutation_request_sha256, artifact_type, artifact_sha256,
    artifact_raw, mutation_response_sha256, response_raw, signed_receipt_sha256,
    signed_receipt_raw, historical_trust_store_sha256, historical_trust_store_raw,
    before_checkpoint_raw, before_prepare_sha256, before_prepare_raw,
    before_state_sequence, after_state_sequence,
    before_current_checkpoint_sha256, before_pending_prepare_sha256,
    before_pending_state_sha256, before_pending_transition_operation,
    after_current_checkpoint_sha256, after_pending_prepare_sha256,
    after_pending_state_sha256, after_pending_transition_operation,
    original_authorization_generation, original_trust_policy_generation,
    original_minimum_anchor_trust_sequence, completed_at_canonical
  ) VALUES (
    result_id_value, authorization_row.principal_id, key_value, state_namespace_value,
    expected_operation, transition_operation_value, request_digest_value,
    artifact_type_value, artifact_digest_value, artifact_raw_value,
    response_digest_value, response_raw_value, receipt_digest_value, receipt_raw_value,
    _sha256(historical_trust_raw_value), historical_trust_raw_value,
    before_checkpoint_raw_value,
    CASE WHEN expected_operation='prepare' THEN zero_digest ELSE _sha256(before_prepare_raw_value) END,
    before_prepare_raw_value,
    state_row.state_sequence, after_state_sequence_value,
    state_row.current_checkpoint_sha256, state_row.pending_prepare_sha256,
    state_row.pending_state_sha256, state_row.pending_transition_operation,
    after_current_checkpoint_value, after_pending_prepare_value,
    after_pending_state_value, after_pending_transition_value,
    authorization_row.authorization_generation, trust_policy.policy_generation,
    trust_policy.minimum_anchor_trust_sequence, completed_at_value
  );
  INSERT INTO state_versions(
    state_namespace, state_sequence, previous_state_sequence, current_checkpoint_sha256,
    pending_prepare_sha256, pending_state_sha256,
    pending_transition_operation, result_id
  ) VALUES (
    state_namespace_value, after_state_sequence_value, state_row.state_sequence, after_current_checkpoint_value,
    after_pending_prepare_value, after_pending_state_value,
    after_pending_transition_value, result_id_value
  );

  INSERT INTO current_result_verifications(
    result_id, state_namespace, policy_generation, minimum_anchor_trust_sequence,
    policy_floor_sha256, verification_source, verification_evidence_sha256,
    verification_evidence_raw, verifier_actor
  ) VALUES (
    result_id_value, state_namespace_value, trust_policy.policy_generation,
    trust_policy.minimum_anchor_trust_sequence, trust_policy.policy_floor_sha256,
    'mutation-preverified', receipt_digest_value, receipt_raw_value, actor
  );

  RETURN _completed_reply(result_id_value, 'COMPLETED');
END
$fn$;

CREATE FUNCTION _guard_idempotency_insert() RETURNS trigger
LANGUAGE plpgsql
SET search_path = finality_anchor_exact_result_ledger_v2_candidate, pg_catalog
AS $fn$
DECLARE request_json jsonb; evidence_json jsonb;
BEGIN
  request_json := _json_object(NEW.request_raw, 'slot request');
  evidence_json := _json_object(NEW.evidence_raw, 'slot evidence');
  IF NEW.mutation_request_sha256 IS DISTINCT FROM _request_digest(NEW.operation, NEW.request_raw) OR
     NEW.evidence_sha256 IS DISTINCT FROM _sha256(NEW.evidence_raw) OR
     request_json ->> 'request_id' IS DISTINCT FROM NEW.request_id OR
     request_json ->> 'idempotency_key' IS DISTINCT FROM NEW.idempotency_key OR
     request_json ->> 'operation' IS DISTINCT FROM NEW.operation::text OR
     request_json ->> 'state_namespace' IS DISTINCT FROM NEW.state_namespace OR
     request_json ->> 'principal_binding_sha256' IS DISTINCT FROM NEW.principal_binding_sha256 OR
     request_json ->> 'evidence_schema' IS DISTINCT FROM NEW.evidence_schema OR
     request_json ->> 'evidence_sha256' IS DISTINCT FROM NEW.evidence_sha256 OR
     request_json -> 'evidence' IS DISTINCT FROM evidence_json THEN
    RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'idempotency slot raw/scalar binding is invalid';
  END IF;
  RETURN NEW;
END
$fn$;

CREATE FUNCTION _guard_authorization_update() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog
AS $fn$
BEGIN
  IF NEW.actor_role IS DISTINCT FROM OLD.actor_role OR
     NEW.principal_id IS DISTINCT FROM OLD.principal_id OR
     NEW.principal_binding_sha256 IS DISTINCT FROM OLD.principal_binding_sha256 OR
     NEW.state_namespace IS DISTINCT FROM OLD.state_namespace OR
     NEW.authorization_generation <= OLD.authorization_generation THEN
    RAISE EXCEPTION USING ERRCODE = '55000', MESSAGE = 'principal authorization update is not strictly monotonic';
  END IF;
  RETURN NEW;
END
$fn$;

CREATE FUNCTION _guard_trust_policy_update() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog
AS $fn$
BEGIN
  IF NEW.state_namespace IS DISTINCT FROM OLD.state_namespace OR
     NEW.policy_generation <= OLD.policy_generation OR
     NEW.minimum_anchor_trust_sequence < OLD.minimum_anchor_trust_sequence OR
     NEW.policy_floor_sha256 IS NOT DISTINCT FROM OLD.policy_floor_sha256 THEN
    RAISE EXCEPTION USING ERRCODE = '55000', MESSAGE = 'trust policy update is not strictly monotonic';
  END IF;
  RETURN NEW;
END
$fn$;

CREATE FUNCTION _guard_atomic_result_insert() RETURNS trigger
LANGUAGE plpgsql
SET search_path = finality_anchor_exact_result_ledger_v2_candidate, pg_catalog
AS $fn$
DECLARE slot_row idempotency_keys%ROWTYPE; before_row state_versions%ROWTYPE;
        policy_row trust_policies%ROWTYPE;
        response_json jsonb; receipt_json jsonb;
BEGIN
  SELECT * INTO STRICT slot_row
    FROM idempotency_keys
   WHERE principal_id = NEW.principal_id
     AND idempotency_key = NEW.idempotency_key
     AND result_id = NEW.result_id;
  SELECT * INTO STRICT before_row
    FROM state_versions
   WHERE state_namespace = NEW.state_namespace
     AND state_sequence = NEW.before_state_sequence;
  SELECT * INTO STRICT policy_row FROM trust_policies
   WHERE state_namespace=NEW.state_namespace;
  response_json := _json_object(NEW.response_raw, 'result response');
  receipt_json := _json_object(NEW.signed_receipt_raw, 'result receipt');
  IF NEW.mutation_request_sha256 IS DISTINCT FROM slot_row.mutation_request_sha256 OR
     NEW.operation IS DISTINCT FROM slot_row.operation OR
     NEW.state_namespace IS DISTINCT FROM slot_row.state_namespace OR
     NEW.original_authorization_generation IS DISTINCT FROM slot_row.authorization_generation OR
     NEW.original_trust_policy_generation IS DISTINCT FROM policy_row.policy_generation OR
     NEW.original_minimum_anchor_trust_sequence IS DISTINCT FROM policy_row.minimum_anchor_trust_sequence OR
     NEW.before_current_checkpoint_sha256 IS DISTINCT FROM before_row.current_checkpoint_sha256 OR
     NEW.before_pending_prepare_sha256 IS DISTINCT FROM before_row.pending_prepare_sha256 OR
     NEW.before_pending_state_sha256 IS DISTINCT FROM before_row.pending_state_sha256 OR
     NEW.before_pending_transition_operation IS DISTINCT FROM before_row.pending_transition_operation OR
     NEW.artifact_sha256 IS DISTINCT FROM _sha256(NEW.artifact_raw) OR
     NEW.mutation_response_sha256 IS DISTINCT FROM _sha256(NEW.response_raw) OR
     NEW.signed_receipt_sha256 IS DISTINCT FROM _sha256(NEW.signed_receipt_raw) OR
     NEW.historical_trust_store_sha256 IS DISTINCT FROM _sha256(NEW.historical_trust_store_raw) OR
     NEW.before_current_checkpoint_sha256 IS DISTINCT FROM _sha256(NEW.before_checkpoint_raw) OR
     (NEW.operation='prepare' AND
       (octet_length(NEW.before_prepare_raw) IS DISTINCT FROM 0 OR NEW.before_prepare_sha256 IS DISTINCT FROM repeat('0',64))) OR
     (NEW.operation='finalize' AND NEW.before_prepare_sha256 IS DISTINCT FROM _sha256(NEW.before_prepare_raw)) OR
     response_json ->> 'mutation_request_sha256' IS DISTINCT FROM NEW.mutation_request_sha256 OR
     response_json ->> 'artifact_type' IS DISTINCT FROM NEW.artifact_type OR
     response_json ->> 'artifact_sha256' IS DISTINCT FROM NEW.artifact_sha256 OR
     response_json ->> 'artifact_base64' IS DISTINCT FROM _base64url(NEW.artifact_raw) OR
     response_json ->> 'current_checkpoint_sha256' IS DISTINCT FROM NEW.after_current_checkpoint_sha256 OR
     response_json ->> 'pending_prepare_sha256' IS DISTINCT FROM NEW.after_pending_prepare_sha256 OR
     receipt_json ->> 'mutation_request_sha256' IS DISTINCT FROM NEW.mutation_request_sha256 OR
     receipt_json ->> 'anchor_trust_store_sha256' IS DISTINCT FROM NEW.historical_trust_store_sha256 OR
     receipt_json ->> 'artifact_type' IS DISTINCT FROM NEW.artifact_type OR
     receipt_json ->> 'artifact_sha256' IS DISTINCT FROM NEW.artifact_sha256 OR
     receipt_json ->> 'before_current_checkpoint_sha256' IS DISTINCT FROM NEW.before_current_checkpoint_sha256 OR
     receipt_json ->> 'before_pending_prepare_sha256' IS DISTINCT FROM NEW.before_pending_prepare_sha256 OR
     receipt_json ->> 'before_pending_state_sha256' IS DISTINCT FROM NEW.before_pending_state_sha256 OR
     receipt_json ->> 'before_pending_transition_operation' IS DISTINCT FROM NEW.before_pending_transition_operation OR
     receipt_json ->> 'after_current_checkpoint_sha256' IS DISTINCT FROM NEW.after_current_checkpoint_sha256 OR
     receipt_json ->> 'after_pending_prepare_sha256' IS DISTINCT FROM NEW.after_pending_prepare_sha256 OR
     receipt_json ->> 'after_pending_state_sha256' IS DISTINCT FROM NEW.after_pending_state_sha256 OR
     receipt_json ->> 'after_pending_transition_operation' IS DISTINCT FROM NEW.after_pending_transition_operation OR
     receipt_json ->> 'completed_at' IS DISTINCT FROM NEW.completed_at_canonical THEN
    RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'atomic result raw/scalar binding is invalid';
  END IF;
  RETURN NEW;
END
$fn$;

CREATE FUNCTION _guard_state_version_insert() RETURNS trigger
LANGUAGE plpgsql
SET search_path = finality_anchor_exact_result_ledger_v2_candidate, pg_catalog
AS $fn$
DECLARE result_row atomic_results%ROWTYPE; previous_row state_versions%ROWTYPE;
BEGIN
  IF NEW.state_sequence = 1 THEN
    IF NEW.result_id IS NOT NULL THEN
      RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'genesis state cannot name a result';
    END IF;
    RETURN NEW;
  END IF;
  SELECT * INTO STRICT result_row FROM atomic_results WHERE result_id = NEW.result_id;
  SELECT * INTO STRICT previous_row
    FROM state_versions
   WHERE state_namespace = NEW.state_namespace
     AND state_sequence = NEW.previous_state_sequence;
  IF NEW.state_namespace IS DISTINCT FROM result_row.state_namespace OR
     NEW.state_sequence IS DISTINCT FROM result_row.after_state_sequence OR
     NEW.previous_state_sequence IS DISTINCT FROM result_row.before_state_sequence OR
     previous_row.current_checkpoint_sha256 IS DISTINCT FROM result_row.before_current_checkpoint_sha256 OR
     previous_row.pending_prepare_sha256 IS DISTINCT FROM result_row.before_pending_prepare_sha256 OR
     previous_row.pending_state_sha256 IS DISTINCT FROM result_row.before_pending_state_sha256 OR
     previous_row.pending_transition_operation IS DISTINCT FROM result_row.before_pending_transition_operation OR
     NEW.current_checkpoint_sha256 IS DISTINCT FROM result_row.after_current_checkpoint_sha256 OR
     NEW.pending_prepare_sha256 IS DISTINCT FROM result_row.after_pending_prepare_sha256 OR
     NEW.pending_state_sha256 IS DISTINCT FROM result_row.after_pending_state_sha256 OR
     NEW.pending_transition_operation IS DISTINCT FROM result_row.after_pending_transition_operation THEN
    RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'state version/result binding is invalid';
  END IF;
  RETURN NEW;
END
$fn$;

CREATE FUNCTION _guard_tombstone_insert() RETURNS trigger
LANGUAGE plpgsql
SET search_path = finality_anchor_exact_result_ledger_v2_candidate, pg_catalog
AS $fn$
DECLARE result_row atomic_results%ROWTYPE;
BEGIN
  SELECT * INTO STRICT result_row FROM atomic_results WHERE result_id = NEW.result_id;
  IF NEW.principal_id IS DISTINCT FROM result_row.principal_id OR
     NEW.idempotency_key IS DISTINCT FROM result_row.idempotency_key OR
     NEW.operation IS DISTINCT FROM result_row.operation OR
     NEW.mutation_request_sha256 IS DISTINCT FROM result_row.mutation_request_sha256 OR
     NEW.artifact_sha256 IS DISTINCT FROM result_row.artifact_sha256 OR
     NEW.mutation_response_sha256 IS DISTINCT FROM result_row.mutation_response_sha256 OR
     NEW.signed_receipt_sha256 IS DISTINCT FROM result_row.signed_receipt_sha256 OR
     NEW.completed_at_canonical IS DISTINCT FROM result_row.completed_at_canonical THEN
    RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'tombstone/result binding is invalid';
  END IF;
  RETURN NEW;
END
$fn$;

CREATE FUNCTION _guard_current_verification_insert() RETURNS trigger
LANGUAGE plpgsql
SET search_path = finality_anchor_exact_result_ledger_v2_candidate, pg_catalog
AS $fn$
DECLARE result_row atomic_results%ROWTYPE; policy_row trust_policies%ROWTYPE; proof_json jsonb;
BEGIN
  SELECT * INTO STRICT result_row FROM atomic_results WHERE result_id=NEW.result_id;
  SELECT * INTO STRICT policy_row FROM trust_policies
   WHERE state_namespace=NEW.state_namespace;
  IF NEW.state_namespace IS DISTINCT FROM result_row.state_namespace OR
     NEW.verification_evidence_sha256 IS DISTINCT FROM _sha256(NEW.verification_evidence_raw) OR
     NEW.policy_generation IS DISTINCT FROM policy_row.policy_generation OR
     NEW.minimum_anchor_trust_sequence IS DISTINCT FROM policy_row.minimum_anchor_trust_sequence OR
     NEW.policy_floor_sha256 IS DISTINCT FROM policy_row.policy_floor_sha256 THEN
    RAISE EXCEPTION USING ERRCODE='23514', MESSAGE='current-policy verification/result/policy binding is invalid';
  END IF;
  IF NEW.verification_source='mutation-preverified' THEN
    IF NEW.policy_generation IS DISTINCT FROM result_row.original_trust_policy_generation OR
       NEW.minimum_anchor_trust_sequence IS DISTINCT FROM result_row.original_minimum_anchor_trust_sequence OR
       NEW.verification_evidence_raw IS DISTINCT FROM result_row.signed_receipt_raw THEN
      RAISE EXCEPTION USING ERRCODE='23514', MESSAGE='initial mutation verification binding is invalid';
    END IF;
  ELSE
    proof_json := _json_object(NEW.verification_evidence_raw, 'current-policy verification proof');
    PERFORM _assert_string_fields(proof_json, ARRAY[
      'schema','state_namespace','principal_binding_sha256','mutation_request_sha256',
      'mutation_response_sha256','signed_receipt_sha256','policy_floor_sha256'
    ], 'current-policy verification proof');
    IF _jsonb_object_key_count(proof_json) IS DISTINCT FROM 10 OR NOT proof_json ?& ARRAY[
         'schema','result_id','state_namespace','principal_binding_sha256',
         'mutation_request_sha256','mutation_response_sha256','signed_receipt_sha256',
         'policy_generation','policy_floor_sha256','minimum_anchor_trust_sequence'
       ] OR
       proof_json ->> 'schema' IS DISTINCT FROM 'w2cpay.finality-anchor-current-policy-verification.v1' OR
       _positive_bigint(proof_json,'result_id') IS DISTINCT FROM result_row.result_id OR
       proof_json ->> 'state_namespace' IS DISTINCT FROM result_row.state_namespace OR
       proof_json ->> 'principal_binding_sha256' IS DISTINCT FROM (
         SELECT principal_binding_sha256 FROM idempotency_keys WHERE result_id=result_row.result_id
       ) OR
       proof_json ->> 'mutation_request_sha256' IS DISTINCT FROM result_row.mutation_request_sha256 OR
       proof_json ->> 'mutation_response_sha256' IS DISTINCT FROM result_row.mutation_response_sha256 OR
       proof_json ->> 'signed_receipt_sha256' IS DISTINCT FROM result_row.signed_receipt_sha256 OR
       _positive_bigint(proof_json,'policy_generation') IS DISTINCT FROM policy_row.policy_generation OR
       proof_json ->> 'policy_floor_sha256' IS DISTINCT FROM policy_row.policy_floor_sha256 OR
       _positive_bigint(proof_json,'minimum_anchor_trust_sequence') IS DISTINCT FROM policy_row.minimum_anchor_trust_sequence THEN
      RAISE EXCEPTION USING ERRCODE='23514', MESSAGE='current-policy verification proof scalar binding is invalid';
    END IF;
  END IF;
  RETURN NEW;
END
$fn$;

CREATE TRIGGER guard_idempotency_insert
  BEFORE INSERT ON idempotency_keys
  FOR EACH ROW EXECUTE FUNCTION _guard_idempotency_insert();
CREATE TRIGGER guard_authorization_update
  BEFORE UPDATE ON principal_authorizations
  FOR EACH ROW EXECUTE FUNCTION _guard_authorization_update();
CREATE TRIGGER guard_trust_policy_update
  BEFORE UPDATE ON trust_policies
  FOR EACH ROW EXECUTE FUNCTION _guard_trust_policy_update();
CREATE TRIGGER guard_atomic_result_insert
  BEFORE INSERT ON atomic_results
  FOR EACH ROW EXECUTE FUNCTION _guard_atomic_result_insert();
CREATE TRIGGER guard_state_version_insert
  BEFORE INSERT ON state_versions
  FOR EACH ROW EXECUTE FUNCTION _guard_state_version_insert();
CREATE TRIGGER guard_tombstone_insert
  BEFORE INSERT ON result_tombstones
  FOR EACH ROW EXECUTE FUNCTION _guard_tombstone_insert();
CREATE TRIGGER guard_current_verification_insert
  BEFORE INSERT ON current_result_verifications
  FOR EACH ROW EXECUTE FUNCTION _guard_current_verification_insert();

CREATE FUNCTION commit_prepare(
  request_raw bytea,
  evidence_raw bytea,
  signed_prepare_raw bytea,
  response_raw bytea,
  signed_receipt_raw bytea,
  historical_trust_store_raw bytea,
  before_checkpoint_raw bytea
) RETURNS ledger_reply
LANGUAGE sql VOLATILE
SECURITY DEFINER
SET search_path = finality_anchor_exact_result_ledger_v2_candidate, pg_catalog
AS $fn$
  SELECT _commit_exact_result(
    'prepare'::mutation_operation, request_raw, evidence_raw, signed_prepare_raw,
    response_raw, signed_receipt_raw, historical_trust_store_raw,
    before_checkpoint_raw, ''::bytea
  )
$fn$;

CREATE FUNCTION commit_finalize(
  request_raw bytea,
  evidence_raw bytea,
  signed_checkpoint_raw bytea,
  response_raw bytea,
  signed_receipt_raw bytea,
  historical_trust_store_raw bytea,
  before_checkpoint_raw bytea,
  before_prepare_raw bytea
) RETURNS ledger_reply
LANGUAGE sql VOLATILE
SECURITY DEFINER
SET search_path = finality_anchor_exact_result_ledger_v2_candidate, pg_catalog
AS $fn$
  SELECT _commit_exact_result(
    'finalize'::mutation_operation, request_raw, evidence_raw, signed_checkpoint_raw,
    response_raw, signed_receipt_raw, historical_trust_store_raw,
    before_checkpoint_raw, before_prepare_raw
  )
$fn$;

CREATE FUNCTION resolve_exact(query_raw bytea) RETURNS ledger_reply
LANGUAGE plpgsql VOLATILE
SECURITY DEFINER
SET search_path = finality_anchor_exact_result_ledger_v2_candidate, pg_catalog
AS $fn$
DECLARE
  actor name;
  authorization_row principal_authorizations%ROWTYPE;
  query_json jsonb;
  key_value text;
  operation_value text;
  request_digest_value text;
  slot_row idempotency_keys%ROWTYPE;
BEGIN
  PERFORM _assert_transaction_context(false);
  IF query_raw IS NULL THEN
    RAISE EXCEPTION USING ERRCODE = '22004', MESSAGE = 'exact-result query cannot be NULL';
  END IF;
  actor := _actor_role();
  SELECT * INTO authorization_row
    FROM principal_authorizations
   WHERE actor_role = actor
   FOR SHARE;
  IF NOT FOUND OR NOT authorization_row.active OR NOT authorization_row.may_resolve THEN
    RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'current protected principal is not authorized to resolve';
  END IF;
  query_json := _json_object(query_raw, 'result query');
  IF _jsonb_object_key_count(query_json) IS DISTINCT FROM 6 OR NOT query_json ?& ARRAY[
       'schema','operation','state_namespace','principal_binding_sha256',
       'idempotency_key','mutation_request_sha256'
     ] THEN
    RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'result query has an invalid exact field set';
  END IF;
  PERFORM _assert_string_fields(query_json, ARRAY[
    'schema','operation','state_namespace','principal_binding_sha256',
    'idempotency_key','mutation_request_sha256'
  ], 'result query');
  key_value := query_json ->> 'idempotency_key';
  operation_value := query_json ->> 'operation';
  request_digest_value := query_json ->> 'mutation_request_sha256';
  IF query_json ->> 'schema' IS DISTINCT FROM 'w2cpay.finality-anchor-result-query.v1' OR
     query_json ->> 'state_namespace' IS DISTINCT FROM authorization_row.state_namespace OR
     query_json ->> 'principal_binding_sha256' IS DISTINCT FROM authorization_row.principal_binding_sha256 OR
     operation_value NOT IN ('prepare', 'finalize') OR NOT _valid_identifier(key_value) OR
     NOT _valid_digest(request_digest_value, false) THEN
    RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'result query is invalid';
  END IF;

  -- Under READ COMMITTED this VOLATILE function obtains the same transaction
  -- barrier used by mutation before taking a fresh slot read. A missing slot is
  -- therefore an authoritative per-key 404, not an in-flight INSERT race.
  PERFORM _key_barrier(authorization_row.principal_id, key_value::ledger_identifier);
  SELECT * INTO slot_row
    FROM idempotency_keys
   WHERE principal_id = authorization_row.principal_id
     AND idempotency_key = key_value
   FOR SHARE;
  IF NOT FOUND THEN
    RETURN _empty_reply(404, 'NOT_FOUND');
  END IF;
  IF slot_row.operation::text IS DISTINCT FROM operation_value OR
     slot_row.mutation_request_sha256 IS DISTINCT FROM request_digest_value OR
     slot_row.state_namespace IS DISTINCT FROM query_json ->> 'state_namespace' OR
     slot_row.principal_binding_sha256 IS DISTINCT FROM query_json ->> 'principal_binding_sha256' THEN
    RETURN _empty_reply(409, 'CONFLICT');
  END IF;
  IF slot_row.principal_binding_sha256 IS DISTINCT FROM authorization_row.principal_binding_sha256 OR
     slot_row.state_namespace IS DISTINCT FROM authorization_row.state_namespace OR
     authorization_row.authorization_generation < slot_row.authorization_generation THEN
    RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'stored result principal audience no longer matches';
  END IF;
  IF EXISTS (
    SELECT 1 FROM result_tombstones
     WHERE principal_id = slot_row.principal_id AND idempotency_key = slot_row.idempotency_key
  ) THEN
    RETURN _empty_reply(410, 'GONE');
  END IF;
  IF NOT EXISTS (SELECT 1 FROM atomic_results WHERE result_id = slot_row.result_id) THEN
    RAISE EXCEPTION USING ERRCODE = 'XX001', MESSAGE = 'committed idempotency slot has no exact result';
  END IF;
  RETURN _verified_replay_reply(slot_row.result_id, 'EXACT_REPLAY');
END
$fn$;

CREATE FUNCTION load_verifier_inputs(query_raw bytea) RETURNS verifier_inputs
LANGUAGE plpgsql VOLATILE
SECURITY DEFINER
SET search_path = finality_anchor_exact_result_ledger_v2_candidate, pg_catalog
AS $fn$
DECLARE
  actor name;
  verifier verifier_authorizations%ROWTYPE;
  authorization_row principal_authorizations%ROWTYPE;
  query_json jsonb;
  slot_row idempotency_keys%ROWTYPE;
  result_row atomic_results%ROWTYPE;
  policy_row trust_policies%ROWTYPE;
  key_value text;
BEGIN
  PERFORM _assert_transaction_context(false);
  actor := _actor_role();
  SELECT * INTO verifier FROM verifier_authorizations WHERE actor_role=actor FOR SHARE;
  IF NOT FOUND OR NOT verifier.active THEN
    RAISE EXCEPTION USING ERRCODE='42501', MESSAGE='current protected verifier role is not authorized';
  END IF;
  query_json := _json_object(query_raw, 'verifier result query');
  PERFORM _assert_string_fields(query_json, ARRAY[
    'schema','state_namespace','principal_binding_sha256','operation',
    'idempotency_key','mutation_request_sha256'
  ], 'verifier result query');
  IF _jsonb_object_key_count(query_json) IS DISTINCT FROM 6 OR NOT query_json ?& ARRAY[
       'schema','state_namespace','principal_binding_sha256','operation',
       'idempotency_key','mutation_request_sha256'
     ] OR
     query_json ->> 'schema' IS DISTINCT FROM 'w2cpay.finality-anchor-result-query.v1' OR
     query_json ->> 'state_namespace' IS DISTINCT FROM verifier.state_namespace OR
     (query_json ->> 'operation') NOT IN ('prepare','finalize') OR
     NOT _valid_identifier(query_json ->> 'idempotency_key') OR
     NOT _valid_digest(query_json ->> 'principal_binding_sha256',false) OR
     NOT _valid_digest(query_json ->> 'mutation_request_sha256',false) THEN
    RAISE EXCEPTION USING ERRCODE='22023', MESSAGE='verifier result query is invalid';
  END IF;
  SELECT * INTO authorization_row
    FROM principal_authorizations
   WHERE state_namespace=verifier.state_namespace
     AND principal_binding_sha256=query_json ->> 'principal_binding_sha256'
   FOR SHARE;
  IF NOT FOUND OR NOT authorization_row.active THEN
    RAISE EXCEPTION USING ERRCODE='42501', MESSAGE='result principal is not currently authorized';
  END IF;
  key_value := query_json ->> 'idempotency_key';
  PERFORM _key_barrier(authorization_row.principal_id,key_value::ledger_identifier);
  SELECT * INTO slot_row FROM idempotency_keys
   WHERE principal_id=authorization_row.principal_id AND idempotency_key=key_value
   FOR SHARE;
  IF NOT FOUND OR slot_row.operation::text IS DISTINCT FROM query_json ->> 'operation' OR
     slot_row.mutation_request_sha256 IS DISTINCT FROM query_json ->> 'mutation_request_sha256' OR
     slot_row.state_namespace IS DISTINCT FROM query_json ->> 'state_namespace' OR
     slot_row.principal_binding_sha256 IS DISTINCT FROM query_json ->> 'principal_binding_sha256' OR
     authorization_row.authorization_generation < slot_row.authorization_generation THEN
    RAISE EXCEPTION USING ERRCODE='42501', MESSAGE='verifier query does not bind an authorized exact result';
  END IF;
  IF EXISTS (SELECT 1 FROM result_tombstones WHERE result_id=slot_row.result_id) THEN
    RAISE EXCEPTION USING ERRCODE='42501', MESSAGE='tombstoned result is ineligible for automatic reverification';
  END IF;
  PERFORM 1 FROM state_namespaces WHERE state_namespace=slot_row.state_namespace FOR SHARE;
  SELECT * INTO STRICT policy_row FROM trust_policies
   WHERE state_namespace=slot_row.state_namespace FOR SHARE;
  PERFORM _assert_stored_result_integrity(slot_row.result_id);
  SELECT * INTO STRICT result_row FROM atomic_results WHERE result_id=slot_row.result_id;
  RETURN ROW(
    result_row.result_id, result_row.historical_trust_store_raw,
    result_row.before_checkpoint_raw, result_row.before_prepare_raw,
    slot_row.request_raw, slot_row.evidence_raw, result_row.artifact_raw,
    result_row.response_raw, result_row.signed_receipt_raw,
    policy_row.policy_generation, policy_row.minimum_anchor_trust_sequence,
    policy_row.policy_floor_sha256
  )::verifier_inputs;
END
$fn$;

CREATE FUNCTION record_current_verification(query_raw bytea, verification_proof_raw bytea)
RETURNS nonzero_digest64
LANGUAGE plpgsql VOLATILE
SECURITY DEFINER
SET search_path = finality_anchor_exact_result_ledger_v2_candidate, pg_catalog
AS $fn$
DECLARE
  actor name;
  inputs verifier_inputs;
  proof_digest text;
  existing current_result_verifications%ROWTYPE;
BEGIN
  PERFORM _assert_transaction_context(true);
  IF verification_proof_raw IS NULL THEN
    RAISE EXCEPTION USING ERRCODE='22004', MESSAGE='current-policy verification proof cannot be NULL';
  END IF;
  actor := _actor_role();
  inputs := load_verifier_inputs(query_raw);
  proof_digest := _sha256(verification_proof_raw);
  SELECT * INTO existing FROM current_result_verifications
   WHERE result_id=inputs.result_id AND policy_generation=inputs.policy_generation
   FOR SHARE;
  IF FOUND THEN
    IF existing.policy_floor_sha256 IS DISTINCT FROM inputs.policy_floor_sha256 OR
       existing.minimum_anchor_trust_sequence IS DISTINCT FROM inputs.minimum_anchor_trust_sequence OR
       existing.verification_evidence_sha256 IS DISTINCT FROM proof_digest OR
       existing.verification_evidence_raw IS DISTINCT FROM verification_proof_raw THEN
      RAISE EXCEPTION USING ERRCODE='XX001', MESSAGE='current policy already has a different immutable verification proof';
    END IF;
    RETURN proof_digest::nonzero_digest64;
  END IF;
  INSERT INTO current_result_verifications(
    result_id,state_namespace,policy_generation,minimum_anchor_trust_sequence,
    policy_floor_sha256,verification_source,verification_evidence_sha256,
    verification_evidence_raw,verifier_actor
  )
  SELECT inputs.result_id, result.state_namespace, inputs.policy_generation,
         inputs.minimum_anchor_trust_sequence, inputs.policy_floor_sha256,
         'current-policy-reverified',proof_digest,verification_proof_raw,actor
    FROM atomic_results result WHERE result.result_id=inputs.result_id;
  RETURN proof_digest::nonzero_digest64;
END
$fn$;

CREATE FUNCTION tombstone_exact(query_raw bytea, reason_sha256 nonzero_digest64) RETURNS ledger_reply
LANGUAGE plpgsql VOLATILE
SECURITY DEFINER
SET search_path = finality_anchor_exact_result_ledger_v2_candidate, pg_catalog
AS $fn$
DECLARE
  actor name;
  authorization_row principal_authorizations%ROWTYPE;
  query_json jsonb;
  slot_row idempotency_keys%ROWTYPE;
  result_row atomic_results%ROWTYPE;
  key_value text;
  operation_value text;
  request_digest_value text;
BEGIN
  PERFORM _assert_transaction_context(true);
  actor := _actor_role();
  SELECT * INTO authorization_row
    FROM principal_authorizations
   WHERE actor_role = actor
   FOR SHARE;
  IF NOT FOUND OR NOT authorization_row.active OR NOT authorization_row.may_tombstone THEN
    RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'current protected principal is not authorized to tombstone';
  END IF;
  query_json := _json_object(query_raw, 'tombstone query');
  IF _jsonb_object_key_count(query_json) IS DISTINCT FROM 6 OR NOT query_json ?& ARRAY[
       'schema','operation','state_namespace','principal_binding_sha256',
       'idempotency_key','mutation_request_sha256'
     ] THEN
    RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'tombstone query field set is invalid';
  END IF;
  PERFORM _assert_string_fields(query_json, ARRAY[
    'schema','operation','state_namespace','principal_binding_sha256',
    'idempotency_key','mutation_request_sha256'
  ], 'tombstone query');
  key_value := query_json ->> 'idempotency_key';
  operation_value := query_json ->> 'operation';
  request_digest_value := query_json ->> 'mutation_request_sha256';
  IF query_json ->> 'schema' IS DISTINCT FROM 'w2cpay.finality-anchor-result-query.v1' OR
     query_json ->> 'state_namespace' IS DISTINCT FROM authorization_row.state_namespace OR
     query_json ->> 'principal_binding_sha256' IS DISTINCT FROM authorization_row.principal_binding_sha256 OR
     operation_value NOT IN ('prepare', 'finalize') OR NOT _valid_identifier(key_value) OR
     NOT _valid_digest(request_digest_value, false) THEN
    RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'tombstone query is invalid';
  END IF;
  PERFORM _key_barrier(authorization_row.principal_id, key_value::ledger_identifier);
  SELECT * INTO slot_row
    FROM idempotency_keys
   WHERE principal_id = authorization_row.principal_id
     AND idempotency_key = key_value
   FOR UPDATE;
  IF NOT FOUND THEN
    RETURN _empty_reply(404, 'NOT_FOUND');
  END IF;
  IF slot_row.operation::text IS DISTINCT FROM operation_value OR
     slot_row.mutation_request_sha256 IS DISTINCT FROM request_digest_value OR
     slot_row.state_namespace IS DISTINCT FROM query_json ->> 'state_namespace' OR
     slot_row.principal_binding_sha256 IS DISTINCT FROM query_json ->> 'principal_binding_sha256' THEN
    RETURN _empty_reply(409, 'CONFLICT');
  END IF;
  IF slot_row.principal_binding_sha256 IS DISTINCT FROM authorization_row.principal_binding_sha256 OR
     slot_row.state_namespace IS DISTINCT FROM authorization_row.state_namespace OR
     authorization_row.authorization_generation < slot_row.authorization_generation THEN
    RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'stored result principal audience no longer matches';
  END IF;
  IF EXISTS (
    SELECT 1 FROM result_tombstones
     WHERE principal_id = slot_row.principal_id AND idempotency_key = slot_row.idempotency_key
  ) THEN
    RETURN _empty_reply(410, 'GONE');
  END IF;
  PERFORM _assert_stored_result_integrity(slot_row.result_id);
  SELECT * INTO STRICT result_row FROM atomic_results WHERE result_id = slot_row.result_id;
  INSERT INTO result_tombstones(
    principal_id, idempotency_key, result_id, operation,
    mutation_request_sha256, artifact_sha256, mutation_response_sha256,
    signed_receipt_sha256, completed_at_canonical, tombstone_reason_sha256
  ) VALUES (
    result_row.principal_id, result_row.idempotency_key, result_row.result_id,
    result_row.operation, result_row.mutation_request_sha256, result_row.artifact_sha256,
    result_row.mutation_response_sha256, result_row.signed_receipt_sha256,
    result_row.completed_at_canonical, reason_sha256
  );
  RETURN _empty_reply(410, 'TOMBSTONED');
END
$fn$;

REVOKE ALL ON ALL TABLES IN SCHEMA finality_anchor_exact_result_ledger_v2_candidate FROM PUBLIC;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA finality_anchor_exact_result_ledger_v2_candidate FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA finality_anchor_exact_result_ledger_v2_candidate FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA finality_anchor_exact_result_ledger_v2_candidate FROM
  w2cpay_fa_exact_v2_mutator, w2cpay_fa_exact_v2_resolver,
  w2cpay_fa_exact_v2_archiver, w2cpay_fa_exact_v2_verifier;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA finality_anchor_exact_result_ledger_v2_candidate FROM
  w2cpay_fa_exact_v2_mutator, w2cpay_fa_exact_v2_resolver,
  w2cpay_fa_exact_v2_archiver, w2cpay_fa_exact_v2_verifier;

GRANT USAGE ON TYPE mutation_operation, digest64, nonzero_digest64,
                    ledger_identifier, ledger_reply, verifier_inputs TO
  w2cpay_fa_exact_v2_mutator, w2cpay_fa_exact_v2_resolver,
  w2cpay_fa_exact_v2_archiver, w2cpay_fa_exact_v2_verifier;
GRANT EXECUTE ON FUNCTION commit_prepare(bytea,bytea,bytea,bytea,bytea,bytea,bytea),
                          commit_finalize(bytea,bytea,bytea,bytea,bytea,bytea,bytea,bytea)
  TO w2cpay_fa_exact_v2_mutator;
GRANT EXECUTE ON FUNCTION resolve_exact(bytea) TO w2cpay_fa_exact_v2_resolver;
GRANT EXECUTE ON FUNCTION tombstone_exact(bytea,nonzero_digest64) TO w2cpay_fa_exact_v2_archiver;
GRANT EXECUTE ON FUNCTION load_verifier_inputs(bytea), record_current_verification(bytea,bytea)
  TO w2cpay_fa_exact_v2_verifier;

RESET ROLE;
RESET search_path;
