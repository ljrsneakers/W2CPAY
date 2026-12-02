\set ON_ERROR_STOP on

-- ISOLATED, NON-AUTHORIZING CANDIDATE ONLY.
-- This file is not a production migration, is not included in ReleaseSchemaMax,
-- and grants no Witness, Workflow, payment, or deployment authority. H1 stays
-- open. Runtime roles may call only the fixed SECURITY DEFINER primitives.

DO $roles$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'w2cpay_fa_exact_pg_v2_owner') THEN
    CREATE ROLE w2cpay_fa_exact_pg_v2_owner NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'w2cpay_fa_exact_pg_v2_mutator') THEN
    CREATE ROLE w2cpay_fa_exact_pg_v2_mutator LOGIN PASSWORD 'candidate-mutator-only' NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'w2cpay_fa_exact_pg_v2_resolver') THEN
    CREATE ROLE w2cpay_fa_exact_pg_v2_resolver LOGIN PASSWORD 'candidate-resolver-only' NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
  END IF;
END
$roles$;

DROP SCHEMA IF EXISTS w2cpay_finality_anchor_exact_ledger_pg_v2 CASCADE;
CREATE SCHEMA w2cpay_finality_anchor_exact_ledger_pg_v2 AUTHORIZATION w2cpay_fa_exact_pg_v2_owner;
REVOKE ALL ON SCHEMA w2cpay_finality_anchor_exact_ledger_pg_v2 FROM PUBLIC;
GRANT USAGE ON SCHEMA w2cpay_finality_anchor_exact_ledger_pg_v2 TO
  w2cpay_fa_exact_pg_v2_mutator,
  w2cpay_fa_exact_pg_v2_resolver;

SET ROLE w2cpay_fa_exact_pg_v2_owner;
SET search_path = w2cpay_finality_anchor_exact_ledger_pg_v2, pg_catalog;
ALTER DEFAULT PRIVILEGES IN SCHEMA w2cpay_finality_anchor_exact_ledger_pg_v2
  REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
ALTER DEFAULT PRIVILEGES IN SCHEMA w2cpay_finality_anchor_exact_ledger_pg_v2
  REVOKE ALL ON TABLES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES IN SCHEMA w2cpay_finality_anchor_exact_ledger_pg_v2
  REVOKE ALL ON SEQUENCES FROM PUBLIC;

CREATE DOMAIN ledger_identifier AS text
  CHECK (length(VALUE) BETWEEN 3 AND 128 AND VALUE ~ '^[a-z0-9][a-z0-9._:-]+$');
CREATE DOMAIN digest64 AS text
  CHECK (VALUE ~ '^[0-9a-f]{64}$');
CREATE DOMAIN nonzero_digest64 AS text
  CHECK (VALUE ~ '^[0-9a-f]{64}$' AND VALUE <> repeat('0', 64));

CREATE TABLE runtime_bindings (
  database_role name PRIMARY KEY,
  principal_id ledger_identifier NOT NULL,
  runtime_mode text NOT NULL CHECK (runtime_mode IN ('MUTATOR', 'RESOLVER')),
  active boolean NOT NULL DEFAULT true,
  UNIQUE (principal_id, runtime_mode)
);

CREATE TABLE state_namespaces (
  state_namespace ledger_identifier PRIMARY KEY,
  created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE principal_authorizations (
  principal_id ledger_identifier PRIMARY KEY,
  state_namespace ledger_identifier NOT NULL UNIQUE REFERENCES state_namespaces(state_namespace),
  principal_binding_sha256 nonzero_digest64 NOT NULL UNIQUE,
  authorization_generation bigint NOT NULL CHECK (authorization_generation BETWEEN 1 AND 9223372036854775807),
  active boolean NOT NULL DEFAULT true,
  created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE trust_policies (
  principal_id ledger_identifier PRIMARY KEY REFERENCES principal_authorizations(principal_id),
  policy_generation bigint NOT NULL CHECK (policy_generation BETWEEN 1 AND 9223372036854775807),
  minimum_anchor_trust_sequence bigint NOT NULL CHECK (minimum_anchor_trust_sequence BETWEEN 1 AND 9223372036854775807),
  minimum_state_sequence bigint NOT NULL CHECK (minimum_state_sequence BETWEEN 1 AND 9223372036854775807),
  trust_raw bytea NOT NULL CHECK (octet_length(trust_raw) BETWEEN 2 AND 262144),
  trust_pin nonzero_digest64 NOT NULL,
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  CHECK (trust_pin = encode(sha256(trust_raw), 'hex'))
);

CREATE TABLE ledger_slots (
  principal_id ledger_identifier NOT NULL,
  idempotency_key ledger_identifier NOT NULL,
  slot_kind text NOT NULL CHECK (slot_kind IN ('RECORD', 'TOMBSTONE')),
  state_namespace ledger_identifier NOT NULL REFERENCES state_namespaces(state_namespace),
  operation text NOT NULL CHECK (operation IN ('prepare', 'finalize')),
  mutation_request_sha256 nonzero_digest64 NOT NULL,
  canonical_sha256 nonzero_digest64 NOT NULL,
  canonical_raw bytea NOT NULL CHECK (octet_length(canonical_raw) BETWEEN 2 AND 262144),
  before_state_sha256 nonzero_digest64 NOT NULL,
  after_state_sha256 nonzero_digest64 NOT NULL,
  transition_sha256 nonzero_digest64 NOT NULL,
  authorization_generation bigint NOT NULL CHECK (authorization_generation BETWEEN 1 AND 9223372036854775807),
  completed_at timestamptz NOT NULL,
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (principal_id, idempotency_key),
  CHECK (canonical_sha256 = encode(sha256(canonical_raw), 'hex'))
);

CREATE TABLE transition_log (
  principal_id ledger_identifier NOT NULL,
  idempotency_key ledger_identifier NOT NULL,
  transition_sha256 nonzero_digest64 NOT NULL,
  transition_raw bytea NOT NULL CHECK (octet_length(transition_raw) BETWEEN 2 AND 262144),
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (principal_id, idempotency_key, transition_sha256),
  CHECK (transition_sha256 = encode(sha256(transition_raw), 'hex')),
  FOREIGN KEY (principal_id, idempotency_key)
    REFERENCES ledger_slots(principal_id, idempotency_key)
    DEFERRABLE INITIALLY DEFERRED
);

ALTER TABLE ledger_slots ADD CONSTRAINT ledger_slot_transition_fk
  FOREIGN KEY (principal_id, idempotency_key, transition_sha256)
  REFERENCES transition_log(principal_id, idempotency_key, transition_sha256)
  DEFERRABLE INITIALLY DEFERRED;

CREATE TABLE state_versions (
  state_namespace ledger_identifier NOT NULL REFERENCES state_namespaces(state_namespace),
  state_sequence bigint NOT NULL CHECK (state_sequence BETWEEN 1 AND 9223372036854775807),
  state_sha256 nonzero_digest64 NOT NULL,
  state_raw bytea NOT NULL CHECK (octet_length(state_raw) BETWEEN 2 AND 262144),
  previous_sequence bigint,
  previous_state_sha256 nonzero_digest64,
  result_principal_id ledger_identifier,
  result_idempotency_key ledger_identifier,
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (state_namespace, state_sequence),
  UNIQUE (state_namespace, state_sha256),
  CHECK (state_sha256 = encode(sha256(state_raw), 'hex')),
  CHECK (
    (state_sequence = 1 AND previous_sequence IS NULL AND previous_state_sha256 IS NULL AND
     result_principal_id IS NULL AND result_idempotency_key IS NULL) OR
    (state_sequence > 1 AND previous_sequence = state_sequence - 1 AND previous_state_sha256 IS NOT NULL AND
     result_principal_id IS NOT NULL AND result_idempotency_key IS NOT NULL)
  ),
  FOREIGN KEY (result_principal_id, result_idempotency_key)
    REFERENCES ledger_slots(principal_id, idempotency_key)
    DEFERRABLE INITIALLY DEFERRED
);

CREATE FUNCTION _deny_change_v2() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog
AS $fn$
BEGIN
  RAISE EXCEPTION USING ERRCODE = '55000', MESSAGE = format('%I.%I is immutable', TG_TABLE_SCHEMA, TG_TABLE_NAME);
END
$fn$;

CREATE TRIGGER immutable_state_namespaces BEFORE UPDATE OR DELETE ON state_namespaces
  FOR EACH ROW EXECUTE FUNCTION _deny_change_v2();
CREATE TRIGGER immutable_ledger_slots BEFORE UPDATE OR DELETE ON ledger_slots
  FOR EACH ROW EXECUTE FUNCTION _deny_change_v2();
CREATE TRIGGER immutable_transition_log BEFORE UPDATE OR DELETE ON transition_log
  FOR EACH ROW EXECUTE FUNCTION _deny_change_v2();
CREATE TRIGGER immutable_state_versions BEFORE UPDATE OR DELETE ON state_versions
  FOR EACH ROW EXECUTE FUNCTION _deny_change_v2();
CREATE TRIGGER no_delete_principal_authorizations BEFORE DELETE ON principal_authorizations
  FOR EACH ROW EXECUTE FUNCTION _deny_change_v2();
CREATE TRIGGER no_delete_trust_policies BEFORE DELETE ON trust_policies
  FOR EACH ROW EXECUTE FUNCTION _deny_change_v2();

CREATE FUNCTION _sha256_v2(raw bytea) RETURNS text
LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE
SET search_path = pg_catalog
RETURN encode(sha256(raw), 'hex');

CREATE FUNCTION _mutation_request_sha256_v2(operation text, raw bytea) RETURNS text
LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE
SET search_path = pg_catalog
AS $fn$
SELECT encode(sha256(
  convert_to('W2CPAY_FINALITY_ANCHOR_MUTATION_REQUEST_V2', 'UTF8') ||
  decode('00', 'hex') || convert_to(operation, 'UTF8') ||
  decode('00', 'hex') || raw
), 'hex');
$fn$;

CREATE FUNCTION _json_object_v2(raw bytea, label text) RETURNS jsonb
LANGUAGE plpgsql IMMUTABLE STRICT
SET search_path = pg_catalog
AS $fn$
DECLARE value jsonb;
BEGIN
  IF octet_length(raw) NOT BETWEEN 2 AND 262144 THEN
    RAISE EXCEPTION USING ERRCODE = 'P0004', MESSAGE = label || ' size is invalid';
  END IF;
  BEGIN
    value := convert_from(raw, 'UTF8')::jsonb;
  EXCEPTION WHEN OTHERS THEN
    RAISE EXCEPTION USING ERRCODE = 'P0004', MESSAGE = label || ' JSON is invalid';
  END;
  IF jsonb_typeof(value) IS DISTINCT FROM 'object' THEN
    RAISE EXCEPTION USING ERRCODE = 'P0004', MESSAGE = label || ' must be an object';
  END IF;
  RETURN value;
END
$fn$;

CREATE FUNCTION _base64url_decode_v2(value text, allow_empty boolean DEFAULT false) RETURNS bytea
LANGUAGE plpgsql IMMUTABLE
SET search_path = pg_catalog
AS $fn$
DECLARE translated text;
DECLARE remainder integer;
BEGIN
  IF value IS NULL OR value !~ '^[A-Za-z0-9_-]*$' OR (NOT allow_empty AND value = '') THEN
    RAISE EXCEPTION USING ERRCODE = 'P0004', MESSAGE = 'invalid base64url';
  END IF;
  remainder := length(value) % 4;
  IF remainder = 1 THEN
    RAISE EXCEPTION USING ERRCODE = 'P0004', MESSAGE = 'invalid base64url length';
  END IF;
  translated := translate(value, '-_', '+/');
  IF remainder > 0 THEN
    translated := translated || repeat('=', 4 - remainder);
  END IF;
  BEGIN
    RETURN decode(translated, 'base64');
  EXCEPTION WHEN OTHERS THEN
    RAISE EXCEPTION USING ERRCODE = 'P0004', MESSAGE = 'invalid base64url encoding';
  END;
END
$fn$;

CREATE FUNCTION _assert_runtime_v2(expected_principal text, expected_mode text) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, w2cpay_finality_anchor_exact_ledger_pg_v2
AS $fn$
DECLARE binding runtime_bindings%ROWTYPE;
BEGIN
  IF current_setting('transaction_isolation') IS DISTINCT FROM 'read committed' OR
     current_setting('transaction_read_only') IS DISTINCT FROM 'off' THEN
    RAISE EXCEPTION USING ERRCODE = '25001', MESSAGE = 'exact ledger requires READ COMMITTED READ WRITE';
  END IF;
  IF current_setting('synchronous_commit') IS DISTINCT FROM 'on' THEN
    RAISE EXCEPTION USING ERRCODE = 'P0004', MESSAGE = 'exact ledger requires synchronous_commit=on';
  END IF;
  IF expected_mode NOT IN ('MUTATOR', 'RESOLVER') THEN
    RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'invalid runtime mode';
  END IF;
  SELECT * INTO STRICT binding
  FROM w2cpay_finality_anchor_exact_ledger_pg_v2.runtime_bindings
  WHERE database_role = session_user::name
  FOR SHARE;
  IF NOT binding.active OR binding.principal_id IS DISTINCT FROM expected_principal OR
     binding.runtime_mode IS DISTINCT FROM expected_mode THEN
    RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'runtime binding mismatch';
  END IF;
EXCEPTION WHEN NO_DATA_FOUND THEN
  RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'runtime role is not bound';
END
$fn$;

CREATE FUNCTION _lock_key_v2(principal text, idempotency_key text) RETURNS void
LANGUAGE sql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog
AS $fn$
SELECT pg_advisory_xact_lock(hashtextextended(
  length(principal)::text || ':' || principal || ':' || length(idempotency_key)::text || ':' || idempotency_key,
  878553648257::bigint
));
$fn$;

CREATE FUNCTION begin_key_v2(expected_principal text, idempotency_key text, expected_mode text) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, w2cpay_finality_anchor_exact_ledger_pg_v2
AS $fn$
BEGIN
  IF current_setting('transaction_isolation') IS DISTINCT FROM 'read committed' OR
     current_setting('transaction_read_only') IS DISTINCT FROM 'off' THEN
    RAISE EXCEPTION USING ERRCODE = '25001', MESSAGE = 'exact ledger requires READ COMMITTED READ WRITE';
  END IF;
  PERFORM set_config('synchronous_commit', 'on', true);
  IF current_setting('synchronous_commit') IS DISTINCT FROM 'on' THEN
    RAISE EXCEPTION USING ERRCODE = 'P0004', MESSAGE = 'synchronous commit is not on';
  END IF;
  PERFORM w2cpay_finality_anchor_exact_ledger_pg_v2._assert_runtime_v2(expected_principal, expected_mode);
  IF idempotency_key !~ '^[a-z0-9][a-z0-9._:-]{2,127}$' THEN
    RAISE EXCEPTION USING ERRCODE = 'P0004', MESSAGE = 'invalid idempotency key';
  END IF;
  PERFORM w2cpay_finality_anchor_exact_ledger_pg_v2._lock_key_v2(expected_principal, idempotency_key);
  RETURN true;
END
$fn$;

CREATE FUNCTION load_policy_for_share_v2(expected_principal text, expected_mode text)
RETURNS TABLE (
  principal_id text,
  state_namespace text,
  principal_binding_sha256 text,
  authorization_generation bigint,
  minimum_anchor_trust_sequence bigint,
  minimum_state_sequence bigint,
  trust_raw bytea,
  trust_pin text
)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, w2cpay_finality_anchor_exact_ledger_pg_v2
AS $fn$
DECLARE auth principal_authorizations%ROWTYPE;
DECLARE policy trust_policies%ROWTYPE;
BEGIN
  PERFORM w2cpay_finality_anchor_exact_ledger_pg_v2._assert_runtime_v2(expected_principal, expected_mode);
  SELECT * INTO STRICT auth FROM w2cpay_finality_anchor_exact_ledger_pg_v2.principal_authorizations
  WHERE principal_authorizations.principal_id = expected_principal FOR SHARE;
  IF NOT auth.active THEN
    RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'principal authorization is inactive';
  END IF;
  SELECT * INTO STRICT policy FROM w2cpay_finality_anchor_exact_ledger_pg_v2.trust_policies
  WHERE trust_policies.principal_id = expected_principal FOR SHARE;
  IF policy.trust_pin IS DISTINCT FROM w2cpay_finality_anchor_exact_ledger_pg_v2._sha256_v2(policy.trust_raw) THEN
    RAISE EXCEPTION USING ERRCODE = 'P0004', MESSAGE = 'Trust pin invariant failed';
  END IF;
  RETURN QUERY SELECT auth.principal_id::text, auth.state_namespace::text,
    auth.principal_binding_sha256::text, auth.authorization_generation,
    policy.minimum_anchor_trust_sequence, policy.minimum_state_sequence,
    policy.trust_raw, policy.trust_pin::text;
END
$fn$;

CREATE FUNCTION protected_now_v2(expected_principal text, expected_mode text) RETURNS timestamptz
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, w2cpay_finality_anchor_exact_ledger_pg_v2
AS $fn$
BEGIN
  PERFORM w2cpay_finality_anchor_exact_ledger_pg_v2._assert_runtime_v2(expected_principal, expected_mode);
  RETURN date_trunc('microseconds', clock_timestamp());
END
$fn$;

CREATE FUNCTION lookup_slot_v2(expected_principal text, idempotency_key text, expected_mode text)
RETURNS TABLE(slot_kind text, canonical_raw bytea)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, w2cpay_finality_anchor_exact_ledger_pg_v2
AS $fn$
DECLARE slot ledger_slots%ROWTYPE;
BEGIN
  PERFORM w2cpay_finality_anchor_exact_ledger_pg_v2._assert_runtime_v2(expected_principal, expected_mode);
  PERFORM w2cpay_finality_anchor_exact_ledger_pg_v2._lock_key_v2(expected_principal, idempotency_key);
  SELECT * INTO slot FROM w2cpay_finality_anchor_exact_ledger_pg_v2.ledger_slots
  WHERE principal_id = expected_principal AND ledger_slots.idempotency_key = lookup_slot_v2.idempotency_key;
  IF NOT FOUND THEN
    RETURN QUERY SELECT 'MISSING'::text, NULL::bytea;
  ELSE
    RETURN QUERY SELECT slot.slot_kind::text, slot.canonical_raw;
  END IF;
END
$fn$;

CREATE FUNCTION reserve_missing_key_v2(expected_principal text, idempotency_key text) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, w2cpay_finality_anchor_exact_ledger_pg_v2
AS $fn$
BEGIN
  PERFORM w2cpay_finality_anchor_exact_ledger_pg_v2._assert_runtime_v2(expected_principal, 'MUTATOR');
  PERFORM w2cpay_finality_anchor_exact_ledger_pg_v2._lock_key_v2(expected_principal, idempotency_key);
  RETURN NOT EXISTS (
    SELECT 1 FROM w2cpay_finality_anchor_exact_ledger_pg_v2.ledger_slots
    WHERE principal_id = expected_principal AND ledger_slots.idempotency_key = reserve_missing_key_v2.idempotency_key
  );
END
$fn$;

CREATE FUNCTION load_state_for_update_v2(expected_principal text, expected_mode text, requested_namespace text)
RETURNS TABLE(state_raw bytea)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, w2cpay_finality_anchor_exact_ledger_pg_v2
AS $fn$
DECLARE authorized_namespace text;
BEGIN
  PERFORM w2cpay_finality_anchor_exact_ledger_pg_v2._assert_runtime_v2(expected_principal, expected_mode);
  SELECT principal_authorizations.state_namespace::text INTO STRICT authorized_namespace
  FROM w2cpay_finality_anchor_exact_ledger_pg_v2.principal_authorizations
  WHERE principal_id = expected_principal AND active FOR SHARE;
  IF authorized_namespace IS DISTINCT FROM requested_namespace THEN
    RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'state namespace is not authorized';
  END IF;
  PERFORM 1 FROM w2cpay_finality_anchor_exact_ledger_pg_v2.state_namespaces
  WHERE state_namespace = requested_namespace FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION USING ERRCODE = 'P0005', MESSAGE = 'state namespace is missing';
  END IF;
  RETURN QUERY
    SELECT versions.state_raw
    FROM w2cpay_finality_anchor_exact_ledger_pg_v2.state_versions AS versions
    WHERE versions.state_namespace = requested_namespace
    ORDER BY versions.state_sequence DESC LIMIT 1;
  IF NOT FOUND THEN
    RAISE EXCEPTION USING ERRCODE = 'P0005', MESSAGE = 'state version is missing';
  END IF;
END
$fn$;

CREATE FUNCTION assert_state_ancestor_v2(
  expected_principal text,
  expected_mode text,
  requested_namespace text,
  historical_sequence bigint,
  historical_sha256 text,
  current_sha256 text
) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, w2cpay_finality_anchor_exact_ledger_pg_v2
AS $fn$
DECLARE answer boolean;
DECLARE authorized_namespace text;
DECLARE latest_sha256 text;
BEGIN
  PERFORM w2cpay_finality_anchor_exact_ledger_pg_v2._assert_runtime_v2(expected_principal, expected_mode);
  SELECT auth.state_namespace::text INTO authorized_namespace
  FROM w2cpay_finality_anchor_exact_ledger_pg_v2.principal_authorizations AS auth
  WHERE auth.principal_id = expected_principal AND auth.active
  FOR SHARE;
  IF NOT FOUND OR authorized_namespace IS DISTINCT FROM requested_namespace THEN
    RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'state namespace is not authorized';
  END IF;
  PERFORM 1 FROM w2cpay_finality_anchor_exact_ledger_pg_v2.state_namespaces
  WHERE state_namespace = requested_namespace FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION USING ERRCODE = 'P0005', MESSAGE = 'state namespace is missing';
  END IF;
  SELECT state_sha256::text INTO STRICT latest_sha256
  FROM w2cpay_finality_anchor_exact_ledger_pg_v2.state_versions
  WHERE state_namespace = requested_namespace
  ORDER BY state_sequence DESC LIMIT 1;
  IF latest_sha256 IS DISTINCT FROM current_sha256 THEN
    RETURN false;
  END IF;
  WITH RECURSIVE chain AS (
    SELECT v.state_sequence, v.state_sha256::text, v.previous_sequence, v.previous_state_sha256::text
    FROM w2cpay_finality_anchor_exact_ledger_pg_v2.state_versions AS v
    WHERE v.state_namespace = requested_namespace AND v.state_sha256 = current_sha256
    UNION ALL
    SELECT parent.state_sequence, parent.state_sha256::text, parent.previous_sequence, parent.previous_state_sha256::text
    FROM chain AS child
    JOIN w2cpay_finality_anchor_exact_ledger_pg_v2.state_versions AS parent
      ON parent.state_namespace = requested_namespace
     AND parent.state_sequence = child.previous_sequence
     AND parent.state_sha256 = child.previous_state_sha256
  )
  SELECT EXISTS (
    SELECT 1 FROM chain WHERE state_sequence = historical_sequence AND state_sha256 = historical_sha256
  ) INTO answer;
  RETURN answer;
END
$fn$;

CREATE FUNCTION _publish_core_v2(
  expected_principal text,
  idempotency_key text,
  requested_namespace text,
  expected_operation text,
  expected_request_sha256 text,
  before_sequence bigint,
  before_sha256 text,
  before_raw bytea,
  after_sequence bigint,
  after_sha256 text,
  after_raw bytea,
  record_sha256 text,
  record_raw bytea
) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, w2cpay_finality_anchor_exact_ledger_pg_v2
AS $fn$
DECLARE auth principal_authorizations%ROWTYPE;
DECLARE current_state state_versions%ROWTYPE;
DECLARE before_json jsonb;
DECLARE after_json jsonb;
DECLARE record_json jsonb;
DECLARE request_raw bytea;
DECLARE request_json jsonb;
DECLARE transition_raw bytea;
DECLARE zero_digest constant text := repeat('0', 64);
DECLARE transition_digest text;
DECLARE completed timestamptz;
BEGIN
  PERFORM w2cpay_finality_anchor_exact_ledger_pg_v2._lock_key_v2(expected_principal, idempotency_key);
  SELECT * INTO STRICT auth FROM w2cpay_finality_anchor_exact_ledger_pg_v2.principal_authorizations
  WHERE principal_id = expected_principal AND active FOR SHARE;
  PERFORM 1 FROM w2cpay_finality_anchor_exact_ledger_pg_v2.trust_policies
  WHERE principal_id = expected_principal FOR SHARE;
  IF auth.state_namespace IS DISTINCT FROM requested_namespace OR expected_operation NOT IN ('prepare', 'finalize') OR
     expected_request_sha256 !~ '^[0-9a-f]{64}$' OR expected_request_sha256 = zero_digest THEN
    RAISE EXCEPTION USING ERRCODE = 'P0004', MESSAGE = 'publish audience is invalid';
  END IF;
  PERFORM 1 FROM w2cpay_finality_anchor_exact_ledger_pg_v2.state_namespaces
  WHERE state_namespace = requested_namespace FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION USING ERRCODE = 'P0005', MESSAGE = 'state namespace is missing';
  END IF;
  SELECT * INTO STRICT current_state
  FROM w2cpay_finality_anchor_exact_ledger_pg_v2.state_versions
  WHERE state_namespace = requested_namespace
  ORDER BY state_sequence DESC LIMIT 1;
  IF current_state.state_sequence IS DISTINCT FROM before_sequence OR
     current_state.state_sha256 IS DISTINCT FROM before_sha256 OR
     current_state.state_raw IS DISTINCT FROM before_raw THEN
    RAISE EXCEPTION USING ERRCODE = '40001', MESSAGE = 'state CAS conflict';
  END IF;
  IF EXISTS (SELECT 1 FROM w2cpay_finality_anchor_exact_ledger_pg_v2.ledger_slots
             WHERE principal_id = expected_principal AND ledger_slots.idempotency_key = _publish_core_v2.idempotency_key) THEN
    RAISE EXCEPTION USING ERRCODE = '40001', MESSAGE = 'idempotency slot conflict';
  END IF;
  IF before_sequence >= 9223372036854775807 OR after_sequence IS DISTINCT FROM before_sequence + 1 OR
     before_sha256 IS DISTINCT FROM w2cpay_finality_anchor_exact_ledger_pg_v2._sha256_v2(before_raw) OR
     after_sha256 IS DISTINCT FROM w2cpay_finality_anchor_exact_ledger_pg_v2._sha256_v2(after_raw) OR
     record_sha256 IS DISTINCT FROM w2cpay_finality_anchor_exact_ledger_pg_v2._sha256_v2(record_raw) THEN
    RAISE EXCEPTION USING ERRCODE = 'P0004', MESSAGE = 'publish digest or sequence invariant failed';
  END IF;

  before_json := w2cpay_finality_anchor_exact_ledger_pg_v2._json_object_v2(before_raw, 'before state');
  after_json := w2cpay_finality_anchor_exact_ledger_pg_v2._json_object_v2(after_raw, 'after state');
  record_json := w2cpay_finality_anchor_exact_ledger_pg_v2._json_object_v2(record_raw, 'record');
  request_raw := w2cpay_finality_anchor_exact_ledger_pg_v2._base64url_decode_v2(record_json ->> 'mutation_request_base64');
  request_json := w2cpay_finality_anchor_exact_ledger_pg_v2._json_object_v2(request_raw, 'request');
  transition_raw := w2cpay_finality_anchor_exact_ledger_pg_v2._base64url_decode_v2(record_json ->> 'transition_base64');
  transition_digest := record_json ->> 'transition_sha256';

  IF before_json ->> 'schema' IS DISTINCT FROM 'w2cpay.finality-anchor-exact-ledger-state.v2' OR
     after_json ->> 'schema' IS DISTINCT FROM 'w2cpay.finality-anchor-exact-ledger-state.v2' OR
     before_json ->> 'state_namespace' IS DISTINCT FROM requested_namespace OR
     after_json ->> 'state_namespace' IS DISTINCT FROM requested_namespace OR
     (before_json ->> 'sequence')::bigint IS DISTINCT FROM before_sequence OR
     (after_json ->> 'sequence')::bigint IS DISTINCT FROM after_sequence OR
     record_json ->> 'schema' IS DISTINCT FROM 'w2cpay.finality-anchor-exact-ledger-record.v2' OR
     record_json ->> 'principal_id' IS DISTINCT FROM expected_principal OR
     record_json ->> 'idempotency_key' IS DISTINCT FROM idempotency_key OR
     record_json ->> 'state_namespace' IS DISTINCT FROM requested_namespace OR
     record_json ->> 'operation' IS DISTINCT FROM expected_operation OR
     record_json ->> 'mutation_request_sha256' IS DISTINCT FROM expected_request_sha256 OR
     record_json ->> 'before_state_sha256' IS DISTINCT FROM before_sha256 OR
     record_json ->> 'after_state_sha256' IS DISTINCT FROM after_sha256 OR
     record_json ->> 'authorization_generation' IS NULL OR
     (record_json ->> 'authorization_generation')::bigint IS DISTINCT FROM auth.authorization_generation OR
     w2cpay_finality_anchor_exact_ledger_pg_v2._base64url_decode_v2(record_json ->> 'before_state_base64') IS DISTINCT FROM before_raw OR
     w2cpay_finality_anchor_exact_ledger_pg_v2._base64url_decode_v2(record_json ->> 'after_state_base64') IS DISTINCT FROM after_raw OR
     w2cpay_finality_anchor_exact_ledger_pg_v2._mutation_request_sha256_v2(expected_operation, request_raw)
       IS DISTINCT FROM expected_request_sha256 OR
     request_json ->> 'idempotency_key' IS DISTINCT FROM idempotency_key OR
     request_json ->> 'operation' IS DISTINCT FROM expected_operation OR
     request_json ->> 'state_namespace' IS DISTINCT FROM requested_namespace OR
     request_json ->> 'principal_binding_sha256' IS DISTINCT FROM auth.principal_binding_sha256 OR
     (request_json ->> 'expected_state_sequence')::bigint IS DISTINCT FROM before_sequence OR
     request_json ->> 'expected_checkpoint_sha256' IS DISTINCT FROM before_json ->> 'current_checkpoint_sha256' OR
     request_json ->> 'expected_pending_prepare_sha256' IS DISTINCT FROM before_json ->> 'pending_prepare_sha256' OR
     transition_digest !~ '^[0-9a-f]{64}$' OR transition_digest = zero_digest OR
     w2cpay_finality_anchor_exact_ledger_pg_v2._sha256_v2(transition_raw) IS DISTINCT FROM transition_digest THEN
    RAISE EXCEPTION USING ERRCODE = 'P0004', MESSAGE = 'record/request/state binding failed';
  END IF;

  IF record_json ->> 'mutation_response_sha256' IS DISTINCT FROM
       w2cpay_finality_anchor_exact_ledger_pg_v2._sha256_v2(
         w2cpay_finality_anchor_exact_ledger_pg_v2._base64url_decode_v2(record_json ->> 'mutation_response_base64')) OR
     record_json ->> 'signed_receipt_sha256' IS DISTINCT FROM
       w2cpay_finality_anchor_exact_ledger_pg_v2._sha256_v2(
         w2cpay_finality_anchor_exact_ledger_pg_v2._base64url_decode_v2(record_json ->> 'signed_receipt_base64')) OR
     record_json ->> 'artifact_sha256' IS DISTINCT FROM
       w2cpay_finality_anchor_exact_ledger_pg_v2._sha256_v2(
         w2cpay_finality_anchor_exact_ledger_pg_v2._base64url_decode_v2(record_json ->> 'artifact_base64')) OR
     record_json ->> 'before_checkpoint_sha256' IS DISTINCT FROM
       w2cpay_finality_anchor_exact_ledger_pg_v2._sha256_v2(
         w2cpay_finality_anchor_exact_ledger_pg_v2._base64url_decode_v2(record_json ->> 'before_checkpoint_base64')) THEN
    RAISE EXCEPTION USING ERRCODE = 'P0004', MESSAGE = 'record exact-byte digest chain failed';
  END IF;

  IF expected_operation = 'prepare' THEN
    IF before_json ->> 'pending_prepare_sha256' IS DISTINCT FROM zero_digest OR
       before_json ->> 'pending_state_sha256' IS DISTINCT FROM zero_digest OR
       before_json ->> 'pending_transition_operation' IS DISTINCT FROM '' OR
       after_json ->> 'current_checkpoint_sha256' IS DISTINCT FROM before_json ->> 'current_checkpoint_sha256' OR
       after_json ->> 'pending_prepare_sha256' IS DISTINCT FROM record_json ->> 'artifact_sha256' OR
       after_json ->> 'pending_state_sha256' IS NULL OR after_json ->> 'pending_state_sha256' = zero_digest OR
       after_json ->> 'pending_transition_operation' IS DISTINCT FROM record_json ->> 'transition_operation' OR
       record_json ->> 'before_prepare_sha256' IS DISTINCT FROM zero_digest OR
       w2cpay_finality_anchor_exact_ledger_pg_v2._base64url_decode_v2(record_json ->> 'before_prepare_base64', true) <> ''::bytea THEN
      RAISE EXCEPTION USING ERRCODE = 'P0004', MESSAGE = 'Prepare state transition failed';
    END IF;
  ELSE
    IF before_json ->> 'pending_prepare_sha256' IS NULL OR before_json ->> 'pending_prepare_sha256' = zero_digest OR
       before_json ->> 'pending_state_sha256' IS NULL OR before_json ->> 'pending_state_sha256' = zero_digest OR
       before_json ->> 'pending_transition_operation' IS DISTINCT FROM record_json ->> 'transition_operation' OR
       after_json ->> 'current_checkpoint_sha256' IS DISTINCT FROM record_json ->> 'artifact_sha256' OR
       after_json ->> 'pending_prepare_sha256' IS DISTINCT FROM zero_digest OR
       after_json ->> 'pending_state_sha256' IS DISTINCT FROM zero_digest OR
       after_json ->> 'pending_transition_operation' IS DISTINCT FROM '' OR
       record_json ->> 'before_prepare_sha256' IS DISTINCT FROM before_json ->> 'pending_prepare_sha256' OR
       record_json ->> 'before_prepare_sha256' IS DISTINCT FROM
         w2cpay_finality_anchor_exact_ledger_pg_v2._sha256_v2(
           w2cpay_finality_anchor_exact_ledger_pg_v2._base64url_decode_v2(record_json ->> 'before_prepare_base64')) THEN
      RAISE EXCEPTION USING ERRCODE = 'P0004', MESSAGE = 'Finalize state transition failed';
    END IF;
  END IF;

  BEGIN
    completed := (record_json ->> 'completed_at')::timestamptz;
  EXCEPTION WHEN OTHERS THEN
    RAISE EXCEPTION USING ERRCODE = 'P0004', MESSAGE = 'record completion time is invalid';
  END;

  INSERT INTO w2cpay_finality_anchor_exact_ledger_pg_v2.ledger_slots (
    principal_id, idempotency_key, slot_kind, state_namespace, operation,
    mutation_request_sha256, canonical_sha256, canonical_raw,
    before_state_sha256, after_state_sha256, transition_sha256,
    authorization_generation, completed_at
  ) VALUES (
    expected_principal, idempotency_key, 'RECORD', requested_namespace, expected_operation,
    expected_request_sha256, record_sha256, record_raw,
    before_sha256, after_sha256, transition_digest,
    auth.authorization_generation, completed
  );
  INSERT INTO w2cpay_finality_anchor_exact_ledger_pg_v2.state_versions (
    state_namespace, state_sequence, state_sha256, state_raw,
    previous_sequence, previous_state_sha256, result_principal_id, result_idempotency_key
  ) VALUES (
    requested_namespace, after_sequence, after_sha256, after_raw,
    before_sequence, before_sha256, expected_principal, idempotency_key
  );
  RETURN true;
END
$fn$;

-- Runtime façade retained for the original exact-ledger MUTATOR. The complete
-- canonical/CAS implementation above remains owner-only so another protected
-- owner can compose it into a larger atomic statement without impersonating a
-- runtime login or duplicating the validation logic.
CREATE FUNCTION publish_v2(
  expected_principal text,
  idempotency_key text,
  requested_namespace text,
  expected_operation text,
  expected_request_sha256 text,
  before_sequence bigint,
  before_sha256 text,
  before_raw bytea,
  after_sequence bigint,
  after_sha256 text,
  after_raw bytea,
  record_sha256 text,
  record_raw bytea
) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, w2cpay_finality_anchor_exact_ledger_pg_v2
AS $fn$
BEGIN
  PERFORM w2cpay_finality_anchor_exact_ledger_pg_v2._assert_runtime_v2(expected_principal, 'MUTATOR');
  RETURN w2cpay_finality_anchor_exact_ledger_pg_v2._publish_core_v2(
    expected_principal,idempotency_key,requested_namespace,expected_operation,
    expected_request_sha256,before_sequence,before_sha256,before_raw,
    after_sequence,after_sha256,after_raw,record_sha256,record_raw
  );
END
$fn$;

CREATE FUNCTION _publish_transition_core_v2(
  expected_principal text,
  idempotency_key text,
  transition_sha256 text,
  transition_raw bytea
) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, w2cpay_finality_anchor_exact_ledger_pg_v2
AS $fn$
DECLARE slot ledger_slots%ROWTYPE;
DECLARE transition_json jsonb;
BEGIN
  PERFORM w2cpay_finality_anchor_exact_ledger_pg_v2._lock_key_v2(expected_principal, idempotency_key);
  SELECT * INTO STRICT slot FROM w2cpay_finality_anchor_exact_ledger_pg_v2.ledger_slots
  WHERE principal_id = expected_principal AND ledger_slots.idempotency_key = _publish_transition_core_v2.idempotency_key;
  transition_json := w2cpay_finality_anchor_exact_ledger_pg_v2._json_object_v2(transition_raw, 'transition');
  IF slot.slot_kind IS DISTINCT FROM 'RECORD' OR slot.transition_sha256 IS DISTINCT FROM transition_sha256 OR
     transition_sha256 IS DISTINCT FROM w2cpay_finality_anchor_exact_ledger_pg_v2._sha256_v2(transition_raw) OR
     transition_json ->> 'schema' IS DISTINCT FROM 'w2cpay.finality-anchor-exact-ledger-transition.v2' OR
     transition_json ->> 'principal_id' IS DISTINCT FROM expected_principal OR
     transition_json ->> 'idempotency_key' IS DISTINCT FROM idempotency_key OR
     transition_json ->> 'state_namespace' IS DISTINCT FROM slot.state_namespace OR
     transition_json ->> 'operation' IS DISTINCT FROM slot.operation OR
     transition_json ->> 'mutation_request_sha256' IS DISTINCT FROM slot.mutation_request_sha256 OR
     transition_json ->> 'before_state_sha256' IS DISTINCT FROM slot.before_state_sha256 OR
     transition_json ->> 'after_state_sha256' IS DISTINCT FROM slot.after_state_sha256 OR
     (transition_json ->> 'authorization_generation')::bigint IS DISTINCT FROM slot.authorization_generation THEN
    RAISE EXCEPTION USING ERRCODE = 'P0004', MESSAGE = 'transition binding failed';
  END IF;
  INSERT INTO w2cpay_finality_anchor_exact_ledger_pg_v2.transition_log (
    principal_id, idempotency_key, transition_sha256, transition_raw
  ) VALUES (expected_principal, idempotency_key, transition_sha256, transition_raw);
  RETURN true;
END
$fn$;

CREATE FUNCTION publish_transition_v2(
  expected_principal text,
  idempotency_key text,
  transition_sha256 text,
  transition_raw bytea
) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, w2cpay_finality_anchor_exact_ledger_pg_v2
AS $fn$
BEGIN
  PERFORM w2cpay_finality_anchor_exact_ledger_pg_v2._assert_runtime_v2(expected_principal, 'MUTATOR');
  RETURN w2cpay_finality_anchor_exact_ledger_pg_v2._publish_transition_core_v2(
    expected_principal,idempotency_key,transition_sha256,transition_raw
  );
END
$fn$;

-- Owner-only fixture rows. Production provisioning is intentionally absent.
INSERT INTO runtime_bindings(database_role, principal_id, runtime_mode) VALUES
  ('w2cpay_fa_exact_pg_v2_mutator', 'principal.candidate', 'MUTATOR'),
  ('w2cpay_fa_exact_pg_v2_resolver', 'principal.candidate', 'RESOLVER');

REVOKE ALL ON ALL TABLES IN SCHEMA w2cpay_finality_anchor_exact_ledger_pg_v2 FROM PUBLIC;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA w2cpay_finality_anchor_exact_ledger_pg_v2 FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA w2cpay_finality_anchor_exact_ledger_pg_v2 FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA w2cpay_finality_anchor_exact_ledger_pg_v2 FROM
  w2cpay_fa_exact_pg_v2_mutator, w2cpay_fa_exact_pg_v2_resolver;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA w2cpay_finality_anchor_exact_ledger_pg_v2 FROM
  w2cpay_fa_exact_pg_v2_mutator, w2cpay_fa_exact_pg_v2_resolver;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA w2cpay_finality_anchor_exact_ledger_pg_v2 FROM
  w2cpay_fa_exact_pg_v2_mutator, w2cpay_fa_exact_pg_v2_resolver;
REVOKE ALL ON FUNCTION _publish_transition_core_v2(text,text,text,bytea) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION begin_key_v2(text, text, text) TO
  w2cpay_fa_exact_pg_v2_mutator, w2cpay_fa_exact_pg_v2_resolver;
GRANT EXECUTE ON FUNCTION load_policy_for_share_v2(text, text) TO
  w2cpay_fa_exact_pg_v2_mutator, w2cpay_fa_exact_pg_v2_resolver;
GRANT EXECUTE ON FUNCTION protected_now_v2(text, text) TO
  w2cpay_fa_exact_pg_v2_mutator, w2cpay_fa_exact_pg_v2_resolver;
GRANT EXECUTE ON FUNCTION lookup_slot_v2(text, text, text) TO
  w2cpay_fa_exact_pg_v2_mutator, w2cpay_fa_exact_pg_v2_resolver;
GRANT EXECUTE ON FUNCTION load_state_for_update_v2(text, text, text) TO
  w2cpay_fa_exact_pg_v2_mutator, w2cpay_fa_exact_pg_v2_resolver;
GRANT EXECUTE ON FUNCTION assert_state_ancestor_v2(text, text, text, bigint, text, text) TO
  w2cpay_fa_exact_pg_v2_mutator, w2cpay_fa_exact_pg_v2_resolver;
GRANT EXECUTE ON FUNCTION reserve_missing_key_v2(text, text) TO w2cpay_fa_exact_pg_v2_mutator;
GRANT EXECUTE ON FUNCTION publish_v2(text, text, text, text, text, bigint, text, bytea, bigint, text, bytea, text, bytea)
  TO w2cpay_fa_exact_pg_v2_mutator;
GRANT EXECUTE ON FUNCTION publish_transition_v2(text, text, text, bytea) TO w2cpay_fa_exact_pg_v2_mutator;

RESET ROLE;
RESET search_path;

-- No runtime role owns the schema or has direct relation privileges.
