\set ON_ERROR_STOP on

-- Add-on for the future Go admission Store. Load exact-ledger-pg-v2 and the
-- admission candidate first. This grants no LOGIN role or Workflow authority.
DO $precondition$
BEGIN
  IF to_regnamespace('w2cpay_finality_anchor_exact_ledger_pg_v2') IS NULL OR
     to_regnamespace('w2cpay_finality_anchor_witness_admission_pg_v2') IS NULL THEN
    RAISE EXCEPTION 'exact-ledger and admission candidates must be installed first';
  END IF;
END
$precondition$;

SET ROLE w2cpay_fa_exact_pg_v2_owner;
CREATE OR REPLACE FUNCTION w2cpay_finality_anchor_exact_ledger_pg_v2._load_admission_authority_v2(
  expected_principal text, expected_namespace text
) RETURNS TABLE(
  principal_id text,state_namespace text,principal_binding_sha256 text,
  authorization_generation bigint,minimum_anchor_trust_sequence bigint,
  minimum_state_sequence bigint,trust_raw bytea,trust_pin text,state_raw bytea
)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE auth w2cpay_finality_anchor_exact_ledger_pg_v2.principal_authorizations%ROWTYPE;
DECLARE policy w2cpay_finality_anchor_exact_ledger_pg_v2.trust_policies%ROWTYPE;
DECLARE current_state w2cpay_finality_anchor_exact_ledger_pg_v2.state_versions%ROWTYPE;
BEGIN
  SELECT * INTO STRICT auth FROM w2cpay_finality_anchor_exact_ledger_pg_v2.principal_authorizations
    WHERE principal_authorizations.principal_id=expected_principal FOR SHARE;
  IF NOT auth.active OR auth.state_namespace IS DISTINCT FROM expected_namespace THEN
    RAISE EXCEPTION USING ERRCODE='P2201',MESSAGE='admission principal authority mismatch';
  END IF;
  SELECT * INTO STRICT policy FROM w2cpay_finality_anchor_exact_ledger_pg_v2.trust_policies
    WHERE trust_policies.principal_id=expected_principal FOR SHARE;
  IF policy.trust_pin IS DISTINCT FROM encode(sha256(policy.trust_raw),'hex') THEN
    RAISE EXCEPTION USING ERRCODE='P2202',MESSAGE='admission Trust pin invariant failed';
  END IF;
  PERFORM 1 FROM w2cpay_finality_anchor_exact_ledger_pg_v2.state_namespaces
    WHERE state_namespaces.state_namespace=expected_namespace FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION USING ERRCODE='P2201',MESSAGE='admission state namespace missing';
  END IF;
  SELECT * INTO STRICT current_state FROM w2cpay_finality_anchor_exact_ledger_pg_v2.state_versions
    WHERE state_versions.state_namespace=expected_namespace
    ORDER BY state_sequence DESC LIMIT 1 FOR UPDATE;
  IF current_state.state_sha256 IS DISTINCT FROM encode(sha256(current_state.state_raw),'hex') THEN
    RAISE EXCEPTION USING ERRCODE='P2202',MESSAGE='admission current State digest invariant failed';
  END IF;
  RETURN QUERY SELECT auth.principal_id::text,auth.state_namespace::text,
    auth.principal_binding_sha256::text,auth.authorization_generation,
    policy.minimum_anchor_trust_sequence,policy.minimum_state_sequence,
    policy.trust_raw,policy.trust_pin::text,current_state.state_raw;
END
$fn$;
REVOKE ALL ON FUNCTION w2cpay_finality_anchor_exact_ledger_pg_v2._load_admission_authority_v2(text,text) FROM PUBLIC;
GRANT USAGE ON SCHEMA w2cpay_finality_anchor_exact_ledger_pg_v2 TO w2cpay_fa_witness_admission_pg_v2_owner;
GRANT EXECUTE ON FUNCTION w2cpay_finality_anchor_exact_ledger_pg_v2._load_admission_authority_v2(text,text)
  TO w2cpay_fa_witness_admission_pg_v2_owner;
GRANT EXECUTE ON FUNCTION w2cpay_finality_anchor_exact_ledger_pg_v2._publish_core_v2(
  text,text,text,text,text,bigint,text,bytea,bigint,text,bytea,text,bytea
) TO w2cpay_fa_witness_admission_pg_v2_owner;
GRANT EXECUTE ON FUNCTION w2cpay_finality_anchor_exact_ledger_pg_v2._publish_transition_core_v2(
  text,text,text,bytea
) TO w2cpay_fa_witness_admission_pg_v2_owner;
GRANT EXECUTE ON FUNCTION w2cpay_finality_anchor_exact_ledger_pg_v2._base64url_decode_v2(text,boolean)
  TO w2cpay_fa_witness_admission_pg_v2_owner;
RESET ROLE;

SET ROLE w2cpay_fa_witness_admission_pg_v2_owner;
CREATE OR REPLACE FUNCTION w2cpay_finality_anchor_witness_admission_pg_v2._assert_runtime_v2(
  expected_principal text,expected_mode text
) RETURNS void LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE binding w2cpay_finality_anchor_witness_admission_pg_v2.runtime_bindings%ROWTYPE;
DECLARE login pg_catalog.pg_roles%ROWTYPE;
BEGIN
  IF session_user::text IS DISTINCT FROM
       'w2cpay_fa_witness_admission_pg_v2_runtime_a' OR
     current_setting('transaction_isolation') IS DISTINCT FROM 'read committed' OR
     current_setting('transaction_read_only') IS DISTINCT FROM 'off' OR
     current_setting('synchronous_commit') IS DISTINCT FROM 'on' OR
     expected_mode IS DISTINCT FROM 'ADMISSION' THEN
    RAISE EXCEPTION USING ERRCODE='25001',MESSAGE='admission transaction configuration mismatch';
  END IF;
  SELECT * INTO STRICT binding
    FROM w2cpay_finality_anchor_witness_admission_pg_v2.runtime_bindings
    WHERE database_role=session_user::name FOR SHARE;
  SELECT * INTO STRICT login FROM pg_catalog.pg_roles WHERE rolname=session_user;
  IF NOT binding.active OR binding.principal_id IS DISTINCT FROM expected_principal OR
     binding.runtime_mode IS DISTINCT FROM expected_mode OR NOT login.rolcanlogin OR
     login.rolinherit OR login.rolsuper OR login.rolcreatedb OR login.rolcreaterole OR
     login.rolreplication OR login.rolbypassrls OR EXISTS (
       SELECT 1 FROM pg_catalog.pg_auth_members AS membership
       WHERE membership.member=login.oid OR membership.roleid=login.oid OR membership.grantor=login.oid
     ) THEN
    RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='admission runtime binding mismatch';
  END IF;
EXCEPTION WHEN NO_DATA_FOUND THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='admission runtime is not bound';
END
$fn$;

CREATE OR REPLACE FUNCTION w2cpay_finality_anchor_witness_admission_pg_v2.begin_admission_v2(
  expected_principal text,expected_mode text,expected_intent_id text,
  key_principal text,expected_idempotency_key text
) RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE durable w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents%ROWTYPE;
BEGIN
  PERFORM set_config('synchronous_commit','on',true);
  PERFORM w2cpay_finality_anchor_witness_admission_pg_v2._assert_runtime_v2(expected_principal,expected_mode);
  SELECT * INTO STRICT durable FROM w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents
    WHERE intent_id=expected_intent_id;
  IF key_principal IS DISTINCT FROM expected_principal OR
     durable.principal_id IS DISTINCT FROM expected_principal OR
     durable.idempotency_key IS DISTINCT FROM expected_idempotency_key THEN
    RAISE EXCEPTION USING ERRCODE='P2201',MESSAGE='admission intent key mismatch';
  END IF;
  PERFORM w2cpay_finality_anchor_witness_intent_pg_v2._lock_creation_v2(
    durable.intent_id,durable.effect_id,durable.principal_id,durable.idempotency_key);
  RETURN true;
END
$fn$;

CREATE OR REPLACE FUNCTION w2cpay_finality_anchor_witness_admission_pg_v2.load_admission_snapshot_v2(
  expected_principal text,expected_intent_id text,key_principal text,expected_idempotency_key text
) RETURNS TABLE(
  durable_intent_sha256 text,intent_id text,effect_id text,principal_id text,state_namespace text,
  operation text,idempotency_key text,canonical_intent_raw bytea,canonical_request_raw bytea,
  mutation_request_sha256 text,observed_record_raw bytea,observed_record_sha256 text,
  endpoint_manifest_sha256 text,endpoint_policy_sha256 text,policy_revision bigint,
  principal_binding_sha256 text,authorization_generation bigint,
  minimum_anchor_trust_sequence bigint,minimum_state_sequence bigint,trust_raw bytea,trust_pin text,state_raw bytea
) LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE root w2cpay_finality_anchor_witness_intent_pg_v2.policy_roots%ROWTYPE;
DECLARE effect w2cpay_finality_anchor_witness_intent_pg_v2.effect_authorizations%ROWTYPE;
DECLARE durable w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents%ROWTYPE;
DECLARE manifest w2cpay_finality_anchor_witness_intent_pg_v2.endpoint_manifests%ROWTYPE;
DECLARE authority record;
BEGIN
  PERFORM w2cpay_finality_anchor_witness_admission_pg_v2._assert_runtime_v2(expected_principal,'ADMISSION');
  IF key_principal IS DISTINCT FROM expected_principal THEN
    RAISE EXCEPTION USING ERRCODE='P2201',MESSAGE='admission key principal mismatch';
  END IF;
  PERFORM w2cpay_finality_anchor_witness_intent_pg_v2._lock_admission_consumption_rows_v2(
    expected_principal,(SELECT d.effect_id FROM w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents d
      WHERE d.intent_id=expected_intent_id),expected_intent_id,expected_idempotency_key);
  SELECT * INTO STRICT root FROM w2cpay_finality_anchor_witness_intent_pg_v2.policy_roots
    WHERE policy_roots.principal_id=expected_principal;
  SELECT * INTO STRICT durable FROM w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents
    WHERE durable_intents.intent_id=expected_intent_id;
  SELECT * INTO STRICT effect FROM w2cpay_finality_anchor_witness_intent_pg_v2.effect_authorizations
    WHERE effect_authorizations.effect_id=durable.effect_id;
  SELECT * INTO STRICT manifest FROM w2cpay_finality_anchor_witness_intent_pg_v2.endpoint_manifests
    WHERE endpoint_manifests.manifest_sha256=durable.endpoint_manifest_sha256;
  SELECT * INTO STRICT authority FROM w2cpay_finality_anchor_exact_ledger_pg_v2._load_admission_authority_v2(
    expected_principal,durable.state_namespace);
  IF EXISTS (SELECT 1 FROM w2cpay_finality_anchor_witness_admission_pg_v2.consumption_journals journal
             WHERE journal.intent_id=durable.intent_id) OR
     NOT root.active OR NOT effect.active OR durable.phase IS DISTINCT FROM 'RESOLVE_ONLY' OR
     durable.observed_record_raw IS NULL OR durable.observed_record_sha256 IS NULL OR
     durable.principal_id IS DISTINCT FROM expected_principal OR
     durable.idempotency_key IS DISTINCT FROM expected_idempotency_key OR
     effect.intent_id IS DISTINCT FROM durable.intent_id OR effect.principal_id IS DISTINCT FROM durable.principal_id OR
     effect.idempotency_key IS DISTINCT FROM durable.idempotency_key OR
     effect.state_namespace IS DISTINCT FROM durable.state_namespace OR effect.operation IS DISTINCT FROM durable.operation OR
     effect.mutation_request_sha256 IS DISTINCT FROM durable.mutation_request_sha256 OR
     effect.canonical_request_raw IS DISTINCT FROM durable.canonical_request_raw OR
     effect.endpoint_manifest_sha256 IS DISTINCT FROM durable.endpoint_manifest_sha256 OR
     effect.policy_revision IS DISTINCT FROM durable.policy_revision OR
     root.state_namespace IS DISTINCT FROM durable.state_namespace OR
     root.current_policy_revision IS DISTINCT FROM durable.policy_revision OR
     root.endpoint_manifest_sha256 IS DISTINCT FROM durable.endpoint_manifest_sha256 OR
     root.principal_binding_sha256 IS DISTINCT FROM authority.principal_binding_sha256 OR
     root.principal_authorization_generation IS DISTINCT FROM authority.authorization_generation OR
     manifest.witness_policy_sha256 IS DISTINCT FROM root.current_witness_policy_sha256 OR
     manifest.witness_namespace IS DISTINCT FROM durable.state_namespace THEN
    RAISE EXCEPTION USING ERRCODE='P2201',MESSAGE='admission protected snapshot mismatch';
  END IF;
  RETURN QUERY SELECT durable.canonical_intent_sha256::text,durable.intent_id::text,durable.effect_id::text,
    durable.principal_id::text,durable.state_namespace::text,durable.operation,durable.idempotency_key::text,
    durable.canonical_intent_raw,durable.canonical_request_raw,durable.mutation_request_sha256::text,
    durable.observed_record_raw,durable.observed_record_sha256::text,durable.endpoint_manifest_sha256::text,
    manifest.witness_policy_sha256::text,durable.policy_revision,authority.principal_binding_sha256::text,
    authority.authorization_generation,authority.minimum_anchor_trust_sequence,authority.minimum_state_sequence,
    authority.trust_raw,authority.trust_pin::text,authority.state_raw;
END
$fn$;

REVOKE ALL ON FUNCTION w2cpay_finality_anchor_witness_admission_pg_v2._assert_runtime_v2(text,text) FROM PUBLIC;
REVOKE ALL ON FUNCTION w2cpay_finality_anchor_witness_admission_pg_v2.begin_admission_v2(text,text,text,text,text) FROM PUBLIC;
REVOKE ALL ON FUNCTION w2cpay_finality_anchor_witness_admission_pg_v2.load_admission_snapshot_v2(text,text,text,text) FROM PUBLIC;

CREATE OR REPLACE FUNCTION w2cpay_finality_anchor_witness_admission_pg_v2._consume_verified_with_state_v2(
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
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE before_sequence bigint;
DECLARE after_sequence bigint;
DECLARE record_json jsonb;
DECLARE transition_raw bytea;
DECLARE transition_sha256 text;
BEGIN
  PERFORM w2cpay_finality_anchor_witness_admission_pg_v2._assert_runtime_v2(
    requested_principal_id,'ADMISSION');
  before_sequence := (convert_from(requested_before_state_raw,'UTF8')::jsonb ->> 'sequence')::bigint;
  after_sequence := (convert_from(requested_after_state_raw,'UTF8')::jsonb ->> 'sequence')::bigint;
  IF NOT w2cpay_finality_anchor_exact_ledger_pg_v2._publish_core_v2(
    requested_principal_id,requested_idempotency_key,requested_state_namespace,
    requested_operation,requested_mutation_request_sha256,
    before_sequence,requested_before_state_sha256,requested_before_state_raw,
    after_sequence,requested_after_state_sha256,requested_after_state_raw,
    requested_record_sha256,requested_record_raw
  ) THEN
    RAISE EXCEPTION USING ERRCODE='P2202',MESSAGE='exact ledger publish core returned false';
  END IF;
  record_json := convert_from(requested_record_raw,'UTF8')::jsonb;
  transition_raw := w2cpay_finality_anchor_exact_ledger_pg_v2._base64url_decode_v2(
    record_json ->> 'transition_base64');
  transition_sha256 := record_json ->> 'transition_sha256';
  IF NOT w2cpay_finality_anchor_exact_ledger_pg_v2._publish_transition_core_v2(
    requested_principal_id,requested_idempotency_key,transition_sha256,transition_raw
  ) THEN
    RAISE EXCEPTION USING ERRCODE='P2202',MESSAGE='exact ledger transition core returned false';
  END IF;
  RETURN QUERY SELECT result.admitted_at,result.outcome_sha256
  FROM w2cpay_finality_anchor_witness_admission_pg_v2._consume_verified_v2(
    requested_intent_id,requested_durable_intent_sha256,requested_locked_intent_sha256,
    requested_effect_id,requested_principal_id,requested_state_namespace,requested_operation,
    requested_idempotency_key,requested_mutation_request_sha256,requested_endpoint_policy_sha256,
    requested_policy_revision,requested_record_raw,requested_record_sha256,
    requested_before_state_raw,requested_before_state_sha256,requested_after_state_raw,
    requested_after_state_sha256,requested_verified_at,requested_valid_through
  ) AS result;
END
$fn$;
REVOKE ALL ON FUNCTION w2cpay_finality_anchor_witness_admission_pg_v2._consume_verified_with_state_v2(
  text,text,text,text,text,text,text,text,text,text,bigint,bytea,text,bytea,text,bytea,text,timestamptz,timestamptz
) FROM PUBLIC;

REVOKE ALL ON ALL TABLES IN SCHEMA w2cpay_finality_anchor_witness_admission_pg_v2
  FROM w2cpay_fa_witness_admission_pg_v2_runtime_a;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA w2cpay_finality_anchor_witness_admission_pg_v2
  FROM w2cpay_fa_witness_admission_pg_v2_runtime_a;
GRANT USAGE ON SCHEMA w2cpay_finality_anchor_witness_admission_pg_v2
  TO w2cpay_fa_witness_admission_pg_v2_runtime_a;
GRANT EXECUTE ON FUNCTION w2cpay_finality_anchor_witness_admission_pg_v2.begin_admission_v2(text,text,text,text,text),
  w2cpay_finality_anchor_witness_admission_pg_v2.load_admission_snapshot_v2(text,text,text,text),
  w2cpay_finality_anchor_witness_admission_pg_v2._consume_verified_with_state_v2(
    text,text,text,text,text,text,text,text,text,text,bigint,bytea,text,bytea,text,bytea,text,timestamptz,timestamptz
  ) TO w2cpay_fa_witness_admission_pg_v2_runtime_a;
RESET ROLE;

-- Fresh-primary read/lock resolver used after any ambiguous Admission result.
-- It is rollback-only in the Go adapter: the locks protect one exact snapshot,
-- while no resolver SQL mutates the durable facts.
SET ROLE w2cpay_fa_witness_admission_pg_v2_owner;

CREATE OR REPLACE FUNCTION w2cpay_finality_anchor_witness_admission_pg_v2.begin_consumption_resolution_v2(
  expected_principal text,expected_mode text,expected_intent_id text,
  key_principal text,expected_idempotency_key text
) RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE durable w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents%ROWTYPE;
BEGIN
  PERFORM set_config('synchronous_commit','on',true);
  PERFORM w2cpay_finality_anchor_witness_admission_pg_v2._assert_runtime_v2(
    expected_principal,expected_mode);
  SELECT * INTO STRICT durable FROM w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents
    WHERE intent_id=expected_intent_id;
  IF key_principal IS DISTINCT FROM expected_principal OR
     durable.principal_id IS DISTINCT FROM expected_principal OR
     durable.idempotency_key IS DISTINCT FROM expected_idempotency_key THEN
    RAISE EXCEPTION USING ERRCODE='P2201',MESSAGE='consumption resolution key mismatch';
  END IF;
  PERFORM w2cpay_finality_anchor_witness_intent_pg_v2._lock_creation_v2(
    durable.intent_id,durable.effect_id,durable.principal_id,durable.idempotency_key);
  RETURN true;
END
$fn$;

CREATE OR REPLACE FUNCTION w2cpay_finality_anchor_witness_admission_pg_v2.load_consumption_intent_v2(
  expected_principal text,expected_intent_id text,key_principal text,expected_idempotency_key text
) RETURNS TABLE(
  durable_intent_sha256 text,intent_id text,effect_id text,principal_id text,state_namespace text,
  operation text,idempotency_key text,canonical_intent_raw bytea,canonical_request_raw bytea,
  mutation_request_sha256 text,observed_record_raw bytea,observed_record_sha256 text,
  phase text,endpoint_policy_sha256 text,policy_revision bigint
) LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE durable w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents%ROWTYPE;
DECLARE effect w2cpay_finality_anchor_witness_intent_pg_v2.effect_authorizations%ROWTYPE;
DECLARE manifest w2cpay_finality_anchor_witness_intent_pg_v2.endpoint_manifests%ROWTYPE;
BEGIN
  PERFORM w2cpay_finality_anchor_witness_admission_pg_v2._assert_runtime_v2(expected_principal,'ADMISSION');
  IF key_principal IS DISTINCT FROM expected_principal THEN
    RAISE EXCEPTION USING ERRCODE='P2201',MESSAGE='consumption resolution principal mismatch';
  END IF;
  SELECT * INTO STRICT durable FROM w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents
    WHERE durable_intents.intent_id=expected_intent_id;
  PERFORM w2cpay_finality_anchor_witness_intent_pg_v2._lock_admission_consumption_rows_v2(
    expected_principal,durable.effect_id,expected_intent_id,expected_idempotency_key);
  SELECT * INTO STRICT effect FROM w2cpay_finality_anchor_witness_intent_pg_v2.effect_authorizations
    WHERE effect_authorizations.effect_id=durable.effect_id;
  SELECT * INTO STRICT manifest FROM w2cpay_finality_anchor_witness_intent_pg_v2.endpoint_manifests
    WHERE endpoint_manifests.manifest_sha256=durable.endpoint_manifest_sha256;
  IF durable.principal_id IS DISTINCT FROM expected_principal OR
     durable.idempotency_key IS DISTINCT FROM expected_idempotency_key OR
     durable.phase NOT IN ('RESOLVE_ONLY','CONSUMED') OR
     durable.observed_record_raw IS NULL OR durable.observed_record_sha256 IS NULL OR
     effect.intent_id IS DISTINCT FROM durable.intent_id OR
     effect.principal_id IS DISTINCT FROM durable.principal_id OR
     effect.state_namespace IS DISTINCT FROM durable.state_namespace OR
     effect.operation IS DISTINCT FROM durable.operation OR
     effect.idempotency_key IS DISTINCT FROM durable.idempotency_key OR
     effect.mutation_request_sha256 IS DISTINCT FROM durable.mutation_request_sha256 OR
     effect.canonical_request_raw IS DISTINCT FROM durable.canonical_request_raw OR
     effect.endpoint_manifest_sha256 IS DISTINCT FROM durable.endpoint_manifest_sha256 OR
     effect.policy_revision IS DISTINCT FROM durable.policy_revision OR
     manifest.witness_namespace IS DISTINCT FROM durable.state_namespace THEN
    RAISE EXCEPTION USING ERRCODE='P2201',MESSAGE='consumption resolution intent mismatch';
  END IF;
  RETURN QUERY SELECT durable.canonical_intent_sha256::text,durable.intent_id::text,
    durable.effect_id::text,durable.principal_id::text,durable.state_namespace::text,
    durable.operation,durable.idempotency_key::text,durable.canonical_intent_raw,
    durable.canonical_request_raw,durable.mutation_request_sha256::text,
    durable.observed_record_raw,durable.observed_record_sha256::text,durable.phase,
    manifest.witness_policy_sha256::text,durable.policy_revision;
END
$fn$;

CREATE OR REPLACE FUNCTION w2cpay_finality_anchor_witness_admission_pg_v2.load_exact_consumption_resolution_v2(
  expected_principal text,expected_intent_id text,expected_durable_intent_sha256 text,
  expected_locked_intent_sha256 text,expected_effect_id text,expected_state_namespace text,
  expected_operation text,expected_idempotency_key text,expected_mutation_request_sha256 text,
  expected_endpoint_policy_sha256 text,expected_policy_revision bigint,expected_record_sha256 text
) RETURNS SETOF w2cpay_finality_anchor_witness_admission_pg_v2.stored_consumption_snapshot_v2
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE durable w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents%ROWTYPE;
DECLARE journal_count integer;
DECLARE tombstone_count integer;
DECLARE transition_count integer;
DECLARE outbox_count integer;
DECLARE expected_outcome_sha256 text;
BEGIN
  PERFORM w2cpay_finality_anchor_witness_admission_pg_v2._assert_runtime_v2(expected_principal,'ADMISSION');
  SELECT * INTO STRICT durable FROM w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents
    WHERE intent_id=expected_intent_id;
  IF durable.effect_id IS DISTINCT FROM expected_effect_id OR
     durable.principal_id IS DISTINCT FROM expected_principal OR
     durable.state_namespace IS DISTINCT FROM expected_state_namespace OR
     durable.operation IS DISTINCT FROM expected_operation OR
     durable.idempotency_key IS DISTINCT FROM expected_idempotency_key OR
     durable.mutation_request_sha256 IS DISTINCT FROM expected_mutation_request_sha256 OR
     durable.policy_revision IS DISTINCT FROM expected_policy_revision OR
     durable.observed_record_sha256 IS DISTINCT FROM expected_record_sha256 THEN
    RAISE EXCEPTION USING ERRCODE='P2201',MESSAGE='consumption resolution comparator mismatch';
  END IF;
  SELECT count(*) INTO journal_count FROM w2cpay_finality_anchor_witness_admission_pg_v2.consumption_journals
    WHERE intent_id=expected_intent_id;
  SELECT count(*) INTO tombstone_count FROM w2cpay_finality_anchor_witness_admission_pg_v2.effect_consumption_tombstones
    WHERE effect_id=expected_effect_id;
  SELECT count(*) INTO transition_count FROM w2cpay_finality_anchor_witness_admission_pg_v2.state_transition_associations
    WHERE intent_id=expected_intent_id;
  SELECT count(*) INTO outbox_count FROM w2cpay_finality_anchor_witness_admission_pg_v2.consumer_outbox
    WHERE intent_id=expected_intent_id;
  IF journal_count=0 AND tombstone_count=0 AND transition_count=0 AND outbox_count=0 THEN
    RETURN;
  END IF;
  IF journal_count<>1 OR tombstone_count<>1 OR transition_count<>1 OR outbox_count<>1 THEN
    RAISE EXCEPTION USING ERRCODE='P2202',MESSAGE='consumed intent has incomplete facts';
  END IF;
  SELECT outcome_sha256::text INTO STRICT expected_outcome_sha256
    FROM w2cpay_finality_anchor_witness_admission_pg_v2.consumption_journals
    WHERE intent_id=expected_intent_id;
  RETURN QUERY SELECT * FROM w2cpay_finality_anchor_witness_admission_pg_v2._load_exact_stored_consumption_v2(
    expected_intent_id,expected_durable_intent_sha256,expected_locked_intent_sha256,
    expected_effect_id,expected_principal,expected_state_namespace,expected_operation,
    expected_idempotency_key,expected_mutation_request_sha256,expected_endpoint_policy_sha256,
    expected_policy_revision,expected_record_sha256,expected_outcome_sha256);
END
$fn$;

REVOKE ALL ON FUNCTION
  w2cpay_finality_anchor_witness_admission_pg_v2.begin_consumption_resolution_v2(text,text,text,text,text),
  w2cpay_finality_anchor_witness_admission_pg_v2.load_consumption_intent_v2(text,text,text,text),
  w2cpay_finality_anchor_witness_admission_pg_v2.load_exact_consumption_resolution_v2(
    text,text,text,text,text,text,text,text,text,text,bigint,text
  ) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION
  w2cpay_finality_anchor_witness_admission_pg_v2.begin_consumption_resolution_v2(text,text,text,text,text),
  w2cpay_finality_anchor_witness_admission_pg_v2.load_consumption_intent_v2(text,text,text,text),
  w2cpay_finality_anchor_witness_admission_pg_v2.load_exact_consumption_resolution_v2(
    text,text,text,text,text,text,text,text,text,text,bigint,text
  ) TO w2cpay_fa_witness_admission_pg_v2_runtime_a;
RESET ROLE;
