-- Schema56 source unit: fence-consumption runtime facade.
-- Install after the Intent, Admission and Fence owner entry sources. The login
-- receives only these three SECURITY DEFINER entry points and no relation ACL.

RESET ROLE;
SET LOCAL search_path = pg_catalog;
SET LOCAL check_function_bodies = on;

SET LOCAL ROLE w2cpay_fa_fence_owner;

CREATE FUNCTION
w2cpay_finality_anchor_witness_dispatch_fence_pg_v2._assert_fence_runtime_v2(
  expected_principal text,
  expected_mode text
) RETURNS void
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
DECLARE binding
  w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.fence_runtime_bindings%ROWTYPE;
DECLARE login_role pg_catalog.pg_roles%ROWTYPE;
BEGIN
  IF session_user::text IS DISTINCT FROM 'w2cpay_fa_fence_consumption_login'
     OR expected_mode IS DISTINCT FROM 'FENCE_CONSUMPTION'
     OR pg_catalog.current_setting('transaction_isolation') IS DISTINCT FROM
          'read committed'
     OR pg_catalog.current_setting('transaction_read_only') IS DISTINCT FROM 'off'
     OR pg_catalog.current_setting('synchronous_commit') IS DISTINCT FROM 'on'
     OR pg_catalog.current_setting('lock_timeout')::interval = interval '0'
     OR pg_catalog.current_setting('lock_timeout')::interval > interval '3 seconds'
     OR pg_catalog.current_setting('statement_timeout')::interval = interval '0'
     OR pg_catalog.current_setting('statement_timeout')::interval > interval '4 seconds'
     OR pg_catalog.current_setting(
          'idle_in_transaction_session_timeout'
        )::interval <= interval '60 seconds' THEN
    RAISE EXCEPTION USING ERRCODE = '25001',
      MESSAGE = 'invalid fence consumption transaction';
  END IF;

  SELECT * INTO STRICT login_role
  FROM pg_catalog.pg_roles
  WHERE rolname = session_user;
  IF NOT login_role.rolcanlogin
     OR login_role.rolinherit
     OR login_role.rolsuper
     OR login_role.rolcreatedb
     OR login_role.rolcreaterole
     OR login_role.rolreplication
     OR login_role.rolbypassrls
     OR EXISTS (
       SELECT 1
       FROM pg_catalog.pg_auth_members AS membership
       WHERE membership.member = login_role.oid
          OR membership.roleid = login_role.oid
     ) THEN
    RAISE EXCEPTION USING ERRCODE = '42501',
      MESSAGE = 'fence consumption runtime role drifted';
  END IF;

  SELECT * INTO binding
  FROM w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.fence_runtime_bindings
  WHERE database_role = session_user::name
  FOR SHARE;
  IF NOT FOUND
     OR NOT binding.active
     OR binding.principal_id IS DISTINCT FROM expected_principal
     OR binding.runtime_mode IS DISTINCT FROM expected_mode THEN
    RAISE EXCEPTION USING ERRCODE = '42501',
      MESSAGE = 'fence consumption runtime binding mismatch';
  END IF;
EXCEPTION
  WHEN NO_DATA_FOUND THEN
    RAISE EXCEPTION USING ERRCODE = '42501',
      MESSAGE = 'fence consumption runtime is not bound';
END
$function$;

CREATE FUNCTION
w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.load_exact_stored_consumption_v2(
  claimed_principal text,
  claimed_mode text,
  expected_intent_id text,
  expected_durable_intent_sha256 text,
  expected_intent_sha256 text,
  expected_effect_id text,
  expected_principal_id text,
  expected_state_namespace text,
  expected_operation text,
  expected_idempotency_key text,
  expected_mutation_request_sha256 text,
  expected_endpoint_policy_sha256 text,
  expected_policy_revision bigint,
  expected_record_sha256 text,
  expected_outcome_sha256 text
) RETURNS SETOF
  w2cpay_finality_anchor_witness_admission_pg_v2.stored_consumption_snapshot_v2
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
BEGIN
  PERFORM
    w2cpay_finality_anchor_witness_dispatch_fence_pg_v2._assert_fence_runtime_v2(
      claimed_principal,
      claimed_mode
    );
  IF claimed_principal IS DISTINCT FROM expected_principal_id THEN
    RAISE EXCEPTION USING ERRCODE = '42501',
      MESSAGE = 'consumption principal mismatch';
  END IF;
  PERFORM w2cpay_finality_anchor_witness_intent_pg_v2._lock_creation_v2(
    expected_intent_id,
    expected_effect_id,
    expected_principal_id,
    expected_idempotency_key
  );
  PERFORM
    w2cpay_finality_anchor_witness_intent_pg_v2._lock_dispatch_durable_rows_v2(
      expected_intent_id,
      expected_effect_id,
      expected_principal_id,
      expected_idempotency_key
    );
  RETURN QUERY
  SELECT *
  FROM w2cpay_finality_anchor_witness_admission_pg_v2._load_exact_stored_consumption_v2(
    expected_intent_id,
    expected_durable_intent_sha256,
    expected_intent_sha256,
    expected_effect_id,
    expected_principal_id,
    expected_state_namespace,
    expected_operation,
    expected_idempotency_key,
    expected_mutation_request_sha256,
    expected_endpoint_policy_sha256,
    expected_policy_revision,
    expected_record_sha256,
    expected_outcome_sha256
  );
END
$function$;

CREATE FUNCTION
w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.load_fence_for_consumption_v2(
  claimed_principal text,
  claimed_mode text,
  expected_intent_id text,
  expected_durable_intent_sha256 text,
  expected_intent_sha256 text,
  expected_effect_id text,
  expected_principal_id text,
  expected_state_namespace text,
  expected_operation text,
  expected_idempotency_key text,
  expected_mutation_request_sha256 text,
  expected_endpoint_policy_sha256 text,
  expected_policy_revision bigint,
  expected_record_sha256 text,
  expected_outcome_sha256 text
) RETURNS TABLE(phase text, armed_fence_raw bytea, consumed_fence_raw bytea)
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
DECLARE fence
  w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.dispatch_fences%ROWTYPE;
BEGIN
  PERFORM *
  FROM
    w2cpay_finality_anchor_witness_dispatch_fence_pg_v2
      .load_exact_stored_consumption_v2(
        claimed_principal,
        claimed_mode,
        expected_intent_id,
        expected_durable_intent_sha256,
        expected_intent_sha256,
        expected_effect_id,
        expected_principal_id,
        expected_state_namespace,
        expected_operation,
        expected_idempotency_key,
        expected_mutation_request_sha256,
        expected_endpoint_policy_sha256,
        expected_policy_revision,
        expected_record_sha256,
        expected_outcome_sha256
      );
  SELECT * INTO STRICT fence
  FROM w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.dispatch_fences
  WHERE intent_id = expected_intent_id
    AND effect_id = expected_effect_id
  FOR UPDATE;
  IF fence.durable_intent_sha256 IS DISTINCT FROM expected_durable_intent_sha256
     OR fence.principal_id IS DISTINCT FROM expected_principal_id
     OR fence.witness_namespace IS DISTINCT FROM expected_state_namespace
     OR fence.operation IS DISTINCT FROM expected_operation
     OR fence.idempotency_key IS DISTINCT FROM expected_idempotency_key
     OR fence.mutation_request_sha256 IS DISTINCT FROM
          expected_mutation_request_sha256
     OR fence.current_witness_policy_sha256 IS DISTINCT FROM
          expected_endpoint_policy_sha256
     OR fence.policy_revision IS DISTINCT FROM expected_policy_revision THEN
    RAISE EXCEPTION USING ERRCODE = 'P2101',
      MESSAGE = 'consumption fence mismatch';
  END IF;
  RETURN QUERY
  SELECT fence.phase, fence.armed_fence_raw, fence.consumed_fence_raw;
END
$function$;

CREATE FUNCTION
w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.consume_armed_fence_v2(
  claimed_principal text,
  claimed_mode text,
  expected_intent_id text,
  expected_durable_intent_sha256 text,
  expected_intent_sha256 text,
  expected_effect_id text,
  expected_principal_id text,
  expected_state_namespace text,
  expected_operation text,
  expected_idempotency_key text,
  expected_mutation_request_sha256 text,
  expected_endpoint_policy_sha256 text,
  expected_policy_revision bigint,
  expected_record_sha256 text,
  expected_outcome_sha256 text,
  requested_consumed_fence_raw bytea,
  requested_consumed_fence_sha256 text
) RETURNS bytea
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
BEGIN
  PERFORM *
  FROM
    w2cpay_finality_anchor_witness_dispatch_fence_pg_v2
      .load_exact_stored_consumption_v2(
        claimed_principal,
        claimed_mode,
        expected_intent_id,
        expected_durable_intent_sha256,
        expected_intent_sha256,
        expected_effect_id,
        expected_principal_id,
        expected_state_namespace,
        expected_operation,
        expected_idempotency_key,
        expected_mutation_request_sha256,
        expected_endpoint_policy_sha256,
        expected_policy_revision,
        expected_record_sha256,
        expected_outcome_sha256
      );
  RETURN
    w2cpay_finality_anchor_witness_dispatch_fence_pg_v2._consume_armed_fence_v2(
      expected_intent_id,
      expected_durable_intent_sha256,
      expected_intent_sha256,
      expected_effect_id,
      expected_principal_id,
      expected_state_namespace,
      expected_operation,
      expected_idempotency_key,
      expected_mutation_request_sha256,
      expected_endpoint_policy_sha256,
      expected_policy_revision,
      expected_record_sha256,
      expected_outcome_sha256,
      requested_consumed_fence_raw,
      requested_consumed_fence_sha256
    );
END
$function$;

REVOKE ALL ON FUNCTION
  w2cpay_finality_anchor_witness_dispatch_fence_pg_v2._assert_fence_runtime_v2(
    text, text
  ),
  w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.load_exact_stored_consumption_v2(
    text,text,text,text,text,text,text,text,text,text,text,text,bigint,text,text
  ),
  w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.load_fence_for_consumption_v2(
    text,text,text,text,text,text,text,text,text,text,text,text,bigint,text,text
  ),
  w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.consume_armed_fence_v2(
    text,text,text,text,text,text,text,text,text,text,text,text,bigint,text,text,bytea,text
  )
FROM PUBLIC,
  w2cpay_fa_admission_login,
  w2cpay_fa_exact_paid_workflow_login,
  w2cpay_fa_fence_consumption_login;

REVOKE ALL ON ALL TABLES IN SCHEMA
  w2cpay_finality_anchor_witness_dispatch_fence_pg_v2
FROM w2cpay_fa_fence_consumption_login;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA
  w2cpay_finality_anchor_witness_dispatch_fence_pg_v2
FROM w2cpay_fa_fence_consumption_login;
-- Schema56 keeps the Fence consumption entries owner-only.

RESET ROLE;
