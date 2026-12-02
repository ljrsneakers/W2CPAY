-- Schema57 source unit: read-only runtime binding health entries.
--
-- Each direct LOGIN receives only its own entry during the atomic cutover.
-- These functions lock and validate the already-provisioned binding rows; they
-- do not expose binding values and do not mutate business state.

RESET ROLE;
SET LOCAL search_path = pg_catalog;
SET LOCAL check_function_bodies = on;

SET LOCAL ROLE w2cpay_fa_admission_owner;
CREATE FUNCTION
w2cpay_finality_anchor_witness_admission_pg_v2.runtime_health_v1(
  expected_principal text
) RETURNS boolean
LANGUAGE plpgsql
VOLATILE
STRICT
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
BEGIN
  PERFORM pg_catalog.set_config('synchronous_commit', 'on', true);
  PERFORM w2cpay_finality_anchor_witness_admission_pg_v2._assert_runtime_v2(
    expected_principal,
    'ADMISSION'
  );
  RETURN true;
END
$function$;
REVOKE ALL ON FUNCTION
  w2cpay_finality_anchor_witness_admission_pg_v2.runtime_health_v1(text)
FROM PUBLIC,
  w2cpay_fa_admission_login,
  w2cpay_fa_fence_consumption_login,
  w2cpay_fa_exact_paid_workflow_login;

SET LOCAL ROLE w2cpay_fa_fence_owner;
CREATE FUNCTION
w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.runtime_health_v1(
  expected_principal text
) RETURNS boolean
LANGUAGE plpgsql
VOLATILE
STRICT
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
BEGIN
  PERFORM pg_catalog.set_config('synchronous_commit', 'on', true);
  PERFORM pg_catalog.set_config('lock_timeout', '3s', true);
  PERFORM pg_catalog.set_config('statement_timeout', '4s', true);
  PERFORM pg_catalog.set_config(
    'idle_in_transaction_session_timeout',
    '61s',
    true
  );
  PERFORM
    w2cpay_finality_anchor_witness_dispatch_fence_pg_v2
      ._assert_fence_runtime_v2(
        expected_principal,
        'FENCE_CONSUMPTION'
      );
  RETURN true;
END
$function$;
REVOKE ALL ON FUNCTION
  w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.runtime_health_v1(text)
FROM PUBLIC,
  w2cpay_fa_admission_login,
  w2cpay_fa_fence_consumption_login,
  w2cpay_fa_exact_paid_workflow_login;

SET LOCAL ROLE w2cpay_fa_workflow_owner;
CREATE FUNCTION
w2cpay_finality_anchor_witness_workflow_authority_pg_v2.runtime_health_v1(
  expected_business_root_id text
) RETURNS boolean
LANGUAGE plpgsql
VOLATILE
STRICT
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
BEGIN
  RETURN
    w2cpay_finality_anchor_witness_workflow_authority_pg_v2
      ._assert_v28_exact_paid_runtime_v1(expected_business_root_id);
END
$function$;
REVOKE ALL ON FUNCTION
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2.runtime_health_v1(text)
FROM PUBLIC,
  w2cpay_fa_admission_login,
  w2cpay_fa_fence_consumption_login,
  w2cpay_fa_exact_paid_workflow_login;

RESET ROLE;
