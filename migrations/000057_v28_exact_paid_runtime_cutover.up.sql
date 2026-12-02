BEGIN;

RESET ROLE;
SET LOCAL search_path = pg_catalog;
SET LOCAL lock_timeout = '30s';
SET LOCAL statement_timeout = '5min';

-- Bindings and LOGIN attributes are provisioned after Schema56 by the
-- external activation owner. Schema57 refuses an unprovisioned or merged pool.
DO $schema57_preflight$
DECLARE admission_principal text;
DECLARE fence_principal text;
DECLARE runtime_role name;
DECLARE object_row record;
BEGIN
  IF EXISTS (
    SELECT 1
    FROM pg_catalog.pg_roles AS role_row
    WHERE role_row.rolname IN (
      'w2cpay_fa_admission_login',
      'w2cpay_fa_fence_consumption_login',
      'w2cpay_fa_exact_paid_workflow_login'
    ) AND (
      NOT role_row.rolcanlogin OR role_row.rolinherit OR role_row.rolsuper
      OR role_row.rolcreatedb OR role_row.rolcreaterole
      OR role_row.rolreplication OR role_row.rolbypassrls
    )
  ) OR (SELECT pg_catalog.count(*) FROM pg_catalog.pg_roles
        WHERE rolname IN (
          'w2cpay_fa_admission_login',
          'w2cpay_fa_fence_consumption_login',
          'w2cpay_fa_exact_paid_workflow_login'
        )) <> 3 OR EXISTS (
    SELECT 1
    FROM pg_catalog.pg_auth_members AS membership
    JOIN pg_catalog.pg_roles AS member_role ON member_role.oid=membership.member
    JOIN pg_catalog.pg_roles AS granted_role ON granted_role.oid=membership.roleid
    WHERE member_role.rolname IN (
      'w2cpay_fa_admission_login',
      'w2cpay_fa_fence_consumption_login',
      'w2cpay_fa_exact_paid_workflow_login'
    ) OR granted_role.rolname IN (
      'w2cpay_fa_admission_login',
      'w2cpay_fa_fence_consumption_login',
      'w2cpay_fa_exact_paid_workflow_login'
    )
  ) THEN
    RAISE EXCEPTION USING ERRCODE='55000',
      MESSAGE='Schema57 runtime role identity is not exactly provisioned';
  END IF;
  IF pg_catalog.has_database_privilege(
       'public',pg_catalog.current_database(),'CONNECT'
     ) OR EXISTS (
    SELECT 1
    FROM pg_catalog.unnest(ARRAY[
      'w2cpay_fa_admission_login',
      'w2cpay_fa_fence_consumption_login',
      'w2cpay_fa_exact_paid_workflow_login'
    ]) AS managed(role_name)
    WHERE pg_catalog.has_database_privilege(
      managed.role_name,pg_catalog.current_database(),'CONNECT,CREATE,TEMPORARY'
    )
  ) THEN
    RAISE EXCEPTION USING ERRCODE='55000',
      MESSAGE='Schema57 runtime database reachability was granted before cutover';
  END IF;

  SELECT principal_id::text INTO STRICT admission_principal
  FROM w2cpay_finality_anchor_witness_admission_pg_v2.runtime_bindings
  WHERE database_role='w2cpay_fa_admission_login'
    AND runtime_mode='ADMISSION' AND active;
  SELECT principal_id::text INTO STRICT fence_principal
  FROM w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.fence_runtime_bindings
  WHERE database_role='w2cpay_fa_fence_consumption_login'
    AND runtime_mode='FENCE_CONSUMPTION' AND active;
  IF admission_principal IS DISTINCT FROM fence_principal
     OR (SELECT pg_catalog.count(*)
         FROM w2cpay_finality_anchor_witness_admission_pg_v2.runtime_bindings) <> 1
     OR (SELECT pg_catalog.count(*)
         FROM w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.fence_runtime_bindings) <> 1
     OR (SELECT pg_catalog.count(*)
         FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2.runtime_bindings
         WHERE database_role='w2cpay_fa_exact_paid_workflow_login'
           AND runtime_mode='WORKFLOW_AUTHORITY' AND active) <> 1
     OR (SELECT pg_catalog.count(*)
         FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2.runtime_bindings) <> 1 THEN
    RAISE EXCEPTION USING ERRCODE='55000',
      MESSAGE='Schema57 runtime bindings are absent, merged, or inconsistent';
  END IF;

  FOREACH runtime_role IN ARRAY ARRAY[
    'w2cpay_fa_admission_login'::name,
    'w2cpay_fa_fence_consumption_login'::name,
    'w2cpay_fa_exact_paid_workflow_login'::name
  ] LOOP
    FOR object_row IN
      SELECT procedure_row.oid
      FROM pg_catalog.pg_proc AS procedure_row
      JOIN pg_catalog.pg_namespace AS namespace_row
        ON namespace_row.oid=procedure_row.pronamespace
      WHERE namespace_row.nspname LIKE 'w2cpay\_%' ESCAPE '\'
    LOOP
      IF pg_catalog.has_function_privilege(runtime_role,object_row.oid,'EXECUTE') THEN
        RAISE EXCEPTION USING ERRCODE='55000',
          MESSAGE='Schema57 refuses a pre-existing runtime EXECUTE';
      END IF;
    END LOOP;
  END LOOP;

  IF NOT pg_catalog.has_function_privilege(
       'w2cpay_matcher',
       'payments.process_finalized_tron_exact_matches_v1(integer)',
       'EXECUTE'
     ) OR NOT EXISTS (
    SELECT 1 FROM pg_catalog.pg_trigger
    WHERE tgrelid='payments.invoices'::regclass
      AND tgname='trg_invoice_create_fulfillment_hold'
      AND tgenabled='O' AND NOT tgisinternal
  ) THEN
    RAISE EXCEPTION USING ERRCODE='55000',
      MESSAGE='Schema57 legacy writer pre-state drifted';
  END IF;
EXCEPTION
  WHEN NO_DATA_FOUND OR TOO_MANY_ROWS THEN
    RAISE EXCEPTION USING ERRCODE='55000',
      MESSAGE='Schema57 runtime binding cardinality drifted';
END
$schema57_preflight$;

-- BEGIN SOURCE schema57_v28_exact_paid_owner_grants_v1.sql
-- Schema57 source unit: exact-paid Workflow owner business relation authority.
-- Runtime logins receive none of these privileges.

RESET ROLE;
SET LOCAL search_path = pg_catalog;

GRANT USAGE ON SCHEMA
  chain, payments, wallet, merchant, webhook, infra, fulfillment
TO w2cpay_fa_workflow_owner;
GRANT USAGE, CREATE ON SCHEMA
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2
TO w2cpay_state_owner;
GRANT USAGE ON SCHEMA
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2
TO w2cpay_table_owner;
GRANT USAGE ON SCHEMA fulfillment TO w2cpay_state_owner;
GRANT SELECT, INSERT ON fulfillment.holds TO w2cpay_state_owner;
GRANT UPDATE(updated_at) ON fulfillment.holds TO w2cpay_state_owner;

GRANT SELECT ON
  chain.chain_assets,
  chain.blockchain_transactions,
  chain.chain_finality_policies,
  chain.chain_finality_decisions,
  chain.chain_finality_decision_evidence,
  chain.chain_finality_attestations,
  chain.chain_provider_groups,
  chain.chain_providers,
  chain.chain_provider_endpoints,
  chain.chain_scan_cursors,
  chain.chain_discovery_cohorts,
  chain.chain_dual_discovery_batches,
  chain.chain_dual_discovery_block_observations,
  chain.chain_dual_discovery_event_observations,
  chain.chain_dual_discovery_event_decisions,
  chain.chain_discovery_transaction_provenance_v1,
  chain.chain_discovery_aggregations_v3,
  chain.chain_discovery_promotions_v1,
  chain.chain_discovery_observations_v3,
  chain.chain_provider_manifests,
  chain.chain_provider_manifest_revocations,
  chain.chain_production_activation_attestations_v1,
  chain.chain_activation_requests_v1,
  chain.chain_production_activation_revocations_v1,
  payments.invoices,
  payments.payment_intents,
  payments.invoice_amount_reservations,
  payments.store_amount_suffix_policies,
  payments.payment_allocations,
  payments.invoice_status_history,
  wallet.wallets,
  wallet.wallet_compliance_checks,
  wallet.store_wallets,
  merchant.stores,
  merchant.merchants,
  webhook.delivery_attempts,
  webhook.deliveries,
  webhook.events,
  infra.outbox_events,
  fulfillment.holds
TO w2cpay_fa_workflow_owner;

-- PostgreSQL requires narrow UPDATE authority to acquire FOR UPDATE locks.
GRANT UPDATE(match_status) ON chain.blockchain_transactions
TO w2cpay_fa_workflow_owner;
GRANT UPDATE(decision_version) ON chain.chain_finality_decisions
TO w2cpay_fa_workflow_owner;
GRANT UPDATE(updated_at) ON chain.chain_assets
TO w2cpay_fa_workflow_owner;
GRANT UPDATE(updated_at) ON chain.chain_finality_policies
TO w2cpay_fa_workflow_owner;
GRANT UPDATE(updated_at) ON chain.chain_provider_groups
TO w2cpay_fa_workflow_owner;
GRANT UPDATE(updated_at) ON chain.chain_providers
TO w2cpay_fa_workflow_owner;
GRANT UPDATE(updated_at) ON chain.chain_provider_endpoints
TO w2cpay_fa_workflow_owner;
GRANT INSERT ON
  chain.chain_discovery_cohorts,
  chain.chain_dual_discovery_batches,
  chain.chain_dual_discovery_block_observations,
  chain.chain_dual_discovery_event_observations,
  chain.chain_dual_discovery_event_decisions
TO w2cpay_fa_workflow_owner;
GRANT UPDATE(
  discovery_cohort_id,
  discovery_cohort_config_version,
  version,
  updated_at
) ON chain.chain_scan_cursors
TO w2cpay_fa_workflow_owner;
GRANT UPDATE(recorded_at) ON chain.chain_dual_discovery_batches
TO w2cpay_fa_workflow_owner;
GRANT UPDATE(created_at) ON chain.chain_dual_discovery_event_decisions
TO w2cpay_fa_workflow_owner;
GRANT UPDATE(created_at) ON chain.chain_discovery_transaction_provenance_v1
TO w2cpay_fa_workflow_owner;
GRANT UPDATE(created_at) ON chain.chain_discovery_aggregations_v3
TO w2cpay_fa_workflow_owner;
GRANT UPDATE(created_at) ON chain.chain_discovery_promotions_v1
TO w2cpay_fa_workflow_owner;
GRANT UPDATE(created_at) ON chain.chain_discovery_observations_v3
TO w2cpay_fa_workflow_owner;
GRANT UPDATE(created_at) ON chain.chain_provider_manifests
TO w2cpay_fa_workflow_owner;
GRANT UPDATE(created_at) ON chain.chain_production_activation_attestations_v1
TO w2cpay_fa_workflow_owner;
GRANT UPDATE(created_at) ON chain.chain_activation_requests_v1
TO w2cpay_fa_workflow_owner;
GRANT UPDATE(status) ON wallet.wallets
TO w2cpay_fa_workflow_owner;
GRANT UPDATE(created_at) ON wallet.wallet_compliance_checks
TO w2cpay_fa_workflow_owner;
GRANT UPDATE(created_at) ON wallet.store_wallets
TO w2cpay_fa_workflow_owner;
GRANT UPDATE(updated_at) ON merchant.stores
TO w2cpay_fa_workflow_owner;
GRANT UPDATE(updated_at) ON merchant.merchants
TO w2cpay_fa_workflow_owner;
GRANT UPDATE(updated_at) ON payments.payment_intents
TO w2cpay_fa_workflow_owner;
GRANT UPDATE(invoice_version) ON payments.invoices
TO w2cpay_fa_workflow_owner;
GRANT UPDATE(released_at) ON payments.invoice_amount_reservations
TO w2cpay_fa_workflow_owner;
GRANT UPDATE(updated_at) ON payments.store_amount_suffix_policies
TO w2cpay_fa_workflow_owner;
GRANT UPDATE(updated_at) ON payments.payment_allocations
TO w2cpay_fa_workflow_owner;
GRANT UPDATE(created_at) ON payments.invoice_status_history
TO w2cpay_fa_workflow_owner;
GRANT UPDATE(lease_generation) ON webhook.delivery_attempts
TO w2cpay_fa_workflow_owner;
GRANT UPDATE(updated_at) ON webhook.deliveries
TO w2cpay_fa_workflow_owner;
GRANT UPDATE(state) ON infra.outbox_events
TO w2cpay_fa_workflow_owner;
GRANT UPDATE(updated_at) ON fulfillment.holds
TO w2cpay_fa_workflow_owner;

GRANT EXECUTE ON FUNCTION payments.compute_finalized_exact_match_evidence_v1(
  uuid, uuid, uuid, uuid, uuid, uuid
) TO w2cpay_fa_workflow_owner;
GRANT EXECUTE ON FUNCTION chain.payment_fact_has_conflict_v1(
  uuid, uuid, uuid
) TO w2cpay_fa_workflow_owner;

-- END SOURCE schema57_v28_exact_paid_owner_grants_v1.sql

-- BEGIN SOURCE schema57_v28_exact_paid_codec_v1.sql
-- Schema57 source unit: V28 exact-paid canonical field codec.
-- This file is source-reviewed independently and is not a migration include.
-- The final 000057 migration must contain these reviewed definitions in its
-- one drained transaction; no runtime role receives these raw helpers.

SET LOCAL search_path = pg_catalog;
SET LOCAL check_function_bodies = on;
SET LOCAL ROLE w2cpay_fa_workflow_owner;

CREATE FUNCTION
w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_field_v1(
  value bytea
)
RETURNS bytea
LANGUAGE sql
IMMUTABLE
STRICT
PARALLEL SAFE
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
  SELECT pg_catalog.int4send(pg_catalog.octet_length(value)) || value
$function$;

CREATE FUNCTION
w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_null_v1()
RETURNS bytea
LANGUAGE sql
IMMUTABLE
PARALLEL SAFE
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
  SELECT pg_catalog.decode('ffffffff','hex')
$function$;

CREATE FUNCTION
w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1(
  value text
)
RETURNS bytea
LANGUAGE sql
IMMUTABLE
STRICT
PARALLEL SAFE
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
  SELECT w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_field_v1(
    pg_catalog.convert_to(value,'UTF8')
  )
$function$;

CREATE FUNCTION
w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_int16_v1(
  value smallint
)
RETURNS bytea
LANGUAGE sql
IMMUTABLE
STRICT
PARALLEL SAFE
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
  SELECT w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_field_v1(
    pg_catalog.int2send(value)
  )
$function$;

CREATE FUNCTION
w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_int32_v1(
  value integer
)
RETURNS bytea
LANGUAGE sql
IMMUTABLE
STRICT
PARALLEL SAFE
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
  SELECT w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_field_v1(
    pg_catalog.int4send(value)
  )
$function$;

CREATE FUNCTION
w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_int64_v1(
  value bigint
)
RETURNS bytea
LANGUAGE sql
IMMUTABLE
STRICT
PARALLEL SAFE
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
  SELECT w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_field_v1(
    pg_catalog.int8send(value)
  )
$function$;

CREATE FUNCTION
w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_uuid_v1(
  value uuid
)
RETURNS bytea
LANGUAGE sql
IMMUTABLE
STRICT
PARALLEL SAFE
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
  SELECT w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_field_v1(
    pg_catalog.uuid_send(value)
  )
$function$;

CREATE FUNCTION
w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_bool_v1(
  value boolean
)
RETURNS bytea
LANGUAGE sql
IMMUTABLE
STRICT
PARALLEL SAFE
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
  SELECT w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_field_v1(
    CASE
      WHEN value THEN pg_catalog.decode('01','hex')
      ELSE pg_catalog.decode('00','hex')
    END
  )
$function$;

CREATE FUNCTION
w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_timestamp_v1(
  value timestamp with time zone
)
RETURNS bytea
LANGUAGE sql
IMMUTABLE
STRICT
PARALLEL SAFE
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
  SELECT w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_int64_v1(
    (EXTRACT(EPOCH FROM value) * 1000000)::bigint
  )
$function$;

CREATE FUNCTION
w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_valid_uuid_v1(
  value uuid
)
RETURNS boolean
LANGUAGE sql
IMMUTABLE
STRICT
PARALLEL SAFE
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
  SELECT value <> '00000000-0000-0000-0000-000000000000'::uuid
    AND (pg_catalog.get_byte(pg_catalog.uuid_send(value), 6) >> 4) BETWEEN 1 AND 8
    AND (pg_catalog.get_byte(pg_catalog.uuid_send(value), 8) & 192) = 128
$function$;

CREATE FUNCTION
w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_digest_v1(
  value bytea
)
RETURNS bytea
LANGUAGE sql
IMMUTABLE
STRICT
PARALLEL SAFE
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $function$
  SELECT public.digest(value,'sha256')
$function$;

CREATE FUNCTION
w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_tron_address_text_v1(
  p_canonical bytea
)
RETURNS text
LANGUAGE plpgsql
IMMUTABLE
STRICT
PARALLEL SAFE
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
DECLARE
  alphabet constant text := '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
  checked bytea;
  double_sha bytea;
  accumulator numeric := 0;
  remainder integer;
  encoded text := '';
  byte_index integer;
BEGIN
  IF pg_catalog.octet_length(p_canonical) <> 21
    OR pg_catalog.get_byte(p_canonical, 0) <> 65
  THEN
    RETURN NULL;
  END IF;

  double_sha := w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_digest_v1(
    w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_digest_v1(p_canonical)
  );
  checked := p_canonical || pg_catalog.substr(double_sha, 1, 4);

  FOR byte_index IN 0..24 LOOP
    accumulator := accumulator * 256 + pg_catalog.get_byte(checked, byte_index);
  END LOOP;
  WHILE accumulator > 0 LOOP
    remainder := pg_catalog.mod(accumulator, 58)::integer;
    encoded := pg_catalog.substr(alphabet, remainder + 1, 1) || encoded;
    accumulator := pg_catalog.div(accumulator, 58);
  END LOOP;
  FOR byte_index IN 0..24 LOOP
    EXIT WHEN pg_catalog.get_byte(checked, byte_index) <> 0;
    encoded := '1' || encoded;
  END LOOP;

  RETURN encoded;
END
$function$;

CREATE FUNCTION
w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_valid_tron_address_v1(
  p_address text,
  p_canonical bytea
)
RETURNS boolean
LANGUAGE sql
IMMUTABLE
STRICT
PARALLEL SAFE
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
  SELECT pg_catalog.char_length(p_address) = 34
    AND p_address = w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_tron_address_text_v1(
      p_canonical
    )
$function$;

REVOKE ALL ON FUNCTION
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_field_v1(bytea),
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_null_v1(),
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1(text),
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_int16_v1(smallint),
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_int32_v1(integer),
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_int64_v1(bigint),
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_uuid_v1(uuid),
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_bool_v1(boolean),
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_timestamp_v1(timestamp with time zone),
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_valid_uuid_v1(uuid),
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_digest_v1(bytea),
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_tron_address_text_v1(bytea),
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_valid_tron_address_v1(text, bytea)
FROM PUBLIC,
  w2cpay_fa_admission_login,
  w2cpay_fa_fence_consumption_login,
  w2cpay_fa_exact_paid_workflow_login;

-- END SOURCE schema57_v28_exact_paid_codec_v1.sql

-- BEGIN SOURCE schema57_v28_exact_paid_authority_locator_v1.sql
-- Schema57 source unit: protected effect envelope and Invoice locator parser.
-- The caller still supplies only an effect ID.  This owner-only unit reloads
-- and locks the authoritative carrier through the Schema56 Workflow entry,
-- then parses the exact Go length-prefixed wire format.

SET LOCAL search_path = pg_catalog;
SET LOCAL check_function_bodies = on;
SET LOCAL ROLE w2cpay_fa_workflow_owner;

CREATE FUNCTION
w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_read_field_v1(
  raw bytea,
  field_offset integer
)
RETURNS TABLE(
  field_value bytea,
  next_offset integer
)
LANGUAGE plpgsql
IMMUTABLE
STRICT
PARALLEL SAFE
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
DECLARE
  field_length bigint;
  raw_length integer := pg_catalog.octet_length(raw);
BEGIN
  IF field_offset < 0 OR field_offset > raw_length - 4 THEN
    RAISE EXCEPTION 'invalid V28 exact-paid binary field'
      USING ERRCODE = '22023';
  END IF;
  field_length :=
      pg_catalog.get_byte(raw, field_offset)::bigint * 16777216
    + pg_catalog.get_byte(raw, field_offset + 1)::bigint * 65536
    + pg_catalog.get_byte(raw, field_offset + 2)::bigint * 256
    + pg_catalog.get_byte(raw, field_offset + 3)::bigint;
  IF field_length > 262144
    OR field_length > raw_length - field_offset - 4
  THEN
    RAISE EXCEPTION 'invalid V28 exact-paid binary field'
      USING ERRCODE = '22023';
  END IF;
  RETURN QUERY SELECT
    pg_catalog.substring(raw, field_offset + 5, field_length::integer),
    field_offset + 4 + field_length::integer;
END
$function$;

CREATE FUNCTION
w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_authority_locator_v1(
  requested_effect_id text
)
RETURNS TABLE(
  business_root_id text,
  effect_id text,
  intent_id text,
  durable_intent_sha256 text,
  mutation_request_sha256 text,
  protected_effect_payload_sha256 text,
  protected_locator_sha256 text,
  protected_envelope_sha256 text,
  invoice_id uuid,
  expected_invoice_version bigint
)
LANGUAGE plpgsql
VOLATILE
STRICT
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
DECLARE
  authority record;
  envelope_domain bytea;
  effect_raw bytea;
  locator_raw bytea;
  locator_domain bytea;
  locator_intent_raw bytea;
  locator_invoice_raw bytea;
  locator_version_raw bytea;
  effect_document jsonb;
  effect_canonical text;
  parsed_invoice_id uuid;
  parsed_version bigint;
  cursor_offset integer := 0;
  next_cursor integer;
  invoice_hex text;
BEGIN
  SELECT * INTO STRICT authority
  FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2._lock_v28_exact_paid_authority_v1(
    requested_effect_id
  );

  SELECT field_value, next_offset INTO STRICT envelope_domain, next_cursor
  FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_read_field_v1(
    authority.protected_envelope_raw,
    cursor_offset
  );
  cursor_offset := next_cursor;
  SELECT field_value, next_offset INTO STRICT effect_raw, next_cursor
  FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_read_field_v1(
    authority.protected_envelope_raw,
    cursor_offset
  );
  cursor_offset := next_cursor;
  SELECT field_value, next_offset INTO STRICT locator_raw, next_cursor
  FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_read_field_v1(
    authority.protected_envelope_raw,
    cursor_offset
  );
  IF next_cursor <> pg_catalog.octet_length(authority.protected_envelope_raw)
    OR envelope_domain IS DISTINCT FROM (
      pg_catalog.convert_to(
        'W2CPAY_V28_EXACT_PAID_PROTECTED_EFFECT_ENVELOPE_V1',
        'UTF8'
      ) || pg_catalog.decode('00', 'hex')
    )
  THEN
    RAISE EXCEPTION 'invalid V28 exact-paid protected envelope'
      USING ERRCODE = 'P2301';
  END IF;

  BEGIN
    effect_document := pg_catalog.convert_from(effect_raw, 'UTF8')::jsonb;
  EXCEPTION
    WHEN OTHERS THEN
      RAISE EXCEPTION 'invalid V28 exact-paid protected effect payload'
        USING ERRCODE = 'P2301';
  END;
  effect_canonical :=
    '{"schema":' || pg_catalog.to_json(effect_document ->> 'schema')::text
    || ',"business_root_id":' || pg_catalog.to_json(effect_document ->> 'business_root_id')::text
    || ',"effect_id":' || pg_catalog.to_json(effect_document ->> 'effect_id')::text
    || ',"intent_id":' || pg_catalog.to_json(effect_document ->> 'intent_id')::text
    || ',"durable_intent_sha256":' || pg_catalog.to_json(effect_document ->> 'durable_intent_sha256')::text
    || ',"mutation_request_sha256":' || pg_catalog.to_json(effect_document ->> 'mutation_request_sha256')::text
    || ',"operation_id":' || pg_catalog.to_json(effect_document ->> 'operation_id')::text
    || ',"operation_kind":' || pg_catalog.to_json(effect_document ->> 'operation_kind')::text
    || ',"target_aggregate_id":' || pg_catalog.to_json(effect_document ->> 'target_aggregate_id')::text
    || ',"expected_aggregate_version":' || (effect_document ->> 'expected_aggregate_version')
    || ',"expected_aggregate_state_sha256":' || pg_catalog.to_json(effect_document ->> 'expected_aggregate_state_sha256')::text
    || ',"next_aggregate_version":' || (effect_document ->> 'next_aggregate_version')
    || ',"next_aggregate_state_sha256":' || pg_catalog.to_json(effect_document ->> 'next_aggregate_state_sha256')::text
    || '}';
  IF pg_catalog.convert_to(effect_canonical, 'UTF8') IS DISTINCT FROM effect_raw
    OR effect_document ->> 'schema' IS DISTINCT FROM
      'w2cpay.finality-anchor-witness-workflow-effect.v2'
    OR effect_document ->> 'business_root_id' !~ '^[a-z0-9][a-z0-9._:-]{2,127}$'
    OR effect_document ->> 'effect_id' IS DISTINCT FROM authority.effect_id
    OR effect_document ->> 'intent_id' IS DISTINCT FROM authority.intent_id
    OR effect_document ->> 'durable_intent_sha256' IS DISTINCT FROM
      authority.durable_intent_sha256
    OR effect_document ->> 'mutation_request_sha256' IS DISTINCT FROM
      authority.mutation_request_sha256
    OR effect_document ->> 'operation_id' IS DISTINCT FROM
      authority.effect_payload_operation_id
    OR effect_document ->> 'operation_kind' IS DISTINCT FROM 'advance-finality-journal'
    OR effect_document ->> 'target_aggregate_id' IS DISTINCT FROM
      authority.effect_payload_target_aggregate_id
    OR (effect_document ->> 'expected_aggregate_version')::bigint IS DISTINCT FROM
      authority.effect_payload_expected_aggregate_version
    OR effect_document ->> 'expected_aggregate_state_sha256' IS DISTINCT FROM
      authority.effect_payload_expected_aggregate_state_sha256
    OR (effect_document ->> 'next_aggregate_version')::bigint IS DISTINCT FROM
      authority.effect_payload_next_aggregate_version
    OR effect_document ->> 'next_aggregate_state_sha256' IS DISTINCT FROM
      authority.effect_payload_next_aggregate_state_sha256
  THEN
    RAISE EXCEPTION 'invalid V28 exact-paid protected effect payload'
      USING ERRCODE = 'P2301';
  END IF;

  cursor_offset := 0;
  SELECT field_value, next_offset INTO STRICT locator_domain, next_cursor
  FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_read_field_v1(
    locator_raw,
    cursor_offset
  );
  cursor_offset := next_cursor;
  SELECT field_value, next_offset INTO STRICT locator_intent_raw, next_cursor
  FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_read_field_v1(
    locator_raw,
    cursor_offset
  );
  cursor_offset := next_cursor;
  SELECT field_value, next_offset INTO STRICT locator_invoice_raw, next_cursor
  FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_read_field_v1(
    locator_raw,
    cursor_offset
  );
  cursor_offset := next_cursor;
  SELECT field_value, next_offset INTO STRICT locator_version_raw, next_cursor
  FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_read_field_v1(
    locator_raw,
    cursor_offset
  );
  IF next_cursor <> pg_catalog.octet_length(locator_raw)
    OR locator_domain IS DISTINCT FROM (
      pg_catalog.convert_to(
        'W2CPAY_V28_EXACT_PAID_PROTECTED_INVOICE_LOCATOR_V1',
        'UTF8'
      ) || pg_catalog.decode('00', 'hex')
    )
    OR pg_catalog.convert_from(locator_intent_raw, 'UTF8') IS DISTINCT FROM authority.intent_id
    OR pg_catalog.octet_length(locator_invoice_raw) <> 16
    OR pg_catalog.octet_length(locator_version_raw) <> 8
  THEN
    RAISE EXCEPTION 'invalid V28 exact-paid protected Invoice locator'
      USING ERRCODE = 'P2301';
  END IF;
  invoice_hex := pg_catalog.encode(locator_invoice_raw, 'hex');
  parsed_invoice_id := (
    pg_catalog.substring(invoice_hex, 1, 8)
    || '-' || pg_catalog.substring(invoice_hex, 9, 4)
    || '-' || pg_catalog.substring(invoice_hex, 13, 4)
    || '-' || pg_catalog.substring(invoice_hex, 17, 4)
    || '-' || pg_catalog.substring(invoice_hex, 21, 12)
  )::uuid;
  parsed_version := (
    'x' || pg_catalog.encode(locator_version_raw, 'hex')
  )::bit(64)::bigint;
  IF parsed_version < 1 OR parsed_version > 9223372036854775804 THEN
    RAISE EXCEPTION 'invalid V28 exact-paid protected Invoice locator'
      USING ERRCODE = 'P2301';
  END IF;

  RETURN QUERY SELECT
    effect_document ->> 'business_root_id',
    authority.effect_id,
    authority.intent_id,
    authority.durable_intent_sha256,
    authority.mutation_request_sha256,
    pg_catalog.encode(public.digest(effect_raw, 'sha256'), 'hex'),
    pg_catalog.encode(public.digest(locator_raw, 'sha256'), 'hex'),
    authority.protected_envelope_sha256,
    parsed_invoice_id,
    parsed_version;
EXCEPTION
  WHEN invalid_text_representation OR numeric_value_out_of_range
    OR character_not_in_repertoire OR no_data_found OR too_many_rows THEN
    RAISE EXCEPTION 'invalid V28 exact-paid protected Invoice locator'
      USING ERRCODE = 'P2301';
END
$function$;

REVOKE ALL ON FUNCTION
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_read_field_v1(
    bytea, integer
  ),
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_authority_locator_v1(
    text
  )
FROM PUBLIC,
  w2cpay_fa_admission_login,
  w2cpay_fa_fence_consumption_login,
  w2cpay_fa_exact_paid_workflow_login;

-- END SOURCE schema57_v28_exact_paid_authority_locator_v1.sql

-- BEGIN SOURCE schema57_v28_exact_paid_money_head_v1.sql
-- Schema57 source unit: V28 exact-paid owner-derived money locator and the
-- first four members of the frozen Schema54 money lock order.  The public
-- facade never accepts these keys: it obtains the Invoice ID/version from the
-- protected carrier and this unit derives every remaining key from Schema54.
--
-- The final drained 000057 transaction must grant the workflow owner only the
-- exact Schema54 read/lock privileges used here.  This source unit itself
-- creates no runtime grant and performs no business mutation.

SET LOCAL search_path = pg_catalog;
SET LOCAL check_function_bodies = on;
SET LOCAL ROLE w2cpay_fa_workflow_owner;

CREATE FUNCTION
w2cpay_finality_anchor_witness_workflow_authority_pg_v2._pre_read_v28_exact_paid_money_locator_v1(
  p_invoice_id uuid,
  p_expected_invoice_version bigint
)
RETURNS TABLE(
  chain_asset_id uuid,
  blockchain_transaction_id uuid,
  finality_decision_id uuid,
  wallet_id uuid,
  wallet_compliance_check_id uuid,
  store_id uuid,
  merchant_id uuid,
  payment_intent_id uuid,
  reservation_id uuid,
  to_address_canonical_hex text,
  amount_atomic text
)
LANGUAGE plpgsql
VOLATILE
STRICT
SECURITY DEFINER
SET search_path = pg_catalog
SET TimeZone = 'UTC'
SET row_security = on
AS $function$
DECLARE
  invoice_row record;
  wallet_row record;
  transaction_ids uuid[];
  reservation_ids uuid[];
  compliance_ids uuid[];
BEGIN
  IF pg_catalog.current_setting('transaction_isolation') <> 'serializable'
    OR p_expected_invoice_version < 0
  THEN
    RAISE EXCEPTION 'invalid V28 exact-paid money locator transaction'
      USING ERRCODE = '25001';
  END IF;

  SELECT
    invoice_state.chain_asset_id,
    invoice_state.wallet_id,
    invoice_state.store_id,
    invoice_state.merchant_id,
    invoice_state.payment_intent_id,
    invoice_state.payment_address_canonical,
    invoice_state.expected_amount_atomic,
    invoice_state.created_at,
    invoice_state.expires_at
  INTO STRICT invoice_row
  FROM payments.invoices AS invoice_state
  WHERE invoice_state.id = p_invoice_id
    AND invoice_state.invoice_version = p_expected_invoice_version;

  IF NOT EXISTS (
    SELECT 1
    FROM payments.payment_intents AS intent_state
    WHERE intent_state.id = invoice_row.payment_intent_id
      AND intent_state.current_invoice_id = p_invoice_id
      AND intent_state.store_id = invoice_row.store_id
      AND intent_state.merchant_id = invoice_row.merchant_id
  ) THEN
    RAISE EXCEPTION 'invalid V28 exact-paid Invoice predecessor'
      USING ERRCODE = 'P2300';
  END IF;

  SELECT
    wallet_state.id
  INTO STRICT wallet_row
  FROM wallet.wallets AS wallet_state
  WHERE wallet_state.id = invoice_row.wallet_id
    AND wallet_state.chain_asset_id = invoice_row.chain_asset_id
    AND wallet_state.merchant_id = invoice_row.merchant_id
    AND wallet_state.address_canonical = invoice_row.payment_address_canonical;

  SELECT pg_catalog.array_agg(candidate.id ORDER BY candidate.id)
  INTO transaction_ids
  FROM (
    SELECT transaction_state.id
    FROM chain.blockchain_transactions AS transaction_state
    JOIN chain.chain_finality_decisions AS decision_state
      ON decision_state.id = transaction_state.finality_decision_id
     AND decision_state.blockchain_transaction_id = transaction_state.id
     AND decision_state.status = 'SATISFIED'
    WHERE transaction_state.chain_asset_id = invoice_row.chain_asset_id
      AND transaction_state.to_address_canonical = invoice_row.payment_address_canonical
      AND transaction_state.amount_atomic = invoice_row.expected_amount_atomic
      AND transaction_state.block_timestamp >= invoice_row.created_at
      AND transaction_state.block_timestamp <= invoice_row.expires_at
      AND transaction_state.network = 'TRON'
      AND transaction_state.transaction_status = 'SUCCESS'
      AND transaction_state.confirmation_status = 'CONFIRMED'
      AND transaction_state.finality_status = 'SATISFIED'
      AND transaction_state.match_status = 'UNMATCHED'
    ORDER BY transaction_state.id
    LIMIT 2
  ) AS candidate;

  SELECT pg_catalog.array_agg(candidate.id ORDER BY candidate.id)
  INTO reservation_ids
  FROM (
    SELECT reservation_state.id
    FROM payments.invoice_amount_reservations AS reservation_state
    WHERE reservation_state.invoice_id = p_invoice_id
      AND reservation_state.wallet_id = invoice_row.wallet_id
      AND reservation_state.store_id = invoice_row.store_id
      AND reservation_state.chain_asset_id = invoice_row.chain_asset_id
      AND reservation_state.expected_amount_atomic = invoice_row.expected_amount_atomic
      AND reservation_state.released_at IS NULL
    ORDER BY reservation_state.id
    LIMIT 2
  ) AS candidate;

  SELECT pg_catalog.array_agg(candidate.id ORDER BY candidate.id)
  INTO compliance_ids
  FROM (
    SELECT compliance_state.id
    FROM wallet.wallet_compliance_checks AS compliance_state
    WHERE compliance_state.wallet_id = invoice_row.wallet_id
      AND compliance_state.check_type = 'TETHER_BLACKLIST'
      AND compliance_state.result = 'CLEAR'
    ORDER BY compliance_state.checked_at DESC, compliance_state.id DESC
    LIMIT 1
  ) AS candidate;

  IF COALESCE(pg_catalog.cardinality(transaction_ids), 0) <> 1
    OR COALESCE(pg_catalog.cardinality(reservation_ids), 0) <> 1
    OR COALESCE(pg_catalog.cardinality(compliance_ids), 0) <> 1
  THEN
    RAISE EXCEPTION 'ambiguous V28 exact-paid money locator'
      USING ERRCODE = 'P2300',
        DETAIL = pg_catalog.format(
          'transactions=%s reservations=%s compliance=%s',
          COALESCE(pg_catalog.cardinality(transaction_ids), 0),
          COALESCE(pg_catalog.cardinality(reservation_ids), 0),
          COALESCE(pg_catalog.cardinality(compliance_ids), 0)
        );
  END IF;

  RETURN QUERY
  SELECT
    invoice_row.chain_asset_id,
    transaction_ids[1],
    transaction_state.finality_decision_id,
    invoice_row.wallet_id,
    compliance_ids[1],
    invoice_row.store_id,
    invoice_row.merchant_id,
    invoice_row.payment_intent_id,
    reservation_ids[1],
    pg_catalog.encode(transaction_state.to_address_canonical, 'hex'),
    transaction_state.amount_atomic::text
  FROM chain.blockchain_transactions AS transaction_state
  WHERE transaction_state.id = transaction_ids[1];
END
$function$;

CREATE FUNCTION
w2cpay_finality_anchor_witness_workflow_authority_pg_v2._lock_v28_exact_paid_money_head_v1(
  p_invoice_id uuid,
  p_expected_invoice_version bigint
)
RETURNS TABLE(
  chain_asset_id uuid,
  blockchain_transaction_id uuid,
  finality_decision_id uuid,
  wallet_id uuid,
  wallet_compliance_check_id uuid,
  store_id uuid,
  merchant_id uuid,
  payment_intent_id uuid,
  reservation_id uuid,
  decision_version bigint,
  agreed_event_fingerprint_sha256 bytea
)
LANGUAGE plpgsql
VOLATILE
STRICT
SECURITY DEFINER
SET search_path = pg_catalog
SET TimeZone = 'UTC'
SET row_security = on
AS $function$
DECLARE
  locator record;
  asset_row record;
  transaction_row record;
  policy_row record;
  decision_row record;
BEGIN
  SELECT * INTO STRICT locator
  FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    ._pre_read_v28_exact_paid_money_locator_v1(
      p_invoice_id,
      p_expected_invoice_version
    );

  -- Preserve M28's exact-tuple and conflict serialization before acquiring
  -- the code-owned Schema54 row locks. Both locks are transaction scoped.
  PERFORM pg_catalog.pg_advisory_xact_lock(
    pg_catalog.hashtextextended(
      'w2cpay-v28-exact:' || locator.chain_asset_id::text || ':' ||
      locator.to_address_canonical_hex || ':' || locator.amount_atomic,
      0
    )
  );
  PERFORM pg_catalog.pg_advisory_xact_lock_shared(
    pg_catalog.hashtextextended(
      'w2cpay-v28-discovery-conflict:' || locator.chain_asset_id::text,
      0
    )
  );

  SELECT
    asset_state.id,
    asset_state.network,
    asset_state.chain_id,
    asset_state.asset_code,
    asset_state.token_standard,
    asset_state.contract_address,
    asset_state.contract_address_canonical,
    asset_state.decimals,
    asset_state.finality_policy,
    asset_state.status
  INTO STRICT asset_row
  FROM chain.chain_assets AS asset_state
  WHERE asset_state.id = locator.chain_asset_id
  ORDER BY asset_state.id
  FOR SHARE OF asset_state;

  SELECT
    transaction_state.id,
    transaction_state.chain_asset_id,
    transaction_state.network,
    transaction_state.token_contract,
    transaction_state.to_address_canonical,
    transaction_state.amount_atomic,
    transaction_state.transaction_status,
    transaction_state.confirmation_status,
    transaction_state.finality_status,
    transaction_state.match_status,
    transaction_state.finality_decision_id,
    transaction_state.discovery_event_fingerprint_sha256
  INTO STRICT transaction_row
  FROM chain.blockchain_transactions AS transaction_state
  WHERE transaction_state.id = locator.blockchain_transaction_id
  ORDER BY transaction_state.id
  FOR UPDATE OF transaction_state;

  SELECT
    policy_state.chain_asset_id,
    policy_state.policy_version,
    policy_state.required_independent_groups,
    policy_state.status
  INTO STRICT policy_row
  FROM chain.chain_finality_policies AS policy_state
  WHERE policy_state.chain_asset_id = locator.chain_asset_id
  ORDER BY policy_state.chain_asset_id
  FOR SHARE OF policy_state;

  SELECT
    decision_state.id,
    decision_state.blockchain_transaction_id,
    decision_state.policy_version,
    decision_state.required_independent_groups,
    decision_state.agreed_event_fingerprint_sha256,
    decision_state.status,
    decision_state.decision_version,
    decision_state.revoked_at
  INTO STRICT decision_row
  FROM chain.chain_finality_decisions AS decision_state
  WHERE decision_state.id = locator.finality_decision_id
  ORDER BY decision_state.id
  FOR UPDATE OF decision_state;

  IF asset_row.network <> 'TRON'
    OR asset_row.chain_id <> 'mainnet'
    OR asset_row.asset_code <> 'USDT'
    OR asset_row.token_standard <> 'TRC20'
    OR asset_row.contract_address <> 'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t'
    OR asset_row.contract_address_canonical <>
      pg_catalog.decode('41a614f803b6fd780986a42c78ec9c7f77e6ded13c', 'hex')
    OR asset_row.decimals <> 6
    OR asset_row.finality_policy <> 'SOLIDIFIED'
    OR asset_row.status <> 'ACTIVE'
    OR transaction_row.chain_asset_id <> asset_row.id
    OR transaction_row.network <> asset_row.network
    OR transaction_row.token_contract <> asset_row.contract_address
    OR pg_catalog.encode(transaction_row.to_address_canonical, 'hex') <>
      locator.to_address_canonical_hex
    OR transaction_row.amount_atomic::text <> locator.amount_atomic
    OR transaction_row.transaction_status <> 'SUCCESS'
    OR transaction_row.confirmation_status <> 'CONFIRMED'
    OR transaction_row.finality_status <> 'SATISFIED'
    OR transaction_row.match_status <> 'UNMATCHED'
    OR transaction_row.finality_decision_id <> decision_row.id
    OR decision_row.blockchain_transaction_id <> transaction_row.id
    OR decision_row.id <> locator.finality_decision_id
    OR decision_row.status <> 'SATISFIED'
    OR decision_row.revoked_at IS NOT NULL
    OR decision_row.agreed_event_fingerprint_sha256 <>
      transaction_row.discovery_event_fingerprint_sha256
    OR policy_row.chain_asset_id <> asset_row.id
    OR policy_row.status <> 'ACTIVE'
    OR policy_row.policy_version <> decision_row.policy_version
    OR policy_row.required_independent_groups <>
      decision_row.required_independent_groups
  THEN
    RAISE EXCEPTION 'invalid V28 exact-paid locked money head'
      USING ERRCODE = 'P2300';
  END IF;

  RETURN QUERY SELECT
    locator.chain_asset_id,
    locator.blockchain_transaction_id,
    locator.finality_decision_id,
    locator.wallet_id,
    locator.wallet_compliance_check_id,
    locator.store_id,
    locator.merchant_id,
    locator.payment_intent_id,
    locator.reservation_id,
    decision_row.decision_version,
    decision_row.agreed_event_fingerprint_sha256;
END
$function$;

REVOKE ALL ON FUNCTION
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2._pre_read_v28_exact_paid_money_locator_v1(uuid,bigint),
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2._lock_v28_exact_paid_money_head_v1(uuid,bigint)
FROM PUBLIC;

-- Deliberately no runtime grant. The sole facade will call this owner-only
-- unit after it has parsed the protected Invoice locator.

-- END SOURCE schema57_v28_exact_paid_money_head_v1.sql

-- BEGIN SOURCE schema57_v28_exact_paid_provider_topology_v1.sql
-- Schema57 source unit: V28 exact-paid provider topology and retained legacy
-- discovery authority. This unit continues the money-head lock order and
-- returns only owner-derived identities needed by the next graph family.

SET LOCAL search_path = pg_catalog;
SET LOCAL check_function_bodies = on;
SET LOCAL ROLE w2cpay_fa_workflow_owner;

CREATE FUNCTION
w2cpay_finality_anchor_witness_workflow_authority_pg_v2._lock_v28_exact_paid_provider_topology_v1(
  p_invoice_id uuid,
  p_expected_invoice_version bigint
)
RETURNS TABLE(
  chain_asset_id uuid,
  blockchain_transaction_id uuid,
  finality_decision_id uuid,
  wallet_id uuid,
  wallet_compliance_check_id uuid,
  store_id uuid,
  merchant_id uuid,
  payment_intent_id uuid,
  reservation_id uuid,
  provider_group_ids uuid[],
  provider_ids uuid[],
  endpoint_ids uuid[],
  discovery_contract_version smallint,
  discovery_batch_id uuid,
  discovery_cohort_id uuid,
  discovery_cohort_config_version integer,
  batch_fingerprint_sha256 bytea
)
LANGUAGE plpgsql
VOLATILE
STRICT
SECURITY DEFINER
SET search_path = pg_catalog
SET TimeZone = 'UTC'
SET row_security = on
AS $function$
DECLARE
  head record;
  transaction_row record;
  group_ids uuid[];
  current_provider_ids uuid[];
  current_endpoint_ids uuid[];
  group_count integer;
  provider_count integer;
  endpoint_count integer;
  discovery_row record;
  legacy_transaction_rows integer;
  legacy_shared_rows integer;
  legacy_fingerprint_rows integer;
  legacy_committed_rows integer;
BEGIN
  SELECT * INTO STRICT head
  FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    ._lock_v28_exact_paid_money_head_v1(
      p_invoice_id,
      p_expected_invoice_version
    );

  SELECT
    transaction_state.txid,
    transaction_state.event_index,
    transaction_state.discovery_contract_version,
    transaction_state.discovery_event_fingerprint_sha256
  INTO STRICT transaction_row
  FROM chain.blockchain_transactions AS transaction_state
  WHERE transaction_state.id = head.blockchain_transaction_id;

  -- Family 5: current provider groups identified by immutable decision
  -- evidence. Canonical row order is part of the lock contract.
  PERFORM provider_group.id
  FROM chain.chain_provider_groups AS provider_group
  WHERE provider_group.id IN (
    SELECT evidence.provider_group_id
    FROM chain.chain_finality_decision_evidence AS evidence
    WHERE evidence.decision_id = head.finality_decision_id
  )
  ORDER BY provider_group.id
  FOR SHARE OF provider_group;

  SELECT
    pg_catalog.array_agg(provider_group.id ORDER BY provider_group.id),
    count(*)
  INTO group_ids, group_count
  FROM chain.chain_provider_groups AS provider_group
  WHERE provider_group.id IN (
    SELECT evidence.provider_group_id
    FROM chain.chain_finality_decision_evidence AS evidence
    WHERE evidence.decision_id = head.finality_decision_id
  )
    AND provider_group.status = 'ACTIVE'
    AND provider_group.network = 'TRON'
    AND provider_group.chain_id = 'mainnet'
    AND EXISTS (
      SELECT 1
      FROM chain.chain_finality_decision_evidence AS evidence
      JOIN chain.chain_finality_attestations AS attestation
        ON attestation.id = evidence.attestation_id
       AND attestation.blockchain_transaction_id = head.blockchain_transaction_id
       AND attestation.provider_group_id = provider_group.id
       AND attestation.provider_group_config_version = provider_group.config_version
       AND attestation.observation_result = 'PRESENT'
       AND attestation.receipt_success
      WHERE evidence.decision_id = head.finality_decision_id
        AND evidence.provider_group_id = provider_group.id
        AND evidence.event_fingerprint_sha256 =
          transaction_row.discovery_event_fingerprint_sha256
    );

  -- Family 6: current providers, derived only from the same evidence set.
  PERFORM provider.id
  FROM chain.chain_providers AS provider
  WHERE provider.id IN (
    SELECT attestation.provider_id
    FROM chain.chain_finality_decision_evidence AS evidence
    JOIN chain.chain_finality_attestations AS attestation
      ON attestation.id = evidence.attestation_id
    WHERE evidence.decision_id = head.finality_decision_id
  )
  ORDER BY provider.id
  FOR SHARE OF provider;

  SELECT
    pg_catalog.array_agg(provider.id ORDER BY provider.id),
    count(*)
  INTO current_provider_ids, provider_count
  FROM chain.chain_providers AS provider
  WHERE provider.id IN (
    SELECT attestation.provider_id
    FROM chain.chain_finality_decision_evidence AS evidence
    JOIN chain.chain_finality_attestations AS attestation
      ON attestation.id = evidence.attestation_id
     AND attestation.provider_config_version = provider.config_version
     AND attestation.provider_group_id = provider.provider_group_id
    WHERE evidence.decision_id = head.finality_decision_id
      AND provider.provider_group_id = ANY(group_ids)
  )
    AND provider.status = 'ACTIVE';

  -- Family 7: current endpoints, again in canonical UUID order.
  PERFORM endpoint.id
  FROM chain.chain_provider_endpoints AS endpoint
  WHERE endpoint.id IN (
    SELECT attestation.endpoint_id
    FROM chain.chain_finality_decision_evidence AS evidence
    JOIN chain.chain_finality_attestations AS attestation
      ON attestation.id = evidence.attestation_id
    WHERE evidence.decision_id = head.finality_decision_id
  )
  ORDER BY endpoint.id
  FOR SHARE OF endpoint;

  SELECT
    pg_catalog.array_agg(endpoint.id ORDER BY endpoint.id),
    count(*)
  INTO current_endpoint_ids, endpoint_count
  FROM chain.chain_provider_endpoints AS endpoint
  WHERE endpoint.id IN (
    SELECT attestation.endpoint_id
    FROM chain.chain_finality_decision_evidence AS evidence
    JOIN chain.chain_finality_attestations AS attestation
      ON attestation.id = evidence.attestation_id
     AND attestation.endpoint_config_version = endpoint.config_version
     AND attestation.provider_id = endpoint.provider_id
    WHERE evidence.decision_id = head.finality_decision_id
      AND endpoint.provider_id = ANY(current_provider_ids)
  )
    AND endpoint.status = 'ACTIVE';

  IF group_count <> 2
    OR provider_count <> 2
    OR endpoint_count <> 2
    OR group_ids[1] = group_ids[2]
    OR current_provider_ids[1] = current_provider_ids[2]
    OR current_endpoint_ids[1] = current_endpoint_ids[2]
  THEN
    RAISE EXCEPTION 'invalid V28 exact-paid provider topology'
      USING ERRCODE = 'P2300';
  END IF;

  IF transaction_row.discovery_contract_version NOT IN (2, 3) THEN
    RAISE EXCEPTION 'invalid V28 exact-paid discovery contract version'
      USING ERRCODE = 'P2300';
  END IF;

  -- Retained legacy discovery Batch/Event authority. The row locks are kept
  -- through commit and are ordered after every current topology lock. V3 has
  -- no synthetic V2 row; its authority is locked by the next provenance unit.
  IF transaction_row.discovery_contract_version = 2 THEN
  SELECT
    batch_state.batch_id,
    batch_state.chain_asset_id,
    batch_state.lease_generation,
    batch_state.discovery_cohort_id,
    batch_state.discovery_cohort_config_version,
    batch_state.source_a_provider_group_id,
    batch_state.source_a_provider_group_config_version,
    batch_state.source_a_provider_id,
    batch_state.source_a_provider_config_version,
    batch_state.source_a_endpoint_id,
    batch_state.source_a_endpoint_config_version,
    batch_state.source_b_provider_group_id,
    batch_state.source_b_provider_group_config_version,
    batch_state.source_b_provider_id,
    batch_state.source_b_provider_config_version,
    batch_state.source_b_endpoint_id,
    batch_state.source_b_endpoint_config_version,
    batch_state.outcome_status,
    batch_state.comparison_status,
    batch_state.batch_fingerprint_sha256,
    event_state.blockchain_transaction_id,
    event_state.txid,
    event_state.event_index,
    event_state.observation_status,
    event_state.fact_fingerprint_sha256
  INTO discovery_row
  FROM chain.chain_dual_discovery_event_decisions AS event_state
  JOIN chain.chain_dual_discovery_batches AS batch_state
    ON batch_state.batch_id = event_state.batch_id
  WHERE event_state.blockchain_transaction_id = head.blockchain_transaction_id
    AND event_state.txid = transaction_row.txid
    AND event_state.event_index = transaction_row.event_index
    AND event_state.observation_status = 'SHARED'
    AND event_state.fact_fingerprint_sha256 =
      transaction_row.discovery_event_fingerprint_sha256
    AND batch_state.chain_asset_id = head.chain_asset_id
    AND batch_state.outcome_status = 'COMMITTED'
  ORDER BY batch_state.recorded_at DESC, batch_state.batch_id DESC
  LIMIT 1
  FOR SHARE OF batch_state, event_state;

  IF discovery_row.batch_id IS NULL THEN
    SELECT
      count(*),
      count(*) FILTER (WHERE event_state.observation_status = 'SHARED'),
      count(*) FILTER (WHERE event_state.observation_status = 'SHARED'
        AND event_state.fact_fingerprint_sha256 =
          transaction_row.discovery_event_fingerprint_sha256),
      count(*) FILTER (WHERE event_state.observation_status = 'SHARED'
        AND event_state.fact_fingerprint_sha256 =
          transaction_row.discovery_event_fingerprint_sha256
        AND batch_state.chain_asset_id = head.chain_asset_id
        AND batch_state.outcome_status = 'COMMITTED')
    INTO
      legacy_transaction_rows,
      legacy_shared_rows,
      legacy_fingerprint_rows,
      legacy_committed_rows
    FROM chain.chain_dual_discovery_event_decisions AS event_state
    JOIN chain.chain_dual_discovery_batches AS batch_state
      ON batch_state.batch_id = event_state.batch_id
    WHERE event_state.blockchain_transaction_id = head.blockchain_transaction_id;

    RAISE EXCEPTION 'missing V28 exact-paid retained discovery authority'
      USING ERRCODE = 'P2300',
        DETAIL = pg_catalog.format(
          'transaction=%s shared=%s fingerprint=%s committed=%s',
          legacy_transaction_rows,
          legacy_shared_rows,
          legacy_fingerprint_rows,
          legacy_committed_rows
        );
  END IF;

  IF discovery_row.lease_generation < 1
    OR discovery_row.chain_asset_id <> head.chain_asset_id
    OR discovery_row.blockchain_transaction_id <> head.blockchain_transaction_id
    OR discovery_row.txid <> transaction_row.txid
    OR discovery_row.event_index <> transaction_row.event_index
    OR discovery_row.observation_status <> 'SHARED'
    OR discovery_row.fact_fingerprint_sha256 <>
      transaction_row.discovery_event_fingerprint_sha256
    OR discovery_row.outcome_status <> 'COMMITTED'
    OR discovery_row.comparison_status <> 'AGREED'
    OR discovery_row.source_a_provider_group_id =
      discovery_row.source_b_provider_group_id
    OR NOT discovery_row.source_a_provider_group_id = ANY(group_ids)
    OR NOT discovery_row.source_b_provider_group_id = ANY(group_ids)
    OR discovery_row.source_a_provider_id = discovery_row.source_b_provider_id
    OR NOT discovery_row.source_a_provider_id = ANY(current_provider_ids)
    OR NOT discovery_row.source_b_provider_id = ANY(current_provider_ids)
    OR discovery_row.source_a_endpoint_id = discovery_row.source_b_endpoint_id
    OR NOT discovery_row.source_a_endpoint_id = ANY(current_endpoint_ids)
    OR NOT discovery_row.source_b_endpoint_id = ANY(current_endpoint_ids)
    OR NOT EXISTS (
      SELECT 1 FROM chain.chain_provider_groups AS provider_group
      WHERE provider_group.id = discovery_row.source_a_provider_group_id
        AND provider_group.config_version =
          discovery_row.source_a_provider_group_config_version
    )
    OR NOT EXISTS (
      SELECT 1 FROM chain.chain_provider_groups AS provider_group
      WHERE provider_group.id = discovery_row.source_b_provider_group_id
        AND provider_group.config_version =
          discovery_row.source_b_provider_group_config_version
    )
    OR NOT EXISTS (
      SELECT 1 FROM chain.chain_providers AS provider
      WHERE provider.id = discovery_row.source_a_provider_id
        AND provider.config_version = discovery_row.source_a_provider_config_version
    )
    OR NOT EXISTS (
      SELECT 1 FROM chain.chain_providers AS provider
      WHERE provider.id = discovery_row.source_b_provider_id
        AND provider.config_version = discovery_row.source_b_provider_config_version
    )
    OR NOT EXISTS (
      SELECT 1 FROM chain.chain_provider_endpoints AS endpoint
      WHERE endpoint.id = discovery_row.source_a_endpoint_id
        AND endpoint.config_version = discovery_row.source_a_endpoint_config_version
    )
    OR NOT EXISTS (
      SELECT 1 FROM chain.chain_provider_endpoints AS endpoint
      WHERE endpoint.id = discovery_row.source_b_endpoint_id
        AND endpoint.config_version = discovery_row.source_b_endpoint_config_version
    )
  THEN
    RAISE EXCEPTION 'invalid V28 exact-paid retained discovery authority'
      USING ERRCODE = 'P2300';
  END IF;
  ELSE
    SELECT
      NULL::uuid AS batch_id,
      NULL::uuid AS discovery_cohort_id,
      NULL::integer AS discovery_cohort_config_version,
      NULL::bytea AS batch_fingerprint_sha256
    INTO discovery_row;
  END IF;

  RETURN QUERY SELECT
    head.chain_asset_id,
    head.blockchain_transaction_id,
    head.finality_decision_id,
    head.wallet_id,
    head.wallet_compliance_check_id,
    head.store_id,
    head.merchant_id,
    head.payment_intent_id,
    head.reservation_id,
    group_ids,
    current_provider_ids,
    current_endpoint_ids,
    transaction_row.discovery_contract_version,
    discovery_row.batch_id,
    discovery_row.discovery_cohort_id,
    discovery_row.discovery_cohort_config_version,
    discovery_row.batch_fingerprint_sha256;
END
$function$;

REVOKE ALL ON FUNCTION
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2._lock_v28_exact_paid_provider_topology_v1(uuid,bigint)
FROM PUBLIC;

-- Deliberately no runtime grant and no Schema54 mutation.

-- END SOURCE schema57_v28_exact_paid_provider_topology_v1.sql

-- BEGIN SOURCE schema57_v28_exact_paid_provenance_v1.sql
-- Schema57 source unit: V28 exact-paid V3 provenance, aggregation and
-- promotion authority. V2 is represented only by its already-locked legacy
-- discovery row; V3 must provide this complete immutable chain.

SET LOCAL search_path = pg_catalog;
SET LOCAL check_function_bodies = on;
SET LOCAL ROLE w2cpay_fa_workflow_owner;

CREATE FUNCTION
w2cpay_finality_anchor_witness_workflow_authority_pg_v2._lock_v28_exact_paid_provenance_v1(
  p_invoice_id uuid,
  p_expected_invoice_version bigint
)
RETURNS TABLE(
  chain_asset_id uuid,
  blockchain_transaction_id uuid,
  finality_decision_id uuid,
  wallet_id uuid,
  wallet_compliance_check_id uuid,
  store_id uuid,
  merchant_id uuid,
  payment_intent_id uuid,
  reservation_id uuid,
  provider_group_ids uuid[],
  provider_ids uuid[],
  endpoint_ids uuid[],
  discovery_contract_version smallint,
  discovery_provenance_transaction_id uuid,
  discovery_aggregation_id uuid,
  discovery_promotion_id uuid,
  source_a_observation_id uuid,
  source_b_observation_id uuid,
  activation_attestation_id uuid,
  canonical_evidence_sha256 bytea,
  aggregation_result_sha256 bytea,
  promotion_result_sha256 bytea
)
LANGUAGE plpgsql
VOLATILE
STRICT
SECURITY DEFINER
SET search_path = pg_catalog
SET TimeZone = 'UTC'
SET row_security = on
AS $function$
DECLARE
  topology record;
  transaction_row record;
  provenance_row record;
  aggregation_row record;
  promotion_row record;
BEGIN
  SELECT * INTO STRICT topology
  FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    ._lock_v28_exact_paid_provider_topology_v1(
      p_invoice_id,
      p_expected_invoice_version
    );

  SELECT
    transaction_state.canonical_evidence_digest_sha256
  INTO STRICT transaction_row
  FROM chain.blockchain_transactions AS transaction_state
  WHERE transaction_state.id = topology.blockchain_transaction_id;

  IF topology.discovery_contract_version = 3 THEN
    SELECT
      provenance.blockchain_transaction_id,
      provenance.aggregation_id,
      provenance.source_a_observation_id,
      provenance.source_b_observation_id,
      provenance.canonical_evidence_sha256,
      provenance.activation_attestation_id,
      provenance.activation_attribution
    INTO STRICT provenance_row
    FROM chain.chain_discovery_transaction_provenance_v1 AS provenance
    WHERE provenance.blockchain_transaction_id = topology.blockchain_transaction_id
    ORDER BY provenance.blockchain_transaction_id
    FOR SHARE OF provenance;

    SELECT
      aggregation.id,
      aggregation.chain_asset_id,
      aggregation.source_a_observation_id,
      aggregation.source_b_observation_id,
      aggregation.status,
      aggregation.result_sha256,
      aggregation.committed_at
    INTO STRICT aggregation_row
    FROM chain.chain_discovery_aggregations_v3 AS aggregation
    WHERE aggregation.id = provenance_row.aggregation_id
    ORDER BY aggregation.id
    FOR SHARE OF aggregation;

    SELECT
      promotion.id,
      promotion.aggregation_id,
      promotion.status,
      promotion.result_sha256,
      promotion.blocked_reason_code,
      promotion.blocked_evidence_sha256,
      promotion.promoted_at,
      promotion.abandoned_at,
      promotion.activation_attestation_id
    INTO STRICT promotion_row
    FROM chain.chain_discovery_promotions_v1 AS promotion
    WHERE promotion.aggregation_id = aggregation_row.id
    ORDER BY promotion.id
    FOR SHARE OF promotion;

    IF provenance_row.blockchain_transaction_id <>
        topology.blockchain_transaction_id
      OR provenance_row.source_a_observation_id =
        provenance_row.source_b_observation_id
      OR provenance_row.canonical_evidence_sha256 IS NULL
      OR pg_catalog.octet_length(provenance_row.canonical_evidence_sha256) <> 32
      OR provenance_row.canonical_evidence_sha256 <>
        transaction_row.canonical_evidence_digest_sha256
      OR provenance_row.activation_attribution <> 'EXACT'
      OR provenance_row.activation_attestation_id IS NULL
      OR aggregation_row.id <> provenance_row.aggregation_id
      OR aggregation_row.chain_asset_id <> topology.chain_asset_id
      OR aggregation_row.source_a_observation_id <>
        provenance_row.source_a_observation_id
      OR aggregation_row.source_b_observation_id <>
        provenance_row.source_b_observation_id
      OR aggregation_row.status <> 'COMMITTED'
      OR aggregation_row.committed_at IS NULL
      OR aggregation_row.result_sha256 IS NULL
      OR pg_catalog.octet_length(aggregation_row.result_sha256) <> 32
      OR promotion_row.aggregation_id <> aggregation_row.id
      OR promotion_row.status <> 'PROMOTED'
      OR promotion_row.promoted_at IS NULL
      OR promotion_row.abandoned_at IS NOT NULL
      OR promotion_row.blocked_reason_code IS NOT NULL
      OR promotion_row.blocked_evidence_sha256 IS NOT NULL
      OR promotion_row.result_sha256 IS NULL
      OR pg_catalog.octet_length(promotion_row.result_sha256) <> 32
      OR promotion_row.activation_attestation_id <>
        provenance_row.activation_attestation_id
    THEN
      RAISE EXCEPTION 'invalid V28 exact-paid V3 provenance authority'
        USING ERRCODE = 'P2300';
    END IF;
  ELSE
    SELECT
      NULL::uuid AS blockchain_transaction_id,
      NULL::uuid AS aggregation_id,
      NULL::uuid AS source_a_observation_id,
      NULL::uuid AS source_b_observation_id,
      NULL::uuid AS activation_attestation_id,
      NULL::bytea AS canonical_evidence_sha256
    INTO provenance_row;
    SELECT NULL::uuid AS id, NULL::bytea AS result_sha256
    INTO aggregation_row;
    SELECT NULL::uuid AS id, NULL::bytea AS result_sha256
    INTO promotion_row;
  END IF;

  RETURN QUERY SELECT
    topology.chain_asset_id,
    topology.blockchain_transaction_id,
    topology.finality_decision_id,
    topology.wallet_id,
    topology.wallet_compliance_check_id,
    topology.store_id,
    topology.merchant_id,
    topology.payment_intent_id,
    topology.reservation_id,
    topology.provider_group_ids,
    topology.provider_ids,
    topology.endpoint_ids,
    topology.discovery_contract_version,
    provenance_row.blockchain_transaction_id,
    provenance_row.aggregation_id,
    promotion_row.id,
    provenance_row.source_a_observation_id,
    provenance_row.source_b_observation_id,
    provenance_row.activation_attestation_id,
    provenance_row.canonical_evidence_sha256,
    aggregation_row.result_sha256,
    promotion_row.result_sha256;
END
$function$;

REVOKE ALL ON FUNCTION
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2._lock_v28_exact_paid_provenance_v1(uuid,bigint)
FROM PUBLIC;

-- Deliberately no runtime grant and no Schema54 mutation.

-- END SOURCE schema57_v28_exact_paid_provenance_v1.sql

-- BEGIN SOURCE schema57_v28_exact_paid_observation_activation_v1.sql
-- Schema57 source unit: V28 exact-paid V3 observations, provider manifests,
-- activation attestation and activation request authority. The caller supplies
-- only the protected invoice identity; every downstream identity is derived
-- while the preceding owner lock chain remains held.

SET LOCAL search_path = pg_catalog;
SET LOCAL check_function_bodies = on;
SET LOCAL ROLE w2cpay_fa_workflow_owner;

CREATE FUNCTION
w2cpay_finality_anchor_witness_workflow_authority_pg_v2._lock_v28_exact_paid_observation_activation_v1(
  p_invoice_id uuid,
  p_expected_invoice_version bigint
)
RETURNS TABLE(
  chain_asset_id uuid,
  blockchain_transaction_id uuid,
  finality_decision_id uuid,
  wallet_id uuid,
  wallet_compliance_check_id uuid,
  store_id uuid,
  merchant_id uuid,
  payment_intent_id uuid,
  reservation_id uuid,
  provider_group_ids uuid[],
  provider_ids uuid[],
  endpoint_ids uuid[],
  discovery_contract_version smallint,
  discovery_provenance_transaction_id uuid,
  discovery_aggregation_id uuid,
  discovery_promotion_id uuid,
  source_a_observation_id uuid,
  source_b_observation_id uuid,
  source_a_provider_group_id uuid,
  source_b_provider_group_id uuid,
  source_a_provider_manifest_id uuid,
  source_b_provider_manifest_id uuid,
  activation_attestation_id uuid,
  activation_request_id uuid,
  activation_request_status text,
  manifest_a_approved_at timestamptz,
  manifest_a_valid_until timestamptz,
  manifest_b_approved_at timestamptz,
  manifest_b_valid_until timestamptz,
  activation_attestation_valid_from timestamptz,
  activation_attestation_valid_until timestamptz,
  activation_request_valid_from timestamptz,
  activation_request_valid_until timestamptz
)
LANGUAGE plpgsql
VOLATILE
STRICT
SECURITY DEFINER
SET search_path = pg_catalog
SET TimeZone = 'UTC'
SET row_security = on
AS $function$
DECLARE
  provenance record;
  observation_a record;
  observation_b record;
  observation_group_ids uuid[];
  observation_group_count integer;
  manifest_a record;
  manifest_b record;
  manifest_count integer;
  activation_attestation record;
  activation_request record;
BEGIN
  SELECT * INTO STRICT provenance
  FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    ._lock_v28_exact_paid_provenance_v1(
      p_invoice_id,
      p_expected_invoice_version
    );

  IF provenance.discovery_contract_version = 3 THEN
    -- Families 11 and 12: preserve the A/B order committed by aggregation.
    SELECT
      observation.id,
      observation.chain_asset_id,
      observation.provider_group_id,
      observation.provider_manifest_id,
      observation.scan_from_block,
      observation.scan_through_block,
      observation.payload_sha256
    INTO STRICT observation_a
    FROM chain.chain_discovery_observations_v3 AS observation
    WHERE observation.id = provenance.source_a_observation_id
    ORDER BY observation.id
    FOR SHARE OF observation;

    SELECT
      observation.id,
      observation.chain_asset_id,
      observation.provider_group_id,
      observation.provider_manifest_id,
      observation.scan_from_block,
      observation.scan_through_block,
      observation.payload_sha256
    INTO STRICT observation_b
    FROM chain.chain_discovery_observations_v3 AS observation
    WHERE observation.id = provenance.source_b_observation_id
    ORDER BY observation.id
    FOR SHARE OF observation;

    -- Family 13: canonical group order is independent from semantic A/B order.
    PERFORM provider_group.id
    FROM chain.chain_provider_groups AS provider_group
    WHERE provider_group.id IN (
      observation_a.provider_group_id,
      observation_b.provider_group_id
    )
    ORDER BY provider_group.id
    FOR SHARE OF provider_group;

    SELECT
      pg_catalog.array_agg(provider_group.id ORDER BY provider_group.id),
      count(*)
    INTO observation_group_ids, observation_group_count
    FROM chain.chain_provider_groups AS provider_group
    WHERE provider_group.id IN (
      observation_a.provider_group_id,
      observation_b.provider_group_id
    )
      AND provider_group.status = 'ACTIVE';

    -- Family 14: lock both immutable manifest rows in canonical UUID order.
    PERFORM provider_manifest.id
    FROM chain.chain_provider_manifests AS provider_manifest
    WHERE provider_manifest.id IN (
      observation_a.provider_manifest_id,
      observation_b.provider_manifest_id
    )
    ORDER BY provider_manifest.id
    FOR UPDATE OF provider_manifest;

    SELECT
      provider_manifest.id,
      provider_manifest.provider_group_id,
      provider_manifest.provider_group_config_version,
      provider_manifest.manifest_version,
      provider_manifest.operator_identity_sha256,
      provider_manifest.trust_root_sha256,
      provider_manifest.infrastructure_control_sha256,
      provider_manifest.manifest_payload_sha256,
      provider_manifest.approval_evidence_sha256,
      provider_manifest.approved_at,
      provider_manifest.valid_until
    INTO STRICT manifest_a
    FROM chain.chain_provider_manifests AS provider_manifest
    WHERE provider_manifest.id = observation_a.provider_manifest_id;

    SELECT
      provider_manifest.id,
      provider_manifest.provider_group_id,
      provider_manifest.provider_group_config_version,
      provider_manifest.manifest_version,
      provider_manifest.operator_identity_sha256,
      provider_manifest.trust_root_sha256,
      provider_manifest.infrastructure_control_sha256,
      provider_manifest.manifest_payload_sha256,
      provider_manifest.approval_evidence_sha256,
      provider_manifest.approved_at,
      provider_manifest.valid_until
    INTO STRICT manifest_b
    FROM chain.chain_provider_manifests AS provider_manifest
    WHERE provider_manifest.id = observation_b.provider_manifest_id;

    SELECT count(*) INTO manifest_count
    FROM chain.chain_provider_manifests AS provider_manifest
    WHERE provider_manifest.id IN (
      observation_a.provider_manifest_id,
      observation_b.provider_manifest_id
    );

    -- Families 15 and 16: the provenance-derived attestation selects the only
    -- request row. Both locks are exclusive because later authority decisions
    -- depend on the exact activation facts remaining stable through commit.
    SELECT
      attestation.id,
      attestation.request_id,
      attestation.provider_group_a_id,
      attestation.provider_manifest_a_id,
      attestation.provider_group_b_id,
      attestation.provider_manifest_b_id,
      attestation.independence_claim_sha256,
      attestation.infrastructure_evidence_sha256,
      attestation.test_report_sha256,
      attestation.valid_from,
      attestation.valid_until
    INTO STRICT activation_attestation
    FROM chain.chain_production_activation_attestations_v1 AS attestation
    WHERE attestation.id = provenance.activation_attestation_id
    ORDER BY attestation.id
    FOR UPDATE OF attestation;

    SELECT
      request.id,
      request.provider_group_a_id,
      request.provider_manifest_a_id,
      request.provider_group_b_id,
      request.provider_manifest_b_id,
      request.infrastructure_evidence_sha256,
      request.test_report_sha256,
      request.request_fingerprint_sha256,
      request.status,
      request.valid_from,
      request.valid_until
    INTO STRICT activation_request
    FROM chain.chain_activation_requests_v1 AS request
    WHERE request.id = activation_attestation.request_id
    ORDER BY request.id
    FOR UPDATE OF request;

    IF observation_a.id <> provenance.source_a_observation_id
      OR observation_b.id <> provenance.source_b_observation_id
      OR observation_a.id = observation_b.id
      OR observation_a.chain_asset_id <> provenance.chain_asset_id
      OR observation_b.chain_asset_id <> provenance.chain_asset_id
      OR observation_a.provider_group_id = observation_b.provider_group_id
      OR observation_a.provider_manifest_id = observation_b.provider_manifest_id
      OR observation_a.scan_from_block <> observation_b.scan_from_block
      OR observation_a.scan_through_block <> observation_b.scan_through_block
      OR observation_a.scan_through_block < observation_a.scan_from_block
      OR pg_catalog.octet_length(observation_a.payload_sha256) <> 32
      OR pg_catalog.octet_length(observation_b.payload_sha256) <> 32
      OR observation_group_count <> 2
      OR observation_group_ids <> provenance.provider_group_ids
      OR manifest_count <> 2
      OR manifest_a.id <> observation_a.provider_manifest_id
      OR manifest_b.id <> observation_b.provider_manifest_id
      OR manifest_a.provider_group_id <> observation_a.provider_group_id
      OR manifest_b.provider_group_id <> observation_b.provider_group_id
      OR NOT EXISTS (
        SELECT 1
        FROM chain.chain_provider_groups AS provider_group
        WHERE provider_group.id = manifest_a.provider_group_id
          AND provider_group.config_version =
            manifest_a.provider_group_config_version
      )
      OR NOT EXISTS (
        SELECT 1
        FROM chain.chain_provider_groups AS provider_group
        WHERE provider_group.id = manifest_b.provider_group_id
          AND provider_group.config_version =
            manifest_b.provider_group_config_version
      )
      OR manifest_a.manifest_version < 1
      OR manifest_b.manifest_version < 1
      OR pg_catalog.octet_length(manifest_a.operator_identity_sha256) <> 32
      OR pg_catalog.octet_length(manifest_a.trust_root_sha256) <> 32
      OR pg_catalog.octet_length(manifest_a.infrastructure_control_sha256) <> 32
      OR pg_catalog.octet_length(manifest_a.manifest_payload_sha256) <> 32
      OR pg_catalog.octet_length(manifest_a.approval_evidence_sha256) <> 32
      OR pg_catalog.octet_length(manifest_b.operator_identity_sha256) <> 32
      OR pg_catalog.octet_length(manifest_b.trust_root_sha256) <> 32
      OR pg_catalog.octet_length(manifest_b.infrastructure_control_sha256) <> 32
      OR pg_catalog.octet_length(manifest_b.manifest_payload_sha256) <> 32
      OR pg_catalog.octet_length(manifest_b.approval_evidence_sha256) <> 32
      OR manifest_a.valid_until <= manifest_a.approved_at
      OR manifest_b.valid_until <= manifest_b.approved_at
      OR activation_attestation.id <> provenance.activation_attestation_id
      OR activation_attestation.provider_group_a_id <>
        observation_a.provider_group_id
      OR activation_attestation.provider_manifest_a_id <>
        observation_a.provider_manifest_id
      OR activation_attestation.provider_group_b_id <>
        observation_b.provider_group_id
      OR activation_attestation.provider_manifest_b_id <>
        observation_b.provider_manifest_id
      OR activation_request.id <> activation_attestation.request_id
      OR activation_request.provider_group_a_id <>
        activation_attestation.provider_group_a_id
      OR activation_request.provider_manifest_a_id <>
        activation_attestation.provider_manifest_a_id
      OR activation_request.provider_group_b_id <>
        activation_attestation.provider_group_b_id
      OR activation_request.provider_manifest_b_id <>
        activation_attestation.provider_manifest_b_id
      OR activation_attestation.independence_claim_sha256 <>
        activation_request.request_fingerprint_sha256
      OR activation_attestation.infrastructure_evidence_sha256 <>
        activation_request.infrastructure_evidence_sha256
      OR activation_attestation.test_report_sha256 <>
        activation_request.test_report_sha256
      OR pg_catalog.octet_length(
        activation_attestation.independence_claim_sha256
      ) <> 32
      OR pg_catalog.octet_length(
        activation_attestation.infrastructure_evidence_sha256
      ) <> 32
      OR pg_catalog.octet_length(activation_attestation.test_report_sha256) <> 32
      OR activation_request.status <> 'ATTESTED'
      OR activation_attestation.valid_until <=
        activation_attestation.valid_from
      OR activation_request.valid_until <= activation_request.valid_from
    THEN
      RAISE EXCEPTION 'invalid V28 exact-paid V3 observation activation authority'
        USING ERRCODE = 'P2300';
    END IF;
  ELSE
    SELECT
      NULL::uuid AS id,
      NULL::uuid AS provider_group_id,
      NULL::uuid AS provider_manifest_id
    INTO observation_a;
    SELECT
      NULL::uuid AS id,
      NULL::uuid AS provider_group_id,
      NULL::uuid AS provider_manifest_id
    INTO observation_b;
    SELECT
      NULL::uuid AS id,
      NULL::timestamptz AS approved_at,
      NULL::timestamptz AS valid_until
    INTO manifest_a;
    SELECT
      NULL::uuid AS id,
      NULL::timestamptz AS approved_at,
      NULL::timestamptz AS valid_until
    INTO manifest_b;
    SELECT
      NULL::uuid AS id,
      NULL::timestamptz AS valid_from,
      NULL::timestamptz AS valid_until
    INTO activation_attestation;
    SELECT
      NULL::uuid AS id,
      NULL::text AS status,
      NULL::timestamptz AS valid_from,
      NULL::timestamptz AS valid_until
    INTO activation_request;
  END IF;

  RETURN QUERY SELECT
    provenance.chain_asset_id,
    provenance.blockchain_transaction_id,
    provenance.finality_decision_id,
    provenance.wallet_id,
    provenance.wallet_compliance_check_id,
    provenance.store_id,
    provenance.merchant_id,
    provenance.payment_intent_id,
    provenance.reservation_id,
    provenance.provider_group_ids,
    provenance.provider_ids,
    provenance.endpoint_ids,
    provenance.discovery_contract_version,
    provenance.discovery_provenance_transaction_id,
    provenance.discovery_aggregation_id,
    provenance.discovery_promotion_id,
    provenance.source_a_observation_id,
    provenance.source_b_observation_id,
    observation_a.provider_group_id,
    observation_b.provider_group_id,
    observation_a.provider_manifest_id,
    observation_b.provider_manifest_id,
    provenance.activation_attestation_id,
    activation_request.id,
    activation_request.status::text,
    manifest_a.approved_at,
    manifest_a.valid_until,
    manifest_b.approved_at,
    manifest_b.valid_until,
    activation_attestation.valid_from,
    activation_attestation.valid_until,
    activation_request.valid_from,
    activation_request.valid_until;
END
$function$;

REVOKE ALL ON FUNCTION
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2._lock_v28_exact_paid_observation_activation_v1(uuid,bigint)
FROM PUBLIC;

-- Deliberately no runtime grant, no clock decision and no Schema54 mutation.

-- END SOURCE schema57_v28_exact_paid_observation_activation_v1.sql

-- BEGIN SOURCE schema57_v28_exact_paid_commerce_v1.sql
-- Schema57 source unit: V28 exact-paid Wallet, latest Compliance,
-- StoreWallet, Store and Merchant authority. Eligibility time is deliberately
-- deferred to the single post-lock owner clock; this unit locks and validates
-- only structural and state bindings.

SET LOCAL search_path = pg_catalog;
SET LOCAL check_function_bodies = on;
SET LOCAL ROLE w2cpay_fa_workflow_owner;

CREATE FUNCTION
w2cpay_finality_anchor_witness_workflow_authority_pg_v2._lock_v28_exact_paid_commerce_v1(
  p_invoice_id uuid,
  p_expected_invoice_version bigint
)
RETURNS TABLE(
  chain_asset_id uuid,
  blockchain_transaction_id uuid,
  finality_decision_id uuid,
  wallet_id uuid,
  wallet_compliance_check_id uuid,
  store_id uuid,
  merchant_id uuid,
  payment_intent_id uuid,
  reservation_id uuid,
  provider_group_ids uuid[],
  provider_ids uuid[],
  endpoint_ids uuid[],
  discovery_contract_version smallint,
  discovery_provenance_transaction_id uuid,
  discovery_aggregation_id uuid,
  discovery_promotion_id uuid,
  source_a_observation_id uuid,
  source_b_observation_id uuid,
  activation_attestation_id uuid,
  activation_request_id uuid,
  wallet_status text,
  wallet_health_status text,
  wallet_ownership_status text,
  wallet_compliance_status text,
  compliance_result text,
  compliance_checked_at timestamptz,
  compliance_valid_until timestamptz,
  store_wallet_status text,
  store_status text,
  merchant_status text,
  pricing_currency_id uuid,
  wallet_network text,
  wallet_asset text,
  wallet_address_canonical bytea
)
LANGUAGE plpgsql
VOLATILE
STRICT
SECURITY DEFINER
SET search_path = pg_catalog
SET TimeZone = 'UTC'
SET row_security = on
AS $function$
DECLARE
  authority record;
  wallet_row record;
  compliance_row record;
  store_wallet_row record;
  store_row record;
  merchant_row record;
BEGIN
  SELECT * INTO STRICT authority
  FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    ._lock_v28_exact_paid_observation_activation_v1(
      p_invoice_id,
      p_expected_invoice_version
    );

  -- Family 17: the Wallet is the next exclusive money-side authority lock.
  SELECT
    wallet_state.id,
    wallet_state.merchant_id,
    wallet_state.chain_asset_id,
    wallet_state.network,
    wallet_state.asset,
    wallet_state.address_canonical,
    wallet_state.status,
    wallet_state.health_status,
    wallet_state.ownership_status,
    wallet_state.ownership_verified_at,
    wallet_state.compliance_status,
    wallet_state.compliance_checked_at,
    wallet_state.compliance_valid_until,
    wallet_state.quarantined_at,
    wallet_state.version
  INTO STRICT wallet_row
  FROM wallet.wallets AS wallet_state
  WHERE wallet_state.id = authority.wallet_id
  ORDER BY wallet_state.id
  FOR UPDATE OF wallet_state;

  -- Family 18: select the latest check exactly as the frozen A11 contract,
  -- then prove it is the protected locator's unique check.
  SELECT
    compliance_check.id,
    compliance_check.wallet_id,
    compliance_check.check_type,
    compliance_check.result,
    compliance_check.evidence_hash,
    compliance_check.checked_at,
    compliance_check.valid_until,
    compliance_check.error_code
  INTO STRICT compliance_row
  FROM wallet.wallet_compliance_checks AS compliance_check
  WHERE compliance_check.wallet_id = wallet_row.id
  ORDER BY compliance_check.checked_at DESC, compliance_check.id DESC
  LIMIT 1
  FOR SHARE OF compliance_check;

  -- Family 19: SHARE is intentional; it remains compatible with admission's
  -- Merchant/Store/Wallet ordering and avoids a Store/Wallet wait cycle.
  SELECT
    store_wallet.store_id,
    store_wallet.wallet_id,
    store_wallet.status
  INTO STRICT store_wallet_row
  FROM wallet.store_wallets AS store_wallet
  WHERE store_wallet.store_id = authority.store_id
    AND store_wallet.wallet_id = authority.wallet_id
  ORDER BY store_wallet.store_id, store_wallet.wallet_id
  FOR SHARE OF store_wallet;

  -- Families 20 and 21.
  SELECT
    store_state.id,
    store_state.merchant_id,
    store_state.status,
    store_state.default_pricing_currency_id,
    store_state.matching_mode,
    store_state.version
  INTO STRICT store_row
  FROM merchant.stores AS store_state
  WHERE store_state.id = authority.store_id
  ORDER BY store_state.id
  FOR SHARE OF store_state;

  SELECT
    merchant_state.id,
    merchant_state.status,
    merchant_state.default_pricing_currency_id,
    merchant_state.version
  INTO STRICT merchant_row
  FROM merchant.merchants AS merchant_state
  WHERE merchant_state.id = authority.merchant_id
  ORDER BY merchant_state.id
  FOR SHARE OF merchant_state;

  IF wallet_row.id <> authority.wallet_id
    OR wallet_row.chain_asset_id <> authority.chain_asset_id
    OR wallet_row.merchant_id <> authority.merchant_id
    OR wallet_row.network <> 'TRON'
    OR wallet_row.status <> 'ACTIVE'
    OR wallet_row.health_status <> 'HEALTHY'
    OR wallet_row.ownership_status <> 'VERIFIED'
    OR wallet_row.ownership_verified_at IS NULL
    OR wallet_row.compliance_status <> 'CLEAR'
    OR wallet_row.compliance_checked_at IS NULL
    OR wallet_row.compliance_valid_until IS NULL
    OR wallet_row.quarantined_at IS NOT NULL
    OR wallet_row.version < 1
    OR pg_catalog.octet_length(wallet_row.address_canonical) < 1
    OR compliance_row.id <> authority.wallet_compliance_check_id
    OR compliance_row.wallet_id <> wallet_row.id
    OR compliance_row.check_type <> 'TETHER_BLACKLIST'
    OR compliance_row.result <> 'CLEAR'
    OR compliance_row.error_code IS NOT NULL
    OR pg_catalog.octet_length(compliance_row.evidence_hash) <> 32
    OR compliance_row.valid_until <= compliance_row.checked_at
    OR store_wallet_row.store_id <> authority.store_id
    OR store_wallet_row.wallet_id <> authority.wallet_id
    OR store_wallet_row.status <> 'ACTIVE'
    OR store_row.id <> authority.store_id
    OR store_row.merchant_id <> authority.merchant_id
    OR store_row.status <> 'ACTIVE'
    OR store_row.matching_mode <> 'SHARED_EXACT'
    OR store_row.version < 1
    OR merchant_row.id <> authority.merchant_id
    OR merchant_row.status <> 'ACTIVE'
    OR merchant_row.version < 1
    OR merchant_row.default_pricing_currency_id <>
      store_row.default_pricing_currency_id
  THEN
    RAISE EXCEPTION 'invalid V28 exact-paid commerce authority'
      USING ERRCODE = 'P2300';
  END IF;

  RETURN QUERY SELECT
    authority.chain_asset_id,
    authority.blockchain_transaction_id,
    authority.finality_decision_id,
    authority.wallet_id,
    authority.wallet_compliance_check_id,
    authority.store_id,
    authority.merchant_id,
    authority.payment_intent_id,
    authority.reservation_id,
    authority.provider_group_ids,
    authority.provider_ids,
    authority.endpoint_ids,
    authority.discovery_contract_version,
    authority.discovery_provenance_transaction_id,
    authority.discovery_aggregation_id,
    authority.discovery_promotion_id,
    authority.source_a_observation_id,
    authority.source_b_observation_id,
    authority.activation_attestation_id,
    authority.activation_request_id,
    wallet_row.status::text,
    wallet_row.health_status::text,
    wallet_row.ownership_status::text,
    wallet_row.compliance_status::text,
    compliance_row.result::text,
    compliance_row.checked_at,
    compliance_row.valid_until,
    store_wallet_row.status::text,
    store_row.status::text,
    merchant_row.status::text,
    store_row.default_pricing_currency_id,
    wallet_row.network::text,
    wallet_row.asset::text,
    wallet_row.address_canonical;
END
$function$;

REVOKE ALL ON FUNCTION
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2._lock_v28_exact_paid_commerce_v1(uuid,bigint)
FROM PUBLIC;

-- Deliberately no runtime grant, no clock decision and no Schema54 mutation.

-- END SOURCE schema57_v28_exact_paid_commerce_v1.sql

-- BEGIN SOURCE schema57_v28_exact_paid_intent_reservation_v1.sql
-- Schema57 source unit: V28 exact-paid PaymentIntent, Invoice, amount
-- Reservation and suffix-policy authority. Pricing currency remains separate
-- from payment network/asset throughout this lock family.

SET LOCAL search_path = pg_catalog;
SET LOCAL check_function_bodies = on;
SET LOCAL ROLE w2cpay_fa_workflow_owner;

CREATE FUNCTION
w2cpay_finality_anchor_witness_workflow_authority_pg_v2._lock_v28_exact_paid_intent_reservation_v1(
  p_invoice_id uuid,
  p_expected_invoice_version bigint
)
RETURNS TABLE(
  chain_asset_id uuid,
  blockchain_transaction_id uuid,
  finality_decision_id uuid,
  wallet_id uuid,
  wallet_compliance_check_id uuid,
  store_id uuid,
  merchant_id uuid,
  payment_intent_id uuid,
  invoice_id uuid,
  reservation_id uuid,
  suffix_policy_id uuid,
  provider_group_ids uuid[],
  provider_ids uuid[],
  endpoint_ids uuid[],
  discovery_contract_version smallint,
  discovery_provenance_transaction_id uuid,
  discovery_aggregation_id uuid,
  discovery_promotion_id uuid,
  source_a_observation_id uuid,
  source_b_observation_id uuid,
  activation_attestation_id uuid,
  activation_request_id uuid,
  pricing_currency_id uuid,
  pricing_currency_code text,
  pricing_amount numeric,
  payment_network text,
  payment_asset text,
  base_payment_amount numeric,
  expected_payment_amount numeric,
  base_amount_atomic numeric,
  expected_amount_atomic numeric,
  invoice_status text,
  funding_outcome text,
  invoice_version bigint,
  reservation_reserved_at timestamptz,
  reservation_expires_at timestamptz,
  reservation_reuse_after timestamptz,
  suffix_policy_status text
)
LANGUAGE plpgsql
VOLATILE
STRICT
SECURITY DEFINER
SET search_path = pg_catalog
SET TimeZone = 'UTC'
SET row_security = on
AS $function$
DECLARE
  authority record;
  intent_row record;
  invoice_row record;
  reservation_row record;
  suffix_policy_row record;
BEGIN
  SELECT * INTO STRICT authority
  FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    ._lock_v28_exact_paid_commerce_v1(
      p_invoice_id,
      p_expected_invoice_version
    );

  -- Families 22 and 23: the current PaymentIntent is locked before its
  -- protected Invoice, matching the frozen A12 authority order.
  SELECT
    intent_state.id,
    intent_state.merchant_id,
    intent_state.store_id,
    intent_state.pricing_currency_id,
    intent_state.pricing_currency_code,
    intent_state.pricing_amount,
    intent_state.current_invoice_id,
    intent_state.invoice_attempt_count
  INTO STRICT intent_row
  FROM payments.payment_intents AS intent_state
  WHERE intent_state.id = authority.payment_intent_id
  ORDER BY intent_state.id
  FOR UPDATE OF intent_state;

  SELECT
    invoice_state.id,
    invoice_state.payment_intent_id,
    invoice_state.merchant_id,
    invoice_state.store_id,
    invoice_state.wallet_id,
    invoice_state.chain_asset_id,
    invoice_state.network,
    invoice_state.asset,
    invoice_state.token_contract,
    invoice_state.asset_decimals,
    invoice_state.base_payment_amount,
    invoice_state.expected_payment_amount,
    invoice_state.received_payment_amount,
    invoice_state.confirmed_payment_amount,
    invoice_state.base_amount_atomic,
    invoice_state.expected_amount_atomic,
    invoice_state.received_amount_atomic,
    invoice_state.confirmed_amount_atomic,
    invoice_state.payment_address_canonical,
    invoice_state.status,
    invoice_state.funding_outcome,
    invoice_state.review_required,
    invoice_state.invoice_version,
    invoice_state.created_at,
    invoice_state.detected_at,
    invoice_state.paid_at,
    invoice_state.expires_at,
    invoice_state.expired_at,
    invoice_state.cancelled_at,
    invoice_state.matching_until,
    invoice_state.reuse_after
  INTO STRICT invoice_row
  FROM payments.invoices AS invoice_state
  WHERE invoice_state.id = p_invoice_id
  ORDER BY invoice_state.id
  FOR UPDATE OF invoice_state;

  -- Families 24 and 25: the locator-derived Reservation precedes its exact
  -- versioned Store/ChainAsset suffix policy.
  SELECT
    reservation_state.id,
    reservation_state.invoice_id,
    reservation_state.store_id,
    reservation_state.wallet_id,
    reservation_state.chain_asset_id,
    reservation_state.base_amount_atomic,
    reservation_state.expected_amount_atomic,
    reservation_state.base_bucket_id,
    reservation_state.suffix_config_version,
    reservation_state.suffix_units,
    reservation_state.suffix_scale,
    reservation_state.reserved_at,
    reservation_state.expires_at,
    reservation_state.reuse_after,
    reservation_state.released_at,
    reservation_state.release_reason
  INTO STRICT reservation_row
  FROM payments.invoice_amount_reservations AS reservation_state
  WHERE reservation_state.id = authority.reservation_id
  ORDER BY reservation_state.id
  FOR UPDATE OF reservation_state;

  SELECT
    suffix_policy.id,
    suffix_policy.store_id,
    suffix_policy.chain_asset_id,
    suffix_policy.config_version,
    suffix_policy.suffix_min_atomic,
    suffix_policy.suffix_max_atomic,
    suffix_policy.suffix_step_atomic,
    suffix_policy.soft_limit,
    suffix_policy.hard_limit,
    suffix_policy.status
  INTO STRICT suffix_policy_row
  FROM payments.store_amount_suffix_policies AS suffix_policy
  WHERE suffix_policy.store_id = reservation_row.store_id
    AND suffix_policy.chain_asset_id = reservation_row.chain_asset_id
    AND suffix_policy.config_version = reservation_row.suffix_config_version
  ORDER BY suffix_policy.id
  FOR SHARE OF suffix_policy;

  IF intent_row.id <> authority.payment_intent_id
    OR intent_row.merchant_id <> authority.merchant_id
    OR intent_row.store_id <> authority.store_id
    OR intent_row.current_invoice_id <> p_invoice_id
    OR intent_row.pricing_currency_id <> authority.pricing_currency_id
    OR intent_row.pricing_amount <= 0
    OR intent_row.invoice_attempt_count < 1
    OR invoice_row.id <> p_invoice_id
    OR invoice_row.payment_intent_id <> intent_row.id
    OR invoice_row.merchant_id <> authority.merchant_id
    OR invoice_row.store_id <> authority.store_id
    OR invoice_row.wallet_id <> authority.wallet_id
    OR invoice_row.chain_asset_id <> authority.chain_asset_id
    OR invoice_row.network <> authority.wallet_network
    OR invoice_row.asset <> authority.wallet_asset
    OR invoice_row.token_contract = ''
    OR invoice_row.asset_decimals NOT BETWEEN 0 AND 18
    OR invoice_row.payment_address_canonical <>
      authority.wallet_address_canonical
    OR invoice_row.base_payment_amount <= 0
    OR invoice_row.expected_payment_amount <= 0
    OR invoice_row.received_payment_amount <> 0
    OR invoice_row.confirmed_payment_amount <> 0
    OR invoice_row.base_amount_atomic <= 0
    OR invoice_row.expected_amount_atomic <= 0
    OR invoice_row.received_amount_atomic <> 0
    OR invoice_row.confirmed_amount_atomic <> 0
    OR invoice_row.status <> 'PENDING'
    OR invoice_row.funding_outcome <> 'NONE'
    OR invoice_row.review_required
    OR invoice_row.invoice_version <> p_expected_invoice_version
    OR invoice_row.detected_at IS NOT NULL
    OR invoice_row.paid_at IS NOT NULL
    OR invoice_row.expired_at IS NOT NULL
    OR invoice_row.cancelled_at IS NOT NULL
    OR invoice_row.expires_at <= invoice_row.created_at
    OR invoice_row.matching_until < invoice_row.expires_at
    OR invoice_row.reuse_after < invoice_row.expires_at
    OR reservation_row.id <> authority.reservation_id
    OR reservation_row.invoice_id <> invoice_row.id
    OR reservation_row.store_id <> authority.store_id
    OR reservation_row.wallet_id <> authority.wallet_id
    OR reservation_row.chain_asset_id <> authority.chain_asset_id
    OR reservation_row.base_amount_atomic <> invoice_row.base_amount_atomic
    OR reservation_row.expected_amount_atomic <>
      invoice_row.expected_amount_atomic
    OR reservation_row.base_amount_atomic <= 0
    OR reservation_row.expected_amount_atomic <= 0
    OR reservation_row.base_bucket_id IS NULL
    OR reservation_row.suffix_config_version < 1
    OR reservation_row.suffix_units < 0
    OR reservation_row.suffix_scale NOT BETWEEN 0 AND 18
    OR reservation_row.expires_at < reservation_row.reserved_at
    OR reservation_row.reuse_after < reservation_row.expires_at
    OR reservation_row.released_at IS NOT NULL
    OR reservation_row.release_reason IS NOT NULL
    OR suffix_policy_row.store_id <> reservation_row.store_id
    OR suffix_policy_row.chain_asset_id <> reservation_row.chain_asset_id
    OR suffix_policy_row.config_version <>
      reservation_row.suffix_config_version
    OR suffix_policy_row.suffix_min_atomic < 1
    OR suffix_policy_row.suffix_max_atomic <
      suffix_policy_row.suffix_min_atomic
    OR suffix_policy_row.suffix_step_atomic < 1
    OR suffix_policy_row.soft_limit < 1
    OR suffix_policy_row.hard_limit < suffix_policy_row.soft_limit
    OR suffix_policy_row.status <> 'ACTIVE'
  THEN
    RAISE EXCEPTION 'invalid V28 exact-paid intent reservation authority'
      USING ERRCODE = 'P2300';
  END IF;

  RETURN QUERY SELECT
    authority.chain_asset_id,
    authority.blockchain_transaction_id,
    authority.finality_decision_id,
    authority.wallet_id,
    authority.wallet_compliance_check_id,
    authority.store_id,
    authority.merchant_id,
    authority.payment_intent_id,
    invoice_row.id,
    authority.reservation_id,
    suffix_policy_row.id,
    authority.provider_group_ids,
    authority.provider_ids,
    authority.endpoint_ids,
    authority.discovery_contract_version,
    authority.discovery_provenance_transaction_id,
    authority.discovery_aggregation_id,
    authority.discovery_promotion_id,
    authority.source_a_observation_id,
    authority.source_b_observation_id,
    authority.activation_attestation_id,
    authority.activation_request_id,
    intent_row.pricing_currency_id,
    intent_row.pricing_currency_code::text,
    intent_row.pricing_amount,
    invoice_row.network::text,
    invoice_row.asset::text,
    invoice_row.base_payment_amount,
    invoice_row.expected_payment_amount,
    invoice_row.base_amount_atomic,
    invoice_row.expected_amount_atomic,
    invoice_row.status::text,
    invoice_row.funding_outcome::text,
    invoice_row.invoice_version,
    reservation_row.reserved_at,
    reservation_row.expires_at,
    reservation_row.reuse_after,
    suffix_policy_row.status::text;
END
$function$;

REVOKE ALL ON FUNCTION
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2._lock_v28_exact_paid_intent_reservation_v1(uuid,bigint)
FROM PUBLIC;

-- Deliberately no runtime grant, no clock decision and no Schema54 mutation.

-- END SOURCE schema57_v28_exact_paid_intent_reservation_v1.sql

-- BEGIN SOURCE schema57_v28_exact_paid_effect_sets_v1.sql
-- Schema57 source unit: V28 exact-paid existing Allocation and downstream
-- effect-set authority. Empty sets are selected under SERIALIZABLE with the
-- frozen predicates so PostgreSQL retains the required SIRead predicate locks.

SET LOCAL search_path = pg_catalog;
SET LOCAL check_function_bodies = on;
SET LOCAL ROLE w2cpay_fa_workflow_owner;

CREATE FUNCTION
w2cpay_finality_anchor_witness_workflow_authority_pg_v2._lock_v28_exact_paid_effect_sets_v1(
  p_invoice_id uuid,
  p_expected_invoice_version bigint,
  p_effect_id text
)
RETURNS TABLE(
  chain_asset_id uuid,
  blockchain_transaction_id uuid,
  finality_decision_id uuid,
  wallet_id uuid,
  wallet_compliance_check_id uuid,
  store_id uuid,
  merchant_id uuid,
  payment_intent_id uuid,
  invoice_id uuid,
  reservation_id uuid,
  suffix_policy_id uuid,
  provider_group_ids uuid[],
  provider_ids uuid[],
  endpoint_ids uuid[],
  discovery_contract_version smallint,
  discovery_provenance_transaction_id uuid,
  discovery_aggregation_id uuid,
  discovery_promotion_id uuid,
  source_a_observation_id uuid,
  source_b_observation_id uuid,
  activation_attestation_id uuid,
  activation_request_id uuid,
  pricing_currency_id uuid,
  pricing_currency_code text,
  pricing_amount numeric,
  payment_network text,
  payment_asset text,
  base_payment_amount numeric,
  expected_payment_amount numeric,
  base_amount_atomic numeric,
  expected_amount_atomic numeric,
  invoice_status text,
  funding_outcome text,
  invoice_version bigint,
  reservation_reserved_at timestamptz,
  reservation_expires_at timestamptz,
  reservation_reuse_after timestamptz,
  suffix_policy_status text,
  existing_allocation_count bigint,
  existing_allocation_total_atomic numeric,
  target_history_count bigint,
  active_delivery_attempt_count bigint,
  delivery_count bigint,
  unpublished_outbox_count bigint,
  target_outbox_count bigint,
  fulfillment_hold_count bigint,
  workflow_receipt_count bigint,
  consumer_ack_count bigint
)
LANGUAGE plpgsql
VOLATILE
STRICT
SECURITY DEFINER
SET search_path = pg_catalog
SET TimeZone = 'UTC'
SET row_security = on
AS $function$
DECLARE
  authority record;
  allocation_count bigint;
  allocation_total numeric;
  history_count bigint;
  attempt_count bigint;
  delivery_count_value bigint;
  outbox_count bigint;
  permanent_outbox_count_value bigint;
  hold_count bigint;
  receipt_count bigint;
  ack_count bigint;
BEGIN
  IF p_effect_id !~ '^[0-9a-f]{64}$'
    OR p_effect_id = pg_catalog.repeat('0', 64)
  THEN
    RAISE EXCEPTION 'invalid V28 exact-paid effect identity'
      USING ERRCODE = '22023';
  END IF;

  SELECT * INTO STRICT authority
  FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    ._lock_v28_exact_paid_intent_reservation_v1(
      p_invoice_id,
      p_expected_invoice_version
    );

  -- Family 26: the exact Invoice allocation set. The empty-range read is
  -- intentional and must remain inside the SERIALIZABLE owner transaction.
  PERFORM allocation_state.id
  FROM payments.payment_allocations AS allocation_state
  WHERE allocation_state.invoice_id = authority.invoice_id
  ORDER BY allocation_state.allocation_sequence NULLS FIRST,
    allocation_state.id
  FOR UPDATE OF allocation_state;

  SELECT count(*), COALESCE(sum(allocation_state.allocated_amount_atomic), 0)
  INTO allocation_count, allocation_total
  FROM payments.payment_allocations AS allocation_state
  WHERE allocation_state.invoice_id = authority.invoice_id;

  PERFORM history_state.id
  FROM payments.invoice_status_history AS history_state
  WHERE history_state.invoice_id = authority.invoice_id
    AND history_state.invoice_version BETWEEN
      GREATEST(1::bigint, authority.invoice_version - 2)
      AND authority.invoice_version + 3
  ORDER BY history_state.invoice_version, history_state.id
  FOR UPDATE OF history_state;

  SELECT count(*) INTO history_count
  FROM payments.invoice_status_history AS history_state
  WHERE history_state.invoice_id = authority.invoice_id
    AND history_state.invoice_version IN (
      authority.invoice_version + 1,
      authority.invoice_version + 2,
      authority.invoice_version + 3
    );

  -- Families 27 through 30: downstream payment.paid effects in the frozen
  -- A15 order. Each predicate is retained even when the legal fresh set is
  -- empty.
  PERFORM attempt_state.id
  FROM webhook.delivery_attempts AS attempt_state
  JOIN webhook.deliveries AS delivery_scope
    ON delivery_scope.id = attempt_state.delivery_id
  JOIN webhook.events AS event_scope
    ON event_scope.id = delivery_scope.webhook_event_id
  WHERE event_scope.invoice_id = authority.invoice_id
    AND event_scope.event_type = 'payment.paid'
    AND attempt_state.outcome = 'IN_PROGRESS'
  ORDER BY attempt_state.id
  FOR UPDATE OF attempt_state;

  SELECT count(*) INTO attempt_count
  FROM webhook.delivery_attempts AS attempt_state
  JOIN webhook.deliveries AS delivery_scope
    ON delivery_scope.id = attempt_state.delivery_id
  JOIN webhook.events AS event_scope
    ON event_scope.id = delivery_scope.webhook_event_id
  WHERE event_scope.invoice_id = authority.invoice_id
    AND event_scope.event_type = 'payment.paid'
    AND attempt_state.outcome = 'IN_PROGRESS';

  PERFORM delivery_state.id
  FROM webhook.deliveries AS delivery_state
  JOIN webhook.events AS event_scope
    ON event_scope.id = delivery_state.webhook_event_id
  WHERE event_scope.invoice_id = authority.invoice_id
    AND event_scope.event_type = 'payment.paid'
  ORDER BY delivery_state.id
  FOR UPDATE OF delivery_state;

  SELECT count(*) INTO delivery_count_value
  FROM webhook.deliveries AS delivery_state
  JOIN webhook.events AS event_scope
    ON event_scope.id = delivery_state.webhook_event_id
  WHERE event_scope.invoice_id = authority.invoice_id
    AND event_scope.event_type = 'payment.paid';

  PERFORM outbox_state.id
  FROM infra.outbox_events AS outbox_state
  WHERE outbox_state.aggregate_type = 'INVOICE'
    AND outbox_state.aggregate_id = authority.invoice_id
    AND outbox_state.event_type = 'payment.paid'
    AND outbox_state.state <> 'PUBLISHED'
  ORDER BY outbox_state.id
  FOR UPDATE OF outbox_state;

  SELECT count(*) INTO outbox_count
  FROM infra.outbox_events AS outbox_state
  WHERE outbox_state.aggregate_type = 'INVOICE'
    AND outbox_state.aggregate_id = authority.invoice_id
    AND outbox_state.event_type = 'payment.paid'
    AND outbox_state.state <> 'PUBLISHED';

  PERFORM outbox_state.id
  FROM infra.outbox_events AS outbox_state
  WHERE outbox_state.aggregate_type = 'INVOICE'
    AND outbox_state.aggregate_id = authority.invoice_id
    AND outbox_state.aggregate_version BETWEEN
      GREATEST(1::bigint, authority.invoice_version - 2)
      AND authority.invoice_version + 3
  ORDER BY outbox_state.aggregate_version,
    outbox_state.event_type,
    outbox_state.id
  FOR UPDATE OF outbox_state;

  SELECT count(*) INTO permanent_outbox_count_value
  FROM infra.outbox_events AS outbox_state
  WHERE outbox_state.aggregate_type = 'INVOICE'
    AND outbox_state.aggregate_id = authority.invoice_id
    AND outbox_state.aggregate_version IN (
      authority.invoice_version + 1,
      authority.invoice_version + 2,
      authority.invoice_version + 3
    );

  PERFORM hold_state.id
  FROM fulfillment.holds AS hold_state
  WHERE hold_state.invoice_id = authority.invoice_id
  ORDER BY hold_state.id
  FOR UPDATE OF hold_state;

  SELECT count(*) INTO hold_count
  FROM fulfillment.holds AS hold_state
  WHERE hold_state.invoice_id = authority.invoice_id;

  -- Families 31 and 32: permanent workflow result ranges are keyed by the
  -- sealed effect identity, which only the outer owner facade may supply.
  -- These empty-range reads remain inside the same SERIALIZABLE transaction.
  PERFORM receipt_state.effect_id
  FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    .workflow_effect_receipts AS receipt_state
  WHERE receipt_state.effect_id = p_effect_id
  ORDER BY receipt_state.effect_id
  FOR UPDATE OF receipt_state;

  SELECT count(*) INTO receipt_count
  FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    .workflow_effect_receipts AS receipt_state
  WHERE receipt_state.effect_id = p_effect_id;

  PERFORM ack_state.outbox_id
  FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    .consumer_outbox_acks AS ack_state
  WHERE ack_state.effect_id = p_effect_id
  ORDER BY ack_state.outbox_id
  FOR UPDATE OF ack_state;

  SELECT count(*) INTO ack_count
  FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    .consumer_outbox_acks AS ack_state
  WHERE ack_state.effect_id = p_effect_id;

  IF allocation_count <> 0
    OR allocation_total <> 0
    OR history_count <> 0
    OR attempt_count <> 0
    OR delivery_count_value <> 0
    OR outbox_count <> 0
    OR permanent_outbox_count_value <> 0
    OR hold_count <> 0
    OR receipt_count <> 0
    OR ack_count <> 0
  THEN
    RAISE EXCEPTION 'non-fresh V28 exact-paid effect authority'
      USING ERRCODE = 'P2300';
  END IF;

  RETURN QUERY SELECT
    authority.chain_asset_id,
    authority.blockchain_transaction_id,
    authority.finality_decision_id,
    authority.wallet_id,
    authority.wallet_compliance_check_id,
    authority.store_id,
    authority.merchant_id,
    authority.payment_intent_id,
    authority.invoice_id,
    authority.reservation_id,
    authority.suffix_policy_id,
    authority.provider_group_ids,
    authority.provider_ids,
    authority.endpoint_ids,
    authority.discovery_contract_version,
    authority.discovery_provenance_transaction_id,
    authority.discovery_aggregation_id,
    authority.discovery_promotion_id,
    authority.source_a_observation_id,
    authority.source_b_observation_id,
    authority.activation_attestation_id,
    authority.activation_request_id,
    authority.pricing_currency_id,
    authority.pricing_currency_code,
    authority.pricing_amount,
    authority.payment_network,
    authority.payment_asset,
    authority.base_payment_amount,
    authority.expected_payment_amount,
    authority.base_amount_atomic,
    authority.expected_amount_atomic,
    authority.invoice_status,
    authority.funding_outcome,
    authority.invoice_version,
    authority.reservation_reserved_at,
    authority.reservation_expires_at,
    authority.reservation_reuse_after,
    authority.suffix_policy_status,
    allocation_count,
    allocation_total,
    history_count,
    attempt_count,
    delivery_count_value,
    outbox_count,
    permanent_outbox_count_value,
    hold_count,
    receipt_count,
    ack_count;
END
$function$;

REVOKE ALL ON FUNCTION
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2._lock_v28_exact_paid_effect_sets_v1(uuid,bigint,text)
FROM PUBLIC;

-- Deliberately no runtime grant, no clock decision and no Schema54 mutation.

-- END SOURCE schema57_v28_exact_paid_effect_sets_v1.sql

-- BEGIN SOURCE schema57_v28_exact_paid_v3_legacy_projection_v1.sql
-- Schema57 source unit: owner-only, replay-safe V3 to retained Schema54
-- discovery projection.  The projection is deliberately transaction-scoped:
-- it combines immutable V3 discovery provenance with the two immutable
-- finality attestations selected by the satisfied decision.  It does not
-- manufacture a second discovery authority or accept caller-supplied IDs.

SET LOCAL search_path = pg_catalog;
SET LOCAL check_function_bodies = on;
SET LOCAL ROLE w2cpay_fa_workflow_owner;

CREATE FUNCTION
w2cpay_finality_anchor_witness_workflow_authority_pg_v2._ensure_v28_exact_paid_v3_legacy_projection_v1(
  p_invoice_id uuid,
  p_expected_invoice_version bigint
)
RETURNS TABLE(
  projection_status text,
  discovery_batch_id uuid,
  projection_inserted boolean
)
LANGUAGE plpgsql
VOLATILE
STRICT
SECURITY DEFINER
SET search_path = pg_catalog
SET TimeZone = 'UTC'
SET row_security = on
AS $function$
DECLARE
  locator record;
  transaction_row record;
  provenance_row record;
  aggregation_row record;
  promotion_row record;
  cursor_row record;
  cohort_row record;
  source_a record;
  source_b record;
  block_evidence jsonb;
  legacy_parent_block_hash text;
  existing_batch_ids uuid[];
  derived_cohort_id uuid;
  derived_batch_id uuid;
  independence_evidence bytea;
  independence_checked_at timestamptz;
  independence_valid_until timestamptz;
  projection_recorded_at timestamptz;
  source_a_batch_fingerprint bytea;
  source_b_batch_fingerprint bytea;
  source_a_block_fingerprint bytea;
  source_b_block_fingerprint bytea;
  source_a_event_fingerprint bytea;
  source_b_event_fingerprint bytea;
  replay_scope_fingerprint bytea;
  comparison_fingerprint bytea;
  batch_fingerprint bytea;
  inserted_rows bigint := 0;
BEGIN
  IF pg_catalog.current_setting('transaction_isolation') <> 'serializable'
    OR p_expected_invoice_version < 0
  THEN
    RAISE EXCEPTION 'invalid V28 V3 legacy projection transaction'
      USING ERRCODE = '25001';
  END IF;

  SELECT * INTO STRICT locator
  FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    ._pre_read_v28_exact_paid_money_locator_v1(
      p_invoice_id,
      p_expected_invoice_version
    );

  SELECT
    transaction_state.id,
    transaction_state.chain_asset_id,
    transaction_state.txid,
    transaction_state.event_index,
    transaction_state.block_number,
    transaction_state.block_hash,
    transaction_state.block_timestamp,
    transaction_state.token_contract,
    transaction_state.from_address,
    transaction_state.to_address,
    transaction_state.from_address_canonical,
    transaction_state.to_address_canonical,
    transaction_state.amount_atomic,
    transaction_state.discovery_contract_version,
    transaction_state.discovery_event_fingerprint_sha256,
    transaction_state.canonical_evidence_digest_sha256,
    asset_state.contract_address_canonical
  INTO STRICT transaction_row
  FROM chain.blockchain_transactions AS transaction_state
  JOIN chain.chain_assets AS asset_state
    ON asset_state.id = transaction_state.chain_asset_id
  WHERE transaction_state.id = locator.blockchain_transaction_id;

  IF transaction_row.discovery_contract_version <> 3 THEN
    RETURN QUERY SELECT
      'NOT_REQUIRED'::text,
      NULL::uuid,
      false;
    RETURN;
  END IF;

  -- A retained legacy projection, if present, is immutable.  Reuse it rather
  -- than forcing the deterministic V3 projection identity onto older data.
  SELECT pg_catalog.array_agg(candidate.batch_id ORDER BY candidate.batch_id)
  INTO existing_batch_ids
  FROM (
    SELECT event_state.batch_id
    FROM chain.chain_dual_discovery_event_decisions AS event_state
    JOIN chain.chain_dual_discovery_batches AS batch_state
      ON batch_state.batch_id = event_state.batch_id
    WHERE event_state.blockchain_transaction_id = transaction_row.id
      AND event_state.txid = transaction_row.txid
      AND event_state.event_index = transaction_row.event_index
      AND event_state.observation_status = 'SHARED'
      AND event_state.fact_fingerprint_sha256 =
        transaction_row.discovery_event_fingerprint_sha256
      AND batch_state.outcome_status = 'COMMITTED'
      AND batch_state.comparison_status = 'AGREED'
    ORDER BY batch_state.recorded_at DESC, batch_state.batch_id DESC
    LIMIT 2
  ) AS candidate;

  IF COALESCE(pg_catalog.cardinality(existing_batch_ids), 0) > 1 THEN
    RAISE EXCEPTION 'ambiguous retained V3 legacy projection'
      USING ERRCODE = 'P2300';
  ELSIF COALESCE(pg_catalog.cardinality(existing_batch_ids), 0) = 1 THEN
    RETURN QUERY SELECT
      'EXISTING'::text,
      existing_batch_ids[1],
      false;
    RETURN;
  END IF;

  -- Serialize all projectors for the same immutable transaction before the
  -- shared Schema54 cursor.  The final exact-paid money lock is acquired only
  -- after this helper returns, preserving cursor-before-money lock order.
  PERFORM pg_catalog.pg_advisory_xact_lock(
    pg_catalog.hashtextextended(
      'w2cpay-v28-v3-legacy-projection:' || transaction_row.id::text,
      0
    )
  );

  SELECT
    cursor_state.id,
    cursor_state.discovery_cohort_id,
    cursor_state.discovery_cohort_config_version,
    cursor_state.version
  INTO STRICT cursor_row
  FROM chain.chain_scan_cursors AS cursor_state
  WHERE cursor_state.chain_asset_id = transaction_row.chain_asset_id
    AND cursor_state.scanner_name = 'TRON_USDT_DUAL_RECEIPTS_V2'
  ORDER BY cursor_state.id
  FOR UPDATE OF cursor_state;

  SELECT
    provenance.blockchain_transaction_id,
    provenance.aggregation_id,
    provenance.source_a_observation_id,
    provenance.source_b_observation_id,
    provenance.canonical_evidence_sha256,
    provenance.activation_attestation_id,
    provenance.activation_attribution
  INTO STRICT provenance_row
  FROM chain.chain_discovery_transaction_provenance_v1 AS provenance
  WHERE provenance.blockchain_transaction_id = transaction_row.id;

  SELECT
    aggregation.id,
    aggregation.chain_asset_id,
    aggregation.source_a_observation_id,
    aggregation.source_b_observation_id,
    aggregation.status,
    aggregation.result_sha256,
    aggregation.committed_at
  INTO STRICT aggregation_row
  FROM chain.chain_discovery_aggregations_v3 AS aggregation
  WHERE aggregation.id = provenance_row.aggregation_id;

  SELECT
    promotion.id,
    promotion.aggregation_id,
    promotion.lease_generation,
    promotion.status,
    promotion.result_sha256,
    promotion.promoted_at,
    promotion.activation_attestation_id
  INTO STRICT promotion_row
  FROM chain.chain_discovery_promotions_v1 AS promotion
  WHERE promotion.aggregation_id = aggregation_row.id;

  -- Normalize source slots by provider-group UUID, matching the Schema54
  -- cohort invariant, while retaining each source's exact V3 observation.
  SELECT
    evidence.provider_group_id,
    attestation.provider_group_config_version,
    attestation.provider_id,
    attestation.provider_config_version,
    attestation.endpoint_id,
    attestation.endpoint_config_version,
    attestation.operator_key_snapshot,
    attestation.trust_domain_snapshot,
    attestation.network_identity,
    attestation.provider_head_number,
    attestation.provider_head_hash,
    attestation.solidified_head_number,
    attestation.solidified_head_hash,
    attestation.content_fingerprint_sha256,
    attestation.raw_response_sha256,
    attestation.received_at,
    endpoint.host,
    endpoint.port,
    observation.id AS observation_id,
    observation.provider_manifest_id,
    observation.payload_sha256,
    observation.manifest,
    observation.events,
    manifest.approved_at AS manifest_approved_at,
    manifest.valid_until AS manifest_valid_until
  INTO STRICT source_a
  FROM chain.chain_finality_decision_evidence AS evidence
  JOIN chain.chain_finality_attestations AS attestation
    ON attestation.id = evidence.attestation_id
   AND attestation.blockchain_transaction_id = transaction_row.id
   AND attestation.provider_group_id = evidence.provider_group_id
  JOIN chain.chain_provider_endpoints AS endpoint
    ON endpoint.id = attestation.endpoint_id
   AND endpoint.provider_id = attestation.provider_id
  JOIN chain.chain_discovery_observations_v3 AS observation
    ON observation.id IN (
      aggregation_row.source_a_observation_id,
      aggregation_row.source_b_observation_id
    )
   AND observation.provider_group_id = evidence.provider_group_id
  JOIN chain.chain_provider_manifests AS manifest
    ON manifest.id = observation.provider_manifest_id
   AND manifest.provider_group_id = evidence.provider_group_id
  WHERE evidence.decision_id = locator.finality_decision_id
    AND attestation.observation_result = 'PRESENT'
    AND attestation.receipt_success
    AND evidence.event_fingerprint_sha256 =
      transaction_row.discovery_event_fingerprint_sha256
  ORDER BY evidence.provider_group_id
  LIMIT 1;

  SELECT
    evidence.provider_group_id,
    attestation.provider_group_config_version,
    attestation.provider_id,
    attestation.provider_config_version,
    attestation.endpoint_id,
    attestation.endpoint_config_version,
    attestation.operator_key_snapshot,
    attestation.trust_domain_snapshot,
    attestation.network_identity,
    attestation.provider_head_number,
    attestation.provider_head_hash,
    attestation.solidified_head_number,
    attestation.solidified_head_hash,
    attestation.content_fingerprint_sha256,
    attestation.raw_response_sha256,
    attestation.received_at,
    endpoint.host,
    endpoint.port,
    observation.id AS observation_id,
    observation.provider_manifest_id,
    observation.payload_sha256,
    observation.manifest,
    observation.events,
    manifest.approved_at AS manifest_approved_at,
    manifest.valid_until AS manifest_valid_until
  INTO STRICT source_b
  FROM chain.chain_finality_decision_evidence AS evidence
  JOIN chain.chain_finality_attestations AS attestation
    ON attestation.id = evidence.attestation_id
   AND attestation.blockchain_transaction_id = transaction_row.id
   AND attestation.provider_group_id = evidence.provider_group_id
  JOIN chain.chain_provider_endpoints AS endpoint
    ON endpoint.id = attestation.endpoint_id
   AND endpoint.provider_id = attestation.provider_id
  JOIN chain.chain_discovery_observations_v3 AS observation
    ON observation.id IN (
      aggregation_row.source_a_observation_id,
      aggregation_row.source_b_observation_id
    )
   AND observation.provider_group_id = evidence.provider_group_id
  JOIN chain.chain_provider_manifests AS manifest
    ON manifest.id = observation.provider_manifest_id
   AND manifest.provider_group_id = evidence.provider_group_id
  WHERE evidence.decision_id = locator.finality_decision_id
    AND attestation.observation_result = 'PRESENT'
    AND attestation.receipt_success
    AND evidence.event_fingerprint_sha256 =
      transaction_row.discovery_event_fingerprint_sha256
  ORDER BY evidence.provider_group_id
  OFFSET 1 LIMIT 1;

  SELECT item.value INTO STRICT block_evidence
  FROM pg_catalog.jsonb_array_elements(source_a.manifest -> 'blocks') AS item
  WHERE (item.value ->> 'number')::bigint = transaction_row.block_number;

  IF provenance_row.blockchain_transaction_id <> transaction_row.id
    OR provenance_row.source_a_observation_id =
      provenance_row.source_b_observation_id
    OR provenance_row.activation_attribution <> 'EXACT'
    OR provenance_row.activation_attestation_id IS NULL
    OR provenance_row.canonical_evidence_sha256 <>
      transaction_row.canonical_evidence_digest_sha256
    OR aggregation_row.chain_asset_id <> transaction_row.chain_asset_id
    OR aggregation_row.status <> 'COMMITTED'
    OR aggregation_row.committed_at IS NULL
    OR aggregation_row.result_sha256 IS NULL
    OR promotion_row.aggregation_id <> aggregation_row.id
    OR promotion_row.status <> 'PROMOTED'
    OR promotion_row.promoted_at IS NULL
    OR promotion_row.result_sha256 IS NULL
    OR promotion_row.activation_attestation_id <>
      provenance_row.activation_attestation_id
    OR source_a.provider_group_id >= source_b.provider_group_id
    OR source_a.provider_id = source_b.provider_id
    OR source_a.endpoint_id = source_b.endpoint_id
    OR source_a.operator_key_snapshot = source_b.operator_key_snapshot
    OR source_a.trust_domain_snapshot = source_b.trust_domain_snapshot
    OR source_a.network_identity <> source_b.network_identity
    OR source_a.network_identity <>
      'TRON/mainnet#7000000/' ||
      '00000000006acfc007dc3ec1d8022c1388268ce7bbd836015558103ee4fb75b5'
    OR source_a.manifest <> source_b.manifest
    OR source_a.events <> source_b.events
    OR NOT EXISTS (
      SELECT 1
      FROM pg_catalog.jsonb_array_elements(
        source_a.events -> 'transfers'
      ) AS item
      WHERE item.value ->> 'txid' = transaction_row.txid
        AND (item.value ->> 'event_index')::integer =
          transaction_row.event_index
        AND (item.value ->> 'block_number')::bigint =
          transaction_row.block_number
    )
    OR block_evidence ->> 'hash' <> transaction_row.block_hash
    OR (block_evidence ->> 'timestamp')::timestamptz <>
      transaction_row.block_timestamp
    OR (block_evidence ->> 'parent_hash') !~ '^[0-9a-f]{64}$'
    OR source_a.solidified_head_number < transaction_row.block_number
    OR source_b.solidified_head_number < transaction_row.block_number
  THEN
    RAISE EXCEPTION 'invalid V28 V3 legacy projection evidence'
      USING ERRCODE = 'P2300';
  END IF;

  -- Schema54 requires the first eight parent-hash bytes to encode height.
  -- V3 does not make that representation part of its first-block contract,
  -- so retain the V3 parent suffix and normalize only the legacy height
  -- prefix inside this explicitly namespaced compatibility projection.
  legacy_parent_block_hash := pg_catalog.encode(
    pg_catalog.int8send(transaction_row.block_number - 1) ||
    pg_catalog.substr(
      pg_catalog.decode(block_evidence ->> 'parent_hash', 'hex'),
      9,
      24
    ),
    'hex'
  );

  derived_cohort_id := transaction_row.chain_asset_id;
  derived_batch_id := transaction_row.id;
  independence_checked_at := GREATEST(
    source_a.manifest_approved_at,
    source_b.manifest_approved_at
  );
  independence_valid_until := LEAST(
    source_a.manifest_valid_until,
    source_b.manifest_valid_until,
    independence_checked_at + interval '180 days'
  );
  projection_recorded_at := GREATEST(
    aggregation_row.committed_at,
    promotion_row.promoted_at,
    source_a.received_at,
    source_b.received_at
  );

  IF independence_checked_at <= '1970-01-01 00:00:00+00'::timestamptz
    OR independence_valid_until <= independence_checked_at
    OR projection_recorded_at > independence_valid_until
  THEN
    RAISE EXCEPTION 'expired V28 V3 legacy projection evidence'
      USING ERRCODE = 'P2300';
  END IF;

  independence_evidence := public.digest(
    pg_catalog.convert_to(
      'W2CPAY_V28_V3_LEGACY_INDEPENDENCE_V1',
      'UTF8'
    ) || pg_catalog.uuid_send(source_a.provider_manifest_id) ||
    pg_catalog.uuid_send(source_b.provider_manifest_id) ||
    pg_catalog.uuid_send(source_a.provider_group_id) ||
    pg_catalog.uuid_send(source_b.provider_group_id),
    'sha256'
  );
  source_a_batch_fingerprint := public.digest(
    pg_catalog.convert_to('W2CPAY_V28_V3_LEGACY_SOURCE_A_V1', 'UTF8') ||
    source_a.payload_sha256 || source_a.content_fingerprint_sha256,
    'sha256'
  );
  source_b_batch_fingerprint := public.digest(
    pg_catalog.convert_to('W2CPAY_V28_V3_LEGACY_SOURCE_B_V1', 'UTF8') ||
    source_b.payload_sha256 || source_b.content_fingerprint_sha256,
    'sha256'
  );
  source_a_block_fingerprint := public.digest(
    pg_catalog.convert_to('W2CPAY_V28_V3_LEGACY_BLOCK_A_V1', 'UTF8') ||
    source_a_batch_fingerprint ||
    transaction_row.discovery_event_fingerprint_sha256,
    'sha256'
  );
  source_b_block_fingerprint := public.digest(
    pg_catalog.convert_to('W2CPAY_V28_V3_LEGACY_BLOCK_B_V1', 'UTF8') ||
    source_b_batch_fingerprint ||
    transaction_row.discovery_event_fingerprint_sha256,
    'sha256'
  );
  source_a_event_fingerprint := public.digest(
    pg_catalog.convert_to('W2CPAY_V28_V3_LEGACY_EVENT_A_V1', 'UTF8') ||
    source_a_batch_fingerprint ||
    transaction_row.discovery_event_fingerprint_sha256,
    'sha256'
  );
  source_b_event_fingerprint := public.digest(
    pg_catalog.convert_to('W2CPAY_V28_V3_LEGACY_EVENT_B_V1', 'UTF8') ||
    source_b_batch_fingerprint ||
    transaction_row.discovery_event_fingerprint_sha256,
    'sha256'
  );
  replay_scope_fingerprint := public.digest(
    pg_catalog.convert_to('W2CPAY_V28_V3_LEGACY_REPLAY_SCOPE_V1', 'UTF8') ||
    pg_catalog.uuid_send(aggregation_row.id) ||
    pg_catalog.uuid_send(transaction_row.id),
    'sha256'
  );
  comparison_fingerprint := public.digest(
    pg_catalog.convert_to('W2CPAY_V28_V3_LEGACY_COMPARISON_V1', 'UTF8') ||
    aggregation_row.result_sha256 ||
    transaction_row.discovery_event_fingerprint_sha256,
    'sha256'
  );
  batch_fingerprint := public.digest(
    pg_catalog.convert_to('W2CPAY_V28_V3_LEGACY_BATCH_V1', 'UTF8') ||
    promotion_row.result_sha256 || comparison_fingerprint ||
    pg_catalog.uuid_send(transaction_row.id),
    'sha256'
  );

  INSERT INTO chain.chain_discovery_cohorts (
    id, chain_asset_id, scanner_name,
    source_a_provider_group_id, source_a_provider_group_config_version,
    source_b_provider_group_id, source_b_provider_group_config_version,
    independence_evidence_sha256, independence_checked_at,
    independence_valid_until, status, status_reason_code,
    config_version, created_at, updated_at
  ) VALUES (
    derived_cohort_id, transaction_row.chain_asset_id,
    'TRON_USDT_DUAL_RECEIPTS_V2',
    source_a.provider_group_id, source_a.provider_group_config_version,
    source_b.provider_group_id, source_b.provider_group_config_version,
    independence_evidence, independence_checked_at,
    independence_valid_until, 'ACTIVE', NULL,
    1, projection_recorded_at, projection_recorded_at
  )
  ON CONFLICT (chain_asset_id, scanner_name) DO NOTHING;

  SELECT
    cohort.id,
    cohort.source_a_provider_group_id,
    cohort.source_a_provider_group_config_version,
    cohort.source_b_provider_group_id,
    cohort.source_b_provider_group_config_version,
    cohort.independence_evidence_sha256,
    cohort.independence_checked_at,
    cohort.independence_valid_until,
    cohort.status,
    cohort.config_version
  INTO STRICT cohort_row
  FROM chain.chain_discovery_cohorts AS cohort
  WHERE cohort.chain_asset_id = transaction_row.chain_asset_id
    AND cohort.scanner_name = 'TRON_USDT_DUAL_RECEIPTS_V2';

  IF cohort_row.source_a_provider_group_id <> source_a.provider_group_id
    OR cohort_row.source_a_provider_group_config_version < 1
    OR cohort_row.source_b_provider_group_id <> source_b.provider_group_id
    OR cohort_row.source_b_provider_group_config_version < 1
    OR cohort_row.status <> 'ACTIVE'
    OR projection_recorded_at > cohort_row.independence_valid_until
  THEN
    RAISE EXCEPTION 'incompatible V28 V3 legacy projection cohort'
      USING ERRCODE = 'P2300';
  END IF;

  IF cursor_row.discovery_cohort_id IS NULL THEN
    UPDATE chain.chain_scan_cursors
    SET discovery_cohort_id = cohort_row.id,
      discovery_cohort_config_version = cohort_row.config_version,
      version = cursor_row.version + 1,
      updated_at = projection_recorded_at
    WHERE id = cursor_row.id
      AND discovery_cohort_id IS NULL
      AND version = cursor_row.version;

    IF NOT FOUND THEN
      RAISE EXCEPTION 'lost V28 V3 legacy projection cursor race'
        USING ERRCODE = '40001';
    END IF;
  ELSIF cursor_row.discovery_cohort_id <> cohort_row.id
    OR cursor_row.discovery_cohort_config_version <> cohort_row.config_version
  THEN
    RAISE EXCEPTION 'incompatible V28 V3 legacy projection cursor'
      USING ERRCODE = 'P2300';
  END IF;

  INSERT INTO chain.chain_dual_discovery_batches (
    batch_id, cursor_id, chain_asset_id, lease_generation,
    discovery_cohort_id, discovery_cohort_config_version,
    independence_evidence_sha256, independence_checked_at,
    independence_valid_until, network_identity,
    scan_from_block, scan_through_block, manifest_block_count,
    source_a_provider_group_id, source_a_provider_group_config_version,
    source_a_operator_key_snapshot, source_a_trust_domain_snapshot,
    source_a_provider_id, source_a_provider_config_version,
    source_a_endpoint_id, source_a_endpoint_config_version,
    source_a_endpoint_authority_snapshot,
    source_a_latest_block, source_a_latest_block_hash,
    source_a_solidified_block, source_a_solidified_block_hash,
    source_a_event_count, source_a_observation_fingerprint_sha256,
    source_b_provider_group_id, source_b_provider_group_config_version,
    source_b_operator_key_snapshot, source_b_trust_domain_snapshot,
    source_b_provider_id, source_b_provider_config_version,
    source_b_endpoint_id, source_b_endpoint_config_version,
    source_b_endpoint_authority_snapshot,
    source_b_latest_block, source_b_latest_block_hash,
    source_b_solidified_block, source_b_solidified_block_hash,
    source_b_event_count, source_b_observation_fingerprint_sha256,
    union_event_count, shared_event_count,
    source_a_only_event_count, source_b_only_event_count,
    diverged_block_count, inserted_transaction_count,
    replayed_transaction_count, initialized_probe_count,
    outcome_status, comparison_status, committed_next_block_number,
    replay_scope_fingerprint_sha256, comparison_fingerprint_sha256,
    batch_fingerprint_sha256, recorded_at
  ) VALUES (
    derived_batch_id, cursor_row.id, transaction_row.chain_asset_id,
    GREATEST(promotion_row.lease_generation, 1),
    cohort_row.id, cohort_row.config_version,
    cohort_row.independence_evidence_sha256,
    cohort_row.independence_checked_at,
    cohort_row.independence_valid_until,
    source_a.network_identity,
    transaction_row.block_number, transaction_row.block_number, 1,
    source_a.provider_group_id, source_a.provider_group_config_version,
    source_a.operator_key_snapshot, source_a.trust_domain_snapshot,
    source_a.provider_id, source_a.provider_config_version,
    source_a.endpoint_id, source_a.endpoint_config_version,
    pg_catalog.lower(pg_catalog.format('%s:%s', source_a.host, source_a.port)),
    source_a.provider_head_number, source_a.provider_head_hash,
    source_a.solidified_head_number, source_a.solidified_head_hash,
    1, source_a_batch_fingerprint,
    source_b.provider_group_id, source_b.provider_group_config_version,
    source_b.operator_key_snapshot, source_b.trust_domain_snapshot,
    source_b.provider_id, source_b.provider_config_version,
    source_b.endpoint_id, source_b.endpoint_config_version,
    pg_catalog.lower(pg_catalog.format('%s:%s', source_b.host, source_b.port)),
    source_b.provider_head_number, source_b.provider_head_hash,
    source_b.solidified_head_number, source_b.solidified_head_hash,
    1, source_b_batch_fingerprint,
    1, 1, 0, 0, 0, 0, 1, 0,
    'COMMITTED', 'AGREED', transaction_row.block_number + 1,
    replay_scope_fingerprint, comparison_fingerprint,
    batch_fingerprint, projection_recorded_at
  )
  ON CONFLICT (batch_id) DO NOTHING;
  GET DIAGNOSTICS inserted_rows = ROW_COUNT;

  INSERT INTO chain.chain_dual_discovery_block_observations (
    batch_id, source_slot,
    provider_group_id, provider_group_config_version,
    operator_key_snapshot, trust_domain_snapshot,
    provider_id, provider_config_version,
    endpoint_id, endpoint_config_version,
    endpoint_authority_snapshot,
    provider_latest_block, provider_latest_block_hash,
    provider_solidified_block, provider_solidified_block_hash,
    block_number, block_hash, parent_block_hash, block_timestamp,
    transaction_count, receipt_count, page_count, complete,
    event_set_fingerprint_sha256, comparison_status,
    raw_response_digest_sha256, observation_fingerprint_sha256,
    created_at
  ) VALUES
  (
    derived_batch_id, 'A',
    source_a.provider_group_id, source_a.provider_group_config_version,
    source_a.operator_key_snapshot, source_a.trust_domain_snapshot,
    source_a.provider_id, source_a.provider_config_version,
    source_a.endpoint_id, source_a.endpoint_config_version,
    pg_catalog.lower(pg_catalog.format('%s:%s', source_a.host, source_a.port)),
    source_a.provider_head_number, source_a.provider_head_hash,
    source_a.solidified_head_number, source_a.solidified_head_hash,
    transaction_row.block_number, transaction_row.block_hash,
    legacy_parent_block_hash, transaction_row.block_timestamp,
    1, 1, 1, true,
    transaction_row.discovery_event_fingerprint_sha256, 'AGREED',
    source_a.raw_response_sha256, source_a_block_fingerprint,
    projection_recorded_at
  ),
  (
    derived_batch_id, 'B',
    source_b.provider_group_id, source_b.provider_group_config_version,
    source_b.operator_key_snapshot, source_b.trust_domain_snapshot,
    source_b.provider_id, source_b.provider_config_version,
    source_b.endpoint_id, source_b.endpoint_config_version,
    pg_catalog.lower(pg_catalog.format('%s:%s', source_b.host, source_b.port)),
    source_b.provider_head_number, source_b.provider_head_hash,
    source_b.solidified_head_number, source_b.solidified_head_hash,
    transaction_row.block_number, transaction_row.block_hash,
    legacy_parent_block_hash, transaction_row.block_timestamp,
    1, 1, 1, true,
    transaction_row.discovery_event_fingerprint_sha256, 'AGREED',
    source_b.raw_response_sha256, source_b_block_fingerprint,
    projection_recorded_at
  )
  ON CONFLICT (batch_id, source_slot, block_number) DO NOTHING;

  INSERT INTO chain.chain_dual_discovery_event_observations (
    batch_id, source_slot, blockchain_transaction_id,
    provider_group_id, provider_group_config_version,
    operator_key_snapshot, trust_domain_snapshot,
    provider_id, provider_config_version,
    endpoint_id, endpoint_config_version,
    endpoint_authority_snapshot,
    txid, event_index, block_number, block_hash, block_timestamp,
    token_contract, token_contract_canonical,
    from_address, to_address,
    from_address_canonical, to_address_canonical,
    amount_atomic, raw_response_digest_sha256,
    fact_fingerprint_sha256, observation_fingerprint_sha256,
    created_at
  ) VALUES
  (
    derived_batch_id, 'A', transaction_row.id,
    source_a.provider_group_id, source_a.provider_group_config_version,
    source_a.operator_key_snapshot, source_a.trust_domain_snapshot,
    source_a.provider_id, source_a.provider_config_version,
    source_a.endpoint_id, source_a.endpoint_config_version,
    pg_catalog.lower(pg_catalog.format('%s:%s', source_a.host, source_a.port)),
    transaction_row.txid, transaction_row.event_index,
    transaction_row.block_number, transaction_row.block_hash,
    transaction_row.block_timestamp, transaction_row.token_contract,
    transaction_row.contract_address_canonical,
    transaction_row.from_address, transaction_row.to_address,
    transaction_row.from_address_canonical,
    transaction_row.to_address_canonical,
    transaction_row.amount_atomic, source_a.raw_response_sha256,
    transaction_row.discovery_event_fingerprint_sha256,
    source_a_event_fingerprint, projection_recorded_at
  ),
  (
    derived_batch_id, 'B', transaction_row.id,
    source_b.provider_group_id, source_b.provider_group_config_version,
    source_b.operator_key_snapshot, source_b.trust_domain_snapshot,
    source_b.provider_id, source_b.provider_config_version,
    source_b.endpoint_id, source_b.endpoint_config_version,
    pg_catalog.lower(pg_catalog.format('%s:%s', source_b.host, source_b.port)),
    transaction_row.txid, transaction_row.event_index,
    transaction_row.block_number, transaction_row.block_hash,
    transaction_row.block_timestamp, transaction_row.token_contract,
    transaction_row.contract_address_canonical,
    transaction_row.from_address, transaction_row.to_address,
    transaction_row.from_address_canonical,
    transaction_row.to_address_canonical,
    transaction_row.amount_atomic, source_b.raw_response_sha256,
    transaction_row.discovery_event_fingerprint_sha256,
    source_b_event_fingerprint, projection_recorded_at
  )
  ON CONFLICT (batch_id, source_slot, txid, event_index) DO NOTHING;

  INSERT INTO chain.chain_dual_discovery_event_decisions (
    batch_id, blockchain_transaction_id, txid, event_index,
    observation_status,
    source_a_observation_fingerprint_sha256,
    source_b_observation_fingerprint_sha256,
    fact_fingerprint_sha256, created_at
  ) VALUES (
    derived_batch_id, transaction_row.id,
    transaction_row.txid, transaction_row.event_index,
    'SHARED', source_a_event_fingerprint, source_b_event_fingerprint,
    transaction_row.discovery_event_fingerprint_sha256,
    projection_recorded_at
  )
  ON CONFLICT (batch_id, txid, event_index) DO NOTHING;

  IF NOT EXISTS (
    SELECT 1
    FROM chain.chain_dual_discovery_batches AS batch_state
    JOIN chain.chain_dual_discovery_block_observations AS block_a
      ON block_a.batch_id = batch_state.batch_id
     AND block_a.source_slot = 'A'
     AND block_a.block_number = transaction_row.block_number
     AND block_a.observation_fingerprint_sha256 =
       source_a_block_fingerprint
    JOIN chain.chain_dual_discovery_block_observations AS block_b
      ON block_b.batch_id = batch_state.batch_id
     AND block_b.source_slot = 'B'
     AND block_b.block_number = transaction_row.block_number
     AND block_b.observation_fingerprint_sha256 =
       source_b_block_fingerprint
    JOIN chain.chain_dual_discovery_event_observations AS event_a
      ON event_a.batch_id = batch_state.batch_id
     AND event_a.source_slot = 'A'
     AND event_a.blockchain_transaction_id = transaction_row.id
     AND event_a.observation_fingerprint_sha256 =
       source_a_event_fingerprint
    JOIN chain.chain_dual_discovery_event_observations AS event_b
      ON event_b.batch_id = batch_state.batch_id
     AND event_b.source_slot = 'B'
     AND event_b.blockchain_transaction_id = transaction_row.id
     AND event_b.observation_fingerprint_sha256 =
       source_b_event_fingerprint
    JOIN chain.chain_dual_discovery_event_decisions AS decision_state
      ON decision_state.batch_id = batch_state.batch_id
     AND decision_state.blockchain_transaction_id = transaction_row.id
     AND decision_state.source_a_observation_fingerprint_sha256 =
       source_a_event_fingerprint
     AND decision_state.source_b_observation_fingerprint_sha256 =
       source_b_event_fingerprint
    WHERE batch_state.batch_id = derived_batch_id
      AND batch_state.cursor_id = cursor_row.id
      AND batch_state.chain_asset_id = transaction_row.chain_asset_id
      AND batch_state.discovery_cohort_id = cohort_row.id
      AND batch_state.outcome_status = 'COMMITTED'
      AND batch_state.comparison_status = 'AGREED'
      AND batch_state.comparison_fingerprint_sha256 =
        comparison_fingerprint
      AND batch_state.batch_fingerprint_sha256 = batch_fingerprint
  ) THEN
    RAISE EXCEPTION 'conflicting V28 V3 legacy projection replay'
      USING ERRCODE = 'P2300';
  END IF;

  RETURN QUERY SELECT
    CASE WHEN inserted_rows = 1 THEN 'PROJECTED' ELSE 'REPLAYED' END,
    derived_batch_id,
    inserted_rows = 1;
END
$function$;

REVOKE ALL ON FUNCTION
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2._ensure_v28_exact_paid_v3_legacy_projection_v1(uuid,bigint)
FROM PUBLIC;

-- Deliberately no runtime grant.  The sole exact-paid facade will invoke this
-- unit before acquiring the frozen money lock chain.

-- END SOURCE schema57_v28_exact_paid_v3_legacy_projection_v1.sql

-- BEGIN SOURCE schema57_v28_exact_paid_post_lock_decision_v1.sql
-- Schema57 source unit: V28 exact-paid post-lock evidence supplement and sole
-- owner clock. All mutable row and fresh-set locks are already held when this
-- unit rereads revocation/contradiction ranges and evaluates validity.

SET LOCAL search_path = pg_catalog;
SET LOCAL check_function_bodies = on;
SET LOCAL ROLE w2cpay_fa_workflow_owner;

CREATE FUNCTION
w2cpay_finality_anchor_witness_workflow_authority_pg_v2._decide_v28_exact_paid_post_lock_v1(
  p_invoice_id uuid,
  p_expected_invoice_version bigint,
  p_effect_id text
)
RETURNS TABLE(
  decision text,
  owner_time timestamptz,
  chain_asset_id uuid,
  blockchain_transaction_id uuid,
  finality_decision_id uuid,
  wallet_id uuid,
  wallet_compliance_check_id uuid,
  store_id uuid,
  merchant_id uuid,
  payment_intent_id uuid,
  invoice_id uuid,
  reservation_id uuid,
  discovery_provenance_transaction_id uuid,
  discovery_aggregation_id uuid,
  discovery_promotion_id uuid,
  discovery_batch_id uuid,
  match_evidence_sha256 bytea,
  activation_attestation_id uuid,
  activation_request_id uuid,
  expected_amount_atomic numeric,
  invoice_version bigint,
  workflow_receipt_count bigint,
  consumer_ack_count bigint,
  quorum_evidence_count bigint,
  contradictory_attestation_count bigint,
  manifest_revocation_count bigint,
  activation_revocation_count bigint,
  competing_activation_count bigint,
  same_pair_revocation_count bigint
)
LANGUAGE plpgsql
VOLATILE
STRICT
SECURITY DEFINER
SET search_path = pg_catalog
SET TimeZone = 'UTC'
SET row_security = on
AS $function$
DECLARE
  authority record;
  transaction_row record;
  decision_row record;
  policy_row record;
  observation_a record;
  observation_b record;
  manifest_a record;
  manifest_b record;
  activation_attestation record;
  activation_request record;
  compliance_row record;
  legacy_discovery record;
  legacy_match_evidence bytea;
  quorum_count bigint;
  quorum_group_count bigint;
  quorum_attestation_count bigint;
  invalid_quorum_count bigint;
  contradiction_count bigint;
  manifest_revocations bigint;
  activation_revocations bigint;
  competing_activations bigint;
  pair_revocations bigint;
  owner_clock timestamptz;
  result_decision text := 'CONTAINMENT_REQUIRED';
BEGIN
  SELECT * INTO STRICT authority
  FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    ._lock_v28_exact_paid_effect_sets_v1(
      p_invoice_id,
      p_expected_invoice_version,
      p_effect_id
    );

  SELECT
    transaction_state.txid,
    transaction_state.event_index,
    transaction_state.block_number,
    transaction_state.block_timestamp,
    transaction_state.discovery_event_fingerprint_sha256
  INTO STRICT transaction_row
  FROM chain.blockchain_transactions AS transaction_state
  WHERE transaction_state.id = authority.blockchain_transaction_id;

  SELECT
    decision_state.decided_at,
    decision_state.agreed_event_fingerprint_sha256
  INTO STRICT decision_row
  FROM chain.chain_finality_decisions AS decision_state
  WHERE decision_state.id = authority.finality_decision_id;

  SELECT policy_state.not_found_solidified_margin_blocks
  INTO STRICT policy_row
  FROM chain.chain_finality_policies AS policy_state
  WHERE policy_state.chain_asset_id = authority.chain_asset_id;

  -- A24 quorum reread: every selected evidence row must still bind its current
  -- provider topology and the agreed transaction fingerprint.
  SELECT
    count(*),
    count(DISTINCT evidence.provider_group_id),
    count(DISTINCT evidence.attestation_id),
    count(*) FILTER (WHERE
      evidence.blockchain_transaction_id <>
        authority.blockchain_transaction_id
      OR attestation.blockchain_transaction_id <>
        authority.blockchain_transaction_id
      OR attestation.provider_group_id <> evidence.provider_group_id
      OR attestation.provider_group_config_version <> provider_group.config_version
      OR attestation.provider_id <> provider.id
      OR attestation.provider_config_version <> provider.config_version
      OR attestation.endpoint_id <> endpoint.id
      OR attestation.endpoint_config_version <> endpoint.config_version
      OR attestation.observation_result <> 'PRESENT'
      OR attestation.receipt_success IS DISTINCT FROM true
      OR evidence.event_fingerprint_sha256 <>
        decision_row.agreed_event_fingerprint_sha256
      OR attestation.event_fingerprint_sha256 <>
        decision_row.agreed_event_fingerprint_sha256
      OR attestation.valid_until < decision_row.decided_at
      OR provider_group.status <> 'ACTIVE'
      OR provider.status <> 'ACTIVE'
      OR endpoint.status <> 'ACTIVE'
    )
  INTO
    quorum_count,
    quorum_group_count,
    quorum_attestation_count,
    invalid_quorum_count
  FROM chain.chain_finality_decision_evidence AS evidence
  JOIN chain.chain_finality_attestations AS attestation
    ON attestation.id = evidence.attestation_id
  JOIN chain.chain_provider_groups AS provider_group
    ON provider_group.id = evidence.provider_group_id
  JOIN chain.chain_providers AS provider
    ON provider.id = attestation.provider_id
  JOIN chain.chain_provider_endpoints AS endpoint
    ON endpoint.id = attestation.endpoint_id
  WHERE evidence.decision_id = authority.finality_decision_id;

  -- Any later contradictory observation after the decision requires
  -- containment. Valid repeated PRESENT evidence is harmless.
  SELECT count(*) INTO contradiction_count
  FROM chain.chain_finality_attestations AS attestation
  WHERE attestation.blockchain_transaction_id =
      authority.blockchain_transaction_id
    AND attestation.created_at >= decision_row.decided_at
    AND NOT (
      (
        attestation.observation_result = 'PRESENT'
        AND attestation.receipt_success IS TRUE
        AND attestation.event_fingerprint_sha256 =
          decision_row.agreed_event_fingerprint_sha256
      )
      OR (
        attestation.observation_result = 'NOT_FOUND'
        AND attestation.solidified_head_number <
          transaction_row.block_number +
            policy_row.not_found_solidified_margin_blocks
      )
    );

  SELECT
    observation.provider_group_id,
    observation.provider_manifest_id
  INTO STRICT observation_a
  FROM chain.chain_discovery_observations_v3 AS observation
  WHERE observation.id = authority.source_a_observation_id;

  SELECT
    observation.provider_group_id,
    observation.provider_manifest_id
  INTO STRICT observation_b
  FROM chain.chain_discovery_observations_v3 AS observation
  WHERE observation.id = authority.source_b_observation_id;

  SELECT
    provider_manifest.approved_at,
    provider_manifest.valid_until
  INTO STRICT manifest_a
  FROM chain.chain_provider_manifests AS provider_manifest
  WHERE provider_manifest.id = observation_a.provider_manifest_id;

  SELECT
    provider_manifest.approved_at,
    provider_manifest.valid_until
  INTO STRICT manifest_b
  FROM chain.chain_provider_manifests AS provider_manifest
  WHERE provider_manifest.id = observation_b.provider_manifest_id;

  SELECT count(*) INTO manifest_revocations
  FROM chain.chain_provider_manifest_revocations AS revocation
  WHERE revocation.provider_manifest_id IN (
    observation_a.provider_manifest_id,
    observation_b.provider_manifest_id
  );

  SELECT
    attestation.request_id,
    attestation.valid_from,
    attestation.valid_until
  INTO STRICT activation_attestation
  FROM chain.chain_production_activation_attestations_v1 AS attestation
  WHERE attestation.id = authority.activation_attestation_id;

  SELECT
    request.status,
    request.valid_from,
    request.valid_until
  INTO STRICT activation_request
  FROM chain.chain_activation_requests_v1 AS request
  WHERE request.id = activation_attestation.request_id;

  SELECT count(*) INTO activation_revocations
  FROM chain.chain_production_activation_revocations_v1 AS revocation
  WHERE revocation.attestation_id = authority.activation_attestation_id;

  SELECT
    compliance_check.checked_at,
    compliance_check.valid_until
  INTO STRICT compliance_row
  FROM wallet.wallet_compliance_checks AS compliance_check
  WHERE compliance_check.id = authority.wallet_compliance_check_id;

  SELECT count(*) INTO pair_revocations
  FROM chain.chain_production_activation_revocations_v1 AS revocation
  JOIN chain.chain_production_activation_attestations_v1 AS attestation
    ON attestation.id = revocation.attestation_id
  WHERE attestation.provider_group_a_id = observation_a.provider_group_id
    AND attestation.provider_manifest_a_id = observation_a.provider_manifest_id
    AND attestation.provider_group_b_id = observation_b.provider_group_id
    AND attestation.provider_manifest_b_id = observation_b.provider_manifest_id;

  SELECT count(*) INTO competing_activations
  FROM chain.chain_production_activation_attestations_v1 AS candidate
  JOIN chain.chain_activation_requests_v1 AS request
    ON request.id = candidate.request_id
  WHERE candidate.provider_group_a_id = observation_a.provider_group_id
    AND candidate.provider_manifest_a_id = observation_a.provider_manifest_id
    AND candidate.provider_group_b_id = observation_b.provider_group_id
    AND candidate.provider_manifest_b_id = observation_b.provider_manifest_id
    AND candidate.id <> authority.activation_attestation_id
    AND request.status = 'ATTESTED'
    AND transaction_row.block_timestamp >= candidate.valid_from
    AND transaction_row.block_timestamp <= candidate.valid_until
    AND NOT EXISTS (
      SELECT 1
      FROM chain.chain_production_activation_revocations_v1 AS revocation
      WHERE revocation.attestation_id = candidate.id
    );

  -- The allocation and permanent receipt must carry the frozen Schema54
  -- match-evidence digest. Derive its legacy Batch key from the already-bound
  -- transaction fingerprint; the V3 provenance remains authoritative and the
  -- retained V2 row is used only as the legacy encoding source.
  SELECT
    batch_state.batch_id,
    batch_state.chain_asset_id,
    batch_state.source_a_provider_group_id,
    batch_state.source_b_provider_group_id,
    batch_state.comparison_status,
    batch_state.comparison_fingerprint_sha256,
    event_state.fact_fingerprint_sha256
  INTO legacy_discovery
  FROM chain.chain_dual_discovery_event_decisions AS event_state
  JOIN chain.chain_dual_discovery_batches AS batch_state
    ON batch_state.batch_id = event_state.batch_id
  WHERE event_state.blockchain_transaction_id =
      authority.blockchain_transaction_id
    AND event_state.txid = transaction_row.txid
    AND event_state.event_index = transaction_row.event_index
    AND event_state.observation_status = 'SHARED'
    AND event_state.fact_fingerprint_sha256 =
      transaction_row.discovery_event_fingerprint_sha256
    AND batch_state.chain_asset_id = authority.chain_asset_id
    AND batch_state.outcome_status = 'COMMITTED'
  ORDER BY batch_state.recorded_at DESC, batch_state.batch_id DESC
  LIMIT 1;

  -- A pure V3 transaction can legally have no retained Schema54 Batch yet.
  -- That is a containment result and must not acquire a clock or identities;
  -- a later reviewed V3-to-legacy bridge owns creation of that projection.
  IF legacy_discovery.batch_id IS NOT NULL THEN
    SELECT payments.compute_finalized_exact_match_evidence_v1(
      authority.blockchain_transaction_id,
      authority.invoice_id,
      authority.reservation_id,
      authority.finality_decision_id,
      legacy_discovery.batch_id,
      authority.wallet_compliance_check_id
    )
    INTO STRICT legacy_match_evidence;

    IF legacy_discovery.chain_asset_id <> authority.chain_asset_id
      OR legacy_discovery.source_a_provider_group_id =
        legacy_discovery.source_b_provider_group_id
      OR NOT legacy_discovery.source_a_provider_group_id =
        ANY(authority.provider_group_ids)
      OR NOT legacy_discovery.source_b_provider_group_id =
        ANY(authority.provider_group_ids)
      OR legacy_discovery.comparison_status <> 'AGREED'
      OR pg_catalog.octet_length(
        legacy_discovery.comparison_fingerprint_sha256
      ) <> 32
      OR legacy_discovery.fact_fingerprint_sha256 <>
        decision_row.agreed_event_fingerprint_sha256
      OR pg_catalog.octet_length(legacy_match_evidence) <> 32
      OR legacy_match_evidence =
        pg_catalog.decode(pg_catalog.repeat('00', 32), 'hex')
    THEN
      RAISE EXCEPTION 'invalid V28 exact-paid match evidence projection'
        USING ERRCODE = 'P2300';
    END IF;
  END IF;

  IF quorum_count = 2
    AND quorum_group_count = 2
    AND quorum_attestation_count = 2
    AND invalid_quorum_count = 0
    AND contradiction_count = 0
    AND manifest_revocations = 0
    AND activation_revocations = 0
    AND pair_revocations = 0
    AND competing_activations = 0
    AND legacy_discovery.batch_id IS NOT NULL
    AND legacy_match_evidence IS NOT NULL
    AND activation_attestation.request_id = authority.activation_request_id
    AND activation_request.status = 'ATTESTED'
  THEN
    -- Sole owner clock. No earlier helper is permitted to make a current-time
    -- eligibility decision.
    owner_clock := pg_catalog.clock_timestamp();
    IF owner_clock >= manifest_a.approved_at
      AND owner_clock < manifest_a.valid_until
      AND owner_clock >= manifest_b.approved_at
      AND owner_clock < manifest_b.valid_until
      AND owner_clock >= activation_attestation.valid_from
      AND owner_clock < activation_attestation.valid_until
      AND owner_clock >= activation_request.valid_from
      AND owner_clock < activation_request.valid_until
      AND owner_clock >= compliance_row.checked_at
      AND owner_clock < compliance_row.valid_until
      AND owner_clock >= authority.reservation_reserved_at
      AND owner_clock < authority.reservation_expires_at
    THEN
      result_decision := 'ELIGIBLE';
    END IF;
  END IF;

  RETURN QUERY SELECT
    result_decision,
    owner_clock,
    authority.chain_asset_id,
    authority.blockchain_transaction_id,
    authority.finality_decision_id,
    authority.wallet_id,
    authority.wallet_compliance_check_id,
    authority.store_id,
    authority.merchant_id,
    authority.payment_intent_id,
    authority.invoice_id,
    authority.reservation_id,
    authority.discovery_provenance_transaction_id,
    authority.discovery_aggregation_id,
    authority.discovery_promotion_id,
    legacy_discovery.batch_id,
    legacy_match_evidence,
    authority.activation_attestation_id,
    authority.activation_request_id,
    authority.expected_amount_atomic,
    authority.invoice_version,
    authority.workflow_receipt_count,
    authority.consumer_ack_count,
    quorum_count,
    contradiction_count,
    manifest_revocations,
    activation_revocations,
    competing_activations,
    pair_revocations;
END
$function$;

REVOKE ALL ON FUNCTION
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2._decide_v28_exact_paid_post_lock_v1(uuid,bigint,text)
FROM PUBLIC;

-- Deliberately no runtime grant and no Schema54 business mutation.

-- END SOURCE schema57_v28_exact_paid_post_lock_decision_v1.sql

-- BEGIN SOURCE schema57_v28_exact_paid_owner_identity_v1.sql
-- Schema57 source unit: one-shot owner identity bundle for a fresh V28
-- exact-paid generation. The sole facade calls this only after the final
-- post-lock decision has acquired its owner clock. This unit has no clock,
-- business DML, retry, commit, or runtime grant.

SET LOCAL search_path = pg_catalog;
SET LOCAL check_function_bodies = on;
SET LOCAL ROLE w2cpay_fa_workflow_owner;

CREATE FUNCTION
w2cpay_finality_anchor_witness_workflow_authority_pg_v2._generate_v28_exact_paid_owner_identities_v1(
  p_decision text,
  p_owner_time timestamp with time zone,
  p_occupied_ids uuid[]
)
RETURNS TABLE(
  allocation_id uuid,
  detected_history_id uuid,
  confirming_history_id uuid,
  paid_history_id uuid,
  detected_outbox_id uuid,
  confirming_outbox_id uuid,
  paid_outbox_id uuid,
  detected_event_id text,
  confirming_event_id text,
  paid_event_id text,
  hold_id uuid,
  fulfillment_ack_id text
)
LANGUAGE plpgsql
VOLATILE
STRICT
SECURITY DEFINER
SET search_path = pg_catalog
SET TimeZone = 'UTC'
AS $function$
DECLARE
  generated_ids uuid[];
  event_ids text[];
BEGIN
  IF p_decision <> 'ELIGIBLE'
    OR p_owner_time < '0001-01-01 00:00:00+00'::timestamp with time zone
    OR p_owner_time >= '10000-01-01 00:00:00+00'::timestamp with time zone
    OR pg_catalog.array_ndims(p_occupied_ids) <> 1
    OR pg_catalog.cardinality(p_occupied_ids) <> 8
    OR pg_catalog.array_lower(p_occupied_ids, 1) <> 1
    OR (
      SELECT pg_catalog.count(DISTINCT identity) <> 8
        OR NOT pg_catalog.bool_and(
          w2cpay_finality_anchor_witness_workflow_authority_pg_v2
            ._v28_exact_paid_valid_uuid_v1(identity)
        )
      FROM pg_catalog.unnest(p_occupied_ids) AS occupied(identity)
    )
  THEN
    RAISE EXCEPTION 'invalid V28 exact-paid identity authority'
      USING ERRCODE = '22023';
  END IF;

  generated_ids := ARRAY[
    pg_catalog.gen_random_uuid(),
    pg_catalog.gen_random_uuid(),
    pg_catalog.gen_random_uuid(),
    pg_catalog.gen_random_uuid(),
    pg_catalog.gen_random_uuid(),
    pg_catalog.gen_random_uuid(),
    pg_catalog.gen_random_uuid(),
    pg_catalog.gen_random_uuid()
  ];
  event_ids := ARRAY[
    'evt_' || pg_catalog.encode(public.gen_random_bytes(16), 'hex'),
    'evt_' || pg_catalog.encode(public.gen_random_bytes(16), 'hex'),
    'evt_' || pg_catalog.encode(public.gen_random_bytes(16), 'hex')
  ];
  fulfillment_ack_id :=
    'fack_' || pg_catalog.encode(public.gen_random_bytes(32), 'hex');

  IF (
      SELECT pg_catalog.count(DISTINCT identity) <> 16
        OR NOT pg_catalog.bool_and(
          w2cpay_finality_anchor_witness_workflow_authority_pg_v2
            ._v28_exact_paid_valid_uuid_v1(identity)
        )
      FROM pg_catalog.unnest(p_occupied_ids || generated_ids) AS all_ids(identity)
    )
    OR (
      SELECT pg_catalog.count(*) FILTER (
        WHERE pg_catalog.get_byte(pg_catalog.uuid_send(identity), 6) >> 4 = 4
      ) <> 8
      FROM pg_catalog.unnest(generated_ids) AS generated_uuid(identity)
    )
    OR (
      SELECT pg_catalog.count(DISTINCT event_id) <> 3
        OR pg_catalog.count(*) FILTER (
          WHERE event_id ~ '^evt_[0-9a-f]{32}$'
        ) <> 3
      FROM pg_catalog.unnest(event_ids) AS generated_events(event_id)
    )
    OR fulfillment_ack_id !~ '^fack_[0-9a-f]{64}$'
  THEN
    RAISE EXCEPTION 'invalid V28 exact-paid generated identity bundle'
      USING ERRCODE = 'P2300';
  END IF;

  RETURN QUERY SELECT
    generated_ids[1], generated_ids[2], generated_ids[3], generated_ids[4],
    generated_ids[5], generated_ids[6], generated_ids[7],
    event_ids[1], event_ids[2], event_ids[3],
    generated_ids[8], fulfillment_ack_id;
END
$function$;

REVOKE ALL ON FUNCTION
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    ._generate_v28_exact_paid_owner_identities_v1(
      text, timestamp with time zone, uuid[]
    )
FROM PUBLIC,
  w2cpay_fa_admission_login,
  w2cpay_fa_fence_consumption_login,
  w2cpay_fa_exact_paid_workflow_login;

-- END SOURCE schema57_v28_exact_paid_owner_identity_v1.sql

-- BEGIN SOURCE schema57_v28_exact_paid_allocation_projection_v1.sql
-- Schema57 source unit: frozen V28 exact-paid Allocation row projection.
-- This file is source-reviewed independently and is not a migration include.
-- It must be installed after schema57_v28_exact_paid_codec_v1.sql inside the
-- final drained 000057 transaction. Runtime roles receive no direct access.

SET LOCAL search_path = pg_catalog;
SET LOCAL check_function_bodies = on;
SET LOCAL ROLE w2cpay_fa_workflow_owner;

CREATE FUNCTION
w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_allocation_v1(
  p_allocation_id uuid,
  p_invoice_id uuid,
  p_blockchain_transaction_id uuid,
  p_txid bytea,
  p_event_index integer,
  p_allocated_amount_atomic text,
  p_transaction_amount_atomic text,
  p_reservation_id uuid,
  p_discovery_batch_id uuid,
  p_finality_decision_id uuid,
  p_wallet_compliance_check_id uuid,
  p_match_evidence_sha256 bytea,
  p_owner_time timestamp with time zone
)
RETURNS TABLE(
  preimage bytea,
  digest bytea
)
LANGUAGE plpgsql
IMMUTABLE
STRICT
PARALLEL SAFE
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
DECLARE
  row_preimage bytea;
BEGIN
  IF p_allocated_amount_atomic !~ '^[1-9][0-9]{0,77}$'
    OR p_transaction_amount_atomic <> p_allocated_amount_atomic
    OR pg_catalog.octet_length(p_txid) <> 32
    OR p_event_index < 0
    OR pg_catalog.octet_length(p_match_evidence_sha256) <> 32
    OR p_match_evidence_sha256 = pg_catalog.decode(pg_catalog.repeat('00', 32), 'hex')
    OR p_owner_time < '0001-01-01 00:00:00+00'::timestamp with time zone
    OR p_owner_time >= '10000-01-01 00:00:00+00'::timestamp with time zone
    OR NOT (
      SELECT pg_catalog.bool_and(
        w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_valid_uuid_v1(identity)
      )
      FROM pg_catalog.unnest(ARRAY[
        p_allocation_id,
        p_invoice_id,
        p_blockchain_transaction_id,
        p_reservation_id,
        p_discovery_batch_id,
        p_finality_decision_id,
        p_wallet_compliance_check_id
      ]) AS identities(identity)
    )
  THEN
    RAISE EXCEPTION 'invalid V28 exact-paid Allocation projection'
      USING ERRCODE = '22023';
  END IF;

  row_preimage :=
    w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_field_v1(
      pg_catalog.convert_to('W2CPAY_SCHEMA56_ALLOCATION_PROJECTION_V1', 'UTF8')
        || pg_catalog.decode('00', 'hex')
    )
    || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_uuid_v1(p_allocation_id)
    || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_uuid_v1(p_invoice_id)
    || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_uuid_v1(p_blockchain_transaction_id)
    || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1('TRON')
    || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_field_v1(p_txid)
    || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_int32_v1(p_event_index)
    || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1(p_allocated_amount_atomic)
    || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1('EXACT_AMOUNT')
    || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1('CONFIRMED')
    || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_int16_v1(1::smallint)
    || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_uuid_v1(p_reservation_id)
    || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_uuid_v1(p_discovery_batch_id)
    || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_uuid_v1(p_finality_decision_id)
    || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_uuid_v1(p_wallet_compliance_check_id)
    || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_field_v1(p_match_evidence_sha256)
    || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_timestamp_v1(p_owner_time)
    || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_null_v1()
    || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_null_v1()
    || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_null_v1()
    || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_null_v1()
    || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_null_v1()
    || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_null_v1()
    || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_null_v1()
    || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_null_v1()
    || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_null_v1()
    || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_timestamp_v1(p_owner_time);

  RETURN QUERY SELECT
    row_preimage,
    w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_digest_v1(row_preimage);
END
$function$;

REVOKE ALL ON FUNCTION
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_allocation_v1(
    uuid, uuid, uuid, bytea, integer, text, text, uuid, uuid, uuid, uuid,
    bytea, timestamp with time zone
  )
FROM PUBLIC,
  w2cpay_fa_admission_login,
  w2cpay_fa_fence_consumption_login,
  w2cpay_fa_exact_paid_workflow_login;

-- END SOURCE schema57_v28_exact_paid_allocation_projection_v1.sql

-- BEGIN SOURCE schema57_v28_exact_paid_transaction_ack_v1.sql
-- Schema57 source unit: exact transaction allocation state and protected ACK.
-- Both projections are owner-only inputs to the sole facade. They perform no
-- write and grant no runtime capability on their own.

SET LOCAL search_path = pg_catalog;
SET LOCAL check_function_bodies = on;
SET LOCAL ROLE w2cpay_fa_workflow_owner;

CREATE FUNCTION
w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_transaction_state_v1(
  p_transaction_id uuid,
  p_allocation_id uuid,
  p_txid bytea,
  p_event_index integer,
  p_amount_atomic text,
  p_transaction_status text,
  p_confirmation_status text,
  p_finality_status text,
  p_before_match_status text,
  p_owner_time timestamp with time zone
)
RETURNS TABLE(
  transaction_id uuid,
  allocation_id uuid,
  previous_match_status text,
  allocated_match_status text,
  amount_atomic text,
  owner_time timestamp with time zone
)
LANGUAGE plpgsql
IMMUTABLE
STRICT
PARALLEL SAFE
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
BEGIN
  IF p_transaction_id = p_allocation_id
    OR NOT w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_valid_uuid_v1(
      p_transaction_id
    )
    OR NOT w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_valid_uuid_v1(
      p_allocation_id
    )
    OR pg_catalog.octet_length(p_txid) <> 32
    OR p_event_index < 0
    OR p_amount_atomic !~ '^[1-9][0-9]{0,77}$'
    OR p_transaction_status <> 'SUCCESS'
    OR p_confirmation_status <> 'CONFIRMED'
    OR p_finality_status <> 'SATISFIED'
    OR p_before_match_status <> 'UNMATCHED'
    OR p_owner_time < '0001-01-01 00:00:00+00'::timestamp with time zone
    OR p_owner_time >= '10000-01-01 00:00:00+00'::timestamp with time zone
  THEN
    RAISE EXCEPTION 'invalid V28 exact-paid transaction state projection'
      USING ERRCODE = '22023';
  END IF;

  RETURN QUERY SELECT
    p_transaction_id,
    p_allocation_id,
    p_before_match_status,
    'ALLOCATED'::text,
    p_amount_atomic,
    p_owner_time;
END
$function$;

CREATE FUNCTION
w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_consumer_ack_v1(
  p_outbox_id text,
  p_effect_id bytea,
  p_receipt_raw bytea,
  p_owner_time timestamp with time zone
)
RETURNS TABLE(
  outbox_id text,
  effect_id text,
  receipt_sha256 text,
  acknowledged_at timestamp with time zone
)
LANGUAGE plpgsql
IMMUTABLE
STRICT
PARALLEL SAFE
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
DECLARE
  zero_digest constant bytea := pg_catalog.decode(pg_catalog.repeat('00', 32), 'hex');
BEGIN
  IF p_outbox_id !~ '^[a-z0-9][a-z0-9._:-]{2,127}$'
    OR pg_catalog.octet_length(p_effect_id) <> 32
    OR p_effect_id = zero_digest
    OR pg_catalog.octet_length(p_receipt_raw) NOT BETWEEN 2 AND 32768
    OR p_owner_time < '0001-01-01 00:00:00+00'::timestamp with time zone
    OR p_owner_time >= '10000-01-01 00:00:00+00'::timestamp with time zone
  THEN
    RAISE EXCEPTION 'invalid V28 exact-paid consumer ACK projection'
      USING ERRCODE = '22023';
  END IF;

  RETURN QUERY SELECT
    p_outbox_id,
    pg_catalog.encode(p_effect_id, 'hex'),
    pg_catalog.encode(
      w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_digest_v1(
        p_receipt_raw
      ),
      'hex'
    ),
    p_owner_time;
END
$function$;

REVOKE ALL ON FUNCTION
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_transaction_state_v1(
    uuid, uuid, bytea, integer, text, text, text, text, text,
    timestamp with time zone
  ),
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_consumer_ack_v1(
    text, bytea, bytea, timestamp with time zone
  )
FROM PUBLIC,
  w2cpay_fa_admission_login,
  w2cpay_fa_fence_consumption_login,
  w2cpay_fa_exact_paid_workflow_login;

-- END SOURCE schema57_v28_exact_paid_transaction_ack_v1.sql

-- BEGIN SOURCE schema57_v28_exact_paid_invoice_projection_v1.sql
-- Schema57 source unit: V28 exact-paid locked Invoice before/paid projection.
-- This file is source-reviewed independently and is not a migration include.
-- It must be installed after schema57_v28_exact_paid_codec_v1.sql inside the
-- final drained 000057 transaction. Runtime roles receive no direct access.

SET LOCAL search_path = pg_catalog;
SET LOCAL check_function_bodies = on;
SET LOCAL ROLE w2cpay_fa_workflow_owner;

CREATE FUNCTION
w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_invoice_pair_v1(
  p_invoice_id uuid,
  p_invoice_no text,
  p_payment_intent_id uuid,
  p_attempt_no integer,
  p_supersedes_invoice_id uuid,
  p_reissue_reason text,
  p_merchant_id uuid,
  p_store_id uuid,
  p_wallet_id uuid,
  p_chain_asset_id uuid,
  p_network text,
  p_asset text,
  p_token_contract text,
  p_asset_decimals smallint,
  p_base_payment_amount text,
  p_expected_payment_amount text,
  p_before_received_payment_amount text,
  p_before_confirmed_payment_amount text,
  p_base_amount_atomic text,
  p_expected_amount_atomic text,
  p_before_received_amount_atomic text,
  p_before_confirmed_amount_atomic text,
  p_payment_address text,
  p_payment_address_canonical bytea,
  p_exchange_rate_quote_id uuid,
  p_exchange_rate text,
  p_rate_source text,
  p_quote_valid_until_at_creation timestamp with time zone,
  p_before_status text,
  p_before_funding_outcome text,
  p_before_review_required boolean,
  p_before_invoice_version bigint,
  p_created_at timestamp with time zone,
  p_before_detected_at timestamp with time zone,
  p_before_paid_at timestamp with time zone,
  p_expires_at timestamp with time zone,
  p_expired_at timestamp with time zone,
  p_cancelled_at timestamp with time zone,
  p_matching_until timestamp with time zone,
  p_reuse_after timestamp with time zone,
  p_before_updated_at timestamp with time zone,
  p_owner_time timestamp with time zone
)
RETURNS TABLE(
  stage_sequence smallint,
  status text,
  invoice_version bigint,
  preimage bytea,
  digest bytea
)
LANGUAGE plpgsql
IMMUTABLE
PARALLEL SAFE
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
DECLARE
  stage integer;
  snapshot_domain text;
  snapshot_received_payment_amount text;
  snapshot_confirmed_payment_amount text;
  snapshot_received_amount_atomic text;
  snapshot_confirmed_amount_atomic text;
  snapshot_status text;
  snapshot_funding_outcome text;
  snapshot_invoice_version bigint;
  snapshot_detected_at timestamp with time zone;
  snapshot_paid_at timestamp with time zone;
  snapshot_updated_at timestamp with time zone;
  row_preimage bytea;
BEGIN
  IF p_invoice_id IS NULL
    OR p_invoice_no IS NULL
    OR p_payment_intent_id IS NULL
    OR p_attempt_no IS NULL
    OR p_merchant_id IS NULL
    OR p_store_id IS NULL
    OR p_wallet_id IS NULL
    OR p_chain_asset_id IS NULL
    OR p_network IS NULL
    OR p_asset IS NULL
    OR p_token_contract IS NULL
    OR p_asset_decimals IS NULL
    OR p_base_payment_amount IS NULL
    OR p_expected_payment_amount IS NULL
    OR p_before_received_payment_amount IS NULL
    OR p_before_confirmed_payment_amount IS NULL
    OR p_base_amount_atomic IS NULL
    OR p_expected_amount_atomic IS NULL
    OR p_before_received_amount_atomic IS NULL
    OR p_before_confirmed_amount_atomic IS NULL
    OR p_payment_address IS NULL
    OR p_payment_address_canonical IS NULL
    OR p_exchange_rate_quote_id IS NULL
    OR p_exchange_rate IS NULL
    OR p_rate_source IS NULL
    OR p_quote_valid_until_at_creation IS NULL
    OR p_before_status IS NULL
    OR p_before_funding_outcome IS NULL
    OR p_before_review_required IS NULL
    OR p_before_invoice_version IS NULL
    OR p_created_at IS NULL
    OR p_expires_at IS NULL
    OR p_matching_until IS NULL
    OR p_reuse_after IS NULL
    OR p_before_updated_at IS NULL
    OR p_owner_time IS NULL
    OR p_invoice_no !~ '^inv_[0-7][0-9A-HJKMNP-TV-Z]{25}$'
    OR p_attempt_no < 1
    OR NOT (
      (p_attempt_no = 1 AND p_supersedes_invoice_id IS NULL AND p_reissue_reason IS NULL)
      OR (
        p_attempt_no > 1
        AND p_supersedes_invoice_id IS NOT NULL
        AND p_reissue_reason IS NOT NULL
        AND w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_valid_uuid_v1(
          p_supersedes_invoice_id
        )
        AND pg_catalog.char_length(p_reissue_reason) BETWEEN 8 AND 1000
      )
    )
    OR p_network <> 'TRON'
    OR p_asset <> 'USDT'
    OR p_token_contract <> 'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t'
    OR p_asset_decimals <> 6
    OR p_base_payment_amount !~ '^(0|[1-9][0-9]{0,19})\.[0-9]{18}$'
    OR p_base_payment_amount = '0.000000000000000000'
    OR p_expected_payment_amount !~ '^(0|[1-9][0-9]{0,19})\.[0-9]{18}$'
    OR p_expected_payment_amount = '0.000000000000000000'
    OR p_before_received_payment_amount <> '0.000000000000000000'
    OR p_before_confirmed_payment_amount <> '0.000000000000000000'
    OR p_base_amount_atomic !~ '^[1-9][0-9]{0,77}$'
    OR p_expected_amount_atomic !~ '^[1-9][0-9]{0,77}$'
    OR p_before_received_amount_atomic <> '0'
    OR p_before_confirmed_amount_atomic <> '0'
    OR NOT w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_valid_tron_address_v1(
      p_payment_address,
      p_payment_address_canonical
    )
    OR p_exchange_rate !~ '^(0|[1-9][0-9]{0,19})\.[0-9]{18}$'
    OR p_exchange_rate = '0.000000000000000000'
    OR pg_catalog.char_length(p_rate_source) NOT BETWEEN 1 AND 80
    OR p_before_status NOT IN ('PENDING', 'EXPIRED')
    OR p_before_funding_outcome <> 'NONE'
    OR p_before_review_required
    OR p_before_invoice_version < 1
    OR p_before_invoice_version > 9007199254740988
    OR p_before_detected_at IS NOT NULL
    OR p_before_paid_at IS NOT NULL
    OR p_created_at < '0001-01-01 00:00:00+00'::timestamp with time zone
    OR p_created_at >= '10000-01-01 00:00:00+00'::timestamp with time zone
    OR p_quote_valid_until_at_creation < p_created_at
    OR p_quote_valid_until_at_creation >= '10000-01-01 00:00:00+00'::timestamp with time zone
    OR p_expires_at <= p_created_at
    OR p_expires_at >= '10000-01-01 00:00:00+00'::timestamp with time zone
    OR (p_expired_at IS NOT NULL AND (
      p_expired_at < '0001-01-01 00:00:00+00'::timestamp with time zone
      OR p_expired_at >= '10000-01-01 00:00:00+00'::timestamp with time zone
    ))
    OR (p_cancelled_at IS NOT NULL AND (
      p_cancelled_at < '0001-01-01 00:00:00+00'::timestamp with time zone
      OR p_cancelled_at >= '10000-01-01 00:00:00+00'::timestamp with time zone
    ))
    OR p_matching_until < p_expires_at
    OR p_matching_until >= '10000-01-01 00:00:00+00'::timestamp with time zone
    OR p_reuse_after < p_matching_until
    OR p_reuse_after >= '10000-01-01 00:00:00+00'::timestamp with time zone
    OR p_before_updated_at < p_created_at
    OR p_before_updated_at >= '10000-01-01 00:00:00+00'::timestamp with time zone
    OR p_owner_time < p_created_at
    OR p_owner_time >= '10000-01-01 00:00:00+00'::timestamp with time zone
    OR NOT (
      SELECT pg_catalog.bool_and(
        w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_valid_uuid_v1(identity)
      )
      FROM pg_catalog.unnest(ARRAY[
        p_invoice_id,
        p_payment_intent_id,
        p_merchant_id,
        p_store_id,
        p_wallet_id,
        p_chain_asset_id,
        p_exchange_rate_quote_id
      ]) AS identities(identity)
    )
  THEN
    RAISE EXCEPTION 'invalid V28 exact-paid Invoice pair projection'
      USING ERRCODE = '22023';
  END IF;

  FOR stage IN 1..2 LOOP
    IF stage = 1 THEN
      snapshot_domain := 'W2CPAY_V28_EXACT_PAID_INVOICE_BEFORE_V1';
      snapshot_received_payment_amount := p_before_received_payment_amount;
      snapshot_confirmed_payment_amount := p_before_confirmed_payment_amount;
      snapshot_received_amount_atomic := p_before_received_amount_atomic;
      snapshot_confirmed_amount_atomic := p_before_confirmed_amount_atomic;
      snapshot_status := p_before_status;
      snapshot_funding_outcome := p_before_funding_outcome;
      snapshot_invoice_version := p_before_invoice_version;
      snapshot_detected_at := p_before_detected_at;
      snapshot_paid_at := p_before_paid_at;
      snapshot_updated_at := p_before_updated_at;
    ELSE
      snapshot_domain := 'W2CPAY_V28_EXACT_PAID_INVOICE_PAID_V1';
      snapshot_received_payment_amount := p_expected_payment_amount;
      snapshot_confirmed_payment_amount := p_expected_payment_amount;
      snapshot_received_amount_atomic := p_expected_amount_atomic;
      snapshot_confirmed_amount_atomic := p_expected_amount_atomic;
      snapshot_status := 'PAID';
      snapshot_funding_outcome := 'EXACT';
      snapshot_invoice_version := p_before_invoice_version + 3;
      snapshot_detected_at := p_owner_time;
      snapshot_paid_at := p_owner_time;
      snapshot_updated_at := p_owner_time;
    END IF;

    row_preimage :=
      w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_field_v1(
        pg_catalog.convert_to(snapshot_domain, 'UTF8') || pg_catalog.decode('00', 'hex')
      )
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_uuid_v1(p_invoice_id)
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1(p_invoice_no)
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_uuid_v1(p_payment_intent_id)
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_int32_v1(p_attempt_no)
      || CASE WHEN p_supersedes_invoice_id IS NULL
        THEN w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_null_v1()
        ELSE w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_uuid_v1(p_supersedes_invoice_id)
      END
      || CASE WHEN p_reissue_reason IS NULL
        THEN w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_null_v1()
        ELSE w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1(p_reissue_reason)
      END
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_uuid_v1(p_merchant_id)
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_uuid_v1(p_store_id)
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_uuid_v1(p_wallet_id)
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_uuid_v1(p_chain_asset_id)
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1(p_network)
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1(p_asset)
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1(p_token_contract)
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_int16_v1(p_asset_decimals)
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1(p_base_payment_amount)
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1(p_expected_payment_amount)
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1(snapshot_received_payment_amount)
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1(snapshot_confirmed_payment_amount)
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1(p_base_amount_atomic)
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1(p_expected_amount_atomic)
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1(snapshot_received_amount_atomic)
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1(snapshot_confirmed_amount_atomic)
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1(p_payment_address)
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_field_v1(p_payment_address_canonical)
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_uuid_v1(p_exchange_rate_quote_id)
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1(p_exchange_rate)
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1(p_rate_source)
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_timestamp_v1(p_quote_valid_until_at_creation)
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1(snapshot_status)
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1(snapshot_funding_outcome)
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_bool_v1(false)
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_int64_v1(snapshot_invoice_version)
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_timestamp_v1(p_created_at)
      || CASE WHEN snapshot_detected_at IS NULL
        THEN w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_null_v1()
        ELSE w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_timestamp_v1(snapshot_detected_at)
      END
      || CASE WHEN snapshot_paid_at IS NULL
        THEN w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_null_v1()
        ELSE w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_timestamp_v1(snapshot_paid_at)
      END
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_timestamp_v1(p_expires_at)
      || CASE WHEN p_expired_at IS NULL
        THEN w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_null_v1()
        ELSE w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_timestamp_v1(p_expired_at)
      END
      || CASE WHEN p_cancelled_at IS NULL
        THEN w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_null_v1()
        ELSE w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_timestamp_v1(p_cancelled_at)
      END
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_timestamp_v1(p_matching_until)
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_timestamp_v1(p_reuse_after)
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_timestamp_v1(snapshot_updated_at);

    RETURN QUERY SELECT
      stage::smallint,
      snapshot_status,
      snapshot_invoice_version,
      row_preimage,
      w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_digest_v1(row_preimage);
  END LOOP;
END
$function$;

REVOKE ALL ON FUNCTION
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_invoice_pair_v1(
    uuid, text, uuid, integer, uuid, text, uuid, uuid, uuid, uuid,
    text, text, text, smallint, text, text, text, text, text, text,
    text, text, text, bytea, uuid, text, text, timestamp with time zone,
    text, text, boolean, bigint, timestamp with time zone,
    timestamp with time zone, timestamp with time zone, timestamp with time zone,
    timestamp with time zone, timestamp with time zone, timestamp with time zone,
    timestamp with time zone, timestamp with time zone, timestamp with time zone
  )
FROM PUBLIC,
  w2cpay_fa_admission_login,
  w2cpay_fa_fence_consumption_login,
  w2cpay_fa_exact_paid_workflow_login;

-- END SOURCE schema57_v28_exact_paid_invoice_projection_v1.sql

-- BEGIN SOURCE schema57_v28_exact_paid_history_projection_v1.sql
-- Schema57 source unit: V28 exact-paid three-row History projection.
-- This file is source-reviewed independently and is not a migration include.
-- It must be installed after schema57_v28_exact_paid_codec_v1.sql inside the
-- final drained 000057 transaction. Runtime roles receive no direct access.

SET LOCAL search_path = pg_catalog;
SET LOCAL check_function_bodies = on;
SET LOCAL ROLE w2cpay_fa_workflow_owner;

CREATE FUNCTION
w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_history_set_v1(
  p_detected_history_id uuid,
  p_confirming_history_id uuid,
  p_paid_history_id uuid,
  p_invoice_id uuid,
  p_predecessor_status text,
  p_previous_invoice_version bigint,
  p_allocation_id uuid,
  p_blockchain_transaction_id uuid,
  p_finality_decision_id uuid,
  p_discovery_batch_id uuid,
  p_wallet_compliance_check_id uuid,
  p_amount_atomic text,
  p_txid bytea,
  p_event_index integer,
  p_block_number bigint,
  p_block_timestamp timestamp with time zone,
  p_transaction_first_seen_at timestamp with time zone,
  p_invoice_expires_at timestamp with time zone,
  p_owner_time timestamp with time zone
)
RETURNS TABLE(
  stage_sequence smallint,
  history_id uuid,
  from_status text,
  to_status text,
  invoice_version bigint,
  reason_code text,
  delayed_detection boolean,
  preimage bytea,
  digest bytea
)
LANGUAGE plpgsql
IMMUTABLE
STRICT
PARALLEL SAFE
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
DECLARE
  history_ids uuid[] := ARRAY[
    p_detected_history_id,
    p_confirming_history_id,
    p_paid_history_id
  ];
  from_states text[] := ARRAY[p_predecessor_status, 'DETECTED', 'CONFIRMING'];
  to_states text[] := ARRAY['DETECTED', 'CONFIRMING', 'PAID'];
  reason_codes text[] := ARRAY[
    'V28_FINALIZED_EXACT_DETECTED',
    'V28_FINALIZED_EXACT_CONFIRMING',
    'V28_FINALIZED_EXACT_PAID'
  ];
  delayed boolean;
  stage integer;
  row_preimage bytea;
BEGIN
  IF p_predecessor_status NOT IN ('PENDING', 'EXPIRED')
    OR p_previous_invoice_version < 1
    OR p_previous_invoice_version > 9007199254740988
    OR p_amount_atomic !~ '^[1-9][0-9]{0,77}$'
    OR pg_catalog.octet_length(p_txid) <> 32
    OR p_event_index < 0
    OR p_block_number < 0
    OR p_block_timestamp < '0001-01-01 00:00:00+00'::timestamp with time zone
    OR p_block_timestamp >= '10000-01-01 00:00:00+00'::timestamp with time zone
    OR p_transaction_first_seen_at < '0001-01-01 00:00:00+00'::timestamp with time zone
    OR p_transaction_first_seen_at >= '10000-01-01 00:00:00+00'::timestamp with time zone
    OR p_invoice_expires_at < '0001-01-01 00:00:00+00'::timestamp with time zone
    OR p_invoice_expires_at >= '10000-01-01 00:00:00+00'::timestamp with time zone
    OR p_owner_time < '0001-01-01 00:00:00+00'::timestamp with time zone
    OR p_owner_time >= '10000-01-01 00:00:00+00'::timestamp with time zone
    OR p_block_timestamp > p_transaction_first_seen_at
    OR p_transaction_first_seen_at > p_owner_time
    OR p_block_timestamp > p_owner_time
    OR NOT (
      SELECT (
          pg_catalog.count(DISTINCT identity) = 9
          OR (
            pg_catalog.count(DISTINCT identity) = 8
            AND p_discovery_batch_id = p_blockchain_transaction_id
          )
        )
        AND pg_catalog.bool_and(
          w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_valid_uuid_v1(identity)
        )
      FROM pg_catalog.unnest(ARRAY[
        p_detected_history_id,
        p_confirming_history_id,
        p_paid_history_id,
        p_invoice_id,
        p_allocation_id,
        p_blockchain_transaction_id,
        p_finality_decision_id,
        p_discovery_batch_id,
        p_wallet_compliance_check_id
      ]) AS identities(identity)
    )
  THEN
    RAISE EXCEPTION 'invalid V28 exact-paid History projection'
      USING ERRCODE = '22023';
  END IF;

  delayed := p_predecessor_status = 'EXPIRED'
    OR p_transaction_first_seen_at > p_invoice_expires_at;

  FOR stage IN 1..3 LOOP
    row_preimage :=
      w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_field_v1(
        pg_catalog.convert_to('W2CPAY_V28_EXACT_PAID_HISTORY_ROW_V1', 'UTF8')
          || pg_catalog.decode('00', 'hex')
      )
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1(to_states[stage])
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_uuid_v1(history_ids[stage])
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_uuid_v1(p_invoice_id)
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1(from_states[stage])
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1(to_states[stage])
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_int64_v1(
        p_previous_invoice_version + stage
      )
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1('CHAIN_EVENT')
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_uuid_v1(p_blockchain_transaction_id)
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1('SYSTEM')
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_null_v1()
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1(reason_codes[stage])
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_null_v1()
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_int16_v1(1::smallint)
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_uuid_v1(p_allocation_id)
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_uuid_v1(p_blockchain_transaction_id)
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_uuid_v1(p_finality_decision_id)
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_uuid_v1(p_discovery_batch_id)
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_uuid_v1(p_wallet_compliance_check_id)
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1(p_amount_atomic)
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_field_v1(p_txid)
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_int32_v1(p_event_index)
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_int64_v1(p_block_number)
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_timestamp_v1(p_block_timestamp)
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_bool_v1(delayed)
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_timestamp_v1(p_owner_time);

    RETURN QUERY SELECT
      stage::smallint,
      history_ids[stage],
      from_states[stage],
      to_states[stage],
      p_previous_invoice_version + stage,
      reason_codes[stage],
      delayed,
      row_preimage,
      w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_digest_v1(row_preimage);
  END LOOP;
END
$function$;

REVOKE ALL ON FUNCTION
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_history_set_v1(
    uuid, uuid, uuid, uuid, text, bigint, uuid, uuid, uuid, uuid, uuid,
    text, bytea, integer, bigint, timestamp with time zone,
    timestamp with time zone, timestamp with time zone, timestamp with time zone
  )
FROM PUBLIC,
  w2cpay_fa_admission_login,
  w2cpay_fa_fence_consumption_login,
  w2cpay_fa_exact_paid_workflow_login;

-- END SOURCE schema57_v28_exact_paid_history_projection_v1.sql

-- BEGIN SOURCE schema57_v28_exact_paid_outbox_projection_v1.sql
-- Schema57 source unit: V28 exact-paid three-generation Outbox projection.
-- This file is source-reviewed independently and is not a migration include.
-- It must be installed after schema57_v28_exact_paid_codec_v1.sql inside the
-- final drained 000057 transaction. Runtime roles receive no direct access.

SET LOCAL search_path = pg_catalog;
SET LOCAL check_function_bodies = on;
SET LOCAL ROLE w2cpay_fa_workflow_owner;

CREATE FUNCTION
w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_outbox_set_v1(
  p_detected_outbox_id uuid,
  p_confirming_outbox_id uuid,
  p_paid_outbox_id uuid,
  p_detected_event_id text,
  p_confirming_event_id text,
  p_paid_event_id text,
  p_invoice_id uuid,
  p_payment_id text,
  p_invoice_no text,
  p_order_id text,
  p_previous_invoice_version bigint,
  p_network text,
  p_asset text,
  p_token_contract text,
  p_address text,
  p_address_canonical bytea,
  p_expected_amount_atomic text,
  p_txid bytea,
  p_event_index integer,
  p_block_number bigint,
  p_block_timestamp timestamp with time zone,
  p_owner_time timestamp with time zone
)
RETURNS TABLE(
  stage_sequence smallint,
  outbox_id uuid,
  event_id text,
  status text,
  event_type text,
  invoice_version bigint,
  payload_preimage bytea,
  payload_digest bytea,
  row_preimage bytea,
  row_digest bytea
)
LANGUAGE plpgsql
IMMUTABLE
STRICT
PARALLEL SAFE
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
DECLARE
  outbox_ids uuid[] := ARRAY[p_detected_outbox_id, p_confirming_outbox_id, p_paid_outbox_id];
  event_ids text[] := ARRAY[p_detected_event_id, p_confirming_event_id, p_paid_event_id];
  statuses text[] := ARRAY['DETECTED', 'CONFIRMING', 'PAID'];
  event_types text[] := ARRAY['payment.detected', 'payment.confirming', 'payment.paid'];
  nonterminal_domains text[] := ARRAY[
    'W2CPAY_V28_EXACT_PAID_DETECTED_PAYLOAD_V1',
    'W2CPAY_V28_EXACT_PAID_CONFIRMING_PAYLOAD_V1'
  ];
  stage integer;
  version bigint;
  payload bytea;
  payload_sha bytea;
  logical_row bytea;
BEGIN
  IF p_detected_event_id !~ '^evt_[0-9a-f]{32}$'
    OR p_confirming_event_id !~ '^evt_[0-9a-f]{32}$'
    OR p_paid_event_id !~ '^evt_[0-9a-f]{32}$'
    OR pg_catalog.cardinality(ARRAY[p_detected_event_id, p_confirming_event_id, p_paid_event_id])
      <> (
        SELECT pg_catalog.count(DISTINCT value)
        FROM pg_catalog.unnest(ARRAY[p_detected_event_id, p_confirming_event_id, p_paid_event_id]) ids(value)
      )
    OR p_payment_id !~ '^pi_[0-7][0-9A-HJKMNP-TV-Z]{25}$'
    OR p_invoice_no !~ '^inv_[0-7][0-9A-HJKMNP-TV-Z]{25}$'
    OR pg_catalog.char_length(p_order_id) NOT BETWEEN 1 AND 128
    OR p_previous_invoice_version < 1
    OR p_previous_invoice_version > 9007199254740988
    OR p_network <> 'TRON'
    OR p_asset <> 'USDT'
    OR p_token_contract <> 'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t'
    OR NOT w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_valid_tron_address_v1(
      p_address,
      p_address_canonical
    )
    OR p_expected_amount_atomic !~ '^[1-9][0-9]{0,77}$'
    OR pg_catalog.octet_length(p_txid) <> 32
    OR p_event_index < 0
    OR p_block_number < 0
    OR p_block_timestamp < '0001-01-01 00:00:00+00'::timestamp with time zone
    OR p_block_timestamp >= '10000-01-01 00:00:00+00'::timestamp with time zone
    OR p_owner_time < '0001-01-01 00:00:00+00'::timestamp with time zone
    OR p_owner_time >= '10000-01-01 00:00:00+00'::timestamp with time zone
    OR p_block_timestamp > p_owner_time
    OR NOT (
      SELECT pg_catalog.count(DISTINCT identity) = 4
        AND pg_catalog.bool_and(
          w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_valid_uuid_v1(identity)
        )
      FROM pg_catalog.unnest(ARRAY[
        p_invoice_id,
        p_detected_outbox_id,
        p_confirming_outbox_id,
        p_paid_outbox_id
      ]) identities(identity)
    )
  THEN
    RAISE EXCEPTION 'invalid V28 exact-paid Outbox projection'
      USING ERRCODE = '22023';
  END IF;

  FOR stage IN 1..3 LOOP
    version := p_previous_invoice_version + stage;
    IF stage < 3 THEN
      payload :=
        w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_field_v1(
          pg_catalog.convert_to(nonterminal_domains[stage], 'UTF8') || pg_catalog.decode('00', 'hex')
        )
        || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_int16_v1(1::smallint)
        || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1(p_payment_id)
        || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1(p_invoice_no)
        || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1(p_order_id)
        || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1(statuses[stage])
        || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1('EXACT')
        || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_int64_v1(version)
        || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1(p_network)
        || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1(p_asset)
        || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1(p_token_contract)
        || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1(p_address)
        || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1(p_expected_amount_atomic)
        || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1(p_expected_amount_atomic)
        || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_field_v1(p_txid)
        || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_int32_v1(p_event_index)
        || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_int64_v1(p_block_number)
        || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_timestamp_v1(p_block_timestamp)
        || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_null_v1();
    ELSE
      payload :=
        w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_field_v1(
          pg_catalog.convert_to('W2CPAY_LEGACY_V28_PAYMENT_PAID_PAYLOAD_FUNDING_FACT_V1', 'UTF8')
            || pg_catalog.decode('00', 'hex')
        )
        || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_int16_v1(1::smallint)
        || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1(p_payment_id)
        || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1(p_invoice_no)
        || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1(p_order_id)
        || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1('PAID')
        || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1('EXACT')
        || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_int64_v1(version)
        || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1(p_network)
        || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1(p_asset)
        || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1(p_token_contract)
        || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1(p_address)
        || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1(p_expected_amount_atomic)
        || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1(p_expected_amount_atomic)
        || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_field_v1(p_txid)
        || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_int32_v1(p_event_index)
        || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_int64_v1(p_block_number)
        || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_timestamp_v1(p_block_timestamp)
        || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_timestamp_v1(p_owner_time);
    END IF;

    payload_sha := w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_digest_v1(payload);
    logical_row :=
      w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_field_v1(
        pg_catalog.convert_to('W2CPAY_V28_EXACT_PAID_OUTBOX_ROW_V1', 'UTF8') || pg_catalog.decode('00', 'hex')
      )
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1(statuses[stage])
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_uuid_v1(outbox_ids[stage])
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1(event_ids[stage])
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1('INVOICE')
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_uuid_v1(p_invoice_id)
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_int64_v1(version)
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1(event_types[stage])
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_int16_v1(1::smallint)
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_field_v1(payload_sha)
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_timestamp_v1(p_owner_time);

    RETURN QUERY SELECT
      stage::smallint,
      outbox_ids[stage],
      event_ids[stage],
      statuses[stage],
      event_types[stage],
      version,
      payload,
      payload_sha,
      logical_row,
      w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_digest_v1(logical_row);
  END LOOP;
END
$function$;

REVOKE ALL ON FUNCTION
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_outbox_set_v1(
    uuid, uuid, uuid, text, text, text, uuid, text, text, text, bigint,
    text, text, text, text, bytea, text, bytea, integer, bigint,
    timestamp with time zone, timestamp with time zone
  )
FROM PUBLIC,
  w2cpay_fa_admission_login,
  w2cpay_fa_fence_consumption_login,
  w2cpay_fa_exact_paid_workflow_login;

-- END SOURCE schema57_v28_exact_paid_outbox_projection_v1.sql

-- BEGIN SOURCE schema57_v28_exact_paid_hold_projection_v1.sql
-- Schema57 source unit: V28 exact-paid pristine fulfillment Hold projection.
-- This file is source-reviewed independently and is not a migration include.
-- It must be installed after the codec and UUID validator inside the final
-- drained 000057 transaction. Runtime roles receive no direct access.

SET LOCAL search_path = pg_catalog;
SET LOCAL check_function_bodies = on;
SET LOCAL ROLE w2cpay_fa_workflow_owner;

CREATE FUNCTION
w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_hold_creation_v1(
  p_hold_id uuid,
  p_ack_id text,
  p_invoice_id uuid,
  p_merchant_id uuid,
  p_store_id uuid,
  p_paid_invoice_version bigint,
  p_owner_time timestamp with time zone
)
RETURNS TABLE(
  ack_deadline timestamp with time zone,
  preimage bytea,
  digest bytea
)
LANGUAGE plpgsql
IMMUTABLE
STRICT
PARALLEL SAFE
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
DECLARE
  derived_ack_deadline timestamp with time zone := p_owner_time + INTERVAL '24 hours';
  row_preimage bytea;
BEGIN
  IF p_ack_id !~ '^fack_[0-9a-f]{64}$'
    OR p_paid_invoice_version < 1
    OR p_paid_invoice_version > 9007199254740991
    OR p_owner_time < '0001-01-01 00:00:00+00'::timestamp with time zone
    OR p_owner_time >= '10000-01-01 00:00:00+00'::timestamp with time zone
    OR derived_ack_deadline >= '10000-01-01 00:00:00+00'::timestamp with time zone
    OR NOT (
      SELECT pg_catalog.count(DISTINCT identity) = 4
        AND pg_catalog.bool_and(
          w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_valid_uuid_v1(identity)
        )
      FROM pg_catalog.unnest(ARRAY[
        p_hold_id,
        p_invoice_id,
        p_merchant_id,
        p_store_id
      ]) AS identities(identity)
    )
  THEN
    RAISE EXCEPTION 'invalid V28 exact-paid Hold creation projection'
      USING ERRCODE = '22023';
  END IF;

  row_preimage :=
    w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_field_v1(
      pg_catalog.convert_to('W2CPAY_V28_EXACT_PAID_HOLD_PENDING_CREATION_V1', 'UTF8')
        || pg_catalog.decode('00', 'hex')
    )
    || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_uuid_v1(p_hold_id)
    || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1(p_ack_id)
    || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_uuid_v1(p_invoice_id)
    || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_uuid_v1(p_merchant_id)
    || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_uuid_v1(p_store_id)
    || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_null_v1()
    || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_null_v1()
    || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_null_v1()
    || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_null_v1()
    || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_int64_v1(p_paid_invoice_version)
    || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1('HOLD_PENDING')
    || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_timestamp_v1(derived_ack_deadline)
    || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_null_v1()
    || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_null_v1()
    || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_null_v1()
    || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_null_v1()
    || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_null_v1()
    || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_null_v1()
    || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_null_v1()
    || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_int64_v1(1)
    || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_timestamp_v1(p_owner_time)
    || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_timestamp_v1(p_owner_time);

  RETURN QUERY SELECT
    derived_ack_deadline,
    row_preimage,
    w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_digest_v1(row_preimage);
END
$function$;

REVOKE ALL ON FUNCTION
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_hold_creation_v1(
    uuid, text, uuid, uuid, uuid, bigint, timestamp with time zone
  )
FROM PUBLIC,
  w2cpay_fa_admission_login,
  w2cpay_fa_fence_consumption_login,
  w2cpay_fa_exact_paid_workflow_login;

-- END SOURCE schema57_v28_exact_paid_hold_projection_v1.sql

-- BEGIN SOURCE schema57_v28_exact_paid_allocation_assertion_v1.sql
-- Schema57 source unit: V2/V3-aware deferred exact Allocation assertion.
-- The drained cutover replaces only ct_assert_v28_payment_allocation with this
-- trigger function. Transaction and Invoice/History/Outbox constraints remain
-- enabled and are forced together after receipt and protected ACK creation.

SET LOCAL search_path = pg_catalog;
SET LOCAL check_function_bodies = on;
SET LOCAL ROLE w2cpay_fa_workflow_owner;

CREATE FUNCTION
w2cpay_finality_anchor_witness_workflow_authority_pg_v2._assert_v28_exact_paid_allocation_v1()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog
SET TimeZone = 'UTC'
SET row_security = on
AS $function$
DECLARE
  allocation_row payments.payment_allocations%ROWTYPE;
  transaction_row chain.blockchain_transactions%ROWTYPE;
  invoice_row payments.invoices%ROWTYPE;
  reservation_row payments.invoice_amount_reservations%ROWTYPE;
  decision_row chain.chain_finality_decisions%ROWTYPE;
  batch_row chain.chain_dual_discovery_batches%ROWTYPE;
  compliance_row wallet.wallet_compliance_checks%ROWTYPE;
  wallet_row wallet.wallets%ROWTYPE;
  expected_evidence bytea;
  scale numeric;
BEGIN
  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION 'exact-paid Allocation deletion is forbidden'
      USING ERRCODE = '23514';
  END IF;

  SELECT * INTO STRICT allocation_row
  FROM payments.payment_allocations AS allocation_state
  WHERE allocation_state.id = NEW.id;

  SELECT * INTO STRICT transaction_row
  FROM chain.blockchain_transactions AS transaction_state
  WHERE transaction_state.id = allocation_row.blockchain_transaction_id;

  SELECT * INTO STRICT invoice_row
  FROM payments.invoices AS invoice_state
  WHERE invoice_state.id = allocation_row.invoice_id;

  SELECT * INTO STRICT reservation_row
  FROM payments.invoice_amount_reservations AS reservation_state
  WHERE reservation_state.id = allocation_row.reservation_id;

  SELECT * INTO STRICT decision_row
  FROM chain.chain_finality_decisions AS decision_state
  WHERE decision_state.id = allocation_row.finality_decision_id
    AND decision_state.blockchain_transaction_id = transaction_row.id;

  SELECT * INTO STRICT batch_row
  FROM chain.chain_dual_discovery_batches AS batch_state
  WHERE batch_state.batch_id = allocation_row.discovery_batch_id;

  SELECT * INTO STRICT compliance_row
  FROM wallet.wallet_compliance_checks AS compliance_state
  WHERE compliance_state.id = allocation_row.wallet_compliance_check_id;

  SELECT * INTO STRICT wallet_row
  FROM wallet.wallets AS wallet_state
  WHERE wallet_state.id = invoice_row.wallet_id;

  scale := pg_catalog.power(10::numeric, invoice_row.asset_decimals);
  expected_evidence := payments.compute_finalized_exact_match_evidence_v1(
    transaction_row.id,
    invoice_row.id,
    reservation_row.id,
    decision_row.id,
    batch_row.batch_id,
    compliance_row.id
  );

  IF allocation_row.match_contract_version <> 1
    OR allocation_row.status <> 'CONFIRMED'
    OR allocation_row.match_method <> 'EXACT_AMOUNT'
    OR allocation_row.allocated_amount_atomic <> transaction_row.amount_atomic
    OR allocation_row.match_evidence_sha256 IS DISTINCT FROM expected_evidence
    OR pg_catalog.octet_length(expected_evidence) <> 32
    OR allocation_row.confirmed_at <> invoice_row.paid_at
    OR allocation_row.created_at <> invoice_row.paid_at
    OR allocation_row.updated_at <> invoice_row.paid_at
    OR allocation_row.allocation_sequence IS NOT NULL
    OR allocation_row.eligibility_class IS NOT NULL
    OR allocation_row.idempotency_key_sha256 IS NOT NULL
    OR allocation_row.cumulative_evidence_sha256 IS NOT NULL
    OR allocation_row.discovery_evidence_contract_version IS NOT NULL
    OR allocation_row.discovery_provenance_transaction_id IS NOT NULL
    OR allocation_row.discovery_aggregation_id IS NOT NULL
    OR allocation_row.discovery_promotion_id IS NOT NULL
    OR allocation_row.activation_attestation_id IS NOT NULL
    OR invoice_row.status <> 'PAID'
    OR invoice_row.funding_outcome <> 'EXACT'
    OR invoice_row.review_required
    OR invoice_row.received_amount_atomic <> transaction_row.amount_atomic
    OR invoice_row.confirmed_amount_atomic <> transaction_row.amount_atomic
    OR invoice_row.received_payment_amount <> transaction_row.amount_atomic / scale
    OR invoice_row.confirmed_payment_amount <> transaction_row.amount_atomic / scale
    OR invoice_row.expected_amount_atomic <> transaction_row.amount_atomic
    OR invoice_row.chain_asset_id <> transaction_row.chain_asset_id
    OR invoice_row.payment_address_canonical <> transaction_row.to_address_canonical
    OR reservation_row.invoice_id <> invoice_row.id
    OR reservation_row.store_id <> invoice_row.store_id
    OR reservation_row.wallet_id <> invoice_row.wallet_id
    OR reservation_row.chain_asset_id <> invoice_row.chain_asset_id
    OR reservation_row.expected_amount_atomic <> invoice_row.expected_amount_atomic
    OR reservation_row.released_at IS NOT NULL
    OR transaction_row.network <> 'TRON'
    OR transaction_row.transaction_status <> 'SUCCESS'
    OR transaction_row.confirmation_status <> 'CONFIRMED'
    OR transaction_row.finality_status <> 'SATISFIED'
    OR transaction_row.match_status <> 'ALLOCATED'
    OR transaction_row.discovery_contract_version NOT IN (2, 3)
    OR transaction_row.finality_decision_id <> decision_row.id
    OR decision_row.status <> 'SATISFIED'
    OR decision_row.agreed_event_fingerprint_sha256 <>
      transaction_row.discovery_event_fingerprint_sha256
    OR batch_row.chain_asset_id <> transaction_row.chain_asset_id
    OR batch_row.outcome_status <> 'COMMITTED'
    OR compliance_row.wallet_id <> wallet_row.id
    OR compliance_row.result <> 'CLEAR'
    OR pg_catalog.octet_length(compliance_row.evidence_hash) <> 32
    OR compliance_row.checked_at > invoice_row.paid_at
    OR compliance_row.valid_until <= invoice_row.paid_at
    OR wallet_row.merchant_id <> invoice_row.merchant_id
    OR wallet_row.chain_asset_id <> invoice_row.chain_asset_id
    OR wallet_row.address_canonical <> invoice_row.payment_address_canonical
    OR wallet_row.status NOT IN ('ACTIVE', 'PAUSED')
    OR wallet_row.ownership_status NOT IN ('VERIFIED', 'EXEMPTED')
    OR wallet_row.compliance_status <> 'CLEAR'
    OR NOT EXISTS (
      SELECT 1
      FROM chain.chain_dual_discovery_event_decisions AS event_state
      WHERE event_state.batch_id = batch_row.batch_id
        AND event_state.blockchain_transaction_id = transaction_row.id
        AND event_state.txid = transaction_row.txid
        AND event_state.event_index = transaction_row.event_index
        AND event_state.observation_status = 'SHARED'
        AND event_state.fact_fingerprint_sha256 =
          transaction_row.discovery_event_fingerprint_sha256
    )
    OR chain.payment_fact_has_conflict_v1(
      transaction_row.id,
      decision_row.id,
      batch_row.batch_id
    )
    OR EXISTS (
      SELECT 1
      FROM payments.payment_allocations AS competing
      WHERE competing.id <> allocation_row.id
        AND (
          competing.invoice_id = invoice_row.id
          OR competing.blockchain_transaction_id = transaction_row.id
        )
    )
    OR EXISTS (
      SELECT 1
      FROM wallet.wallet_compliance_checks AS later_check
      WHERE later_check.wallet_id = wallet_row.id
        AND (
          later_check.checked_at > compliance_row.checked_at
          OR (
            later_check.checked_at = compliance_row.checked_at
            AND later_check.id <> compliance_row.id
          )
        )
        AND later_check.created_at <= invoice_row.paid_at
    )
    OR (
      transaction_row.discovery_contract_version = 3
      AND NOT EXISTS (
        SELECT 1
        FROM chain.chain_discovery_transaction_provenance_v1 AS provenance
        JOIN chain.chain_discovery_aggregations_v3 AS aggregation
          ON aggregation.id = provenance.aggregation_id
        JOIN chain.chain_discovery_promotions_v1 AS promotion
          ON promotion.aggregation_id = aggregation.id
        JOIN chain.chain_production_activation_attestations_v1 AS activation
          ON activation.id = provenance.activation_attestation_id
         AND activation.id = promotion.activation_attestation_id
        WHERE provenance.blockchain_transaction_id = transaction_row.id
          AND provenance.activation_attribution = 'EXACT'
          AND aggregation.status = 'COMMITTED'
          AND promotion.status = 'PROMOTED'
          AND activation.valid_from <= transaction_row.block_timestamp
          AND activation.valid_until >= transaction_row.block_timestamp
          AND NOT EXISTS (
            SELECT 1
            FROM chain.chain_production_activation_revocations_v1 AS revocation
            WHERE revocation.attestation_id = activation.id
          )
      )
    )
  THEN
    RAISE EXCEPTION 'V28 exact-paid Allocation bundle assertion failed'
      USING ERRCODE = '23514';
  END IF;

  RETURN NULL;
END
$function$;

REVOKE ALL ON FUNCTION
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    ._assert_v28_exact_paid_allocation_v1()
FROM PUBLIC,
  w2cpay_fa_admission_login,
  w2cpay_fa_fence_consumption_login,
  w2cpay_fa_exact_paid_workflow_login;

GRANT EXECUTE ON FUNCTION
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    ._assert_v28_exact_paid_allocation_v1()
TO w2cpay_table_owner;

-- END SOURCE schema57_v28_exact_paid_allocation_assertion_v1.sql

-- BEGIN SOURCE schema57_v28_exact_paid_money_apply_v1.sql
-- Schema57 source unit: sole owner-to-owner Schema54 exact-paid business writer.
--
-- The public two-text facade is owned by the isolated Workflow owner.  This
-- internal function is owned by the existing NOLOGIN state owner so the
-- released invoice protected-column trigger continues to enforce its original
-- current_user boundary.  Only the Workflow owner may execute this function;
-- no LOGIN role receives this capability.

SET LOCAL search_path = pg_catalog;
SET LOCAL check_function_bodies = on;

-- The state owner may use only these reviewed owner-side codecs/authorities.
-- This is not a runtime grant.
SET LOCAL ROLE w2cpay_fa_workflow_owner;

GRANT EXECUTE ON FUNCTION
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    ._ensure_v28_exact_paid_v3_legacy_projection_v1(uuid,bigint),
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    ._decide_v28_exact_paid_post_lock_v1(uuid,bigint,text),
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    ._generate_v28_exact_paid_owner_identities_v1(text,timestamp with time zone,uuid[]),
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    ._v28_exact_paid_allocation_v1(uuid,uuid,uuid,bytea,integer,text,text,uuid,uuid,uuid,uuid,bytea,timestamp with time zone),
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    ._v28_exact_paid_transaction_state_v1(uuid,uuid,bytea,integer,text,text,text,text,text,timestamp with time zone),
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    ._v28_exact_paid_invoice_pair_v1(uuid,text,uuid,integer,uuid,text,uuid,uuid,uuid,uuid,text,text,text,smallint,text,text,text,text,text,text,text,text,text,bytea,uuid,text,text,timestamp with time zone,text,text,boolean,bigint,timestamp with time zone,timestamp with time zone,timestamp with time zone,timestamp with time zone,timestamp with time zone,timestamp with time zone,timestamp with time zone,timestamp with time zone,timestamp with time zone,timestamp with time zone),
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    ._v28_exact_paid_history_set_v1(uuid,uuid,uuid,uuid,text,bigint,uuid,uuid,uuid,uuid,uuid,text,bytea,integer,bigint,timestamp with time zone,timestamp with time zone,timestamp with time zone,timestamp with time zone),
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    ._v28_exact_paid_outbox_set_v1(uuid,uuid,uuid,text,text,text,uuid,text,text,text,bigint,text,text,text,text,bytea,text,bytea,integer,bigint,timestamp with time zone,timestamp with time zone),
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    ._v28_exact_paid_hold_creation_v1(uuid,text,uuid,uuid,uuid,bigint,timestamp with time zone)
TO w2cpay_state_owner;

RESET ROLE;
SET LOCAL ROLE w2cpay_state_owner;

CREATE FUNCTION
w2cpay_finality_anchor_witness_workflow_authority_pg_v2._apply_v28_exact_paid_money_v1(
  p_invoice_id uuid,
  p_expected_invoice_version bigint,
  p_effect_id text
)
RETURNS TABLE(
  owner_time timestamp with time zone,
  invoice_id uuid,
  invoice_no text,
  invoice_before_sha256 bytea,
  invoice_paid_sha256 bytea,
  previous_invoice_version bigint,
  allocation_id uuid,
  allocation_sha256 bytea,
  blockchain_transaction_id uuid,
  match_evidence_sha256 bytea,
  detected_history_id uuid,
  detected_history_sha256 bytea,
  confirming_history_id uuid,
  confirming_history_sha256 bytea,
  paid_history_id uuid,
  paid_history_sha256 bytea,
  detected_outbox_id uuid,
  detected_outbox_event_id text,
  detected_outbox_sha256 bytea,
  confirming_outbox_id uuid,
  confirming_outbox_event_id text,
  confirming_outbox_sha256 bytea,
  paid_outbox_id uuid,
  paid_outbox_event_id text,
  paid_outbox_sha256 bytea,
  paid_payload_sha256 bytea,
  fulfillment_hold_id uuid,
  fulfillment_ack_id text,
  fulfillment_hold_sha256 bytea
)
LANGUAGE plpgsql
VOLATILE
STRICT
SECURITY DEFINER
SET search_path = pg_catalog
SET TimeZone = 'UTC'
SET row_security = on
AS $function$
DECLARE
  bridge record;
  authority record;
  identities record;
  invoice_before payments.invoices%ROWTYPE;
  invoice_after payments.invoices%ROWTYPE;
  intent_row payments.payment_intents%ROWTYPE;
  transaction_row chain.blockchain_transactions%ROWTYPE;
  hold_row fulfillment.holds%ROWTYPE;
  allocation_digest bytea;
  invoice_before_digest bytea;
  invoice_paid_digest bytea;
  detected_history_digest bytea;
  confirming_history_digest bytea;
  paid_history_digest bytea;
  detected_outbox_digest bytea;
  confirming_outbox_digest bytea;
  paid_outbox_digest bytea;
  paid_payload_digest bytea;
  hold_digest bytea;
  hold_deadline timestamp with time zone;
  payment_amount numeric(38,18);
  delayed_detection boolean;
  history_snapshot jsonb;
  outbox_payload jsonb;
  actual_pending_count integer;
  affected integer;
BEGIN
  IF pg_catalog.current_setting('transaction_isolation') <> 'serializable'
    OR current_user <> 'w2cpay_state_owner'
    OR p_expected_invoice_version < 1
    OR p_effect_id !~ '^[0-9a-f]{64}$'
  THEN
    RAISE EXCEPTION 'invalid V28 exact-paid money writer invocation'
      USING ERRCODE = '25001';
  END IF;

  -- The legacy PAID trigger owns a different UUID, ACK and clock.  An enabled
  -- copy would create a dual writer and is therefore a hard cutover failure.
  IF EXISTS (
    SELECT 1
    FROM pg_catalog.pg_trigger AS trigger_state
    WHERE trigger_state.tgrelid = 'payments.invoices'::pg_catalog.regclass
      AND trigger_state.tgname = 'trg_invoice_create_fulfillment_hold'
      AND NOT trigger_state.tgisinternal
      AND trigger_state.tgenabled <> 'D'
  ) THEN
    RAISE EXCEPTION 'legacy M34 paid-hold mutator remains enabled'
      USING ERRCODE = '55000';
  END IF;

  -- Cursor-before-money compatibility projection. It either reuses exact
  -- retained evidence or inserts its deterministic Schema54 projection.
  SELECT * INTO STRICT bridge
  FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    ._ensure_v28_exact_paid_v3_legacy_projection_v1(
      p_invoice_id,
      p_expected_invoice_version
    );

  IF bridge.projection_status NOT IN ('NOT_REQUIRED', 'EXISTING', 'PROJECTED')
    OR (
      bridge.projection_status IN ('EXISTING', 'PROJECTED')
      AND bridge.discovery_batch_id IS NULL
    )
  THEN
    RAISE EXCEPTION 'V28 exact-paid legacy discovery projection unavailable'
      USING ERRCODE = '55000';
  END IF;

  -- This call owns the sole post-lock clock and revalidates all mutable and
  -- immutable authority families after the complete global lock order.
  SELECT * INTO STRICT authority
  FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    ._decide_v28_exact_paid_post_lock_v1(
      p_invoice_id,
      p_expected_invoice_version,
      p_effect_id
    );

  IF authority.decision <> 'ELIGIBLE'
    OR authority.owner_time IS NULL
    OR authority.invoice_id <> p_invoice_id
    OR authority.invoice_version <> p_expected_invoice_version
    OR (
      bridge.discovery_batch_id IS NOT NULL
      AND authority.discovery_batch_id <> bridge.discovery_batch_id
    )
    OR authority.workflow_receipt_count <> 0
    OR authority.consumer_ack_count <> 0
    OR authority.quorum_evidence_count <> 2
    OR authority.contradictory_attestation_count <> 0
    OR authority.manifest_revocation_count <> 0
    OR authority.activation_revocation_count <> 0
    OR authority.competing_activation_count <> 0
    OR authority.same_pair_revocation_count <> 0
  THEN
    RAISE EXCEPTION 'V28 exact-paid authority is not eligible'
      USING ERRCODE = '55000';
  END IF;

  SELECT * INTO STRICT identities
  FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    ._generate_v28_exact_paid_owner_identities_v1(
      authority.decision,
      authority.owner_time,
      ARRAY[
        authority.invoice_id,
        authority.blockchain_transaction_id,
        authority.finality_decision_id,
        authority.wallet_id,
        authority.wallet_compliance_check_id,
        authority.store_id,
        authority.merchant_id,
        authority.payment_intent_id
      ]
    );

  -- Fresh locked-row reload. Every value below is owner-derived.
  SELECT * INTO STRICT invoice_before
  FROM payments.invoices AS invoice_state
  WHERE invoice_state.id = authority.invoice_id
    AND invoice_state.invoice_version = authority.invoice_version
  FOR UPDATE OF invoice_state;

  SELECT * INTO STRICT intent_row
  FROM payments.payment_intents AS intent_state
  WHERE intent_state.id = authority.payment_intent_id
    AND intent_state.current_invoice_id = authority.invoice_id
  FOR SHARE OF intent_state;

  SELECT * INTO STRICT transaction_row
  FROM chain.blockchain_transactions AS transaction_state
  WHERE transaction_state.id = authority.blockchain_transaction_id
  FOR UPDATE OF transaction_state;

  IF invoice_before.status NOT IN ('PENDING', 'EXPIRED')
    OR invoice_before.funding_outcome <> 'NONE'
    OR invoice_before.review_required
    OR invoice_before.received_payment_amount <> 0
    OR invoice_before.confirmed_payment_amount <> 0
    OR invoice_before.received_amount_atomic <> 0
    OR invoice_before.confirmed_amount_atomic <> 0
    OR invoice_before.detected_at IS NOT NULL
    OR invoice_before.paid_at IS NOT NULL
    OR invoice_before.expected_amount_atomic <> authority.expected_amount_atomic
    OR transaction_row.amount_atomic <> authority.expected_amount_atomic
    OR transaction_row.match_status <> 'UNMATCHED'
    OR transaction_row.transaction_status <> 'SUCCESS'
    OR transaction_row.confirmation_status <> 'CONFIRMED'
    OR transaction_row.finality_status <> 'SATISFIED'
    OR transaction_row.finality_decision_id <> authority.finality_decision_id
  THEN
    RAISE EXCEPTION 'V28 exact-paid money rows changed after authority lock'
      USING ERRCODE = '40001';
  END IF;

  payment_amount := transaction_row.amount_atomic /
    pg_catalog.power(10::numeric, invoice_before.asset_decimals);
  delayed_detection := invoice_before.status = 'EXPIRED'
    OR transaction_row.first_seen_at > invoice_before.expires_at;

  SELECT projection.digest INTO STRICT allocation_digest
  FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    ._v28_exact_paid_allocation_v1(
      identities.allocation_id,
      invoice_before.id,
      transaction_row.id,
      pg_catalog.decode(transaction_row.txid, 'hex'),
      transaction_row.event_index,
      transaction_row.amount_atomic::text,
      transaction_row.amount_atomic::text,
      authority.reservation_id,
      authority.discovery_batch_id,
      authority.finality_decision_id,
      authority.wallet_compliance_check_id,
      authority.match_evidence_sha256,
      authority.owner_time
    ) AS projection;

  PERFORM 1
  FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    ._v28_exact_paid_transaction_state_v1(
      transaction_row.id,
      identities.allocation_id,
      pg_catalog.decode(transaction_row.txid, 'hex'),
      transaction_row.event_index,
      transaction_row.amount_atomic::text,
      transaction_row.transaction_status,
      transaction_row.confirmation_status,
      transaction_row.finality_status,
      transaction_row.match_status,
      authority.owner_time
    );

  SELECT projection.digest INTO STRICT invoice_before_digest
  FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    ._v28_exact_paid_invoice_pair_v1(
      invoice_before.id, invoice_before.invoice_no, invoice_before.payment_intent_id,
      invoice_before.attempt_no, invoice_before.supersedes_invoice_id,
      invoice_before.reissue_reason, invoice_before.merchant_id, invoice_before.store_id,
      invoice_before.wallet_id, invoice_before.chain_asset_id, invoice_before.network,
      invoice_before.asset, invoice_before.token_contract, invoice_before.asset_decimals,
      invoice_before.base_payment_amount::text,
      invoice_before.expected_payment_amount::text,
      invoice_before.received_payment_amount::text,
      invoice_before.confirmed_payment_amount::text,
      invoice_before.base_amount_atomic::text, invoice_before.expected_amount_atomic::text,
      invoice_before.received_amount_atomic::text,
      invoice_before.confirmed_amount_atomic::text,
      invoice_before.payment_address, invoice_before.payment_address_canonical,
      invoice_before.exchange_rate_quote_id, invoice_before.exchange_rate::text,
      invoice_before.rate_source, invoice_before.quote_valid_until_at_creation,
      invoice_before.status, invoice_before.funding_outcome, invoice_before.review_required,
      invoice_before.invoice_version, invoice_before.created_at, invoice_before.detected_at,
      invoice_before.paid_at, invoice_before.expires_at, invoice_before.expired_at,
      invoice_before.cancelled_at, invoice_before.matching_until, invoice_before.reuse_after,
      invoice_before.updated_at, authority.owner_time
    ) AS projection
  WHERE projection.stage_sequence = 1;

  SELECT projection.digest INTO STRICT invoice_paid_digest
  FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    ._v28_exact_paid_invoice_pair_v1(
      invoice_before.id, invoice_before.invoice_no, invoice_before.payment_intent_id,
      invoice_before.attempt_no, invoice_before.supersedes_invoice_id,
      invoice_before.reissue_reason, invoice_before.merchant_id, invoice_before.store_id,
      invoice_before.wallet_id, invoice_before.chain_asset_id, invoice_before.network,
      invoice_before.asset, invoice_before.token_contract, invoice_before.asset_decimals,
      invoice_before.base_payment_amount::text,
      invoice_before.expected_payment_amount::text,
      invoice_before.received_payment_amount::text,
      invoice_before.confirmed_payment_amount::text,
      invoice_before.base_amount_atomic::text, invoice_before.expected_amount_atomic::text,
      invoice_before.received_amount_atomic::text,
      invoice_before.confirmed_amount_atomic::text,
      invoice_before.payment_address, invoice_before.payment_address_canonical,
      invoice_before.exchange_rate_quote_id, invoice_before.exchange_rate::text,
      invoice_before.rate_source, invoice_before.quote_valid_until_at_creation,
      invoice_before.status, invoice_before.funding_outcome, invoice_before.review_required,
      invoice_before.invoice_version, invoice_before.created_at, invoice_before.detected_at,
      invoice_before.paid_at, invoice_before.expires_at, invoice_before.expired_at,
      invoice_before.cancelled_at, invoice_before.matching_until, invoice_before.reuse_after,
      invoice_before.updated_at, authority.owner_time
    ) AS projection
  WHERE projection.stage_sequence = 2;

  SELECT projection.digest INTO STRICT detected_history_digest
  FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    ._v28_exact_paid_history_set_v1(
      identities.detected_history_id, identities.confirming_history_id,
      identities.paid_history_id, invoice_before.id, invoice_before.status,
      invoice_before.invoice_version, identities.allocation_id, transaction_row.id,
      authority.finality_decision_id, authority.discovery_batch_id,
      authority.wallet_compliance_check_id, transaction_row.amount_atomic::text,
      pg_catalog.decode(transaction_row.txid, 'hex'), transaction_row.event_index,
      transaction_row.block_number, transaction_row.block_timestamp,
      transaction_row.first_seen_at, invoice_before.expires_at, authority.owner_time
    ) AS projection
  WHERE projection.stage_sequence = 1;

  SELECT projection.digest INTO STRICT confirming_history_digest
  FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    ._v28_exact_paid_history_set_v1(
      identities.detected_history_id, identities.confirming_history_id,
      identities.paid_history_id, invoice_before.id, invoice_before.status,
      invoice_before.invoice_version, identities.allocation_id, transaction_row.id,
      authority.finality_decision_id, authority.discovery_batch_id,
      authority.wallet_compliance_check_id, transaction_row.amount_atomic::text,
      pg_catalog.decode(transaction_row.txid, 'hex'), transaction_row.event_index,
      transaction_row.block_number, transaction_row.block_timestamp,
      transaction_row.first_seen_at, invoice_before.expires_at, authority.owner_time
    ) AS projection
  WHERE projection.stage_sequence = 2;

  SELECT projection.digest INTO STRICT paid_history_digest
  FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    ._v28_exact_paid_history_set_v1(
      identities.detected_history_id, identities.confirming_history_id,
      identities.paid_history_id, invoice_before.id, invoice_before.status,
      invoice_before.invoice_version, identities.allocation_id, transaction_row.id,
      authority.finality_decision_id, authority.discovery_batch_id,
      authority.wallet_compliance_check_id, transaction_row.amount_atomic::text,
      pg_catalog.decode(transaction_row.txid, 'hex'), transaction_row.event_index,
      transaction_row.block_number, transaction_row.block_timestamp,
      transaction_row.first_seen_at, invoice_before.expires_at, authority.owner_time
    ) AS projection
  WHERE projection.stage_sequence = 3;

  SELECT projection.row_digest INTO STRICT detected_outbox_digest
  FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    ._v28_exact_paid_outbox_set_v1(
      identities.detected_outbox_id, identities.confirming_outbox_id,
      identities.paid_outbox_id, identities.detected_event_id,
      identities.confirming_event_id, identities.paid_event_id,
      invoice_before.id, intent_row.payment_id, invoice_before.invoice_no,
      intent_row.external_order_id, invoice_before.invoice_version,
      invoice_before.network, invoice_before.asset, invoice_before.token_contract,
      invoice_before.payment_address, invoice_before.payment_address_canonical,
      invoice_before.expected_amount_atomic::text,
      pg_catalog.decode(transaction_row.txid, 'hex'), transaction_row.event_index,
      transaction_row.block_number, transaction_row.block_timestamp, authority.owner_time
    ) AS projection
  WHERE projection.stage_sequence = 1;

  SELECT projection.row_digest INTO STRICT confirming_outbox_digest
  FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    ._v28_exact_paid_outbox_set_v1(
      identities.detected_outbox_id, identities.confirming_outbox_id,
      identities.paid_outbox_id, identities.detected_event_id,
      identities.confirming_event_id, identities.paid_event_id,
      invoice_before.id, intent_row.payment_id, invoice_before.invoice_no,
      intent_row.external_order_id, invoice_before.invoice_version,
      invoice_before.network, invoice_before.asset, invoice_before.token_contract,
      invoice_before.payment_address, invoice_before.payment_address_canonical,
      invoice_before.expected_amount_atomic::text,
      pg_catalog.decode(transaction_row.txid, 'hex'), transaction_row.event_index,
      transaction_row.block_number, transaction_row.block_timestamp, authority.owner_time
    ) AS projection
  WHERE projection.stage_sequence = 2;

  SELECT projection.row_digest, projection.payload_digest
  INTO STRICT paid_outbox_digest, paid_payload_digest
  FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    ._v28_exact_paid_outbox_set_v1(
      identities.detected_outbox_id, identities.confirming_outbox_id,
      identities.paid_outbox_id, identities.detected_event_id,
      identities.confirming_event_id, identities.paid_event_id,
      invoice_before.id, intent_row.payment_id, invoice_before.invoice_no,
      intent_row.external_order_id, invoice_before.invoice_version,
      invoice_before.network, invoice_before.asset, invoice_before.token_contract,
      invoice_before.payment_address, invoice_before.payment_address_canonical,
      invoice_before.expected_amount_atomic::text,
      pg_catalog.decode(transaction_row.txid, 'hex'), transaction_row.event_index,
      transaction_row.block_number, transaction_row.block_timestamp, authority.owner_time
    ) AS projection
  WHERE projection.stage_sequence = 3;

  SELECT projection.ack_deadline, projection.digest
  INTO STRICT hold_deadline, hold_digest
  FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    ._v28_exact_paid_hold_creation_v1(
      identities.hold_id, identities.fulfillment_ack_id, invoice_before.id,
      invoice_before.merchant_id, invoice_before.store_id,
      invoice_before.invoice_version + 3, authority.owner_time
    ) AS projection;

  -- 1. Allocation and transaction state.
  INSERT INTO payments.payment_allocations(
    id, invoice_id, blockchain_transaction_id, allocated_amount_atomic,
    match_method, status, finality_decision_id, reservation_id,
    discovery_batch_id, wallet_compliance_check_id, match_contract_version,
    match_evidence_sha256, confirmed_at, created_at, updated_at
  ) VALUES (
    identities.allocation_id, invoice_before.id, transaction_row.id,
    transaction_row.amount_atomic, 'EXACT_AMOUNT', 'CONFIRMED',
    authority.finality_decision_id, authority.reservation_id,
    authority.discovery_batch_id, authority.wallet_compliance_check_id, 1,
    authority.match_evidence_sha256, authority.owner_time,
    authority.owner_time, authority.owner_time
  );

  UPDATE chain.blockchain_transactions AS transaction_state
  SET match_status = 'ALLOCATED'
  WHERE transaction_state.id = transaction_row.id
    AND transaction_state.match_status = 'UNMATCHED';
  GET DIAGNOSTICS affected = ROW_COUNT;
  IF affected <> 1 THEN
    RAISE EXCEPTION 'V28 exact-paid transaction allocation race'
      USING ERRCODE = '40001';
  END IF;

  history_snapshot := pg_catalog.jsonb_build_object(
    'match_contract_version', 1,
    'allocation_id', identities.allocation_id::text,
    'blockchain_transaction_id', transaction_row.id::text,
    'finality_decision_id', authority.finality_decision_id::text,
    'discovery_batch_id', authority.discovery_batch_id::text,
    'wallet_compliance_check_id', authority.wallet_compliance_check_id::text,
    'amount_atomic', transaction_row.amount_atomic::text,
    'txid', transaction_row.txid,
    'event_index', transaction_row.event_index,
    'block_number', transaction_row.block_number::text,
    'block_timestamp', transaction_row.block_timestamp::text,
    'delayed_detection', delayed_detection
  );

  -- 2. DETECTED, History and Outbox.
  UPDATE payments.invoices AS invoice_state
  SET status = 'DETECTED',
      received_payment_amount = payment_amount,
      confirmed_payment_amount = payment_amount,
      received_amount_atomic = transaction_row.amount_atomic,
      confirmed_amount_atomic = transaction_row.amount_atomic,
      funding_outcome = 'EXACT',
      review_required = false,
      detected_at = authority.owner_time,
      invoice_version = invoice_state.invoice_version + 1,
      updated_at = authority.owner_time
  WHERE invoice_state.id = invoice_before.id
    AND invoice_state.invoice_version = invoice_before.invoice_version
    AND invoice_state.status = invoice_before.status
  RETURNING invoice_state.* INTO STRICT invoice_after;

  INSERT INTO payments.invoice_status_history(
    id, invoice_id, from_status, to_status, invoice_version, cause_type,
    cause_id, actor_type, actor_user_id, reason_code, reason, snapshot, created_at
  ) VALUES (
    identities.detected_history_id, invoice_before.id, invoice_before.status,
    'DETECTED', invoice_before.invoice_version + 1, 'CHAIN_EVENT',
    transaction_row.id, 'SYSTEM', NULL, 'V28_FINALIZED_EXACT_DETECTED',
    NULL, history_snapshot, authority.owner_time
  );

  outbox_payload := pg_catalog.jsonb_build_object(
    'match_contract_version', 1, 'payment_id', intent_row.payment_id,
    'invoice_no', invoice_before.invoice_no, 'order_id', intent_row.external_order_id,
    'status', 'DETECTED', 'funding_outcome', 'EXACT',
    'invoice_version', invoice_before.invoice_version + 1,
    'network', invoice_before.network, 'asset', invoice_before.asset,
    'token_contract', invoice_before.token_contract, 'address', invoice_before.payment_address,
    'expected_amount_atomic', invoice_before.expected_amount_atomic::text,
    'received_amount_atomic', transaction_row.amount_atomic::text,
    'txid', transaction_row.txid, 'event_index', transaction_row.event_index,
    'block_number', transaction_row.block_number::text,
    'block_timestamp', transaction_row.block_timestamp::text, 'paid_at', NULL
  );
  INSERT INTO infra.outbox_events(
    id, event_id, aggregate_type, aggregate_id, aggregate_version, event_type,
    payload, state, attempt_count, available_at, created_at
  ) VALUES (
    identities.detected_outbox_id, identities.detected_event_id, 'INVOICE',
    invoice_before.id, invoice_before.invoice_version + 1, 'payment.detected',
    outbox_payload, 'PENDING', 0, authority.owner_time, authority.owner_time
  );

  -- The legacy V28 writer advanced one status per transaction. Validate the
  -- same deferred Invoice funding contract after each complete stage before
  -- the next in-transaction status replaces the visible Invoice row.
  SET CONSTRAINTS payments.ct_assert_v28_invoice_funding IMMEDIATE;
  SET CONSTRAINTS payments.ct_assert_v28_invoice_funding DEFERRED;

  -- 3. CONFIRMING, History and Outbox.
  UPDATE payments.invoices AS invoice_state
  SET status = 'CONFIRMING', invoice_version = invoice_state.invoice_version + 1,
      updated_at = authority.owner_time
  WHERE invoice_state.id = invoice_before.id
    AND invoice_state.invoice_version = invoice_before.invoice_version + 1
    AND invoice_state.status = 'DETECTED'
  RETURNING invoice_state.* INTO STRICT invoice_after;

  INSERT INTO payments.invoice_status_history(
    id, invoice_id, from_status, to_status, invoice_version, cause_type,
    cause_id, actor_type, actor_user_id, reason_code, reason, snapshot, created_at
  ) VALUES (
    identities.confirming_history_id, invoice_before.id, 'DETECTED',
    'CONFIRMING', invoice_before.invoice_version + 2, 'CHAIN_EVENT',
    transaction_row.id, 'SYSTEM', NULL, 'V28_FINALIZED_EXACT_CONFIRMING',
    NULL, history_snapshot, authority.owner_time
  );

  outbox_payload := pg_catalog.jsonb_set(
    pg_catalog.jsonb_set(outbox_payload, '{status}', '"CONFIRMING"'::jsonb),
    '{invoice_version}', pg_catalog.to_jsonb(invoice_before.invoice_version + 2)
  );
  INSERT INTO infra.outbox_events(
    id, event_id, aggregate_type, aggregate_id, aggregate_version, event_type,
    payload, state, attempt_count, available_at, created_at
  ) VALUES (
    identities.confirming_outbox_id, identities.confirming_event_id, 'INVOICE',
    invoice_before.id, invoice_before.invoice_version + 2, 'payment.confirming',
    outbox_payload, 'PENDING', 0, authority.owner_time, authority.owner_time
  );

  SET CONSTRAINTS payments.ct_assert_v28_invoice_funding IMMEDIATE;
  SET CONSTRAINTS payments.ct_assert_v28_invoice_funding DEFERRED;

  -- 4. PAID, History and Outbox.
  UPDATE payments.invoices AS invoice_state
  SET status = 'PAID', paid_at = authority.owner_time,
      invoice_version = invoice_state.invoice_version + 1,
      updated_at = authority.owner_time
  WHERE invoice_state.id = invoice_before.id
    AND invoice_state.invoice_version = invoice_before.invoice_version + 2
    AND invoice_state.status = 'CONFIRMING'
  RETURNING invoice_state.* INTO STRICT invoice_after;

  INSERT INTO payments.invoice_status_history(
    id, invoice_id, from_status, to_status, invoice_version, cause_type,
    cause_id, actor_type, actor_user_id, reason_code, reason, snapshot, created_at
  ) VALUES (
    identities.paid_history_id, invoice_before.id, 'CONFIRMING', 'PAID',
    invoice_before.invoice_version + 3, 'CHAIN_EVENT', transaction_row.id,
    'SYSTEM', NULL, 'V28_FINALIZED_EXACT_PAID', NULL, history_snapshot,
    authority.owner_time
  );

  outbox_payload := pg_catalog.jsonb_set(
    pg_catalog.jsonb_set(outbox_payload, '{status}', '"PAID"'::jsonb),
    '{invoice_version}', pg_catalog.to_jsonb(invoice_before.invoice_version + 3)
  );
  outbox_payload := pg_catalog.jsonb_set(
    outbox_payload, '{paid_at}', pg_catalog.to_jsonb(authority.owner_time::text)
  );
  INSERT INTO infra.outbox_events(
    id, event_id, aggregate_type, aggregate_id, aggregate_version, event_type,
    payload, state, attempt_count, available_at, created_at
  ) VALUES (
    identities.paid_outbox_id, identities.paid_event_id, 'INVOICE',
    invoice_before.id, invoice_before.invoice_version + 3, 'payment.paid',
    outbox_payload, 'PENDING', 0, authority.owner_time, authority.owner_time
  );

  SET CONSTRAINTS payments.ct_assert_v28_invoice_funding IMMEDIATE;
  SET CONSTRAINTS payments.ct_assert_v28_invoice_funding DEFERRED;

  SELECT pg_catalog.count(*)::integer INTO actual_pending_count
  FROM payments.invoices AS open_invoice
  WHERE open_invoice.wallet_id = invoice_before.wallet_id
    AND open_invoice.status IN ('PENDING','DETECTED','PARTIAL','CONFIRMING','OVERPAID');

  UPDATE wallet.wallets AS wallet_state
  SET current_pending_count = actual_pending_count,
      version = wallet_state.version + 1,
      updated_at = authority.owner_time
  WHERE wallet_state.id = invoice_before.wallet_id;

  -- 5. Explicit pristine Hold. No default UUID/time and no conflict fallback.
  INSERT INTO fulfillment.holds(
    id, ack_id, invoice_id, merchant_id, store_id, webhook_event_id,
    webhook_delivery_id, event_id, delivery_id, invoice_version, state,
    ack_deadline, acknowledged_at, manual_review_at,
    acknowledged_by_api_key_id, processing_result, merchant_order_status,
    idempotency_key_hash, request_fingerprint, version, created_at, updated_at
  ) VALUES (
    identities.hold_id, identities.fulfillment_ack_id, invoice_before.id,
    invoice_before.merchant_id, invoice_before.store_id, NULL, NULL, NULL, NULL,
    invoice_before.invoice_version + 3, 'HOLD_PENDING', hold_deadline,
    NULL, NULL, NULL, NULL, NULL, NULL, NULL, 1,
    authority.owner_time, authority.owner_time
  );

  SELECT * INTO STRICT hold_row
  FROM fulfillment.holds AS hold_state
  WHERE hold_state.id = identities.hold_id
    AND hold_state.invoice_id = invoice_before.id
  FOR SHARE OF hold_state;

  IF invoice_after.status <> 'PAID'
    OR invoice_after.invoice_version <> invoice_before.invoice_version + 3
    OR invoice_after.paid_at <> authority.owner_time
    OR invoice_after.detected_at <> authority.owner_time
    OR hold_row.ack_id <> identities.fulfillment_ack_id
    OR hold_row.invoice_version <> invoice_after.invoice_version
    OR hold_row.state <> 'HOLD_PENDING'
    OR hold_row.ack_deadline <> hold_deadline
    OR hold_row.created_at <> authority.owner_time
    OR hold_row.updated_at <> authority.owner_time
  THEN
    RAISE EXCEPTION 'V28 exact-paid business bundle reload failed'
      USING ERRCODE = 'P2300';
  END IF;

  RETURN QUERY SELECT
    authority.owner_time,
    invoice_before.id,
    invoice_before.invoice_no::text,
    invoice_before_digest,
    invoice_paid_digest,
    invoice_before.invoice_version,
    identities.allocation_id,
    allocation_digest,
    transaction_row.id,
    authority.match_evidence_sha256,
    identities.detected_history_id,
    detected_history_digest,
    identities.confirming_history_id,
    confirming_history_digest,
    identities.paid_history_id,
    paid_history_digest,
    identities.detected_outbox_id,
    identities.detected_event_id,
    detected_outbox_digest,
    identities.confirming_outbox_id,
    identities.confirming_event_id,
    confirming_outbox_digest,
    identities.paid_outbox_id,
    identities.paid_event_id,
    paid_outbox_digest,
    paid_payload_digest,
    identities.hold_id,
    identities.fulfillment_ack_id,
    hold_digest;
END
$function$;

REVOKE ALL ON FUNCTION
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    ._apply_v28_exact_paid_money_v1(uuid,bigint,text)
FROM PUBLIC,
  w2cpay_fa_admission_login,
  w2cpay_fa_fence_consumption_login,
  w2cpay_fa_exact_paid_workflow_login;

GRANT EXECUTE ON FUNCTION
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    ._apply_v28_exact_paid_money_v1(uuid,bigint,text)
TO w2cpay_fa_workflow_owner;

-- END SOURCE schema57_v28_exact_paid_money_apply_v1.sql

-- BEGIN SOURCE schema57_v28_exact_paid_receipt_v1.sql
-- Schema57 source unit: V28 exact-paid permanent canonical receipt.
-- This file is source-reviewed independently and is not a migration include.
-- It must be installed after all constituent projection functions inside the
-- final drained 000057 transaction. Runtime roles receive no direct access.

SET LOCAL search_path = pg_catalog;
SET LOCAL check_function_bodies = on;
SET LOCAL ROLE w2cpay_fa_workflow_owner;

CREATE FUNCTION
w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_receipt_v1(
  p_business_root_id text,
  p_effect_id bytea,
  p_intent_id text,
  p_durable_intent_sha256 bytea,
  p_mutation_request_sha256 bytea,
  p_protected_effect_payload_sha256 bytea,
  p_record_sha256 bytea,
  p_stored_consumption_outcome_sha256 bytea,
  p_consumed_fence_sha256 bytea,
  p_invoice_id uuid,
  p_invoice_no text,
  p_invoice_before_sha256 bytea,
  p_invoice_paid_sha256 bytea,
  p_previous_invoice_version bigint,
  p_allocation_id uuid,
  p_allocation_sha256 bytea,
  p_blockchain_transaction_id uuid,
  p_match_evidence_sha256 bytea,
  p_detected_history_id uuid,
  p_detected_history_sha256 bytea,
  p_confirming_history_id uuid,
  p_confirming_history_sha256 bytea,
  p_paid_history_id uuid,
  p_paid_history_sha256 bytea,
  p_detected_outbox_id uuid,
  p_detected_outbox_event_id text,
  p_detected_outbox_sha256 bytea,
  p_confirming_outbox_id uuid,
  p_confirming_outbox_event_id text,
  p_confirming_outbox_sha256 bytea,
  p_paid_outbox_id uuid,
  p_paid_outbox_event_id text,
  p_paid_outbox_sha256 bytea,
  p_paid_payload_sha256 bytea,
  p_fulfillment_hold_id uuid,
  p_fulfillment_ack_id text,
  p_fulfillment_hold_sha256 bytea,
  p_protected_consumer_outbox_id text,
  p_protected_consumer_outbox_payload_sha256 bytea,
  p_owner_time timestamp with time zone
)
RETURNS TABLE(
  receipt_raw bytea,
  receipt_sha256 bytea
)
LANGUAGE plpgsql
IMMUTABLE
STRICT
PARALLEL SAFE
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
DECLARE
  zero_digest constant bytea := pg_catalog.decode(pg_catalog.repeat('00', 32), 'hex');
  paid_at_text text;
  hold_deadline_text text;
  canonical_json text;
  canonical_raw bytea;
BEGIN
  IF p_business_root_id !~ '^[a-z0-9][a-z0-9._:-]{2,127}$'
    OR p_intent_id !~ '^[a-z0-9][a-z0-9._:-]{2,127}$'
    OR p_protected_consumer_outbox_id !~ '^[a-z0-9][a-z0-9._:-]{2,127}$'
    OR p_invoice_no !~ '^inv_[0-9A-HJKMNP-TV-Z]{26}$'
    OR p_previous_invoice_version < 1
    OR p_previous_invoice_version > 9007199254740988
    OR p_detected_outbox_event_id !~ '^evt_[0-9a-f]{32}$'
    OR p_confirming_outbox_event_id !~ '^evt_[0-9a-f]{32}$'
    OR p_paid_outbox_event_id !~ '^evt_[0-9a-f]{32}$'
    OR p_fulfillment_ack_id !~ '^fack_[0-9a-f]{64}$'
    OR p_owner_time < '0001-01-01 00:00:00+00'::timestamp with time zone
    OR p_owner_time + INTERVAL '24 hours' >= '10000-01-01 00:00:00+00'::timestamp with time zone
    OR p_invoice_before_sha256 = p_invoice_paid_sha256
    OR NOT (
      SELECT pg_catalog.count(value) = 20
        AND pg_catalog.bool_and(
          pg_catalog.octet_length(value) = 32 AND value <> zero_digest
        )
      FROM pg_catalog.unnest(ARRAY[
        p_effect_id,
        p_durable_intent_sha256,
        p_mutation_request_sha256,
        p_protected_effect_payload_sha256,
        p_record_sha256,
        p_stored_consumption_outcome_sha256,
        p_consumed_fence_sha256,
        p_invoice_before_sha256,
        p_invoice_paid_sha256,
        p_allocation_sha256,
        p_match_evidence_sha256,
        p_detected_history_sha256,
        p_confirming_history_sha256,
        p_paid_history_sha256,
        p_detected_outbox_sha256,
        p_confirming_outbox_sha256,
        p_paid_outbox_sha256,
        p_paid_payload_sha256,
        p_fulfillment_hold_sha256,
        p_protected_consumer_outbox_payload_sha256
      ]) digests(value)
    )
    OR NOT (
      SELECT pg_catalog.count(value) = 10
        AND pg_catalog.count(DISTINCT value) = 10
        AND pg_catalog.bool_and(
          w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_valid_uuid_v1(value)
        )
      FROM pg_catalog.unnest(ARRAY[
        p_invoice_id,
        p_allocation_id,
        p_blockchain_transaction_id,
        p_detected_history_id,
        p_confirming_history_id,
        p_paid_history_id,
        p_detected_outbox_id,
        p_confirming_outbox_id,
        p_paid_outbox_id,
        p_fulfillment_hold_id
      ]) identities(value)
    )
    OR pg_catalog.cardinality(ARRAY[
      p_detected_outbox_event_id,
      p_confirming_outbox_event_id,
      p_paid_outbox_event_id
    ]) <> (
      SELECT pg_catalog.count(DISTINCT value)
      FROM pg_catalog.unnest(ARRAY[
        p_detected_outbox_event_id,
        p_confirming_outbox_event_id,
        p_paid_outbox_event_id
      ]) event_ids(value)
    )
  THEN
    RAISE EXCEPTION 'invalid V28 exact-paid receipt projection'
      USING ERRCODE = '22023';
  END IF;

  paid_at_text := pg_catalog.to_char(
    p_owner_time AT TIME ZONE 'UTC',
    'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'
  );
  hold_deadline_text := pg_catalog.to_char(
    (p_owner_time + INTERVAL '24 hours') AT TIME ZONE 'UTC',
    'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'
  );

  canonical_json :=
    '{"schema":' || pg_catalog.to_json('w2cpay.finality-anchor-witness-v28-exact-paid-receipt.v1'::text)::text
    || ',"business_root_id":' || pg_catalog.to_json(p_business_root_id)::text
    || ',"effect_id":' || pg_catalog.to_json(pg_catalog.encode(p_effect_id, 'hex'))::text
    || ',"intent_id":' || pg_catalog.to_json(p_intent_id)::text
    || ',"durable_intent_sha256":' || pg_catalog.to_json(pg_catalog.encode(p_durable_intent_sha256, 'hex'))::text
    || ',"mutation_request_sha256":' || pg_catalog.to_json(pg_catalog.encode(p_mutation_request_sha256, 'hex'))::text
    || ',"protected_effect_payload_sha256":' || pg_catalog.to_json(pg_catalog.encode(p_protected_effect_payload_sha256, 'hex'))::text
    || ',"record_sha256":' || pg_catalog.to_json(pg_catalog.encode(p_record_sha256, 'hex'))::text
    || ',"stored_consumption_outcome_sha256":' || pg_catalog.to_json(pg_catalog.encode(p_stored_consumption_outcome_sha256, 'hex'))::text
    || ',"consumed_fence_sha256":' || pg_catalog.to_json(pg_catalog.encode(p_consumed_fence_sha256, 'hex'))::text
    || ',"operation_kind":' || pg_catalog.to_json('apply-v28-exact-paid-v1'::text)::text
    || ',"invoice_id":' || pg_catalog.to_json(p_invoice_id::text)::text
    || ',"invoice_no":' || pg_catalog.to_json(p_invoice_no)::text
    || ',"invoice_before_sha256":' || pg_catalog.to_json(pg_catalog.encode(p_invoice_before_sha256, 'hex'))::text
    || ',"invoice_paid_sha256":' || pg_catalog.to_json(pg_catalog.encode(p_invoice_paid_sha256, 'hex'))::text
    || ',"previous_invoice_version":' || p_previous_invoice_version::text
    || ',"detected_invoice_version":' || (p_previous_invoice_version + 1)::text
    || ',"confirming_invoice_version":' || (p_previous_invoice_version + 2)::text
    || ',"paid_invoice_version":' || (p_previous_invoice_version + 3)::text
    || ',"allocation_id":' || pg_catalog.to_json(p_allocation_id::text)::text
    || ',"allocation_sha256":' || pg_catalog.to_json(pg_catalog.encode(p_allocation_sha256, 'hex'))::text
    || ',"blockchain_transaction_id":' || pg_catalog.to_json(p_blockchain_transaction_id::text)::text
    || ',"match_evidence_sha256":' || pg_catalog.to_json(pg_catalog.encode(p_match_evidence_sha256, 'hex'))::text
    || ',"detected_history_id":' || pg_catalog.to_json(p_detected_history_id::text)::text
    || ',"detected_history_sha256":' || pg_catalog.to_json(pg_catalog.encode(p_detected_history_sha256, 'hex'))::text
    || ',"confirming_history_id":' || pg_catalog.to_json(p_confirming_history_id::text)::text
    || ',"confirming_history_sha256":' || pg_catalog.to_json(pg_catalog.encode(p_confirming_history_sha256, 'hex'))::text
    || ',"paid_history_id":' || pg_catalog.to_json(p_paid_history_id::text)::text
    || ',"paid_history_sha256":' || pg_catalog.to_json(pg_catalog.encode(p_paid_history_sha256, 'hex'))::text
    || ',"detected_outbox_id":' || pg_catalog.to_json(p_detected_outbox_id::text)::text
    || ',"detected_outbox_event_id":' || pg_catalog.to_json(p_detected_outbox_event_id)::text
    || ',"detected_outbox_sha256":' || pg_catalog.to_json(pg_catalog.encode(p_detected_outbox_sha256, 'hex'))::text
    || ',"confirming_outbox_id":' || pg_catalog.to_json(p_confirming_outbox_id::text)::text
    || ',"confirming_outbox_event_id":' || pg_catalog.to_json(p_confirming_outbox_event_id)::text
    || ',"confirming_outbox_sha256":' || pg_catalog.to_json(pg_catalog.encode(p_confirming_outbox_sha256, 'hex'))::text
    || ',"paid_outbox_id":' || pg_catalog.to_json(p_paid_outbox_id::text)::text
    || ',"paid_outbox_event_id":' || pg_catalog.to_json(p_paid_outbox_event_id)::text
    || ',"paid_outbox_sha256":' || pg_catalog.to_json(pg_catalog.encode(p_paid_outbox_sha256, 'hex'))::text
    || ',"paid_payload_sha256":' || pg_catalog.to_json(pg_catalog.encode(p_paid_payload_sha256, 'hex'))::text
    || ',"fulfillment_hold_id":' || pg_catalog.to_json(p_fulfillment_hold_id::text)::text
    || ',"fulfillment_ack_id":' || pg_catalog.to_json(p_fulfillment_ack_id)::text
    || ',"fulfillment_hold_sha256":' || pg_catalog.to_json(pg_catalog.encode(p_fulfillment_hold_sha256, 'hex'))::text
    || ',"fulfillment_hold_deadline":' || pg_catalog.to_json(hold_deadline_text)::text
    || ',"protected_consumer_outbox_id":' || pg_catalog.to_json(p_protected_consumer_outbox_id)::text
    || ',"protected_consumer_outbox_payload_sha256":' || pg_catalog.to_json(pg_catalog.encode(p_protected_consumer_outbox_payload_sha256, 'hex'))::text
    || ',"paid_at":' || pg_catalog.to_json(paid_at_text)::text
    || '}';
  canonical_raw := pg_catalog.convert_to(canonical_json, 'UTF8');
  IF pg_catalog.octet_length(canonical_raw) > 32768 THEN
    RAISE EXCEPTION 'invalid V28 exact-paid receipt projection'
      USING ERRCODE = '22023';
  END IF;

  RETURN QUERY SELECT
    canonical_raw,
    w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_digest_v1(canonical_raw);
END
$function$;

REVOKE ALL ON FUNCTION
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_receipt_v1(
    text, bytea, text, bytea, bytea, bytea, bytea, bytea, bytea,
    uuid, text, bytea, bytea, bigint, uuid, bytea, uuid, bytea,
    uuid, bytea, uuid, bytea, uuid, bytea,
    uuid, text, bytea, uuid, text, bytea, uuid, text, bytea, bytea,
    uuid, text, bytea, text, bytea, timestamp with time zone
  )
FROM PUBLIC,
  w2cpay_fa_admission_login,
  w2cpay_fa_fence_consumption_login,
  w2cpay_fa_exact_paid_workflow_login;

-- END SOURCE schema57_v28_exact_paid_receipt_v1.sql

-- BEGIN SOURCE schema57_v28_exact_paid_facade_v1.sql
-- Schema57 source unit: sole two-text exact-paid runtime facade.
-- Installed owner-only first. The drained cutover grants the reviewed runtime
-- EXECUTE only after legacy writers are unusable and all assertions pass.

SET LOCAL search_path = pg_catalog;
SET LOCAL check_function_bodies = on;
SET LOCAL ROLE w2cpay_fa_workflow_owner;

CREATE FUNCTION
w2cpay_finality_anchor_witness_workflow_authority_pg_v2.apply_or_resolve_v28_exact_paid_v1(
  claimed_business_root text,
  claimed_effect_id text
)
RETURNS TABLE(
  status text,
  receipt_raw bytea,
  commit_required boolean
)
LANGUAGE plpgsql
VOLATILE
STRICT
SECURITY DEFINER
SET search_path = pg_catalog
SET TimeZone = 'UTC'
SET row_security = on
AS $function$
DECLARE
  replay record;
  locator record;
  protected_authority record;
  money record;
  receipt_projection record;
  ack_projection record;
BEGIN
  PERFORM w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    ._assert_v28_exact_paid_runtime_v1(claimed_business_root);

  SELECT * INTO replay
  FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    ._load_v28_exact_paid_replay_v1(
      claimed_business_root,
      claimed_effect_id
    );
  IF replay.status IS NOT NULL THEN
    RETURN QUERY SELECT replay.status, replay.receipt_raw, false;
    RETURN;
  END IF;

  -- Protected authority precedes every money lock. The locator parses only
  -- owner-locked bytes; callers cannot supply Invoice identity or version.
  SELECT * INTO STRICT protected_authority
  FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    ._lock_v28_exact_paid_authority_v1(claimed_effect_id);

  SELECT * INTO STRICT locator
  FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    ._v28_exact_paid_authority_locator_v1(claimed_effect_id);

  IF locator.business_root_id <> claimed_business_root
    OR locator.effect_id <> claimed_effect_id
    OR locator.effect_id <> protected_authority.effect_id
    OR locator.intent_id <> protected_authority.intent_id
    OR locator.durable_intent_sha256 <> protected_authority.durable_intent_sha256
    OR locator.mutation_request_sha256 <> protected_authority.mutation_request_sha256
    OR locator.protected_envelope_sha256 <>
      protected_authority.protected_envelope_sha256
  THEN
    RAISE EXCEPTION 'V28 exact-paid claimed authority mismatch'
      USING ERRCODE = 'P2301';
  END IF;

  SELECT * INTO STRICT money
  FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    ._apply_v28_exact_paid_money_v1(
      locator.invoice_id,
      locator.expected_invoice_version,
      claimed_effect_id
    );

  SELECT * INTO STRICT receipt_projection
  FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    ._v28_exact_paid_receipt_v1(
      claimed_business_root,
      pg_catalog.decode(claimed_effect_id, 'hex'),
      locator.intent_id,
      pg_catalog.decode(locator.durable_intent_sha256, 'hex'),
      pg_catalog.decode(locator.mutation_request_sha256, 'hex'),
      pg_catalog.decode(locator.protected_effect_payload_sha256, 'hex'),
      pg_catalog.decode(protected_authority.record_sha256, 'hex'),
      pg_catalog.decode(protected_authority.stored_consumption_outcome_sha256, 'hex'),
      pg_catalog.decode(protected_authority.consumed_fence_sha256, 'hex'),
      money.invoice_id, money.invoice_no,
      money.invoice_before_sha256, money.invoice_paid_sha256,
      money.previous_invoice_version,
      money.allocation_id, money.allocation_sha256,
      money.blockchain_transaction_id, money.match_evidence_sha256,
      money.detected_history_id, money.detected_history_sha256,
      money.confirming_history_id, money.confirming_history_sha256,
      money.paid_history_id, money.paid_history_sha256,
      money.detected_outbox_id, money.detected_outbox_event_id,
      money.detected_outbox_sha256,
      money.confirming_outbox_id, money.confirming_outbox_event_id,
      money.confirming_outbox_sha256,
      money.paid_outbox_id, money.paid_outbox_event_id,
      money.paid_outbox_sha256, money.paid_payload_sha256,
      money.fulfillment_hold_id, money.fulfillment_ack_id,
      money.fulfillment_hold_sha256,
      protected_authority.protected_consumer_outbox_id,
      pg_catalog.decode(locator.protected_envelope_sha256, 'hex'),
      money.owner_time
    );

  -- 6. Permanent workflow receipt.
  INSERT INTO w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    .workflow_effect_receipts(
      effect_id, business_root_id, intent_id, durable_intent_sha256,
      mutation_request_sha256, payload_sha256, record_sha256,
      stored_consumption_outcome_sha256, consumed_fence_sha256,
      target_aggregate_id, previous_aggregate_version,
      previous_aggregate_state_sha256, applied_aggregate_version,
      applied_aggregate_state_sha256, applied_at, receipt_raw, receipt_sha256
    ) VALUES (
      claimed_effect_id, claimed_business_root, locator.intent_id,
      locator.durable_intent_sha256, locator.mutation_request_sha256,
      locator.protected_effect_payload_sha256,
      protected_authority.record_sha256,
      protected_authority.stored_consumption_outcome_sha256,
      protected_authority.consumed_fence_sha256,
      protected_authority.effect_payload_target_aggregate_id,
      protected_authority.effect_payload_expected_aggregate_version,
      protected_authority.effect_payload_expected_aggregate_state_sha256,
      protected_authority.effect_payload_next_aggregate_version,
      protected_authority.effect_payload_next_aggregate_state_sha256,
      money.owner_time, receipt_projection.receipt_raw,
      pg_catalog.encode(receipt_projection.receipt_sha256, 'hex')
    );

  SELECT * INTO STRICT ack_projection
  FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    ._v28_exact_paid_consumer_ack_v1(
      protected_authority.protected_consumer_outbox_id,
      pg_catalog.decode(claimed_effect_id, 'hex'),
      receipt_projection.receipt_raw,
      money.owner_time
    );

  -- 7. Protected consumer Outbox ACK.
  INSERT INTO w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    .consumer_outbox_acks(outbox_id,effect_id,receipt_sha256,acknowledged_at)
  VALUES (
    ack_projection.outbox_id,
    ack_projection.effect_id,
    ack_projection.receipt_sha256,
    ack_projection.acknowledged_at
  );

  -- 8. Force every deferred business assertion before a commit-capable result.
  SET CONSTRAINTS ALL IMMEDIATE;

  SELECT * INTO STRICT replay
  FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    ._load_v28_exact_paid_replay_v1(
      claimed_business_root,
      claimed_effect_id
    );
  IF replay.status <> 'APPLIED_EXACT'
    OR replay.commit_required
    OR replay.receipt_raw IS DISTINCT FROM receipt_projection.receipt_raw
  THEN
    RAISE EXCEPTION 'V28 exact-paid permanent bundle reload failed'
      USING ERRCODE = 'P2302';
  END IF;

  RETURN QUERY SELECT 'APPLIED_EXACT'::text, replay.receipt_raw, true;
END
$function$;

REVOKE ALL ON FUNCTION
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    .apply_or_resolve_v28_exact_paid_v1(text,text)
FROM PUBLIC,
  w2cpay_fa_admission_login,
  w2cpay_fa_fence_consumption_login,
  w2cpay_fa_exact_paid_workflow_login;

-- Deliberately no runtime grant in this owner-only source unit.

-- END SOURCE schema57_v28_exact_paid_facade_v1.sql

-- BEGIN SOURCE schema57_v28_exact_paid_delivery_v1.sql
-- Schema57 source unit: durable coordinator work discovery and lease state.
-- Runtime receives only the three SECURITY DEFINER routines below; it never
-- receives relation access or authority to invent an intent, Record, effect,
-- lease generation, or terminal result.

RESET ROLE;
SET LOCAL search_path = pg_catalog;
SET LOCAL ROLE w2cpay_fa_intent_owner;

CREATE INDEX idx_v28_exact_paid_delivery_candidates_v1
ON w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents(
  principal_id, created_at, intent_id
)
INCLUDE (effect_id, observed_record_sha256)
WHERE observed_record_raw IS NOT NULL
  AND observed_record_sha256 IS NOT NULL;

CREATE FUNCTION w2cpay_finality_anchor_witness_intent_pg_v2
  ._v28_exact_paid_delivery_candidates_v1(
    expected_principal text
  ) RETURNS TABLE(
    intent_id text,
    effect_id text,
    principal_id text,
    observed_record_raw bytea,
    created_at timestamp with time zone
  )
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path=pg_catalog AS $function$
SELECT durable.intent_id::text, durable.effect_id::text,
  durable.principal_id::text, durable.observed_record_raw, durable.created_at
FROM w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents AS durable
JOIN w2cpay_finality_anchor_witness_intent_pg_v2.effect_authorizations AS effect
  ON effect.effect_id=durable.effect_id
 AND effect.intent_id=durable.intent_id
JOIN w2cpay_finality_anchor_witness_intent_pg_v2.policy_roots AS root
  ON root.principal_id=durable.principal_id
WHERE durable.principal_id=expected_principal
  AND durable.observed_record_raw IS NOT NULL
  AND durable.observed_record_sha256 IS NOT NULL
  AND effect.active
  AND root.active
  AND root.current_policy_revision=effect.policy_revision
ORDER BY durable.created_at, durable.intent_id;
$function$;
REVOKE ALL ON FUNCTION
  w2cpay_finality_anchor_witness_intent_pg_v2
    ._v28_exact_paid_delivery_candidates_v1(text)
FROM PUBLIC,
  w2cpay_fa_admission_login,
  w2cpay_fa_fence_consumption_login,
  w2cpay_fa_exact_paid_workflow_login;
GRANT EXECUTE ON FUNCTION
  w2cpay_finality_anchor_witness_intent_pg_v2
    ._v28_exact_paid_delivery_candidates_v1(text)
TO w2cpay_fa_admission_owner;

RESET ROLE;
SET LOCAL search_path = pg_catalog;
SET LOCAL ROLE w2cpay_fa_admission_owner;

CREATE TABLE w2cpay_finality_anchor_witness_admission_pg_v2.exact_paid_delivery_jobs (
  intent_id text PRIMARY KEY,
  effect_id text NOT NULL UNIQUE,
  principal_id text NOT NULL,
  state text NOT NULL DEFAULT 'PENDING'
    CHECK (state IN ('PENDING','LEASED','APPLIED','MANUAL')),
  lease_worker_id uuid,
  lease_generation bigint NOT NULL DEFAULT 0
    CHECK (lease_generation BETWEEN 0 AND 9223372036854775807),
  lease_expires_at timestamp with time zone,
  next_attempt_at timestamp with time zone NOT NULL
    DEFAULT pg_catalog.clock_timestamp(),
  last_result text,
  terminal_at timestamp with time zone,
  created_at timestamp with time zone NOT NULL
    DEFAULT pg_catalog.clock_timestamp(),
  updated_at timestamp with time zone NOT NULL
    DEFAULT pg_catalog.clock_timestamp(),
  FOREIGN KEY (intent_id, effect_id)
    REFERENCES w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents (
      intent_id, effect_id
    ),
  CHECK (
    (state='LEASED') =
      (lease_worker_id IS NOT NULL AND lease_expires_at IS NOT NULL)
  ),
  CHECK (
    (state IN ('APPLIED','MANUAL')) = (terminal_at IS NOT NULL)
  ),
  CHECK (lease_expires_at IS NULL OR lease_expires_at < 'infinity'::timestamptz),
  CHECK (next_attempt_at < 'infinity'::timestamptz),
  CHECK (created_at < 'infinity'::timestamptz),
  CHECK (updated_at < 'infinity'::timestamptz)
);
CREATE INDEX idx_exact_paid_delivery_ready_v1
ON w2cpay_finality_anchor_witness_admission_pg_v2.exact_paid_delivery_jobs(
  next_attempt_at, created_at, intent_id
)
WHERE state IN ('PENDING','LEASED');

CREATE FUNCTION w2cpay_finality_anchor_witness_admission_pg_v2
  .claim_v28_exact_paid_delivery_v1(
    expected_principal text,
    expected_mode text,
    requested_worker_id uuid,
    requested_lease_seconds integer
  ) RETURNS TABLE(
    intent_id text,
    observed_record_raw bytea,
    lease_generation bigint
  )
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog AS $function$
DECLARE protected_now timestamp with time zone := pg_catalog.clock_timestamp();
BEGIN
  PERFORM w2cpay_finality_anchor_witness_admission_pg_v2._assert_runtime_v2(
    expected_principal, expected_mode
  );
  IF requested_worker_id IS NULL
    OR requested_worker_id='00000000-0000-0000-0000-000000000000'::uuid
    OR requested_lease_seconds NOT BETWEEN 15 AND 300
  THEN
    RAISE EXCEPTION 'invalid exact-paid delivery lease request'
      USING ERRCODE='22023';
  END IF;

  INSERT INTO w2cpay_finality_anchor_witness_admission_pg_v2.exact_paid_delivery_jobs(
    intent_id, effect_id, principal_id, next_attempt_at, created_at, updated_at
  )
  SELECT source.intent_id, source.effect_id, source.principal_id,
    protected_now, protected_now, protected_now
  FROM w2cpay_finality_anchor_witness_intent_pg_v2
    ._v28_exact_paid_delivery_candidates_v1(expected_principal) AS source
  ON CONFLICT DO NOTHING;

  RETURN QUERY
  WITH candidate AS (
    SELECT job.intent_id
    FROM w2cpay_finality_anchor_witness_admission_pg_v2.exact_paid_delivery_jobs AS job
    WHERE (
      job.state='PENDING' AND job.next_attempt_at <= protected_now
    ) OR (
      job.state='LEASED' AND job.lease_expires_at <= protected_now
    )
    ORDER BY job.next_attempt_at, job.created_at, job.intent_id
    FOR UPDATE SKIP LOCKED
    LIMIT 1
  ), claimed AS (
    UPDATE w2cpay_finality_anchor_witness_admission_pg_v2.exact_paid_delivery_jobs AS job
    SET state='LEASED',
        lease_worker_id=requested_worker_id,
        lease_generation=job.lease_generation+1,
        lease_expires_at=protected_now
          + pg_catalog.make_interval(secs=>requested_lease_seconds),
        terminal_at=NULL,
        updated_at=protected_now
    FROM candidate
    WHERE job.intent_id=candidate.intent_id
      AND job.lease_generation < 9223372036854775807
    RETURNING job.intent_id, job.lease_generation
  )
  SELECT source.intent_id, source.observed_record_raw,
    claimed.lease_generation
  FROM claimed
  JOIN w2cpay_finality_anchor_witness_intent_pg_v2
    ._v28_exact_paid_delivery_candidates_v1(expected_principal) AS source
    ON source.intent_id=claimed.intent_id;
END
$function$;

CREATE FUNCTION w2cpay_finality_anchor_witness_admission_pg_v2
  .renew_v28_exact_paid_delivery_v1(
    expected_principal text,
    expected_mode text,
    requested_intent_id text,
    requested_worker_id uuid,
    requested_lease_generation bigint,
    requested_lease_seconds integer
  ) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog AS $function$
DECLARE protected_now timestamp with time zone := pg_catalog.clock_timestamp();
DECLARE changed integer;
BEGIN
  PERFORM w2cpay_finality_anchor_witness_admission_pg_v2._assert_runtime_v2(
    expected_principal, expected_mode
  );
  IF requested_intent_id !~ '^[a-z0-9][a-z0-9._:-]{2,127}$'
    OR requested_worker_id IS NULL
    OR requested_worker_id='00000000-0000-0000-0000-000000000000'::uuid
    OR requested_lease_generation NOT BETWEEN 1 AND 9223372036854775807
    OR requested_lease_seconds NOT BETWEEN 15 AND 300
  THEN
    RAISE EXCEPTION 'invalid exact-paid delivery lease renewal'
      USING ERRCODE='22023';
  END IF;
  UPDATE w2cpay_finality_anchor_witness_admission_pg_v2.exact_paid_delivery_jobs AS job
  SET lease_expires_at=protected_now
        + pg_catalog.make_interval(secs=>requested_lease_seconds),
      updated_at=protected_now
  WHERE job.intent_id=requested_intent_id
    AND job.state='LEASED'
    AND job.lease_worker_id=requested_worker_id
    AND job.lease_generation=requested_lease_generation
    AND job.lease_expires_at > protected_now
    AND job.principal_id=expected_principal;
  GET DIAGNOSTICS changed = ROW_COUNT;
  RETURN changed=1;
END
$function$;

CREATE FUNCTION w2cpay_finality_anchor_witness_admission_pg_v2
  .finish_v28_exact_paid_delivery_v1(
    expected_principal text,
    expected_mode text,
    requested_intent_id text,
    requested_worker_id uuid,
    requested_lease_generation bigint,
    requested_result text,
    requested_retry_seconds integer
  ) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog AS $function$
DECLARE protected_now timestamp with time zone := pg_catalog.clock_timestamp();
DECLARE changed integer;
BEGIN
  PERFORM w2cpay_finality_anchor_witness_admission_pg_v2._assert_runtime_v2(
    expected_principal, expected_mode
  );
  IF requested_intent_id !~ '^[a-z0-9][a-z0-9._:-]{2,127}$'
    OR requested_worker_id IS NULL
    OR requested_worker_id='00000000-0000-0000-0000-000000000000'::uuid
    OR requested_lease_generation NOT BETWEEN 1 AND 9223372036854775807
    OR requested_result NOT IN (
      'ADMISSION_ADVANCED','APPLIED_EXACT','MANUAL_CONFLICT','UNAVAILABLE','UNKNOWN'
    )
    OR requested_retry_seconds NOT BETWEEN 0 AND 300
    OR (requested_result IN ('APPLIED_EXACT','MANUAL_CONFLICT')
        AND requested_retry_seconds<>0)
  THEN
    RAISE EXCEPTION 'invalid exact-paid delivery completion'
      USING ERRCODE='22023';
  END IF;
  UPDATE w2cpay_finality_anchor_witness_admission_pg_v2.exact_paid_delivery_jobs AS job
  SET state=CASE requested_result
        WHEN 'APPLIED_EXACT' THEN 'APPLIED'
        WHEN 'MANUAL_CONFLICT' THEN 'MANUAL'
        ELSE 'PENDING'
      END,
      lease_worker_id=NULL,
      lease_expires_at=NULL,
      next_attempt_at=CASE
        WHEN requested_result IN ('APPLIED_EXACT','MANUAL_CONFLICT')
          THEN protected_now
        ELSE protected_now
          + pg_catalog.make_interval(secs=>requested_retry_seconds)
      END,
      last_result=requested_result,
      terminal_at=CASE
        WHEN requested_result IN ('APPLIED_EXACT','MANUAL_CONFLICT')
          THEN protected_now
        ELSE NULL
      END,
      updated_at=protected_now
  WHERE job.intent_id=requested_intent_id
    AND job.state='LEASED'
    AND job.lease_worker_id=requested_worker_id
    AND job.lease_generation=requested_lease_generation
    AND job.lease_expires_at > protected_now
    AND job.principal_id=expected_principal;
  GET DIAGNOSTICS changed = ROW_COUNT;
  RETURN changed=1;
END
$function$;

REVOKE ALL ON TABLE
  w2cpay_finality_anchor_witness_admission_pg_v2.exact_paid_delivery_jobs
FROM PUBLIC,
  w2cpay_fa_admission_login,
  w2cpay_fa_fence_consumption_login,
  w2cpay_fa_exact_paid_workflow_login;
REVOKE ALL ON FUNCTION
  w2cpay_finality_anchor_witness_admission_pg_v2.claim_v28_exact_paid_delivery_v1(
    text,text,uuid,integer
  ),
  w2cpay_finality_anchor_witness_admission_pg_v2.renew_v28_exact_paid_delivery_v1(
    text,text,text,uuid,bigint,integer
  ),
  w2cpay_finality_anchor_witness_admission_pg_v2.finish_v28_exact_paid_delivery_v1(
    text,text,text,uuid,bigint,text,integer
  )
FROM PUBLIC,
  w2cpay_fa_admission_login,
  w2cpay_fa_fence_consumption_login,
  w2cpay_fa_exact_paid_workflow_login;

RESET ROLE;

-- END SOURCE schema57_v28_exact_paid_delivery_v1.sql

-- BEGIN SOURCE schema57_v28_exact_paid_runtime_health_v1.sql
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

-- END SOURCE schema57_v28_exact_paid_runtime_health_v1.sql

-- BEGIN SOURCE schema57_v28_exact_paid_runtime_cutover_v1.sql
-- Schema57 source unit: atomic old-writer cutover and exact runtime grants.
-- The enclosing migration must prove stopped-safe external authority, exact
-- role identities, bindings, and a zero-runtime-EXECUTE pre-state first.

RESET ROLE;
SET LOCAL search_path = pg_catalog;

SET LOCAL ROLE w2cpay_fa_workflow_owner;
LOCK TABLE
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2.runtime_bindings,
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2.workflow_effect_receipts,
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2.consumer_outbox_acks
IN SHARE ROW EXCLUSIVE MODE;
RESET ROLE;

SET LOCAL ROLE w2cpay_state_owner;
REVOKE EXECUTE ON FUNCTION
  payments.process_finalized_tron_exact_matches_v1(integer)
FROM PUBLIC, w2cpay_matcher;
RESET ROLE;

SET LOCAL ROLE w2cpay_table_owner;
LOCK TABLE
  payments.invoices,
  payments.payment_allocations,
  payments.invoice_status_history,
  infra.outbox_events,
  fulfillment.holds
IN SHARE ROW EXCLUSIVE MODE;
ALTER TABLE payments.invoices
  DISABLE TRIGGER trg_invoice_create_fulfillment_hold;
DROP TRIGGER ct_assert_v28_payment_allocation
  ON payments.payment_allocations;
CREATE CONSTRAINT TRIGGER ct_assert_v28_payment_allocation
AFTER INSERT OR UPDATE OR DELETE
ON payments.payment_allocations
DEFERRABLE INITIALLY DEFERRED
FOR EACH ROW
EXECUTE FUNCTION
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    ._assert_v28_exact_paid_allocation_v1();
RESET ROLE;

-- No runtime grant occurs before both legacy mutation paths are unusable.
SET LOCAL ROLE w2cpay_fa_admission_owner;
GRANT USAGE ON SCHEMA
  w2cpay_finality_anchor_witness_admission_pg_v2
TO w2cpay_fa_admission_login;
GRANT EXECUTE ON FUNCTION
  w2cpay_finality_anchor_witness_admission_pg_v2.begin_admission_v2(
    text,text,text,text,text
  ),
  w2cpay_finality_anchor_witness_admission_pg_v2.load_admission_snapshot_v2(
    text,text,text,text
  ),
  w2cpay_finality_anchor_witness_admission_pg_v2._consume_verified_with_state_v2(
    text,text,text,text,text,text,text,text,text,text,bigint,
    bytea,text,bytea,text,bytea,text,timestamptz,timestamptz
  ),
  w2cpay_finality_anchor_witness_admission_pg_v2.begin_consumption_resolution_v2(
    text,text,text,text,text
  ),
  w2cpay_finality_anchor_witness_admission_pg_v2.load_consumption_intent_v2(
    text,text,text,text
  ),
  w2cpay_finality_anchor_witness_admission_pg_v2.load_exact_consumption_resolution_v2(
    text,text,text,text,text,text,text,text,text,text,bigint,text
  ),
  w2cpay_finality_anchor_witness_admission_pg_v2.claim_v28_exact_paid_delivery_v1(
    text,text,uuid,integer
  ),
  w2cpay_finality_anchor_witness_admission_pg_v2.renew_v28_exact_paid_delivery_v1(
    text,text,text,uuid,bigint,integer
  ),
  w2cpay_finality_anchor_witness_admission_pg_v2.finish_v28_exact_paid_delivery_v1(
    text,text,text,uuid,bigint,text,integer
  ),
  w2cpay_finality_anchor_witness_admission_pg_v2.runtime_health_v1(
    text
  )
TO w2cpay_fa_admission_login;
RESET ROLE;

SET LOCAL ROLE w2cpay_fa_fence_owner;
GRANT USAGE ON SCHEMA
  w2cpay_finality_anchor_witness_dispatch_fence_pg_v2
TO w2cpay_fa_fence_consumption_login;
GRANT EXECUTE ON FUNCTION
  w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.load_exact_stored_consumption_v2(
    text,text,text,text,text,text,text,text,text,text,text,text,bigint,text,text
  ),
  w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.load_fence_for_consumption_v2(
    text,text,text,text,text,text,text,text,text,text,text,text,bigint,text,text
  ),
  w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.consume_armed_fence_v2(
    text,text,text,text,text,text,text,text,text,text,text,text,bigint,text,text,bytea,text
  ),
  w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.runtime_health_v1(
    text
  )
TO w2cpay_fa_fence_consumption_login;
RESET ROLE;

SET LOCAL ROLE w2cpay_fa_workflow_owner;
GRANT USAGE ON SCHEMA
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2
TO w2cpay_fa_exact_paid_workflow_login;
GRANT EXECUTE ON FUNCTION
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    .apply_or_resolve_v28_exact_paid_v1(text,text),
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    .runtime_health_v1(text)
TO w2cpay_fa_exact_paid_workflow_login;
RESET ROLE;

-- PUBLIC CONNECT was revoked by the pre-cutover identity provisioner. Make
-- the three pools reachable only after every exact function grant and both
-- legacy mutation paths have been cut off in this transaction.
DO $grant_exact_runtime_connect$
BEGIN
  EXECUTE pg_catalog.format(
    'GRANT CONNECT ON DATABASE %I TO ' ||
    'w2cpay_fa_admission_login, ' ||
    'w2cpay_fa_fence_consumption_login, ' ||
    'w2cpay_fa_exact_paid_workflow_login',
    pg_catalog.current_database()
  );
END
$grant_exact_runtime_connect$;

-- END SOURCE schema57_v28_exact_paid_runtime_cutover_v1.sql

RESET ROLE;
SET LOCAL search_path = pg_catalog;
SET CONSTRAINTS ALL IMMEDIATE;
DO $schema57_postcondition$
DECLARE runtime_role name;
DECLARE object_row record;
DECLARE privilege_name text;
DECLARE allowed regprocedure[];
BEGIN
  IF pg_catalog.has_function_privilege(
       'w2cpay_matcher',
       'payments.process_finalized_tron_exact_matches_v1(integer)',
       'EXECUTE'
     ) OR NOT EXISTS (
    SELECT 1 FROM pg_catalog.pg_trigger
    WHERE tgrelid='payments.invoices'::regclass
      AND tgname='trg_invoice_create_fulfillment_hold'
      AND tgenabled='D' AND NOT tgisinternal
  ) OR NOT EXISTS (
    SELECT 1 FROM pg_catalog.pg_trigger
    WHERE tgrelid='payments.payment_allocations'::regclass
      AND tgname='ct_assert_v28_payment_allocation'
      AND tgenabled='O' AND tgdeferrable AND tginitdeferred
      AND tgfoid='w2cpay_finality_anchor_witness_workflow_authority_pg_v2._assert_v28_exact_paid_allocation_v1()'::regprocedure::oid
  ) THEN
    RAISE EXCEPTION USING ERRCODE='55000',
      MESSAGE='Schema57 legacy cutover post-state drifted';
  END IF;

  FOREACH runtime_role IN ARRAY ARRAY[
    'w2cpay_fa_admission_login'::name,
    'w2cpay_fa_fence_consumption_login'::name,
    'w2cpay_fa_exact_paid_workflow_login'::name
  ] LOOP
    IF NOT pg_catalog.has_database_privilege(
         runtime_role,pg_catalog.current_database(),'CONNECT'
       ) OR pg_catalog.has_database_privilege(
         runtime_role,pg_catalog.current_database(),'CREATE,TEMPORARY'
       ) THEN
      RAISE EXCEPTION USING ERRCODE='55000',
        MESSAGE='Schema57 runtime database ACL post-state drifted';
    END IF;
    allowed := CASE runtime_role
      WHEN 'w2cpay_fa_admission_login'::name THEN ARRAY[
        'w2cpay_finality_anchor_witness_admission_pg_v2.begin_admission_v2(text,text,text,text,text)'::regprocedure,
        'w2cpay_finality_anchor_witness_admission_pg_v2.load_admission_snapshot_v2(text,text,text,text)'::regprocedure,
        'w2cpay_finality_anchor_witness_admission_pg_v2._consume_verified_with_state_v2(text,text,text,text,text,text,text,text,text,text,bigint,bytea,text,bytea,text,bytea,text,timestamp with time zone,timestamp with time zone)'::regprocedure,
        'w2cpay_finality_anchor_witness_admission_pg_v2.begin_consumption_resolution_v2(text,text,text,text,text)'::regprocedure,
        'w2cpay_finality_anchor_witness_admission_pg_v2.load_consumption_intent_v2(text,text,text,text)'::regprocedure,
        'w2cpay_finality_anchor_witness_admission_pg_v2.load_exact_consumption_resolution_v2(text,text,text,text,text,text,text,text,text,text,bigint,text)'::regprocedure
        ,'w2cpay_finality_anchor_witness_admission_pg_v2.claim_v28_exact_paid_delivery_v1(text,text,uuid,integer)'::regprocedure
        ,'w2cpay_finality_anchor_witness_admission_pg_v2.renew_v28_exact_paid_delivery_v1(text,text,text,uuid,bigint,integer)'::regprocedure
        ,'w2cpay_finality_anchor_witness_admission_pg_v2.finish_v28_exact_paid_delivery_v1(text,text,text,uuid,bigint,text,integer)'::regprocedure
        ,'w2cpay_finality_anchor_witness_admission_pg_v2.runtime_health_v1(text)'::regprocedure
      ]
      WHEN 'w2cpay_fa_fence_consumption_login'::name THEN ARRAY[
        'w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.load_exact_stored_consumption_v2(text,text,text,text,text,text,text,text,text,text,text,text,bigint,text,text)'::regprocedure,
        'w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.load_fence_for_consumption_v2(text,text,text,text,text,text,text,text,text,text,text,text,bigint,text,text)'::regprocedure,
        'w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.consume_armed_fence_v2(text,text,text,text,text,text,text,text,text,text,text,text,bigint,text,text,bytea,text)'::regprocedure
        ,'w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.runtime_health_v1(text)'::regprocedure
      ]
      ELSE ARRAY[
        'w2cpay_finality_anchor_witness_workflow_authority_pg_v2.apply_or_resolve_v28_exact_paid_v1(text,text)'::regprocedure
        ,'w2cpay_finality_anchor_witness_workflow_authority_pg_v2.runtime_health_v1(text)'::regprocedure
      ]
    END;
    FOR object_row IN
      SELECT procedure_row.oid
      FROM pg_catalog.pg_proc AS procedure_row
      JOIN pg_catalog.pg_namespace AS namespace_row
        ON namespace_row.oid=procedure_row.pronamespace
      WHERE namespace_row.nspname LIKE 'w2cpay\_%' ESCAPE '\'
    LOOP
      IF pg_catalog.has_function_privilege(runtime_role,object_row.oid,'EXECUTE')
           IS DISTINCT FROM (object_row.oid=ANY(allowed::oid[])) THEN
        RAISE EXCEPTION USING ERRCODE='55000',
          MESSAGE='Schema57 runtime function ACL post-state drifted';
      END IF;
    END LOOP;
    FOR object_row IN
      SELECT relation_row.oid
      FROM pg_catalog.pg_class AS relation_row
      JOIN pg_catalog.pg_namespace AS namespace_row
        ON namespace_row.oid=relation_row.relnamespace
      WHERE namespace_row.nspname LIKE 'w2cpay\_%' ESCAPE '\'
        AND relation_row.relkind IN ('r','p','v','m','S','f')
    LOOP
      FOREACH privilege_name IN ARRAY ARRAY[
        'SELECT','INSERT','UPDATE','DELETE','TRUNCATE','REFERENCES','TRIGGER'
      ] LOOP
        IF pg_catalog.has_table_privilege(runtime_role,object_row.oid,privilege_name) THEN
          RAISE EXCEPTION USING ERRCODE='55000',
            MESSAGE='Schema57 runtime relation ACL post-state drifted';
        END IF;
      END LOOP;
    END LOOP;
  END LOOP;
  IF pg_catalog.has_database_privilege(
       'public',pg_catalog.current_database(),'CONNECT'
     ) THEN
    RAISE EXCEPTION USING ERRCODE='55000',
      MESSAGE='Schema57 PUBLIC CONNECT post-state drifted';
  END IF;
END
$schema57_postcondition$;

COMMIT;