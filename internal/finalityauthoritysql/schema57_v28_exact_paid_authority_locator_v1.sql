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
