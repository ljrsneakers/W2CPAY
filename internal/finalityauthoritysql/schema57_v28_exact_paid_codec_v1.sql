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
