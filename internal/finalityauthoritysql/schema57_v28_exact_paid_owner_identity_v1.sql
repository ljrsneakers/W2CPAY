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
