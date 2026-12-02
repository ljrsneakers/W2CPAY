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
