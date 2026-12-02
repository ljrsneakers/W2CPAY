\set ON_ERROR_STOP on

BEGIN;

CREATE SCHEMA late_evidence_tombstone_candidate;
REVOKE ALL ON SCHEMA late_evidence_tombstone_candidate FROM PUBLIC;

-- Atomic monetary values are canonical positive base-10 digit strings with at
-- most 78 digits.  Keeping the columns as unconstrained numeric lets the CHECK
-- see (and reject) fractions instead of a constrained numeric column rounding them first.
CREATE FUNCTION late_evidence_tombstone_candidate.is_canonical_positive_atomic_v1(
    p_value numeric)
RETURNS boolean
LANGUAGE sql IMMUTABLE PARALLEL SAFE
SET search_path = pg_catalog, pg_temp
AS $$ SELECT coalesce(p_value::text ~ '^[1-9][0-9]{0,77}$',false) $$;

CREATE FUNCTION late_evidence_tombstone_candidate.timestamp_epoch_micros_v1(
    p_value timestamptz)
RETURNS numeric
LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE
SET search_path = pg_catalog, pg_temp
AS $$ SELECT (extract(epoch FROM p_value)*1000000)::numeric(30,0) $$;

CREATE FUNCTION late_evidence_tombstone_candidate.digest_jsonb_v1(p_value jsonb)
RETURNS bytea
LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE
SET search_path = pg_catalog, pg_temp
AS $$ SELECT public.digest(convert_to(p_value::text,'UTF8'),'sha256') $$;

CREATE TABLE late_evidence_tombstone_candidate.money_epoch (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    money_path_epoch bigint NOT NULL CHECK (money_path_epoch > 0),
    deployment_id uuid NOT NULL,
    database_system_identifier text NOT NULL,
    external_primary_epoch bigint NOT NULL CHECK (external_primary_epoch > 0),
    external_primary_lease_digest bytea NOT NULL
        CHECK (octet_length(external_primary_lease_digest) = 32),
    external_primary_lease_valid_from timestamptz NOT NULL,
    external_primary_lease_valid_until timestamptz NOT NULL,
    CHECK (external_primary_lease_valid_until > external_primary_lease_valid_from),
    updated_at timestamptz NOT NULL
);

INSERT INTO late_evidence_tombstone_candidate.money_epoch
    (singleton, money_path_epoch, deployment_id, database_system_identifier,
     external_primary_epoch, external_primary_lease_digest,
     external_primary_lease_valid_from,external_primary_lease_valid_until, updated_at)
SELECT true, 1, pg_catalog.gen_random_uuid(),
       (pg_catalog.pg_control_system()).system_identifier::text,
       1,
       public.digest(convert_to('candidate-primary-lease-1', 'UTF8'), 'sha256'),
       pg_catalog.clock_timestamp()-interval '1 hour',
       pg_catalog.clock_timestamp()+interval '1 day',
       pg_catalog.clock_timestamp();

CREATE TABLE late_evidence_tombstone_candidate.chain_assets (
    id uuid PRIMARY KEY,
    network text NOT NULL,
    chain_id text NOT NULL,
    asset_code text NOT NULL,
    token_contract text NOT NULL,
    token_contract_canonical bytea NOT NULL,
    decimals integer NOT NULL CHECK (decimals BETWEEN 0 AND 30),
    UNIQUE (network, chain_id, token_contract)
);

CREATE TABLE late_evidence_tombstone_candidate.scope_activity (
    chain_asset_id uuid PRIMARY KEY REFERENCES
        late_evidence_tombstone_candidate.chain_assets(id) ON DELETE RESTRICT,
    activity_version bigint NOT NULL DEFAULT 0 CHECK (activity_version >= 0),
    last_epoch bigint NOT NULL CHECK (last_epoch > 0),
    updated_at timestamptz NOT NULL
);

CREATE TABLE late_evidence_tombstone_candidate.invoices (
    id uuid PRIMARY KEY,
    chain_asset_id uuid NOT NULL REFERENCES
        late_evidence_tombstone_candidate.chain_assets(id) ON DELETE RESTRICT,
    wallet_id uuid NOT NULL,
    wallet_version bigint NOT NULL CHECK (wallet_version > 0),
    reservation_id uuid NOT NULL,
    reservation_version bigint NOT NULL CHECK (reservation_version > 0),
    address_reuse_after timestamptz NOT NULL,
    payment_address text NOT NULL CHECK (payment_address = btrim(payment_address)
                                          AND payment_address <> ''),
    expected_amount_atomic numeric NOT NULL CHECK (
        late_evidence_tombstone_candidate.is_canonical_positive_atomic_v1(expected_amount_atomic)),
    matching_from timestamptz NOT NULL,
    matching_until timestamptz NOT NULL CHECK (matching_until > matching_from),
    CHECK (address_reuse_after > matching_until),
    status text NOT NULL CHECK (status IN
        ('PENDING','PARTIAL','EXPIRED','PAID','OVERPAID','MANUAL_REVIEW')),
    settlement_generation bigint NOT NULL DEFAULT 1 CHECK (settlement_generation > 0),
    generation_closed boolean NOT NULL DEFAULT false,
    invoice_version bigint NOT NULL DEFAULT 1 CHECK (invoice_version > 0),
    created_at timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp(),
    CHECK (matching_from = created_at)
);

CREATE TABLE late_evidence_tombstone_candidate.work_cursors (
    work_kind text NOT NULL,
    chain_asset_id uuid NOT NULL REFERENCES
        late_evidence_tombstone_candidate.chain_assets(id) ON DELETE RESTRICT,
    cursor_value bigint NOT NULL DEFAULT 0 CHECK (cursor_value >= 0),
    safe_height bigint NOT NULL DEFAULT 0 CHECK (safe_height >= 0),
    updated_at timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp(),
    PRIMARY KEY (work_kind, chain_asset_id)
);

CREATE TABLE late_evidence_tombstone_candidate.work_claims (
    id uuid PRIMARY KEY,
    work_kind text NOT NULL,
    invoice_id uuid NOT NULL REFERENCES
        late_evidence_tombstone_candidate.invoices(id) ON DELETE RESTRICT,
    chain_asset_id uuid NOT NULL REFERENCES
        late_evidence_tombstone_candidate.chain_assets(id) ON DELETE RESTRICT,
    claimed_epoch bigint NOT NULL CHECK (claimed_epoch > 0),
    claimed_generation bigint NOT NULL CHECK (claimed_generation > 0),
    claimed_invoice_version bigint NOT NULL CHECK (claimed_invoice_version > 0),
    status text NOT NULL CHECK (status IN ('CLAIMED','COMMITTED','STALE')),
    cursor_before bigint NOT NULL CHECK (cursor_before >= 0),
    result_transaction_id uuid,
    created_at timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp(),
    renewed_at timestamptz,
    completed_at timestamptz,
    UNIQUE (work_kind, invoice_id, claimed_epoch, claimed_generation)
);

CREATE TABLE late_evidence_tombstone_candidate.chain_transactions (
    id uuid PRIMARY KEY,
    chain_asset_id uuid NOT NULL REFERENCES
        late_evidence_tombstone_candidate.chain_assets(id) ON DELETE RESTRICT,
    txid text NOT NULL,
    event_index integer NOT NULL CHECK (event_index >= 0),
    to_address text NOT NULL,
    amount_atomic numeric NOT NULL CHECK (
        late_evidence_tombstone_candidate.is_canonical_positive_atomic_v1(amount_atomic)),
    block_number bigint NOT NULL CHECK (block_number > 0),
    block_hash text NOT NULL CHECK (block_hash ~ '^[0-9a-f]{64}$'),
    block_timestamp timestamptz NOT NULL,
    origin_epoch bigint NOT NULL CHECK (origin_epoch > 0),
    first_seen_at timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp(),
    UNIQUE (chain_asset_id, txid, event_index)
);

CREATE TABLE late_evidence_tombstone_candidate.resolution_commands (
    id uuid PRIMARY KEY,
    invoice_id uuid NOT NULL REFERENCES
        late_evidence_tombstone_candidate.invoices(id) ON DELETE RESTRICT,
    idempotency_key text NOT NULL CHECK (idempotency_key = btrim(idempotency_key)
                                         AND idempotency_key <> ''),
    request_digest bytea NOT NULL CHECK (octet_length(request_digest) = 32),
    actor_id uuid NOT NULL,
    deployment_id uuid NOT NULL,
    database_system_identifier text NOT NULL,
    external_primary_epoch bigint NOT NULL,
    external_primary_lease_digest bytea NOT NULL
        CHECK (octet_length(external_primary_lease_digest) = 32),
    external_primary_lease_valid_from timestamptz NOT NULL,
    external_primary_lease_valid_until timestamptz NOT NULL,
    CHECK (external_primary_lease_valid_until > external_primary_lease_valid_from),
    original_target_status text NOT NULL CHECK (original_target_status = 'MANUAL_REVIEW'),
    created_at timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp(),
    UNIQUE (invoice_id, idempotency_key)
);

CREATE TABLE late_evidence_tombstone_candidate.invoice_history (
    id uuid PRIMARY KEY,
    invoice_id uuid NOT NULL REFERENCES
        late_evidence_tombstone_candidate.invoices(id) ON DELETE RESTRICT,
    resolution_command_id uuid REFERENCES
        late_evidence_tombstone_candidate.resolution_commands(id) ON DELETE RESTRICT,
    blockchain_transaction_id uuid REFERENCES
        late_evidence_tombstone_candidate.chain_transactions(id) ON DELETE RESTRICT,
    from_status text NOT NULL,
    to_status text NOT NULL,
    reason text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp(),
    UNIQUE NULLS NOT DISTINCT (invoice_id, resolution_command_id,
                               blockchain_transaction_id, reason)
);

CREATE TABLE late_evidence_tombstone_candidate.audit_records (
    id uuid PRIMARY KEY,
    invoice_id uuid NOT NULL REFERENCES
        late_evidence_tombstone_candidate.invoices(id) ON DELETE RESTRICT,
    resolution_command_id uuid REFERENCES
        late_evidence_tombstone_candidate.resolution_commands(id) ON DELETE RESTRICT,
    blockchain_transaction_id uuid REFERENCES
        late_evidence_tombstone_candidate.chain_transactions(id) ON DELETE RESTRICT,
    action text NOT NULL,
    evidence_digest bytea NOT NULL CHECK (octet_length(evidence_digest) = 32),
    created_at timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp(),
    UNIQUE NULLS NOT DISTINCT (invoice_id, resolution_command_id,
                               blockchain_transaction_id, action)
);

CREATE TABLE late_evidence_tombstone_candidate.outbox_events (
    id uuid PRIMARY KEY,
    invoice_id uuid NOT NULL REFERENCES
        late_evidence_tombstone_candidate.invoices(id) ON DELETE RESTRICT,
    resolution_command_id uuid REFERENCES
        late_evidence_tombstone_candidate.resolution_commands(id) ON DELETE RESTRICT,
    blockchain_transaction_id uuid REFERENCES
        late_evidence_tombstone_candidate.chain_transactions(id) ON DELETE RESTRICT,
    event_type text NOT NULL CHECK (event_type IN
        ('payment.expired','payment.partial','payment.paid','payment.overpaid',
         'payment.manual_review')),
    payload_digest bytea NOT NULL CHECK (octet_length(payload_digest) = 32),
    created_at timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp(),
    UNIQUE NULLS NOT DISTINCT (invoice_id, resolution_command_id,
                               blockchain_transaction_id, event_type)
);

CREATE TABLE late_evidence_tombstone_candidate.manual_review_source_cases (
    id uuid PRIMARY KEY,
    invoice_id uuid NOT NULL UNIQUE REFERENCES
        late_evidence_tombstone_candidate.invoices(id) ON DELETE RESTRICT,
    case_version bigint NOT NULL CHECK (case_version > 0),
    reason text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp()
);

CREATE TABLE late_evidence_tombstone_candidate.manual_review_source_case_resolutions (
    id uuid PRIMARY KEY,
    source_case_id uuid NOT NULL UNIQUE REFERENCES
        late_evidence_tombstone_candidate.manual_review_source_cases(id) ON DELETE RESTRICT,
    source_case_version bigint NOT NULL CHECK (source_case_version > 0),
    source_case_reason text NOT NULL,
    resolution_command_id uuid NOT NULL UNIQUE REFERENCES
        late_evidence_tombstone_candidate.resolution_commands(id) ON DELETE RESTRICT,
    actor_id uuid NOT NULL,
    resolution_reason text NOT NULL CHECK (resolution_reason='NO_VALID_PAYMENT'),
    target_status text NOT NULL CHECK (target_status='EXPIRED'),
    history_id uuid NOT NULL UNIQUE REFERENCES
        late_evidence_tombstone_candidate.invoice_history(id) ON DELETE RESTRICT,
    audit_id uuid NOT NULL UNIQUE REFERENCES
        late_evidence_tombstone_candidate.audit_records(id) ON DELETE RESTRICT,
    outbox_id uuid NOT NULL UNIQUE REFERENCES
        late_evidence_tombstone_candidate.outbox_events(id) ON DELETE RESTRICT,
    effect_digest bytea NOT NULL CHECK (octet_length(effect_digest)=32),
    created_at timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp()
);

CREATE TABLE late_evidence_tombstone_candidate.safe_through_sets (
    id uuid PRIMARY KEY,
    chain_asset_id uuid NOT NULL REFERENCES
        late_evidence_tombstone_candidate.chain_assets(id) ON DELETE RESTRICT,
    safe_block_number bigint NOT NULL CHECK (safe_block_number > 0),
    safe_block_hash text NOT NULL CHECK (safe_block_hash ~ '^[0-9a-f]{64}$'),
    safe_timestamp timestamptz NOT NULL,
    evidence_epoch bigint NOT NULL CHECK (evidence_epoch > 0),
    candidate_manifest_digest bytea NOT NULL CHECK (octet_length(candidate_manifest_digest)=32),
    created_at timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp()
);

CREATE TABLE late_evidence_tombstone_candidate.safe_through_observations (
    id uuid PRIMARY KEY,
    safe_through_set_id uuid NOT NULL REFERENCES
        late_evidence_tombstone_candidate.safe_through_sets(id) ON DELETE RESTRICT,
    provider_group_id text NOT NULL,
    provider_operator_id text NOT NULL,
    provider_trust_root_id text NOT NULL,
    provider_infrastructure_id text NOT NULL,
    manifest_digest text NOT NULL CHECK (manifest_digest ~ '^[0-9a-f]{64}$'),
    observation_id uuid NOT NULL,
    created_at timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp(),
    UNIQUE (safe_through_set_id,provider_group_id),
    UNIQUE (safe_through_set_id,provider_operator_id),
    UNIQUE (safe_through_set_id,provider_trust_root_id),
    UNIQUE (safe_through_set_id,provider_infrastructure_id),
    UNIQUE (safe_through_set_id,manifest_digest),
    UNIQUE (safe_through_set_id,observation_id)
);

CREATE TABLE late_evidence_tombstone_candidate.settlement_tombstones (
    id uuid PRIMARY KEY,
    invoice_id uuid NOT NULL REFERENCES
        late_evidence_tombstone_candidate.invoices(id) ON DELETE RESTRICT,
    closed_generation bigint NOT NULL CHECK (closed_generation > 0),
    resolution_command_id uuid NOT NULL UNIQUE REFERENCES
        late_evidence_tombstone_candidate.resolution_commands(id) ON DELETE RESTRICT,
    actor_id uuid NOT NULL,
    source_review_case_id uuid NOT NULL REFERENCES
        late_evidence_tombstone_candidate.manual_review_source_cases(id) ON DELETE RESTRICT,
    source_case_resolution_id uuid NOT NULL UNIQUE REFERENCES
        late_evidence_tombstone_candidate.manual_review_source_case_resolutions(id) ON DELETE RESTRICT,
    source_case_version bigint NOT NULL CHECK (source_case_version > 0),
    source_case_reason text NOT NULL,
    pre_invoice_version bigint NOT NULL CHECK (pre_invoice_version > 0),
    pre_status text NOT NULL CHECK (pre_status = 'MANUAL_REVIEW'),
    chain_asset_id uuid NOT NULL REFERENCES
        late_evidence_tombstone_candidate.chain_assets(id) ON DELETE RESTRICT,
    payment_address text NOT NULL,
    expected_amount_atomic numeric NOT NULL CHECK (
        late_evidence_tombstone_candidate.is_canonical_positive_atomic_v1(expected_amount_atomic)),
    wallet_id uuid NOT NULL,
    wallet_version bigint NOT NULL,
    reservation_id uuid NOT NULL,
    reservation_version bigint NOT NULL,
    address_reuse_after timestamptz NOT NULL,
    matching_from timestamptz NOT NULL,
    matching_until timestamptz NOT NULL,
    safe_through_set_id uuid NOT NULL REFERENCES
        late_evidence_tombstone_candidate.safe_through_sets(id) ON DELETE RESTRICT,
    safe_through_block_number bigint NOT NULL CHECK (safe_through_block_number > 0),
    safe_through_block_hash text NOT NULL CHECK (safe_through_block_hash ~ '^[0-9a-f]{64}$'),
    safe_through_timestamp timestamptz NOT NULL,
    safe_through_manifest_digest bytea NOT NULL
        CHECK (octet_length(safe_through_manifest_digest)=32),
    provider_group_ids text[] NOT NULL,
    provider_operator_ids text[] NOT NULL,
    provider_trust_root_ids text[] NOT NULL,
    provider_infrastructure_ids text[] NOT NULL,
    provider_manifest_digests text[] NOT NULL,
    observation_ids uuid[] NOT NULL,
    money_path_epoch_before bigint NOT NULL CHECK (money_path_epoch_before > 0),
    money_path_epoch_after bigint NOT NULL CHECK (money_path_epoch_after > money_path_epoch_before),
    scope_activity_version bigint NOT NULL CHECK (scope_activity_version >= 0),
    deployment_id uuid NOT NULL,
    database_system_identifier text NOT NULL,
    external_primary_epoch bigint NOT NULL CHECK (external_primary_epoch > 0),
    external_primary_lease_digest bytea NOT NULL
        CHECK (octet_length(external_primary_lease_digest) = 32),
    external_primary_lease_valid_from timestamptz NOT NULL,
    external_primary_lease_valid_until timestamptz NOT NULL,
    CHECK (external_primary_lease_valid_until > external_primary_lease_valid_from),
    runtime_generation bigint NOT NULL CHECK (runtime_generation > 0),
    scope_set_count integer NOT NULL CHECK (scope_set_count > 0),
    scope_set_digest bytea NOT NULL CHECK (octet_length(scope_set_digest) = 32),
    precommit_transaction_id bigint NOT NULL CHECK (precommit_transaction_id > 0),
    precommit_backend_pid integer NOT NULL CHECK (precommit_backend_pid > 0),
    observed_wal_lsn pg_lsn NOT NULL,
    synchronous_commit_setting text NOT NULL,
    transaction_evidence_digest bytea NOT NULL
        CHECK (octet_length(transaction_evidence_digest) = 32),
    finality_snapshot_digest bytea NOT NULL CHECK (octet_length(finality_snapshot_digest)=32),
    allocation_snapshot_digest bytea NOT NULL CHECK (octet_length(allocation_snapshot_digest)=32),
    reconciliation_snapshot_digest bytea NOT NULL CHECK (octet_length(reconciliation_snapshot_digest)=32),
    payment_effect_snapshot_digest bytea NOT NULL CHECK (octet_length(payment_effect_snapshot_digest)=32),
    history_id uuid NOT NULL UNIQUE REFERENCES
        late_evidence_tombstone_candidate.invoice_history(id) ON DELETE RESTRICT,
    audit_id uuid NOT NULL UNIQUE REFERENCES
        late_evidence_tombstone_candidate.audit_records(id) ON DELETE RESTRICT,
    outbox_id uuid NOT NULL UNIQUE REFERENCES
        late_evidence_tombstone_candidate.outbox_events(id) ON DELETE RESTRICT,
    target_status text NOT NULL CHECK (target_status = 'EXPIRED'),
    created_at timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp(),
    UNIQUE (invoice_id, closed_generation),
    CHECK (cardinality(provider_group_ids) >= 2),
    CHECK (cardinality(provider_group_ids) = cardinality(provider_manifest_digests)),
    CHECK (cardinality(provider_group_ids) = cardinality(observation_ids)),
    CHECK (cardinality(provider_group_ids) = cardinality(provider_operator_ids)),
    CHECK (cardinality(provider_group_ids) = cardinality(provider_trust_root_ids)),
    CHECK (cardinality(provider_group_ids) = cardinality(provider_infrastructure_ids)),
    CHECK (matching_until > matching_from),
    CHECK (address_reuse_after > matching_until),
    CHECK (safe_through_timestamp >= matching_until)
);

CREATE TABLE late_evidence_tombstone_candidate.evidence_dispositions (
    id uuid PRIMARY KEY,
    invoice_id uuid NOT NULL REFERENCES
        late_evidence_tombstone_candidate.invoices(id) ON DELETE RESTRICT,
    settlement_generation bigint NOT NULL CHECK (settlement_generation > 0),
    blockchain_transaction_id uuid NOT NULL REFERENCES
        late_evidence_tombstone_candidate.chain_transactions(id) ON DELETE RESTRICT,
    classification text NOT NULL CHECK (classification IN
        ('CURRENT_ELIGIBLE','CURRENT_PARTIAL','CURRENT_OVERPAID',
         'LATE_TOMBSTONED','AMBIGUOUS_CUTOVER','UNRELATED')),
    tombstone_id uuid REFERENCES
        late_evidence_tombstone_candidate.settlement_tombstones(id) ON DELETE RESTRICT,
    evidence_digest bytea NOT NULL CHECK (octet_length(evidence_digest) = 32),
    candidate_set_count integer NOT NULL CHECK (candidate_set_count > 0),
    candidate_set_digest bytea NOT NULL CHECK (octet_length(candidate_set_digest) = 32),
    created_at timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp(),
    UNIQUE (invoice_id, settlement_generation, blockchain_transaction_id),
    CHECK ((classification = 'LATE_TOMBSTONED') = (tombstone_id IS NOT NULL)
           OR classification = 'AMBIGUOUS_CUTOVER')
);

CREATE TABLE late_evidence_tombstone_candidate.payment_allocations (
    id uuid PRIMARY KEY,
    invoice_id uuid NOT NULL REFERENCES
        late_evidence_tombstone_candidate.invoices(id) ON DELETE RESTRICT,
    settlement_generation bigint NOT NULL CHECK (settlement_generation > 0),
    blockchain_transaction_id uuid NOT NULL REFERENCES
        late_evidence_tombstone_candidate.chain_transactions(id) ON DELETE RESTRICT,
    allocated_amount_atomic numeric NOT NULL CHECK (
        late_evidence_tombstone_candidate.is_canonical_positive_atomic_v1(allocated_amount_atomic)),
    status text NOT NULL CHECK (status = 'CONFIRMED'),
    created_at timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp(),
    UNIQUE (invoice_id, settlement_generation, blockchain_transaction_id)
);

CREATE TABLE late_evidence_tombstone_candidate.review_cases (
    id uuid PRIMARY KEY,
    invoice_id uuid NOT NULL REFERENCES
        late_evidence_tombstone_candidate.invoices(id) ON DELETE RESTRICT,
    tombstone_id uuid REFERENCES
        late_evidence_tombstone_candidate.settlement_tombstones(id) ON DELETE RESTRICT,
    status text NOT NULL CHECK (status = 'OPEN'),
    created_at timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp(),
    UNIQUE NULLS NOT DISTINCT (invoice_id, tombstone_id)
);

CREATE TABLE late_evidence_tombstone_candidate.review_findings (
    id uuid PRIMARY KEY,
    review_case_id uuid NOT NULL REFERENCES
        late_evidence_tombstone_candidate.review_cases(id) ON DELETE RESTRICT,
    blockchain_transaction_id uuid NOT NULL REFERENCES
        late_evidence_tombstone_candidate.chain_transactions(id) ON DELETE RESTRICT,
    classification text NOT NULL CHECK (classification IN
        ('LATE_TOMBSTONED','AMBIGUOUS_CUTOVER')),
    created_at timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp(),
    UNIQUE (review_case_id, blockchain_transaction_id)
);

-- A pre-existing payment.paid outbox may have escaped independently of the
-- immutable candidate outbox above.  M5 may kill only a never-attempted row
-- whose fulfillment hold is already asserted.
CREATE TABLE late_evidence_tombstone_candidate.paid_outbox (
    id uuid PRIMARY KEY,
    invoice_id uuid NOT NULL REFERENCES
        late_evidence_tombstone_candidate.invoices(id) ON DELETE RESTRICT,
    settlement_generation bigint NOT NULL CHECK (settlement_generation > 0),
    status text NOT NULL CHECK (status IN ('PENDING','PROCESSING','PUBLISHED','DEAD')),
    attempt_count integer NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
    may_have_escaped boolean NOT NULL DEFAULT false,
    fulfillment_effect_recorded boolean NOT NULL DEFAULT false,
    updated_at timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp(),
    UNIQUE (invoice_id, settlement_generation)
);

CREATE TABLE late_evidence_tombstone_candidate.webhook_events (
    id uuid PRIMARY KEY,
    paid_outbox_id uuid NOT NULL UNIQUE REFERENCES
        late_evidence_tombstone_candidate.paid_outbox(id) ON DELETE RESTRICT,
    created_at timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp()
);

CREATE TABLE late_evidence_tombstone_candidate.webhook_deliveries (
    id uuid PRIMARY KEY,
    webhook_event_id uuid NOT NULL REFERENCES
        late_evidence_tombstone_candidate.webhook_events(id) ON DELETE RESTRICT,
    status text NOT NULL CHECK (status IN ('PENDING','PROCESSING','DELIVERED','FAILED')),
    attempt_count integer NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
    created_at timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp()
);

CREATE TABLE late_evidence_tombstone_candidate.webhook_attempts (
    id uuid PRIMARY KEY,
    webhook_delivery_id uuid NOT NULL REFERENCES
        late_evidence_tombstone_candidate.webhook_deliveries(id) ON DELETE RESTRICT,
    created_at timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp()
);

-- Written only by the independent post-COMMIT resolver.  The tombstone does
-- not pretend to know its own commit record LSN.
CREATE TABLE late_evidence_tombstone_candidate.resolution_commit_proofs (
    id uuid PRIMARY KEY,
    resolution_command_id uuid NOT NULL UNIQUE REFERENCES
        late_evidence_tombstone_candidate.resolution_commands(id) ON DELETE RESTRICT,
    tombstone_id uuid NOT NULL UNIQUE REFERENCES
        late_evidence_tombstone_candidate.settlement_tombstones(id) ON DELETE RESTRICT,
    commit_lsn pg_lsn NOT NULL,
    timeline_id bigint NOT NULL CHECK (timeline_id > 0),
    timeline_ancestry_digest bytea NOT NULL CHECK (octet_length(timeline_ancestry_digest)=32),
    synchronous_standby_set_digest bytea NOT NULL
        CHECK (octet_length(synchronous_standby_set_digest)=32),
    synchronous_quorum integer NOT NULL CHECK (synchronous_quorum > 0),
    minimum_applied_lsn pg_lsn NOT NULL,
    deployment_id uuid NOT NULL,
    database_system_identifier text NOT NULL,
    external_primary_epoch bigint NOT NULL,
    external_primary_lease_digest bytea NOT NULL
        CHECK (octet_length(external_primary_lease_digest)=32),
    created_at timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp(),
    CHECK (minimum_applied_lsn >= commit_lsn)
);

CREATE FUNCTION late_evidence_tombstone_candidate.global_gate_key_v1(p_runtime_generation bigint)
RETURNS bigint
LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE
SET search_path = pg_catalog, pg_temp
AS $$
    SELECT pg_catalog.hashtextextended(
        'w2cpay/late-evidence/global/' || p_runtime_generation::text, 519704521::bigint)
$$;

CREATE FUNCTION late_evidence_tombstone_candidate.asset_lock_key_v1(p_asset uuid)
RETURNS bigint
LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE
SET search_path = pg_catalog, pg_temp
AS $$
    SELECT pg_catalog.hashtextextended(
        'w2cpay/late-evidence/asset/' || p_asset::text, 519704522::bigint)
$$;

CREATE FUNCTION late_evidence_tombstone_candidate.scope_lock_key_v1(
    p_asset uuid, p_address text)
RETURNS bigint
LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE
SET search_path = pg_catalog, pg_temp
AS $$
    SELECT pg_catalog.hashtextextended(
        'w2cpay/late-evidence/address/' || p_asset::text || '/' || p_address,
        519704523::bigint)
$$;

CREATE FUNCTION late_evidence_tombstone_candidate.exact_lock_key_v1(
    p_invoice uuid, p_generation bigint)
RETURNS bigint
LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE
SET search_path = pg_catalog, pg_temp
AS $$
    SELECT pg_catalog.hashtextextended(
        'w2cpay/late-evidence/invoice/' || p_invoice::text || '/' || p_generation::text,
        519704524::bigint)
$$;

CREATE FUNCTION late_evidence_tombstone_candidate.assert_no_lock_collision_v1(
    p_global bigint, p_assets bigint[], p_scopes bigint[], p_exact bigint[])
RETURNS void
LANGUAGE plpgsql IMMUTABLE
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    IF EXISTS (
        SELECT 1
        FROM unnest(array_append(
               coalesce(p_assets,'{}'::bigint[]) || coalesce(p_scopes,'{}'::bigint[])
                 || coalesce(p_exact,'{}'::bigint[]), p_global)) AS k(v)
        GROUP BY v HAVING count(*) > 1
    ) THEN
        RAISE EXCEPTION USING ERRCODE='54000',
            MESSAGE='cross-domain money-path advisory-key collision';
    END IF;
END
$$;

-- Ordinary writers must hold FOR SHARE until commit.  FOR KEY SHARE would not
-- conflict with M5's non-key epoch UPDATE and is intentionally forbidden.
CREATE FUNCTION late_evidence_tombstone_candidate.begin_ordinary_v1(
    p_assets uuid[])
RETURNS TABLE(result_runtime_generation bigint, result_money_epoch bigint)
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
SET row_security = on
AS $$
DECLARE
    e bigint;
    rg bigint;
    g bigint;
    keys bigint[];
    k bigint;
    asset_id uuid;
    touched integer := 0;
    live_system text;
    lease_from timestamptz;
    lease_until timestamptz;
    runtime_disposition text;
BEGIN
    IF p_assets IS NULL OR cardinality(p_assets)=0 OR array_position(p_assets,NULL) IS NOT NULL THEN
        RAISE EXCEPTION USING ERRCODE='22023', MESSAGE='non-empty asset scope required';
    END IF;

    -- The real Schema54 runtime-disposition row is the first database lock.
    SELECT d.disposition::text,d.generation
      INTO STRICT runtime_disposition,rg
    FROM infra.runtime_disposition_v1 d WHERE d.singleton
    FOR SHARE;
    IF runtime_disposition<>'LIVE' OR rg<1 THEN
        RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='runtime disposition is not live';
    END IF;

    g := late_evidence_tombstone_candidate.global_gate_key_v1(rg);
    PERFORM pg_catalog.pg_advisory_xact_lock_shared(g);

    -- This separate singleton is not the M46 runtime generation.
    SELECT money_path_epoch, database_system_identifier,
           external_primary_lease_valid_from,external_primary_lease_valid_until
      INTO e, live_system,lease_from,lease_until
    FROM late_evidence_tombstone_candidate.money_epoch
    WHERE singleton FOR SHARE;

    IF live_system <> (pg_catalog.pg_control_system()).system_identifier::text THEN
        RAISE EXCEPTION USING ERRCODE='55000', MESSAGE='database system identity drift';
    END IF;
    IF pg_catalog.pg_is_in_recovery() OR current_setting('transaction_read_only')<>'off'
       OR lease_from>pg_catalog.transaction_timestamp()
       OR lease_until<=pg_catalog.clock_timestamp() THEN
        RAISE EXCEPTION USING ERRCODE='55000', MESSAGE='writable primary lease is not continuously valid';
    END IF;

    SELECT array_agg(DISTINCT late_evidence_tombstone_candidate.asset_lock_key_v1(x)
                     ORDER BY late_evidence_tombstone_candidate.asset_lock_key_v1(x))
      INTO keys FROM unnest(p_assets) x;
    PERFORM late_evidence_tombstone_candidate.assert_no_lock_collision_v1(
        g, keys, '{}'::bigint[], '{}'::bigint[]);
    -- This unavoidable durable CAS row closes the SERIALIZABLE snapshot gap.
    -- It is ordered by the same signed asset keys used below.
    FOR asset_id IN
        SELECT a.id
        FROM late_evidence_tombstone_candidate.chain_assets a
        WHERE a.id=ANY(p_assets)
        ORDER BY late_evidence_tombstone_candidate.asset_lock_key_v1(a.id)
    LOOP
        UPDATE late_evidence_tombstone_candidate.scope_activity
           SET activity_version=activity_version+1,
               last_epoch=e,
               updated_at=pg_catalog.clock_timestamp()
         WHERE chain_asset_id=asset_id;
        IF NOT FOUND THEN
            RAISE EXCEPTION USING ERRCODE='55000', MESSAGE='scope activity row missing';
        END IF;
        touched := touched+1;
    END LOOP;
    IF touched <> (SELECT count(DISTINCT x) FROM unnest(p_assets) x) THEN
        RAISE EXCEPTION USING ERRCODE='55000', MESSAGE='under-declared or unknown asset scope';
    END IF;
    FOREACH k IN ARRAY keys LOOP
        PERFORM pg_catalog.pg_advisory_xact_lock(k);
    END LOOP;

    RETURN QUERY SELECT rg,e;
END
$$;

CREATE FUNCTION late_evidence_tombstone_candidate.lock_address_scope_v1(
    p_asset uuid, p_address text, p_runtime_generation bigint)
RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    g bigint := late_evidence_tombstone_candidate.global_gate_key_v1(p_runtime_generation);
    a bigint := late_evidence_tombstone_candidate.asset_lock_key_v1(p_asset);
    s bigint := late_evidence_tombstone_candidate.scope_lock_key_v1(p_asset,p_address);
BEGIN
    IF p_address IS NULL OR p_address<>btrim(p_address) OR p_address='' THEN
        RAISE EXCEPTION USING ERRCODE='22023', MESSAGE='canonical address required';
    END IF;
    PERFORM late_evidence_tombstone_candidate.assert_no_lock_collision_v1(
        g, ARRAY[a], ARRAY[s], '{}'::bigint[]);
    PERFORM pg_catalog.pg_advisory_xact_lock(s);
    RETURN s;
END
$$;

CREATE FUNCTION late_evidence_tombstone_candidate.lock_exact_invoices_v1(
    p_invoice_ids uuid[], p_generations bigint[], p_runtime_generation bigint,
    p_asset uuid, p_address text)
RETURNS bigint[]
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    keys bigint[];
    k bigint;
    g bigint := late_evidence_tombstone_candidate.global_gate_key_v1(p_runtime_generation);
    a bigint := late_evidence_tombstone_candidate.asset_lock_key_v1(p_asset);
    s bigint := late_evidence_tombstone_candidate.scope_lock_key_v1(p_asset,p_address);
BEGIN
    IF cardinality(p_invoice_ids) <> cardinality(p_generations) THEN
        RAISE EXCEPTION USING ERRCODE='22023', MESSAGE='invoice/generation lock scope mismatch';
    END IF;
    SELECT array_agg(DISTINCT late_evidence_tombstone_candidate.exact_lock_key_v1(
                         p_invoice_ids[n],p_generations[n])
                     ORDER BY late_evidence_tombstone_candidate.exact_lock_key_v1(
                         p_invoice_ids[n],p_generations[n]))
      INTO keys
    FROM generate_subscripts(p_invoice_ids,1) n;
    keys := coalesce(keys,'{}'::bigint[]);
    PERFORM late_evidence_tombstone_candidate.assert_no_lock_collision_v1(
        g, ARRAY[a], ARRAY[s], keys);
    FOREACH k IN ARRAY keys LOOP
        PERFORM pg_catalog.pg_advisory_xact_lock(k);
    END LOOP;
    RETURN keys;
END
$$;

CREATE FUNCTION late_evidence_tombstone_candidate.insert_invoice_under_lock_v1(
    p_id uuid, p_asset uuid, p_address text, p_expected numeric,
    p_from timestamptz, p_until timestamptz, p_status text)
RETURNS void
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    IF NOT late_evidence_tombstone_candidate.is_canonical_positive_atomic_v1(p_expected)
       OR p_from IS NULL OR p_until IS NULL OR p_until<=p_from OR p_status IS NULL
       OR p_status NOT IN ('PENDING','MANUAL_REVIEW') THEN
        RAISE EXCEPTION USING ERRCODE='22023', MESSAGE='invalid candidate invoice';
    END IF;
    INSERT INTO late_evidence_tombstone_candidate.invoices
        (id,chain_asset_id,wallet_id,wallet_version,reservation_id,reservation_version,
         address_reuse_after,payment_address,expected_amount_atomic,
         matching_from,matching_until,status,created_at)
    VALUES (p_id,p_asset,pg_catalog.gen_random_uuid(),1,pg_catalog.gen_random_uuid(),1,
            p_until+interval '15 minutes',p_address,p_expected,p_from,p_until,p_status,p_from);
    IF p_status='MANUAL_REVIEW' THEN
      INSERT INTO late_evidence_tombstone_candidate.manual_review_source_cases
        (id,invoice_id,case_version,reason)
      VALUES(pg_catalog.gen_random_uuid(),p_id,1,'NO_VALID_PAYMENT_REVIEW');
    END IF;
END
$$;

CREATE FUNCTION late_evidence_tombstone_candidate.assert_address_reuse_available_v1(
    p_asset uuid,p_address text,p_new_matching_from timestamptz)
RETURNS void
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    IF p_new_matching_from IS NULL OR EXISTS(
      SELECT 1 FROM late_evidence_tombstone_candidate.invoices i
       WHERE i.chain_asset_id=p_asset AND i.payment_address=p_address
         AND p_new_matching_from<=i.address_reuse_after)
      OR EXISTS(
      SELECT 1 FROM late_evidence_tombstone_candidate.settlement_tombstones t
       WHERE t.chain_asset_id=p_asset AND t.payment_address=p_address
         AND p_new_matching_from<=t.address_reuse_after) THEN
      RAISE EXCEPTION USING ERRCODE='55000',
        MESSAGE='address quarantine requires matching_from strictly after every prior reuse boundary';
    END IF;
END
$$;

-- Deliberately test-only: this deterministic seed can create overlapping
-- historical windows so the ambiguity classifier can be exercised.  It is
-- capability-disabled with the rest of this isolated schema.
CREATE FUNCTION late_evidence_tombstone_candidate.test_seed_invoice_v1(
    p_id uuid, p_asset uuid, p_address text, p_expected numeric,
    p_from timestamptz, p_until timestamptz, p_status text)
RETURNS void
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE e bigint; rg bigint;
BEGIN
    IF NOT late_evidence_tombstone_candidate.is_canonical_positive_atomic_v1(p_expected)
       OR p_from IS NULL OR p_until IS NULL OR p_until<=p_from THEN
      RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid test invoice seed';
    END IF;
    SELECT * INTO rg,e FROM late_evidence_tombstone_candidate.begin_ordinary_v1(ARRAY[p_asset]);
    PERFORM late_evidence_tombstone_candidate.lock_address_scope_v1(p_asset,p_address,rg);
    PERFORM late_evidence_tombstone_candidate.lock_exact_invoices_v1(
      ARRAY[p_id],ARRAY[1::bigint],rg,p_asset,p_address);
    PERFORM late_evidence_tombstone_candidate.insert_invoice_under_lock_v1(
      p_id,p_asset,p_address,p_expected,p_from,p_until,p_status);
END
$$;

-- Deterministic test-only entry for boundary/concurrency coverage.  Unlike the
-- ambiguity seed, it enforces the same cross-row quarantine as production.
CREATE FUNCTION late_evidence_tombstone_candidate.test_create_invoice_after_quarantine_v1(
    p_id uuid, p_asset uuid, p_address text, p_expected numeric,
    p_from timestamptz, p_until timestamptz, p_status text)
RETURNS void
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE e bigint; rg bigint;
BEGIN
    IF NOT late_evidence_tombstone_candidate.is_canonical_positive_atomic_v1(p_expected)
       OR p_from IS NULL OR p_until IS NULL OR p_until<=p_from THEN
      RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid quarantined test invoice';
    END IF;
    SELECT * INTO rg,e FROM late_evidence_tombstone_candidate.begin_ordinary_v1(ARRAY[p_asset]);
    PERFORM late_evidence_tombstone_candidate.lock_address_scope_v1(p_asset,p_address,rg);
    PERFORM late_evidence_tombstone_candidate.assert_address_reuse_available_v1(
      p_asset,p_address,p_from);
    PERFORM late_evidence_tombstone_candidate.lock_exact_invoices_v1(
      ARRAY[p_id],ARRAY[1::bigint],rg,p_asset,p_address);
    PERFORM late_evidence_tombstone_candidate.insert_invoice_under_lock_v1(
      p_id,p_asset,p_address,p_expected,p_from,p_until,p_status);
END
$$;

-- Non-test entry: matching_from is captured from the database clock only after
-- the address predicate lock is held, then checked against every prior live or
-- tombstoned reuse boundary under that same lock.
CREATE FUNCTION late_evidence_tombstone_candidate.create_invoice_v1(
    p_id uuid, p_asset uuid, p_address text, p_expected numeric,
    p_lifetime interval, p_status text)
RETURNS void
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE e bigint; rg bigint; db_from timestamptz; db_until timestamptz;
BEGIN
    IF NOT late_evidence_tombstone_candidate.is_canonical_positive_atomic_v1(p_expected)
       OR p_lifetime IS NULL OR p_lifetime<=interval '0' OR p_status IS NULL
       OR p_status NOT IN ('PENDING','MANUAL_REVIEW') THEN
      RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid DB-clock invoice';
    END IF;
    SELECT * INTO rg,e FROM late_evidence_tombstone_candidate.begin_ordinary_v1(ARRAY[p_asset]);
    PERFORM late_evidence_tombstone_candidate.lock_address_scope_v1(p_asset,p_address,rg);
    db_from:=pg_catalog.clock_timestamp();db_until:=db_from+p_lifetime;
    PERFORM late_evidence_tombstone_candidate.assert_address_reuse_available_v1(
      p_asset,p_address,db_from);
    PERFORM late_evidence_tombstone_candidate.lock_exact_invoices_v1(
      ARRAY[p_id],ARRAY[1::bigint],rg,p_asset,p_address);
    PERFORM late_evidence_tombstone_candidate.insert_invoice_under_lock_v1(
      p_id,p_asset,p_address,p_expected,db_from,db_until,p_status);
END
$$;

CREATE FUNCTION late_evidence_tombstone_candidate.claim_work_v1(
    p_claim_id uuid, p_kind text, p_invoice_id uuid)
RETURNS TABLE(claim_id uuid, claim_epoch bigint, claim_generation bigint)
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE i late_evidence_tombstone_candidate.invoices%ROWTYPE; e bigint; rg bigint; c bigint;
BEGIN
    SELECT result_runtime_generation,result_money_epoch INTO rg,e
      FROM late_evidence_tombstone_candidate.begin_current_gate_v1();
    SELECT * INTO i FROM late_evidence_tombstone_candidate.invoices WHERE id=p_invoice_id;
    IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='P0002',MESSAGE='invoice missing'; END IF;
    PERFORM * FROM late_evidence_tombstone_candidate.lock_activity_assets_v1(
      ARRAY[i.chain_asset_id],e,rg);
    PERFORM late_evidence_tombstone_candidate.lock_address_scope_v1(
        i.chain_asset_id,i.payment_address,rg);
    PERFORM late_evidence_tombstone_candidate.lock_exact_invoices_v1(
        ARRAY[i.id],ARRAY[i.settlement_generation],rg,i.chain_asset_id,i.payment_address);
    SELECT * INTO i FROM late_evidence_tombstone_candidate.invoices
     WHERE id=p_invoice_id FOR UPDATE;
    IF i.generation_closed OR i.status NOT IN ('PENDING','MANUAL_REVIEW') THEN
        RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='invoice generation not claimable';
    END IF;
    INSERT INTO late_evidence_tombstone_candidate.work_cursors(work_kind,chain_asset_id)
      VALUES(p_kind,i.chain_asset_id) ON CONFLICT DO NOTHING;
    SELECT cursor_value INTO c FROM late_evidence_tombstone_candidate.work_cursors
     WHERE work_kind=p_kind AND chain_asset_id=i.chain_asset_id FOR UPDATE;
    INSERT INTO late_evidence_tombstone_candidate.work_claims
      (id,work_kind,invoice_id,chain_asset_id,claimed_epoch,claimed_generation,
       claimed_invoice_version,status,cursor_before)
    VALUES(p_claim_id,p_kind,i.id,i.chain_asset_id,e,i.settlement_generation,
           i.invoice_version,'CLAIMED',c);
    RETURN QUERY SELECT p_claim_id,e,i.settlement_generation;
END
$$;

CREATE FUNCTION late_evidence_tombstone_candidate.reject_immutable_mutation_v1()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    RAISE EXCEPTION USING ERRCODE='55000',
        MESSAGE='immutable settlement evidence cannot be mutated or truncated';
END
$$;

CREATE FUNCTION late_evidence_tombstone_candidate.reject_closed_allocation_v1()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM late_evidence_tombstone_candidate.settlement_tombstones t
        WHERE t.invoice_id=NEW.invoice_id
          AND t.closed_generation=NEW.settlement_generation
    ) THEN
        RAISE EXCEPTION USING ERRCODE='55000',
            MESSAGE='confirmed allocation forbidden for tombstoned generation';
    END IF;
    RETURN NEW;
END
$$;

CREATE TRIGGER payment_allocations_reject_closed
BEFORE INSERT OR UPDATE ON late_evidence_tombstone_candidate.payment_allocations
FOR EACH ROW EXECUTE FUNCTION
    late_evidence_tombstone_candidate.reject_closed_allocation_v1();

CREATE FUNCTION late_evidence_tombstone_candidate.protect_invoice_scope_v1()
RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
BEGIN
  IF NEW.chain_asset_id IS DISTINCT FROM OLD.chain_asset_id
     OR NEW.wallet_id IS DISTINCT FROM OLD.wallet_id
     OR NEW.wallet_version IS DISTINCT FROM OLD.wallet_version
     OR NEW.reservation_id IS DISTINCT FROM OLD.reservation_id
     OR NEW.reservation_version IS DISTINCT FROM OLD.reservation_version
     OR NEW.address_reuse_after IS DISTINCT FROM OLD.address_reuse_after
     OR NEW.payment_address IS DISTINCT FROM OLD.payment_address
     OR NEW.expected_amount_atomic IS DISTINCT FROM OLD.expected_amount_atomic
     OR NEW.matching_from IS DISTINCT FROM OLD.matching_from
     OR NEW.matching_until IS DISTINCT FROM OLD.matching_until
     OR NEW.created_at IS DISTINCT FROM OLD.created_at
     OR NEW.settlement_generation IS DISTINCT FROM OLD.settlement_generation THEN
    RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='immutable invoice settlement scope drift';
  END IF;
  IF OLD.generation_closed AND NOT NEW.generation_closed THEN
    RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='closed settlement generation cannot reopen';
  END IF;
  IF NEW.generation_closed AND NEW.status IN('PENDING','PARTIAL','PAID','OVERPAID') THEN
    RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='closed settlement generation cannot enter money state';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER invoices_protect_settlement_scope
BEFORE UPDATE ON late_evidence_tombstone_candidate.invoices
FOR EACH ROW EXECUTE FUNCTION late_evidence_tombstone_candidate.protect_invoice_scope_v1();

-- Immutable facts reject row mutation and TRUNCATE.  No FK below uses CASCADE.
DO $$
DECLARE r text;
BEGIN
  FOREACH r IN ARRAY ARRAY[
    'resolution_commands','invoice_history','audit_records','outbox_events',
    'settlement_tombstones','evidence_dispositions','chain_transactions',
    'review_findings','resolution_commit_proofs','safe_through_sets',
    'safe_through_observations','chain_assets','manual_review_source_cases',
    'manual_review_source_case_resolutions'
  ] LOOP
    EXECUTE format('CREATE TRIGGER %I_immutable BEFORE UPDATE OR DELETE ON '
                   'late_evidence_tombstone_candidate.%I FOR EACH ROW EXECUTE FUNCTION '
                   'late_evidence_tombstone_candidate.reject_immutable_mutation_v1()',r,r);
    EXECUTE format('CREATE TRIGGER %I_no_truncate BEFORE TRUNCATE ON '
                   'late_evidence_tombstone_candidate.%I EXECUTE FUNCTION '
                   'late_evidence_tombstone_candidate.reject_immutable_mutation_v1()',r,r);
  END LOOP;
END
$$;

-- The remainder of the owner commands is defined in the next transaction
-- section to keep this file reviewable; every object remains in this isolated
-- schema and PUBLIC receives no capability.

COMMIT;

BEGIN;

CREATE FUNCTION late_evidence_tombstone_candidate.record_safe_through_set_v1(
 p_set_id uuid,p_asset uuid,p_block bigint,p_hash text,p_safe_time timestamptz,
 p_groups text[],p_operators text[],p_trust_roots text[],p_infrastructure text[],
 p_manifests text[],p_observations uuid[])
RETURNS void LANGUAGE plpgsql SECURITY DEFINER
SET search_path=pg_catalog,pg_temp AS $$
DECLARE rg bigint;e bigint;n integer;idx integer;manifest bytea;
 canonical_observations jsonb;
 existing late_evidence_tombstone_candidate.safe_through_sets%ROWTYPE;
BEGIN
 IF p_asset IS NULL OR p_safe_time IS NULL OR p_block IS NULL OR p_block<=0
    OR p_hash IS NULL OR p_hash!~'^[0-9a-f]{64}$' OR cardinality(p_groups)<2
    OR cardinality(p_groups)<>cardinality(p_operators)
    OR cardinality(p_groups)<>cardinality(p_trust_roots)
    OR cardinality(p_groups)<>cardinality(p_infrastructure)
    OR cardinality(p_groups)<>cardinality(p_manifests)
    OR cardinality(p_groups)<>cardinality(p_observations)
    OR (SELECT count(DISTINCT x) FROM unnest(p_groups)x)<>cardinality(p_groups)
    OR (SELECT count(DISTINCT x) FROM unnest(p_operators)x)<>cardinality(p_operators)
    OR (SELECT count(DISTINCT x) FROM unnest(p_trust_roots)x)<>cardinality(p_trust_roots)
    OR (SELECT count(DISTINCT x) FROM unnest(p_infrastructure)x)<>cardinality(p_infrastructure)
    OR (SELECT count(DISTINCT x) FROM unnest(p_manifests)x)<>cardinality(p_manifests)
    OR (SELECT count(DISTINCT x) FROM unnest(p_observations)x)<>cardinality(p_observations)
    OR EXISTS(SELECT 1 FROM unnest(p_manifests)x WHERE x!~'^[0-9a-f]{64}$') THEN
   RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='structurally distinct safe-through fact set required';
 END IF;
 SELECT * INTO rg,e FROM late_evidence_tombstone_candidate.begin_ordinary_v1(ARRAY[p_asset]);
 SELECT jsonb_agg(jsonb_build_array(
          p_groups[idx2],p_operators[idx2],p_trust_roots[idx2],p_infrastructure[idx2],
          p_manifests[idx2],p_observations[idx2]::text)
          ORDER BY p_groups[idx2])
   INTO canonical_observations FROM generate_subscripts(p_groups,1) AS s(idx2);
 manifest:=late_evidence_tombstone_candidate.digest_jsonb_v1(jsonb_build_array(
   'SAFE_THROUGH_V1',p_asset::text,p_block,p_hash,
   late_evidence_tombstone_candidate.timestamp_epoch_micros_v1(p_safe_time),
   canonical_observations));
 INSERT INTO late_evidence_tombstone_candidate.safe_through_sets
   (id,chain_asset_id,safe_block_number,safe_block_hash,safe_timestamp,
    evidence_epoch,candidate_manifest_digest)
 VALUES(p_set_id,p_asset,p_block,p_hash,p_safe_time,e,manifest)
 ON CONFLICT (id) DO NOTHING;
 SELECT * INTO STRICT existing FROM late_evidence_tombstone_candidate.safe_through_sets
  WHERE id=p_set_id;
 IF existing.chain_asset_id<>p_asset OR existing.safe_block_number<>p_block
    OR existing.safe_block_hash<>p_hash OR existing.safe_timestamp<>p_safe_time
    OR existing.candidate_manifest_digest<>manifest THEN
   RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='safe-through set immutable replay mismatch';
 END IF;
 n:=cardinality(p_groups);
 FOR idx IN 1..n LOOP
   INSERT INTO late_evidence_tombstone_candidate.safe_through_observations
    (id,safe_through_set_id,provider_group_id,provider_operator_id,
     provider_trust_root_id,provider_infrastructure_id,manifest_digest,observation_id)
   VALUES(pg_catalog.gen_random_uuid(),p_set_id,p_groups[idx],p_operators[idx],
     p_trust_roots[idx],p_infrastructure[idx],p_manifests[idx],p_observations[idx])
   ON CONFLICT (safe_through_set_id,provider_group_id) DO NOTHING;
 END LOOP;
 IF (SELECT count(*) FROM late_evidence_tombstone_candidate.safe_through_observations
      WHERE safe_through_set_id=p_set_id)<>n THEN
   RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='safe-through observation replay mismatch';
 END IF;
END $$;

-- Gate-only entry is used by commit/fail/renew paths so an epoch mismatch is
-- raised before the activity CAS or any business/failure-path DML.
CREATE FUNCTION late_evidence_tombstone_candidate.begin_current_gate_v1()
RETURNS TABLE(
    result_runtime_generation bigint,
    result_money_epoch bigint,
    result_deployment_id uuid,
    result_system_identifier text,
    result_external_primary_epoch bigint,
    result_external_primary_lease_digest bytea,
    result_external_primary_lease_valid_from timestamptz,
    result_external_primary_lease_valid_until timestamptz)
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
SET row_security = on
AS $$
DECLARE d text; rg bigint; g bigint;
BEGIN
    SELECT r.disposition::text,r.generation INTO STRICT d,rg
      FROM infra.runtime_disposition_v1 r WHERE r.singleton FOR SHARE;
    IF d<>'LIVE' OR rg<1 THEN
        RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='runtime disposition is not live';
    END IF;
    g:=late_evidence_tombstone_candidate.global_gate_key_v1(rg);
    PERFORM pg_catalog.pg_advisory_xact_lock_shared(g);
    RETURN QUERY
      SELECT rg,m.money_path_epoch,m.deployment_id,m.database_system_identifier,
             m.external_primary_epoch,m.external_primary_lease_digest,
             m.external_primary_lease_valid_from,m.external_primary_lease_valid_until
      FROM late_evidence_tombstone_candidate.money_epoch m
      WHERE m.singleton FOR SHARE;
    IF pg_catalog.pg_is_in_recovery() OR current_setting('transaction_read_only')<>'off'
       OR NOT EXISTS(SELECT 1 FROM late_evidence_tombstone_candidate.money_epoch m
          WHERE m.singleton AND m.database_system_identifier=
             (pg_catalog.pg_control_system()).system_identifier::text
            AND m.external_primary_lease_valid_from<=pg_catalog.transaction_timestamp()
            AND m.external_primary_lease_valid_until>pg_catalog.clock_timestamp()) THEN
      RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='writable primary lease is not continuously valid';
    END IF;
END
$$;

CREATE FUNCTION late_evidence_tombstone_candidate.lock_activity_assets_v1(
    p_assets uuid[], p_epoch bigint, p_runtime_generation bigint)
RETURNS TABLE(result_scope_count integer,result_scope_digest bytea)
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE asset_id uuid; k bigint; keys bigint[]; n integer:=0; material jsonb:='[]'::jsonb;
BEGIN
    IF p_assets IS NULL OR cardinality(p_assets)=0 OR array_position(p_assets,NULL) IS NOT NULL THEN
        RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='complete asset scope required';
    END IF;
    SELECT array_agg(DISTINCT late_evidence_tombstone_candidate.asset_lock_key_v1(x)
                     ORDER BY late_evidence_tombstone_candidate.asset_lock_key_v1(x))
      INTO keys FROM unnest(p_assets) x;
    PERFORM late_evidence_tombstone_candidate.assert_no_lock_collision_v1(
      late_evidence_tombstone_candidate.global_gate_key_v1(p_runtime_generation),
      keys,'{}'::bigint[],'{}'::bigint[]);
    FOR asset_id IN
      SELECT a.id FROM late_evidence_tombstone_candidate.chain_assets a
       WHERE a.id=ANY(p_assets)
       ORDER BY late_evidence_tombstone_candidate.asset_lock_key_v1(a.id)
    LOOP
      UPDATE late_evidence_tombstone_candidate.scope_activity
         SET activity_version=activity_version+1,last_epoch=p_epoch,
             updated_at=pg_catalog.clock_timestamp()
       WHERE chain_asset_id=asset_id
       RETURNING activity_version INTO k;
      IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='scope activity row missing';
      END IF;
      n:=n+1;
      material:=material||jsonb_build_array(jsonb_build_array(asset_id::text,k));
    END LOOP;
    IF n<>(SELECT count(DISTINCT x) FROM unnest(p_assets)x) THEN
      RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='unknown or under-declared asset scope';
    END IF;
    FOREACH k IN ARRAY keys LOOP PERFORM pg_catalog.pg_advisory_xact_lock(k); END LOOP;
    RETURN QUERY SELECT n,late_evidence_tombstone_candidate.digest_jsonb_v1(
      jsonb_build_array('ACTIVITY_SCOPE_V1',material));
END
$$;

CREATE FUNCTION late_evidence_tombstone_candidate.ensure_manual_review_v1(
    p_invoice uuid, p_tombstone uuid, p_transaction uuid,
    p_classification text, p_evidence_digest bytea)
RETURNS void
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE case_id uuid; prior text;
BEGIN
    INSERT INTO late_evidence_tombstone_candidate.review_cases
      (id,invoice_id,tombstone_id,status)
    VALUES(pg_catalog.gen_random_uuid(),p_invoice,p_tombstone,'OPEN')
    ON CONFLICT (invoice_id,tombstone_id) DO NOTHING;
    SELECT id INTO STRICT case_id FROM late_evidence_tombstone_candidate.review_cases
     WHERE invoice_id=p_invoice AND tombstone_id IS NOT DISTINCT FROM p_tombstone;
    INSERT INTO late_evidence_tombstone_candidate.review_findings
      (id,review_case_id,blockchain_transaction_id,classification)
    VALUES(pg_catalog.gen_random_uuid(),case_id,p_transaction,p_classification)
    ON CONFLICT (review_case_id,blockchain_transaction_id) DO NOTHING;

    SELECT status INTO STRICT prior FROM late_evidence_tombstone_candidate.invoices
     WHERE id=p_invoice FOR UPDATE;
    UPDATE late_evidence_tombstone_candidate.invoices
       SET status='MANUAL_REVIEW',invoice_version=invoice_version+1,
           updated_at=pg_catalog.clock_timestamp()
     WHERE id=p_invoice AND status<>'MANUAL_REVIEW';
    INSERT INTO late_evidence_tombstone_candidate.invoice_history
      (id,invoice_id,blockchain_transaction_id,from_status,to_status,reason)
    VALUES(pg_catalog.gen_random_uuid(),p_invoice,p_transaction,prior,'MANUAL_REVIEW',
           'LATE_EVIDENCE') ON CONFLICT DO NOTHING;
    INSERT INTO late_evidence_tombstone_candidate.audit_records
      (id,invoice_id,blockchain_transaction_id,action,evidence_digest)
    VALUES(pg_catalog.gen_random_uuid(),p_invoice,p_transaction,
           'LATE_EVIDENCE_MANUAL_REVIEW',p_evidence_digest) ON CONFLICT DO NOTHING;
    INSERT INTO late_evidence_tombstone_candidate.outbox_events
      (id,invoice_id,blockchain_transaction_id,event_type,payload_digest)
    VALUES(pg_catalog.gen_random_uuid(),p_invoice,p_transaction,
           'payment.manual_review',p_evidence_digest) ON CONFLICT DO NOTHING;
END
$$;

CREATE FUNCTION late_evidence_tombstone_candidate.record_inbound_evidence_under_lock_v1(
    p_transaction_id uuid, p_asset uuid, p_txid text, p_event_index integer,
    p_address text, p_amount_atomic numeric, p_block_number bigint,
    p_block_hash text, p_block_timestamp timestamptz,
    p_runtime_generation bigint,p_money_epoch bigint)
RETURNS TABLE(result_invoice_id uuid,result_generation bigint,
              result_classification text,result_current_status text)
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
SET row_security = on
AS $$
DECLARE
  rg bigint:=p_runtime_generation; e bigint:=p_money_epoch;
  ids uuid[]; gens bigint[]; tombs uuid[];
  cnt integer; c_digest bytea; tx late_evidence_tombstone_candidate.chain_transactions%ROWTYPE;
  idx integer; cls text; disp_digest bytea; stored_cls text; stored_count integer;
  stored_digest bytea; current_status text;
BEGIN
  IF p_transaction_id IS NULL OR p_asset IS NULL OR p_txid IS NULL
     OR p_event_index IS NULL OR p_address IS NULL OR p_block_number IS NULL
     OR p_block_hash IS NULL OR p_block_timestamp IS NULL OR rg IS NULL OR rg<=0
     OR e IS NULL OR e<=0
     OR NOT late_evidence_tombstone_candidate.is_canonical_positive_atomic_v1(p_amount_atomic)
     OR p_event_index<0 OR p_block_number<=0
     OR p_block_hash!~'^[0-9a-f]{64}$' OR p_address<>btrim(p_address)
     OR p_address='' THEN
    RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid canonical inbound evidence';
  END IF;
  PERFORM late_evidence_tombstone_candidate.lock_address_scope_v1(p_asset,p_address,rg);

  WITH candidates AS (
    SELECT i.id invoice_id,i.settlement_generation generation,NULL::uuid tombstone_id
      FROM late_evidence_tombstone_candidate.invoices i
     WHERE i.chain_asset_id=p_asset AND i.payment_address=p_address
       AND NOT i.generation_closed
       AND p_block_timestamp>=i.created_at AND p_block_timestamp<=i.matching_until
       AND i.status IN('PENDING','PARTIAL','EXPIRED','OVERPAID','MANUAL_REVIEW')
    UNION ALL
    SELECT t.invoice_id,t.closed_generation,t.id
      FROM late_evidence_tombstone_candidate.settlement_tombstones t
     WHERE t.chain_asset_id=p_asset AND t.payment_address=p_address
       AND p_block_timestamp>=t.matching_from AND p_block_timestamp<=t.matching_until
  )
  SELECT array_agg(invoice_id ORDER BY invoice_id,generation,tombstone_id NULLS FIRST),
         array_agg(generation ORDER BY invoice_id,generation,tombstone_id NULLS FIRST),
         array_agg(tombstone_id ORDER BY invoice_id,generation,tombstone_id NULLS FIRST),count(*)
    INTO ids,gens,tombs,cnt FROM candidates;
  cnt:=coalesce(cnt,0);

  IF cnt>0 THEN
    PERFORM late_evidence_tombstone_candidate.lock_exact_invoices_v1(
      ids,gens,rg,p_asset,p_address);
    PERFORM 1 FROM late_evidence_tombstone_candidate.invoices i
      WHERE i.id=ANY(ids) ORDER BY i.id FOR UPDATE;
  END IF;

  -- Re-read the complete predicate after the address-scope and invoice locks.
  WITH candidates AS (
    SELECT i.id invoice_id,i.settlement_generation generation,NULL::uuid tombstone_id
      FROM late_evidence_tombstone_candidate.invoices i
     WHERE i.chain_asset_id=p_asset AND i.payment_address=p_address
       AND NOT i.generation_closed
       AND p_block_timestamp>=i.created_at AND p_block_timestamp<=i.matching_until
       AND i.status IN('PENDING','PARTIAL','EXPIRED','OVERPAID','MANUAL_REVIEW')
    UNION ALL
    SELECT t.invoice_id,t.closed_generation,t.id
      FROM late_evidence_tombstone_candidate.settlement_tombstones t
     WHERE t.chain_asset_id=p_asset AND t.payment_address=p_address
       AND p_block_timestamp>=t.matching_from AND p_block_timestamp<=t.matching_until
  )
  SELECT array_agg(invoice_id ORDER BY invoice_id,generation,tombstone_id NULLS FIRST),
         array_agg(generation ORDER BY invoice_id,generation,tombstone_id NULLS FIRST),
         array_agg(tombstone_id ORDER BY invoice_id,generation,tombstone_id NULLS FIRST),count(*),
         late_evidence_tombstone_candidate.digest_jsonb_v1(jsonb_build_array(
           'CANDIDATE_SET_V1',coalesce(jsonb_agg(jsonb_build_array(
             invoice_id::text,generation,coalesce(tombstone_id::text,'CURRENT'))
             ORDER BY invoice_id,generation,tombstone_id NULLS FIRST),'[]'::jsonb)))
    INTO ids,gens,tombs,cnt,c_digest FROM candidates;
  cnt:=coalesce(cnt,0);

  INSERT INTO late_evidence_tombstone_candidate.chain_transactions
    (id,chain_asset_id,txid,event_index,to_address,amount_atomic,block_number,
     block_hash,block_timestamp,origin_epoch)
  VALUES(p_transaction_id,p_asset,p_txid,p_event_index,p_address,p_amount_atomic,
         p_block_number,p_block_hash,p_block_timestamp,e)
  ON CONFLICT (chain_asset_id,txid,event_index) DO NOTHING;
  SELECT * INTO STRICT tx FROM late_evidence_tombstone_candidate.chain_transactions
   WHERE chain_asset_id=p_asset AND txid=p_txid AND event_index=p_event_index;
  IF tx.id<>p_transaction_id OR tx.to_address<>p_address
     OR tx.amount_atomic<>p_amount_atomic OR tx.block_number<>p_block_number
     OR tx.block_hash<>p_block_hash OR tx.block_timestamp<>p_block_timestamp THEN
    RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='transaction immutable replay mismatch';
  END IF;

  IF cnt=0 THEN RETURN; END IF;
  FOR idx IN 1..cnt LOOP
    IF cnt>1 THEN cls:='AMBIGUOUS_CUTOVER';
    ELSIF tombs[idx] IS NOT NULL THEN
      IF p_block_number <= (SELECT safe_through_block_number
          FROM late_evidence_tombstone_candidate.settlement_tombstones WHERE id=tombs[idx])
      THEN cls:='LATE_TOMBSTONED'; ELSE cls:='AMBIGUOUS_CUTOVER'; END IF;
    ELSE
      SELECT status INTO current_status FROM late_evidence_tombstone_candidate.invoices
       WHERE id=ids[idx];
      IF current_status='MANUAL_REVIEW' THEN cls:='AMBIGUOUS_CUTOVER';
      ELSIF p_amount_atomic<(SELECT expected_amount_atomic FROM late_evidence_tombstone_candidate.invoices WHERE id=ids[idx]) THEN cls:='CURRENT_PARTIAL';
      ELSIF p_amount_atomic>(SELECT expected_amount_atomic FROM late_evidence_tombstone_candidate.invoices WHERE id=ids[idx]) THEN cls:='CURRENT_OVERPAID';
      ELSE cls:='CURRENT_ELIGIBLE'; END IF;
    END IF;
    disp_digest:=late_evidence_tombstone_candidate.digest_jsonb_v1(jsonb_build_array(
      'DISPOSITION_V1',p_transaction_id::text,ids[idx]::text,gens[idx],cls,
      coalesce(tombs[idx]::text,'CURRENT'),cnt,encode(c_digest,'hex')));
    INSERT INTO late_evidence_tombstone_candidate.evidence_dispositions
      (id,invoice_id,settlement_generation,blockchain_transaction_id,classification,
       tombstone_id,evidence_digest,candidate_set_count,candidate_set_digest)
    VALUES(pg_catalog.gen_random_uuid(),ids[idx],gens[idx],tx.id,cls,tombs[idx],
           disp_digest,cnt,c_digest) ON CONFLICT DO NOTHING;
    SELECT classification,candidate_set_count,candidate_set_digest
      INTO STRICT stored_cls,stored_count,stored_digest
      FROM late_evidence_tombstone_candidate.evidence_dispositions
     WHERE invoice_id=ids[idx] AND settlement_generation=gens[idx]
       AND blockchain_transaction_id=tx.id;
    IF stored_cls<>cls OR stored_count<>cnt OR stored_digest<>c_digest THEN
      RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='candidate-set replay drift';
    END IF;

    IF cls IN('LATE_TOMBSTONED','AMBIGUOUS_CUTOVER') THEN
      PERFORM late_evidence_tombstone_candidate.ensure_manual_review_v1(
        ids[idx],tombs[idx],tx.id,cls,disp_digest);
    ELSE
      INSERT INTO late_evidence_tombstone_candidate.payment_allocations
        (id,invoice_id,settlement_generation,blockchain_transaction_id,
         allocated_amount_atomic,status)
      VALUES(pg_catalog.gen_random_uuid(),ids[idx],gens[idx],tx.id,p_amount_atomic,'CONFIRMED')
      ON CONFLICT DO NOTHING;
      UPDATE late_evidence_tombstone_candidate.invoices
         SET status=CASE cls WHEN 'CURRENT_PARTIAL' THEN 'PARTIAL'
                            WHEN 'CURRENT_OVERPAID' THEN 'OVERPAID' ELSE 'PAID' END,
             invoice_version=invoice_version+1,updated_at=pg_catalog.clock_timestamp()
       WHERE id=ids[idx];
      INSERT INTO late_evidence_tombstone_candidate.outbox_events
        (id,invoice_id,blockchain_transaction_id,event_type,payload_digest)
      VALUES(pg_catalog.gen_random_uuid(),ids[idx],tx.id,
        CASE cls WHEN 'CURRENT_PARTIAL' THEN 'payment.partial'
                 WHEN 'CURRENT_OVERPAID' THEN 'payment.overpaid' ELSE 'payment.paid' END,
        disp_digest) ON CONFLICT DO NOTHING;
      IF cls='CURRENT_ELIGIBLE' THEN
        INSERT INTO late_evidence_tombstone_candidate.paid_outbox
          (id,invoice_id,settlement_generation,status)
        VALUES(pg_catalog.gen_random_uuid(),ids[idx],gens[idx],'PENDING') ON CONFLICT DO NOTHING;
      END IF;
    END IF;
    SELECT status INTO current_status FROM late_evidence_tombstone_candidate.invoices WHERE id=ids[idx];
    result_invoice_id:=ids[idx];result_generation:=gens[idx];
    result_classification:=cls;result_current_status:=current_status;RETURN NEXT;
  END LOOP;
END
$$;

CREATE FUNCTION late_evidence_tombstone_candidate.record_inbound_evidence_v1(
    p_transaction_id uuid, p_asset uuid, p_txid text, p_event_index integer,
    p_address text, p_amount_atomic numeric, p_block_number bigint,
    p_block_hash text, p_block_timestamp timestamptz)
RETURNS TABLE(result_invoice_id uuid,result_generation bigint,
              result_classification text,result_current_status text)
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
SET row_security = on
AS $$
DECLARE rg bigint;e bigint;
BEGIN
  IF p_transaction_id IS NULL OR p_asset IS NULL OR p_txid IS NULL
     OR p_event_index IS NULL OR p_address IS NULL OR p_block_number IS NULL
     OR p_block_hash IS NULL OR p_block_timestamp IS NULL
     OR NOT late_evidence_tombstone_candidate.is_canonical_positive_atomic_v1(p_amount_atomic)
     OR p_event_index<0 OR p_block_number<=0
     OR p_block_hash!~'^[0-9a-f]{64}$' OR p_address<>btrim(p_address)
     OR p_address='' THEN
    RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid canonical inbound evidence';
  END IF;
  SELECT * INTO rg,e FROM late_evidence_tombstone_candidate.begin_ordinary_v1(ARRAY[p_asset]);
  RETURN QUERY SELECT *
    FROM late_evidence_tombstone_candidate.record_inbound_evidence_under_lock_v1(
      p_transaction_id,p_asset,p_txid,p_event_index,p_address,p_amount_atomic,
      p_block_number,p_block_hash,p_block_timestamp,rg,e);
END
$$;

CREATE FUNCTION late_evidence_tombstone_candidate.resolve_no_valid_payment_v1(
    p_command_id uuid, p_invoice_id uuid, p_idempotency_key text, p_actor_id uuid,
    p_expected_invoice_version bigint, p_expected_generation bigint,
    p_expected_deployment_id uuid, p_expected_external_primary_epoch bigint,
    p_expected_external_primary_lease_digest bytea,
    p_safe_through_set_id uuid)
RETURNS TABLE(result_command_id uuid,result_tombstone_id uuid,
              result_original_status text,result_current_status text,
              result_epoch_before bigint,result_epoch_after bigint)
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
SET row_security = on
AS $$
DECLARE
  d text; rg bigint; g bigint; m late_evidence_tombstone_candidate.money_epoch%ROWTYPE;
  i late_evidence_tombstone_candidate.invoices%ROWTYPE; a late_evidence_tombstone_candidate.chain_assets%ROWTYPE;
  root_asset uuid;root_address text;root_generation bigint;root_version bigint;
  root_status text;root_closed boolean;
  root_wallet uuid;root_wallet_version bigint;root_reservation uuid;root_reservation_version bigint;
  root_from timestamptz;root_until timestamptz;root_expected numeric;
  safe late_evidence_tombstone_candidate.safe_through_sets%ROWTYPE;
  source_case late_evidence_tombstone_candidate.manual_review_source_cases%ROWTYPE;
  provider_groups text[];provider_operators text[];provider_trust_roots text[];
  provider_infrastructure text[];manifest_digests text[];observation_ids uuid[];
  activity bigint; scope_digest bytea; request_digest bytea; evidence_digest bytea;
  tx_snapshot_digest bytea;finality_digest bytea;allocation_digest bytea;
  reconciliation_digest bytea;payment_effect_digest bytea;
  existing late_evidence_tombstone_candidate.resolution_commands%ROWTYPE;
  tomb late_evidence_tombstone_candidate.settlement_tombstones%ROWTYPE;
  history_id uuid:=pg_catalog.gen_random_uuid(); audit_id uuid:=pg_catalog.gen_random_uuid();
  outbox_id uuid:=pg_catalog.gen_random_uuid(); tomb_id uuid:=pg_catalog.gen_random_uuid();
  source_resolution_id uuid:=pg_catalog.gen_random_uuid();
  xid bigint; wal pg_lsn; sync_setting text;
BEGIN
  IF current_setting('transaction_isolation')<>'serializable' THEN
    RAISE EXCEPTION USING ERRCODE='25001',MESSAGE='M5 requires SERIALIZABLE';
  END IF;
  -- First database lock: the existing Schema54 runtime disposition.
  SELECT r.disposition::text,r.generation INTO STRICT d,rg
    FROM infra.runtime_disposition_v1 r WHERE r.singleton FOR SHARE;
  IF d<>'LIVE' OR rg<1 THEN RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='runtime not live'; END IF;
  g:=late_evidence_tombstone_candidate.global_gate_key_v1(rg);
  PERFORM pg_catalog.pg_advisory_xact_lock(g);
  SELECT * INTO STRICT m FROM late_evidence_tombstone_candidate.money_epoch
   WHERE singleton FOR UPDATE;
  IF m.database_system_identifier<>(pg_catalog.pg_control_system()).system_identifier::text
     OR m.deployment_id<>p_expected_deployment_id
     OR m.external_primary_epoch<>p_expected_external_primary_epoch
     OR m.external_primary_lease_digest<>p_expected_external_primary_lease_digest
     OR pg_catalog.pg_is_in_recovery() OR current_setting('transaction_read_only')<>'off'
     OR m.external_primary_lease_valid_from>pg_catalog.transaction_timestamp()
     OR pg_catalog.clock_timestamp()>=m.external_primary_lease_valid_until THEN
    RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='authoritative primary fencing witness mismatch';
  END IF;

  -- The safe-set and observation locks below are taken while the exclusive
  -- global gate is already held, so their ordinary writer cannot race this
  -- pre-activity immutable readback.  The persisted root supplies the request
  -- fingerprint.
  SELECT * INTO STRICT safe FROM late_evidence_tombstone_candidate.safe_through_sets
   WHERE id=p_safe_through_set_id FOR SHARE;
  PERFORM 1 FROM late_evidence_tombstone_candidate.safe_through_observations o
   WHERE o.safe_through_set_id=safe.id ORDER BY o.provider_group_id FOR SHARE;
  SELECT array_agg(provider_group_id ORDER BY provider_group_id),
         array_agg(provider_operator_id ORDER BY provider_group_id),
         array_agg(provider_trust_root_id ORDER BY provider_group_id),
         array_agg(provider_infrastructure_id ORDER BY provider_group_id),
         array_agg(manifest_digest ORDER BY provider_group_id),
         array_agg(observation_id ORDER BY provider_group_id)
    INTO provider_groups,provider_operators,provider_trust_roots,
         provider_infrastructure,manifest_digests,observation_ids
    FROM late_evidence_tombstone_candidate.safe_through_observations
   WHERE safe_through_set_id=safe.id;
  IF cardinality(provider_groups)<2
     OR (SELECT count(DISTINCT x) FROM unnest(provider_groups)x)<>cardinality(provider_groups)
     OR (SELECT count(DISTINCT x) FROM unnest(provider_operators)x)<>cardinality(provider_operators)
     OR (SELECT count(DISTINCT x) FROM unnest(provider_trust_roots)x)<>cardinality(provider_trust_roots)
     OR (SELECT count(DISTINCT x) FROM unnest(provider_infrastructure)x)<>cardinality(provider_infrastructure)
     OR (SELECT count(DISTINCT x) FROM unnest(manifest_digests)x)<>cardinality(manifest_digests)
     OR (SELECT count(DISTINCT x) FROM unnest(observation_ids)x)<>cardinality(observation_ids) THEN
    RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='persisted distinct provider identity set invalid';
  END IF;
  request_digest:=late_evidence_tombstone_candidate.digest_jsonb_v1(jsonb_build_array(
    'M5_REQUEST_V1',p_command_id::text,p_invoice_id::text,p_idempotency_key,p_actor_id::text,
    p_expected_invoice_version,p_expected_generation,safe.id::text,
    encode(safe.candidate_manifest_digest,'hex')));
  SELECT * INTO existing FROM late_evidence_tombstone_candidate.resolution_commands
   WHERE id=p_command_id OR (invoice_id=p_invoice_id AND idempotency_key=p_idempotency_key)
   ORDER BY id LIMIT 1;
  IF FOUND THEN
    IF existing.id<>p_command_id OR existing.invoice_id<>p_invoice_id
       OR existing.request_digest<>request_digest OR existing.deployment_id<>m.deployment_id
       OR existing.database_system_identifier<>m.database_system_identifier
       OR existing.external_primary_epoch>m.external_primary_epoch THEN
      RAISE EXCEPTION USING ERRCODE='23505',MESSAGE='command idempotency conflict';
    END IF;
    SELECT * INTO STRICT tomb FROM late_evidence_tombstone_candidate.settlement_tombstones
     WHERE resolution_command_id=existing.id;
    SELECT status INTO STRICT result_current_status
      FROM late_evidence_tombstone_candidate.invoices WHERE id=p_invoice_id;
    result_command_id:=existing.id;result_tombstone_id:=tomb.id;
    result_original_status:=existing.original_target_status;
    result_epoch_before:=tomb.money_path_epoch_before;result_epoch_after:=tomb.money_path_epoch_after;
    RETURN NEXT;RETURN;
  END IF;

  SELECT * INTO i FROM late_evidence_tombstone_candidate.invoices WHERE id=p_invoice_id;
  IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='P0002',MESSAGE='invoice missing'; END IF;
  root_asset:=i.chain_asset_id;root_address:=i.payment_address;
  root_generation:=i.settlement_generation;root_version:=i.invoice_version;
  root_status:=i.status;root_closed:=i.generation_closed;
  root_wallet:=i.wallet_id;root_wallet_version:=i.wallet_version;
  root_reservation:=i.reservation_id;root_reservation_version:=i.reservation_version;
  root_from:=i.created_at;root_until:=i.matching_until;root_expected:=i.expected_amount_atomic;
  SELECT activity_version INTO activity
    FROM late_evidence_tombstone_candidate.scope_activity
   WHERE chain_asset_id=i.chain_asset_id FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='activity scope missing'; END IF;
  UPDATE late_evidence_tombstone_candidate.scope_activity
     SET activity_version=activity_version+1,last_epoch=m.money_path_epoch,
         updated_at=pg_catalog.clock_timestamp()
   WHERE chain_asset_id=i.chain_asset_id RETURNING activity_version INTO activity;
  PERFORM late_evidence_tombstone_candidate.assert_no_lock_collision_v1(
    g,ARRAY[late_evidence_tombstone_candidate.asset_lock_key_v1(i.chain_asset_id)],
    ARRAY[late_evidence_tombstone_candidate.scope_lock_key_v1(i.chain_asset_id,i.payment_address)],
    ARRAY[late_evidence_tombstone_candidate.exact_lock_key_v1(i.id,i.settlement_generation)]);
  PERFORM pg_catalog.pg_advisory_xact_lock(
    late_evidence_tombstone_candidate.asset_lock_key_v1(i.chain_asset_id));
  PERFORM pg_catalog.pg_advisory_xact_lock(
    late_evidence_tombstone_candidate.scope_lock_key_v1(i.chain_asset_id,i.payment_address));
  PERFORM pg_catalog.pg_advisory_xact_lock(
    late_evidence_tombstone_candidate.exact_lock_key_v1(i.id,i.settlement_generation));
  SELECT * INTO STRICT i FROM late_evidence_tombstone_candidate.invoices
   WHERE id=p_invoice_id FOR UPDATE;
  IF i.chain_asset_id<>root_asset OR i.payment_address<>root_address
     OR i.settlement_generation<>root_generation OR i.invoice_version<>root_version
     OR i.status<>root_status OR i.generation_closed<>root_closed
     OR i.wallet_id<>root_wallet OR i.wallet_version<>root_wallet_version
     OR i.reservation_id<>root_reservation OR i.reservation_version<>root_reservation_version
     OR i.created_at<>root_from OR i.matching_from<>i.created_at OR i.matching_until<>root_until
     OR i.expected_amount_atomic<>root_expected THEN
    RAISE EXCEPTION USING ERRCODE='40001',MESSAGE='invoice settlement root drift after fence';
  END IF;
  SELECT * INTO STRICT a FROM late_evidence_tombstone_candidate.chain_assets
   WHERE id=i.chain_asset_id FOR SHARE;
  SELECT * INTO STRICT source_case
    FROM late_evidence_tombstone_candidate.manual_review_source_cases
   WHERE invoice_id=i.id FOR SHARE;
  IF EXISTS(SELECT 1 FROM late_evidence_tombstone_candidate.manual_review_source_case_resolutions r
            WHERE r.source_case_id=source_case.id) THEN
    RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='manual-review source case already resolved';
  END IF;

  IF safe.chain_asset_id<>i.chain_asset_id THEN
    RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='safe-through set asset scope mismatch';
  END IF;
  scope_digest:=late_evidence_tombstone_candidate.digest_jsonb_v1(jsonb_build_array(
    'SETTLEMENT_SCOPE_V1',
    jsonb_build_array(i.chain_asset_id::text,a.network,a.chain_id,a.asset_code,
      a.token_contract,encode(a.token_contract_canonical,'hex'),a.decimals),
    activity,i.payment_address,i.id::text,i.settlement_generation,
    jsonb_build_array(i.wallet_id::text,i.wallet_version),
    jsonb_build_array(i.reservation_id::text,i.reservation_version),
    i.expected_amount_atomic::text,
    jsonb_build_array(
      late_evidence_tombstone_candidate.timestamp_epoch_micros_v1(i.created_at),
      late_evidence_tombstone_candidate.timestamp_epoch_micros_v1(i.matching_until)),
    late_evidence_tombstone_candidate.timestamp_epoch_micros_v1(i.address_reuse_after),
    safe.id::text));

  IF i.status<>'MANUAL_REVIEW' OR i.generation_closed
     OR i.invoice_version<>p_expected_invoice_version
     OR i.settlement_generation<>p_expected_generation
     OR i.address_reuse_after<=i.matching_until
     OR pg_catalog.clock_timestamp()<=i.matching_until THEN
    RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='locked invoice is not eligible for DB-derived EXPIRED closure';
  END IF;
  IF safe.safe_block_number<=0 OR safe.safe_block_hash!~'^[0-9a-f]{64}$'
     OR safe.safe_timestamp<i.matching_until OR safe.evidence_epoch>m.money_path_epoch THEN
    RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='safe-through witness does not cover inclusive matching window';
  END IF;
  IF EXISTS(SELECT 1 FROM late_evidence_tombstone_candidate.chain_transactions t
      WHERE t.chain_asset_id=i.chain_asset_id AND t.to_address=i.payment_address
        AND t.amount_atomic>0 AND t.block_timestamp>=i.created_at
        AND t.block_timestamp<=i.matching_until)
     OR EXISTS(SELECT 1 FROM late_evidence_tombstone_candidate.payment_allocations x
      WHERE x.invoice_id=i.id AND x.settlement_generation=i.settlement_generation)
     OR EXISTS(SELECT 1 FROM late_evidence_tombstone_candidate.evidence_dispositions x
      WHERE x.invoice_id=i.id AND x.settlement_generation=i.settlement_generation) THEN
    RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='visible payment evidence forbids no-valid-payment closure';
  END IF;

  PERFORM 1 FROM late_evidence_tombstone_candidate.paid_outbox p
   WHERE p.invoice_id=i.id AND p.settlement_generation=i.settlement_generation
   ORDER BY p.id FOR UPDATE;
  IF EXISTS(
    SELECT 1 FROM late_evidence_tombstone_candidate.paid_outbox p
     WHERE p.invoice_id=i.id AND p.settlement_generation=i.settlement_generation
       AND (p.status IN('PROCESSING','PUBLISHED') OR p.attempt_count>0
            OR p.may_have_escaped OR p.fulfillment_effect_recorded
            OR EXISTS(SELECT 1 FROM late_evidence_tombstone_candidate.webhook_events we
                       WHERE we.paid_outbox_id=p.id)
            OR EXISTS(SELECT 1 FROM late_evidence_tombstone_candidate.webhook_deliveries wd
                       JOIN late_evidence_tombstone_candidate.webhook_events we
                         ON we.id=wd.webhook_event_id WHERE we.paid_outbox_id=p.id)
            OR EXISTS(SELECT 1 FROM late_evidence_tombstone_candidate.webhook_attempts wa
                       JOIN late_evidence_tombstone_candidate.webhook_deliveries wd
                         ON wd.id=wa.webhook_delivery_id
                       JOIN late_evidence_tombstone_candidate.webhook_events we
                         ON we.id=wd.webhook_event_id WHERE we.paid_outbox_id=p.id))
  ) THEN
    RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='payment side effect may have escaped';
  END IF;
  UPDATE late_evidence_tombstone_candidate.paid_outbox
     SET status='DEAD',updated_at=pg_catalog.clock_timestamp()
   WHERE invoice_id=i.id AND settlement_generation=i.settlement_generation
     AND status='PENDING' AND attempt_count=0 AND NOT may_have_escaped
     AND NOT fulfillment_effect_recorded;

  SELECT late_evidence_tombstone_candidate.digest_jsonb_v1(jsonb_build_array(
    'TRANSACTION_SNAPSHOT_V1',encode(scope_digest,'hex'),coalesce(jsonb_agg(
      jsonb_build_array(t.id::text,t.chain_asset_id::text,t.txid,t.event_index,
        t.to_address,t.amount_atomic::text,t.block_number,t.block_hash,
        late_evidence_tombstone_candidate.timestamp_epoch_micros_v1(t.block_timestamp),
        t.origin_epoch,
        late_evidence_tombstone_candidate.timestamp_epoch_micros_v1(t.first_seen_at))
      ORDER BY t.id),'[]'::jsonb))) INTO tx_snapshot_digest
  FROM late_evidence_tombstone_candidate.chain_transactions t
  WHERE t.chain_asset_id=i.chain_asset_id AND t.to_address=i.payment_address
    AND t.amount_atomic>0 AND t.block_timestamp>=i.created_at
    AND t.block_timestamp<=i.matching_until;

  SELECT late_evidence_tombstone_candidate.digest_jsonb_v1(jsonb_build_array(
    'FINALITY_SNAPSHOT_V1',encode(scope_digest,'hex'),
    jsonb_build_array(safe.id::text,safe.chain_asset_id::text,safe.safe_block_number,
      safe.safe_block_hash,
      late_evidence_tombstone_candidate.timestamp_epoch_micros_v1(safe.safe_timestamp),
      safe.evidence_epoch,encode(safe.candidate_manifest_digest,'hex'),
      late_evidence_tombstone_candidate.timestamp_epoch_micros_v1(safe.created_at)),
    coalesce(jsonb_agg(jsonb_build_array(
      o.id::text,o.safe_through_set_id::text,o.provider_group_id,o.provider_operator_id,
      o.provider_trust_root_id,o.provider_infrastructure_id,o.manifest_digest,
      o.observation_id::text,
      late_evidence_tombstone_candidate.timestamp_epoch_micros_v1(o.created_at))
      ORDER BY o.id),'[]'::jsonb))) INTO finality_digest
  FROM late_evidence_tombstone_candidate.safe_through_observations o
  WHERE o.safe_through_set_id=safe.id;

  SELECT late_evidence_tombstone_candidate.digest_jsonb_v1(jsonb_build_array(
    'ALLOCATION_DISPOSITION_SNAPSHOT_V1',encode(scope_digest,'hex'),
    coalesce(jsonb_agg(v ORDER BY stable_id),'[]'::jsonb)))
    INTO allocation_digest FROM (
      SELECT 'A:'||x.id::text stable_id,jsonb_build_array(
        'ALLOCATION',x.id::text,x.invoice_id::text,x.settlement_generation,
        x.blockchain_transaction_id::text,x.allocated_amount_atomic::text,x.status,
        late_evidence_tombstone_candidate.timestamp_epoch_micros_v1(x.created_at)) v
      FROM late_evidence_tombstone_candidate.payment_allocations x
      WHERE x.invoice_id=i.id AND x.settlement_generation=i.settlement_generation
      UNION ALL
      SELECT 'D:'||x.id::text stable_id,jsonb_build_array(
        'DISPOSITION',x.id::text,x.invoice_id::text,x.settlement_generation,
        x.blockchain_transaction_id::text,x.classification,
        coalesce(x.tombstone_id::text,'NONE'),encode(x.evidence_digest,'hex'),
        x.candidate_set_count,encode(x.candidate_set_digest,'hex'),
        late_evidence_tombstone_candidate.timestamp_epoch_micros_v1(x.created_at)) v
      FROM late_evidence_tombstone_candidate.evidence_dispositions x
      WHERE x.invoice_id=i.id AND x.settlement_generation=i.settlement_generation
    ) q;

  SELECT late_evidence_tombstone_candidate.digest_jsonb_v1(jsonb_build_array(
    'RECONCILIATION_SNAPSHOT_V1',encode(scope_digest,'hex'),
    jsonb_build_array(source_case.id::text,source_case.invoice_id::text,
      source_case.case_version,source_case.reason,
      late_evidence_tombstone_candidate.timestamp_epoch_micros_v1(source_case.created_at)),
    coalesce(jsonb_agg(v ORDER BY stable_id),'[]'::jsonb)))
    INTO reconciliation_digest FROM (
      SELECT 'C:'||c.id::text stable_id,jsonb_build_array(
        'REVIEW_CASE',c.id::text,c.invoice_id::text,
        coalesce(c.tombstone_id::text,'NONE'),c.status,
        late_evidence_tombstone_candidate.timestamp_epoch_micros_v1(c.created_at)) v
       FROM late_evidence_tombstone_candidate.review_cases c
       WHERE c.invoice_id=i.id
      UNION ALL
      SELECT 'F:'||f.id::text stable_id,jsonb_build_array(
        'REVIEW_FINDING',f.id::text,f.review_case_id::text,
        f.blockchain_transaction_id::text,f.classification,
        late_evidence_tombstone_candidate.timestamp_epoch_micros_v1(f.created_at)) v
       FROM late_evidence_tombstone_candidate.review_findings f
       JOIN late_evidence_tombstone_candidate.review_cases c ON c.id=f.review_case_id
       WHERE c.invoice_id=i.id
    ) q;

  SELECT late_evidence_tombstone_candidate.digest_jsonb_v1(jsonb_build_array(
    'PAYMENT_EFFECT_SNAPSHOT_V1',encode(scope_digest,'hex'),
    coalesce(jsonb_agg(v ORDER BY stable_id),'[]'::jsonb)))
    INTO payment_effect_digest FROM (
      SELECT 'O:'||p.id::text stable_id,jsonb_build_array(
        'PAID_OUTBOX',p.id::text,p.invoice_id::text,p.settlement_generation,p.status,
        p.attempt_count,p.may_have_escaped,p.fulfillment_effect_recorded,
        late_evidence_tombstone_candidate.timestamp_epoch_micros_v1(p.updated_at)) v
       FROM late_evidence_tombstone_candidate.paid_outbox p
       WHERE p.invoice_id=i.id AND p.settlement_generation=i.settlement_generation
      UNION ALL
      SELECT 'E:'||we.id::text stable_id,jsonb_build_array(
        'WEBHOOK_EVENT',we.id::text,we.paid_outbox_id::text,
        late_evidence_tombstone_candidate.timestamp_epoch_micros_v1(we.created_at)) v
       FROM late_evidence_tombstone_candidate.webhook_events we
       JOIN late_evidence_tombstone_candidate.paid_outbox p ON p.id=we.paid_outbox_id
       WHERE p.invoice_id=i.id AND p.settlement_generation=i.settlement_generation
      UNION ALL
      SELECT 'D:'||wd.id::text stable_id,jsonb_build_array(
        'WEBHOOK_DELIVERY',wd.id::text,wd.webhook_event_id::text,wd.status,
        wd.attempt_count,
        late_evidence_tombstone_candidate.timestamp_epoch_micros_v1(wd.created_at)) v
       FROM late_evidence_tombstone_candidate.webhook_deliveries wd
       JOIN late_evidence_tombstone_candidate.webhook_events we ON we.id=wd.webhook_event_id
       JOIN late_evidence_tombstone_candidate.paid_outbox p ON p.id=we.paid_outbox_id
       WHERE p.invoice_id=i.id AND p.settlement_generation=i.settlement_generation
      UNION ALL
      SELECT 'T:'||wa.id::text stable_id,jsonb_build_array(
        'WEBHOOK_ATTEMPT',wa.id::text,wa.webhook_delivery_id::text,
        late_evidence_tombstone_candidate.timestamp_epoch_micros_v1(wa.created_at)) v
       FROM late_evidence_tombstone_candidate.webhook_attempts wa
       JOIN late_evidence_tombstone_candidate.webhook_deliveries wd ON wd.id=wa.webhook_delivery_id
       JOIN late_evidence_tombstone_candidate.webhook_events we ON we.id=wd.webhook_event_id
       JOIN late_evidence_tombstone_candidate.paid_outbox p ON p.id=we.paid_outbox_id
       WHERE p.invoice_id=i.id AND p.settlement_generation=i.settlement_generation
    ) q;
  evidence_digest:=late_evidence_tombstone_candidate.digest_jsonb_v1(jsonb_build_array(
    'M5_EVIDENCE_V1',encode(scope_digest,'hex'),encode(tx_snapshot_digest,'hex'),
    encode(finality_digest,'hex'),encode(allocation_digest,'hex'),
    encode(reconciliation_digest,'hex'),encode(payment_effect_digest,'hex')));
  IF pg_catalog.clock_timestamp()>=m.external_primary_lease_valid_until THEN
    RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='external primary lease expired during command';
  END IF;
  sync_setting:=current_setting('synchronous_commit');
  xid:=pg_catalog.txid_current();wal:=pg_catalog.pg_current_wal_lsn();

  INSERT INTO late_evidence_tombstone_candidate.resolution_commands
    (id,invoice_id,idempotency_key,request_digest,actor_id,deployment_id,
     database_system_identifier,external_primary_epoch,external_primary_lease_digest,
     external_primary_lease_valid_from,external_primary_lease_valid_until,original_target_status)
  VALUES(p_command_id,i.id,p_idempotency_key,request_digest,p_actor_id,m.deployment_id,
     m.database_system_identifier,m.external_primary_epoch,m.external_primary_lease_digest,
     m.external_primary_lease_valid_from,m.external_primary_lease_valid_until,'MANUAL_REVIEW');
  INSERT INTO late_evidence_tombstone_candidate.invoice_history
    (id,invoice_id,resolution_command_id,from_status,to_status,reason)
  VALUES(history_id,i.id,p_command_id,'MANUAL_REVIEW','EXPIRED','SETTLEMENT_GENERATION_CLOSED');
  INSERT INTO late_evidence_tombstone_candidate.audit_records
    (id,invoice_id,resolution_command_id,action,evidence_digest)
  VALUES(audit_id,i.id,p_command_id,'NO_VALID_PAYMENT_GENERATION_CLOSED',evidence_digest);
  INSERT INTO late_evidence_tombstone_candidate.outbox_events
    (id,invoice_id,resolution_command_id,event_type,payload_digest)
  VALUES(outbox_id,i.id,p_command_id,'payment.expired',evidence_digest);
  INSERT INTO late_evidence_tombstone_candidate.manual_review_source_case_resolutions
    (id,source_case_id,source_case_version,source_case_reason,resolution_command_id,
     actor_id,resolution_reason,target_status,history_id,audit_id,outbox_id,effect_digest)
  VALUES(source_resolution_id,source_case.id,source_case.case_version,source_case.reason,
     p_command_id,p_actor_id,'NO_VALID_PAYMENT','EXPIRED',history_id,audit_id,outbox_id,evidence_digest);

  UPDATE late_evidence_tombstone_candidate.money_epoch
     SET money_path_epoch=money_path_epoch+1,updated_at=pg_catalog.clock_timestamp()
   WHERE singleton;
  INSERT INTO late_evidence_tombstone_candidate.settlement_tombstones
    (id,invoice_id,closed_generation,resolution_command_id,actor_id,source_review_case_id,
     source_case_resolution_id,source_case_version,source_case_reason,
     pre_invoice_version,pre_status,chain_asset_id,payment_address,expected_amount_atomic,
     wallet_id,wallet_version,reservation_id,reservation_version,address_reuse_after,
     matching_from,matching_until,safe_through_set_id,safe_through_block_number,safe_through_block_hash,
     safe_through_timestamp,safe_through_manifest_digest,provider_group_ids,provider_operator_ids,
     provider_trust_root_ids,provider_infrastructure_ids,provider_manifest_digests,
     observation_ids,money_path_epoch_before,money_path_epoch_after,scope_activity_version,
     deployment_id,database_system_identifier,external_primary_epoch,
     external_primary_lease_digest,external_primary_lease_valid_from,
     external_primary_lease_valid_until,runtime_generation,
     scope_set_count,scope_set_digest,precommit_transaction_id,precommit_backend_pid,
     observed_wal_lsn,synchronous_commit_setting,transaction_evidence_digest,
     finality_snapshot_digest,allocation_snapshot_digest,reconciliation_snapshot_digest,
     payment_effect_snapshot_digest,
     history_id,audit_id,outbox_id,target_status)
  VALUES(tomb_id,i.id,i.settlement_generation,p_command_id,p_actor_id,source_case.id,
     source_resolution_id,source_case.case_version,source_case.reason,
     i.invoice_version,i.status,i.chain_asset_id,i.payment_address,i.expected_amount_atomic,
     i.wallet_id,i.wallet_version,i.reservation_id,i.reservation_version,i.address_reuse_after,
     i.created_at,i.matching_until,safe.id,safe.safe_block_number,safe.safe_block_hash,safe.safe_timestamp,
     safe.candidate_manifest_digest,provider_groups,provider_operators,provider_trust_roots,provider_infrastructure,
     manifest_digests,observation_ids,m.money_path_epoch,m.money_path_epoch+1,activity,
     m.deployment_id,m.database_system_identifier,m.external_primary_epoch,
     m.external_primary_lease_digest,m.external_primary_lease_valid_from,
     m.external_primary_lease_valid_until,rg,1,scope_digest,
     xid,pg_catalog.pg_backend_pid(),wal,sync_setting,tx_snapshot_digest,
     finality_digest,allocation_digest,reconciliation_digest,payment_effect_digest,
     history_id,audit_id,outbox_id,'EXPIRED');
  UPDATE late_evidence_tombstone_candidate.invoices
     SET status='EXPIRED',generation_closed=true,invoice_version=invoice_version+1,
         updated_at=pg_catalog.clock_timestamp()
   WHERE id=i.id;
  result_command_id:=p_command_id;result_tombstone_id:=tomb_id;
  result_original_status:='MANUAL_REVIEW';result_current_status:='EXPIRED';
  result_epoch_before:=m.money_path_epoch;result_epoch_after:=m.money_path_epoch+1;
  RETURN NEXT;
END
$$;

CREATE FUNCTION late_evidence_tombstone_candidate.commit_claim_v1(
    p_claim_id uuid, p_transaction_id uuid, p_txid text, p_event_index integer,
    p_address text, p_amount numeric, p_block bigint,p_hash text,p_timestamp timestamptz)
RETURNS void
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE rg bigint;e bigint;c late_evidence_tombstone_candidate.work_claims%ROWTYPE;
 i late_evidence_tombstone_candidate.invoices%ROWTYPE;
 tx late_evidence_tombstone_candidate.chain_transactions%ROWTYPE;
 n integer;result_rows integer;claimed_rows integer;
BEGIN
  IF p_transaction_id IS NULL OR p_txid IS NULL OR p_event_index IS NULL
     OR p_address IS NULL OR p_amount IS NULL OR p_block IS NULL OR p_hash IS NULL
     OR p_timestamp IS NULL
     OR NOT late_evidence_tombstone_candidate.is_canonical_positive_atomic_v1(p_amount)
     OR p_event_index<0 OR p_block<=0 OR p_hash!~'^[0-9a-f]{64}$'
     OR p_address<>btrim(p_address) OR p_address='' THEN
    RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid canonical claim result';
  END IF;
  SELECT result_runtime_generation,result_money_epoch INTO rg,e
    FROM late_evidence_tombstone_candidate.begin_current_gate_v1();
  SELECT * INTO STRICT c FROM late_evidence_tombstone_candidate.work_claims WHERE id=p_claim_id;
  IF c.claimed_epoch<>e THEN
    RAISE EXCEPTION USING ERRCODE='40001',MESSAGE='stale money-path claim epoch';
  END IF;
  -- A committed claim is an immutable logical outcome for this protocol.  A
  -- retry that reaches us after COMMIT must not fail merely because recording
  -- the transaction advanced the invoice version.  Lock and revalidate the
  -- claim before returning so a mismatched transaction can never share the
  -- successful idempotency result.
  IF c.status='COMMITTED' THEN
    SELECT * INTO STRICT c FROM late_evidence_tombstone_candidate.work_claims
     WHERE id=p_claim_id FOR UPDATE;
    IF c.claimed_epoch<>e THEN
      RAISE EXCEPTION USING ERRCODE='40001',MESSAGE='stale money-path claim epoch after replay lock';
    ELSIF c.status<>'COMMITTED' THEN
      RAISE EXCEPTION USING ERRCODE='40001',MESSAGE='claim replay state changed';
    ELSIF c.result_transaction_id=p_transaction_id THEN
      SELECT * INTO tx FROM late_evidence_tombstone_candidate.chain_transactions
       WHERE id=c.result_transaction_id;
      IF NOT FOUND OR tx.chain_asset_id IS DISTINCT FROM c.chain_asset_id
         OR tx.txid IS DISTINCT FROM p_txid OR tx.event_index IS DISTINCT FROM p_event_index
         OR tx.to_address IS DISTINCT FROM p_address OR tx.amount_atomic IS DISTINCT FROM p_amount
         OR tx.block_number IS DISTINCT FROM p_block OR tx.block_hash IS DISTINCT FROM p_hash
         OR tx.block_timestamp IS DISTINCT FROM p_timestamp THEN
        RAISE EXCEPTION USING ERRCODE='23505',MESSAGE='claim result payload replay mismatch';
      END IF;
      RETURN;
    END IF;
    RAISE EXCEPTION USING ERRCODE='23505',MESSAGE='claim commit replay mismatch';
  ELSIF c.status<>'CLAIMED' THEN
    RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='claim is not committable';
  END IF;
  SELECT * INTO STRICT i FROM late_evidence_tombstone_candidate.invoices WHERE id=c.invoice_id;
  IF i.chain_asset_id<>c.chain_asset_id OR i.settlement_generation<>c.claimed_generation
     OR i.invoice_version<>c.claimed_invoice_version THEN
    RAISE EXCEPTION USING ERRCODE='40001',MESSAGE='claimed settlement root drift';
  END IF;
  PERFORM * FROM late_evidence_tombstone_candidate.lock_activity_assets_v1(
    ARRAY[c.chain_asset_id],e,rg);
  PERFORM late_evidence_tombstone_candidate.lock_address_scope_v1(
    c.chain_asset_id,i.payment_address,rg);
  PERFORM late_evidence_tombstone_candidate.lock_exact_invoices_v1(
    ARRAY[i.id],ARRAY[c.claimed_generation],rg,c.chain_asset_id,i.payment_address);
  SELECT * INTO STRICT c FROM late_evidence_tombstone_candidate.work_claims
   WHERE id=p_claim_id FOR UPDATE;
  IF c.claimed_epoch<>e THEN
    RAISE EXCEPTION USING ERRCODE='40001',MESSAGE='stale money-path claim epoch after lock';
  END IF;
  IF c.status='COMMITTED' THEN
    RAISE EXCEPTION USING ERRCODE='40001',
      MESSAGE='claim completed after activity fence; retry immutable readback';
  ELSIF c.status<>'CLAIMED' THEN
    RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='claim is not committable';
  END IF;
  SELECT * INTO STRICT i FROM late_evidence_tombstone_candidate.invoices WHERE id=c.invoice_id;
  IF i.chain_asset_id<>c.chain_asset_id OR i.settlement_generation<>c.claimed_generation
     OR i.invoice_version<>c.claimed_invoice_version OR p_address<>i.payment_address THEN
    RAISE EXCEPTION USING ERRCODE='40001',MESSAGE='claimed settlement root changed before commit';
  END IF;
  SELECT count(*),count(*) FILTER (
           WHERE result_invoice_id=c.invoice_id AND result_generation=c.claimed_generation)
    INTO result_rows,claimed_rows
    FROM late_evidence_tombstone_candidate.record_inbound_evidence_under_lock_v1(
      p_transaction_id,c.chain_asset_id,p_txid,p_event_index,p_address,p_amount,
      p_block,p_hash,p_timestamp,rg,e);
  IF result_rows<1 OR claimed_rows<>1 THEN
    RAISE EXCEPTION USING ERRCODE='40001',
      MESSAGE='claim result omitted its claimed invoice generation';
  END IF;
  UPDATE late_evidence_tombstone_candidate.work_claims
     SET status='COMMITTED',result_transaction_id=p_transaction_id,
         completed_at=pg_catalog.clock_timestamp()
   WHERE id=p_claim_id AND status='CLAIMED';
  GET DIAGNOSTICS n=ROW_COUNT;
  IF n<>1 THEN RAISE EXCEPTION USING ERRCODE='40001',MESSAGE='claim commit CAS lost'; END IF;
  UPDATE late_evidence_tombstone_candidate.work_cursors
     SET cursor_value=cursor_value+1,updated_at=pg_catalog.clock_timestamp()
   WHERE work_kind=c.work_kind AND chain_asset_id=c.chain_asset_id
     AND EXISTS(SELECT 1 FROM late_evidence_tombstone_candidate.work_claims x
                 WHERE x.id=p_claim_id AND x.status='COMMITTED'
                   AND x.result_transaction_id=p_transaction_id);
  GET DIAGNOSTICS n=ROW_COUNT;
  IF n<>1 THEN
    RAISE EXCEPTION USING ERRCODE='40001',MESSAGE='claim cursor CAS lost';
  END IF;
END
$$;

CREATE FUNCTION late_evidence_tombstone_candidate.fail_claim_v1(p_claim_id uuid)
RETURNS void
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE rg bigint;e bigint;c late_evidence_tombstone_candidate.work_claims%ROWTYPE;
BEGIN
  SELECT result_runtime_generation,result_money_epoch INTO rg,e
    FROM late_evidence_tombstone_candidate.begin_current_gate_v1();
  SELECT * INTO STRICT c FROM late_evidence_tombstone_candidate.work_claims WHERE id=p_claim_id;
  IF c.claimed_epoch<>e THEN
    RAISE EXCEPTION USING ERRCODE='40001',MESSAGE='stale money-path claim epoch';
  END IF;
  -- Current-epoch failure leaves cursor/safe-height unchanged and is retained
  -- for an independently authorized reaper; the worker cannot self-clean.
  RETURN;
END
$$;

CREATE FUNCTION late_evidence_tombstone_candidate.renew_claim_v1(p_claim_id uuid)
RETURNS void
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE rg bigint;e bigint;c late_evidence_tombstone_candidate.work_claims%ROWTYPE;
BEGIN
  SELECT result_runtime_generation,result_money_epoch INTO rg,e
    FROM late_evidence_tombstone_candidate.begin_current_gate_v1();
  SELECT * INTO STRICT c FROM late_evidence_tombstone_candidate.work_claims WHERE id=p_claim_id;
  IF c.claimed_epoch<>e THEN
    RAISE EXCEPTION USING ERRCODE='40001',MESSAGE='stale money-path claim epoch';
  END IF;
  PERFORM * FROM late_evidence_tombstone_candidate.lock_activity_assets_v1(
    ARRAY[c.chain_asset_id],e,rg);
  UPDATE late_evidence_tombstone_candidate.work_claims
     SET renewed_at=pg_catalog.clock_timestamp()
   WHERE id=p_claim_id AND status='CLAIMED';
END
$$;

CREATE FUNCTION late_evidence_tombstone_candidate.reap_stale_claims_v1(p_asset uuid)
RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE rg bigint;e bigint;n bigint;
BEGIN
  SELECT * INTO rg,e FROM late_evidence_tombstone_candidate.begin_ordinary_v1(ARRAY[p_asset]);
  WITH owned AS (
    SELECT id FROM late_evidence_tombstone_candidate.work_claims
     WHERE chain_asset_id=p_asset AND claimed_epoch<e AND status='CLAIMED'
     ORDER BY id FOR UPDATE SKIP LOCKED
  )
  UPDATE late_evidence_tombstone_candidate.work_claims c
     SET status='STALE',completed_at=pg_catalog.clock_timestamp()
    FROM owned WHERE c.id=owned.id AND c.status='CLAIMED' AND c.claimed_epoch<e;
  GET DIAGNOSTICS n=ROW_COUNT;RETURN n;
END
$$;

CREATE FUNCTION late_evidence_tombstone_candidate.materialize_paid_outbox_v1(p_outbox uuid)
RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE p late_evidence_tombstone_candidate.paid_outbox%ROWTYPE;
 i late_evidence_tombstone_candidate.invoices%ROWTYPE;rg bigint;e bigint;event_id uuid;
BEGIN
  SELECT result_runtime_generation,result_money_epoch INTO rg,e
    FROM late_evidence_tombstone_candidate.begin_current_gate_v1();
  SELECT invoice_id INTO STRICT p.invoice_id FROM late_evidence_tombstone_candidate.paid_outbox WHERE id=p_outbox;
  SELECT * INTO STRICT i FROM late_evidence_tombstone_candidate.invoices WHERE id=p.invoice_id;
  PERFORM * FROM late_evidence_tombstone_candidate.lock_activity_assets_v1(
    ARRAY[i.chain_asset_id],e,rg);
  PERFORM late_evidence_tombstone_candidate.lock_address_scope_v1(i.chain_asset_id,i.payment_address,rg);
  PERFORM late_evidence_tombstone_candidate.lock_exact_invoices_v1(
    ARRAY[i.id],ARRAY[i.settlement_generation],rg,i.chain_asset_id,i.payment_address);
  SELECT * INTO STRICT p FROM late_evidence_tombstone_candidate.paid_outbox WHERE id=p_outbox FOR UPDATE;
  SELECT * INTO STRICT i FROM late_evidence_tombstone_candidate.invoices WHERE id=p.invoice_id FOR UPDATE;
  IF p.status<>'PENDING' OR i.generation_closed
     OR EXISTS(SELECT 1 FROM late_evidence_tombstone_candidate.settlement_tombstones t
               WHERE t.invoice_id=i.id AND t.closed_generation=p.settlement_generation) THEN
    RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='paid outbox no longer materializable';
  END IF;
  INSERT INTO late_evidence_tombstone_candidate.webhook_events(id,paid_outbox_id)
    VALUES(pg_catalog.gen_random_uuid(),p.id) ON CONFLICT (paid_outbox_id) DO NOTHING;
  SELECT id INTO STRICT event_id FROM late_evidence_tombstone_candidate.webhook_events
   WHERE paid_outbox_id=p.id;
  RETURN event_id;
END
$$;

CREATE FUNCTION late_evidence_tombstone_candidate.append_commit_proof_v1(
  p_command uuid,p_commit_lsn pg_lsn,p_timeline bigint,p_ancestry bytea,
  p_standby_set bytea,p_quorum integer,p_min_apply pg_lsn,
  p_expected_deployment uuid,p_expected_primary_epoch bigint,p_expected_lease bytea)
RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  RAISE EXCEPTION USING ERRCODE='55000',
    MESSAGE='post-COMMIT durability proof is fail-disabled until DB-derived primary and standby attestations exist';
END
$$;

REVOKE ALL ON ALL TABLES IN SCHEMA late_evidence_tombstone_candidate FROM PUBLIC;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA late_evidence_tombstone_candidate FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA late_evidence_tombstone_candidate FROM PUBLIC;
REVOKE ALL ON SCHEMA late_evidence_tombstone_candidate FROM PUBLIC;

COMMIT;
