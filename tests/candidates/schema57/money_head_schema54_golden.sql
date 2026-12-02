\set ON_ERROR_STOP on

-- Build the reviewed authoritative Schema54 V3 funding fixture on the exact
-- M55 outbox-binding repair baseline, then retain it explicitly for the
-- Schema57 owner-only lock test. New writes must use the M35/M55 18-key shape.
\if :{?money_head_fixture_preloaded}
\else
  \set sql071_continue 1
  \ir ../../sql/071_m55_authoritative_full_funding_fixture.sql
  COMMIT;
\endif

-- Disposable stand-ins for the three provisioned runtime identities. They are
-- deliberately NOLOGIN here; the golden verifies only negative helper ACLs.
CREATE ROLE w2cpay_fa_admission_login NOLOGIN;
CREATE ROLE w2cpay_fa_fence_consumption_login NOLOGIN;
CREATE ROLE w2cpay_fa_exact_paid_workflow_login NOLOGIN;

BEGIN;
\ir ../../../internal/finalityauthoritysql/schema56_authority_identity_foundation_v1.sql
\ir ../../../internal/finalityauthoritysql/schema56_intent_core_types_v1.sql
\ir ../../../internal/finalityauthoritysql/schema56_intent_authority_relations_v1.sql
\ir ../../../internal/finalityauthoritysql/schema56_intent_owner_entries_v1.sql
\ir ../../../internal/finalityauthoritysql/schema56_dispatch_authority_relations_v1.sql
\ir ../../../internal/finalityauthoritysql/schema56_dispatch_owner_entries_v1.sql
\ir ../../../internal/finalityauthoritysql/schema56_fence_authority_relations_v1.sql
\ir ../../../internal/finalityauthoritysql/schema56_admission_authority_relations_v1.sql
\ir ../../../internal/finalityauthoritysql/schema56_admission_owner_entries_v1.sql
\ir ../../../internal/finalityauthoritysql/schema56_fence_owner_entries_v1.sql
\ir ../../../internal/finalityauthoritysql/schema56_exact_ledger_v2.sql
\ir ../../../internal/finalityauthoritysql/schema56_admission_runtime_v2.sql
\ir ../../../internal/finalityauthoritysql/schema56_fence_consumption_runtime_v2.sql
\ir ../../../internal/finalityauthoritysql/schema56_workflow_authority_relations_v1.sql
\ir ../../../internal/finalityauthoritysql/schema56_workflow_owner_entries_v1.sql
RESET ROLE;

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
-- PostgreSQL requires a narrow UPDATE privilege to take a FOR UPDATE row
-- lock. These are the two columns the final writer is expected to own.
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
)
TO w2cpay_fa_workflow_owner;
GRANT EXECUTE ON FUNCTION chain.payment_fact_has_conflict_v1(
  uuid, uuid, uuid
)
TO w2cpay_fa_workflow_owner;

\ir ../../../internal/finalityauthoritysql/schema57_v28_exact_paid_codec_v1.sql
\ir ../../../internal/finalityauthoritysql/schema57_v28_exact_paid_authority_locator_v1.sql
\ir ../../../internal/finalityauthoritysql/schema57_v28_exact_paid_money_head_v1.sql
\ir ../../../internal/finalityauthoritysql/schema57_v28_exact_paid_provider_topology_v1.sql
\ir ../../../internal/finalityauthoritysql/schema57_v28_exact_paid_provenance_v1.sql
\ir ../../../internal/finalityauthoritysql/schema57_v28_exact_paid_observation_activation_v1.sql
\ir ../../../internal/finalityauthoritysql/schema57_v28_exact_paid_commerce_v1.sql
\ir ../../../internal/finalityauthoritysql/schema57_v28_exact_paid_intent_reservation_v1.sql
\ir ../../../internal/finalityauthoritysql/schema57_v28_exact_paid_effect_sets_v1.sql
\ir ../../../internal/finalityauthoritysql/schema57_v28_exact_paid_v3_legacy_projection_v1.sql
\ir ../../../internal/finalityauthoritysql/schema57_v28_exact_paid_post_lock_decision_v1.sql
\ir ../../../internal/finalityauthoritysql/schema57_v28_exact_paid_owner_identity_v1.sql
\ir ../../../internal/finalityauthoritysql/schema57_v28_exact_paid_allocation_projection_v1.sql
\ir ../../../internal/finalityauthoritysql/schema57_v28_exact_paid_transaction_ack_v1.sql
\ir ../../../internal/finalityauthoritysql/schema57_v28_exact_paid_invoice_projection_v1.sql
\ir ../../../internal/finalityauthoritysql/schema57_v28_exact_paid_history_projection_v1.sql
\ir ../../../internal/finalityauthoritysql/schema57_v28_exact_paid_outbox_projection_v1.sql
\ir ../../../internal/finalityauthoritysql/schema57_v28_exact_paid_hold_projection_v1.sql
\ir ../../../internal/finalityauthoritysql/schema57_v28_exact_paid_allocation_assertion_v1.sql
\ir ../../../internal/finalityauthoritysql/schema57_v28_exact_paid_money_apply_v1.sql
\ir ../../../internal/finalityauthoritysql/schema57_v28_exact_paid_receipt_v1.sql
\ir ../../../internal/finalityauthoritysql/schema57_v28_exact_paid_facade_v1.sql
RESET ROLE;
COMMIT;

BEGIN TRANSACTION ISOLATION LEVEL SERIALIZABLE;
SET LOCAL ROLE w2cpay_fa_workflow_owner;

SELECT
  'V3_POST_LOCK_DECISION' AS marker,
  authority.decision,
  (authority.owner_time IS NOT NULL),
  authority.chain_asset_id,
  authority.blockchain_transaction_id,
  authority.finality_decision_id,
  (authority.discovery_batch_id IS NOT NULL),
  COALESCE(
    pg_catalog.octet_length(authority.match_evidence_sha256) = 32,
    false
  ),
  (authority.expected_amount_atomic > 0),
  authority.invoice_version,
  authority.workflow_receipt_count,
  authority.consumer_ack_count,
  authority.quorum_evidence_count,
  authority.contradictory_attestation_count,
  authority.manifest_revocation_count,
  authority.activation_revocation_count,
  authority.competing_activation_count,
  authority.same_pair_revocation_count
FROM payments.invoices AS invoice_state
CROSS JOIN LATERAL
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    ._decide_v28_exact_paid_post_lock_v1(
      invoice_state.id,
      invoice_state.invoice_version,
      pg_catalog.repeat('a', 64)
    ) AS authority
WHERE invoice_state.invoice_no = 'inv_01K07100000000000000000000';

RESET ROLE;
DO $assert_no_business_mutation$
BEGIN
  IF EXISTS (SELECT 1 FROM payments.payment_allocations)
    OR EXISTS (
      SELECT 1
      FROM payments.invoices
      WHERE invoice_no = 'inv_01K07100000000000000000000'
        AND status <> 'PENDING'
    )
    OR EXISTS (
      SELECT 1
      FROM chain.blockchain_transactions
      WHERE txid = pg_catalog.repeat('6', 64)
        AND match_status <> 'UNMATCHED'
    )
  THEN
    RAISE EXCEPTION 'Schema57 money-head test mutated Schema54 money state';
  END IF;
END
$assert_no_business_mutation$;

ROLLBACK;

BEGIN TRANSACTION ISOLATION LEVEL SERIALIZABLE;
SET LOCAL ROLE w2cpay_fa_workflow_owner;
SELECT
  'V3_LEGACY_PROJECTION' AS marker,
  projection.projection_status,
  projection.projection_inserted,
  (projection.discovery_batch_id = transaction_state.id)
FROM payments.invoices AS invoice_state
CROSS JOIN LATERAL
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    ._ensure_v28_exact_paid_v3_legacy_projection_v1(
      invoice_state.id,
      invoice_state.invoice_version
    ) AS projection
JOIN chain.blockchain_transactions AS transaction_state
  ON transaction_state.txid = pg_catalog.repeat('6', 64)
 AND transaction_state.event_index = 0
WHERE invoice_state.invoice_no = 'inv_01K07100000000000000000000';

SELECT
  'V3_LEGACY_PROJECTION_REPLAY' AS marker,
  projection.projection_status,
  projection.projection_inserted,
  (projection.discovery_batch_id = transaction_state.id)
FROM payments.invoices AS invoice_state
CROSS JOIN LATERAL
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    ._ensure_v28_exact_paid_v3_legacy_projection_v1(
      invoice_state.id,
      invoice_state.invoice_version
    ) AS projection
JOIN chain.blockchain_transactions AS transaction_state
  ON transaction_state.txid = pg_catalog.repeat('6', 64)
 AND transaction_state.event_index = 0
WHERE invoice_state.invoice_no = 'inv_01K07100000000000000000000';
RESET ROLE;
COMMIT;

BEGIN TRANSACTION ISOLATION LEVEL SERIALIZABLE;
SET LOCAL ROLE w2cpay_fa_workflow_owner;
SELECT
  'V3_POST_PROJECTION_DECISION' AS marker,
  authority.decision,
  (authority.owner_time IS NOT NULL),
  (authority.discovery_batch_id IS NOT NULL),
  COALESCE(
    pg_catalog.octet_length(authority.match_evidence_sha256) = 32,
    false
  ),
  authority.quorum_evidence_count,
  authority.contradictory_attestation_count,
  authority.manifest_revocation_count,
  authority.activation_revocation_count,
  authority.competing_activation_count,
  authority.same_pair_revocation_count
FROM payments.invoices AS invoice_state
CROSS JOIN LATERAL
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    ._decide_v28_exact_paid_post_lock_v1(
      invoice_state.id,
      invoice_state.invoice_version,
      pg_catalog.repeat('a', 64)
    ) AS authority
WHERE invoice_state.invoice_no = 'inv_01K07100000000000000000000';
RESET ROLE;
ROLLBACK;

BEGIN TRANSACTION ISOLATION LEVEL SERIALIZABLE;
SET LOCAL ROLE w2cpay_table_owner;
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
SET LOCAL ROLE w2cpay_fa_workflow_owner;
SELECT
  'MONEY_APPLY' AS marker,
  (applied.owner_time IS NOT NULL),
  (applied.invoice_id = invoice_state.id),
  (applied.previous_invoice_version = invoice_state.invoice_version),
  (pg_catalog.octet_length(applied.invoice_before_sha256) = 32),
  (pg_catalog.octet_length(applied.invoice_paid_sha256) = 32),
  (pg_catalog.octet_length(applied.allocation_sha256) = 32),
  (pg_catalog.octet_length(applied.detected_history_sha256) = 32),
  (pg_catalog.octet_length(applied.confirming_history_sha256) = 32),
  (pg_catalog.octet_length(applied.paid_history_sha256) = 32),
  (pg_catalog.octet_length(applied.detected_outbox_sha256) = 32),
  (pg_catalog.octet_length(applied.confirming_outbox_sha256) = 32),
  (pg_catalog.octet_length(applied.paid_outbox_sha256) = 32),
  (pg_catalog.octet_length(applied.paid_payload_sha256) = 32),
  (pg_catalog.octet_length(applied.fulfillment_hold_sha256) = 32),
  (applied.fulfillment_ack_id ~ '^fack_[0-9a-f]{64}$')
FROM payments.invoices AS invoice_state
CROSS JOIN LATERAL
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    ._apply_v28_exact_paid_money_v1(
      invoice_state.id,
      invoice_state.invoice_version,
      pg_catalog.repeat('a', 64)
    ) AS applied
WHERE invoice_state.invoice_no = 'inv_01K07100000000000000000000';
RESET ROLE;

SET CONSTRAINTS ALL IMMEDIATE;

SELECT
  'MONEY_APPLY_STATE' AS marker,
  invoice_state.status,
  invoice_state.funding_outcome,
  invoice_state.invoice_version,
  transaction_state.match_status,
  (SELECT pg_catalog.count(*) FROM payments.payment_allocations
    WHERE invoice_id = invoice_state.id),
  (SELECT pg_catalog.count(*) FROM payments.invoice_status_history
    WHERE invoice_id = invoice_state.id
      AND invoice_version BETWEEN 2 AND 4),
  (SELECT pg_catalog.count(*) FROM infra.outbox_events
    WHERE aggregate_type = 'INVOICE'
      AND aggregate_id = invoice_state.id
      AND aggregate_version BETWEEN 2 AND 4),
  (SELECT pg_catalog.count(*) FROM fulfillment.holds
    WHERE invoice_id = invoice_state.id AND state = 'HOLD_PENDING')
FROM payments.invoices AS invoice_state
JOIN chain.blockchain_transactions AS transaction_state
  ON transaction_state.txid = pg_catalog.repeat('6', 64)
 AND transaction_state.event_index = 0
WHERE invoice_state.invoice_no = 'inv_01K07100000000000000000000';

ROLLBACK;

\ir facade_schema54_e2e.sql

BEGIN;
SET LOCAL ROLE w2cpay_fa_workflow_owner;
SELECT
  'OWNER_IDENTITY_BUNDLE' AS marker,
  pg_catalog.count(DISTINCT generated_id),
  pg_catalog.bool_and(
    pg_catalog.get_byte(pg_catalog.uuid_send(generated_id), 6) >> 4 = 4
  ),
  identities.detected_event_id ~ '^evt_[0-9a-f]{32}$',
  identities.confirming_event_id ~ '^evt_[0-9a-f]{32}$',
  identities.paid_event_id ~ '^evt_[0-9a-f]{32}$',
  identities.fulfillment_ack_id ~ '^fack_[0-9a-f]{64}$'
FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2
  ._generate_v28_exact_paid_owner_identities_v1(
    'ELIGIBLE',
    '2026-08-26 00:00:00+00'::timestamp with time zone,
    ARRAY[
      '71000000-0000-7000-8000-000000000001'::uuid,
      '71000000-0000-7000-8000-000000000002'::uuid,
      '71000000-0000-7000-8000-000000000003'::uuid,
      '71000000-0000-7000-8000-000000000004'::uuid,
      '71000000-0000-7000-8000-000000000005'::uuid,
      '71000000-0000-7000-8000-000000000006'::uuid,
      '71000000-0000-7000-8000-000000000007'::uuid,
      '71000000-0000-7000-8000-000000000008'::uuid
    ]
  ) AS identities
CROSS JOIN LATERAL pg_catalog.unnest(ARRAY[
  identities.allocation_id,
  identities.detected_history_id,
  identities.confirming_history_id,
  identities.paid_history_id,
  identities.detected_outbox_id,
  identities.confirming_outbox_id,
  identities.paid_outbox_id,
  identities.hold_id
]) AS generated(generated_id)
GROUP BY identities.detected_event_id,
  identities.confirming_event_id,
  identities.paid_event_id,
  identities.fulfillment_ack_id;
RESET ROLE;
ROLLBACK;

SELECT
  'MONEY_HEAD_CATALOG' AS marker,
  count(*) FILTER (WHERE p.prosecdef),
  count(*) FILTER (WHERE NOT EXISTS (
    SELECT 1
    FROM pg_catalog.aclexplode(
      COALESCE(p.proacl, pg_catalog.acldefault('f', p.proowner))
    ) AS acl
    WHERE acl.grantee = 0
      AND acl.privilege_type = 'EXECUTE'
  ))
FROM pg_catalog.pg_proc AS p
JOIN pg_catalog.pg_namespace AS n ON n.oid = p.pronamespace
WHERE n.nspname = 'w2cpay_finality_anchor_witness_workflow_authority_pg_v2'
  AND p.proname IN (
    '_pre_read_v28_exact_paid_money_locator_v1',
    '_lock_v28_exact_paid_money_head_v1'
  );

SELECT
  'PROVIDER_TOPOLOGY_CATALOG' AS marker,
  count(*) FILTER (WHERE p.prosecdef),
  count(*) FILTER (WHERE NOT EXISTS (
    SELECT 1
    FROM pg_catalog.aclexplode(
      COALESCE(p.proacl, pg_catalog.acldefault('f', p.proowner))
    ) AS acl
    WHERE acl.grantee = 0
      AND acl.privilege_type = 'EXECUTE'
  ))
FROM pg_catalog.pg_proc AS p
JOIN pg_catalog.pg_namespace AS n ON n.oid = p.pronamespace
WHERE n.nspname = 'w2cpay_finality_anchor_witness_workflow_authority_pg_v2'
  AND p.proname = '_lock_v28_exact_paid_provider_topology_v1';

SELECT
  'V3_PROVENANCE_CATALOG' AS marker,
  count(*) FILTER (WHERE p.prosecdef),
  count(*) FILTER (WHERE NOT EXISTS (
    SELECT 1
    FROM pg_catalog.aclexplode(
      COALESCE(p.proacl, pg_catalog.acldefault('f', p.proowner))
    ) AS acl
    WHERE acl.grantee = 0
      AND acl.privilege_type = 'EXECUTE'
  ))
FROM pg_catalog.pg_proc AS p
JOIN pg_catalog.pg_namespace AS n ON n.oid = p.pronamespace
WHERE n.nspname = 'w2cpay_finality_anchor_witness_workflow_authority_pg_v2'
  AND p.proname = '_lock_v28_exact_paid_provenance_v1';

SELECT
  'V3_OBSERVATION_ACTIVATION_CATALOG' AS marker,
  count(*) FILTER (WHERE p.prosecdef),
  count(*) FILTER (WHERE NOT EXISTS (
    SELECT 1
    FROM pg_catalog.aclexplode(
      COALESCE(p.proacl, pg_catalog.acldefault('f', p.proowner))
    ) AS acl
    WHERE acl.grantee = 0
      AND acl.privilege_type = 'EXECUTE'
  ))
FROM pg_catalog.pg_proc AS p
JOIN pg_catalog.pg_namespace AS n ON n.oid = p.pronamespace
WHERE n.nspname = 'w2cpay_finality_anchor_witness_workflow_authority_pg_v2'
  AND p.proname = '_lock_v28_exact_paid_observation_activation_v1';

SELECT
  'COMMERCE_CATALOG' AS marker,
  count(*) FILTER (WHERE p.prosecdef),
  count(*) FILTER (WHERE NOT EXISTS (
    SELECT 1
    FROM pg_catalog.aclexplode(
      COALESCE(p.proacl, pg_catalog.acldefault('f', p.proowner))
    ) AS acl
    WHERE acl.grantee = 0
      AND acl.privilege_type = 'EXECUTE'
  ))
FROM pg_catalog.pg_proc AS p
JOIN pg_catalog.pg_namespace AS n ON n.oid = p.pronamespace
WHERE n.nspname = 'w2cpay_finality_anchor_witness_workflow_authority_pg_v2'
  AND p.proname = '_lock_v28_exact_paid_commerce_v1';

SELECT
  'INTENT_RESERVATION_CATALOG' AS marker,
  count(*) FILTER (WHERE p.prosecdef),
  count(*) FILTER (WHERE NOT EXISTS (
    SELECT 1
    FROM pg_catalog.aclexplode(
      COALESCE(p.proacl, pg_catalog.acldefault('f', p.proowner))
    ) AS acl
    WHERE acl.grantee = 0
      AND acl.privilege_type = 'EXECUTE'
  ))
FROM pg_catalog.pg_proc AS p
JOIN pg_catalog.pg_namespace AS n ON n.oid = p.pronamespace
WHERE n.nspname = 'w2cpay_finality_anchor_witness_workflow_authority_pg_v2'
  AND p.proname = '_lock_v28_exact_paid_intent_reservation_v1';

SELECT
  'EFFECT_SETS_CATALOG' AS marker,
  count(*) FILTER (WHERE p.prosecdef),
  count(*) FILTER (WHERE NOT EXISTS (
    SELECT 1
    FROM pg_catalog.aclexplode(
      COALESCE(p.proacl, pg_catalog.acldefault('f', p.proowner))
    ) AS acl
    WHERE acl.grantee = 0
      AND acl.privilege_type = 'EXECUTE'
  ))
FROM pg_catalog.pg_proc AS p
JOIN pg_catalog.pg_namespace AS n ON n.oid = p.pronamespace
WHERE n.nspname = 'w2cpay_finality_anchor_witness_workflow_authority_pg_v2'
  AND p.proname = '_lock_v28_exact_paid_effect_sets_v1';

SELECT
  'POST_LOCK_DECISION_CATALOG' AS marker,
  count(*) FILTER (WHERE p.prosecdef),
  count(*) FILTER (WHERE NOT EXISTS (
    SELECT 1
    FROM pg_catalog.aclexplode(
      COALESCE(p.proacl, pg_catalog.acldefault('f', p.proowner))
    ) AS acl
    WHERE acl.grantee = 0
      AND acl.privilege_type = 'EXECUTE'
  ))
FROM pg_catalog.pg_proc AS p
JOIN pg_catalog.pg_namespace AS n ON n.oid = p.pronamespace
WHERE n.nspname = 'w2cpay_finality_anchor_witness_workflow_authority_pg_v2'
  AND p.proname = '_decide_v28_exact_paid_post_lock_v1';

SELECT
  'MONEY_HEAD_RUNTIME_EXECUTE' AS marker,
  count(*)
FROM pg_catalog.pg_proc AS p
JOIN pg_catalog.pg_namespace AS n ON n.oid = p.pronamespace
JOIN pg_catalog.pg_roles AS r ON r.rolname IN (
  'w2cpay_fa_admission_login',
  'w2cpay_fa_fence_consumption_login',
  'w2cpay_fa_exact_paid_workflow_login'
)
WHERE n.nspname = 'w2cpay_finality_anchor_witness_workflow_authority_pg_v2'
  AND p.proname IN (
    '_pre_read_v28_exact_paid_money_locator_v1',
    '_lock_v28_exact_paid_money_head_v1',
    '_lock_v28_exact_paid_provider_topology_v1',
    '_lock_v28_exact_paid_provenance_v1',
    '_lock_v28_exact_paid_observation_activation_v1',
    '_lock_v28_exact_paid_commerce_v1',
    '_lock_v28_exact_paid_intent_reservation_v1',
    '_lock_v28_exact_paid_effect_sets_v1',
    '_ensure_v28_exact_paid_v3_legacy_projection_v1',
    '_decide_v28_exact_paid_post_lock_v1',
    '_apply_v28_exact_paid_money_v1'
  )
  AND pg_catalog.has_function_privilege(r.oid, p.oid, 'EXECUTE');
