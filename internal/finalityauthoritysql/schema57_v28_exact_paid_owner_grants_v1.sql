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
