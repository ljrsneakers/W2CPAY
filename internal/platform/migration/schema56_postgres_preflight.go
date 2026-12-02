package migration

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	schema56PreflightCurrent uint = 55
	schema56PreflightTarget  uint = 56

	schema56PreflightManifestVersion = "w2cpay-schema56-stopped-safe-v1"
	schema56PreflightOpenTimeout     = 5 * time.Second
)

var (
	// ErrSchema56PostgresPreflightNotApproved is an intentional compile-time
	// fence.  The concrete inventory and SQL builders in this file are not an
	// authorization to execute Schema56.  Prepare and VerifyCommittedStop must
	// fail before touching PostgreSQL until all four reviewed manifests below
	// are compiled atomically with the target descriptor and migration.
	ErrSchema56PostgresPreflightNotApproved = errors.New(
		"schema56 PostgreSQL stopped-safe manifests are not compiled",
	)
	ErrSchema56PostgresPreflightInput = errors.New(
		"invalid schema56 PostgreSQL stopped-safe preflight input",
	)
	ErrSchema56PostgresPreflightInventory = errors.New(
		"invalid schema56 PostgreSQL stopped-safe inventory",
	)
)

type schema56WriterCapability struct {
	Role string
}

// schema56WriterCapabilitiesInventory is the exact capability-role boundary from
// m56-target-forward-preflight-protocol-20260803.md section 4.  These are
// capabilities, not LOGIN identities; runtime LOGINs are resolved from live
// catalogs and binding tables by schema56ResolveWriterRosterSQL.
func schema56WriterCapabilitiesInventory() []schema56WriterCapability {
	return []schema56WriterCapability{
		{Role: "w2cpay_api"},
		{Role: "w2cpay_worker"},
		{Role: "w2cpay_watcher"},
		{Role: "w2cpay_finality_attestor"},
		{Role: "w2cpay_discovery_collector"},
		{Role: "w2cpay_discovery_aggregator"},
		{Role: "w2cpay_discovery_promoter"},
		{Role: "w2cpay_discovery_recovery_requester"},
		{Role: "w2cpay_discovery_recovery_security"},
		{Role: "w2cpay_discovery_recovery_operations"},
		{Role: "w2cpay_discovery_recovery_executor"},
		{Role: "w2cpay_activation_requester"},
		{Role: "w2cpay_activation_security_reviewer"},
		{Role: "w2cpay_activation_operations_approver"},
		{Role: "w2cpay_activation_revoker"},
		{Role: "w2cpay_activation_impact_assessor"},
		{Role: "w2cpay_activation_impact_approver"},
		{Role: "w2cpay_matcher"},
		{Role: "w2cpay_reconciler"},
	}
}

func schema56FixedWriterLoginInventory() []string {
	return []string{
		"w2cpay_api_login",
		"w2cpay_worker_login",
		"w2cpay_watcher_login",
		"w2cpay_matcher_login",
		"w2cpay_reconciler_login",
	}
}

type schema56WriterFunction struct {
	Identity string
	// SealOnly means the function is a retired/stub surface that must remain
	// unexecutable.  It is inventoried and revoked defensively, but is not a
	// current writer capability.
	SealOnly bool
}

// schema56MinimumWriterFunctionABI is a reviewed lower bound, not the live
// writer authority. PostgreSQL resolves every Identity as regprocedure, while
// schema56FunctionACLGranteeDiscoverySQL and relation/column ACL discovery must
// find every additional direct/effective writer and force refusal or revocation.
// Keeping argument types here prevents an overload from being substituted.
func schema56MinimumWriterFunctionABI() []schema56WriterFunction {
	return []schema56WriterFunction{
		{Identity: "payments.cancel_unfunded_invoice(uuid,bigint,uuid,text)"},
		{Identity: "fulfillment.acknowledge_v1(uuid,uuid,uuid,bigint,bigint,bigint,bytea,bytea,varchar,varchar,varchar,bigint,varchar,varchar,inet)"},
		{Identity: "payments.expire_unfunded_invoice(uuid,bigint,text)"},
		{Identity: "fulfillment.process_hold_timeouts_v1(integer)"},
		{Identity: "webhook.materialize_outbox_events_v1(integer)"},
		{Identity: "webhook.claim_deliveries_v1(uuid,integer,integer)"},
		{Identity: "webhook.renew_delivery_lease_v1(uuid,uuid,bigint,integer)"},
		{Identity: "webhook.complete_delivery_v1(uuid,varchar,uuid,integer,uuid,bigint,integer,bytea,text,inet,inet)"},
		{Identity: "webhook.fail_delivery_v1(uuid,varchar,uuid,integer,uuid,bigint,boolean,varchar,integer,bytea,text,inet,inet)"},
		{Identity: "chain.list_tron_discovery_targets_v2(uuid,uuid,bigint)"},
		{Identity: "chain.claim_tron_discovery_window_v2(varchar,uuid,integer,integer)"},
		{Identity: "chain.commit_tron_discovery_window_v2(uuid,uuid,bigint,uuid,uuid,integer,uuid,integer,uuid,integer,uuid,integer,uuid,integer,uuid,integer,varchar,bigint,bigint,bigint,varchar,bigint,varchar,jsonb,jsonb,bigint,varchar,bigint,varchar,jsonb,jsonb)"},
		{Identity: "chain.fail_tron_discovery_window_v2(uuid,uuid,bigint,varchar,varchar,integer)"},
		{Identity: "chain.claim_chain_finality_probes_v1(uuid,integer,integer)"},
		{Identity: "chain.ingest_chain_finality_attestation_v1(uuid,integer,uuid,bigint,varchar,varchar,varchar,bigint,varchar,bigint,varchar,bigint,varchar,timestamptz,varchar,integer,boolean,bytea,varchar,bytea,bytea,bytea,numeric,bytea,bytea,timestamptz)"},
		{Identity: "chain.complete_chain_finality_probe_v1(uuid,integer,uuid,bigint,varchar,varchar,integer)"},
		{Identity: "chain.assert_tron_discovery_collector_runtime_v3(varchar)"},
		{Identity: "chain.list_tron_discovery_targets_v3(uuid,uuid,bigint)"},
		{Identity: "chain.claim_tron_discovery_window_v3(varchar,uuid,integer,integer)"},
		{Identity: "chain.submit_tron_discovery_observation_v3(uuid,uuid,bigint,jsonb,jsonb,timestamptz)"},
		{Identity: "chain.fail_tron_discovery_window_v3(uuid,uuid,bigint,varchar,bytea)"},
		{Identity: "chain.claim_tron_discovery_aggregation_v3(uuid,integer)"},
		{Identity: "chain.commit_tron_discovery_aggregation_v3(uuid,uuid,bigint)"},
		{Identity: "chain.claim_tron_discovery_promotion_v1(uuid,integer)"},
		{Identity: "chain.commit_tron_discovery_promotion_v1(uuid,uuid,bigint)"},
		{Identity: "chain.request_blocked_promotion_recovery_v2(uuid,uuid,uuid,uuid,text,bytea,bytea,integer)"},
		{Identity: "chain.decide_blocked_promotion_recovery_v2(uuid,varchar,text,bytea,bytea)"},
		{Identity: "chain.execute_blocked_promotion_recovery_v2(uuid,bytea,bytea)"},
		{Identity: "chain.request_production_activation_v1(uuid,uuid,uuid,uuid,bytea,bytea,bigint,bigint,bytea,bytea,varchar,varchar,inet,inet,bytea,bytea,bytea,bytea,bytea,integer)"},
		{Identity: "chain.decide_production_activation_v1(uuid,varchar,text,bytea)"},
		{Identity: "chain.revoke_production_activation_v1(uuid,text,bytea,bytea)"},
		{Identity: "chain.create_revoked_activation_impact_assessment_v1(uuid,bigint,bigint,text,bytea,bytea)"},
		{Identity: "chain.approve_revoked_activation_impact_v1(uuid,text,text,bytea,bytea)"},
		{Identity: "chain.process_pending_finality_for_matcher_v1(integer)"},
		{Identity: "payments.process_finalized_tron_exact_matches_v1(integer)"},
		{Identity: "payments.process_paid_reconciliation_v1(integer)"},
		{Identity: "pricing.prepare_payment_intent_quote_candidate_v1(uuid,uuid,bigint,bigint,varchar,numeric,varchar,varchar)"},
		{Identity: "payments.claim_payment_intent_v1(uuid,uuid,uuid,bigint,bigint,bigint,varchar,bytea,character,uuid,integer)"},
		{Identity: "payments.mark_payment_intent_retryable_v1(uuid,bytea,character,uuid,bigint,varchar)"},
		{Identity: "payments.create_payment_intent_v1(uuid,uuid,uuid,bigint,bigint,bigint,varchar,bytea,character,uuid,bigint,uuid,varchar,uuid,varchar,uuid,varchar,varchar,numeric,varchar,varchar,varchar,varchar,text,integer,jsonb,inet,uuid,integer,numeric,varchar,jsonb,timestamptz,timestamptz,timestamptz,integer,integer,integer,varchar,numeric,bytea,bytea,bytea,integer)"},
		{Identity: "pricing.purge_expired_payment_intent_quote_candidates_v1(integer)"},
		{Identity: "webhook.create_endpoint_v2(uuid,varchar,uuid,uuid,text,varchar,text,boolean,text,uuid,bytea,bytea,integer,uuid,uuid,varchar,bytea,bytea,bytea,bytea,inet,varchar)"},
		{Identity: "webhook.activate_endpoint_v2(varchar,uuid,uuid,bigint,uuid,bytea,bytea,bigint,timestamptz,timestamptz,uuid,uuid,text,varchar,bytea,bytea,bytea,bytea,inet,varchar)"},
		{Identity: "webhook.rotate_endpoint_secret_v2(varchar,uuid,uuid,bigint,integer,uuid,integer,bytea,bytea,integer,uuid,uuid,text,varchar,bytea,bytea,bytea,bytea,inet,varchar)"},
		{Identity: "webhook.disable_endpoint_v2(varchar,uuid,uuid,bigint,uuid,uuid,text,varchar,bytea,bytea,bytea,bytea,inet,varchar)"},
		{Identity: "webhook.admin_request_endpoint_verification_v2(uuid,varchar,uuid,uuid,bigint,bytea,bytea,bytea,bytea,integer,integer,uuid,uuid,text,varchar,bytea,bytea,bytea,bytea,inet,varchar)"},
		{Identity: "webhook.claim_endpoint_verification_v2(uuid,integer)"},
		{Identity: "webhook.complete_endpoint_verification_v2(uuid,uuid,bigint,uuid,bigint,bytea,bytea,bytea,inet,inet)"},
		{Identity: "webhook.fail_endpoint_verification_v2(uuid,uuid,bigint,uuid,bigint,varchar)"},
		{Identity: "payments.resolve_manual_review_no_valid_payment(uuid,bigint,uuid,uuid,varchar,text)", SealOnly: true},
		{Identity: "chain.request_blocked_promotion_recovery_v1(uuid,varchar,text,varchar,bytea,bytea,integer)", SealOnly: true},
		{Identity: "chain.decide_blocked_promotion_recovery_v1(uuid,varchar,text,bytea)", SealOnly: true},
		{Identity: "payments.process_finalized_tron_cumulative_matches_v2(integer)", SealOnly: true},
	}
}

// The order is the global money-path lock order.  Each relation is locked by
// a separate statement in this order so a future review can compare the exact
// sequence and concurrency tests can place overlap barriers between classes.
func schema56ProtectedRelationInventory() []string {
	return []string{
		"chain.chain_assets",
		"chain.chain_provider_groups",
		"chain.chain_providers",
		"chain.chain_provider_endpoints",
		"chain.chain_provider_manifests",
		"chain.chain_provider_manifest_revocations",
		"chain.chain_finality_policies",
		"chain.chain_finality_attestor_principals",
		"chain.chain_finality_probe_states",
		"chain.chain_finality_attestations",
		"chain.chain_finality_decisions",
		"chain.chain_finality_decision_evidence",
		"chain.chain_finality_decision_policy_snapshots",
		"chain.chain_scan_cursors",
		"chain.chain_discovery_batches",
		"chain.chain_discovery_cohorts",
		"chain.chain_dual_discovery_batches",
		"chain.chain_dual_discovery_block_observations",
		"chain.chain_dual_discovery_event_observations",
		"chain.chain_dual_discovery_event_decisions",
		"chain.chain_dual_discovery_conflict_witnesses",
		"chain.chain_discovery_collector_bindings_v3",
		"chain.chain_discovery_windows_v3",
		"chain.chain_discovery_observations_v3",
		"chain.chain_discovery_aggregator_bindings_v3",
		"chain.chain_discovery_aggregations_v3",
		"chain.chain_discovery_promoter_bindings_v1",
		"chain.chain_discovery_promotions_v1",
		"chain.chain_discovery_transaction_provenance_v1",
		"chain.chain_discovery_recovery_principals_v1",
		"chain.chain_discovery_recovery_requests_v1",
		"chain.chain_discovery_recovery_approvals_v1",
		"chain.chain_discovery_recovery_audit_v1",
		"chain.chain_discovery_recovery_principals_v2",
		"chain.chain_discovery_recovery_requests_v2",
		"chain.chain_discovery_recovery_decisions_v2",
		"chain.chain_discovery_recovery_executions_v2",
		"chain.chain_discovery_recovery_audit_v2",
		"chain.chain_activation_principals_v1",
		"chain.chain_activation_requests_v1",
		"chain.chain_activation_approvals_v1",
		"chain.chain_production_activation_attestations_v1",
		"chain.chain_activation_revoker_bindings_v1",
		"chain.chain_production_activation_revocations_v1",
		"chain.chain_activation_provenance_candidates_v1",
		"chain.chain_activation_impact_principals_v1",
		"chain.chain_activation_impact_assessments_v1",
		"chain.chain_activation_impacted_transactions_v1",
		"chain.chain_activation_impacted_invoices_v1",
		"chain.blockchain_transactions",
		"payments.invoice_amount_reservations",
		"payments.amount_allocation_buckets",
		"wallet.wallets",
		"wallet.store_wallets",
		"wallet.wallet_verification_challenges",
		"wallet.wallet_daily_counters",
		"payments.payment_intents",
		"payments.invoices",
		"payments.payment_allocations",
		"payments.payment_reconciliation_findings",
		"payments.paid_reconciliation_scan_state",
		"payments.manual_review_cases",
		"webhook.delivery_attempts",
		"webhook.deliveries",
		"webhook.events",
		"infra.system_settings",
		"infra.outbox_events",
		"fulfillment.holds",
		"payments.invoice_status_history",
		"audit.audit_logs",
	}
}

type schema56CompiledManifest struct {
	Version                               string
	BaseCatalogContractSHA256             [sha256.Size]byte
	BaseBusinessAuditContractSHA256       [sha256.Size]byte
	TargetCatalogContractSHA256           [sha256.Size]byte
	TargetBusinessTransformContractSHA256 [sha256.Size]byte
}

// Deliberately empty. These hashes identify reviewed query/canonical-encoding
// and transformation contracts; they are not fixed hashes of production rows.
// A runtime Prepare must place its observed, database-specific business digest
// in forwardStopReceipt.BusinessSHA256, and before-clean must derive the target
// expectation from that pre-state plus the reviewed transform contract.
// Populating this value is approval-bearing and must happen atomically with the
// target descriptor, 000056 migration, real concurrency evidence, and review.
// This file is intentionally not referenced by compiledCandidateTargetDescriptors.
func schema56CompiledApprovedManifest() schema56CompiledManifest {
	return schema56CompiledManifest{}
}

type schema56PostgresPreflight struct {
	database *sql.DB
	owned    bool

	closeOnce sync.Once
	closeErr  error
}

var _ targetForwardPreflight = (*schema56PostgresPreflight)(nil)

// newSchema56PostgresPreflight is intentionally unused by the compiled
// registry.  It exists so the concrete target hook can be completed and tested
// without accidentally admitting target 56.
func newSchema56PostgresPreflight(database *sql.DB) targetForwardPreflight {
	return &schema56PostgresPreflight{database: database}
}

func (preflight *schema56PostgresPreflight) Open(
	databaseURL string,
) (targetForwardPreflight, error) {
	if preflight == nil || strings.TrimSpace(databaseURL) == "" {
		return nil, ErrSchema56PostgresPreflightInput
	}
	database, err := sql.Open("pgx", databaseURL)
	if err != nil {
		return nil, fmt.Errorf("open schema56 preflight database: %w", err)
	}
	database.SetMaxOpenConns(2)
	database.SetMaxIdleConns(2)
	database.SetConnMaxIdleTime(0)
	database.SetConnMaxLifetime(0)
	ctx, cancel := context.WithTimeout(context.Background(), schema56PreflightOpenTimeout)
	defer cancel()
	if err := database.PingContext(ctx); err != nil {
		return nil, errors.Join(
			fmt.Errorf("ping schema56 preflight database: %w", err),
			database.Close(),
		)
	}
	return &schema56PostgresPreflight{database: database, owned: true}, nil
}

func (preflight *schema56PostgresPreflight) Close() error {
	if preflight == nil {
		return ErrSchema56PostgresPreflightInput
	}
	preflight.closeOnce.Do(func() {
		if preflight.owned && preflight.database != nil {
			preflight.closeErr = preflight.database.Close()
		}
	})
	return preflight.closeErr
}

func (preflight *schema56PostgresPreflight) Prepare(
	ctx context.Context,
	input forwardPreflightInput,
) (forwardStopReceipt, error) {
	if preflight == nil || ctx == nil || ctx.Err() != nil ||
		input.Current != schema56PreflightCurrent ||
		input.Target != schema56PreflightTarget ||
		input.Authorized != schema56PreflightTarget || !input.Candidate {
		if ctx != nil && ctx.Err() != nil {
			return forwardStopReceipt{}, ctx.Err()
		}
		return forwardStopReceipt{}, ErrSchema56PostgresPreflightInput
	}
	if err := validateSchema56PreflightInventory(); err != nil {
		return forwardStopReceipt{}, err
	}
	// The approval check intentionally precedes the database nil check and every
	// query/mutation.  An unregistered or directly instantiated hook therefore
	// cannot partially disable production roles while the reviewed catalog and
	// business manifests are absent.
	if err := validateSchema56CompiledManifest(schema56CompiledApprovedManifest()); err != nil {
		return forwardStopReceipt{}, err
	}
	if preflight.database == nil {
		return forwardStopReceipt{}, ErrSchema56PostgresPreflightInput
	}

	// This branch must remain unreachable until the approval-bearing change
	// replaces this refusal with the reviewed two-control-connection executor.
	// Returning an error here prevents non-zero compiled hashes alone from
	// manufacturing a stop receipt.
	return forwardStopReceipt{}, ErrSchema56PostgresPreflightNotApproved
}

func (preflight *schema56PostgresPreflight) VerifyCommittedStop(
	ctx context.Context,
	receipt forwardStopReceipt,
	phase forwardPreflightPhase,
) error {
	if preflight == nil || ctx == nil || ctx.Err() != nil ||
		receipt.Current != schema56PreflightCurrent ||
		receipt.Target != schema56PreflightTarget ||
		isZeroSHA256(receipt.StopStateSHA256) ||
		isZeroSHA256(receipt.CatalogSHA256) ||
		isZeroSHA256(receipt.BusinessSHA256) ||
		(phase != forwardPreflightBeforeDirtyMarker &&
			phase != forwardPreflightBeforeCleanMarker) {
		if ctx != nil && ctx.Err() != nil {
			return ctx.Err()
		}
		return ErrSchema56PostgresPreflightInput
	}
	if err := validateSchema56PreflightInventory(); err != nil {
		return err
	}
	if err := validateSchema56CompiledManifest(schema56CompiledApprovedManifest()); err != nil {
		return err
	}
	if preflight.database == nil {
		return ErrSchema56PostgresPreflightInput
	}
	return ErrSchema56PostgresPreflightNotApproved
}

func validateSchema56CompiledManifest(manifest schema56CompiledManifest) error {
	if manifest.Version != schema56PreflightManifestVersion ||
		isZeroSHA256(manifest.BaseCatalogContractSHA256) ||
		isZeroSHA256(manifest.BaseBusinessAuditContractSHA256) ||
		isZeroSHA256(manifest.TargetCatalogContractSHA256) ||
		isZeroSHA256(manifest.TargetBusinessTransformContractSHA256) {
		return ErrSchema56PostgresPreflightNotApproved
	}
	return nil
}

func validateSchema56PreflightInventory() error {
	capabilities := schema56WriterCapabilitiesInventory()
	fixedLogins := schema56FixedWriterLoginInventory()
	writerFunctions := schema56MinimumWriterFunctionABI()
	protectedRelations := schema56ProtectedRelationInventory()
	if len(capabilities) != 19 ||
		len(fixedLogins) != 5 ||
		len(writerFunctions) == 0 ||
		len(protectedRelations) == 0 {
		return ErrSchema56PostgresPreflightInventory
	}
	roles := make(map[string]struct{}, len(capabilities))
	for _, capability := range capabilities {
		if !schema56RoleNamePattern.MatchString(capability.Role) {
			return ErrSchema56PostgresPreflightInventory
		}
		if _, exists := roles[capability.Role]; exists {
			return ErrSchema56PostgresPreflightInventory
		}
		roles[capability.Role] = struct{}{}
	}
	logins := make(map[string]struct{}, len(fixedLogins))
	for _, login := range fixedLogins {
		if !schema56RoleNamePattern.MatchString(login) {
			return ErrSchema56PostgresPreflightInventory
		}
		if _, exists := logins[login]; exists {
			return ErrSchema56PostgresPreflightInventory
		}
		logins[login] = struct{}{}
	}
	functions := make(map[string]struct{}, len(writerFunctions))
	for _, function := range writerFunctions {
		if !schema56RegprocedurePattern.MatchString(function.Identity) {
			return ErrSchema56PostgresPreflightInventory
		}
		if _, exists := functions[function.Identity]; exists {
			return ErrSchema56PostgresPreflightInventory
		}
		functions[function.Identity] = struct{}{}
	}
	relations := make(map[string]struct{}, len(protectedRelations))
	for _, relation := range protectedRelations {
		if !schema56QualifiedIdentifierPattern.MatchString(relation) {
			return ErrSchema56PostgresPreflightInventory
		}
		if _, exists := relations[relation]; exists {
			return ErrSchema56PostgresPreflightInventory
		}
		relations[relation] = struct{}{}
	}
	return nil
}

// schema56ResolveWriterRosterSQL resolves the five fixed LOGINs, every direct
// or transitive LOGIN member of the 19 capabilities, all eight binding-table
// sources regardless of business status. Every catalog LOGIN in the broad
// w2cpay_*_login domain is surfaced for explicit manifest classification; the
// narrower approved finality domain is labeled separately. Missing capability
// and binding roles remain visible through nullable catalog columns, so an
// executor must refuse rather than silently dropping them.
// This roster is an ACL-audit input, not the complete candidate isolation
// boundary: target DDL requires draining every target-database backend except
// exact reserved control/driver sessions.
func schema56ResolveWriterRosterSQL() string {
	capabilities := schema56WriterCapabilitiesInventory()
	fixedLogins := schema56FixedWriterLoginInventory()
	capabilityValues := make([]string, 0, len(capabilities))
	for _, capability := range capabilities {
		capabilityValues = append(
			capabilityValues,
			"("+schema56SQLString(capability.Role)+")",
		)
	}
	fixedValues := make([]string, 0, len(fixedLogins))
	for _, login := range fixedLogins {
		fixedValues = append(fixedValues, "("+schema56SQLString(login)+")")
	}
	return fmt.Sprintf(`
WITH RECURSIVE
capability_name(role_name) AS (VALUES %s),
capability_catalog(role_name, role_oid) AS (
    SELECT expected.role_name, role.oid
    FROM capability_name AS expected
    LEFT JOIN pg_catalog.pg_roles AS role
      ON role.rolname = expected.role_name
),
capability_oid(role_oid) AS (
    SELECT role_oid FROM capability_catalog WHERE role_oid IS NOT NULL
),
membership(role_oid, member_oid) AS (
    SELECT edge.roleid, edge.member
    FROM pg_catalog.pg_auth_members AS edge
    JOIN capability_oid AS root ON root.role_oid = edge.roleid
    WHERE edge.inherit_option OR edge.set_option
    UNION
    SELECT edge.roleid, edge.member
    FROM pg_catalog.pg_auth_members AS edge
    JOIN membership AS prior ON prior.member_oid = edge.roleid
    WHERE edge.inherit_option OR edge.set_option
),
fixed_login(role_name) AS (VALUES %s),
bound_login(role_name, source_name) AS (
    SELECT login_role_name::text, 'finality_attestor'
      FROM chain.chain_finality_attestor_principals
    UNION ALL SELECT login_role_name::text, 'discovery_collector'
      FROM chain.chain_discovery_collector_bindings_v3
    UNION ALL SELECT login_role_name::text, 'discovery_aggregator'
      FROM chain.chain_discovery_aggregator_bindings_v3
    UNION ALL SELECT login_role_name::text, 'discovery_promoter'
      FROM chain.chain_discovery_promoter_bindings_v1
    UNION ALL SELECT login_role_name::text, 'discovery_recovery_v2'
      FROM chain.chain_discovery_recovery_principals_v2
    UNION ALL SELECT login_role_name::text, 'activation'
      FROM chain.chain_activation_principals_v1
    UNION ALL SELECT login_role_name::text, 'activation_revoker'
      FROM chain.chain_activation_revoker_bindings_v1
    UNION ALL SELECT login_role_name::text, 'activation_impact'
      FROM chain.chain_activation_impact_principals_v1
),
roster_name(role_name, source_name) AS (
    SELECT role_name, 'fixed' FROM fixed_login
    UNION ALL
    SELECT role.rolname, 'capability_membership'
      FROM membership
      JOIN pg_catalog.pg_roles AS role ON role.oid = membership.member_oid
     WHERE role.rolcanlogin
    UNION ALL
    SELECT role_name, source_name FROM bound_login
    UNION ALL
    SELECT role.rolname, 'dynamic_finality_domain'
      FROM pg_catalog.pg_roles AS role
     WHERE role.rolname ~ '^w2cpay_finality_[a-z0-9_]{1,48}_login$'
    UNION ALL
    SELECT role.rolname, 'catalog_login_domain_requires_manifest_classification'
      FROM pg_catalog.pg_roles AS role
     WHERE role.rolcanlogin
       AND role.rolname ~ '^w2cpay_[a-z0-9_]{1,48}_login$'
),
deduplicated AS (
    SELECT role_name, string_agg(DISTINCT source_name, ',' ORDER BY source_name) AS sources
    FROM roster_name
    GROUP BY role_name
),
identity AS (
    SELECT
        'CAPABILITY'::text AS identity_kind,
        role_name,
        'capability_manifest'::text AS sources
    FROM capability_catalog
    UNION ALL
    SELECT 'LOGIN', role_name, sources FROM deduplicated
)
SELECT
    expected.identity_kind,
    expected.role_name,
    expected.sources,
    role.oid,
    role.rolcanlogin,
    role.rolsuper,
    role.rolcreaterole,
    role.rolcreatedb,
    role.rolreplication,
    role.rolbypassrls,
    role.rolinherit,
    role.rolconnlimit,
    role.rolvaliduntil
FROM identity AS expected
LEFT JOIN pg_catalog.pg_roles AS role ON role.rolname = expected.role_name
ORDER BY expected.identity_kind, expected.role_name`, strings.Join(capabilityValues, ","), strings.Join(fixedValues, ","))
}

func schema56BaseAdmissionAssertionSQL() string {
	return `
SELECT
	current_setting('server_version_num')::integer BETWEEN 160000 AND 169999 AS is_postgresql_16,
	NOT pg_catalog.pg_is_in_recovery() AS is_primary,
	current_setting('transaction_read_only') = 'off' AS is_writable,
	current_database() = $1::name AS database_identity_matches,
	session_user = 'w2cpay_owner' AS session_owner_matches,
	current_user = 'w2cpay_owner' AS current_owner_matches,
	pg_catalog.pg_backend_pid(),
	(SELECT backend_start
	   FROM pg_catalog.pg_stat_activity
	  WHERE pid = pg_catalog.pg_backend_pid()),
	(SELECT rolcanlogin
	   FROM pg_catalog.pg_roles
	  WHERE rolname = 'w2cpay_owner'),
	(SELECT count(*) = 1 FROM public.schema_migrations) AS one_migration_row,
	(SELECT count(*) = 1 AND min(version) = 55
	   FROM public.schema_migrations) AS exact_schema55,
	(SELECT count(*) = 1 AND NOT bool_or(dirty)
	   FROM public.schema_migrations) AS clean_schema55,
    (SELECT count(*)::bigint
       FROM pg_catalog.pg_stat_activity
      WHERE usename = 'w2cpay_owner'
		AND pid <> pg_catalog.pg_backend_pid()),
	(SELECT count(*)::bigint
	   FROM pg_catalog.pg_prepared_xacts
	  WHERE database = current_database()) AS prepared_xacts`
}

func schema56OwnerSessionInventorySQL() string {
	return `
SELECT
	pid,
	backend_start,
	state,
	xact_start,
	query_start,
	application_name,
	client_addr,
	client_port
FROM pg_catalog.pg_stat_activity
WHERE usename = 'w2cpay_owner'
ORDER BY pid, backend_start`
}

func schema56BusinessLockStatements() ([]string, error) {
	protectedRelations := schema56ProtectedRelationInventory()
	statements := make([]string, 0, len(protectedRelations))
	for _, relation := range protectedRelations {
		if !schema56QualifiedIdentifierPattern.MatchString(relation) {
			return nil, fmt.Errorf(
				"%w: unsafe protected relation %q",
				ErrSchema56PostgresPreflightInventory,
				relation,
			)
		}
		statements = append(
			statements,
			"LOCK TABLE "+relation+" IN SHARE ROW EXCLUSIVE MODE",
		)
	}
	return statements, nil
}

// schema56AdmissionFenceStatements is ordered: migration-owner NOLOGIN and
// credential/settings destruction, exact capability-root normalization,
// writer-LOGIN normalization, then CONNECT removal. Global and target-database
// role settings are both reset; ALTER ROLE ... RESET ALL alone does not remove
// pg_db_role_setting rows scoped to one database. Re-admission therefore
// requires an explicit credential-provisioning workflow and cannot be an
// automatic inverse. Before executing this SQL, the executor
// must bind every allowed owner control session by exact PID+backend_start and
// refuse all pg_prepared_xacts. Backend termination/polling occurs only after
// this transaction commits. Revoking PUBLIC CONNECT is intentionally
// database-wide; a reviewed stop/re-admission manifest must bind its collateral
// effect and no cleanup path may silently grant it back.
func schema56AdmissionFenceStatements(
	databaseName string,
	writerLogins []string,
) ([]string, error) {
	quotedDatabase, err := schema56QuoteIdentifier(databaseName)
	if err != nil || len(writerLogins) == 0 {
		return nil, ErrSchema56PostgresPreflightInventory
	}
	logins, err := schema56SortedQuotedRoles(writerLogins)
	if err != nil {
		return nil, err
	}
	grantees := append([]string{"PUBLIC", `"w2cpay_owner"`}, logins...)
	for _, capability := range schema56WriterCapabilitiesInventory() {
		quoted, quoteErr := schema56QuoteIdentifier(capability.Role)
		if quoteErr != nil {
			return nil, quoteErr
		}
		grantees = append(grantees, quoted)
	}
	capabilities := schema56WriterCapabilitiesInventory()
	statements := make([]string, 0, 4+3*len(capabilities)+3*len(logins))
	statements = append(statements,
		`ALTER ROLE "w2cpay_owner" NOLOGIN VALID UNTIL 'infinity' PASSWORD NULL`,
		`ALTER ROLE "w2cpay_owner" RESET ALL`,
		`ALTER ROLE "w2cpay_owner" IN DATABASE `+quotedDatabase+` RESET ALL`,
	)
	for _, capability := range capabilities {
		quoted, quoteErr := schema56QuoteIdentifier(capability.Role)
		if quoteErr != nil {
			return nil, quoteErr
		}
		statements = append(statements,
			"ALTER ROLE "+quoted+
				" NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE"+
				" NOREPLICATION NOBYPASSRLS CONNECTION LIMIT -1"+
				" VALID UNTIL 'infinity' PASSWORD NULL",
			"ALTER ROLE "+quoted+" RESET ALL",
			"ALTER ROLE "+quoted+" IN DATABASE "+quotedDatabase+" RESET ALL",
		)
	}
	for _, login := range logins {
		statements = append(statements,
			"ALTER ROLE "+login+
				" NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE"+
				" NOREPLICATION NOBYPASSRLS CONNECTION LIMIT -1"+
				" VALID UNTIL 'infinity' PASSWORD NULL",
			"ALTER ROLE "+login+" RESET ALL",
			"ALTER ROLE "+login+" IN DATABASE "+quotedDatabase+" RESET ALL",
		)
	}
	statements = append(statements,
		"REVOKE CONNECT ON DATABASE "+quotedDatabase+
			" FROM "+strings.Join(grantees, ", "),
	)
	return statements, nil
}

func schema56TerminateWriterBackendsSQL(writerLogins []string) (string, error) {
	if len(writerLogins) == 0 {
		return "", ErrSchema56PostgresPreflightInventory
	}
	values := make([]string, 0, len(writerLogins))
	seen := make(map[string]struct{}, len(writerLogins))
	for _, login := range writerLogins {
		if _, err := schema56QuoteIdentifier(login); err != nil {
			return "", err
		}
		if _, exists := seen[login]; exists {
			continue
		}
		seen[login] = struct{}{}
		values = append(values, "("+schema56SQLString(login)+")")
	}
	sort.Strings(values)
	return `
WITH writer_login(role_name) AS (VALUES ` + strings.Join(values, ",") + `),
signals AS (
    SELECT activity.pid, pg_catalog.pg_terminate_backend(activity.pid) AS signaled
    FROM pg_catalog.pg_stat_activity AS activity
    JOIN writer_login AS writer ON writer.role_name = activity.usename
    WHERE activity.pid <> pg_catalog.pg_backend_pid()
)
SELECT
    COALESCE(bool_and(signaled), true) AS all_signals_sent,
    (SELECT count(*)::bigint
       FROM pg_catalog.pg_stat_activity AS activity
       JOIN writer_login AS writer ON writer.role_name = activity.usename
      WHERE activity.pid <> pg_catalog.pg_backend_pid()) AS remaining_backends
FROM signals`, nil
}

type schema56ControlSessionIdentity struct {
	PID          int64
	BackendStart time.Time
}

// schema56TerminateNonControlBackendsSQL is the target-database isolation
// primitive. The allowed set must be obtained from already-reserved *sql.Conn
// handles and bound by exact PID plus backend_start; PID alone is reusable and
// unsafe. The future executor must repeat this query with a fresh bounded poll
// after the durable admission commit, including under an internal emergency
// timeout if caller cancellation races that commit.
func schema56TerminateNonControlBackendsSQL(
	allowed []schema56ControlSessionIdentity,
) (string, []any, error) {
	if len(allowed) == 0 {
		return "", nil, ErrSchema56PostgresPreflightInventory
	}
	seen := make(map[schema56ControlSessionIdentity]struct{}, len(allowed))
	values := make([]string, 0, len(allowed))
	arguments := make([]any, 0, len(allowed)*2)
	for _, identity := range allowed {
		if identity.PID <= 0 || identity.BackendStart.IsZero() {
			return "", nil, ErrSchema56PostgresPreflightInventory
		}
		if _, exists := seen[identity]; exists {
			return "", nil, ErrSchema56PostgresPreflightInventory
		}
		seen[identity] = struct{}{}
		position := len(arguments) + 1
		values = append(values, fmt.Sprintf(
			"($%d::integer,$%d::timestamptz)",
			position,
			position+1,
		))
		arguments = append(arguments, identity.PID, identity.BackendStart)
	}
	query := `
WITH allowed(pid, backend_start) AS (VALUES ` + strings.Join(values, ",") + `),
target AS (
	SELECT activity.pid
	FROM pg_catalog.pg_stat_activity AS activity
	LEFT JOIN allowed
	  ON allowed.pid = activity.pid
	 AND allowed.backend_start = activity.backend_start
	WHERE activity.datname = current_database()
	  AND allowed.pid IS NULL
),
signals AS (
	SELECT target.pid, pg_catalog.pg_terminate_backend(target.pid) AS signaled
	FROM target
)
SELECT
	COALESCE(bool_and(signaled), true) AS all_signals_sent,
	(SELECT count(*)::bigint
	   FROM pg_catalog.pg_stat_activity AS activity
	   LEFT JOIN allowed
	     ON allowed.pid = activity.pid
	    AND allowed.backend_start = activity.backend_start
	  WHERE activity.datname = current_database()
	    AND allowed.pid IS NULL) AS remaining_non_control_backends
FROM signals`
	return query, arguments, nil
}

func schema56DatabaseIsolationHazardSQL() string {
	return `
SELECT
	(SELECT count(*)::bigint
	   FROM pg_catalog.pg_prepared_xacts
	  WHERE database = current_database()) AS prepared_xacts,
	(SELECT count(*)::bigint
	   FROM pg_catalog.pg_replication_slots
	  WHERE database = current_database()) AS database_replication_slots,
	(SELECT count(*)::bigint
	   FROM pg_catalog.pg_subscription
	  WHERE subdbid = (SELECT oid FROM pg_catalog.pg_database
	                    WHERE datname = current_database())) AS subscriptions,
	(SELECT count(*)::bigint
	   FROM pg_catalog.pg_stat_activity
	  WHERE datname = current_database()
	    AND backend_type ILIKE '%logical replication%') AS logical_apply_backends`
}

// schema56DisableTargetDatabaseConnectionsSQL must be executed from a third,
// already-reserved cluster-control connection attached to a different database
// (for example postgres). PostgreSQL 16 rejects disabling ALLOW_CONNECTIONS on
// the current database. All target migration/preflight/operation-lock sessions
// must be reserved and identified before this statement runs. Re-admission is
// an explicit separately approved operation; this package intentionally has no
// builder that sets ALLOW_CONNECTIONS true.
func schema56DisableTargetDatabaseConnectionsSQL(
	databaseName string,
) (string, error) {
	quoted, err := schema56QuoteIdentifier(databaseName)
	if err != nil {
		return "", err
	}
	return "ALTER DATABASE " + quoted + " ALLOW_CONNECTIONS false", nil
}

func schema56TargetDatabaseConnectionStateSQL() string {
	return `
SELECT datname, datallowconn
FROM pg_catalog.pg_database
WHERE datname = $1::name`
}

// schema56WriterRevokeStatements builds only the minimum-ABI/protected-relation
// revoke set. It is not a complete executor: the caller-provided grantees must
// eventually be replaced by hash-bound output from the live discovery queries,
// and every live function/relation outside these manifests must cause refusal
// or be added by an approval-bearing change. Owners are rejected here because
// owner isolation is a separate hard assertion.
func schema56WriterRevokeStatements(
	writerLogins []string,
	directGrantees []string,
) ([]string, error) {
	allRoles := make([]string, 0,
		len(schema56WriterCapabilitiesInventory())+len(writerLogins)+len(directGrantees),
	)
	for _, capability := range schema56WriterCapabilitiesInventory() {
		allRoles = append(allRoles, capability.Role)
	}
	allRoles = append(allRoles, writerLogins...)
	allRoles = append(allRoles, directGrantees...)
	quotedRoles, err := schema56SortedQuotedRoles(allRoles)
	if err != nil {
		return nil, err
	}
	grantees := append([]string{"PUBLIC"}, quotedRoles...)
	writerFunctions := schema56MinimumWriterFunctionABI()
	protectedRelations := schema56ProtectedRelationInventory()
	statements := make([]string, 0,
		len(writerFunctions)+len(protectedRelations),
	)
	for _, function := range writerFunctions {
		if !schema56RegprocedurePattern.MatchString(function.Identity) {
			return nil, fmt.Errorf(
				"%w: unsafe function identity %q",
				ErrSchema56PostgresPreflightInventory,
				function.Identity,
			)
		}
		statements = append(statements,
			"REVOKE EXECUTE ON FUNCTION "+function.Identity+
				" FROM "+strings.Join(grantees, ", "),
		)
	}
	for _, relation := range protectedRelations {
		if !schema56QualifiedIdentifierPattern.MatchString(relation) {
			return nil, ErrSchema56PostgresPreflightInventory
		}
		statements = append(statements,
			"REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON TABLE "+relation+
				" FROM "+strings.Join(grantees, ", "),
		)
	}
	return statements, nil
}

func schema56FunctionInventorySQL() string {
	writerFunctions := schema56MinimumWriterFunctionABI()
	values := make([]string, 0, len(writerFunctions))
	for _, function := range writerFunctions {
		values = append(values, "("+schema56SQLString(function.Identity)+")")
	}
	return `
WITH expected(identity) AS (VALUES ` + strings.Join(values, ",") + `),
resolved AS (
    SELECT identity, pg_catalog.to_regprocedure(identity) AS oid
    FROM expected
)
SELECT
    resolved.identity,
	(resolved.oid::oid)::text,
	CASE WHEN resolved.oid IS NULL THEN NULL
	     ELSE pg_catalog.format(
			'%I.%I(%s)',
			namespace.nspname,
			routine.proname,
			pg_catalog.pg_get_function_identity_arguments(routine.oid)
		 ) END AS canonical_identity,
    owner.rolname,
    routine.prosecdef,
    routine.proleakproof,
    routine.provolatile,
    routine.proparallel,
    CASE WHEN resolved.oid IS NULL THEN NULL
         ELSE pg_catalog.to_jsonb(routine.proconfig)::text END AS canonical_config,
    routine.proacl,
    CASE WHEN resolved.oid IS NULL THEN NULL
         ELSE pg_catalog.pg_get_functiondef(resolved.oid) END
FROM resolved
LEFT JOIN pg_catalog.pg_proc AS routine ON routine.oid = resolved.oid
LEFT JOIN pg_catalog.pg_namespace AS namespace ON namespace.oid = routine.pronamespace
LEFT JOIN pg_catalog.pg_roles AS owner ON owner.oid = routine.proowner
ORDER BY resolved.identity`
}

func schema56RelationACLInventorySQL() string {
	protectedRelations := schema56ProtectedRelationInventory()
	values := make([]string, 0, len(protectedRelations))
	for _, relation := range protectedRelations {
		values = append(values, "("+schema56SQLString(relation)+")")
	}
	return `
WITH expected(identity) AS (VALUES ` + strings.Join(values, ",") + `)
SELECT
    expected.identity,
	CASE WHEN class.oid IS NULL THEN NULL
	     ELSE pg_catalog.format('%I.%I', namespace.nspname, class.relname) END,
    owner.rolname,
    class.relkind,
    class.relrowsecurity,
    class.relforcerowsecurity,
	CASE WHEN class.oid IS NULL THEN NULL ELSE COALESCE((
		SELECT pg_catalog.jsonb_agg(
			pg_catalog.jsonb_build_array(
				grantor.rolname,
				CASE WHEN acl.grantee = 0 THEN 'PUBLIC' ELSE grantee.rolname END,
				acl.privilege_type,
				acl.is_grantable
			)
			ORDER BY grantor.rolname,
			         CASE WHEN acl.grantee = 0 THEN 'PUBLIC' ELSE grantee.rolname END,
			         acl.privilege_type,
			         acl.is_grantable
		)
		FROM pg_catalog.aclexplode(
			COALESCE(class.relacl, pg_catalog.acldefault('r', class.relowner))
		) AS acl
		JOIN pg_catalog.pg_roles AS grantor ON grantor.oid = acl.grantor
		LEFT JOIN pg_catalog.pg_roles AS grantee ON grantee.oid = acl.grantee
	), '[]'::jsonb)::text END
FROM expected
LEFT JOIN pg_catalog.pg_class AS class
  ON class.oid = pg_catalog.to_regclass(expected.identity)
LEFT JOIN pg_catalog.pg_namespace AS namespace ON namespace.oid = class.relnamespace
LEFT JOIN pg_catalog.pg_roles AS owner ON owner.oid = class.relowner
ORDER BY expected.identity`
}

func schema56FunctionACLGranteeDiscoverySQL() string {
	values := make([]string, 0, len(schema56MinimumWriterFunctionABI()))
	for _, function := range schema56MinimumWriterFunctionABI() {
		values = append(values, "("+schema56SQLString(function.Identity)+")")
	}
	return `
WITH expected(identity) AS (VALUES ` + strings.Join(values, ",") + `),
resolved AS (
	SELECT identity, pg_catalog.to_regprocedure(identity) AS oid
	FROM expected
),
direct_acl AS (
	SELECT
		resolved.identity,
		CASE WHEN acl.grantee = 0 THEN 'PUBLIC' ELSE grantee.rolname END AS grantee,
		acl.privilege_type,
		acl.is_grantable,
		false AS effective_through_membership
	FROM resolved
	JOIN pg_catalog.pg_proc AS routine ON routine.oid = resolved.oid
	CROSS JOIN LATERAL pg_catalog.aclexplode(
		COALESCE(routine.proacl, pg_catalog.acldefault('f', routine.proowner))
	) AS acl
	LEFT JOIN pg_catalog.pg_roles AS grantee ON grantee.oid = acl.grantee
	WHERE acl.privilege_type = 'EXECUTE'
),
effective_acl AS (
	SELECT
		resolved.identity,
		role.rolname AS grantee,
		'EXECUTE'::text AS privilege_type,
		false AS is_grantable,
		true AS effective_through_membership
	FROM resolved
	JOIN pg_catalog.pg_roles AS role
	  ON role.rolcanlogin OR role.rolname ~ '^w2cpay_'
	WHERE resolved.oid IS NOT NULL
	  AND pg_catalog.has_function_privilege(role.oid, resolved.oid, 'EXECUTE')
)
SELECT * FROM direct_acl
UNION
SELECT * FROM effective_acl
ORDER BY identity, grantee, effective_through_membership, privilege_type`
}

// schema56LiveFunctionExecutionDiscoverySQL is the unknown-grant refusal
// surface. It scans every non-system function, not only the minimum ABI, and
// expands both direct/default ACLs and effective membership. A future executor
// must classify every returned executable identity before it can build revokes;
// an unknown SECURITY DEFINER function is never ignored.
func schema56LiveFunctionExecutionDiscoverySQL() string {
	return `
WITH application_function AS (
	SELECT
		routine.oid,
		pg_catalog.format(
			'%I.%I(%s)',
			namespace.nspname,
			routine.proname,
			pg_catalog.pg_get_function_identity_arguments(routine.oid)
		) AS identity,
		routine.proowner,
		routine.proacl,
		routine.prosecdef,
		owner.rolname AS owner_name
	FROM pg_catalog.pg_proc AS routine
	JOIN pg_catalog.pg_namespace AS namespace ON namespace.oid = routine.pronamespace
	JOIN pg_catalog.pg_roles AS owner ON owner.oid = routine.proowner
	WHERE namespace.nspname <> 'information_schema'
	  AND namespace.nspname !~ '^pg_'
),
direct_acl AS (
	SELECT
		function.identity,
		function.owner_name,
		function.prosecdef,
		CASE WHEN acl.grantee = 0 THEN 'PUBLIC' ELSE grantee.rolname END AS grantee,
		acl.privilege_type,
		acl.is_grantable,
		false AS effective_through_membership
	FROM application_function AS function
	CROSS JOIN LATERAL pg_catalog.aclexplode(
		COALESCE(function.proacl, pg_catalog.acldefault('f', function.proowner))
	) AS acl
	LEFT JOIN pg_catalog.pg_roles AS grantee ON grantee.oid = acl.grantee
	WHERE acl.privilege_type = 'EXECUTE'
),
effective_acl AS (
	SELECT
		function.identity,
		function.owner_name,
		function.prosecdef,
		role.rolname AS grantee,
		'EXECUTE'::text AS privilege_type,
		false AS is_grantable,
		true AS effective_through_membership
	FROM application_function AS function
	JOIN pg_catalog.pg_roles AS role
	  ON role.rolcanlogin OR role.rolname ~ '^w2cpay_'
	WHERE pg_catalog.has_function_privilege(role.oid, function.oid, 'EXECUTE')
)
SELECT * FROM direct_acl
UNION
SELECT * FROM effective_acl
ORDER BY identity, grantee, effective_through_membership, privilege_type`
}

func schema56RelationDMLGranteeDiscoverySQL() string {
	values := make([]string, 0, len(schema56ProtectedRelationInventory()))
	for _, relation := range schema56ProtectedRelationInventory() {
		values = append(values, "("+schema56SQLString(relation)+")")
	}
	return `
WITH expected(identity) AS (VALUES ` + strings.Join(values, ",") + `),
resolved AS (
	SELECT identity, pg_catalog.to_regclass(identity) AS oid
	FROM expected
),
direct_acl AS (
	SELECT
		resolved.identity,
		CASE WHEN acl.grantee = 0 THEN 'PUBLIC' ELSE grantee.rolname END AS grantee,
		acl.privilege_type,
		acl.is_grantable,
		false AS effective_through_membership
	FROM resolved
	JOIN pg_catalog.pg_class AS class ON class.oid = resolved.oid
	CROSS JOIN LATERAL pg_catalog.aclexplode(
		COALESCE(class.relacl, pg_catalog.acldefault('r', class.relowner))
	) AS acl
	LEFT JOIN pg_catalog.pg_roles AS grantee ON grantee.oid = acl.grantee
	WHERE acl.privilege_type IN ('INSERT','UPDATE','DELETE','TRUNCATE')
),
effective_acl AS (
	SELECT
		resolved.identity,
		role.rolname AS grantee,
		privilege.name AS privilege_type,
		false AS is_grantable,
		true AS effective_through_membership
	FROM resolved
	JOIN pg_catalog.pg_roles AS role
	  ON role.rolcanlogin OR role.rolname ~ '^w2cpay_'
	CROSS JOIN (VALUES ('INSERT'),('UPDATE'),('DELETE'),('TRUNCATE')) AS privilege(name)
	WHERE resolved.oid IS NOT NULL
	  AND pg_catalog.has_table_privilege(role.oid, resolved.oid, privilege.name)
)
SELECT * FROM direct_acl
UNION
SELECT * FROM effective_acl
ORDER BY identity, grantee, effective_through_membership, privilege_type`
}

// schema56LiveRelationDMLDiscoverySQL scans all non-system tables, including
// relations absent from the 70-item lock manifest. Any returned relation that
// is not in the reviewed manifest is a refusal, not an automatic omission.
func schema56LiveRelationDMLDiscoverySQL() string {
	return `
WITH application_relation AS (
	SELECT
		class.oid,
		pg_catalog.format('%I.%I', namespace.nspname, class.relname) AS identity
	FROM pg_catalog.pg_class AS class
	JOIN pg_catalog.pg_namespace AS namespace ON namespace.oid = class.relnamespace
	WHERE class.relkind IN ('r','p')
	  AND namespace.nspname <> 'information_schema'
	  AND namespace.nspname !~ '^pg_'
),
effective_acl AS (
	SELECT
		relation.identity,
		role.rolname AS grantee,
		privilege.name AS privilege_type
	FROM application_relation AS relation
	JOIN pg_catalog.pg_roles AS role
	  ON role.rolcanlogin OR role.rolname ~ '^w2cpay_'
	CROSS JOIN (VALUES ('INSERT'),('UPDATE'),('DELETE'),('TRUNCATE')) AS privilege(name)
	WHERE pg_catalog.has_table_privilege(role.oid, relation.oid, privilege.name)
)
SELECT identity, grantee, privilege_type
FROM effective_acl
ORDER BY identity, grantee, privilege_type`
}

func schema56ColumnSequenceDefaultACLInventorySQL() string {
	values := make([]string, 0, len(schema56ProtectedRelationInventory()))
	for _, relation := range schema56ProtectedRelationInventory() {
		values = append(values, "("+schema56SQLString(relation)+")")
	}
	return `
WITH expected(identity) AS (VALUES ` + strings.Join(values, ",") + `),
relations AS (
	SELECT identity, pg_catalog.to_regclass(identity) AS oid FROM expected
	UNION
	SELECT pg_catalog.format('%I.%I', namespace.nspname, class.relname), class.oid
	FROM pg_catalog.pg_class AS class
	JOIN pg_catalog.pg_namespace AS namespace ON namespace.oid = class.relnamespace
	WHERE namespace.nspname <> 'information_schema'
	  AND namespace.nspname !~ '^pg_'
	  AND class.relkind IN ('r','p','v','m','S','f')
),
column_acl AS (
	SELECT
		'relation_column'::text AS object_kind,
		relations.identity AS object_identity,
		attribute.attname AS sub_identity,
		COALESCE((
			SELECT pg_catalog.jsonb_agg(
				pg_catalog.jsonb_build_array(
					grantor.rolname,
					CASE WHEN acl.grantee = 0 THEN 'PUBLIC' ELSE grantee.rolname END,
					acl.privilege_type,
					acl.is_grantable
				)
				ORDER BY grantor.rolname,
					CASE WHEN acl.grantee = 0 THEN 'PUBLIC' ELSE grantee.rolname END,
					acl.privilege_type,
					acl.is_grantable
			)
			FROM pg_catalog.aclexplode(attribute.attacl) AS acl
			JOIN pg_catalog.pg_roles AS grantor ON grantor.oid = acl.grantor
			LEFT JOIN pg_catalog.pg_roles AS grantee ON grantee.oid = acl.grantee
		), '[]'::jsonb)::text AS acl
	FROM relations
	JOIN pg_catalog.pg_attribute AS attribute ON attribute.attrelid = relations.oid
	WHERE attribute.attnum > 0 AND NOT attribute.attisdropped
),
owned_sequence AS (
	SELECT DISTINCT
		'owned_sequence',
		sequence.oid::regclass::text,
		NULL::name,
		sequence.relacl::text
	FROM relations
	JOIN pg_catalog.pg_depend AS dependency
	  ON dependency.refobjid = relations.oid
	 AND dependency.deptype IN ('a','i')
	JOIN pg_catalog.pg_class AS sequence
	  ON sequence.oid = dependency.objid AND sequence.relkind = 'S'
),
default_acl AS (
	SELECT
		'default_acl',
		owner.rolname || ':' || COALESCE(namespace.nspname, '*') || ':' || defaults.defaclobjtype::text,
		NULL::name,
		COALESCE((
			SELECT pg_catalog.jsonb_agg(
				pg_catalog.jsonb_build_array(
					grantor.rolname,
					CASE WHEN acl.grantee = 0 THEN 'PUBLIC' ELSE grantee.rolname END,
					acl.privilege_type,
					acl.is_grantable
				)
				ORDER BY grantor.rolname,
					CASE WHEN acl.grantee = 0 THEN 'PUBLIC' ELSE grantee.rolname END,
					acl.privilege_type,
					acl.is_grantable
			)
			FROM pg_catalog.aclexplode(defaults.defaclacl) AS acl
			JOIN pg_catalog.pg_roles AS grantor ON grantor.oid = acl.grantor
			LEFT JOIN pg_catalog.pg_roles AS grantee ON grantee.oid = acl.grantee
		), '[]'::jsonb)::text
	FROM pg_catalog.pg_default_acl AS defaults
	JOIN pg_catalog.pg_roles AS owner ON owner.oid = defaults.defaclrole
	LEFT JOIN pg_catalog.pg_namespace AS namespace ON namespace.oid = defaults.defaclnamespace
	WHERE owner.rolname IN ('w2cpay_owner','w2cpay_table_owner','w2cpay_state_owner')
)
SELECT * FROM column_acl
UNION ALL SELECT * FROM owned_sequence
UNION ALL SELECT * FROM default_acl
ORDER BY object_kind, object_identity, sub_identity`
}

func schema56DatabaseAdmissionInventorySQL() string {
	return `
SELECT
	role.rolname,
	role.rolcanlogin,
	pg_catalog.has_database_privilege(role.oid, current_database(), 'CONNECT') AS effective_connect,
	current_database()::text AS database_name,
	COALESCE((
		SELECT pg_catalog.jsonb_agg(
			pg_catalog.jsonb_build_array(
				grantor.rolname,
				CASE WHEN acl.grantee = 0 THEN 'PUBLIC' ELSE grantee.rolname END,
				acl.privilege_type,
				acl.is_grantable
			)
			ORDER BY grantor.rolname,
			         CASE WHEN acl.grantee = 0 THEN 'PUBLIC' ELSE grantee.rolname END,
			         acl.privilege_type,
			         acl.is_grantable
		)
		FROM pg_catalog.aclexplode(
			COALESCE(database.datacl, pg_catalog.acldefault('d', database.datdba))
		) AS acl
		JOIN pg_catalog.pg_roles AS grantor ON grantor.oid = acl.grantor
		LEFT JOIN pg_catalog.pg_roles AS grantee ON grantee.oid = acl.grantee
	), '[]'::jsonb)::text AS canonical_database_acl
FROM pg_catalog.pg_roles AS role
JOIN pg_catalog.pg_database AS database ON database.datname = current_database()
WHERE role.rolcanlogin OR role.rolname ~ '^w2cpay_'
ORDER BY role.rolname`
}

// schema56MigrationPrincipalCapabilitySQL records the privileges on which the
// future destructive isolation executor depends.  The v55 deployment owner is
// currently the PostgreSQL bootstrap superuser; that fact must be observed and
// hash-bound instead of inferred from the role name.  In particular, PostgreSQL
// reserves changes to SUPERUSER, REPLICATION, and BYPASSRLS role attributes to
// a superuser, and only a superuser may terminate another superuser backend.
// The cluster-control connection must run this same query against the target
// database row from a different database before disabling new connections.
func schema56MigrationPrincipalCapabilitySQL() string {
	return `
SELECT
	session_user::text AS session_user_name,
	current_user::text AS current_user_name,
	role.oid::bigint AS principal_oid,
	role.rolcanlogin,
	role.rolsuper,
	role.rolcreaterole,
	role.rolcreatedb,
	role.rolreplication,
	role.rolbypassrls,
	database.oid::bigint AS database_oid,
	database.datname::text AS database_name,
	owner.rolname::text AS database_owner,
	database.datdba = role.oid AS principal_owns_database,
	pg_catalog.has_database_privilege(role.oid, database.oid, 'CONNECT') AS effective_connect,
	pg_catalog.has_function_privilege(
		role.oid,
		'pg_catalog.pg_terminate_backend(integer,bigint)'::regprocedure,
		'EXECUTE'
	) AS can_execute_terminate_backend,
	NOT pg_catalog.pg_is_in_recovery() AS is_primary,
	current_setting('transaction_read_only') = 'off' AS is_writable
FROM pg_catalog.pg_roles AS role
JOIN pg_catalog.pg_database AS database ON database.datname = $1::name
JOIN pg_catalog.pg_roles AS owner ON owner.oid = database.datdba
WHERE role.rolname = session_user`
}

// schema56AuthorizationGraphInventorySQL is a canonical, read-only inventory
// of the authorization graph that can create or exercise application-database
// authority.  It deliberately includes arbitrary user-created roles rather
// than only w2cpay_* names, direct/default ACLs, column and sequence grants,
// database CREATE/TEMP, schema CREATE, ownership, PG16 SET/INHERIT/ADMIN role
// edges, per-role settings, and RLS policy bindings.  The future executor must
// hash and classify every returned row; an unknown row is a refusal.  This is
// still only an inventory builder and does not authorize Schema56.
func schema56AuthorizationGraphInventorySQL() string {
	return `
WITH
application_namespace AS MATERIALIZED (
	SELECT namespace.oid, namespace.nspname, namespace.nspowner, namespace.nspacl
	FROM pg_catalog.pg_namespace AS namespace
	WHERE namespace.nspname <> 'information_schema'
	  AND namespace.nspname !~ '^pg_'
),
application_relation AS MATERIALIZED (
	SELECT
		class.oid,
		class.relname,
		class.relkind,
		class.relowner,
		class.relacl,
		class.relrowsecurity,
		class.relforcerowsecurity,
		namespace.nspname,
		owner.rolname AS owner_name
	FROM pg_catalog.pg_class AS class
	JOIN application_namespace AS namespace ON namespace.oid = class.relnamespace
	JOIN pg_catalog.pg_roles AS owner ON owner.oid = class.relowner
	WHERE class.relkind IN ('r','p','v','m','S','f')
),
application_function AS MATERIALIZED (
	SELECT
		routine.oid,
		routine.proowner,
		routine.proacl,
		routine.prosecdef,
		routine.proleakproof,
		routine.proconfig,
		pg_catalog.format(
			'%I.%I(%s)',
			namespace.nspname,
			routine.proname,
			pg_catalog.pg_get_function_identity_arguments(routine.oid)
		) AS identity,
		owner.rolname AS owner_name
	FROM pg_catalog.pg_proc AS routine
	JOIN application_namespace AS namespace ON namespace.oid = routine.pronamespace
	JOIN pg_catalog.pg_roles AS owner ON owner.oid = routine.proowner
),
role_vertex AS (
	SELECT
		'ROLE_ATTRIBUTE'::text AS edge_kind,
		role.rolname::text AS object_identity,
		''::text AS sub_identity,
		''::text AS grantor,
		role.rolname::text AS grantee,
		'ATTRIBUTES'::text AS privilege_type,
		false AS is_grantable,
		pg_catalog.jsonb_build_object(
			'oid', role.oid,
			'login', role.rolcanlogin,
			'superuser', role.rolsuper,
			'inherit', role.rolinherit,
			'create_role', role.rolcreaterole,
			'create_db', role.rolcreatedb,
			'replication', role.rolreplication,
			'bypass_rls', role.rolbypassrls,
			'connection_limit', role.rolconnlimit,
			'valid_until', CASE
				WHEN role.rolvaliduntil IS NULL THEN NULL
				WHEN role.rolvaliduntil = 'infinity'::timestamptz THEN 'infinity'
				WHEN role.rolvaliduntil = '-infinity'::timestamptz THEN '-infinity'
				ELSE pg_catalog.to_char(
					role.rolvaliduntil AT TIME ZONE 'UTC',
					'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'
				)
			END
		)::text AS metadata
	FROM pg_catalog.pg_roles AS role
	WHERE role.rolname !~ '^pg_'
),
membership_edge AS (
	SELECT
		'ROLE_MEMBERSHIP'::text,
		granted.rolname::text,
		''::text,
		grantor.rolname::text,
		member.rolname::text,
		'SET_ROLE'::text,
		edge.admin_option,
		pg_catalog.jsonb_build_object(
			'admin_option', edge.admin_option,
			'inherit_option', edge.inherit_option,
			'set_option', edge.set_option
		)::text
	FROM pg_catalog.pg_auth_members AS edge
	JOIN pg_catalog.pg_roles AS granted ON granted.oid = edge.roleid
	JOIN pg_catalog.pg_roles AS member ON member.oid = edge.member
	JOIN pg_catalog.pg_roles AS grantor ON grantor.oid = edge.grantor
	WHERE granted.rolname !~ '^pg_' OR member.rolname !~ '^pg_'
),
role_setting AS (
	SELECT
		'ROLE_SETTING'::text,
		CASE WHEN setting.setrole = 0 THEN 'ALL' ELSE role.rolname END::text,
		CASE WHEN setting.setdatabase = 0 THEN '*' ELSE database.datname END::text,
		''::text,
		CASE WHEN setting.setrole = 0 THEN 'ALL' ELSE role.rolname END::text,
		'SET'::text,
		false,
		setting.setconfig::text
	FROM pg_catalog.pg_db_role_setting AS setting
	LEFT JOIN pg_catalog.pg_roles AS role ON role.oid = setting.setrole
	LEFT JOIN pg_catalog.pg_database AS database ON database.oid = setting.setdatabase
	WHERE setting.setrole = 0 OR role.rolname !~ '^pg_'
),
database_owner AS (
	SELECT
		'DATABASE_OWNER'::text,
		database.datname::text,
		''::text,
		owner.rolname::text,
		owner.rolname::text,
		'OWNER'::text,
		true,
		pg_catalog.jsonb_build_object('allow_connections', database.datallowconn)::text
	FROM pg_catalog.pg_database AS database
	JOIN pg_catalog.pg_roles AS owner ON owner.oid = database.datdba
	WHERE database.datname = current_database()
),
database_acl AS (
	SELECT
		'DATABASE_ACL'::text,
		database.datname::text,
		''::text,
		grantor.rolname::text,
		CASE WHEN acl.grantee = 0 THEN 'PUBLIC' ELSE grantee.rolname END::text,
		acl.privilege_type::text,
		acl.is_grantable,
		'{}'::jsonb::text
	FROM pg_catalog.pg_database AS database
	CROSS JOIN LATERAL pg_catalog.aclexplode(
		COALESCE(database.datacl, pg_catalog.acldefault('d', database.datdba))
	) AS acl
	JOIN pg_catalog.pg_roles AS grantor ON grantor.oid = acl.grantor
	LEFT JOIN pg_catalog.pg_roles AS grantee ON grantee.oid = acl.grantee
	WHERE database.datname = current_database()
),
schema_owner AS (
	SELECT
		'SCHEMA_OWNER'::text,
		namespace.nspname::text,
		''::text,
		owner.rolname::text,
		owner.rolname::text,
		'OWNER'::text,
		true,
		'{}'::jsonb::text
	FROM application_namespace AS namespace
	JOIN pg_catalog.pg_roles AS owner ON owner.oid = namespace.nspowner
),
schema_acl AS (
	SELECT
		'SCHEMA_ACL'::text,
		namespace.nspname::text,
		''::text,
		grantor.rolname::text,
		CASE WHEN acl.grantee = 0 THEN 'PUBLIC' ELSE grantee.rolname END::text,
		acl.privilege_type::text,
		acl.is_grantable,
		'{}'::jsonb::text
	FROM application_namespace AS namespace
	CROSS JOIN LATERAL pg_catalog.aclexplode(
		COALESCE(namespace.nspacl, pg_catalog.acldefault('n', namespace.nspowner))
	) AS acl
	JOIN pg_catalog.pg_roles AS grantor ON grantor.oid = acl.grantor
	LEFT JOIN pg_catalog.pg_roles AS grantee ON grantee.oid = acl.grantee
),
relation_owner AS (
	SELECT
		'RELATION_OWNER'::text,
		pg_catalog.format('%I.%I', relation.nspname, relation.relname),
		''::text,
		relation.owner_name::text,
		relation.owner_name::text,
		'OWNER'::text,
		true,
		pg_catalog.jsonb_build_object(
			'relkind', relation.relkind,
			'row_security', relation.relrowsecurity,
			'force_row_security', relation.relforcerowsecurity
		)::text
	FROM application_relation AS relation
),
relation_acl AS (
	SELECT
		CASE WHEN relation.relkind = 'S' THEN 'SEQUENCE_ACL' ELSE 'RELATION_ACL' END::text,
		pg_catalog.format('%I.%I', relation.nspname, relation.relname),
		''::text,
		grantor.rolname::text,
		CASE WHEN acl.grantee = 0 THEN 'PUBLIC' ELSE grantee.rolname END::text,
		acl.privilege_type::text,
		acl.is_grantable,
		'{}'::jsonb::text
	FROM application_relation AS relation
	CROSS JOIN LATERAL pg_catalog.aclexplode(
		COALESCE(
			relation.relacl,
			pg_catalog.acldefault(
				CASE WHEN relation.relkind = 'S' THEN 'S'::"char" ELSE 'r'::"char" END,
				relation.relowner
			)
		)
	) AS acl
	JOIN pg_catalog.pg_roles AS grantor ON grantor.oid = acl.grantor
	LEFT JOIN pg_catalog.pg_roles AS grantee ON grantee.oid = acl.grantee
),
column_acl AS (
	SELECT
		'COLUMN_ACL'::text,
		pg_catalog.format('%I.%I', relation.nspname, relation.relname),
		attribute.attname::text,
		grantor.rolname::text,
		CASE WHEN acl.grantee = 0 THEN 'PUBLIC' ELSE grantee.rolname END::text,
		acl.privilege_type::text,
		acl.is_grantable,
		'{}'::jsonb::text
	FROM application_relation AS relation
	JOIN pg_catalog.pg_attribute AS attribute
	  ON attribute.attrelid = relation.oid
	 AND attribute.attnum > 0
	 AND NOT attribute.attisdropped
	CROSS JOIN LATERAL pg_catalog.aclexplode(attribute.attacl) AS acl
	JOIN pg_catalog.pg_roles AS grantor ON grantor.oid = acl.grantor
	LEFT JOIN pg_catalog.pg_roles AS grantee ON grantee.oid = acl.grantee
	WHERE attribute.attacl IS NOT NULL
),
function_owner AS (
	SELECT
		'FUNCTION_OWNER'::text,
		function.identity,
		''::text,
		function.owner_name::text,
		function.owner_name::text,
		'OWNER'::text,
		true,
		pg_catalog.jsonb_build_object(
			'security_definer', function.prosecdef,
			'leakproof', function.proleakproof,
			'config', function.proconfig
		)::text
	FROM application_function AS function
),
function_acl AS (
	SELECT
		'FUNCTION_ACL'::text,
		function.identity,
		''::text,
		grantor.rolname::text,
		CASE WHEN acl.grantee = 0 THEN 'PUBLIC' ELSE grantee.rolname END::text,
		acl.privilege_type::text,
		acl.is_grantable,
		pg_catalog.jsonb_build_object('security_definer', function.prosecdef)::text
	FROM application_function AS function
	CROSS JOIN LATERAL pg_catalog.aclexplode(
		COALESCE(function.proacl, pg_catalog.acldefault('f', function.proowner))
	) AS acl
	JOIN pg_catalog.pg_roles AS grantor ON grantor.oid = acl.grantor
	LEFT JOIN pg_catalog.pg_roles AS grantee ON grantee.oid = acl.grantee
),
default_acl AS (
	SELECT
		'DEFAULT_ACL'::text,
		owner.rolname || ':' || COALESCE(namespace.nspname, '*') || ':' || defaults.defaclobjtype::text,
		''::text,
		grantor.rolname::text,
		CASE WHEN acl.grantee = 0 THEN 'PUBLIC' ELSE grantee.rolname END::text,
		acl.privilege_type::text,
		acl.is_grantable,
		'{}'::jsonb::text
	FROM pg_catalog.pg_default_acl AS defaults
	JOIN pg_catalog.pg_roles AS owner ON owner.oid = defaults.defaclrole
	LEFT JOIN pg_catalog.pg_namespace AS namespace ON namespace.oid = defaults.defaclnamespace
	CROSS JOIN LATERAL pg_catalog.aclexplode(defaults.defaclacl) AS acl
	JOIN pg_catalog.pg_roles AS grantor ON grantor.oid = acl.grantor
	LEFT JOIN pg_catalog.pg_roles AS grantee ON grantee.oid = acl.grantee
	WHERE owner.rolname !~ '^pg_'
	  AND (defaults.defaclnamespace = 0 OR namespace.oid IN (SELECT oid FROM application_namespace))
),
rls_policy AS (
	SELECT
		'RLS_POLICY'::text,
		pg_catalog.format('%I.%I', relation.nspname, relation.relname),
		policy.polname::text,
		relation.owner_name::text,
		COALESCE((
			SELECT pg_catalog.string_agg(
				CASE WHEN role_oid = 0 THEN 'PUBLIC' ELSE role.rolname END,
				',' ORDER BY CASE WHEN role_oid = 0 THEN 'PUBLIC' ELSE role.rolname END
			)
			FROM pg_catalog.unnest(policy.polroles) AS role_oid
			LEFT JOIN pg_catalog.pg_roles AS role ON role.oid = role_oid
		), '')::text,
		policy.polcmd::text,
		false,
		pg_catalog.jsonb_build_object(
			'permissive', policy.polpermissive,
			'using', pg_catalog.pg_get_expr(policy.polqual, policy.polrelid),
			'with_check', pg_catalog.pg_get_expr(policy.polwithcheck, policy.polrelid),
			'row_security', relation.relrowsecurity,
			'force_row_security', relation.relforcerowsecurity
		)::text
	FROM pg_catalog.pg_policy AS policy
	JOIN application_relation AS relation ON relation.oid = policy.polrelid
),
application_type AS MATERIALIZED (
	SELECT
		type.oid,
		pg_catalog.format('%I.%I', namespace.nspname, type.typname) AS identity,
		type.typtype,
		type.typcategory,
		type.typacl,
		namespace.nspname,
		owner.rolname AS owner_name,
		extension.extname AS extension_name
	FROM pg_catalog.pg_type AS type
	JOIN application_namespace AS namespace ON namespace.oid = type.typnamespace
	JOIN pg_catalog.pg_roles AS owner ON owner.oid = type.typowner
	LEFT JOIN pg_catalog.pg_depend AS dependency
	  ON dependency.classid = 'pg_catalog.pg_type'::pg_catalog.regclass
	 AND dependency.objid = type.oid
	 AND dependency.deptype = 'e'
	LEFT JOIN pg_catalog.pg_extension AS extension
	  ON extension.oid = dependency.refobjid
	 AND dependency.refclassid = 'pg_catalog.pg_extension'::pg_catalog.regclass
	WHERE NOT EXISTS (
		SELECT 1 FROM pg_catalog.pg_class AS relation WHERE relation.reltype = type.oid
	)
	  AND NOT EXISTS (
		SELECT 1 FROM pg_catalog.pg_type AS element WHERE element.typarray = type.oid
	  )
),
object_class_inventory AS (
	SELECT
		'TYPE_OWNER'::text AS edge_kind,
		type.identity::text AS object_identity,
		COALESCE(type.extension_name, '')::text AS sub_identity,
		type.owner_name::text AS grantor,
		type.owner_name::text AS grantee,
		'OWNER'::text AS privilege_type,
		true AS is_grantable,
		pg_catalog.jsonb_build_object(
			'kind', type.typtype,
			'category', type.typcategory,
			'namespace', type.nspname
		)::text AS metadata
	FROM application_type AS type
	UNION ALL
	SELECT
		'TYPE_ACL'::text,
		type.identity::text,
		COALESCE(type.extension_name, '')::text,
		grantor.rolname::text,
		CASE WHEN acl.grantee = 0 THEN 'PUBLIC' ELSE grantee.rolname END::text,
		acl.privilege_type::text,
		acl.is_grantable,
		pg_catalog.jsonb_build_object('namespace', type.nspname)::text
	FROM application_type AS type
	CROSS JOIN LATERAL pg_catalog.aclexplode(type.typacl) AS acl
	JOIN pg_catalog.pg_roles AS grantor ON grantor.oid = acl.grantor
	LEFT JOIN pg_catalog.pg_roles AS grantee ON grantee.oid = acl.grantee
	WHERE type.typacl IS NOT NULL
	UNION ALL
	SELECT
		'LANGUAGE_OWNER'::text,
		language.lanname::text,
		''::text,
		owner.rolname::text,
		owner.rolname::text,
		'OWNER'::text,
		true,
		pg_catalog.jsonb_build_object(
			'procedural', language.lanispl,
			'trusted', language.lanpltrusted,
			'handler', language.lanplcallfoid,
			'inline', language.laninline,
			'validator', language.lanvalidator
		)::text
	FROM pg_catalog.pg_language AS language
	JOIN pg_catalog.pg_roles AS owner ON owner.oid = language.lanowner
	UNION ALL
	SELECT
		'LANGUAGE_ACL'::text,
		language.lanname::text,
		''::text,
		grantor.rolname::text,
		CASE WHEN acl.grantee = 0 THEN 'PUBLIC' ELSE grantee.rolname END::text,
		acl.privilege_type::text,
		acl.is_grantable,
		'{}'::jsonb::text
	FROM pg_catalog.pg_language AS language
	CROSS JOIN LATERAL pg_catalog.aclexplode(language.lanacl) AS acl
	JOIN pg_catalog.pg_roles AS grantor ON grantor.oid = acl.grantor
	LEFT JOIN pg_catalog.pg_roles AS grantee ON grantee.oid = acl.grantee
	WHERE language.lanacl IS NOT NULL
	UNION ALL
	SELECT
		'PARAMETER_ACL'::text,
		parameter.parname::text,
		''::text,
		grantor.rolname::text,
		CASE WHEN acl.grantee = 0 THEN 'PUBLIC' ELSE grantee.rolname END::text,
		acl.privilege_type::text,
		acl.is_grantable,
		'{}'::jsonb::text
	FROM pg_catalog.pg_parameter_acl AS parameter
	CROSS JOIN LATERAL pg_catalog.aclexplode(parameter.paracl) AS acl
	JOIN pg_catalog.pg_roles AS grantor ON grantor.oid = acl.grantor
	LEFT JOIN pg_catalog.pg_roles AS grantee ON grantee.oid = acl.grantee
	UNION ALL
	SELECT
		'TABLESPACE_OWNER'::text,
		tablespace.spcname::text,
		''::text,
		owner.rolname::text,
		owner.rolname::text,
		'OWNER'::text,
		true,
		pg_catalog.jsonb_build_object(
			'options_present', tablespace.spcoptions IS NOT NULL
		)::text
	FROM pg_catalog.pg_tablespace AS tablespace
	JOIN pg_catalog.pg_roles AS owner ON owner.oid = tablespace.spcowner
	UNION ALL
	SELECT
		'TABLESPACE_ACL'::text,
		tablespace.spcname::text,
		''::text,
		grantor.rolname::text,
		CASE WHEN acl.grantee = 0 THEN 'PUBLIC' ELSE grantee.rolname END::text,
		acl.privilege_type::text,
		acl.is_grantable,
		'{}'::jsonb::text
	FROM pg_catalog.pg_tablespace AS tablespace
	CROSS JOIN LATERAL pg_catalog.aclexplode(tablespace.spcacl) AS acl
	JOIN pg_catalog.pg_roles AS grantor ON grantor.oid = acl.grantor
	LEFT JOIN pg_catalog.pg_roles AS grantee ON grantee.oid = acl.grantee
	WHERE tablespace.spcacl IS NOT NULL
	UNION ALL
	SELECT
		'FDW_OWNER'::text,
		wrapper.fdwname::text,
		''::text,
		owner.rolname::text,
		owner.rolname::text,
		'OWNER'::text,
		true,
		pg_catalog.jsonb_build_object(
			'handler', wrapper.fdwhandler,
			'validator', wrapper.fdwvalidator,
			'options_present', wrapper.fdwoptions IS NOT NULL
		)::text
	FROM pg_catalog.pg_foreign_data_wrapper AS wrapper
	JOIN pg_catalog.pg_roles AS owner ON owner.oid = wrapper.fdwowner
	UNION ALL
	SELECT
		'FDW_ACL'::text,
		wrapper.fdwname::text,
		''::text,
		grantor.rolname::text,
		CASE WHEN acl.grantee = 0 THEN 'PUBLIC' ELSE grantee.rolname END::text,
		acl.privilege_type::text,
		acl.is_grantable,
		'{}'::jsonb::text
	FROM pg_catalog.pg_foreign_data_wrapper AS wrapper
	CROSS JOIN LATERAL pg_catalog.aclexplode(wrapper.fdwacl) AS acl
	JOIN pg_catalog.pg_roles AS grantor ON grantor.oid = acl.grantor
	LEFT JOIN pg_catalog.pg_roles AS grantee ON grantee.oid = acl.grantee
	WHERE wrapper.fdwacl IS NOT NULL
	UNION ALL
	SELECT
		'SERVER_OWNER'::text,
		server.srvname::text,
		wrapper.fdwname::text,
		owner.rolname::text,
		owner.rolname::text,
		'OWNER'::text,
		true,
		pg_catalog.jsonb_build_object(
			'type', server.srvtype,
			'version', server.srvversion,
			'options_present', server.srvoptions IS NOT NULL
		)::text
	FROM pg_catalog.pg_foreign_server AS server
	JOIN pg_catalog.pg_foreign_data_wrapper AS wrapper ON wrapper.oid = server.srvfdw
	JOIN pg_catalog.pg_roles AS owner ON owner.oid = server.srvowner
	UNION ALL
	SELECT
		'SERVER_ACL'::text,
		server.srvname::text,
		wrapper.fdwname::text,
		grantor.rolname::text,
		CASE WHEN acl.grantee = 0 THEN 'PUBLIC' ELSE grantee.rolname END::text,
		acl.privilege_type::text,
		acl.is_grantable,
		'{}'::jsonb::text
	FROM pg_catalog.pg_foreign_server AS server
	JOIN pg_catalog.pg_foreign_data_wrapper AS wrapper ON wrapper.oid = server.srvfdw
	CROSS JOIN LATERAL pg_catalog.aclexplode(server.srvacl) AS acl
	JOIN pg_catalog.pg_roles AS grantor ON grantor.oid = acl.grantor
	LEFT JOIN pg_catalog.pg_roles AS grantee ON grantee.oid = acl.grantee
	WHERE server.srvacl IS NOT NULL
	UNION ALL
	SELECT
		'USER_MAPPING'::text,
		server.srvname::text,
		CASE WHEN mapping.umuser = 0 THEN 'PUBLIC' ELSE mapped_role.rolname END::text,
		owner.rolname::text,
		CASE WHEN mapping.umuser = 0 THEN 'PUBLIC' ELSE mapped_role.rolname END::text,
		'USAGE'::text,
		false,
		pg_catalog.jsonb_build_object(
			'options_present', mapping.umoptions IS NOT NULL
		)::text
	FROM pg_catalog.pg_user_mappings AS mapping
	JOIN pg_catalog.pg_foreign_server AS server ON server.oid = mapping.srvid
	JOIN pg_catalog.pg_roles AS owner ON owner.oid = server.srvowner
	LEFT JOIN pg_catalog.pg_roles AS mapped_role ON mapped_role.oid = mapping.umuser
	UNION ALL
	SELECT
		'LARGE_OBJECT_OWNER'::text,
		large_object.oid::text,
		''::text,
		owner.rolname::text,
		owner.rolname::text,
		'OWNER'::text,
		true,
		'{}'::jsonb::text
	FROM pg_catalog.pg_largeobject_metadata AS large_object
	JOIN pg_catalog.pg_roles AS owner ON owner.oid = large_object.lomowner
	UNION ALL
	SELECT
		'LARGE_OBJECT_ACL'::text,
		large_object.oid::text,
		''::text,
		grantor.rolname::text,
		CASE WHEN acl.grantee = 0 THEN 'PUBLIC' ELSE grantee.rolname END::text,
		acl.privilege_type::text,
		acl.is_grantable,
		'{}'::jsonb::text
	FROM pg_catalog.pg_largeobject_metadata AS large_object
	CROSS JOIN LATERAL pg_catalog.aclexplode(large_object.lomacl) AS acl
	JOIN pg_catalog.pg_roles AS grantor ON grantor.oid = acl.grantor
	LEFT JOIN pg_catalog.pg_roles AS grantee ON grantee.oid = acl.grantee
	WHERE large_object.lomacl IS NOT NULL
	UNION ALL
	SELECT
		'EXTENSION_OWNER'::text,
		extension.extname::text,
		extension.extversion::text,
		owner.rolname::text,
		namespace.nspname::text,
		'OWNER'::text,
		extension.extrelocatable,
		pg_catalog.jsonb_build_object(
			'config_present', extension.extconfig IS NOT NULL,
			'condition_present', extension.extcondition IS NOT NULL
		)::text
	FROM pg_catalog.pg_extension AS extension
	JOIN pg_catalog.pg_roles AS owner ON owner.oid = extension.extowner
	JOIN pg_catalog.pg_namespace AS namespace ON namespace.oid = extension.extnamespace
	UNION ALL
	SELECT
		'PUBLICATION_OWNER'::text,
		publication.pubname::text,
		''::text,
		owner.rolname::text,
		owner.rolname::text,
		'OWNER'::text,
		true,
		pg_catalog.jsonb_build_object(
			'all_tables', publication.puballtables,
			'insert', publication.pubinsert,
			'update', publication.pubupdate,
			'delete', publication.pubdelete,
			'truncate', publication.pubtruncate,
			'via_root', publication.pubviaroot
		)::text
	FROM pg_catalog.pg_publication AS publication
	JOIN pg_catalog.pg_roles AS owner ON owner.oid = publication.pubowner
	UNION ALL
	SELECT
		'PUBLICATION_NAMESPACE'::text,
		publication.pubname::text,
		namespace.nspname::text,
		owner.rolname::text,
		owner.rolname::text,
		'INCLUDES'::text,
		false,
		'{}'::jsonb::text
	FROM pg_catalog.pg_publication_namespace AS publication_namespace
	JOIN pg_catalog.pg_publication AS publication ON publication.oid = publication_namespace.pnpubid
	JOIN pg_catalog.pg_namespace AS namespace ON namespace.oid = publication_namespace.pnnspid
	JOIN pg_catalog.pg_roles AS owner ON owner.oid = publication.pubowner
	UNION ALL
	SELECT
		'PUBLICATION_RELATION'::text,
		publication.pubname::text,
		pg_catalog.format('%I.%I', namespace.nspname, relation.relname)::text,
		owner.rolname::text,
		owner.rolname::text,
		'INCLUDES'::text,
		false,
		pg_catalog.jsonb_build_object(
			'columns_present', publication_relation.prattrs IS NOT NULL,
			'qualifier_present', publication_relation.prqual IS NOT NULL
		)::text
	FROM pg_catalog.pg_publication_rel AS publication_relation
	JOIN pg_catalog.pg_publication AS publication ON publication.oid = publication_relation.prpubid
	JOIN pg_catalog.pg_class AS relation ON relation.oid = publication_relation.prrelid
	JOIN pg_catalog.pg_namespace AS namespace ON namespace.oid = relation.relnamespace
	JOIN pg_catalog.pg_roles AS owner ON owner.oid = publication.pubowner
	UNION ALL
	SELECT
		'SUBSCRIPTION_OWNER'::text,
		subscription.subname::text,
		''::text,
		owner.rolname::text,
		owner.rolname::text,
		'OWNER'::text,
		true,
		pg_catalog.jsonb_build_object(
			'enabled', subscription.subenabled,
			'slot_present', subscription.subslotname IS NOT NULL,
			'publication_count', pg_catalog.cardinality(subscription.subpublications)
		)::text
	FROM pg_catalog.pg_subscription AS subscription
	JOIN pg_catalog.pg_roles AS owner ON owner.oid = subscription.subowner
	WHERE subscription.subdbid = (SELECT oid FROM pg_catalog.pg_database WHERE datname = current_database())
	UNION ALL
	SELECT
		'SUBSCRIPTION_PUBLICATION'::text,
		subscription.subname::text,
		publication_name::text,
		owner.rolname::text,
		owner.rolname::text,
		'RECEIVES'::text,
		false,
		'{}'::jsonb::text
	FROM pg_catalog.pg_subscription AS subscription
	JOIN pg_catalog.pg_roles AS owner ON owner.oid = subscription.subowner
	CROSS JOIN LATERAL pg_catalog.unnest(subscription.subpublications) AS publication_name
	WHERE subscription.subdbid = (SELECT oid FROM pg_catalog.pg_database WHERE datname = current_database())
),
object_class_refusal AS (
	SELECT
		'OBJECT_CLASS_REFUSAL'::text AS edge_kind,
		'types-domains'::text AS object_identity,
		type.identity::text AS sub_identity,
		type.owner_name::text AS grantor,
		''::text AS grantee,
		'UNAPPROVED_TYPE'::text AS privilege_type,
		false AS is_grantable,
		pg_catalog.jsonb_build_object(
			'extension', type.extension_name,
			'namespace', type.nspname
		)::text AS metadata
	FROM application_type AS type
	WHERE type.extension_name IS NULL
	   OR type.extension_name NOT IN ('citext','pgcrypto')
	   OR type.owner_name NOT IN ('postgres','w2cpay_owner')
	   OR type.nspname <> 'public'
	   OR type.typacl IS NOT NULL
	UNION ALL
	SELECT
		'OBJECT_CLASS_REFUSAL'::text,
		'languages'::text,
		language.lanname::text,
		owner.rolname::text,
		''::text,
		'UNAPPROVED_LANGUAGE'::text,
		false,
		pg_catalog.jsonb_build_object('acl_present', language.lanacl IS NOT NULL)::text
	FROM pg_catalog.pg_language AS language
	JOIN pg_catalog.pg_roles AS owner ON owner.oid = language.lanowner
	WHERE language.lanname NOT IN ('internal','c','sql','plpgsql')
	   OR owner.rolname NOT IN ('postgres','w2cpay_owner')
	   OR language.lanacl IS NOT NULL
	UNION ALL
	SELECT
		'OBJECT_CLASS_REFUSAL'::text,
		'parameter-acls'::text,
		parameter.parname::text,
		''::text,
		''::text,
		'NONZERO'::text,
		false,
		'{}'::jsonb::text
	FROM pg_catalog.pg_parameter_acl AS parameter
	UNION ALL
	SELECT
		'OBJECT_CLASS_REFUSAL'::text,
		'tablespaces'::text,
		tablespace.spcname::text,
		owner.rolname::text,
		''::text,
		'UNAPPROVED_TABLESPACE'::text,
		false,
		pg_catalog.jsonb_build_object(
			'acl_present', tablespace.spcacl IS NOT NULL,
			'options_present', tablespace.spcoptions IS NOT NULL
		)::text
	FROM pg_catalog.pg_tablespace AS tablespace
	JOIN pg_catalog.pg_roles AS owner ON owner.oid = tablespace.spcowner
	WHERE tablespace.spcname NOT IN ('pg_default','pg_global')
	   OR owner.rolname NOT IN ('postgres','w2cpay_owner')
	   OR tablespace.spcacl IS NOT NULL
	   OR tablespace.spcoptions IS NOT NULL
	UNION ALL
	SELECT
		'OBJECT_CLASS_REFUSAL'::text,
		'foreign-data'::text,
		wrapper.fdwname::text,
		owner.rolname::text,
		''::text,
		'FDW_NONZERO'::text,
		false,
		pg_catalog.jsonb_build_object('options_present', wrapper.fdwoptions IS NOT NULL)::text
	FROM pg_catalog.pg_foreign_data_wrapper AS wrapper
	JOIN pg_catalog.pg_roles AS owner ON owner.oid = wrapper.fdwowner
	UNION ALL
	SELECT
		'OBJECT_CLASS_REFUSAL'::text,
		'foreign-data'::text,
		server.srvname::text,
		owner.rolname::text,
		''::text,
		'SERVER_NONZERO'::text,
		false,
		pg_catalog.jsonb_build_object('options_present', server.srvoptions IS NOT NULL)::text
	FROM pg_catalog.pg_foreign_server AS server
	JOIN pg_catalog.pg_roles AS owner ON owner.oid = server.srvowner
	UNION ALL
	SELECT
		'OBJECT_CLASS_REFUSAL'::text,
		'foreign-data'::text,
		server.srvname::text,
		CASE WHEN mapping.umuser = 0 THEN 'PUBLIC' ELSE mapped_role.rolname END::text,
		''::text,
		'USER_MAPPING_NONZERO'::text,
		false,
		pg_catalog.jsonb_build_object('options_present', mapping.umoptions IS NOT NULL)::text
	FROM pg_catalog.pg_user_mappings AS mapping
	JOIN pg_catalog.pg_foreign_server AS server ON server.oid = mapping.srvid
	LEFT JOIN pg_catalog.pg_roles AS mapped_role ON mapped_role.oid = mapping.umuser
	UNION ALL
	SELECT
		'OBJECT_CLASS_REFUSAL'::text,
		'large-objects'::text,
		large_object.oid::text,
		owner.rolname::text,
		''::text,
		'NONZERO'::text,
		false,
		'{}'::jsonb::text
	FROM pg_catalog.pg_largeobject_metadata AS large_object
	JOIN pg_catalog.pg_roles AS owner ON owner.oid = large_object.lomowner
	UNION ALL
	SELECT
		'OBJECT_CLASS_REFUSAL'::text,
		'extensions'::text,
		extension.extname::text,
		owner.rolname::text,
		namespace.nspname::text,
		'UNAPPROVED_EXTENSION'::text,
		false,
		pg_catalog.jsonb_build_object(
			'version', extension.extversion,
			'relocatable', extension.extrelocatable,
			'config_present', extension.extconfig IS NOT NULL,
			'condition_present', extension.extcondition IS NOT NULL
		)::text
	FROM pg_catalog.pg_extension AS extension
	JOIN pg_catalog.pg_roles AS owner ON owner.oid = extension.extowner
	JOIN pg_catalog.pg_namespace AS namespace ON namespace.oid = extension.extnamespace
	WHERE owner.rolname NOT IN ('postgres','w2cpay_owner')
	   OR extension.extconfig IS NOT NULL
	   OR extension.extcondition IS NOT NULL
	   OR NOT (
		(extension.extname = 'plpgsql' AND extension.extversion = '1.0' AND namespace.nspname = 'pg_catalog' AND NOT extension.extrelocatable)
		OR (extension.extname = 'citext' AND extension.extversion = '1.6' AND namespace.nspname = 'public' AND extension.extrelocatable)
		OR (extension.extname = 'pgcrypto' AND extension.extversion = '1.3' AND namespace.nspname = 'public' AND extension.extrelocatable)
	   )
	UNION ALL
	SELECT
		'OBJECT_CLASS_REFUSAL'::text,
		'publications'::text,
		publication.pubname::text,
		owner.rolname::text,
		''::text,
		'NONZERO'::text,
		false,
		'{}'::jsonb::text
	FROM pg_catalog.pg_publication AS publication
	JOIN pg_catalog.pg_roles AS owner ON owner.oid = publication.pubowner
	UNION ALL
	SELECT
		'OBJECT_CLASS_REFUSAL'::text,
		'subscriptions'::text,
		subscription.subname::text,
		owner.rolname::text,
		''::text,
		'NONZERO'::text,
		false,
		pg_catalog.jsonb_build_object(
			'enabled', subscription.subenabled,
			'slot_present', subscription.subslotname IS NOT NULL,
			'publication_count', pg_catalog.cardinality(subscription.subpublications)
		)::text
	FROM pg_catalog.pg_subscription AS subscription
	JOIN pg_catalog.pg_roles AS owner ON owner.oid = subscription.subowner
	WHERE subscription.subdbid = (SELECT oid FROM pg_catalog.pg_database WHERE datname = current_database())
),
object_class_coverage(
	edge_kind, object_identity, sub_identity, grantor, grantee,
	privilege_type, is_grantable, metadata
) AS (
	VALUES
		('OBJECT_CLASS_COVERAGE'::text, 'extensions'::text, ''::text, ''::text, ''::text, 'plpgsql-1.0-citext-1.6-pgcrypto-1.3-v1'::text, false, '{}'::jsonb::text),
		('OBJECT_CLASS_COVERAGE'::text, 'foreign-data'::text, ''::text, ''::text, ''::text, 'zero-v1'::text, false, '{}'::jsonb::text),
		('OBJECT_CLASS_COVERAGE'::text, 'languages'::text, ''::text, ''::text, ''::text, 'internal-c-sql-plpgsql-default-acl-v1'::text, false, '{}'::jsonb::text),
		('OBJECT_CLASS_COVERAGE'::text, 'large-objects'::text, ''::text, ''::text, ''::text, 'zero-v1'::text, false, '{}'::jsonb::text),
		('OBJECT_CLASS_COVERAGE'::text, 'parameter-acls'::text, ''::text, ''::text, ''::text, 'zero-v1'::text, false, '{}'::jsonb::text),
		('OBJECT_CLASS_COVERAGE'::text, 'publications'::text, ''::text, ''::text, ''::text, 'zero-v1'::text, false, '{}'::jsonb::text),
		('OBJECT_CLASS_COVERAGE'::text, 'subscriptions'::text, ''::text, ''::text, ''::text, 'zero-v1'::text, false, '{}'::jsonb::text),
		('OBJECT_CLASS_COVERAGE'::text, 'tablespaces'::text, ''::text, ''::text, ''::text, 'pg-default-pg-global-default-acl-v1'::text, false, '{}'::jsonb::text),
		('OBJECT_CLASS_COVERAGE'::text, 'types-domains'::text, ''::text, ''::text, ''::text, 'approved-extension-derived-only-v1'::text, false, '{}'::jsonb::text)
),
authorization_graph AS (
	SELECT * FROM role_vertex
	UNION ALL SELECT * FROM membership_edge
	UNION ALL SELECT * FROM role_setting
	UNION ALL SELECT * FROM database_owner
	UNION ALL SELECT * FROM database_acl
	UNION ALL SELECT * FROM schema_owner
	UNION ALL SELECT * FROM schema_acl
	UNION ALL SELECT * FROM relation_owner
	UNION ALL SELECT * FROM relation_acl
	UNION ALL SELECT * FROM column_acl
	UNION ALL SELECT * FROM function_owner
	UNION ALL SELECT * FROM function_acl
	UNION ALL SELECT * FROM default_acl
	UNION ALL SELECT * FROM rls_policy
	UNION ALL SELECT * FROM object_class_inventory
	UNION ALL SELECT * FROM object_class_refusal
	UNION ALL SELECT * FROM object_class_coverage
)
SELECT
	edge_kind,
	object_identity,
	sub_identity,
	grantor,
	grantee,
	privilege_type,
	is_grantable,
	metadata
FROM authorization_graph
ORDER BY
	edge_kind,
	object_identity,
	sub_identity,
	grantor,
	grantee,
	privilege_type,
	is_grantable,
	metadata`
}

// This is one bounded refusal predicate only: it detects a PAID projection
// whose already-allocated confirmed authority no longer equals the Invoice.
// It does NOT detect SQL088's second, still-unallocated V2/V3 transfer and is
// never sufficient for a stop receipt. schema56UnallocatedAuthorityRefusalSQL
// is a separate minimum anti-join, and the zero compiled manifest keeps both
// predicates from being treated as a complete business audit.
func schema56BusinessRefusalSQL() string {
	return `
SELECT count(*)::bigint
FROM payments.invoices AS invoice
LEFT JOIN LATERAL (
    SELECT
        count(*)::bigint AS allocation_count,
        COALESCE(sum(allocation.allocated_amount_atomic), 0::numeric) AS total_atomic
    FROM payments.payment_allocations AS allocation
    JOIN chain.blockchain_transactions AS transaction
      ON transaction.id = allocation.blockchain_transaction_id
    WHERE allocation.invoice_id = invoice.id
      AND allocation.status = 'CONFIRMED'
      AND transaction.transaction_status = 'SUCCESS'
      AND transaction.confirmation_status = 'CONFIRMED'
      AND transaction.finality_status = 'SATISFIED'
) AS authority ON true
WHERE invoice.status = 'PAID'
  AND (
      authority.allocation_count = 0
      OR authority.total_atomic <> invoice.expected_amount_atomic
      OR authority.total_atomic <> invoice.received_amount_atomic
      OR authority.total_atomic <> invoice.confirmed_amount_atomic
  )`
}

func schema56UnallocatedAuthorityRefusalSQL() string {
	return `
WITH candidate_invoice_transaction AS (
	SELECT invoice.id AS invoice_id, transaction.id AS transaction_id
	FROM payments.invoices AS invoice
	JOIN chain.blockchain_transactions AS transaction
	  ON transaction.chain_asset_id = invoice.chain_asset_id
	 AND transaction.to_address_canonical = invoice.payment_address_canonical
	 AND transaction.block_timestamp BETWEEN invoice.created_at AND invoice.matching_until
	WHERE transaction.transaction_status = 'SUCCESS'
	  AND transaction.confirmation_status = 'CONFIRMED'
	  AND transaction.finality_status = 'SATISFIED'
	  AND invoice.status IN ('PENDING','PARTIAL','CONFIRMING','PAID','OVERPAID','EXPIRED','CANCELLED','MANUAL_REVIEW')
),
v2_authority AS (
	SELECT candidate.invoice_id, candidate.transaction_id
	FROM candidate_invoice_transaction AS candidate
	JOIN chain.blockchain_transactions AS transaction ON transaction.id = candidate.transaction_id
	JOIN chain.chain_dual_discovery_event_decisions AS decision
	  ON decision.blockchain_transaction_id = transaction.id
	 AND decision.observation_status = 'SHARED'
	JOIN chain.chain_dual_discovery_batches AS batch ON batch.batch_id = decision.batch_id
	WHERE transaction.discovery_contract_version = 2
	  AND batch.chain_asset_id = transaction.chain_asset_id
),
v3_authority AS (
	SELECT candidate.invoice_id, candidate.transaction_id
	FROM candidate_invoice_transaction AS candidate
	JOIN chain.blockchain_transactions AS transaction ON transaction.id = candidate.transaction_id
	JOIN chain.chain_discovery_transaction_provenance_v1 AS provenance
	  ON provenance.blockchain_transaction_id = transaction.id
	 AND provenance.activation_attribution = 'EXACT'
	JOIN chain.chain_discovery_aggregations_v3 AS aggregation
	  ON aggregation.id = provenance.aggregation_id
	 AND aggregation.status = 'COMMITTED'
	JOIN chain.chain_discovery_promotions_v1 AS promotion
	  ON promotion.aggregation_id = aggregation.id
	 AND promotion.status = 'PROMOTED'
	 AND promotion.activation_attestation_id = provenance.activation_attestation_id
	JOIN chain.chain_production_activation_attestations_v1 AS activation
	  ON activation.id = provenance.activation_attestation_id
	JOIN chain.chain_activation_requests_v1 AS activation_request
	  ON activation_request.id = activation.request_id
	 AND activation_request.status = 'ATTESTED'
	LEFT JOIN chain.chain_production_activation_revocations_v1 AS revocation
	  ON revocation.attestation_id = activation.id
	WHERE transaction.discovery_contract_version = 3
	  AND transaction.block_timestamp BETWEEN activation.valid_from AND activation.valid_until
	  AND statement_timestamp() BETWEEN activation.valid_from AND activation.valid_until
	  AND revocation.id IS NULL
),
authoritative_money AS (
	SELECT invoice_id, transaction_id FROM v2_authority
	UNION
	SELECT invoice_id, transaction_id FROM v3_authority
)
SELECT count(*)::bigint
FROM authoritative_money AS authority
WHERE NOT EXISTS (
	SELECT 1
	FROM payments.payment_allocations AS allocation
	WHERE allocation.blockchain_transaction_id = authority.transaction_id
)`
}

// schema56CanonicalRowsSHA256 is a deterministic, ambiguity-free encoding for
// query output: row count, column count and every UTF-8 cell are length
// prefixed. SQL NULL must be represented by a caller-selected sentinel distinct
// from all valid values. A future approved manifest must freeze that sentinel.
func schema56CanonicalRowsSHA256(rows [][]string) [sha256.Size]byte {
	hash := sha256.New()
	var length [8]byte
	binary.BigEndian.PutUint64(length[:], uint64(len(rows)))
	_, _ = hash.Write(length[:])
	for _, row := range rows {
		binary.BigEndian.PutUint64(length[:], uint64(len(row)))
		_, _ = hash.Write(length[:])
		for _, value := range row {
			binary.BigEndian.PutUint64(length[:], uint64(len(value)))
			_, _ = hash.Write(length[:])
			_, _ = hash.Write([]byte(value))
		}
	}
	var result [sha256.Size]byte
	copy(result[:], hash.Sum(nil))
	return result
}

var (
	schema56QualifiedIdentifierPattern = regexp.MustCompile(
		`^[a-z_][a-z0-9_]*\.[a-z_][a-z0-9_]*$`,
	)
	schema56RegprocedurePattern = regexp.MustCompile(
		`^[a-z_][a-z0-9_]*\.[a-z_][a-z0-9_]*\([a-z0-9_, ]*\)$`,
	)
	schema56RoleNamePattern = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,62}$`)
)

func schema56SortedQuotedRoles(roles []string) ([]string, error) {
	unique := make(map[string]struct{}, len(roles))
	for _, role := range roles {
		if role == "w2cpay_owner" || role == "w2cpay_table_owner" ||
			role == "w2cpay_state_owner" || role == "PUBLIC" {
			return nil, fmt.Errorf(
				"%w: forbidden revoke grantee %q",
				ErrSchema56PostgresPreflightInventory,
				role,
			)
		}
		quoted, err := schema56QuoteIdentifier(role)
		if err != nil {
			return nil, err
		}
		unique[quoted] = struct{}{}
	}
	result := make([]string, 0, len(unique))
	for quoted := range unique {
		result = append(result, quoted)
	}
	sort.Strings(result)
	return result, nil
}

func schema56QuoteIdentifier(value string) (string, error) {
	if !schema56RoleNamePattern.MatchString(value) {
		return "", fmt.Errorf(
			"%w: unsafe PostgreSQL identifier %q",
			ErrSchema56PostgresPreflightInventory,
			value,
		)
	}
	return `"` + strings.ReplaceAll(value, `"`, `""`) + `"`, nil
}

func schema56SQLString(value string) string {
	return `'` + strings.ReplaceAll(value, `'`, `''`) + `'`
}
