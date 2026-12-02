package migration

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"os"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestSchema56PostgresPreflightImplementsHookButIsNotCompiled(t *testing.T) {
	var hook targetForwardPreflight = newSchema56PostgresPreflight(nil)
	if hook == nil {
		t.Fatal("schema56 PostgreSQL preflight constructor returned nil")
	}
	if _, exists := compiledCandidateTargetDescriptors()[schema56PreflightTarget]; exists {
		t.Fatal("schema56 descriptor was compiled by an unapproved preflight slice")
	}
	built, err := compiledTargetForwardPreflights(nil)
	if err != nil || len(built) != 0 {
		t.Fatalf("compiled preflights=%v error=%v; want no target hooks", built, err)
	}
}

func TestSchema56PostgresPreflightPrepareFailsBeforeDatabaseAccess(t *testing.T) {
	hook := newSchema56PostgresPreflight(nil)
	receipt, err := hook.Prepare(context.Background(), forwardPreflightInput{
		Current:    schema56PreflightCurrent,
		Target:     schema56PreflightTarget,
		Authorized: schema56PreflightTarget,
		Candidate:  true,
	})
	if !errors.Is(err, ErrSchema56PostgresPreflightNotApproved) {
		t.Fatalf("prepare error = %v", err)
	}
	if receipt != (forwardStopReceipt{}) {
		t.Fatalf("unapproved preflight returned receipt %#v", receipt)
	}
}

func TestSchema56PostgresPreflightNeverVerifiesUnapprovedReceipt(t *testing.T) {
	hook := newSchema56PostgresPreflight(nil)
	receipt := forwardStopReceipt{
		Current:         schema56PreflightCurrent,
		Target:          schema56PreflightTarget,
		StopStateSHA256: sha256.Sum256([]byte("stop")),
		CatalogSHA256:   sha256.Sum256([]byte("catalog")),
		BusinessSHA256:  sha256.Sum256([]byte("business")),
	}
	for _, phase := range []forwardPreflightPhase{
		forwardPreflightBeforeDirtyMarker,
		forwardPreflightBeforeCleanMarker,
	} {
		if err := hook.VerifyCommittedStop(
			context.Background(), receipt, phase,
		); !errors.Is(err, ErrSchema56PostgresPreflightNotApproved) {
			t.Fatalf("phase %d verify error = %v", phase, err)
		}
	}
}

func TestSchema56PostgresPreflightRejectsWrongTargetAndContext(t *testing.T) {
	hook := newSchema56PostgresPreflight(nil)
	_, err := hook.Prepare(context.Background(), forwardPreflightInput{
		Current:    schema56PreflightCurrent,
		Target:     schema56PreflightTarget + 1,
		Authorized: schema56PreflightTarget + 1,
		Candidate:  true,
	})
	if !errors.Is(err, ErrSchema56PostgresPreflightInput) {
		t.Fatalf("wrong-target error = %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = hook.Prepare(ctx, forwardPreflightInput{
		Current:    schema56PreflightCurrent,
		Target:     schema56PreflightTarget,
		Authorized: schema56PreflightTarget,
		Candidate:  true,
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled prepare error = %v", err)
	}
	if err := hook.VerifyCommittedStop(
		context.Background(),
		validForwardStopReceipt(schema56PreflightCurrent, schema56PreflightTarget),
		forwardPreflightPhase(99),
	); !errors.Is(err, ErrSchema56PostgresPreflightInput) {
		t.Fatalf("invalid phase error = %v", err)
	}
}

func TestSchema56PostgresPreflightInventoryIsExactAndUnique(t *testing.T) {
	if err := validateSchema56PreflightInventory(); err != nil {
		t.Fatal(err)
	}
	capabilities := schema56WriterCapabilitiesInventory()
	fixedLogins := schema56FixedWriterLoginInventory()
	writerFunctions := schema56MinimumWriterFunctionABI()
	protectedRelations := schema56ProtectedRelationInventory()
	if got := len(capabilities); got != 19 {
		t.Fatalf("writer capabilities = %d; want 19", got)
	}
	if got := len(fixedLogins); got != 5 {
		t.Fatalf("fixed writer logins = %d; want 5", got)
	}
	if got := len(writerFunctions); got != 53 {
		t.Fatalf("minimum writer/defensive ABI = %d; want 53", got)
	}
	sealed := 0
	for _, function := range writerFunctions {
		if function.SealOnly {
			sealed++
		}
	}
	if sealed != 4 {
		t.Fatalf("defensive sealed functions = %d; want 4", sealed)
	}
	if got := len(protectedRelations); got != 70 {
		t.Fatalf("protected relations = %d; want 70", got)
	}
	functionIdentity := make(map[string]struct{}, len(writerFunctions))
	for _, function := range writerFunctions {
		functionIdentity[function.Identity] = struct{}{}
	}
	for _, required := range []string{
		"pricing.prepare_payment_intent_quote_candidate_v1(uuid,uuid,bigint,bigint,varchar,numeric,varchar,varchar)",
		"payments.claim_payment_intent_v1(uuid,uuid,uuid,bigint,bigint,bigint,varchar,bytea,character,uuid,integer)",
		"payments.mark_payment_intent_retryable_v1(uuid,bytea,character,uuid,bigint,varchar)",
		"webhook.admin_request_endpoint_verification_v2(uuid,varchar,uuid,uuid,bigint,bytea,bytea,bytea,bytea,integer,integer,uuid,uuid,text,varchar,bytea,bytea,bytea,bytea,inet,varchar)",
		"webhook.complete_endpoint_verification_v2(uuid,uuid,bigint,uuid,bigint,bytea,bytea,bytea,inet,inet)",
	} {
		if _, exists := functionIdentity[required]; !exists {
			t.Fatalf("minimum writer ABI missing %q", required)
		}
	}
	relationIdentity := make(map[string]struct{}, len(protectedRelations))
	for _, relation := range protectedRelations {
		relationIdentity[relation] = struct{}{}
	}
	for _, required := range []string{
		"infra.system_settings",
		"wallet.wallet_verification_challenges",
	} {
		if _, exists := relationIdentity[required]; !exists {
			t.Fatalf("protected relation inventory missing %q", required)
		}
	}
}

func TestSchema56WriterRosterDiscoveryIsCatalogDerivedAndStatusAgnostic(
	t *testing.T,
) {
	query := schema56ResolveWriterRosterSQL()
	for _, required := range []string{
		"WITH RECURSIVE",
		"pg_catalog.pg_auth_members",
		"role.rolcanlogin",
		"chain.chain_finality_attestor_principals",
		"chain.chain_discovery_collector_bindings_v3",
		"chain.chain_discovery_aggregator_bindings_v3",
		"chain.chain_discovery_promoter_bindings_v1",
		"chain.chain_discovery_recovery_principals_v2",
		"chain.chain_activation_principals_v1",
		"chain.chain_activation_revoker_bindings_v1",
		"chain.chain_activation_impact_principals_v1",
		"^w2cpay_finality_[a-z0-9_]{1,48}_login$",
		"catalog_login_domain_requires_manifest_classification",
		"'CAPABILITY'::text AS identity_kind",
		"capability_manifest",
	} {
		if !strings.Contains(query, required) {
			t.Fatalf("roster query missing %q", required)
		}
	}
	for _, capability := range schema56WriterCapabilitiesInventory() {
		if !strings.Contains(query, capability.Role) {
			t.Fatalf("roster query missing capability %q", capability.Role)
		}
	}
	for _, login := range schema56FixedWriterLoginInventory() {
		if !strings.Contains(query, login) {
			t.Fatalf("roster query missing fixed LOGIN %q", login)
		}
	}
	if count := strings.Count(query, "WHERE edge.inherit_option OR edge.set_option"); count != 2 {
		t.Fatalf("roster effective-membership filters=%d, want 2", count)
	}
	if strings.Contains(strings.ToLower(query), "where status") {
		t.Fatal("roster discovery incorrectly treats business status as an ACL fence")
	}
}

func TestSchema56BusinessLockStatementsPreserveGlobalOrder(t *testing.T) {
	statements, err := schema56BusinessLockStatements()
	if err != nil {
		t.Fatal(err)
	}
	protectedRelations := schema56ProtectedRelationInventory()
	if len(statements) != len(protectedRelations) {
		t.Fatalf("lock statements = %d; want %d", len(statements), len(protectedRelations))
	}
	for index, relation := range protectedRelations {
		want := "LOCK TABLE " + relation + " IN SHARE ROW EXCLUSIVE MODE"
		if statements[index] != want {
			t.Fatalf("lock %d = %q; want %q", index, statements[index], want)
		}
	}
	assertSchema56RelationOrder(t,
		"chain.blockchain_transactions",
		"payments.invoice_amount_reservations",
		"wallet.wallets",
		"payments.payment_intents",
		"payments.invoices",
		"payments.payment_allocations",
		"payments.payment_reconciliation_findings",
		"webhook.delivery_attempts",
		"infra.outbox_events",
		"fulfillment.holds",
		"payments.invoice_status_history",
		"audit.audit_logs",
	)
}

func TestSchema56AdmissionFenceOrdersNOLOGINBeforeCONNECT(t *testing.T) {
	statements, err := schema56AdmissionFenceStatements(
		"w2cpay",
		[]string{"w2cpay_worker_login", "w2cpay_api_login"},
	)
	if err != nil {
		t.Fatal(err)
	}
	if statements[0] != `ALTER ROLE "w2cpay_owner" NOLOGIN VALID UNTIL 'infinity' PASSWORD NULL` {
		t.Fatalf("first fence statement = %q", statements[0])
	}
	joinedStatements := strings.Join(statements, "\n")
	for _, required := range []string{
		`ALTER ROLE "w2cpay_owner" RESET ALL`,
		`ALTER ROLE "w2cpay_owner" IN DATABASE "w2cpay" RESET ALL`,
		`ALTER ROLE "w2cpay_api" NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS CONNECTION LIMIT -1 VALID UNTIL 'infinity' PASSWORD NULL`,
		`ALTER ROLE "w2cpay_api" RESET ALL`,
		`ALTER ROLE "w2cpay_api" IN DATABASE "w2cpay" RESET ALL`,
		`ALTER ROLE "w2cpay_api_login" NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS CONNECTION LIMIT -1 VALID UNTIL 'infinity' PASSWORD NULL`,
		`ALTER ROLE "w2cpay_api_login" RESET ALL`,
		`ALTER ROLE "w2cpay_api_login" IN DATABASE "w2cpay" RESET ALL`,
	} {
		if !strings.Contains(joinedStatements, required) {
			t.Fatalf("admission fence missing %q", required)
		}
	}
	connect := statements[len(statements)-1]
	for _, required := range []string{
		`REVOKE CONNECT ON DATABASE "w2cpay" FROM PUBLIC`,
		`"w2cpay_api_login"`,
		`"w2cpay_worker_login"`,
		`"w2cpay_matcher"`,
	} {
		if !strings.Contains(connect, required) {
			t.Fatalf("CONNECT fence missing %q: %s", required, connect)
		}
	}
	if _, err := schema56AdmissionFenceStatements(
		"w2cpay;DROP DATABASE w2cpay",
		[]string{"w2cpay_api_login"},
	); !errors.Is(err, ErrSchema56PostgresPreflightInventory) {
		t.Fatalf("unsafe database error = %v", err)
	}
}

func TestSchema56BackendTerminationIsBoundAndExcludesControlSession(t *testing.T) {
	query, err := schema56TerminateWriterBackendsSQL([]string{
		"w2cpay_worker_login",
		"w2cpay_api_login",
		"w2cpay_api_login",
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, required := range []string{
		"pg_catalog.pg_terminate_backend(activity.pid)",
		"activity.pid <> pg_catalog.pg_backend_pid()",
		"remaining_backends",
		"('w2cpay_api_login')",
		"('w2cpay_worker_login')",
	} {
		if !strings.Contains(query, required) {
			t.Fatalf("termination query missing %q", required)
		}
	}
	if strings.Count(query, "('w2cpay_api_login')") != 1 {
		t.Fatal("termination query did not deduplicate writer LOGINs")
	}
}

func TestSchema56FullDatabaseIsolationBindsExactControlSessions(t *testing.T) {
	firstStart := time.Date(2026, 8, 3, 1, 2, 3, 4, time.UTC)
	secondStart := firstStart.Add(time.Second)
	query, arguments, err := schema56TerminateNonControlBackendsSQL(
		[]schema56ControlSessionIdentity{
			{PID: 101, BackendStart: firstStart},
			{PID: 202, BackendStart: secondStart},
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	for _, required := range []string{
		"($1::integer,$2::timestamptz)",
		"($3::integer,$4::timestamptz)",
		"allowed.backend_start = activity.backend_start",
		"activity.datname = current_database()",
		"pg_catalog.pg_terminate_backend(target.pid)",
		"remaining_non_control_backends",
	} {
		if !strings.Contains(query, required) {
			t.Fatalf("database drain query missing %q", required)
		}
	}
	wantArguments := []any{int64(101), firstStart, int64(202), secondStart}
	if !reflect.DeepEqual(arguments, wantArguments) {
		t.Fatalf("drain arguments = %#v; want %#v", arguments, wantArguments)
	}
	if _, _, err := schema56TerminateNonControlBackendsSQL(
		[]schema56ControlSessionIdentity{{PID: 101}},
	); !errors.Is(err, ErrSchema56PostgresPreflightInventory) {
		t.Fatalf("zero backend_start error = %v", err)
	}
	if _, _, err := schema56TerminateNonControlBackendsSQL(
		[]schema56ControlSessionIdentity{
			{PID: 101, BackendStart: firstStart},
			{PID: 101, BackendStart: firstStart},
		},
	); !errors.Is(err, ErrSchema56PostgresPreflightInventory) {
		t.Fatalf("duplicate control identity error = %v", err)
	}
	hazards := schema56DatabaseIsolationHazardSQL()
	for _, required := range []string{
		"pg_catalog.pg_prepared_xacts",
		"pg_catalog.pg_replication_slots",
		"pg_catalog.pg_subscription",
		"logical_apply_backends",
	} {
		if !strings.Contains(hazards, required) {
			t.Fatalf("database isolation hazards missing %q", required)
		}
	}
}

func TestSchema56ClusterControlDisablesButNeverEnablesTargetDatabase(t *testing.T) {
	statement, err := schema56DisableTargetDatabaseConnectionsSQL("w2cpay")
	if err != nil {
		t.Fatal(err)
	}
	if statement != `ALTER DATABASE "w2cpay" ALLOW_CONNECTIONS false` {
		t.Fatalf("disable statement = %q", statement)
	}
	if strings.Contains(
		strings.ToLower(schema56TargetDatabaseConnectionStateSQL()),
		"allow_connections true",
	) {
		t.Fatal("connection-state verification contains implicit re-admission")
	}
	if _, err := schema56DisableTargetDatabaseConnectionsSQL(
		"w2cpay; DROP DATABASE w2cpay",
	); !errors.Is(err, ErrSchema56PostgresPreflightInventory) {
		t.Fatalf("unsafe target database error = %v", err)
	}
}

func TestSchema56WriterRevokesCoverLegacyV2AndDirectDML(t *testing.T) {
	statements, err := schema56WriterRevokeStatements(
		[]string{"w2cpay_api_login"},
		[]string{"unexpected_runtime_role"},
	)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := len(statements),
		len(schema56MinimumWriterFunctionABI())+len(schema56ProtectedRelationInventory()); got != want {
		t.Fatalf("revoke statements = %d; want %d", got, want)
	}
	joined := strings.Join(statements, "\n")
	for _, required := range []string{
		"REVOKE EXECUTE ON FUNCTION chain.list_tron_discovery_targets_v2",
		"REVOKE EXECUTE ON FUNCTION chain.claim_tron_discovery_window_v2",
		"REVOKE EXECUTE ON FUNCTION chain.commit_tron_discovery_window_v2",
		"REVOKE EXECUTE ON FUNCTION chain.fail_tron_discovery_window_v2",
		"REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON TABLE payments.invoices",
		"FROM PUBLIC",
		`"w2cpay_api_login"`,
		`"unexpected_runtime_role"`,
	} {
		if !strings.Contains(joined, required) {
			t.Fatalf("revoke SQL missing %q", required)
		}
	}
	if strings.Contains(joined, "GRANT ") {
		t.Fatal("stopped-safe builder emitted a capability grant")
	}
	if _, err := schema56WriterRevokeStatements(
		nil, []string{"w2cpay_owner"},
	); !errors.Is(err, ErrSchema56PostgresPreflightInventory) {
		t.Fatalf("owner revoke error = %v", err)
	}
}

func TestSchema56InventoryQueriesBindExactCatalogObjects(t *testing.T) {
	functionQuery := schema56FunctionInventorySQL()
	for _, required := range []string{
		"pg_catalog.to_regprocedure(identity)",
		"(resolved.oid::oid)::text",
		"AS canonical_identity",
		"pg_catalog.pg_get_function_identity_arguments(routine.oid)",
		"pg_catalog.pg_get_functiondef(resolved.oid)",
		"routine.prosecdef",
		"pg_catalog.to_jsonb(routine.proconfig)::text",
		"AS canonical_config",
		"routine.proacl",
		"payments.process_finalized_tron_cumulative_matches_v2(integer)",
	} {
		if !strings.Contains(functionQuery, required) {
			t.Fatalf("function inventory missing %q", required)
		}
	}
	relationQuery := schema56RelationACLInventorySQL()
	for _, required := range []string{
		"pg_catalog.to_regclass(expected.identity)",
		"pg_catalog.format('%I.%I', namespace.nspname, class.relname)",
		"class.relrowsecurity",
		"class.relforcerowsecurity",
		"pg_catalog.jsonb_agg",
		"pg_catalog.jsonb_build_array",
		"pg_catalog.aclexplode",
		"pg_catalog.acldefault('r', class.relowner)",
		"ORDER BY grantor.rolname",
	} {
		if !strings.Contains(relationQuery, required) {
			t.Fatalf("relation inventory missing %q", required)
		}
	}
	functionACLQuery := schema56FunctionACLGranteeDiscoverySQL()
	for _, required := range []string{
		"pg_catalog.aclexplode",
		"pg_catalog.acldefault('f'",
		"pg_catalog.has_function_privilege",
		"effective_through_membership",
	} {
		if !strings.Contains(functionACLQuery, required) {
			t.Fatalf("function ACL discovery missing %q", required)
		}
	}
	liveFunctionQuery := schema56LiveFunctionExecutionDiscoverySQL()
	for _, required := range []string{
		"pg_catalog.pg_get_function_identity_arguments(routine.oid)",
		"namespace.nspname !~ '^pg_'",
		"pg_catalog.aclexplode",
		"pg_catalog.has_function_privilege",
		"function.prosecdef",
	} {
		if !strings.Contains(liveFunctionQuery, required) {
			t.Fatalf("live function discovery missing %q", required)
		}
	}
	relationDMLQuery := schema56RelationDMLGranteeDiscoverySQL()
	for _, required := range []string{
		"pg_catalog.aclexplode",
		"pg_catalog.has_table_privilege",
		"('INSERT'),('UPDATE'),('DELETE'),('TRUNCATE')",
		"effective_through_membership",
	} {
		if !strings.Contains(relationDMLQuery, required) {
			t.Fatalf("relation DML discovery missing %q", required)
		}
	}
	liveRelationQuery := schema56LiveRelationDMLDiscoverySQL()
	for _, required := range []string{
		"class.relkind IN ('r','p')",
		"namespace.nspname !~ '^pg_'",
		"pg_catalog.format('%I.%I', namespace.nspname, class.relname)",
		"pg_catalog.has_table_privilege",
		"('INSERT'),('UPDATE'),('DELETE'),('TRUNCATE')",
	} {
		if !strings.Contains(liveRelationQuery, required) {
			t.Fatalf("live relation DML discovery missing %q", required)
		}
	}
	columnSequenceQuery := schema56ColumnSequenceDefaultACLInventorySQL()
	for _, required := range []string{
		"pg_catalog.format('%I.%I', namespace.nspname, class.relname)",
		"class.relkind IN ('r','p','v','m','S','f')",
		"attribute.attacl",
		"sequence.relkind = 'S'",
		"pg_catalog.pg_default_acl",
		"w2cpay_state_owner",
	} {
		if !strings.Contains(columnSequenceQuery, required) {
			t.Fatalf("column/sequence/default ACL inventory missing %q", required)
		}
	}
	admissionQuery := schema56DatabaseAdmissionInventorySQL()
	for _, required := range []string{
		"pg_catalog.has_database_privilege",
		"effective_connect",
		"pg_catalog.jsonb_agg",
		"pg_catalog.jsonb_build_array",
		"pg_catalog.aclexplode",
		"pg_catalog.acldefault('d', database.datdba)",
		"canonical_database_acl",
	} {
		if !strings.Contains(admissionQuery, required) {
			t.Fatalf("database admission inventory missing %q", required)
		}
	}
	principalQuery := schema56MigrationPrincipalCapabilitySQL()
	for _, required := range []string{
		"role.rolsuper",
		"database.datdba = role.oid",
		"pg_catalog.pg_terminate_backend(integer,bigint)",
		"role.rolname = session_user",
	} {
		if !strings.Contains(principalQuery, required) {
			t.Fatalf("migration-principal inventory missing %q", required)
		}
	}
	authorizationGraphQuery := schema56AuthorizationGraphInventorySQL()
	for _, required := range []string{
		"pg_catalog.pg_auth_members",
		"edge.inherit_option",
		"edge.set_option",
		"pg_catalog.pg_db_role_setting",
		"pg_catalog.acldefault('d'",
		"pg_catalog.acldefault('n'",
		"'COLUMN_ACL'::text",
		"'SEQUENCE_ACL'",
		"pg_catalog.pg_default_acl",
		"pg_catalog.pg_policy",
		"database.datallowconn",
		"role.rolname !~ '^pg_'",
		"pg_catalog.pg_type",
		"pg_catalog.pg_language",
		"pg_catalog.pg_parameter_acl",
		"pg_catalog.pg_tablespace",
		"pg_catalog.pg_foreign_data_wrapper",
		"pg_catalog.pg_foreign_server",
		"pg_catalog.pg_user_mappings",
		"pg_catalog.pg_largeobject_metadata",
		"pg_catalog.pg_extension",
		"pg_catalog.pg_publication_namespace",
		"pg_catalog.pg_publication_rel",
		"pg_catalog.pg_subscription",
		"'OBJECT_CLASS_COVERAGE'::text",
		"'OBJECT_CLASS_REFUSAL'::text",
		"'approved-extension-derived-only-v1'::text",
		"'plpgsql-1.0-citext-1.6-pgcrypto-1.3-v1'::text",
		"LEFT JOIN pg_catalog.pg_database AS database ON database.oid = setting.setdatabase",
	} {
		if !strings.Contains(authorizationGraphQuery, required) {
			t.Fatalf("authorization-graph inventory missing %q", required)
		}
	}
	if strings.Contains(authorizationGraphQuery, "pg_catalog.pg_user_mapping AS") {
		t.Fatal("authorization-graph inventory regained superuser-only pg_user_mapping access")
	}
	if strings.Contains(authorizationGraphQuery, "AND (setting.setdatabase = 0 OR setting.setdatabase") {
		t.Fatal("authorization graph still hides other-database role settings")
	}
	for _, forbidden := range []string{
		"subconninfo",
		"mapping.umoptions::text",
		"server.srvoptions::text",
		"wrapper.fdwoptions::text",
	} {
		if strings.Contains(authorizationGraphQuery, forbidden) {
			t.Fatalf("authorization-graph inventory exposes sensitive option material %q", forbidden)
		}
	}
}

func TestSchema56AdmissionAssertionIncludesOwnerAndPreparedXactRefusals(
	t *testing.T,
) {
	query := schema56BaseAdmissionAssertionSQL()
	for _, required := range []string{
		"current_setting('server_version_num')",
		"pg_catalog.pg_is_in_recovery()",
		"current_setting('transaction_read_only') = 'off'",
		"current_database() = $1::name",
		"public.schema_migrations",
		"pg_catalog.pg_backend_pid()",
		"backend_start",
		"rolname = 'w2cpay_owner'",
		"pg_catalog.pg_prepared_xacts",
	} {
		if !strings.Contains(query, required) {
			t.Fatalf("base assertion query missing %q", required)
		}
	}
}

func TestSchema56BusinessRefusalCatchesPaidWithoutExactAuthority(t *testing.T) {
	query := schema56BusinessRefusalSQL()
	for _, required := range []string{
		"invoice.status = 'PAID'",
		"allocation.status = 'CONFIRMED'",
		"transaction.transaction_status = 'SUCCESS'",
		"transaction.confirmation_status = 'CONFIRMED'",
		"transaction.finality_status = 'SATISFIED'",
		"authority.allocation_count = 0",
		"authority.total_atomic <> invoice.expected_amount_atomic",
		"authority.total_atomic <> invoice.received_amount_atomic",
		"authority.total_atomic <> invoice.confirmed_amount_atomic",
	} {
		if !strings.Contains(query, required) {
			t.Fatalf("business refusal query missing %q", required)
		}
	}
	authorityQuery := schema56UnallocatedAuthorityRefusalSQL()
	for _, required := range []string{
		"transaction.transaction_status = 'SUCCESS'",
		"transaction.confirmation_status = 'CONFIRMED'",
		"transaction.finality_status = 'SATISFIED'",
		"decision.observation_status = 'SHARED'",
		"transaction.discovery_contract_version = 2",
		"aggregation.status = 'COMMITTED'",
		"promotion.status = 'PROMOTED'",
		"activation_request.status = 'ATTESTED'",
		"revocation.id IS NULL",
		"transaction.discovery_contract_version = 3",
		"transaction.to_address_canonical = invoice.payment_address_canonical",
		"transaction.block_timestamp BETWEEN invoice.created_at AND invoice.matching_until",
		"NOT EXISTS",
		"allocation.blockchain_transaction_id = authority.transaction_id",
	} {
		if !strings.Contains(authorityQuery, required) {
			t.Fatalf("unallocated-authority refusal missing %q", required)
		}
	}
}

func TestSchema56InventoriesReturnFreshCopies(t *testing.T) {
	capabilities := schema56WriterCapabilitiesInventory()
	capabilities[0].Role = "tampered"
	if schema56WriterCapabilitiesInventory()[0].Role != "w2cpay_api" {
		t.Fatal("capability inventory shares mutable package state")
	}
	logins := schema56FixedWriterLoginInventory()
	logins[0] = "tampered"
	if schema56FixedWriterLoginInventory()[0] != "w2cpay_api_login" {
		t.Fatal("LOGIN inventory shares mutable package state")
	}
	functions := schema56MinimumWriterFunctionABI()
	functions[0].Identity = "tampered"
	if schema56MinimumWriterFunctionABI()[0].Identity !=
		"payments.cancel_unfunded_invoice(uuid,bigint,uuid,text)" {
		t.Fatal("function inventory shares mutable package state")
	}
	relations := schema56ProtectedRelationInventory()
	relations[0] = "tampered"
	if schema56ProtectedRelationInventory()[0] != "chain.chain_assets" {
		t.Fatal("relation inventory shares mutable package state")
	}
}

func TestSchema56CanonicalRowsEncodingIsUnambiguous(t *testing.T) {
	left := schema56CanonicalRowsSHA256([][]string{{"ab", "c"}})
	right := schema56CanonicalRowsSHA256([][]string{{"a", "bc"}})
	if left == right {
		t.Fatal("length-delimited canonical rows collided on column boundaries")
	}
	rowBoundary := schema56CanonicalRowsSHA256([][]string{{"a"}, {"b"}})
	oneRow := schema56CanonicalRowsSHA256([][]string{{"a", "b"}})
	if rowBoundary == oneRow {
		t.Fatal("length-delimited canonical rows collided on row boundaries")
	}
	if left != schema56CanonicalRowsSHA256([][]string{{"ab", "c"}}) {
		t.Fatal("canonical row hash is not deterministic")
	}
}

func TestSchema56ManifestRequiresFourNonZeroReviewedDigests(t *testing.T) {
	if err := validateSchema56CompiledManifest(schema56CompiledManifest{}); !errors.Is(err, ErrSchema56PostgresPreflightNotApproved) {
		t.Fatalf("empty manifest error = %v", err)
	}
	digest := sha256.Sum256([]byte("review fixture"))
	manifest := schema56CompiledManifest{
		Version:                               schema56PreflightManifestVersion,
		BaseCatalogContractSHA256:             digest,
		BaseBusinessAuditContractSHA256:       digest,
		TargetCatalogContractSHA256:           digest,
		TargetBusinessTransformContractSHA256: digest,
	}
	if err := validateSchema56CompiledManifest(manifest); err != nil {
		t.Fatalf("complete manifest validation: %v", err)
	}
}

func TestSchema56InjectedDatabaseCloseDoesNotStealRunnerPool(t *testing.T) {
	hook := newSchema56PostgresPreflight(&sqlDBSentinel).(*schema56PostgresPreflight)
	if err := hook.Close(); err != nil {
		t.Fatal(err)
	}
	if err := hook.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestSchema56ReadOnlyBuildersPostgresIntegration(t *testing.T) {
	databaseURL := strings.TrimSpace(os.Getenv(
		"W2CPAY_SCHEMA56_CLEAN55_TEST_DATABASE_URL",
	))
	if databaseURL == "" {
		t.Skip("set W2CPAY_SCHEMA56_CLEAN55_TEST_DATABASE_URL for clean55 PostgreSQL smoke")
	}
	database, err := sql.Open("pgx", databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if closeErr := database.Close(); closeErr != nil {
			t.Errorf("close PostgreSQL smoke database: %v", closeErr)
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if err := database.PingContext(ctx); err != nil {
		t.Fatal(err)
	}
	var databaseName string
	if err := database.QueryRowContext(ctx, `SELECT current_database()`).Scan(
		&databaseName,
	); err != nil {
		t.Fatal(err)
	}
	queries := []struct {
		name      string
		query     string
		arguments []any
	}{
		{name: "roster", query: schema56ResolveWriterRosterSQL()},
		{name: "base", query: schema56BaseAdmissionAssertionSQL(), arguments: []any{databaseName}},
		{name: "owner sessions", query: schema56OwnerSessionInventorySQL()},
		{name: "function catalog", query: schema56FunctionInventorySQL()},
		{name: "relation catalog", query: schema56RelationACLInventorySQL()},
		{name: "function ACL", query: schema56FunctionACLGranteeDiscoverySQL()},
		{name: "live function execution", query: schema56LiveFunctionExecutionDiscoverySQL()},
		{name: "relation DML", query: schema56RelationDMLGranteeDiscoverySQL()},
		{name: "live relation DML", query: schema56LiveRelationDMLDiscoverySQL()},
		{name: "column sequence default ACL", query: schema56ColumnSequenceDefaultACLInventorySQL()},
		{name: "database admission", query: schema56DatabaseAdmissionInventorySQL()},
		{name: "migration principal", query: schema56MigrationPrincipalCapabilitySQL(), arguments: []any{databaseName}},
		{name: "authorization graph", query: schema56AuthorizationGraphInventorySQL()},
		{name: "isolation hazards", query: schema56DatabaseIsolationHazardSQL()},
		{name: "target connection state", query: schema56TargetDatabaseConnectionStateSQL(), arguments: []any{databaseName}},
		{name: "paid projection mismatch", query: schema56BusinessRefusalSQL()},
	}
	for _, test := range queries {
		t.Run(test.name, func(t *testing.T) {
			if _, err := schema56DrainReadOnlyRows(
				ctx,
				database,
				test.query,
				test.arguments...,
			); err != nil {
				t.Fatal(err)
			}
		})
	}
	var unallocated int64
	if err := database.QueryRowContext(
		ctx,
		schema56UnallocatedAuthorityRefusalSQL(),
	).Scan(&unallocated); err != nil {
		t.Fatalf("unallocated-authority refusal: %v", err)
	}
	if expectedText := strings.TrimSpace(os.Getenv(
		"W2CPAY_SCHEMA56_EXPECT_UNALLOCATED_AUTHORITY",
	)); expectedText != "" {
		expected, parseErr := strconv.ParseInt(expectedText, 10, 64)
		if parseErr != nil {
			t.Fatalf("parse expected unallocated authority: %v", parseErr)
		}
		if unallocated != expected {
			t.Fatalf("unallocated authority = %d; want %d", unallocated, expected)
		}
	}
}

func schema56DrainReadOnlyRows(
	ctx context.Context,
	database *sql.DB,
	query string,
	arguments ...any,
) (int, error) {
	rows, err := database.QueryContext(ctx, query, arguments...)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	columns, err := rows.Columns()
	if err != nil {
		return 0, err
	}
	count := 0
	for rows.Next() {
		values := make([]any, len(columns))
		destinations := make([]any, len(columns))
		for index := range values {
			destinations[index] = &values[index]
		}
		if err := rows.Scan(destinations...); err != nil {
			return count, err
		}
		count++
	}
	return count, rows.Err()
}

// sqlDBSentinel is never opened or queried. It proves that closing a preflight
// constructed from the Runner-owned pool is a no-op; only Open-created pools
// carry owned=true.
var sqlDBSentinel sql.DB

func assertSchema56RelationOrder(t *testing.T, relations ...string) {
	t.Helper()
	protectedRelations := schema56ProtectedRelationInventory()
	positions := make(map[string]int, len(protectedRelations))
	for index, relation := range protectedRelations {
		positions[relation] = index
	}
	previous := -1
	for _, relation := range relations {
		position, exists := positions[relation]
		if !exists {
			t.Fatalf("relation %q is absent", relation)
		}
		if position <= previous {
			t.Fatalf("relation %q at %d is not after prior position %d", relation, position, previous)
		}
		previous = position
	}
}
