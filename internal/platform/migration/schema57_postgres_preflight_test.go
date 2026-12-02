package migration

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

func TestSchema57PostgresPreflightRemainsOutsideCompiledRegistry(t *testing.T) {
	if ReleaseSchemaMax != 54 || IsCompiledCandidateTarget(57) {
		t.Fatalf(
			"release max/compiled target = %d/%t",
			ReleaseSchemaMax,
			IsCompiledCandidateTarget(57),
		)
	}
	if hook := newSchema57PostgresPreflight(nil); hook == nil {
		t.Fatal("schema57 PostgreSQL hook factory returned nil")
	}
}

func TestSchema57PostgresPreflightStateValidationAndPhaseDigests(t *testing.T) {
	state := validSchema57PostgresPreflightState()
	if err := state.validate(false); err != nil {
		t.Fatalf("valid pre-cutover state: %v", err)
	}
	if err := state.validate(true); err != nil {
		t.Fatalf("valid post-cutover state: %v", err)
	}
	if isZeroSHA256(state.fullSHA256()) || isZeroSHA256(state.bindingSHA256()) ||
		isZeroSHA256(state.databaseSHA256()) {
		t.Fatal("valid schema57 state produced a zero digest")
	}
	changed := state
	changed.bindingIdentity += "-changed"
	if changed.bindingSHA256() == state.bindingSHA256() ||
		changed.fullSHA256() == state.fullSHA256() {
		t.Fatal("binding drift did not change the schema57 receipt digests")
	}
	changed = state
	changed.runtimeExecuteExact = false
	if err := changed.validate(true); !errors.Is(
		err,
		ErrSchema57PostgresPreflightState,
	) {
		t.Fatalf("runtime EXECUTE drift error = %v", err)
	}
}

func TestSchema57PostgresPreflightRejectsInvalidCallsBeforeDatabaseUse(
	t *testing.T,
) {
	hook := newSchema57PostgresPreflight(nil)
	if _, err := hook.Prepare(context.Background(), forwardPreflightInput{
		Current:    56,
		Target:     57,
		Authorized: 57,
		Candidate:  true,
	}); !errors.Is(err, ErrSchema57PostgresPreflightInput) {
		t.Fatalf("nil database prepare error = %v", err)
	}
	receipt := forwardStopReceipt{
		Current:         56,
		Target:          57,
		StopStateSHA256: schema57PostgresPreflightHash("stop"),
		CatalogSHA256:   schema57PostgresPreflightHash("catalog"),
		BusinessSHA256:  schema57PostgresPreflightHash("business"),
	}
	if err := hook.VerifyCommittedStop(
		context.Background(),
		receipt,
		forwardPreflightBeforeDirtyMarker,
	); !errors.Is(err, ErrSchema57PostgresPreflightInput) {
		t.Fatalf("nil database verify error = %v", err)
	}
}

func TestSchema57PostgresPreflightSQLBindsExactCutoverSurfaces(t *testing.T) {
	query := schema57PostgresPreflightStateSQL()
	for _, required := range []string{
		"pg_catalog.pg_control_system()",
		"default_transaction_read_only",
		"max_prepared_transactions",
		"public.schema_migrations",
		"pg_catalog.pg_auth_members",
		"pg_catalog.has_database_privilege",
		"pg_catalog.has_schema_privilege",
		"pg_catalog.has_function_privilege",
		"pg_catalog.has_table_privilege",
		"w2cpay_fa_admission_login",
		"w2cpay_fa_fence_consumption_login",
		"w2cpay_fa_exact_paid_workflow_login",
		"payments.process_finalized_tron_exact_matches_v1(integer)",
		"trg_invoice_create_fulfillment_hold",
		"ct_assert_v28_payment_allocation",
		"apply_or_resolve_v28_exact_paid_v1(text,text)",
		"claim_v28_exact_paid_delivery_v1(text,text,uuid,integer)",
		"runtime_health_v1(text)",
	} {
		if !strings.Contains(query, required) {
			t.Fatalf("schema57 preflight SQL missing %q", required)
		}
	}
	for _, forbidden := range []string{
		"ALTER ROLE ",
		"GRANT CONNECT ",
		"REVOKE EXECUTE ",
		"pg_terminate_backend",
		"DISABLE TRIGGER",
	} {
		if strings.Contains(query, forbidden) {
			t.Fatalf("schema57 read-only preflight contains mutation %q", forbidden)
		}
	}
}

func TestSchema57PostgresPreflightPostgresIntegration(t *testing.T) {
	preURL := strings.TrimSpace(os.Getenv(
		"W2CPAY_SCHEMA57_PREFLIGHT_PRE_DATABASE_URL",
	))
	postURL := strings.TrimSpace(os.Getenv(
		"W2CPAY_SCHEMA57_PREFLIGHT_POST_DATABASE_URL",
	))
	if (preURL == "") == (postURL == "") {
		t.Skip("set exactly one Schema57 PG16 pre/post preflight database URL")
	}
	postCutover := postURL != ""
	databaseURL := preURL
	if postCutover {
		databaseURL = postURL
	}
	database, err := sql.Open("pgx", databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if closeErr := database.Close(); closeErr != nil {
			t.Errorf("close PG16 schema57 preflight database: %v", closeErr)
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	preflight := newSchema57PostgresPreflight(database).(*schema57PostgresPreflight)
	state, err := preflight.readState(ctx, postCutover)
	if err != nil {
		t.Fatal(err)
	}
	if err := state.validate(postCutover); err != nil {
		t.Fatal(err)
	}
	t.Logf(
		"SCHEMA57_PREFLIGHT_%s_PG16_OK|%s|%s|%x",
		map[bool]string{false: "PRE", true: "POST"}[postCutover],
		state.databaseName,
		state.clusterSystemID,
		state.bindingSHA256(),
	)
}

func validSchema57PostgresPreflightState() schema57PostgresPreflightState {
	return schema57PostgresPreflightState{
		databaseName:        "w2cpay",
		databaseOID:         "16384",
		clusterSystemID:     "7543210987654321000",
		bindingIdentity:     "admission|principal|ADMISSION|true\nfence|principal|FENCE_CONSUMPTION|true\nworkflow|business|WORKFLOW_AUTHORITY|true",
		migrationStateOK:    true,
		writablePrimary:     true,
		preparedDisabled:    true,
		runtimeRolesExact:   true,
		membershipsEmpty:    true,
		publicDatabaseSafe:  true,
		runtimeDBACLExact:   true,
		runtimeSchemaExact:  true,
		runtimeExecuteExact: true,
		runtimeRelationSafe: true,
		bindingsExact:       true,
		legacyMatcherState:  true,
		legacyTriggerState:  true,
		allocationTrigger:   true,
	}
}
