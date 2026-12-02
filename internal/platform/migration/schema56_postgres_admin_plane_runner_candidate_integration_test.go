package migration

import (
	"context"
	"errors"
	"os"
	"reflect"
	"testing"
	"time"
)

type schema56PostgresAdminPlaneRunnerPG16Preflight struct {
	events *[]string
}

func (preflight *schema56PostgresAdminPlaneRunnerPG16Preflight) Open(
	string,
) (targetForwardPreflight, error) {
	return nil, errors.New("integration preflight cannot be rebound")
}

func (*schema56PostgresAdminPlaneRunnerPG16Preflight) Close() error { return nil }

func (preflight *schema56PostgresAdminPlaneRunnerPG16Preflight) Prepare(
	ctx context.Context,
	input forwardPreflightInput,
) (forwardStopReceipt, error) {
	if _, err := requireProtectedMigrationControlSessions(ctx); err != nil {
		return forwardStopReceipt{}, err
	}
	*preflight.events = append(*preflight.events, "prepare")
	return validForwardStopReceipt(input.Current, input.Target), nil
}

func (preflight *schema56PostgresAdminPlaneRunnerPG16Preflight) VerifyCommittedStop(
	ctx context.Context,
	_ forwardStopReceipt,
	phase forwardPreflightPhase,
) error {
	if _, err := requireProtectedMigrationControlSessions(ctx); err != nil {
		return err
	}
	switch phase {
	case forwardPreflightBeforeDirtyMarker:
		*preflight.events = append(*preflight.events, "verify:dirty")
	case forwardPreflightBeforeCleanMarker:
		*preflight.events = append(*preflight.events, "verify:clean")
	default:
		return errors.New("unexpected preflight phase")
	}
	return nil
}

func (preflight *schema56PostgresAdminPlaneRunnerPG16Preflight) ResolveCommittedMarker(
	ctx context.Context,
	_ forwardStopReceipt,
	phase forwardCommittedMarkerPhase,
) error {
	if _, err := requireProtectedMigrationControlSessions(ctx); err != nil {
		return err
	}
	switch phase {
	case forwardCommittedMarkerDirty:
		*preflight.events = append(*preflight.events, "resolve:dirty")
	case forwardCommittedMarkerClean:
		*preflight.events = append(*preflight.events, "resolve:clean")
	default:
		return errors.New("unexpected committed marker phase")
	}
	return nil
}

// TestSchema56PostgresAdminPlaneRunnerCandidatePG16 is opt-in and destructive
// to one isolated PostgreSQL fixture. It validates only the package-private
// runner seam and exact marker/SQL callback order using a comparison-only fake
// preflight. The real external admin-plane audits are covered separately and
// this test cannot authorize production admission.
func TestSchema56PostgresAdminPlaneRunnerCandidatePG16(t *testing.T) {
	databaseURL := os.Getenv("W2CPAY_SCHEMA56_RUNNER_INTEGRATION_DATABASE_URL")
	migrationsDir := os.Getenv("W2CPAY_SCHEMA56_RUNNER_INTEGRATION_MIGRATIONS_DIR")
	if databaseURL == "" || migrationsDir == "" {
		t.Skip("schema56 runner integration database is not configured")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	runner, err := Open(ctx, databaseURL, migrationsDir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if closeErr := runner.Close(); closeErr != nil {
			t.Errorf("close runner: %v", closeErr)
		}
	}()
	if err := runner.UpTo(54); err != nil {
		t.Fatalf("establish clean54: %v", err)
	}
	if err := runner.UpToCandidateContext(ctx, 55, 55); err != nil {
		t.Fatalf("establish clean55: %v", err)
	}
	assertMigrationVersion(t, runner, 55, false)
	descriptor, err := schema56PostgresAdminPlaneUnregisteredDescriptor()
	if err != nil {
		t.Fatal(err)
	}
	events := make([]string, 0, 5)
	preflight := &schema56PostgresAdminPlaneRunnerPG16Preflight{events: &events}
	if err := runner.runUnregisteredStoppedSafeCandidate(ctx, descriptor, preflight); err != nil {
		t.Fatal(err)
	}
	assertMigrationVersion(t, runner, 56, false)
	want := []string{"prepare", "verify:dirty", "resolve:dirty", "verify:clean", "resolve:clean"}
	if !reflect.DeepEqual(events, want) {
		t.Fatalf("events = %v, want %v", events, want)
	}
	if runner.forwardDriver.hasTargetPreflight(56) {
		t.Fatal("unregistered preflight remained installed after migration")
	}
	if ReleaseSchemaMax != 54 || IsCompiledCandidateTarget(56) {
		t.Fatalf("release max/compiled target = %d/%v", ReleaseSchemaMax, IsCompiledCandidateTarget(56))
	}
}
