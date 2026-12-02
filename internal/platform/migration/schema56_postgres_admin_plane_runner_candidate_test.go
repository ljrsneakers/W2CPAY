package migration

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
)

type schema56PostgresAdminPlaneRunnerAuditorFake struct {
	wantPhase schema56PostgresAdminPlaneDurablePhase
	calls     int
	result    schema56PostgresAdminPlaneCrashPhaseObservation
}

func (fake *schema56PostgresAdminPlaneRunnerAuditorFake) auditCrashPhase(
	_ context.Context,
	_ *sql.Tx,
	_ schema56PostgresAdminPlaneCrashKey,
	phase schema56PostgresAdminPlaneDurablePhase,
) (schema56PostgresAdminPlaneCrashPhaseObservation, error) {
	fake.calls++
	if phase != fake.wantPhase {
		return schema56PostgresAdminPlaneCrashPhaseObservation{},
			errSchema56PostgresAdminPlaneRunnerPhaseAuditor
	}
	return fake.result, nil
}

func TestSchema56PostgresAdminPlaneUnregisteredDescriptorIsExactButNotAdmitted(t *testing.T) {
	t.Parallel()
	if ReleaseSchemaMax != 54 || IsCompiledCandidateTarget(56) {
		t.Fatalf("release max/compiled target = %d/%v", ReleaseSchemaMax, IsCompiledCandidateTarget(56))
	}
	descriptor, err := schema56PostgresAdminPlaneUnregisteredDescriptor()
	if err != nil {
		t.Fatal(err)
	}
	if descriptor.Target != 56 || descriptor.RequiredBase != 55 ||
		descriptor.Mode != candidateTargetStoppedSafe || descriptor.Factory == nil {
		t.Fatalf("descriptor = %#v", descriptor)
	}
	if err := verifyCandidateMigrationSource(
		filepath.Join("..", "..", "..", "migrations"), descriptor,
	); err != nil {
		t.Fatal(err)
	}
	if preflight, err := descriptor.Factory(nil); preflight != nil ||
		!errors.Is(err, errSchema56PostgresAdminPlaneRunnerCandidate) {
		t.Fatalf("unregistered factory = %#v, %v", preflight, err)
	}
	compiled, err := compiledTargetForwardPreflights(nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, exists := compiled[56]; exists {
		t.Fatal("schema56 unexpectedly entered the compiled preflight registry")
	}
}

func TestSchema56PostgresAdminPlaneCommittedPhaseAuditorRoutesMarkerOrder(t *testing.T) {
	t.Parallel()
	dirty := &schema56PostgresAdminPlaneRunnerAuditorFake{
		wantPhase: schema56PostgresAdminPlaneDurableDirty56,
		result:    schema56PostgresAdminPlaneCrashPhaseObservation{stopStateSHA256: [32]byte{1}},
	}
	target := &schema56PostgresAdminPlaneRunnerAuditorFake{
		wantPhase: schema56PostgresAdminPlaneDurableClean56,
		result:    schema56PostgresAdminPlaneCrashPhaseObservation{stopStateSHA256: [32]byte{2}},
	}
	router := &schema56PostgresAdminPlaneCommittedPhaseAuditor{dirty: dirty, target: target}
	got, err := router.auditCrashPhase(
		context.Background(), nil, schema56PostgresAdminPlaneCrashKey{},
		schema56PostgresAdminPlaneDurableDirty56,
	)
	if err != nil || got.stopStateSHA256 != ([32]byte{1}) || dirty.calls != 1 || target.calls != 0 {
		t.Fatalf("dirty route = %#v, %v, calls %d/%d", got, err, dirty.calls, target.calls)
	}
	got, err = router.auditCrashPhase(
		context.Background(), nil, schema56PostgresAdminPlaneCrashKey{},
		schema56PostgresAdminPlaneDurableClean56,
	)
	if err != nil || got.stopStateSHA256 != ([32]byte{2}) || dirty.calls != 1 || target.calls != 1 {
		t.Fatalf("clean route = %#v, %v, calls %d/%d", got, err, dirty.calls, target.calls)
	}
	if _, err := router.auditCrashPhase(
		context.Background(), nil, schema56PostgresAdminPlaneCrashKey{},
		schema56PostgresAdminPlaneDurableStopped55,
	); !errors.Is(err, errSchema56PostgresAdminPlaneRunnerPhaseAuditor) {
		t.Fatalf("stopped route error = %v", err)
	}
}

func TestSchema56PostgresAdminPlaneRunnerCandidateRequiresCompleteComposition(t *testing.T) {
	t.Parallel()
	if candidate, err := newSchema56PostgresAdminPlaneRunnerCandidate(nil, nil); candidate != nil ||
		!errors.Is(err, errSchema56PostgresAdminPlaneRunnerCandidate) {
		t.Fatalf("nil constructor = %#v, %v", candidate, err)
	}
	candidate := &schema56PostgresAdminPlaneRunnerCandidate{}
	if record, err := candidate.run(context.Background()); record != (schema56PostgresAdminPlaneCrashRecord{}) ||
		!errors.Is(err, errSchema56PostgresAdminPlaneRunnerCandidate) {
		t.Fatalf("uncomposed run = %#v, %v", record, err)
	}
	if record, err := candidate.run(context.Background()); record != (schema56PostgresAdminPlaneCrashRecord{}) ||
		!errors.Is(err, errSchema56PostgresAdminPlaneRunnerCandidate) {
		t.Fatalf("re-entry = %#v, %v", record, err)
	}
}
