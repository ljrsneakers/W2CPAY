package migration

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

type schema56PostgresAdminPlaneProcessDeathSQLActionDriverFake struct {
	dirtyCalls     int
	applyCalls     int
	cleanCalls     int
	resolves       []schema56PostgresAdminPlaneProcessDeathObservation
	resolveAt      int
	dirtyErr       error
	applyErr       error
	cleanErr       error
	resolveEntered chan struct{}
	resolveRelease <-chan struct{}
	resolveOnce    sync.Once
}

func (fake *schema56PostgresAdminPlaneProcessDeathSQLActionDriverFake) transitionStopped55ToDirty56(
	context.Context,
	schema56PostgresExternalAdminPlaneSelector,
	schema56PostgresAdminPlaneCrashManifest,
	schema56PostgresAdminPlaneProcessDeathObservation,
	schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationEvidence,
	*schema56PostgresAdminPlaneCrashOwnerScope,
) error {
	fake.dirtyCalls++
	return fake.dirtyErr
}

func (fake *schema56PostgresAdminPlaneProcessDeathSQLActionDriverFake) applySchema56SQL(
	_ context.Context,
	_ schema56PostgresExternalAdminPlaneSelector,
	_ schema56PostgresAdminPlaneCrashManifest,
	source schema56PostgresAdminPlaneProcessDeathSQLActionSource,
	_ schema56PostgresAdminPlaneProcessDeathObservation,
	_ schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationEvidence,
	_ *schema56PostgresAdminPlaneCrashOwnerScope,
) error {
	fake.applyCalls++
	if source.body == "" || source.sha256 == ([sha256.Size]byte{}) {
		return errSchema56PostgresAdminPlaneProcessDeathSQLActionExecutor
	}
	return fake.applyErr
}

func (fake *schema56PostgresAdminPlaneProcessDeathSQLActionDriverFake) transitionDirty56ExactToClean56(
	context.Context,
	schema56PostgresExternalAdminPlaneSelector,
	schema56PostgresAdminPlaneCrashManifest,
	schema56PostgresAdminPlaneProcessDeathObservation,
	schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationEvidence,
	*schema56PostgresAdminPlaneCrashOwnerScope,
) error {
	fake.cleanCalls++
	return fake.cleanErr
}

func (fake *schema56PostgresAdminPlaneProcessDeathSQLActionDriverFake) resolveFresh(
	context.Context,
	schema56PostgresExternalAdminPlaneSelector,
	schema56PostgresAdminPlaneCrashManifest,
	schema56PostgresAdminPlaneProcessDeathObservation,
	schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationEvidence,
	*schema56PostgresAdminPlaneCrashOwnerScope,
) (schema56PostgresAdminPlaneProcessDeathObservation, error) {
	if fake.resolveEntered != nil {
		fake.resolveOnce.Do(func() { close(fake.resolveEntered) })
	}
	if fake.resolveRelease != nil {
		<-fake.resolveRelease
	}
	if fake.resolveAt >= len(fake.resolves) {
		return schema56PostgresAdminPlaneProcessDeathObservation{},
			errSchema56PostgresAdminPlaneProcessDeathSQLActionExecutor
	}
	result := fake.resolves[fake.resolveAt]
	fake.resolveAt++
	return result, nil
}

func TestSchema56PostgresAdminPlaneProcessDeathSQLActionExecutorRejectsTamperedAuthorization(t *testing.T) {
	selector, manifest, owner, records :=
		schema56PostgresAdminPlaneProcessDeathSQLActionExecutorFixture(t)
	initial := schema56PostgresAdminPlaneProcessDeathSQLActionObservationFixture(
		t, manifest, owner, records,
		schema56PostgresAdminPlaneDurableDirty56,
		schema56PostgresAdminPlaneProcessDeathTargetSQLExact,
	)
	request := schema56PostgresAdminPlaneProcessDeathSQLActionExecutorRequestFixture(
		t, selector, manifest, initial, "tampered-authorization",
	)
	evidence := schema56PostgresAdminPlaneProcessDeathSQLActionCoordinatorEvidenceFixture(
		t, request, owner.externalAuthoritySHA, "tampered-authorization",
	)
	evidence.securityApproval.approverPrincipalSHA256 = sha256.Sum256([]byte("tampered"))
	driver := &schema56PostgresAdminPlaneProcessDeathSQLActionDriverFake{}
	executor, err := newSchema56PostgresAdminPlaneProcessDeathSQLActionExecutorCandidate(
		"../../../migrations", driver,
	)
	if err != nil {
		t.Fatal(err)
	}
	scope := schema56PostgresAdminPlaneProcessDeathSQLActionExecutorScope(t, owner)
	defer scope.close()
	if err := executor.executeAuthorizedProcessDeathSQLAction(
		context.Background(), selector, manifest, initial, evidence, scope,
	); !errors.Is(err, errSchema56PostgresAdminPlaneProcessDeathSQLActionExecutor) {
		t.Fatalf("tampered authorization = %v", err)
	}
	if driver.dirtyCalls != 0 || driver.applyCalls != 0 || driver.cleanCalls != 0 ||
		driver.resolveAt != 0 {
		t.Fatal("tampered authorization crossed the driver boundary")
	}
}

func TestSchema56PostgresAdminPlaneProcessDeathSQLActionExecutorRejectsConcurrentReentry(t *testing.T) {
	selector, manifest, owner, records :=
		schema56PostgresAdminPlaneProcessDeathSQLActionExecutorFixture(t)
	initial := schema56PostgresAdminPlaneProcessDeathSQLActionObservationFixture(
		t, manifest, owner, records,
		schema56PostgresAdminPlaneDurableDirty56,
		schema56PostgresAdminPlaneProcessDeathTargetSQLExact,
	)
	clean := schema56PostgresAdminPlaneProcessDeathSQLActionObservationFixture(
		t, manifest, owner, records,
		schema56PostgresAdminPlaneDurableClean56,
		schema56PostgresAdminPlaneProcessDeathTargetSQLExact,
	)
	request := schema56PostgresAdminPlaneProcessDeathSQLActionExecutorRequestFixture(
		t, selector, manifest, initial, "concurrent-reentry",
	)
	evidence := schema56PostgresAdminPlaneProcessDeathSQLActionCoordinatorEvidenceFixture(
		t, request, owner.externalAuthoritySHA, "concurrent-reentry",
	)
	entered := make(chan struct{})
	release := make(chan struct{})
	driver := &schema56PostgresAdminPlaneProcessDeathSQLActionDriverFake{
		resolves:       []schema56PostgresAdminPlaneProcessDeathObservation{clean},
		resolveEntered: entered, resolveRelease: release,
	}
	executor, err := newSchema56PostgresAdminPlaneProcessDeathSQLActionExecutorCandidate(
		"../../../migrations", driver,
	)
	if err != nil {
		t.Fatal(err)
	}
	scope := schema56PostgresAdminPlaneProcessDeathSQLActionExecutorScope(t, owner)
	defer scope.close()
	first := make(chan error, 1)
	go func() {
		first <- executor.executeAuthorizedProcessDeathSQLAction(
			context.Background(), selector, manifest, initial, evidence, scope,
		)
	}()
	<-entered
	if err := executor.executeAuthorizedProcessDeathSQLAction(
		context.Background(), selector, manifest, initial, evidence, scope,
	); !errors.Is(err, errSchema56PostgresAdminPlaneProcessDeathSQLActionExecutor) {
		t.Fatalf("concurrent execution = %v", err)
	}
	close(release)
	if err := <-first; err != nil {
		t.Fatalf("first execution = %v", err)
	}
	if driver.cleanCalls != 1 || driver.resolveAt != 1 {
		t.Fatalf("driver calls clean/resolve = %d/%d", driver.cleanCalls, driver.resolveAt)
	}
}

func TestSchema56PostgresAdminPlaneProcessDeathSQLActionExecutorRoutesAllActionsAndResolvesUnknownCommits(t *testing.T) {
	selector, manifest, owner, records :=
		schema56PostgresAdminPlaneProcessDeathSQLActionExecutorFixture(t)
	stopped := schema56PostgresAdminPlaneProcessDeathSQLActionObservationFixture(
		t, manifest, owner, records,
		schema56PostgresAdminPlaneDurableStopped55,
		schema56PostgresAdminPlaneProcessDeathTargetSQLAbsent,
	)
	dirtyAbsent := schema56PostgresAdminPlaneProcessDeathSQLActionObservationFixture(
		t, manifest, owner, records,
		schema56PostgresAdminPlaneDurableDirty56,
		schema56PostgresAdminPlaneProcessDeathTargetSQLAbsent,
	)
	dirtyExact := schema56PostgresAdminPlaneProcessDeathSQLActionObservationFixture(
		t, manifest, owner, records,
		schema56PostgresAdminPlaneDurableDirty56,
		schema56PostgresAdminPlaneProcessDeathTargetSQLExact,
	)
	cleanExact := schema56PostgresAdminPlaneProcessDeathSQLActionObservationFixture(
		t, manifest, owner, records,
		schema56PostgresAdminPlaneDurableClean56,
		schema56PostgresAdminPlaneProcessDeathTargetSQLExact,
	)
	for _, test := range []struct {
		name            string
		initial         schema56PostgresAdminPlaneProcessDeathObservation
		resolves        []schema56PostgresAdminPlaneProcessDeathObservation
		wantDirty       int
		wantApply       int
		operationErrors bool
	}{
		{"stopped55 full recovery", stopped, []schema56PostgresAdminPlaneProcessDeathObservation{dirtyAbsent, dirtyExact, cleanExact}, 1, 1, true},
		{"dirty56 replay", dirtyAbsent, []schema56PostgresAdminPlaneProcessDeathObservation{dirtyExact, cleanExact}, 0, 1, true},
		{"dirty56 marker repair", dirtyExact, []schema56PostgresAdminPlaneProcessDeathObservation{cleanExact}, 0, 0, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := schema56PostgresAdminPlaneProcessDeathSQLActionExecutorRequestFixture(
				t, selector, manifest, test.initial, test.name,
			)
			evidence := schema56PostgresAdminPlaneProcessDeathSQLActionCoordinatorEvidenceFixture(
				t, request, owner.externalAuthoritySHA, test.name,
			)
			driver := &schema56PostgresAdminPlaneProcessDeathSQLActionDriverFake{
				resolves: test.resolves,
			}
			if test.operationErrors {
				driver.dirtyErr = errors.New("unknown dirty transition commit")
				driver.applyErr = errors.New("unknown SQL commit")
				driver.cleanErr = errors.New("unknown clean transition commit")
			}
			executor, err := newSchema56PostgresAdminPlaneProcessDeathSQLActionExecutorCandidate(
				"../../../migrations", driver,
			)
			if err != nil {
				t.Fatal(err)
			}
			scope := schema56PostgresAdminPlaneProcessDeathSQLActionExecutorScope(t, owner)
			defer scope.close()
			if err := executor.executeAuthorizedProcessDeathSQLAction(
				context.Background(), selector, manifest, test.initial, evidence, scope,
			); err != nil {
				t.Fatal(err)
			}
			if driver.dirtyCalls != test.wantDirty || driver.applyCalls != test.wantApply ||
				driver.cleanCalls != 1 || driver.resolveAt != len(test.resolves) {
				t.Fatalf("calls dirty/apply/clean/resolve = %d/%d/%d/%d",
					driver.dirtyCalls, driver.applyCalls, driver.cleanCalls, driver.resolveAt)
			}
		})
	}
}

func TestSchema56PostgresAdminPlaneProcessDeathSQLActionExecutorRefusesUnexpectedFreshState(t *testing.T) {
	selector, manifest, owner, records :=
		schema56PostgresAdminPlaneProcessDeathSQLActionExecutorFixture(t)
	initial := schema56PostgresAdminPlaneProcessDeathSQLActionObservationFixture(
		t, manifest, owner, records,
		schema56PostgresAdminPlaneDurableDirty56,
		schema56PostgresAdminPlaneProcessDeathTargetSQLAbsent,
	)
	request := schema56PostgresAdminPlaneProcessDeathSQLActionExecutorRequestFixture(
		t, selector, manifest, initial, "unexpected-state",
	)
	evidence := schema56PostgresAdminPlaneProcessDeathSQLActionCoordinatorEvidenceFixture(
		t, request, owner.externalAuthoritySHA, "unexpected-state",
	)
	driver := &schema56PostgresAdminPlaneProcessDeathSQLActionDriverFake{
		resolves: []schema56PostgresAdminPlaneProcessDeathObservation{initial},
	}
	executor, err := newSchema56PostgresAdminPlaneProcessDeathSQLActionExecutorCandidate(
		"../../../migrations", driver,
	)
	if err != nil {
		t.Fatal(err)
	}
	scope := schema56PostgresAdminPlaneProcessDeathSQLActionExecutorScope(t, owner)
	defer scope.close()
	if err := executor.executeAuthorizedProcessDeathSQLAction(
		context.Background(), selector, manifest, initial, evidence, scope,
	); !errors.Is(err, errSchema56PostgresAdminPlaneProcessDeathSQLActionExecutor) {
		t.Fatalf("unexpected state refusal = %v", err)
	}
	if driver.applyCalls != 1 || driver.resolveAt != 1 || driver.cleanCalls != 0 {
		t.Fatalf("unexpected state crossed next effect: apply/resolve/clean=%d/%d/%d",
			driver.applyCalls, driver.resolveAt, driver.cleanCalls)
	}
}

func TestSchema56PostgresAdminPlaneProcessDeathSQLActionSourceIsExactAndRejectsMutation(t *testing.T) {
	source, err := schema56PostgresAdminPlaneLoadProcessDeathSQLActionSource("../../../migrations")
	if err != nil || source.body == "" || source.byteLength <= int64(len(source.body)) ||
		source.upFilename != "000056_finality_authority_foundation.up.sql" {
		t.Fatalf("source = %#v/%v", source, err)
	}
	binding, _ := compiledCandidateMigrationSource(56)
	want, _ := hexDecodeSchema56SQLActionTest(binding.UpSHA256)
	if source.sha256 != want {
		t.Fatalf("source SHA = %x want %x", source.sha256, want)
	}
	temporary := t.TempDir()
	raw, err := os.ReadFile(filepath.Join("../../../migrations", binding.UpFilename))
	if err != nil {
		t.Fatal(err)
	}
	raw[len(raw)/2] ^= 1
	if err := os.WriteFile(filepath.Join(temporary, binding.UpFilename), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := schema56PostgresAdminPlaneLoadProcessDeathSQLActionSource(temporary); !errors.Is(
		err, errSchema56PostgresAdminPlaneProcessDeathSQLActionExecutor,
	) {
		t.Fatalf("mutated source = %v", err)
	}
}

func schema56PostgresAdminPlaneProcessDeathSQLActionExecutorRequestFixture(
	t *testing.T,
	selector schema56PostgresExternalAdminPlaneSelector,
	manifest schema56PostgresAdminPlaneCrashManifest,
	observation schema56PostgresAdminPlaneProcessDeathObservation,
	tag string,
) schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationRequest {
	t.Helper()
	action, err := schema56PostgresAdminPlaneProcessDeathSQLActionForObservation(observation)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	request, err := newSchema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationRequest(
		selector, manifest, observation, action,
		sha256.Sum256([]byte("sql-action-executor-request:"+tag)),
		sha256.Sum256([]byte("sql-action-executor-nonce:"+tag)),
		sha256.Sum256([]byte("sql-action-executor-requester:"+tag)),
		now.Add(-time.Second), now.Add(90*time.Second),
	)
	if err != nil {
		t.Fatal(err)
	}
	return request
}

func schema56PostgresAdminPlaneProcessDeathSQLActionExecutorScope(
	t *testing.T,
	owner schema56PostgresAdminPlaneCrashOwner,
) *schema56PostgresAdminPlaneCrashOwnerScope {
	t.Helper()
	scope, err := newSchema56PostgresAdminPlaneCrashOwnerScope(owner)
	if err != nil {
		t.Fatal(err)
	}
	return scope
}

func schema56PostgresAdminPlaneProcessDeathSQLActionExecutorFixture(t *testing.T) (
	schema56PostgresExternalAdminPlaneSelector,
	schema56PostgresAdminPlaneCrashManifest,
	schema56PostgresAdminPlaneCrashOwner,
	[]schema56PostgresAdminPlaneCrashRecord,
) {
	t.Helper()
	selector, stopped, _, owner, stoppedTruth :=
		schema56PostgresAdminPlaneCrashValidFixture(t)
	manifest, err := schema56PostgresAdminPlaneApprovedCrashManifest()
	if err != nil {
		t.Fatal(err)
	}
	owner.epoch = 2
	owner.factsSHA256 = schema56PostgresAdminPlaneCrashOwnerSHA256(owner)
	key := schema56PostgresAdminPlaneCrashKey{
		selectorSHA256:       schema56PostgresAdminPlaneCrashSelectorSHA256(selector),
		stoppedReceiptSHA256: stopped.factsSHA256,
		manifestSHA256:       manifest.factsSHA256,
	}
	stoppedRecord, err := schema56PostgresAdminPlaneNewCrashRecord(
		schema56PostgresAdminPlaneCrashTransition{
			key: key, phase: schema56PostgresAdminPlaneDurableStopped55,
			owner: owner, manifest: manifest,
		},
		stoppedTruth,
	)
	if err != nil {
		t.Fatal(err)
	}
	dirtyRecord, err := schema56PostgresAdminPlaneNewCrashRecord(
		schema56PostgresAdminPlaneCrashTransition{
			key: key, phase: schema56PostgresAdminPlaneDurableDirty56,
			owner: owner, prior: stoppedRecord, manifest: manifest,
		},
		schema56PostgresAdminPlaneCrashTruthForPhase(
			manifest, stoppedTruth, schema56PostgresAdminPlaneDurableDirty56,
		),
	)
	if err != nil {
		t.Fatal(err)
	}
	cleanRecord, err := schema56PostgresAdminPlaneNewCrashRecord(
		schema56PostgresAdminPlaneCrashTransition{
			key: key, phase: schema56PostgresAdminPlaneDurableClean56,
			owner: owner, prior: dirtyRecord, manifest: manifest,
		},
		schema56PostgresAdminPlaneCrashTruthForPhase(
			manifest, stoppedTruth, schema56PostgresAdminPlaneDurableClean56,
		),
	)
	if err != nil {
		t.Fatal(err)
	}
	return selector, manifest, owner,
		[]schema56PostgresAdminPlaneCrashRecord{stoppedRecord, dirtyRecord, cleanRecord}
}

func hexDecodeSchema56SQLActionTest(value string) ([sha256.Size]byte, error) {
	decoded, err := hex.DecodeString(value)
	if err != nil || len(decoded) != sha256.Size {
		return [sha256.Size]byte{}, errors.New("invalid digest")
	}
	var result [sha256.Size]byte
	copy(result[:], decoded)
	return result, nil
}
