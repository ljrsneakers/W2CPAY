package migration

import (
	"context"
	"crypto/sha256"
	"errors"
	"sync/atomic"
	"testing"
)

type schema56PostgresAdminPlaneCommittedPhaseExecutorFake struct {
	base  schema56PostgresAdminPlaneCrashLiveTruth
	calls atomic.Int32
	err   error
}

func (fake *schema56PostgresAdminPlaneCommittedPhaseExecutorFake) persistCommittedPhase(
	_ context.Context,
	prior schema56PostgresAdminPlaneCrashRecord,
	owner schema56PostgresAdminPlaneCrashOwner,
	manifest schema56PostgresAdminPlaneCrashManifest,
	phase schema56PostgresAdminPlaneDurablePhase,
) (schema56PostgresAdminPlaneCrashRecord, error) {
	fake.calls.Add(1)
	if fake.err != nil {
		return schema56PostgresAdminPlaneCrashRecord{}, fake.err
	}
	transition := schema56PostgresAdminPlaneCrashTransition{
		key: prior.key, phase: phase, owner: owner, prior: prior, manifest: manifest,
	}
	truth := schema56PostgresAdminPlaneCrashTruthForPhase(manifest, fake.base, phase)
	return schema56PostgresAdminPlaneNewCrashRecord(transition, truth)
}

func TestSchema56PostgresAdminPlanePostMarkerCoordinatorPersistsMonotoneChain(t *testing.T) {
	t.Parallel()
	coordinator, root, prior, executor := schema56PostgresAdminPlanePostMarkerCoordinatorFixture(t)
	var ownerCalls atomic.Uint64
	rootSHA256 := prior.owner.externalAuthoritySHA
	root.crashOwner = func(
		ctx context.Context,
		selector schema56PostgresExternalAdminPlaneSelector,
		stoppedSHA256 [sha256.Size]byte,
		callback func(context.Context, schema56PostgresExternalAdminPlaneCrashOwnerEvidence) error,
	) error {
		epoch := ownerCalls.Add(1) + prior.owner.epoch
		evidence, err := schema56PostgresExternalAdminPlaneNewCrashOwnerEvidence(
			selector,
			stoppedSHA256,
			sha256.Sum256([]byte("post-marker-owner")),
			epoch,
			rootSHA256,
		)
		if err != nil {
			return err
		}
		return callback(ctx, evidence)
	}
	dirtyRecord, err := coordinator.persistDirty56(context.Background(), prior)
	if err != nil {
		t.Fatal(err)
	}
	cleanRecord, err := coordinator.persistClean56(context.Background(), dirtyRecord)
	if err != nil {
		t.Fatal(err)
	}
	if dirtyRecord.phase != schema56PostgresAdminPlaneDurableDirty56 ||
		cleanRecord.phase != schema56PostgresAdminPlaneDurableClean56 ||
		dirtyRecord.priorRecordSHA256 != prior.factsSHA256 ||
		cleanRecord.priorRecordSHA256 != dirtyRecord.factsSHA256 ||
		ownerCalls.Load() != 2 || executor.calls.Load() != 2 {
		t.Fatalf("dirty/clean/owner/executor = %#v/%#v/%d/%d", dirtyRecord, cleanRecord, ownerCalls.Load(), executor.calls.Load())
	}
}

func TestSchema56PostgresAdminPlanePostMarkerCoordinatorRejectsAmbiguousOwnerCallbacks(t *testing.T) {
	t.Parallel()
	coordinator, root, prior, executor := schema56PostgresAdminPlanePostMarkerCoordinatorFixture(t)
	root.crashOwner = func(
		ctx context.Context,
		selector schema56PostgresExternalAdminPlaneSelector,
		stoppedSHA256 [sha256.Size]byte,
		callback func(context.Context, schema56PostgresExternalAdminPlaneCrashOwnerEvidence) error,
	) error {
		evidence, err := schema56PostgresExternalAdminPlaneNewCrashOwnerEvidence(
			selector,
			stoppedSHA256,
			sha256.Sum256([]byte("ambiguous-owner")),
			prior.owner.epoch+1,
			prior.owner.externalAuthoritySHA,
		)
		if err != nil {
			return err
		}
		_ = callback(ctx, evidence)
		_ = callback(ctx, evidence)
		return nil
	}
	if record, err := coordinator.persistDirty56(context.Background(), prior); !errors.Is(
		err,
		errSchema56PostgresAdminPlanePostMarkerCoordinator,
	) || record != (schema56PostgresAdminPlaneCrashRecord{}) {
		t.Fatalf("ambiguous record/error = %#v/%v", record, err)
	}
	if executor.calls.Load() != 1 {
		t.Fatalf("executor calls = %d", executor.calls.Load())
	}
}

func TestSchema56PostgresAdminPlanePostMarkerCoordinatorRejectsPhaseAndRootDrift(t *testing.T) {
	t.Parallel()
	coordinator, root, prior, executor := schema56PostgresAdminPlanePostMarkerCoordinatorFixture(t)
	root.crashOwner = func(
		ctx context.Context,
		selector schema56PostgresExternalAdminPlaneSelector,
		stoppedSHA256 [sha256.Size]byte,
		callback func(context.Context, schema56PostgresExternalAdminPlaneCrashOwnerEvidence) error,
	) error {
		evidence, err := schema56PostgresExternalAdminPlaneNewCrashOwnerEvidence(
			selector,
			stoppedSHA256,
			sha256.Sum256([]byte("stale-owner")),
			prior.owner.epoch,
			sha256.Sum256([]byte("different-external-root")),
		)
		if err != nil {
			return err
		}
		return callback(ctx, evidence)
	}
	if _, err := coordinator.persistClean56(context.Background(), prior); !errors.Is(
		err,
		errSchema56PostgresAdminPlanePostMarkerCoordinator,
	) {
		t.Fatalf("skipped clean error = %v", err)
	}
	if _, err := coordinator.persistDirty56(context.Background(), prior); !errors.Is(
		err,
		errSchema56PostgresAdminPlanePostMarkerCoordinator,
	) {
		t.Fatalf("root drift error = %v", err)
	}
	if executor.calls.Load() != 1 {
		t.Fatalf("executor calls = %d", executor.calls.Load())
	}
}

func schema56PostgresAdminPlanePostMarkerCoordinatorFixture(t *testing.T) (
	*schema56PostgresAdminPlanePostMarkerCoordinator,
	*schema56PostgresExternalAdminPlaneRootFake,
	schema56PostgresAdminPlaneCrashRecord,
	*schema56PostgresAdminPlaneCommittedPhaseExecutorFake,
) {
	t.Helper()
	chain, selector := schema56PostgresAdminPlaneValidStopChain(t, nil)
	provider := chain.provider
	root := provider.root.(*schema56PostgresExternalAdminPlaneRootFake)
	stopped, err := provider.changeToStopped(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	manifest := schema56PostgresAdminPlaneCrashManifestFixture()
	owner := schema56PostgresAdminPlaneCrashOwner{
		selectorSHA256:       schema56PostgresAdminPlaneCrashSelectorSHA256(selector),
		ownerID:              sha256.Sum256([]byte("pre-marker-owner")),
		epoch:                1,
		externalAuthoritySHA: sha256.Sum256([]byte("shared-external-root")),
		admissionClosed:      true,
	}
	owner.factsSHA256 = schema56PostgresAdminPlaneCrashOwnerSHA256(owner)
	truth := schema56PostgresAdminPlaneCrashStoppedTruthFixture(stopped)
	transition := schema56PostgresAdminPlaneCrashTransition{
		key: schema56PostgresAdminPlaneCrashKey{
			selectorSHA256:       owner.selectorSHA256,
			stoppedReceiptSHA256: stopped.factsSHA256,
			manifestSHA256:       manifest.factsSHA256,
		},
		phase: schema56PostgresAdminPlaneDurableStopped55,
		owner: owner, manifest: manifest,
	}
	prior, err := schema56PostgresAdminPlaneNewCrashRecord(transition, truth)
	if err != nil {
		t.Fatal(err)
	}
	executor := &schema56PostgresAdminPlaneCommittedPhaseExecutorFake{base: truth}
	coordinator := &schema56PostgresAdminPlanePostMarkerCoordinator{
		provider: provider,
		manifest: manifest,
		executor: executor,
	}
	return coordinator, root, prior, executor
}
