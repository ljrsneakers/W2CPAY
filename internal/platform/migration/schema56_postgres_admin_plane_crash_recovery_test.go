package migration

import (
	"context"
	"crypto/sha256"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
)

type schema56PostgresAdminPlaneCrashStoreFake struct {
	mu                sync.Mutex
	records           []schema56PostgresAdminPlaneCrashRecord
	truth             schema56PostgresAdminPlaneCrashLiveTruth
	commit            bool
	applyErr          error
	resolveErr        error
	minimumOwnerEpoch uint64
	cancel            context.CancelFunc
	applies           atomic.Int32
	resolves          atomic.Int32
	writes            atomic.Int32
}

func (fake *schema56PostgresAdminPlaneCrashStoreFake) applyResolvedPhase(
	_ context.Context,
	transition schema56PostgresAdminPlaneCrashTransition,
) error {
	fake.applies.Add(1)
	fake.mu.Lock()
	defer fake.mu.Unlock()
	record, err := schema56PostgresAdminPlaneNewCrashRecord(transition, fake.truth)
	if err != nil {
		return err
	}
	if len(fake.records) == int(transition.phase) {
		if fake.records[len(fake.records)-1] != record {
			return errSchema56PostgresAdminPlaneCrashRecovery
		}
		if fake.cancel != nil {
			fake.cancel()
		}
		return fake.applyErr
	}
	if len(fake.records) != int(transition.phase)-1 {
		return errSchema56PostgresAdminPlaneCrashRecovery
	}
	if fake.commit {
		fake.records = append(fake.records, record)
		fake.writes.Add(1)
	}
	if fake.cancel != nil {
		fake.cancel()
	}
	return fake.applyErr
}

func TestSchema56PostgresAdminPlaneCrashRecoveryAppendsDirtyAndCleanThroughFreshResolution(t *testing.T) {
	t.Parallel()
	selector, stopped, manifest, owner, stoppedTruth := schema56PostgresAdminPlaneCrashValidFixture(t)
	store := &schema56PostgresAdminPlaneCrashStoreFake{truth: stoppedTruth, commit: true}
	candidate, err := newSchema56PostgresAdminPlaneCrashRecoveryCandidate(store, manifest)
	if err != nil {
		t.Fatal(err)
	}
	stoppedRecord, err := candidate.persistStopped55(context.Background(), selector, stopped, owner)
	if err != nil {
		t.Fatal(err)
	}
	store.mu.Lock()
	store.truth = schema56PostgresAdminPlaneCrashTruthForPhase(
		manifest, stoppedTruth, schema56PostgresAdminPlaneDurableDirty56,
	)
	store.applyErr = errors.New("dirty commit acknowledgement lost")
	store.mu.Unlock()
	dirtyRecord, err := candidate.persistDirty56(context.Background(), stoppedRecord, owner)
	if err != nil {
		t.Fatal(err)
	}
	store.mu.Lock()
	store.truth = schema56PostgresAdminPlaneCrashTruthForPhase(
		manifest, stoppedTruth, schema56PostgresAdminPlaneDurableClean56,
	)
	store.applyErr = errors.New("clean commit acknowledgement lost")
	store.mu.Unlock()
	cleanRecord, err := candidate.persistClean56(context.Background(), dirtyRecord, owner)
	if err != nil {
		t.Fatal(err)
	}
	if dirtyRecord.phase != schema56PostgresAdminPlaneDurableDirty56 ||
		cleanRecord.phase != schema56PostgresAdminPlaneDurableClean56 ||
		cleanRecord.priorRecordSHA256 != dirtyRecord.factsSHA256 ||
		store.applies.Load() != 3 || store.resolves.Load() != 3 || store.writes.Load() != 3 {
		t.Fatalf("dirty/clean/calls = %#v/%#v/%d/%d/%d", dirtyRecord, cleanRecord, store.applies.Load(), store.resolves.Load(), store.writes.Load())
	}
}

func TestSchema56PostgresAdminPlaneCrashRecoveryRejectsSkippedOrReversedPhase(t *testing.T) {
	t.Parallel()
	selector, stopped, manifest, owner, stoppedTruth := schema56PostgresAdminPlaneCrashValidFixture(t)
	store := &schema56PostgresAdminPlaneCrashStoreFake{truth: stoppedTruth, commit: true}
	candidate, err := newSchema56PostgresAdminPlaneCrashRecoveryCandidate(store, manifest)
	if err != nil {
		t.Fatal(err)
	}
	stoppedRecord, err := candidate.persistStopped55(context.Background(), selector, stopped, owner)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := candidate.persistClean56(context.Background(), stoppedRecord, owner); !errors.Is(
		err, errSchema56PostgresAdminPlaneCrashRecovery,
	) {
		t.Fatalf("skipped clean error = %v", err)
	}
	store.mu.Lock()
	store.truth = schema56PostgresAdminPlaneCrashTruthForPhase(
		manifest, stoppedTruth, schema56PostgresAdminPlaneDurableDirty56,
	)
	store.mu.Unlock()
	dirtyRecord, err := candidate.persistDirty56(context.Background(), stoppedRecord, owner)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := candidate.persistDirty56(context.Background(), dirtyRecord, owner); !errors.Is(
		err, errSchema56PostgresAdminPlaneCrashRecovery,
	) {
		t.Fatalf("repeated dirty error = %v", err)
	}
}

func (fake *schema56PostgresAdminPlaneCrashStoreFake) resolveFresh(
	ctx context.Context,
	_ schema56PostgresAdminPlaneCrashKey,
	owner schema56PostgresAdminPlaneCrashOwner,
) ([]schema56PostgresAdminPlaneCrashRecord, schema56PostgresAdminPlaneCrashLiveTruth, error) {
	fake.resolves.Add(1)
	if ctx == nil {
		return nil, schema56PostgresAdminPlaneCrashLiveTruth{},
			errSchema56PostgresAdminPlaneCrashRecovery
	}
	if ctx.Err() != nil {
		return nil, schema56PostgresAdminPlaneCrashLiveTruth{}, ctx.Err()
	}
	if owner.epoch < fake.minimumOwnerEpoch {
		return nil, schema56PostgresAdminPlaneCrashLiveTruth{},
			errSchema56PostgresAdminPlaneCrashRecovery
	}
	fake.mu.Lock()
	defer fake.mu.Unlock()
	records := append([]schema56PostgresAdminPlaneCrashRecord(nil), fake.records...)
	return records, fake.truth, fake.resolveErr
}

func TestSchema56PostgresAdminPlaneCrashRecoveryPersistsStopped55ThroughAckLoss(t *testing.T) {
	t.Parallel()
	selector, stopped, manifest, owner, truth := schema56PostgresAdminPlaneCrashValidFixture(t)
	store := &schema56PostgresAdminPlaneCrashStoreFake{
		truth: truth, commit: true, applyErr: errors.New("commit acknowledgement lost"),
	}
	candidate, err := newSchema56PostgresAdminPlaneCrashRecoveryCandidate(store, manifest)
	if err != nil {
		t.Fatal(err)
	}
	record, err := candidate.persistStopped55(context.Background(), selector, stopped, owner)
	if err != nil {
		t.Fatal(err)
	}
	if record.phase != schema56PostgresAdminPlaneDurableStopped55 ||
		store.applies.Load() != 1 || store.resolves.Load() != 1 || store.writes.Load() != 1 {
		t.Fatalf("record/calls = %#v/%d/%d/%d", record, store.applies.Load(), store.resolves.Load(), store.writes.Load())
	}
	resumed, err := newSchema56PostgresAdminPlaneCrashRecoveryCandidate(store, manifest)
	if err != nil {
		t.Fatal(err)
	}
	reloaded, err := resumed.resolveCurrent(context.Background(), record.key, owner)
	if err != nil || reloaded != record {
		t.Fatalf("reloaded/error = %#v/%v", reloaded, err)
	}
}

func TestSchema56PostgresAdminPlaneCrashRecoveryDoesNotTrustNilOrError(t *testing.T) {
	t.Parallel()
	selector, stopped, manifest, owner, truth := schema56PostgresAdminPlaneCrashValidFixture(t)
	for _, test := range []struct {
		name     string
		applyErr error
	}{
		{name: "nil without commit"},
		{name: "error without commit", applyErr: errors.New("rolled back")},
	} {
		t.Run(test.name, func(t *testing.T) {
			store := &schema56PostgresAdminPlaneCrashStoreFake{truth: truth, applyErr: test.applyErr}
			candidate, err := newSchema56PostgresAdminPlaneCrashRecoveryCandidate(store, manifest)
			if err != nil {
				t.Fatal(err)
			}
			if record, err := candidate.persistStopped55(context.Background(), selector, stopped, owner); !errors.Is(err, errSchema56PostgresAdminPlaneCrashRecovery) ||
				record != (schema56PostgresAdminPlaneCrashRecord{}) {
				t.Fatalf("record/error = %#v/%v", record, err)
			}
			if store.resolves.Load() != 1 || store.writes.Load() != 0 {
				t.Fatalf("resolve/writes = %d/%d", store.resolves.Load(), store.writes.Load())
			}
		})
	}
}

func TestSchema56PostgresAdminPlaneCrashRecoveryCallerCancelStillResolves(t *testing.T) {
	t.Parallel()
	selector, stopped, manifest, owner, truth := schema56PostgresAdminPlaneCrashValidFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	store := &schema56PostgresAdminPlaneCrashStoreFake{truth: truth, commit: true, cancel: cancel}
	candidate, err := newSchema56PostgresAdminPlaneCrashRecoveryCandidate(store, manifest)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := candidate.persistStopped55(ctx, selector, stopped, owner); err != nil {
		t.Fatal(err)
	}
	if ctx.Err() == nil || store.resolves.Load() != 1 {
		t.Fatalf("cancel/resolve = %v/%d", ctx.Err(), store.resolves.Load())
	}
}

func TestSchema56PostgresAdminPlaneCrashRecoveryReadsExactThreeStateChain(t *testing.T) {
	t.Parallel()
	_, _, manifest, owner, stoppedTruth := schema56PostgresAdminPlaneCrashValidFixture(t)
	key := schema56PostgresAdminPlaneCrashKey{
		selectorSHA256:       owner.selectorSHA256,
		stoppedReceiptSHA256: stoppedTruth.stoppedReceiptSHA256,
		manifestSHA256:       manifest.factsSHA256,
	}
	stoppedTransition := schema56PostgresAdminPlaneCrashTransition{
		key: key, phase: schema56PostgresAdminPlaneDurableStopped55, owner: owner, manifest: manifest,
	}
	stoppedRecord, err := schema56PostgresAdminPlaneNewCrashRecord(stoppedTransition, stoppedTruth)
	if err != nil {
		t.Fatal(err)
	}
	dirtyTruth := schema56PostgresAdminPlaneCrashTruthForPhase(manifest, stoppedTruth, schema56PostgresAdminPlaneDurableDirty56)
	dirtyTransition := schema56PostgresAdminPlaneCrashTransition{
		key: key, phase: schema56PostgresAdminPlaneDurableDirty56, owner: owner,
		prior: stoppedRecord, manifest: manifest,
	}
	dirtyRecord, err := schema56PostgresAdminPlaneNewCrashRecord(dirtyTransition, dirtyTruth)
	if err != nil {
		t.Fatal(err)
	}
	cleanTruth := schema56PostgresAdminPlaneCrashTruthForPhase(manifest, stoppedTruth, schema56PostgresAdminPlaneDurableClean56)
	cleanTransition := schema56PostgresAdminPlaneCrashTransition{
		key: key, phase: schema56PostgresAdminPlaneDurableClean56, owner: owner,
		prior: dirtyRecord, manifest: manifest,
	}
	cleanRecord, err := schema56PostgresAdminPlaneNewCrashRecord(cleanTransition, cleanTruth)
	if err != nil {
		t.Fatal(err)
	}
	store := &schema56PostgresAdminPlaneCrashStoreFake{
		records: []schema56PostgresAdminPlaneCrashRecord{stoppedRecord, dirtyRecord, cleanRecord},
		truth:   cleanTruth,
	}
	candidate, err := newSchema56PostgresAdminPlaneCrashRecoveryCandidate(store, manifest)
	if err != nil {
		t.Fatal(err)
	}
	resolved, err := candidate.resolveCurrent(context.Background(), key, owner)
	if err != nil || resolved != cleanRecord {
		t.Fatalf("resolved/error = %#v/%v", resolved, err)
	}
	if cleanRecord.admissionClosed != true || cleanRecord.markerDirty {
		t.Fatal("clean56 was not retained as stopped-safe")
	}
}

func TestSchema56PostgresAdminPlaneCrashRecoveryRejectsChainAndTruthDrift(t *testing.T) {
	t.Parallel()
	selector, stopped, manifest, owner, truth := schema56PostgresAdminPlaneCrashValidFixture(t)
	store := &schema56PostgresAdminPlaneCrashStoreFake{truth: truth, commit: true}
	candidate, err := newSchema56PostgresAdminPlaneCrashRecoveryCandidate(store, manifest)
	if err != nil {
		t.Fatal(err)
	}
	record, err := candidate.persistStopped55(context.Background(), selector, stopped, owner)
	if err != nil {
		t.Fatal(err)
	}
	mutations := []struct {
		name   string
		mutate func(*schema56PostgresAdminPlaneCrashStoreFake)
	}{
		{name: "extra row", mutate: func(value *schema56PostgresAdminPlaneCrashStoreFake) { value.records = append(value.records, record) }},
		{name: "record seal", mutate: func(value *schema56PostgresAdminPlaneCrashStoreFake) { value.records[0].factsSHA256[0] ^= 0xff }},
		{name: "owner", mutate: func(value *schema56PostgresAdminPlaneCrashStoreFake) { value.records[0].owner.ownerID[0] ^= 0xff }},
		{name: "admission open", mutate: func(value *schema56PostgresAdminPlaneCrashStoreFake) {
			value.truth.admissionClosed = false
			value.truth.factsSHA256 = schema56PostgresAdminPlaneCrashTruthSHA256(value.truth)
		}},
		{name: "live catalog", mutate: func(value *schema56PostgresAdminPlaneCrashStoreFake) {
			value.truth.catalogSHA256[0] ^= 0xff
			value.truth.factsSHA256 = schema56PostgresAdminPlaneCrashTruthSHA256(value.truth)
		}},
	}
	for _, mutation := range mutations {
		t.Run(mutation.name, func(t *testing.T) {
			copyStore := &schema56PostgresAdminPlaneCrashStoreFake{
				records: append([]schema56PostgresAdminPlaneCrashRecord(nil), store.records...), truth: store.truth,
			}
			mutation.mutate(copyStore)
			copyCandidate, err := newSchema56PostgresAdminPlaneCrashRecoveryCandidate(copyStore, manifest)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := copyCandidate.resolveCurrent(context.Background(), record.key, owner); !errors.Is(
				err, errSchema56PostgresAdminPlaneCrashRecovery,
			) {
				t.Fatalf("drift error = %v", err)
			}
		})
	}
}

func TestSchema56PostgresAdminPlaneCrashRecoveryConcurrentReplayWritesOnce(t *testing.T) {
	t.Parallel()
	selector, stopped, manifest, owner, truth := schema56PostgresAdminPlaneCrashValidFixture(t)
	store := &schema56PostgresAdminPlaneCrashStoreFake{truth: truth, commit: true}
	const calls = 100
	results := make(chan error, calls)
	var wait sync.WaitGroup
	wait.Add(calls)
	for range calls {
		go func() {
			defer wait.Done()
			candidate, err := newSchema56PostgresAdminPlaneCrashRecoveryCandidate(store, manifest)
			if err == nil {
				_, err = candidate.persistStopped55(context.Background(), selector, stopped, owner)
			}
			results <- err
		}()
	}
	wait.Wait()
	close(results)
	for err := range results {
		if err != nil {
			t.Fatal(err)
		}
	}
	if store.writes.Load() != 1 || len(store.records) != 1 {
		t.Fatalf("writes/records = %d/%d", store.writes.Load(), len(store.records))
	}
}

func TestSchema56PostgresAdminPlaneCrashRecoveryFencesOldProcessOwner(t *testing.T) {
	t.Parallel()
	selector, stopped, manifest, owner, truth := schema56PostgresAdminPlaneCrashValidFixture(t)
	store := &schema56PostgresAdminPlaneCrashStoreFake{truth: truth, commit: true}
	first, err := newSchema56PostgresAdminPlaneCrashRecoveryCandidate(store, manifest)
	if err != nil {
		t.Fatal(err)
	}
	record, err := first.persistStopped55(context.Background(), selector, stopped, owner)
	if err != nil {
		t.Fatal(err)
	}
	newOwner := owner
	newOwner.ownerID = sha256.Sum256([]byte("replacement-crash-owner"))
	newOwner.epoch++
	newOwner.factsSHA256 = schema56PostgresAdminPlaneCrashOwnerSHA256(newOwner)
	store.minimumOwnerEpoch = newOwner.epoch
	resumed, err := newSchema56PostgresAdminPlaneCrashRecoveryCandidate(store, manifest)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := resumed.resolveCurrent(context.Background(), record.key, owner); !errors.Is(
		err, errSchema56PostgresAdminPlaneCrashRecovery,
	) {
		t.Fatalf("old owner error = %v", err)
	}
	resolved, err := resumed.resolveCurrent(context.Background(), record.key, newOwner)
	if err != nil || resolved != record {
		t.Fatalf("replacement owner resolved/error = %#v/%v", resolved, err)
	}
	if _, err := resumed.persistStopped55(context.Background(), selector, stopped, newOwner); !errors.Is(
		err, errSchema56PostgresAdminPlaneCrashRecovery,
	) {
		t.Fatalf("replacement owner rewrote stopped55: %v", err)
	}
}

func TestSchema56PostgresAdminPlaneCrashRecoveryRejectsInvalidConstructionAndInputs(t *testing.T) {
	t.Parallel()
	selector, stopped, manifest, owner, truth := schema56PostgresAdminPlaneCrashValidFixture(t)
	store := &schema56PostgresAdminPlaneCrashStoreFake{truth: truth, commit: true}
	var nilStore *schema56PostgresAdminPlaneCrashStoreFake
	if candidate, err := newSchema56PostgresAdminPlaneCrashRecoveryCandidate(nilStore, manifest); !errors.Is(err, errSchema56PostgresAdminPlaneCrashRecovery) || candidate != nil {
		t.Fatalf("nil store candidate/error = %#v/%v", candidate, err)
	}
	badManifest := manifest
	badManifest.factsSHA256[0] ^= 0xff
	if candidate, err := newSchema56PostgresAdminPlaneCrashRecoveryCandidate(store, badManifest); !errors.Is(err, errSchema56PostgresAdminPlaneCrashRecovery) || candidate != nil {
		t.Fatalf("bad manifest candidate/error = %#v/%v", candidate, err)
	}
	candidate, err := newSchema56PostgresAdminPlaneCrashRecoveryCandidate(store, manifest)
	if err != nil {
		t.Fatal(err)
	}
	badSelector := selector
	badSelector.targetDatabaseOID = 0
	badStopped := stopped
	badStopped.factsSHA256[0] ^= 0xff
	badOwner := owner
	badOwner.admissionClosed = false
	badOwner.factsSHA256 = schema56PostgresAdminPlaneCrashOwnerSHA256(badOwner)
	for index, input := range []struct {
		ctx      context.Context
		selector schema56PostgresExternalAdminPlaneSelector
		stopped  schema56PostgresExternallyLeasedStoppedReceipt
		owner    schema56PostgresAdminPlaneCrashOwner
	}{
		{ctx: nil, selector: selector, stopped: stopped, owner: owner},
		{ctx: context.Background(), selector: badSelector, stopped: stopped, owner: owner},
		{ctx: context.Background(), selector: selector, stopped: badStopped, owner: owner},
		{ctx: context.Background(), selector: selector, stopped: stopped, owner: badOwner},
	} {
		if record, err := candidate.persistStopped55(input.ctx, input.selector, input.stopped, input.owner); !errors.Is(err, errSchema56PostgresAdminPlaneCrashRecovery) ||
			record != (schema56PostgresAdminPlaneCrashRecord{}) {
			t.Fatalf("invalid persist %d record/error = %#v/%v", index, record, err)
		}
	}
	key := schema56PostgresAdminPlaneCrashKey{
		selectorSHA256:       owner.selectorSHA256,
		stoppedReceiptSHA256: stopped.factsSHA256,
		manifestSHA256:       manifest.factsSHA256,
	}
	badKey := key
	badKey.manifestSHA256 = [sha256.Size]byte{}
	if _, err := candidate.resolveCurrent(context.Background(), badKey, owner); !errors.Is(
		err, errSchema56PostgresAdminPlaneCrashRecovery,
	) {
		t.Fatalf("bad key error = %v", err)
	}
	otherOwner := owner
	otherOwner.selectorSHA256[0] ^= 0xff
	otherOwner.factsSHA256 = schema56PostgresAdminPlaneCrashOwnerSHA256(otherOwner)
	if _, err := candidate.resolveCurrent(context.Background(), key, otherOwner); !errors.Is(
		err, errSchema56PostgresAdminPlaneCrashRecovery,
	) {
		t.Fatalf("wrong owner selector error = %v", err)
	}
	otherRoot := owner
	otherRoot.externalAuthoritySHA = sha256.Sum256([]byte("different-external-root"))
	otherRoot.epoch++
	otherRoot.factsSHA256 = schema56PostgresAdminPlaneCrashOwnerSHA256(otherRoot)
	if _, err := candidate.resolveCurrent(context.Background(), key, otherRoot); !errors.Is(
		err, errSchema56PostgresAdminPlaneCrashRecovery,
	) {
		t.Fatalf("wrong external root error = %v", err)
	}
	store.resolveErr = errors.New("fresh primary unavailable")
	if _, err := candidate.resolveCurrent(context.Background(), key, owner); !errors.Is(
		err, errSchema56PostgresAdminPlaneCrashRecovery,
	) {
		t.Fatalf("resolver error = %v", err)
	}
}

func TestSchema56PostgresAdminPlaneCrashRecordRejectsIllegalTransitions(t *testing.T) {
	t.Parallel()
	_, _, manifest, owner, truth := schema56PostgresAdminPlaneCrashValidFixture(t)
	key := schema56PostgresAdminPlaneCrashKey{
		selectorSHA256:       owner.selectorSHA256,
		stoppedReceiptSHA256: truth.stoppedReceiptSHA256,
		manifestSHA256:       manifest.factsSHA256,
	}
	stoppedTransition := schema56PostgresAdminPlaneCrashTransition{
		key: key, phase: schema56PostgresAdminPlaneDurableStopped55, owner: owner, manifest: manifest,
	}
	stoppedRecord, err := schema56PostgresAdminPlaneNewCrashRecord(stoppedTransition, truth)
	if err != nil {
		t.Fatal(err)
	}
	dirtyTruth := schema56PostgresAdminPlaneCrashTruthForPhase(manifest, truth, schema56PostgresAdminPlaneDurableDirty56)
	dirtyTransition := schema56PostgresAdminPlaneCrashTransition{
		key: key, phase: schema56PostgresAdminPlaneDurableDirty56,
		owner: owner, prior: stoppedRecord, manifest: manifest,
	}
	dirtyRecord, err := schema56PostgresAdminPlaneNewCrashRecord(dirtyTransition, dirtyTruth)
	if err != nil {
		t.Fatal(err)
	}
	cleanTruth := schema56PostgresAdminPlaneCrashTruthForPhase(manifest, truth, schema56PostgresAdminPlaneDurableClean56)
	tests := []struct {
		name       string
		transition schema56PostgresAdminPlaneCrashTransition
		truth      schema56PostgresAdminPlaneCrashLiveTruth
	}{
		{name: "stopped with prior", transition: func() schema56PostgresAdminPlaneCrashTransition {
			value := stoppedTransition
			value.prior = stoppedRecord
			return value
		}(), truth: truth},
		{name: "dirty without prior", transition: schema56PostgresAdminPlaneCrashTransition{
			key: key, phase: schema56PostgresAdminPlaneDurableDirty56, owner: owner, manifest: manifest,
		}, truth: dirtyTruth},
		{name: "clean after stopped", transition: schema56PostgresAdminPlaneCrashTransition{
			key: key, phase: schema56PostgresAdminPlaneDurableClean56,
			owner: owner, prior: stoppedRecord, manifest: manifest,
		}, truth: cleanTruth},
		{name: "owner epoch reversal", transition: func() schema56PostgresAdminPlaneCrashTransition {
			value := schema56PostgresAdminPlaneCrashTransition{
				key: key, phase: schema56PostgresAdminPlaneDurableClean56,
				owner: owner, prior: dirtyRecord, manifest: manifest,
			}
			value.prior.owner.epoch = owner.epoch + 1
			value.prior.owner.factsSHA256 = schema56PostgresAdminPlaneCrashOwnerSHA256(value.prior.owner)
			value.prior.factsSHA256 = schema56PostgresAdminPlaneCrashRecordSHA256(value.prior)
			return value
		}(), truth: cleanTruth},
		{name: "external root change", transition: func() schema56PostgresAdminPlaneCrashTransition {
			value := schema56PostgresAdminPlaneCrashTransition{
				key: key, phase: schema56PostgresAdminPlaneDurableClean56,
				owner: owner, prior: dirtyRecord, manifest: manifest,
			}
			value.owner.externalAuthoritySHA = sha256.Sum256([]byte("different-external-root"))
			value.owner.epoch++
			value.owner.factsSHA256 = schema56PostgresAdminPlaneCrashOwnerSHA256(value.owner)
			return value
		}(), truth: cleanTruth},
		{name: "unknown phase", transition: schema56PostgresAdminPlaneCrashTransition{
			key: key, phase: 99, owner: owner, manifest: manifest,
		}, truth: func() schema56PostgresAdminPlaneCrashLiveTruth {
			value := truth
			value.phase = 99
			value.factsSHA256 = schema56PostgresAdminPlaneCrashTruthSHA256(value)
			return value
		}()},
		{name: "truth seal", transition: stoppedTransition, truth: func() schema56PostgresAdminPlaneCrashLiveTruth {
			value := truth
			value.factsSHA256[0] ^= 0xff
			return value
		}()},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := schema56PostgresAdminPlaneNewCrashRecord(test.transition, test.truth); !errors.Is(
				err, errSchema56PostgresAdminPlaneCrashRecovery,
			) {
				t.Fatalf("illegal transition error = %v", err)
			}
		})
	}

	invalidRecords := []schema56PostgresAdminPlaneCrashRecord{
		func() schema56PostgresAdminPlaneCrashRecord {
			value := stoppedRecord
			value.markerVersion = 56
			value.factsSHA256 = schema56PostgresAdminPlaneCrashRecordSHA256(value)
			return value
		}(),
		func() schema56PostgresAdminPlaneCrashRecord {
			value := dirtyRecord
			value.markerDirty = false
			value.factsSHA256 = schema56PostgresAdminPlaneCrashRecordSHA256(value)
			return value
		}(),
		func() schema56PostgresAdminPlaneCrashRecord {
			value := dirtyRecord
			value.phase = schema56PostgresAdminPlaneDurableClean56
			value.markerDirty = true
			value.factsSHA256 = schema56PostgresAdminPlaneCrashRecordSHA256(value)
			return value
		}(),
		func() schema56PostgresAdminPlaneCrashRecord {
			value := stoppedRecord
			value.phase = 99
			value.factsSHA256 = schema56PostgresAdminPlaneCrashRecordSHA256(value)
			return value
		}(),
	}
	for index, record := range invalidRecords {
		if err := schema56PostgresAdminPlaneValidateCrashRecord(record, manifest); !errors.Is(
			err, errSchema56PostgresAdminPlaneCrashRecovery,
		) {
			t.Fatalf("invalid record %d error = %v", index, err)
		}
	}
}

func schema56PostgresAdminPlaneCrashValidFixture(t *testing.T) (
	schema56PostgresExternalAdminPlaneSelector,
	schema56PostgresExternallyLeasedStoppedReceipt,
	schema56PostgresAdminPlaneCrashManifest,
	schema56PostgresAdminPlaneCrashOwner,
	schema56PostgresAdminPlaneCrashLiveTruth,
) {
	t.Helper()
	chain, selector := schema56PostgresAdminPlaneValidStopChain(t, nil)
	stopped, err := chain.provider.changeToStopped(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	manifest := schema56PostgresAdminPlaneCrashManifestFixture()
	truth := schema56PostgresAdminPlaneCrashStoppedTruthFixture(stopped)
	owner := schema56PostgresAdminPlaneCrashOwner{
		selectorSHA256: schema56PostgresAdminPlaneCrashSelectorSHA256(selector),
		ownerID:        sha256.Sum256([]byte("external-crash-owner")), epoch: 1,
		externalAuthoritySHA: sha256.Sum256([]byte("same-external-root-owner-evidence")),
		admissionClosed:      true,
	}
	owner.factsSHA256 = schema56PostgresAdminPlaneCrashOwnerSHA256(owner)
	return selector, stopped, manifest, owner, truth
}

func schema56PostgresAdminPlaneCrashManifestFixture() schema56PostgresAdminPlaneCrashManifest {
	manifest := schema56PostgresAdminPlaneCrashManifest{
		sourceSHA256:                 sha256.Sum256([]byte("reviewed-source-hash-comparison-only")),
		baseCatalogContractSHA256:    sha256.Sum256([]byte("base-catalog-contract")),
		baseBusinessContractSHA256:   sha256.Sum256([]byte("base-business-contract")),
		targetCatalogContractSHA256:  sha256.Sum256([]byte("target-catalog-contract")),
		targetBusinessContractSHA256: sha256.Sum256([]byte("target-business-contract")),
	}
	manifest.factsSHA256 = schema56PostgresAdminPlaneCrashManifestSHA256(manifest)
	return manifest
}

func schema56PostgresAdminPlaneCrashStoppedTruthFixture(
	stopped schema56PostgresExternallyLeasedStoppedReceipt,
) schema56PostgresAdminPlaneCrashLiveTruth {
	truth := schema56PostgresAdminPlaneCrashLiveTruth{
		phase:         schema56PostgresAdminPlaneDurableStopped55,
		markerVersion: 55, admissionClosed: true,
		stoppedReceiptSHA256:  stopped.factsSHA256,
		stopStateSHA256:       stopped.localStoppedReceipt.factsSHA256,
		authorizationSHA256:   stopped.localStoppedReceipt.roleACLFenceSHA256,
		clusterDrainSHA256:    stopped.localStoppedReceipt.clusterDrainSHA256,
		controlSessionsSHA256: stopped.localStoppedReceipt.evidenceSequenceSHA256,
		catalogSHA256:         sha256.Sum256([]byte("observed-base-catalog")),
		businessSHA256:        sha256.Sum256([]byte("observed-base-business")),
	}
	truth.factsSHA256 = schema56PostgresAdminPlaneCrashTruthSHA256(truth)
	return truth
}

func schema56PostgresAdminPlaneCrashTruthForPhase(
	manifest schema56PostgresAdminPlaneCrashManifest,
	base schema56PostgresAdminPlaneCrashLiveTruth,
	phase schema56PostgresAdminPlaneDurablePhase,
) schema56PostgresAdminPlaneCrashLiveTruth {
	value := base
	value.phase = phase
	value.markerVersion = 56
	value.sourceSHA256 = manifest.sourceSHA256
	value.catalogSHA256 = sha256.Sum256([]byte("observed-target-catalog"))
	value.businessSHA256 = sha256.Sum256([]byte("observed-target-business"))
	value.markerDirty = phase == schema56PostgresAdminPlaneDurableDirty56
	value.factsSHA256 = schema56PostgresAdminPlaneCrashTruthSHA256(value)
	return value
}
