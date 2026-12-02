package migration

import (
	"context"
	"crypto/sha256"
	"errors"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestSchema56PostgresExternalAdminPlaneCrashOwnerPersistsAndFreshlyReacquires(t *testing.T) {
	t.Parallel()
	bridge, provider, root, stopped, store := schema56PostgresExternalAdminPlaneValidCrashOwnerBridge(t)
	externalRootSHA256 := sha256.Sum256([]byte("external-root-authority"))
	var ownerCalls atomic.Int32
	var lastOwnerID [sha256.Size]byte
	root.crashOwner = func(
		ctx context.Context,
		selector schema56PostgresExternalAdminPlaneSelector,
		stoppedSHA256 [sha256.Size]byte,
		callback func(context.Context, schema56PostgresExternalAdminPlaneCrashOwnerEvidence) error,
	) error {
		epoch := uint64(ownerCalls.Add(1))
		ownerID := sha256.Sum256([]byte("external-owner-first"))
		if epoch > 1 {
			ownerID = sha256.Sum256([]byte("external-owner-replacement"))
		}
		lastOwnerID = ownerID
		evidence, err := schema56PostgresExternalAdminPlaneNewCrashOwnerEvidence(
			selector,
			stoppedSHA256,
			ownerID,
			epoch,
			externalRootSHA256,
		)
		if err != nil {
			return err
		}
		return callback(ctx, evidence)
	}
	record, err := bridge.persistStopped55(context.Background(), stopped)
	if err != nil {
		t.Fatal(err)
	}
	if record.phase != schema56PostgresAdminPlaneDurableStopped55 ||
		record.owner.epoch != 1 || record.owner.externalAuthoritySHA != externalRootSHA256 ||
		store.writes.Load() != 1 {
		t.Fatalf("record/writes = %#v/%d", record, store.writes.Load())
	}
	resumedRecovery, err := newSchema56PostgresAdminPlaneCrashRecoveryCandidate(
		store,
		bridge.recovery.manifest,
	)
	if err != nil {
		t.Fatal(err)
	}
	resumed, err := newSchema56PostgresExternalAdminPlaneCrashOwnerCandidate(
		provider,
		resumedRecovery,
	)
	if err != nil {
		t.Fatal(err)
	}
	reloaded, err := resumed.resolveCurrent(context.Background(), record.key)
	if err != nil || reloaded != record || ownerCalls.Load() != 2 {
		t.Fatalf("reloaded/error/owner calls = %#v/%v/%d", reloaded, err, ownerCalls.Load())
	}
	if lastOwnerID == record.owner.ownerID {
		t.Fatal("fresh resolver did not reacquire a replacement owner")
	}
}

func TestSchema56PostgresExternalAdminPlaneCrashOwnerRejectsAmbiguousCallbacks(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name string
		with func(
			context.Context,
			schema56PostgresExternalAdminPlaneSelector,
			[sha256.Size]byte,
			func(context.Context, schema56PostgresExternalAdminPlaneCrashOwnerEvidence) error,
		) error
	}{
		{name: "zero", with: func(
			_ context.Context,
			_ schema56PostgresExternalAdminPlaneSelector,
			_ [sha256.Size]byte,
			_ func(context.Context, schema56PostgresExternalAdminPlaneCrashOwnerEvidence) error,
		) error {
			return nil
		}},
		{name: "release unknown", with: func(
			ctx context.Context,
			selector schema56PostgresExternalAdminPlaneSelector,
			stoppedSHA256 [sha256.Size]byte,
			callback func(context.Context, schema56PostgresExternalAdminPlaneCrashOwnerEvidence) error,
		) error {
			evidence := schema56PostgresExternalAdminPlaneCrashOwnerEvidenceFixture(t, selector, stoppedSHA256, 1)
			if err := callback(ctx, evidence); err != nil {
				return err
			}
			return errors.New("external owner release acknowledgement lost")
		}},
		{name: "two", with: func(
			ctx context.Context,
			selector schema56PostgresExternalAdminPlaneSelector,
			stoppedSHA256 [sha256.Size]byte,
			callback func(context.Context, schema56PostgresExternalAdminPlaneCrashOwnerEvidence) error,
		) error {
			evidence := schema56PostgresExternalAdminPlaneCrashOwnerEvidenceFixture(t, selector, stoppedSHA256, 1)
			_ = callback(ctx, evidence)
			_ = callback(ctx, evidence)
			return nil
		}},
		{name: "panic", with: func(
			_ context.Context,
			_ schema56PostgresExternalAdminPlaneSelector,
			_ [sha256.Size]byte,
			_ func(context.Context, schema56PostgresExternalAdminPlaneCrashOwnerEvidence) error,
		) error {
			panic("external root panic")
		}},
		{name: "invalid evidence", with: func(
			ctx context.Context,
			selector schema56PostgresExternalAdminPlaneSelector,
			stoppedSHA256 [sha256.Size]byte,
			callback func(context.Context, schema56PostgresExternalAdminPlaneCrashOwnerEvidence) error,
		) error {
			evidence := schema56PostgresExternalAdminPlaneCrashOwnerEvidenceFixture(t, selector, stoppedSHA256, 1)
			evidence.externalAuthoritySHA[0] ^= 0xff
			return callback(ctx, evidence)
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			bridge, _, root, stopped, _ := schema56PostgresExternalAdminPlaneValidCrashOwnerBridge(t)
			root.crashOwner = test.with
			if record, err := bridge.persistStopped55(context.Background(), stopped); !errors.Is(
				err,
				errSchema56PostgresExternalAdminPlaneCrashOwner,
			) || record != (schema56PostgresAdminPlaneCrashRecord{}) {
				t.Fatalf("record/error = %#v/%v", record, err)
			}
		})
	}
}

func TestSchema56PostgresExternalAdminPlaneCrashOwnerLateCallbackCannotWrite(t *testing.T) {
	t.Parallel()
	bridge, _, root, stopped, store := schema56PostgresExternalAdminPlaneValidCrashOwnerBridge(t)
	callbackReady := make(chan struct{})
	callbackDone := make(chan error, 1)
	root.crashOwner = func(
		ctx context.Context,
		selector schema56PostgresExternalAdminPlaneSelector,
		stoppedSHA256 [sha256.Size]byte,
		callback func(context.Context, schema56PostgresExternalAdminPlaneCrashOwnerEvidence) error,
	) error {
		evidence := schema56PostgresExternalAdminPlaneCrashOwnerEvidenceFixture(t, selector, stoppedSHA256, 1)
		go func() {
			<-callbackReady
			callbackDone <- callback(ctx, evidence)
		}()
		return nil
	}
	if record, err := bridge.persistStopped55(context.Background(), stopped); !errors.Is(
		err,
		errSchema56PostgresExternalAdminPlaneCrashOwner,
	) || record != (schema56PostgresAdminPlaneCrashRecord{}) {
		t.Fatalf("record/error = %#v/%v", record, err)
	}
	close(callbackReady)
	select {
	case err := <-callbackDone:
		if !errors.Is(err, errSchema56PostgresExternalAdminPlaneCrashOwner) {
			t.Fatalf("late callback error = %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("late callback did not finish")
	}
	if store.writes.Load() != 0 {
		t.Fatalf("late callback writes = %d", store.writes.Load())
	}
}

func TestSchema56PostgresExternalAdminPlaneCrashOwnerConcurrentCallbacksFailClosed(t *testing.T) {
	t.Parallel()
	bridge, _, root, stopped, store := schema56PostgresExternalAdminPlaneValidCrashOwnerBridge(t)
	root.crashOwner = func(
		ctx context.Context,
		selector schema56PostgresExternalAdminPlaneSelector,
		stoppedSHA256 [sha256.Size]byte,
		callback func(context.Context, schema56PostgresExternalAdminPlaneCrashOwnerEvidence) error,
	) error {
		evidence := schema56PostgresExternalAdminPlaneCrashOwnerEvidenceFixture(t, selector, stoppedSHA256, 1)
		var wait sync.WaitGroup
		wait.Add(2)
		for range 2 {
			go func() {
				defer wait.Done()
				_ = callback(ctx, evidence)
			}()
		}
		wait.Wait()
		return nil
	}
	if record, err := bridge.persistStopped55(context.Background(), stopped); !errors.Is(
		err,
		errSchema56PostgresExternalAdminPlaneCrashOwner,
	) || record != (schema56PostgresAdminPlaneCrashRecord{}) {
		t.Fatalf("record/error = %#v/%v", record, err)
	}
	if store.writes.Load() > 1 {
		t.Fatalf("concurrent callback writes = %d", store.writes.Load())
	}
}

func TestSchema56PostgresExternalAdminPlaneCrashOwnerRejectsSplicedRootAndInputs(t *testing.T) {
	t.Parallel()
	bridge, provider, root, stopped, store := schema56PostgresExternalAdminPlaneValidCrashOwnerBridge(t)
	externalRootSHA256 := sha256.Sum256([]byte("root-a"))
	root.crashOwner = func(
		ctx context.Context,
		selector schema56PostgresExternalAdminPlaneSelector,
		stoppedSHA256 [sha256.Size]byte,
		callback func(context.Context, schema56PostgresExternalAdminPlaneCrashOwnerEvidence) error,
	) error {
		evidence, err := schema56PostgresExternalAdminPlaneNewCrashOwnerEvidence(
			selector,
			stoppedSHA256,
			sha256.Sum256([]byte("owner-a")),
			1,
			externalRootSHA256,
		)
		if err != nil {
			return err
		}
		return callback(ctx, evidence)
	}
	record, err := bridge.persistStopped55(context.Background(), stopped)
	if err != nil {
		t.Fatal(err)
	}
	root.crashOwner = func(
		ctx context.Context,
		selector schema56PostgresExternalAdminPlaneSelector,
		stoppedSHA256 [sha256.Size]byte,
		callback func(context.Context, schema56PostgresExternalAdminPlaneCrashOwnerEvidence) error,
	) error {
		evidence, err := schema56PostgresExternalAdminPlaneNewCrashOwnerEvidence(
			selector,
			stoppedSHA256,
			sha256.Sum256([]byte("owner-b")),
			2,
			sha256.Sum256([]byte("root-b")),
		)
		if err != nil {
			return err
		}
		return callback(ctx, evidence)
	}
	if resolved, err := bridge.resolveCurrent(context.Background(), record.key); !errors.Is(
		err,
		errSchema56PostgresExternalAdminPlaneCrashOwner,
	) || resolved != (schema56PostgresAdminPlaneCrashRecord{}) {
		t.Fatalf("spliced root resolved/error = %#v/%v", resolved, err)
	}

	var nilRecovery *schema56PostgresAdminPlaneCrashRecoveryCandidate
	if candidate, err := newSchema56PostgresExternalAdminPlaneCrashOwnerCandidate(provider, nilRecovery); !errors.Is(
		err,
		errSchema56PostgresExternalAdminPlaneCrashOwner,
	) || candidate != nil {
		t.Fatalf("nil recovery candidate/error = %#v/%v", candidate, err)
	}
	badKey := record.key
	badKey.manifestSHA256[0] ^= 0xff
	if _, err := bridge.resolveCurrent(context.Background(), badKey); !errors.Is(
		err,
		errSchema56PostgresExternalAdminPlaneCrashOwner,
	) {
		t.Fatalf("bad key error = %v", err)
	}
	badStopped := stopped
	badStopped.factsSHA256[0] ^= 0xff
	if _, err := bridge.persistStopped55(context.Background(), badStopped); !errors.Is(
		err,
		errSchema56PostgresExternalAdminPlaneCrashOwner,
	) {
		t.Fatalf("bad stopped receipt error = %v", err)
	}
	if store.writes.Load() != 1 {
		t.Fatalf("writes after invalid inputs = %d", store.writes.Load())
	}

	splicedRoot := &schema56PostgresExternalAdminPlaneRootFake{}
	provider.root = splicedRoot
	if _, err := bridge.resolveCurrent(context.Background(), record.key); !errors.Is(
		err,
		errSchema56PostgresExternalAdminPlaneCrashOwner,
	) {
		t.Fatalf("post-construction root splice error = %v", err)
	}
}

func TestSchema56PostgresExternalAdminPlaneCrashOwnerRejectsStaleEpoch(t *testing.T) {
	t.Parallel()
	bridge, _, root, stopped, _ := schema56PostgresExternalAdminPlaneValidCrashOwnerBridge(t)
	externalRootSHA256 := sha256.Sum256([]byte("external-root-authority"))
	epoch := uint64(2)
	root.crashOwner = func(
		ctx context.Context,
		selector schema56PostgresExternalAdminPlaneSelector,
		stoppedSHA256 [sha256.Size]byte,
		callback func(context.Context, schema56PostgresExternalAdminPlaneCrashOwnerEvidence) error,
	) error {
		evidence, err := schema56PostgresExternalAdminPlaneNewCrashOwnerEvidence(
			selector,
			stoppedSHA256,
			sha256.Sum256([]byte("external-owner")),
			epoch,
			externalRootSHA256,
		)
		if err != nil {
			return err
		}
		return callback(ctx, evidence)
	}
	record, err := bridge.persistStopped55(context.Background(), stopped)
	if err != nil {
		t.Fatal(err)
	}
	epoch = 1
	if resolved, err := bridge.resolveCurrent(context.Background(), record.key); !errors.Is(
		err,
		errSchema56PostgresExternalAdminPlaneCrashOwner,
	) || resolved != (schema56PostgresAdminPlaneCrashRecord{}) {
		t.Fatalf("stale owner resolved/error = %#v/%v", resolved, err)
	}
}

func TestSchema56PostgresExternalAdminPlaneCrashOwnerRejectsInvalidEvidenceAndOperation(t *testing.T) {
	t.Parallel()
	bridge, provider, _, stopped, _ := schema56PostgresExternalAdminPlaneValidCrashOwnerBridge(t)
	valid := schema56PostgresExternalAdminPlaneCrashOwnerEvidenceFixture(
		t,
		provider.selector,
		stopped.factsSHA256,
		1,
	)
	mutations := []func(*schema56PostgresExternalAdminPlaneCrashOwnerEvidence){
		func(value *schema56PostgresExternalAdminPlaneCrashOwnerEvidence) { value.selectorSHA256[0] ^= 0xff },
		func(value *schema56PostgresExternalAdminPlaneCrashOwnerEvidence) {
			value.stoppedReceiptSHA256[0] ^= 0xff
		},
		func(value *schema56PostgresExternalAdminPlaneCrashOwnerEvidence) { value.ownerID = [sha256.Size]byte{} },
		func(value *schema56PostgresExternalAdminPlaneCrashOwnerEvidence) { value.epoch = 0 },
		func(value *schema56PostgresExternalAdminPlaneCrashOwnerEvidence) {
			value.externalAuthoritySHA = [sha256.Size]byte{}
		},
		func(value *schema56PostgresExternalAdminPlaneCrashOwnerEvidence) { value.admissionClosed = false },
		func(value *schema56PostgresExternalAdminPlaneCrashOwnerEvidence) { value.factsSHA256[0] ^= 0xff },
	}
	for index, mutate := range mutations {
		value := valid
		mutate(&value)
		if err := schema56PostgresExternalAdminPlaneValidateCrashOwnerEvidence(
			provider.selector,
			stopped.factsSHA256,
			value,
		); !errors.Is(err, errSchema56PostgresExternalAdminPlaneCrashOwner) {
			t.Fatalf("invalid evidence %d error = %v", index, err)
		}
	}
	if _, err := schema56PostgresExternalAdminPlaneNewCrashOwnerEvidence(
		provider.selector,
		[sha256.Size]byte{},
		sha256.Sum256([]byte("owner")),
		1,
		sha256.Sum256([]byte("root")),
	); !errors.Is(err, errSchema56PostgresExternalAdminPlaneCrashOwner) {
		t.Fatalf("zero stopped hash error = %v", err)
	}
	if record, err := bridge.withOwner(
		context.Background(),
		[sha256.Size]byte{},
		schema56PostgresExternalAdminPlaneCrashOwnerPersistStopped55,
		stopped,
		schema56PostgresAdminPlaneCrashKey{},
	); !errors.Is(err, errSchema56PostgresExternalAdminPlaneCrashOwner) ||
		record != (schema56PostgresAdminPlaneCrashRecord{}) {
		t.Fatalf("zero stopped owner record/error = %#v/%v", record, err)
	}
	gate := &schema56PostgresExternalAdminPlaneCrashOwnerGate{}
	if err := gate.invoke(
		context.Background(),
		bridge,
		stopped.factsSHA256,
		99,
		stopped,
		schema56PostgresAdminPlaneCrashKey{},
		valid,
	); !errors.Is(err, errSchema56PostgresExternalAdminPlaneCrashOwner) {
		t.Fatalf("unknown operation error = %v", err)
	}
	var nilGate *schema56PostgresExternalAdminPlaneCrashOwnerGate
	if err := nilGate.invoke(
		context.Background(),
		bridge,
		stopped.factsSHA256,
		schema56PostgresExternalAdminPlaneCrashOwnerPersistStopped55,
		stopped,
		schema56PostgresAdminPlaneCrashKey{},
		valid,
	); !errors.Is(err, errSchema56PostgresExternalAdminPlaneCrashOwner) {
		t.Fatalf("nil gate invoke error = %v", err)
	}
	if _, err := nilGate.closeAndWait(context.Background()); !errors.Is(
		err,
		errSchema56PostgresExternalAdminPlaneCrashOwner,
	) {
		t.Fatalf("nil gate close error = %v", err)
	}
}

func TestSchema56PostgresExternalAdminPlaneCrashOwnerGateWaitsForInFlightCallback(t *testing.T) {
	t.Parallel()
	gate := &schema56PostgresExternalAdminPlaneCrashOwnerGate{inFlight: 1}
	type result struct {
		snapshot schema56PostgresExternalAdminPlaneCrashOwnerSnapshot
		err      error
	}
	resultChannel := make(chan result, 1)
	go func() {
		snapshot, err := gate.closeAndWait(context.Background())
		resultChannel <- result{snapshot: snapshot, err: err}
	}()
	for {
		gate.mu.Lock()
		if gate.closed && gate.done != nil {
			gate.attempts = 1
			gate.inFlight = 0
			close(gate.done)
			gate.done = nil
			gate.mu.Unlock()
			break
		}
		gate.mu.Unlock()
		runtime.Gosched()
	}
	select {
	case got := <-resultChannel:
		if got.err != nil || got.snapshot.attempts != 1 {
			t.Fatalf("snapshot/error = %#v/%v", got.snapshot, got.err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("gate did not finish")
	}
}

func schema56PostgresExternalAdminPlaneValidCrashOwnerBridge(t *testing.T) (
	*schema56PostgresExternalAdminPlaneCrashOwnerCandidate,
	*schema56PostgresExternalAdminPlaneProviderCandidate,
	*schema56PostgresExternalAdminPlaneRootFake,
	schema56PostgresExternallyLeasedStoppedReceipt,
	*schema56PostgresAdminPlaneCrashStoreFake,
) {
	t.Helper()
	chain, _ := schema56PostgresAdminPlaneValidStopChain(t, nil)
	provider := chain.provider
	root := provider.root.(*schema56PostgresExternalAdminPlaneRootFake)
	stopped, err := provider.changeToStopped(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	manifest := schema56PostgresAdminPlaneCrashManifestFixture()
	store := &schema56PostgresAdminPlaneCrashStoreFake{
		truth:    schema56PostgresAdminPlaneCrashStoppedTruthFixture(stopped),
		commit:   true,
		applyErr: errors.New("commit acknowledgement is comparison-only"),
	}
	recovery, err := newSchema56PostgresAdminPlaneCrashRecoveryCandidate(store, manifest)
	if err != nil {
		t.Fatal(err)
	}
	bridge, err := newSchema56PostgresExternalAdminPlaneCrashOwnerCandidate(provider, recovery)
	if err != nil {
		t.Fatal(err)
	}
	return bridge, provider, root, stopped, store
}

func schema56PostgresExternalAdminPlaneCrashOwnerEvidenceFixture(
	t *testing.T,
	selector schema56PostgresExternalAdminPlaneSelector,
	stoppedReceiptSHA256 [sha256.Size]byte,
	epoch uint64,
) schema56PostgresExternalAdminPlaneCrashOwnerEvidence {
	t.Helper()
	evidence, err := schema56PostgresExternalAdminPlaneNewCrashOwnerEvidence(
		selector,
		stoppedReceiptSHA256,
		sha256.Sum256([]byte("external-crash-owner")),
		epoch,
		sha256.Sum256([]byte("external-root-authority")),
	)
	if err != nil {
		t.Fatal(err)
	}
	return evidence
}
