package migration

import (
	"context"
	"crypto/sha256"
	"errors"
	"sync"
	"testing"
)

type schema56PostgresAdminPlanePreMarkerCoordinatorFakeExecutor struct {
	mu       sync.Mutex
	calls    int
	leaseWas *schema56PostgresExternalAdminPlaneLeaseLifetime
	fail     bool
}

func (fake *schema56PostgresAdminPlanePreMarkerCoordinatorFakeExecutor) bootstrapStopped55(
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	lease schema56PostgresExternalAdminPlaneLeaseEvidence,
	stopped schema56PostgresExternallyLeasedStoppedReceipt,
	owner schema56PostgresAdminPlaneCrashOwner,
	manifest schema56PostgresAdminPlaneCrashManifest,
) (schema56PostgresAdminPlaneCrashRecord, error) {
	fake.mu.Lock()
	fake.calls++
	fake.leaseWas = lease.lifetime
	fail := fake.fail
	fake.mu.Unlock()
	if fail || ctx == nil || ctx.Err() != nil || !lease.lifetime.isOpen() ||
		schema56PostgresExternalAdminPlaneValidateSelector(selector) != nil ||
		schema56PostgresExternalAdminPlaneValidateStoppedReceipt(stopped) != nil ||
		schema56PostgresAdminPlaneValidateCrashOwner(owner) != nil ||
		schema56PostgresAdminPlaneValidateCrashManifest(manifest) != nil {
		return schema56PostgresAdminPlaneCrashRecord{},
			errSchema56PostgresAdminPlanePreMarkerCoordinator
	}
	transition := schema56PostgresAdminPlaneCrashTransition{
		key: schema56PostgresAdminPlaneCrashKey{
			selectorSHA256:       schema56PostgresAdminPlaneCrashSelectorSHA256(selector),
			stoppedReceiptSHA256: stopped.factsSHA256,
			manifestSHA256:       manifest.factsSHA256,
		},
		phase: schema56PostgresAdminPlaneDurableStopped55,
		owner: owner, manifest: manifest,
	}
	return schema56PostgresAdminPlaneNewCrashRecord(
		transition,
		schema56PostgresAdminPlaneCrashStoppedTruthFixture(stopped),
	)
}

func TestSchema56PostgresAdminPlanePreMarkerCoordinatorRunsInsideBothExternalLifetimes(t *testing.T) {
	chain, selector := schema56PostgresAdminPlaneValidStopChain(t, nil)
	provider := chain.provider
	root := provider.root.(*schema56PostgresExternalAdminPlaneRootFake)
	var ownerLifetimeOpen bool
	root.crashOwner = func(
		ctx context.Context,
		gotSelector schema56PostgresExternalAdminPlaneSelector,
		stoppedReceiptSHA256 [sha256.Size]byte,
		callback func(context.Context, schema56PostgresExternalAdminPlaneCrashOwnerEvidence) error,
	) error {
		if gotSelector != selector {
			return errSchema56PostgresExternalAdminPlaneCrashOwner
		}
		evidence, err := schema56PostgresExternalAdminPlaneNewCrashOwnerEvidence(
			selector,
			stoppedReceiptSHA256,
			sha256.Sum256([]byte("coordinator-owner")),
			7,
			sha256.Sum256([]byte("coordinator-external-root")),
		)
		if err != nil {
			return err
		}
		ownerLifetimeOpen = true
		return callback(ctx, evidence)
	}
	manifest, err := schema56PostgresAdminPlaneApprovedCrashManifest()
	if err != nil {
		t.Fatal(err)
	}
	fake := &schema56PostgresAdminPlanePreMarkerCoordinatorFakeExecutor{}
	coordinator := &schema56PostgresAdminPlanePreMarkerCoordinator{
		provider: provider,
		manifest: manifest,
		executor: fake,
	}
	record, err := coordinator.bootstrapStopped55(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !ownerLifetimeOpen || record.phase != schema56PostgresAdminPlaneDurableStopped55 ||
		schema56PostgresAdminPlaneValidateCrashRecord(record, manifest) != nil {
		t.Fatalf("owner lifetime/record = %v/%#v", ownerLifetimeOpen, record)
	}
	fake.mu.Lock()
	calls, lifetime := fake.calls, fake.leaseWas
	fake.mu.Unlock()
	if calls != 1 || lifetime == nil || lifetime.isOpen() {
		t.Fatalf("executor calls/lifetime/open = %d/%p/%v", calls, lifetime, lifetime != nil && lifetime.isOpen())
	}
	if second, err := coordinator.bootstrapStopped55(context.Background()); second != (schema56PostgresAdminPlaneCrashRecord{}) ||
		!errors.Is(err, errSchema56PostgresAdminPlanePreMarkerCoordinator) {
		t.Fatalf("second record/error = %#v/%v", second, err)
	}
}

func TestSchema56PostgresAdminPlanePreMarkerCoordinatorRejectsOwnerCardinalityAndExecutorFailure(t *testing.T) {
	for _, test := range []struct {
		name      string
		callbacks int
		fail      bool
	}{
		{name: "missing owner callback", callbacks: 0},
		{name: "duplicate owner callback", callbacks: 2},
		{name: "bootstrap executor failure", callbacks: 1, fail: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			chain, selector := schema56PostgresAdminPlaneValidStopChain(t, nil)
			provider := chain.provider
			root := provider.root.(*schema56PostgresExternalAdminPlaneRootFake)
			root.crashOwner = func(
				ctx context.Context,
				_ schema56PostgresExternalAdminPlaneSelector,
				stoppedReceiptSHA256 [sha256.Size]byte,
				callback func(context.Context, schema56PostgresExternalAdminPlaneCrashOwnerEvidence) error,
			) error {
				for attempt := 0; attempt < test.callbacks; attempt++ {
					evidence, err := schema56PostgresExternalAdminPlaneNewCrashOwnerEvidence(
						selector,
						stoppedReceiptSHA256,
						sha256.Sum256([]byte("coordinator-owner")),
						uint64(attempt+1),
						sha256.Sum256([]byte("coordinator-external-root")),
					)
					if err != nil {
						return err
					}
					if err := callback(ctx, evidence); err != nil {
						return err
					}
				}
				return nil
			}
			manifest, err := schema56PostgresAdminPlaneApprovedCrashManifest()
			if err != nil {
				t.Fatal(err)
			}
			coordinator := &schema56PostgresAdminPlanePreMarkerCoordinator{
				provider: provider,
				manifest: manifest,
				executor: &schema56PostgresAdminPlanePreMarkerCoordinatorFakeExecutor{fail: test.fail},
			}
			if record, err := coordinator.bootstrapStopped55(context.Background()); record != (schema56PostgresAdminPlaneCrashRecord{}) ||
				!errors.Is(err, errSchema56PostgresAdminPlanePreMarkerCoordinator) {
				t.Fatalf("record/error = %#v/%v", record, err)
			}
		})
	}
}

func TestSchema56PostgresAdminPlanePreMarkerCoordinatorProductionConstructorBindsPinnedC1(t *testing.T) {
	chain, _ := schema56PostgresAdminPlaneValidStopChain(t, nil)
	coordinator, err := newSchema56PostgresAdminPlanePreMarkerCoordinator(chain.provider)
	if err != nil {
		t.Fatal(err)
	}
	production, ok := coordinator.executor.(*schema56PostgresAdminPlanePreMarkerPostgresExecutor)
	if !ok || production.pinned == nil || production.pinned.plane != chain.controlPlane ||
		production.pinned.session != chain.controlPlane.sessions[0] {
		t.Fatalf("production executor = %#v", production)
	}
	if coordinator.manifest.factsSHA256 == ([sha256.Size]byte{}) {
		t.Fatal("production coordinator has no approved manifest")
	}
}
