package migration

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
)

type schema56PostgresAdminPlaneCommittedMarkerCoordinatorFake struct {
	manifest schema56PostgresAdminPlaneCrashManifest
	base     schema56PostgresAdminPlaneCrashLiveTruth
	err      error
	dirty    atomic.Int32
	clean    atomic.Int32
}

func (fake *schema56PostgresAdminPlaneCommittedMarkerCoordinatorFake) persistDirty56(
	_ context.Context,
	prior schema56PostgresAdminPlaneCrashRecord,
) (schema56PostgresAdminPlaneCrashRecord, error) {
	fake.dirty.Add(1)
	return fake.persist(prior, schema56PostgresAdminPlaneDurableDirty56)
}

func (fake *schema56PostgresAdminPlaneCommittedMarkerCoordinatorFake) persistClean56(
	_ context.Context,
	prior schema56PostgresAdminPlaneCrashRecord,
) (schema56PostgresAdminPlaneCrashRecord, error) {
	fake.clean.Add(1)
	return fake.persist(prior, schema56PostgresAdminPlaneDurableClean56)
}

func (fake *schema56PostgresAdminPlaneCommittedMarkerCoordinatorFake) persist(
	prior schema56PostgresAdminPlaneCrashRecord,
	phase schema56PostgresAdminPlaneDurablePhase,
) (schema56PostgresAdminPlaneCrashRecord, error) {
	if fake.err != nil {
		return schema56PostgresAdminPlaneCrashRecord{}, fake.err
	}
	transition := schema56PostgresAdminPlaneCrashTransition{
		key: prior.key, phase: phase, owner: prior.owner, prior: prior, manifest: fake.manifest,
	}
	truth := schema56PostgresAdminPlaneCrashTruthForPhase(fake.manifest, fake.base, phase)
	return schema56PostgresAdminPlaneNewCrashRecord(transition, truth)
}

func TestSchema56PostgresAdminPlaneForwardMarkerResolverBindsReceiptAndChain(t *testing.T) {
	t.Parallel()
	resolver, coordinator, receipt, stopped := schema56PostgresAdminPlaneForwardMarkerResolverFixture(t)
	if err := resolver.ResolveCommittedMarker(
		context.Background(), receipt, forwardCommittedMarkerDirty,
	); err != nil {
		t.Fatal(err)
	}
	dirty, err := resolver.currentRecord()
	if err != nil || dirty.phase != schema56PostgresAdminPlaneDurableDirty56 ||
		dirty.priorRecordSHA256 != stopped.factsSHA256 {
		t.Fatalf("dirty/error = %#v/%v", dirty, err)
	}
	if err := resolver.ResolveCommittedMarker(
		context.Background(), receipt, forwardCommittedMarkerClean,
	); err != nil {
		t.Fatal(err)
	}
	clean, err := resolver.currentRecord()
	if err != nil || clean.phase != schema56PostgresAdminPlaneDurableClean56 ||
		clean.priorRecordSHA256 != dirty.factsSHA256 ||
		coordinator.dirty.Load() != 1 || coordinator.clean.Load() != 1 {
		t.Fatalf("clean/error/calls = %#v/%v/%d/%d", clean, err, coordinator.dirty.Load(), coordinator.clean.Load())
	}
}

func TestSchema56PostgresAdminPlaneForwardMarkerResolverRejectsSequenceAndReceiptDrift(t *testing.T) {
	t.Parallel()
	resolver, coordinator, receipt, stopped := schema56PostgresAdminPlaneForwardMarkerResolverFixture(t)
	if err := resolver.ResolveCommittedMarker(
		context.Background(), receipt, forwardCommittedMarkerClean,
	); !errors.Is(err, errSchema56PostgresAdminPlaneForwardMarkerResolver) {
		t.Fatalf("clean before dirty error = %v", err)
	}
	drifted := receipt
	drifted.BusinessSHA256[0] ^= 0xff
	if err := resolver.ResolveCommittedMarker(
		context.Background(), drifted, forwardCommittedMarkerDirty,
	); !errors.Is(err, errSchema56PostgresAdminPlaneForwardMarkerResolver) {
		t.Fatalf("receipt drift error = %v", err)
	}
	current, err := resolver.currentRecord()
	if err != nil || current != stopped || coordinator.dirty.Load() != 0 || coordinator.clean.Load() != 0 {
		t.Fatalf("record/error/calls = %#v/%v/%d/%d", current, err, coordinator.dirty.Load(), coordinator.clean.Load())
	}
}

func TestSchema56PostgresAdminPlaneForwardMarkerResolverFailureDoesNotAdvance(t *testing.T) {
	t.Parallel()
	resolver, coordinator, receipt, stopped := schema56PostgresAdminPlaneForwardMarkerResolverFixture(t)
	coordinator.err = errors.New("fresh phase resolution failed")
	if err := resolver.ResolveCommittedMarker(
		context.Background(), receipt, forwardCommittedMarkerDirty,
	); !errors.Is(err, errSchema56PostgresAdminPlaneForwardMarkerResolver) {
		t.Fatalf("coordinator error = %v", err)
	}
	current, err := resolver.currentRecord()
	if err != nil || current != stopped || coordinator.dirty.Load() != 1 {
		t.Fatalf("record/error/calls = %#v/%v/%d", current, err, coordinator.dirty.Load())
	}
}

func schema56PostgresAdminPlaneForwardMarkerResolverFixture(t *testing.T) (
	*schema56PostgresAdminPlaneForwardMarkerResolver,
	*schema56PostgresAdminPlaneCommittedMarkerCoordinatorFake,
	forwardStopReceipt,
	schema56PostgresAdminPlaneCrashRecord,
) {
	t.Helper()
	_, _, manifest, owner, truth := schema56PostgresAdminPlaneCrashValidFixture(t)
	transition := schema56PostgresAdminPlaneCrashTransition{
		key: schema56PostgresAdminPlaneCrashKey{
			selectorSHA256:       owner.selectorSHA256,
			stoppedReceiptSHA256: truth.stoppedReceiptSHA256,
			manifestSHA256:       manifest.factsSHA256,
		},
		phase: schema56PostgresAdminPlaneDurableStopped55,
		owner: owner, manifest: manifest,
	}
	stopped, err := schema56PostgresAdminPlaneNewCrashRecord(transition, truth)
	if err != nil {
		t.Fatal(err)
	}
	coordinator := &schema56PostgresAdminPlaneCommittedMarkerCoordinatorFake{
		manifest: manifest,
		base:     truth,
	}
	resolver, err := newSchema56PostgresAdminPlaneForwardMarkerResolver(
		coordinator,
		manifest,
		stopped,
	)
	if err != nil {
		t.Fatal(err)
	}
	receipt := forwardStopReceipt{
		Current: 55, Target: 56,
		StopStateSHA256: stopped.stopStateSHA256,
		CatalogSHA256:   stopped.catalogSHA256,
		BusinessSHA256:  stopped.businessSHA256,
	}
	return resolver, coordinator, receipt, stopped
}
