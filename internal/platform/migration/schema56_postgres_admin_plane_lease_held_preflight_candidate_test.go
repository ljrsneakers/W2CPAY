package migration

import (
	"context"
	"errors"
	"sync"
	"testing"
)

type schema56PostgresAdminPlaneLeaseHeldInnerFakeCandidate struct {
	mu       sync.Mutex
	phase    schema56PostgresAdminPlaneDurablePhase
	closed   bool
	prepared bool
}

func (fake *schema56PostgresAdminPlaneLeaseHeldInnerFakeCandidate) Open(
	string,
) (targetForwardPreflight, error) {
	return nil, errSchema56PostgresAdminPlaneLeaseHeldPreflightCandidate
}

func (fake *schema56PostgresAdminPlaneLeaseHeldInnerFakeCandidate) Prepare(
	_ context.Context,
	input forwardPreflightInput,
) (forwardStopReceipt, error) {
	fake.mu.Lock()
	defer fake.mu.Unlock()
	if fake.closed || fake.prepared || input.Current != 55 || input.Target != 56 ||
		input.Authorized != 56 || !input.Candidate {
		return forwardStopReceipt{},
			errSchema56PostgresAdminPlaneLeaseHeldPreflightCandidate
	}
	fake.prepared = true
	fake.phase = schema56PostgresAdminPlaneDurableStopped55
	return forwardStopReceipt{
		Current: 55, Target: 56,
		StopStateSHA256: [32]byte{1},
		CatalogSHA256:   [32]byte{2},
		BusinessSHA256:  [32]byte{3},
	}, nil
}

func (fake *schema56PostgresAdminPlaneLeaseHeldInnerFakeCandidate) VerifyCommittedStop(
	_ context.Context,
	_ forwardStopReceipt,
	phase forwardPreflightPhase,
) error {
	fake.mu.Lock()
	defer fake.mu.Unlock()
	if fake.closed || !fake.prepared ||
		(phase != forwardPreflightBeforeDirtyMarker &&
			phase != forwardPreflightBeforeCleanMarker) {
		return errSchema56PostgresAdminPlaneLeaseHeldPreflightCandidate
	}
	return nil
}

func (fake *schema56PostgresAdminPlaneLeaseHeldInnerFakeCandidate) ResolveCommittedMarker(
	_ context.Context,
	_ forwardStopReceipt,
	phase forwardCommittedMarkerPhase,
) error {
	fake.mu.Lock()
	defer fake.mu.Unlock()
	if fake.closed || !fake.prepared {
		return errSchema56PostgresAdminPlaneLeaseHeldPreflightCandidate
	}
	switch phase {
	case forwardCommittedMarkerDirty:
		if fake.phase != schema56PostgresAdminPlaneDurableStopped55 {
			return errSchema56PostgresAdminPlaneLeaseHeldPreflightCandidate
		}
		fake.phase = schema56PostgresAdminPlaneDurableDirty56
	case forwardCommittedMarkerClean:
		if fake.phase != schema56PostgresAdminPlaneDurableDirty56 {
			return errSchema56PostgresAdminPlaneLeaseHeldPreflightCandidate
		}
		fake.phase = schema56PostgresAdminPlaneDurableClean56
	default:
		return errSchema56PostgresAdminPlaneLeaseHeldPreflightCandidate
	}
	return nil
}

func (fake *schema56PostgresAdminPlaneLeaseHeldInnerFakeCandidate) currentRecord() (
	schema56PostgresAdminPlaneCrashRecord,
	error,
) {
	fake.mu.Lock()
	defer fake.mu.Unlock()
	if fake.closed || !fake.prepared {
		return schema56PostgresAdminPlaneCrashRecord{},
			errSchema56PostgresAdminPlaneLeaseHeldPreflightCandidate
	}
	return schema56PostgresAdminPlaneCrashRecord{phase: fake.phase}, nil
}

func (fake *schema56PostgresAdminPlaneLeaseHeldInnerFakeCandidate) Close() error {
	fake.mu.Lock()
	fake.closed = true
	fake.mu.Unlock()
	return nil
}

func TestSchema56PostgresAdminPlaneLeaseHeldPreflightKeepsLeaseThroughCleanMarkerCandidate(
	t *testing.T,
) {
	chain, _ := schema56PostgresAdminPlaneValidStopChain(t, nil)
	inner := &schema56PostgresAdminPlaneLeaseHeldInnerFakeCandidate{}
	var observedLease *schema56PostgresExternalAdminPlaneLeaseLifetime
	preflight, err := newSchema56PostgresAdminPlaneLeaseHeldPreflightWithOpenerCandidate(
		context.Background(),
		chain.provider,
		func(
			_ *schema56PostgresExternalAdminPlaneProviderCandidate,
			_ schema56PostgresExternalAdminPlaneSelector,
			lease schema56PostgresExternalAdminPlaneLeaseEvidence,
			_ schema56PostgresExternallyLeasedStoppedReceipt,
		) (schema56PostgresAdminPlaneLeaseHeldInnerCandidate, error) {
			observedLease = lease.lifetime
			return inner, nil
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := preflight.Prepare(context.Background(), forwardPreflightInput{
		Current: 55, Target: 56, Authorized: 56, Candidate: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if observedLease == nil || !observedLease.isOpen() {
		t.Fatal("external lease was not held after Prepare")
	}
	if _, err := preflight.Prepare(context.Background(), forwardPreflightInput{
		Current: 55, Target: 56, Authorized: 56, Candidate: true,
	}); !errors.Is(err, errSchema56PostgresAdminPlaneLeaseHeldPreflightCandidate) {
		t.Fatalf("duplicate Prepare error = %v", err)
	}
	if err := preflight.VerifyCommittedStop(
		context.Background(), receipt, forwardPreflightBeforeDirtyMarker,
	); err != nil {
		t.Fatal(err)
	}
	if err := preflight.ResolveCommittedMarker(
		context.Background(), receipt, forwardCommittedMarkerDirty,
	); err != nil {
		t.Fatal(err)
	}
	if !observedLease.isOpen() {
		t.Fatal("external lease closed after dirty marker")
	}
	if err := preflight.VerifyCommittedStop(
		context.Background(), receipt, forwardPreflightBeforeCleanMarker,
	); err != nil {
		t.Fatal(err)
	}
	if err := preflight.ResolveCommittedMarker(
		context.Background(), receipt, forwardCommittedMarkerClean,
	); err != nil {
		t.Fatal(err)
	}
	if observedLease.isOpen() {
		t.Fatal("external lease remained open after clean resolution")
	}
	if err := preflight.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestSchema56PostgresAdminPlaneLeaseHeldPreflightCloseBeforeCleanFailsStoppedCandidate(
	t *testing.T,
) {
	chain, _ := schema56PostgresAdminPlaneValidStopChain(t, nil)
	root := chain.provider.root.(*schema56PostgresExternalAdminPlaneRootFake)
	var terminated bool
	var terminatedWhileLeaseOpen bool
	root.terminateControls = func(
		_ context.Context,
		_ schema56PostgresExternalAdminPlaneSelector,
		evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
		_ []postgresControlSessionIdentity,
	) error {
		terminated = true
		terminatedWhileLeaseOpen = evidence.lifetime != nil && evidence.lifetime.isOpen()
		return nil
	}
	inner := &schema56PostgresAdminPlaneLeaseHeldInnerFakeCandidate{}
	var observedLease *schema56PostgresExternalAdminPlaneLeaseLifetime
	preflight, err := newSchema56PostgresAdminPlaneLeaseHeldPreflightWithOpenerCandidate(
		context.Background(),
		chain.provider,
		func(
			_ *schema56PostgresExternalAdminPlaneProviderCandidate,
			_ schema56PostgresExternalAdminPlaneSelector,
			lease schema56PostgresExternalAdminPlaneLeaseEvidence,
			_ schema56PostgresExternallyLeasedStoppedReceipt,
		) (schema56PostgresAdminPlaneLeaseHeldInnerCandidate, error) {
			observedLease = lease.lifetime
			return inner, nil
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := preflight.Prepare(context.Background(), forwardPreflightInput{
		Current: 55, Target: 56, Authorized: 56, Candidate: true,
	}); err != nil {
		t.Fatal(err)
	}
	if observedLease == nil || !observedLease.isOpen() {
		t.Fatal("external lease was not held before abort")
	}
	if err := preflight.Close(); !errors.Is(
		err,
		errSchema56PostgresAdminPlaneLeaseHeldPreflightCandidate,
	) {
		t.Fatalf("unresolved close error = %v", err)
	}
	if observedLease.isOpen() {
		t.Fatal("external lease remained open after fail-stopped close")
	}
	if !terminated || !terminatedWhileLeaseOpen {
		t.Fatal("exact control sessions were not terminated before lease cancellation")
	}
	if err := preflight.Close(); !errors.Is(
		err,
		errSchema56PostgresAdminPlaneLeaseHeldPreflightCandidate,
	) {
		t.Fatalf("memoized unresolved close error = %v", err)
	}
}

func TestSchema56PostgresAdminPlaneLeaseHeldPreflightTerminationFailureIsLatchedCandidate(
	t *testing.T,
) {
	chain, _ := schema56PostgresAdminPlaneValidStopChain(t, nil)
	root := chain.provider.root.(*schema56PostgresExternalAdminPlaneRootFake)
	terminationCalls := 0
	var observedLease *schema56PostgresExternalAdminPlaneLeaseLifetime
	root.terminateControls = func(
		_ context.Context,
		_ schema56PostgresExternalAdminPlaneSelector,
		evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
		_ []postgresControlSessionIdentity,
	) error {
		terminationCalls++
		if evidence.lifetime == nil || !evidence.lifetime.isOpen() {
			t.Fatal("termination was attempted after lease cancellation")
		}
		return errors.New("injected exact control-session termination failure")
	}
	preflight, err := newSchema56PostgresAdminPlaneLeaseHeldPreflightWithOpenerCandidate(
		context.Background(),
		chain.provider,
		func(
			_ *schema56PostgresExternalAdminPlaneProviderCandidate,
			_ schema56PostgresExternalAdminPlaneSelector,
			lease schema56PostgresExternalAdminPlaneLeaseEvidence,
			_ schema56PostgresExternallyLeasedStoppedReceipt,
		) (schema56PostgresAdminPlaneLeaseHeldInnerCandidate, error) {
			observedLease = lease.lifetime
			return &schema56PostgresAdminPlaneLeaseHeldInnerFakeCandidate{}, nil
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := preflight.Prepare(context.Background(), forwardPreflightInput{
		Current: 55, Target: 56, Authorized: 56, Candidate: true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := preflight.Close(); !errors.Is(
		err,
		errSchema56PostgresAdminPlaneLeaseHeldPreflightCandidate,
	) {
		t.Fatalf("termination-failure close error = %v", err)
	}
	if terminationCalls != 1 || observedLease == nil || observedLease.isOpen() {
		t.Fatalf("termination calls/lease = %d/%v", terminationCalls, observedLease)
	}
	preflight.mu.Lock()
	abortErr := preflight.abortErr
	preflight.mu.Unlock()
	if !errors.Is(abortErr, errSchema56PostgresAdminPlaneLeaseHeldPreflightCandidate) {
		t.Fatalf("latched abort error = %v", abortErr)
	}
	if err := preflight.Close(); !errors.Is(
		err,
		errSchema56PostgresAdminPlaneLeaseHeldPreflightCandidate,
	) || terminationCalls != 1 {
		t.Fatalf("memoized termination failure/calls = %v/%d", err, terminationCalls)
	}
}
