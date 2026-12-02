package migration

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestTargetForwardPreflightLifecycleIsInsideDriverLock(t *testing.T) {
	events := make([]string, 0, 8)
	underlying := &forwardGuardFakeDriver{version: 55, events: &events}
	preflight := &targetForwardPreflightFake{
		underlying: underlying,
		events:     &events,
	}
	guard := newForwardGuardDriverWithPreflights(
		underlying,
		map[uint]targetForwardPreflight{56: preflight},
	)
	if err := setProtectedForwardPolicyContext(guard,
		context.Background(),
		candidatePolicy(56, 56),
	); err != nil {
		t.Fatal(err)
	}

	if err := guard.Lock(); err != nil {
		t.Fatalf("lock target candidate: %v", err)
	}
	if err := guard.SetVersion(56, true); err != nil {
		t.Fatalf("set dirty marker: %v", err)
	}
	if err := guard.SetVersion(56, false); err != nil {
		t.Fatalf("set clean marker: %v", err)
	}
	if err := guard.Unlock(); err != nil {
		t.Fatalf("unlock target candidate: %v", err)
	}

	want := []string{
		"lock",
		"identity",
		"version",
		"prepare",
		"verify:before-dirty",
		"set-version:56:true",
		"resolve:dirty",
		"verify:before-clean",
		"set-version:56:false",
		"resolve:clean",
		"unlock",
	}
	if !reflect.DeepEqual(events, want) {
		t.Fatalf("events = %#v; want %#v", events, want)
	}
	if preflight.prepareCalls != 1 || preflight.verifyCalls != 2 || preflight.resolveCalls != 2 {
		t.Fatalf(
			"prepare calls=%d verify calls=%d resolve calls=%d",
			preflight.prepareCalls,
			preflight.verifyCalls,
			preflight.resolveCalls,
		)
	}
	controlSessionSets := append(
		[][]postgresControlSessionIdentity{preflight.prepareControlSessions},
		preflight.verifyControlSessions...,
	)
	controlSessionSets = append(controlSessionSets, preflight.resolveControlSessions...)
	for index, sessions := range controlSessionSets {
		if len(sessions) != 2 {
			t.Fatalf(
				"preflight context %d control sessions = %d, want 2",
				index,
				len(sessions),
			)
		}
	}
	phaseContexts := append(
		[]context.Context{preflight.prepareContext},
		preflight.verifyContexts...,
	)
	phaseContexts = append(phaseContexts, preflight.resolveContexts...)
	for index, phaseContext := range phaseContexts {
		escaped := context.WithoutCancel(phaseContext)
		if _, err := schema56ProtectedPostgresControlSessionCapabilitiesFromContext(
			escaped,
		); !errors.Is(err, ErrSchema56ProtectedPostgresControlSession) {
			t.Fatalf("escaped preflight phase %d capability error = %v", index, err)
		}
	}
}

func TestTargetForwardPreflightRefusalUnlocksWithoutMarker(t *testing.T) {
	prepareErr := errors.New("business refusal")
	underlying := &forwardGuardFakeDriver{version: 55}
	preflight := &targetForwardPreflightFake{
		underlying: underlying,
		prepareErr: prepareErr,
	}
	guard := newForwardGuardDriverWithPreflights(
		underlying,
		map[uint]targetForwardPreflight{56: preflight},
	)
	if err := setProtectedForwardPolicy(guard, candidatePolicy(56, 56)); err != nil {
		t.Fatal(err)
	}

	err := guard.Lock()
	if !errors.Is(err, prepareErr) {
		t.Fatalf("lock error = %v", err)
	}
	assertRejectedForwardGuard(t, underlying)
}

func TestTargetForwardPreflightIsMandatoryAboveRepairCandidate(t *testing.T) {
	underlying := &forwardGuardFakeDriver{version: 55}
	guard := newForwardGuardDriver(underlying)
	if err := setProtectedForwardPolicy(guard, candidatePolicy(56, 56)); err != nil {
		t.Fatal(err)
	}

	err := guard.Lock()
	if !errors.Is(err, ErrTargetForwardPreflightRequired) {
		t.Fatalf("lock error = %v", err)
	}
	assertRejectedForwardGuard(t, underlying)
}

func TestTargetForwardPreflightRequiresOuterControlSessionIdentity(
	t *testing.T,
) {
	t.Parallel()

	underlying := &forwardGuardFakeDriver{version: 55}
	preflight := &targetForwardPreflightFake{underlying: underlying}
	guard := newForwardGuardDriverWithPreflights(
		underlying,
		map[uint]targetForwardPreflight{56: preflight},
	)
	if err := guard.setPolicy(candidatePolicy(56, 56)); err != nil {
		t.Fatal(err)
	}
	if err := guard.Lock(); !errors.Is(err, ErrPostgresControlSessionIdentity) {
		t.Fatalf("lock error = %v", err)
	}
	assertRejectedForwardGuard(t, underlying)
}

func TestTargetForwardPreflightRejectsGenericMigrationDriverIdentity(
	t *testing.T,
) {
	t.Parallel()

	underlying := &boundedLockFakeDriver{}
	preflight := &targetForwardPreflightFake{}
	guard := newForwardGuardDriverWithPreflights(
		underlying,
		map[uint]targetForwardPreflight{56: preflight},
	)
	if err := setProtectedForwardPolicy(
		guard,
		candidatePolicy(56, 56),
	); err != nil {
		t.Fatal(err)
	}
	if err := guard.Lock(); !errors.Is(
		err,
		ErrSchema56ProtectedPostgresControlSession,
	) {
		t.Fatalf("lock error = %v", err)
	}
	if underlying.unlockCalls != 1 {
		t.Fatalf("underlying unlock calls = %d, want 1", underlying.unlockCalls)
	}
	if preflight.prepareCalls != 0 {
		t.Fatalf("preflight prepare calls = %d, want 0", preflight.prepareCalls)
	}
}

func TestReleaseAndRepairCandidateDoNotRunFutureTargetPreflight(t *testing.T) {
	tests := []struct {
		name    string
		current int
		policy  forwardPolicy
		target  uint
	}{
		{
			name:    "released v54",
			current: 53,
			policy:  releasePolicy(54),
			target:  54,
		},
		{
			name:    "repair candidate v55",
			current: 54,
			policy:  candidatePolicy(55, 55),
			target:  55,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			underlying := &forwardGuardFakeDriver{version: test.current}
			preflight := &targetForwardPreflightFake{
				underlying: underlying,
			}
			guard := newForwardGuardDriverWithPreflights(
				underlying,
				map[uint]targetForwardPreflight{test.target: preflight},
			)
			if err := guard.setPolicy(test.policy); err != nil {
				t.Fatal(err)
			}
			if err := guard.Lock(); err != nil {
				t.Fatal(err)
			}
			if preflight.prepareCalls != 0 || preflight.verifyCalls != 0 {
				t.Fatalf(
					"prepare=%d verify=%d; future preflight ran",
					preflight.prepareCalls,
					preflight.verifyCalls,
				)
			}
			if err := guard.Unlock(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestReleaseAndRepairCandidateDoNotRequirePostgresIdentityProvider(
	t *testing.T,
) {
	t.Parallel()

	for _, test := range []struct {
		current int
		policy  forwardPolicy
	}{
		{current: 53, policy: releasePolicy(54)},
		{current: 54, policy: candidatePolicy(55, 55)},
	} {
		underlying := &boundedLockFakeDriver{version: test.current}
		guard := newForwardGuardDriver(underlying)
		if err := guard.setPolicy(test.policy); err != nil {
			t.Fatal(err)
		}
		if err := guard.Lock(); err != nil {
			t.Fatalf("target v%d lock: %v", test.policy.target, err)
		}
		if err := guard.Unlock(); err != nil {
			t.Fatalf("target v%d unlock: %v", test.policy.target, err)
		}
	}
}

func TestTargetForwardPreflightRequiresExactAdjacentBase(t *testing.T) {
	underlying := &forwardGuardFakeDriver{version: 54}
	preflight := &targetForwardPreflightFake{
		underlying: underlying,
	}
	guard := newForwardGuardDriverWithPreflights(
		underlying,
		map[uint]targetForwardPreflight{56: preflight},
	)
	if err := setProtectedForwardPolicy(guard, candidatePolicy(56, 56)); err != nil {
		t.Fatal(err)
	}

	err := guard.Lock()
	if !errors.Is(err, ErrTargetForwardPreflightBase) {
		t.Fatalf("lock error = %v", err)
	}
	if preflight.prepareCalls != 0 {
		t.Fatalf("prepare calls = %d; want 0", preflight.prepareCalls)
	}
	assertRejectedForwardGuard(t, underlying)
}

func TestTargetForwardPreflightRejectsInvalidReceiptBeforeMarker(t *testing.T) {
	underlying := &forwardGuardFakeDriver{version: 55}
	preflight := &targetForwardPreflightFake{
		underlying:     underlying,
		invalidReceipt: true,
	}
	guard := newForwardGuardDriverWithPreflights(
		underlying,
		map[uint]targetForwardPreflight{56: preflight},
	)
	if err := setProtectedForwardPolicy(guard, candidatePolicy(56, 56)); err != nil {
		t.Fatal(err)
	}

	err := guard.Lock()
	if !errors.Is(err, ErrTargetForwardPreflightReceipt) {
		t.Fatalf("lock error = %v", err)
	}
	assertRejectedForwardGuard(t, underlying)
}

func TestTargetForwardPreflightRejectsMissingReceiptBeforeMarker(t *testing.T) {
	underlying := &forwardGuardFakeDriver{version: 55}
	preflight := &targetForwardPreflightFake{
		underlying: underlying,
	}
	guard := newForwardGuardDriverWithPreflights(
		underlying,
		map[uint]targetForwardPreflight{56: preflight},
	)
	if err := setProtectedForwardPolicy(guard, candidatePolicy(56, 56)); err != nil {
		t.Fatal(err)
	}
	if err := guard.Lock(); err != nil {
		t.Fatal(err)
	}
	guard.policyMu.Lock()
	guard.active.receipt = nil
	guard.policyMu.Unlock()

	err := guard.SetVersion(56, true)
	if !errors.Is(err, ErrTargetForwardPreflightReceipt) {
		t.Fatalf("set dirty marker error = %v", err)
	}
	if underlying.setVersionCalls != 0 {
		t.Fatalf("set-version calls = %d; want 0", underlying.setVersionCalls)
	}
	if err := guard.Unlock(); err != nil {
		t.Fatal(err)
	}
}

func TestTargetForwardPreflightHonorsCancelledPolicyContext(t *testing.T) {
	underlying := &forwardGuardFakeDriver{version: 55}
	preflight := &targetForwardPreflightFake{
		underlying: underlying,
	}
	guard := newForwardGuardDriverWithPreflights(
		underlying,
		map[uint]targetForwardPreflight{56: preflight},
	)
	ctx, cancel := context.WithCancel(context.Background())
	if err := setProtectedForwardPolicyContext(guard, ctx, candidatePolicy(56, 56)); err != nil {
		t.Fatal(err)
	}
	cancel()

	err := guard.Lock()
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("lock error = %v", err)
	}
	if preflight.prepareCalls != 0 {
		t.Fatalf("prepare calls = %d; want 0", preflight.prepareCalls)
	}
	assertRejectedForwardGuard(t, underlying)
}

func TestTargetForwardStopChangeRejectsDirtyMarker(t *testing.T) {
	stopChanged := errors.New("role login restored")
	underlying := &forwardGuardFakeDriver{version: 55}
	preflight := &targetForwardPreflightFake{
		underlying: underlying,
		verifyErr: map[forwardPreflightPhase]error{
			forwardPreflightBeforeDirtyMarker: stopChanged,
		},
	}
	guard := newForwardGuardDriverWithPreflights(
		underlying,
		map[uint]targetForwardPreflight{56: preflight},
	)
	if err := setProtectedForwardPolicy(guard, candidatePolicy(56, 56)); err != nil {
		t.Fatal(err)
	}
	if err := guard.Lock(); err != nil {
		t.Fatal(err)
	}

	err := guard.SetVersion(56, true)
	if !errors.Is(err, ErrTargetForwardStopChanged) ||
		!errors.Is(err, stopChanged) {
		t.Fatalf("set dirty marker error = %v", err)
	}
	if underlying.setVersionCalls != 0 || underlying.version != 55 ||
		underlying.dirty {
		t.Fatalf(
			"set-version=%d version=%d dirty=%t",
			underlying.setVersionCalls,
			underlying.version,
			underlying.dirty,
		)
	}
	if err := guard.Unlock(); err != nil {
		t.Fatal(err)
	}
}

func TestTargetForwardStopChangeBeforeCleanLeavesDirtyMarker(t *testing.T) {
	stopChanged := errors.New("capability grant changed")
	underlying := &forwardGuardFakeDriver{version: 55}
	preflight := &targetForwardPreflightFake{
		underlying: underlying,
		verifyErr: map[forwardPreflightPhase]error{
			forwardPreflightBeforeCleanMarker: stopChanged,
		},
	}
	guard := newForwardGuardDriverWithPreflights(
		underlying,
		map[uint]targetForwardPreflight{56: preflight},
	)
	if err := setProtectedForwardPolicy(guard, candidatePolicy(56, 56)); err != nil {
		t.Fatal(err)
	}
	if err := guard.Lock(); err != nil {
		t.Fatal(err)
	}
	if err := guard.SetVersion(56, true); err != nil {
		t.Fatal(err)
	}

	err := guard.SetVersion(56, false)
	if !errors.Is(err, ErrTargetForwardStopChanged) ||
		!errors.Is(err, stopChanged) {
		t.Fatalf("set clean marker error = %v", err)
	}
	if underlying.setVersionCalls != 1 || underlying.version != 56 ||
		!underlying.dirty {
		t.Fatalf(
			"set-version=%d version=%d dirty=%t",
			underlying.setVersionCalls,
			underlying.version,
			underlying.dirty,
		)
	}
	if err := guard.Unlock(); err != nil {
		t.Fatal(err)
	}
}

func TestTargetForwardUnlockClearsReceiptWithoutRestoringCapabilities(
	t *testing.T,
) {
	underlying := &forwardGuardFakeDriver{version: 55}
	preflight := &targetForwardPreflightFake{
		underlying: underlying,
	}
	guard := newForwardGuardDriverWithPreflights(
		underlying,
		map[uint]targetForwardPreflight{56: preflight},
	)
	if err := setProtectedForwardPolicy(guard, candidatePolicy(56, 56)); err != nil {
		t.Fatal(err)
	}
	if err := guard.Lock(); err != nil {
		t.Fatal(err)
	}
	if guard.active == nil || guard.active.receipt == nil {
		t.Fatal("preflight receipt was not retained")
	}
	if err := guard.Unlock(); err != nil {
		t.Fatal(err)
	}
	if guard.active == nil || guard.active.receipt != nil ||
		guard.active.preflight != nil || guard.active.markerResolver != nil {
		t.Fatal("unlock did not clear only in-memory preflight evidence")
	}
}

func TestTargetForwardPreflightAlreadyAtCleanTargetIsNoOp(t *testing.T) {
	underlying := &forwardGuardFakeDriver{version: 56}
	preflight := &targetForwardPreflightFake{
		underlying: underlying,
	}
	guard := newForwardGuardDriverWithPreflights(
		underlying,
		map[uint]targetForwardPreflight{56: preflight},
	)
	if err := setProtectedForwardPolicyContext(guard,
		context.Background(),
		candidatePolicy(56, 56),
	); err != nil {
		t.Fatal(err)
	}
	if err := guard.Lock(); err != nil {
		t.Fatal(err)
	}
	if preflight.prepareCalls != 0 || preflight.verifyCalls != 0 ||
		underlying.setVersionCalls != 0 {
		t.Fatalf(
			"prepare=%d verify=%d set-version=%d; clean target was not a no-op",
			preflight.prepareCalls,
			preflight.verifyCalls,
			underlying.setVersionCalls,
		)
	}
	if err := guard.Unlock(); err != nil {
		t.Fatal(err)
	}
}

func TestTargetForwardPreflightRejectsInvalidMarkerSequence(t *testing.T) {
	tests := []struct {
		name string
		run  func(*forwardGuardDriver, *forwardGuardFakeDriver) error
	}{
		{
			name: "wrong marker target",
			run: func(guard *forwardGuardDriver, _ *forwardGuardFakeDriver) error {
				return guard.SetVersion(55, true)
			},
		},
		{
			name: "clean without dirty",
			run: func(guard *forwardGuardDriver, _ *forwardGuardFakeDriver) error {
				return guard.SetVersion(56, false)
			},
		},
		{
			name: "duplicate dirty",
			run: func(guard *forwardGuardDriver, _ *forwardGuardFakeDriver) error {
				if err := guard.SetVersion(56, true); err != nil {
					return err
				}
				return guard.SetVersion(56, true)
			},
		},
		{
			name: "duplicate clean",
			run: func(guard *forwardGuardDriver, _ *forwardGuardFakeDriver) error {
				if err := guard.SetVersion(56, true); err != nil {
					return err
				}
				if err := guard.SetVersion(56, false); err != nil {
					return err
				}
				return guard.SetVersion(56, false)
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			underlying := &forwardGuardFakeDriver{version: 55}
			preflight := &targetForwardPreflightFake{
				underlying: underlying,
			}
			guard := newForwardGuardDriverWithPreflights(
				underlying,
				map[uint]targetForwardPreflight{56: preflight},
			)
			if err := setProtectedForwardPolicy(guard, candidatePolicy(56, 56)); err != nil {
				t.Fatal(err)
			}
			if err := guard.Lock(); err != nil {
				t.Fatal(err)
			}
			err := test.run(guard, underlying)
			if !errors.Is(err, ErrTargetForwardPreflightReceipt) {
				t.Fatalf("marker error = %v", err)
			}
			if err := guard.Unlock(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestTargetForwardPreflightUnderlyingMarkerFailureDoesNotAdvancePhase(
	t *testing.T,
) {
	markerErr := errors.New("marker write failed")
	underlying := &forwardGuardFakeDriver{
		version: 55,
		setVersionErrByDirty: map[bool]error{
			true: markerErr,
		},
	}
	preflight := &targetForwardPreflightFake{
		underlying: underlying,
	}
	guard := newForwardGuardDriverWithPreflights(
		underlying,
		map[uint]targetForwardPreflight{56: preflight},
	)
	if err := setProtectedForwardPolicy(guard, candidatePolicy(56, 56)); err != nil {
		t.Fatal(err)
	}
	if err := guard.Lock(); err != nil {
		t.Fatal(err)
	}
	if err := guard.SetVersion(56, true); !errors.Is(err, markerErr) {
		t.Fatalf("dirty marker error = %v", err)
	}
	if guard.active == nil || guard.active.dirtyMarkerWritten ||
		guard.active.cleanMarkerWritten {
		t.Fatal("failed dirty marker advanced the in-memory phase")
	}
	delete(underlying.setVersionErrByDirty, true)
	if err := guard.SetVersion(56, true); err != nil {
		t.Fatalf("retry dirty marker: %v", err)
	}
	if err := guard.SetVersion(56, false); err != nil {
		t.Fatalf("clean marker: %v", err)
	}
	if err := guard.Unlock(); err != nil {
		t.Fatal(err)
	}
}

func TestTargetForwardCommittedMarkerResolutionFailureIsFailStopped(t *testing.T) {
	resolveErr := errors.New("dirty phase commit unresolved")
	underlying := &forwardGuardFakeDriver{version: 55}
	preflight := &targetForwardPreflightFake{
		underlying: underlying,
		resolveErr: map[forwardCommittedMarkerPhase]error{
			forwardCommittedMarkerDirty: resolveErr,
		},
	}
	guard := newForwardGuardDriverWithPreflights(
		underlying,
		map[uint]targetForwardPreflight{56: preflight},
	)
	if err := setProtectedForwardPolicy(guard, candidatePolicy(56, 56)); err != nil {
		t.Fatal(err)
	}
	if err := guard.Lock(); err != nil {
		t.Fatal(err)
	}
	err := guard.SetVersion(56, true)
	if !errors.Is(err, ErrTargetForwardCommittedMarkerUnresolved) ||
		!errors.Is(err, resolveErr) {
		t.Fatalf("dirty resolution error = %v", err)
	}
	if underlying.version != 56 || !underlying.dirty || underlying.setVersionCalls != 1 {
		t.Fatalf("committed marker = v%d dirty=%t calls=%d", underlying.version, underlying.dirty, underlying.setVersionCalls)
	}
	if guard.active == nil || guard.active.dirtyMarkerWritten || guard.active.cleanMarkerWritten {
		t.Fatal("unresolved durable phase advanced the in-memory phase")
	}
	if err := guard.SetVersion(56, false); !errors.Is(err, ErrTargetForwardPreflightReceipt) {
		t.Fatalf("clean marker after unresolved dirty error = %v", err)
	}
	if err := guard.Unlock(); err != nil {
		t.Fatal(err)
	}
}

func TestTargetForwardCommittedMarkerResolverIsRequiredBeforeDirtyMarker(t *testing.T) {
	underlying := &forwardGuardFakeDriver{version: 55}
	legacy := &targetForwardPreflightWithoutMarkerResolver{
		fake: &targetForwardPreflightFake{underlying: underlying},
	}
	guard := newForwardGuardDriverWithPreflights(
		underlying,
		map[uint]targetForwardPreflight{56: legacy},
	)
	if err := setProtectedForwardPolicy(guard, candidatePolicy(56, 56)); err != nil {
		t.Fatal(err)
	}
	err := guard.Lock()
	if !errors.Is(err, ErrTargetForwardCommittedMarkerRequired) {
		t.Fatalf("legacy preflight lock error = %v", err)
	}
	if underlying.locked || underlying.setVersionCalls != 0 || legacy.fake.prepareCalls != 0 {
		t.Fatalf("legacy state locked=%t marker=%d prepare=%d", underlying.locked, underlying.setVersionCalls, legacy.fake.prepareCalls)
	}
}

func TestTargetForwardPreflightContextsInheritParentAndDeadline(t *testing.T) {
	type contextKey string
	const key contextKey = "preflight"
	parent := context.WithValue(context.Background(), key, "inherited")
	underlying := &forwardGuardFakeDriver{version: 55}
	preflight := &targetForwardPreflightFake{
		underlying: underlying,
	}
	guard := newForwardGuardDriverWithPreflights(
		underlying,
		map[uint]targetForwardPreflight{56: preflight},
	)
	started := time.Now()
	if err := setProtectedForwardPolicyContext(guard, parent, candidatePolicy(56, 56)); err != nil {
		t.Fatal(err)
	}
	if err := guard.Lock(); err != nil {
		t.Fatal(err)
	}
	if err := guard.SetVersion(56, true); err != nil {
		t.Fatal(err)
	}
	if err := guard.SetVersion(56, false); err != nil {
		t.Fatal(err)
	}
	contexts := append(
		[]context.Context{preflight.prepareContext},
		preflight.verifyContexts...,
	)
	contexts = append(contexts, preflight.resolveContexts...)
	if len(contexts) != 5 {
		t.Fatalf("captured contexts = %d; want 5", len(contexts))
	}
	for index, ctx := range contexts {
		if got := ctx.Value(key); got != "inherited" {
			t.Fatalf("context %d value = %v", index, got)
		}
		deadline, ok := ctx.Deadline()
		if !ok || deadline.Before(started) ||
			deadline.After(started.Add(targetForwardPreflightTimeout+time.Second)) {
			t.Fatalf("context %d deadline = %s, present=%t", index, deadline, ok)
		}
	}
	if err := guard.Unlock(); err != nil {
		t.Fatal(err)
	}
}

func TestForwardGuardOpenPreservesCompiledPreflightRegistry(t *testing.T) {
	underlying := &forwardGuardFakeDriver{version: 55}
	openedPreflight := &targetForwardPreflightFake{
		underlying: underlying,
	}
	preflight := &targetForwardPreflightFake{
		underlying: underlying,
		openResult: openedPreflight,
	}
	guard := newForwardGuardDriverWithPreflights(
		underlying,
		map[uint]targetForwardPreflight{56: preflight},
	)

	opened, err := guard.Open("ignored")
	if err != nil {
		t.Fatal(err)
	}
	openedGuard, ok := opened.(*forwardGuardDriver)
	if !ok || !openedGuard.hasTargetPreflight(56) {
		t.Fatalf("opened driver = %T; target preflight was lost", opened)
	}
	if openedGuard.preflights[56] != openedPreflight ||
		openedGuard.preflights[56] == preflight || preflight.openCalls != 1 {
		t.Fatal("opened driver did not use the rebound preflight instance")
	}
	if err := openedGuard.Close(); err != nil {
		t.Fatal(err)
	}
	if err := openedGuard.Close(); err != nil {
		t.Fatal(err)
	}
	if openedPreflight.closeCalls != 1 || underlying.closeCalls != 1 ||
		preflight.closeCalls != 0 {
		t.Fatalf(
			"rebound closes=%d driver closes=%d source closes=%d",
			openedPreflight.closeCalls,
			underlying.closeCalls,
			preflight.closeCalls,
		)
	}
}

func TestForwardGuardOpenFailureClosesReboundResourcesAndDriver(t *testing.T) {
	openErr := errors.New("second hook open failed")
	underlying := &forwardGuardFakeDriver{version: 55}
	firstOpened := &targetForwardPreflightFake{}
	failedOpened := &targetForwardPreflightFake{}
	guard := newForwardGuardDriverWithPreflights(
		underlying,
		map[uint]targetForwardPreflight{
			56: &targetForwardPreflightFake{
				openResult: firstOpened,
			},
			57: &targetForwardPreflightFake{
				openResult: failedOpened,
				openErr:    openErr,
			},
		},
	)
	opened, err := guard.Open("ignored")
	if opened != nil || !errors.Is(err, openErr) {
		t.Fatalf("opened=%T error=%v", opened, err)
	}
	if firstOpened.closeCalls != 1 || failedOpened.closeCalls != 1 ||
		underlying.closeCalls != 1 {
		t.Fatalf(
			"first closes=%d failed closes=%d driver closes=%d",
			firstOpened.closeCalls,
			failedOpened.closeCalls,
			underlying.closeCalls,
		)
	}
}

func TestForwardGuardOpenClosesNonNilUnderlyingReturnedWithError(t *testing.T) {
	openErr := errors.New("underlying open failed")
	openedUnderlying := &forwardGuardFakeDriver{}
	underlying := &forwardGuardFakeDriver{
		openErr:    openErr,
		openResult: openedUnderlying,
	}
	preflight := &targetForwardPreflightFake{}
	guard := newForwardGuardDriverWithPreflights(
		underlying,
		map[uint]targetForwardPreflight{56: preflight},
	)

	opened, err := guard.Open("ignored")
	if opened != nil || !errors.Is(err, openErr) {
		t.Fatalf("opened=%T error=%v", opened, err)
	}
	if openedUnderlying.closeCalls != 1 {
		t.Fatalf(
			"partially opened underlying close calls = %d; want 1",
			openedUnderlying.closeCalls,
		)
	}
	if preflight.openCalls != 0 || preflight.closeCalls != 0 {
		t.Fatalf(
			"preflight opens=%d closes=%d; hooks ran after driver failure",
			preflight.openCalls,
			preflight.closeCalls,
		)
	}
}

func TestBuildTargetForwardPreflightsClosesPartialBuildInReverseOrder(
	t *testing.T,
) {
	events := make([]string, 0, 2)
	factoryErr := errors.New("second factory failed")
	cleanupErr := errors.New("second cleanup failed")
	first := &targetForwardPreflightFake{name: "first", events: &events}
	second := &targetForwardPreflightFake{
		name:     "second",
		events:   &events,
		closeErr: cleanupErr,
	}
	descriptors := map[uint]candidateTargetDescriptor{
		56: {
			Target:       56,
			RequiredBase: 55,
			Mode:         candidateTargetStoppedSafe,
			UpFilename:   "000056_test.up.sql",
			UpSHA256:     strings.Repeat("1", 64),
			Factory: func(*sql.DB) (targetForwardPreflight, error) {
				return first, nil
			},
		},
		57: {
			Target:       57,
			RequiredBase: 56,
			Mode:         candidateTargetStoppedSafe,
			UpFilename:   "000057_test.up.sql",
			UpSHA256:     strings.Repeat("2", 64),
			Factory: func(*sql.DB) (targetForwardPreflight, error) {
				return second, factoryErr
			},
		},
	}

	built, err := buildTargetForwardPreflights(&sql.DB{}, descriptors)
	if built != nil || !errors.Is(err, factoryErr) ||
		!errors.Is(err, cleanupErr) {
		t.Fatalf("built=%v error=%v", built, err)
	}
	if first.closeCalls != 1 || second.closeCalls != 1 {
		t.Fatalf(
			"first closes=%d second closes=%d",
			first.closeCalls,
			second.closeCalls,
		)
	}
	wantEvents := []string{"close:second", "close:first"}
	if !reflect.DeepEqual(events, wantEvents) {
		t.Fatalf("cleanup events = %#v; want %#v", events, wantEvents)
	}
}

func TestBuildTargetForwardPreflightsAllowsRepairWithoutDatabase(t *testing.T) {
	built, err := buildTargetForwardPreflights(
		nil,
		compiledCandidateTargetDescriptors(),
	)
	if err != nil || len(built) != 0 {
		t.Fatalf("built=%v error=%v", built, err)
	}
}

type targetForwardPreflightFake struct {
	name                   string
	underlying             *forwardGuardFakeDriver
	events                 *[]string
	openResult             targetForwardPreflight
	openErr                error
	closeErr               error
	prepareErr             error
	verifyErr              map[forwardPreflightPhase]error
	resolveErr             map[forwardCommittedMarkerPhase]error
	invalidReceipt         bool
	openCalls              int
	closeCalls             int
	prepareCalls           int
	verifyCalls            int
	resolveCalls           int
	prepareContext         context.Context
	verifyContexts         []context.Context
	resolveContexts        []context.Context
	prepareControlSessions []postgresControlSessionIdentity
	verifyControlSessions  [][]postgresControlSessionIdentity
	resolveControlSessions [][]postgresControlSessionIdentity
}

type targetForwardPreflightWithoutMarkerResolver struct {
	fake *targetForwardPreflightFake
}

func (preflight *targetForwardPreflightWithoutMarkerResolver) Open(
	databaseURL string,
) (targetForwardPreflight, error) {
	return preflight.fake.Open(databaseURL)
}

func (preflight *targetForwardPreflightWithoutMarkerResolver) Close() error {
	return preflight.fake.Close()
}

func (preflight *targetForwardPreflightWithoutMarkerResolver) Prepare(
	ctx context.Context,
	input forwardPreflightInput,
) (forwardStopReceipt, error) {
	return preflight.fake.Prepare(ctx, input)
}

func (preflight *targetForwardPreflightWithoutMarkerResolver) VerifyCommittedStop(
	ctx context.Context,
	receipt forwardStopReceipt,
	phase forwardPreflightPhase,
) error {
	return preflight.fake.VerifyCommittedStop(ctx, receipt, phase)
}

func (preflight *targetForwardPreflightFake) Open(
	_ string,
) (targetForwardPreflight, error) {
	preflight.openCalls++
	if preflight.openErr != nil || preflight.openResult != nil {
		return preflight.openResult, preflight.openErr
	}
	clone := *preflight
	clone.openResult = nil
	clone.openErr = nil
	clone.openCalls = 0
	clone.closeCalls = 0
	clone.prepareCalls = 0
	clone.verifyCalls = 0
	clone.resolveCalls = 0
	clone.prepareContext = nil
	clone.verifyContexts = nil
	clone.resolveContexts = nil
	clone.prepareControlSessions = nil
	clone.verifyControlSessions = nil
	clone.resolveControlSessions = nil
	return &clone, nil
}

func (preflight *targetForwardPreflightFake) Close() error {
	preflight.closeCalls++
	if preflight.name != "" {
		preflight.record("close:" + preflight.name)
	}
	return preflight.closeErr
}

func (preflight *targetForwardPreflightFake) Prepare(
	ctx context.Context,
	input forwardPreflightInput,
) (forwardStopReceipt, error) {
	preflight.prepareCalls++
	preflight.prepareContext = ctx
	sessions, err := requireProtectedMigrationControlSessions(ctx)
	if err != nil {
		return forwardStopReceipt{}, err
	}
	preflight.prepareControlSessions = sessions.all()
	preflight.record("prepare")
	if preflight.underlying == nil || !preflight.underlying.locked {
		return forwardStopReceipt{}, errors.New(
			"prepare ran outside underlying migration lock",
		)
	}
	if preflight.prepareErr != nil {
		return forwardStopReceipt{}, preflight.prepareErr
	}
	if preflight.invalidReceipt {
		return forwardStopReceipt{Current: input.Current, Target: input.Target}, nil
	}
	return validForwardStopReceipt(input.Current, input.Target), nil
}

func (preflight *targetForwardPreflightFake) VerifyCommittedStop(
	ctx context.Context,
	_ forwardStopReceipt,
	phase forwardPreflightPhase,
) error {
	preflight.verifyCalls++
	preflight.verifyContexts = append(preflight.verifyContexts, ctx)
	sessions, err := requireProtectedMigrationControlSessions(ctx)
	if err != nil {
		return err
	}
	preflight.verifyControlSessions = append(
		preflight.verifyControlSessions,
		sessions.all(),
	)
	if preflight.underlying == nil || !preflight.underlying.locked {
		return errors.New("verify ran outside underlying migration lock")
	}
	switch phase {
	case forwardPreflightBeforeDirtyMarker:
		preflight.record("verify:before-dirty")
	case forwardPreflightBeforeCleanMarker:
		preflight.record("verify:before-clean")
	default:
		return errors.New("unknown preflight phase")
	}
	return preflight.verifyErr[phase]
}

func (preflight *targetForwardPreflightFake) ResolveCommittedMarker(
	ctx context.Context,
	_ forwardStopReceipt,
	phase forwardCommittedMarkerPhase,
) error {
	preflight.resolveCalls++
	preflight.resolveContexts = append(preflight.resolveContexts, ctx)
	sessions, err := requireProtectedMigrationControlSessions(ctx)
	if err != nil {
		return err
	}
	preflight.resolveControlSessions = append(
		preflight.resolveControlSessions,
		sessions.all(),
	)
	if preflight.underlying == nil || !preflight.underlying.locked {
		return errors.New("committed marker resolution ran outside underlying migration lock")
	}
	switch phase {
	case forwardCommittedMarkerDirty:
		preflight.record("resolve:dirty")
	case forwardCommittedMarkerClean:
		preflight.record("resolve:clean")
	default:
		return errors.New("unknown committed marker phase")
	}
	return preflight.resolveErr[phase]
}

func (preflight *targetForwardPreflightFake) record(event string) {
	if preflight.events != nil {
		*preflight.events = append(*preflight.events, event)
	}
}

func setProtectedForwardPolicy(
	guard *forwardGuardDriver,
	policy forwardPolicy,
) error {
	return setProtectedForwardPolicyContext(
		guard,
		context.Background(),
		policy,
	)
}

func setProtectedForwardPolicyContext(
	guard *forwardGuardDriver,
	ctx context.Context,
	policy forwardPolicy,
) error {
	outerIdentity := validPostgresControlSessionIdentity(
		postgresControlSessionOuterOperationLock,
		1001,
		16384,
		"w2cpay",
	)
	outerCapability, err := newForwardGuardFakeProtectedCapability(outerIdentity)
	if err != nil {
		return err
	}
	protectedCtx, err :=
		contextWithSchema56ProtectedPostgresControlSessionCapabilities(
			ctx,
			outerCapability,
		)
	if err != nil {
		return err
	}
	return guard.setPolicyContextWithOperationIdentity(
		protectedCtx,
		policy,
		outerIdentity,
	)
}

func validForwardStopReceipt(current, target uint) forwardStopReceipt {
	return forwardStopReceipt{
		Current:         current,
		Target:          target,
		StopStateSHA256: sha256.Sum256([]byte("stopped-safe")),
		CatalogSHA256:   sha256.Sum256([]byte("catalog")),
		BusinessSHA256:  sha256.Sum256([]byte("business")),
	}
}
