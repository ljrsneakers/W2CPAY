package migration

import (
	"context"
	"crypto/sha256"
	"errors"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
)

type schema56PostgresExternalAdminPlaneProtocolTransportFake struct {
	identity             [sha256.Size]byte
	identityPanic        bool
	change               *schema56PostgresExternalAdminPlaneProtocolChangeSessionFake
	changeAcquireContext context.Context
	crash                *schema56PostgresExternalAdminPlaneProtocolCrashSessionFake
	crashAcquireContext  context.Context
	mu                   sync.Mutex
	trace                []string
}

func (fake *schema56PostgresExternalAdminPlaneProtocolTransportFake) externalAuthorityIdentitySHA256() [sha256.Size]byte {
	if fake == nil {
		return [sha256.Size]byte{}
	}
	if fake.identityPanic {
		panic("identity transport panic")
	}
	return fake.identity
}

func (fake *schema56PostgresExternalAdminPlaneProtocolTransportFake) acquireChangeLease(
	ctx context.Context,
	_ schema56PostgresExternalAdminPlaneSelector,
) (context.Context, schema56PostgresExternalAdminPlaneProtocolChangeSessionCandidate, error) {
	fake.appendTrace("acquire-change")
	if fake.changeAcquireContext != nil {
		return fake.changeAcquireContext, fake.change, nil
	}
	return ctx, fake.change, nil
}

func (fake *schema56PostgresExternalAdminPlaneProtocolTransportFake) acquireCrashRecoveryOwner(
	ctx context.Context,
	_ schema56PostgresExternalAdminPlaneSelector,
	_ [sha256.Size]byte,
) (context.Context, schema56PostgresExternalAdminPlaneProtocolCrashSessionCandidate, error) {
	fake.appendTrace("acquire-crash")
	if fake.crashAcquireContext != nil {
		return fake.crashAcquireContext, fake.crash, nil
	}
	return ctx, fake.crash, nil
}

func (fake *schema56PostgresExternalAdminPlaneProtocolTransportFake) appendTrace(value string) {
	fake.mu.Lock()
	fake.trace = append(fake.trace, value)
	fake.mu.Unlock()
}

func (fake *schema56PostgresExternalAdminPlaneProtocolTransportFake) traceSnapshot() []string {
	fake.mu.Lock()
	defer fake.mu.Unlock()
	return append([]string(nil), fake.trace...)
}

type schema56PostgresExternalAdminPlaneProtocolChangeSessionFake struct {
	transport     *schema56PostgresExternalAdminPlaneProtocolTransportFake
	evidence      schema56PostgresExternalAdminPlaneLeaseEvidence
	badCredential bool
	releaseErr    error
	releases      atomic.Uint32
}

func (fake *schema56PostgresExternalAdminPlaneProtocolChangeSessionFake) leaseEvidence() (
	schema56PostgresExternalAdminPlaneLeaseEvidence,
	error,
) {
	fake.transport.appendTrace("lease-evidence")
	return fake.evidence, nil
}

func (fake *schema56PostgresExternalAdminPlaneProtocolChangeSessionFake) fenceCredentials(
	_ context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
) (schema56PostgresExternalAdminPlaneCredentialFenceReceipt, error) {
	fake.transport.appendTrace("credential-fence")
	receipt := schema56PostgresExternalAdminPlaneValidCredentialFenceReceipt(selector, evidence)
	receipt.adminControlSession = schema56PostgresExternalAdminPlaneValidPinnedAdminSessionForTest(selector)
	receipt.adminSessionSHA256 = schema56PostgresExternalAdminPlaneHostAdminSessionSHA256Candidate(
		receipt.adminControlSession,
	)
	receipt.factsSHA256 = schema56PostgresExternalAdminPlaneCredentialFenceReceiptSHA256(receipt)
	if fake.badCredential {
		receipt.factsSHA256 = [sha256.Size]byte{}
	}
	return receipt, nil
}

func (fake *schema56PostgresExternalAdminPlaneProtocolChangeSessionFake) pinnedAdminSessionIdentityCandidate(
	_ context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	_ schema56PostgresExternalAdminPlaneLeaseEvidence,
) (postgresControlSessionIdentity, error) {
	fake.transport.appendTrace("pinned-admin-attestation")
	return schema56PostgresExternalAdminPlaneValidPinnedAdminSessionForTest(selector), nil
}

func (fake *schema56PostgresExternalAdminPlaneProtocolChangeSessionFake) closeHostAdmission(
	_ context.Context,
	_ schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
	credential schema56PostgresExternalAdminPlaneCredentialFenceReceipt,
) (schema56PostgresExternalAdminPlaneHBAFenceReceipt, error) {
	fake.transport.appendTrace("hba-fence")
	return schema56PostgresExternalAdminPlaneValidHBAFenceReceipt(evidence, credential), nil
}

func (fake *schema56PostgresExternalAdminPlaneProtocolChangeSessionFake) releaseMaintainingClosedAdmission(
	context.Context,
) error {
	fake.transport.appendTrace("release-change")
	fake.releases.Add(1)
	return fake.releaseErr
}

func (fake *schema56PostgresExternalAdminPlaneProtocolChangeSessionFake) failStop(context.Context) error {
	fake.transport.appendTrace("fail-stop-change")
	fake.releases.Add(1)
	return fake.releaseErr
}

type schema56PostgresExternalAdminPlaneProtocolCrashSessionFake struct {
	transport    *schema56PostgresExternalAdminPlaneProtocolTransportFake
	evidence     schema56PostgresExternalAdminPlaneCrashOwnerEvidence
	releases     atomic.Uint32
	terminations atomic.Uint32
}

func (fake *schema56PostgresExternalAdminPlaneProtocolCrashSessionFake) terminateExactCrashControlSessionsCandidate(
	_ context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneCrashOwnerEvidence,
	sessions []postgresControlSessionIdentity,
) error {
	if fake == nil || evidence.factsSHA256 != fake.evidence.factsSHA256 ||
		schema56PostgresExternalAdminPlaneValidateProcessDeathControlSessions(
			selector, sessions,
		) != nil {
		return errSchema56PostgresExternalAdminPlaneProtocolRootCandidate
	}
	fake.transport.appendTrace("terminate-crash-controls")
	fake.terminations.Add(1)
	return nil
}

func (fake *schema56PostgresExternalAdminPlaneProtocolCrashSessionFake) crashOwnerEvidence() (
	schema56PostgresExternalAdminPlaneCrashOwnerEvidence,
	error,
) {
	fake.transport.appendTrace("crash-evidence")
	return fake.evidence, nil
}

func (fake *schema56PostgresExternalAdminPlaneProtocolCrashSessionFake) releaseMaintainingClosedAdmission(
	context.Context,
) error {
	fake.transport.appendTrace("release-crash")
	fake.releases.Add(1)
	return nil
}

func TestSchema56PostgresExternalAdminPlaneProtocolRootEnforcesExactOrder(t *testing.T) {
	t.Parallel()
	selector := schema56PostgresExternalAdminPlaneValidSelector(t)
	identity := sha256.Sum256([]byte("protocol-external-root"))
	stopped := sha256.Sum256([]byte("protocol-stopped-receipt"))
	transport := schema56PostgresExternalAdminPlaneNewProtocolTransportFake(
		t,
		selector,
		identity,
		stopped,
	)
	root, err := newSchema56PostgresExternalAdminPlaneProtocolRootCandidate(transport)
	if err != nil {
		t.Fatal(err)
	}
	if root.externalAuthorityIdentitySHA256() != identity {
		t.Fatal("protocol root identity changed")
	}
	err = root.withExclusiveChangeLease(
		context.Background(),
		selector,
		func(ctx context.Context, evidence schema56PostgresExternalAdminPlaneLeaseEvidence) error {
			transport.appendTrace("callback-change")
			credential, credentialErr := root.fenceExactCredentialSet(ctx, selector, evidence)
			if credentialErr != nil {
				return credentialErr
			}
			_, hbaErr := root.closeExactHostAdmission(ctx, selector, evidence, credential)
			if hbaErr != nil {
				return hbaErr
			}
			pinned, pinnedErr := root.pinnedAdminSessionIdentityCandidate(ctx, selector, evidence)
			if pinnedErr != nil || pinned != credential.adminControlSession {
				return errors.New("protocol root pinned administrator attestation failed")
			}
			roleACL := schema56PostgresAdminPlaneValidStoppedEvidence(t).roleACLFence
			_, passwordErr := root.attestExactRolePasswordsNull(ctx, selector, evidence, roleACL)
			return passwordErr
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := root.withExclusiveCrashRecoveryOwner(
		context.Background(),
		selector,
		stopped,
		func(context.Context, schema56PostgresExternalAdminPlaneCrashOwnerEvidence) error {
			transport.appendTrace("callback-crash")
			return nil
		},
	); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"acquire-change",
		"lease-evidence",
		"callback-change",
		"credential-fence",
		"hba-fence",
		"pinned-admin-attestation",
		"password-null-attestation",
		"release-change",
		"acquire-crash",
		"crash-evidence",
		"callback-crash",
		"release-crash",
	}
	got := transport.traceSnapshot()
	if len(got) != len(want) {
		t.Fatalf("protocol trace = %v", got)
	}
	for index := range want {
		if got[index] != want[index] {
			t.Fatalf("protocol trace[%d] = %q, want %q; full=%v", index, got[index], want[index], got)
		}
	}
	if transport.change.releases.Load() != 1 || transport.crash.releases.Load() != 1 {
		t.Fatalf("release calls = change %d crash %d", transport.change.releases.Load(), transport.crash.releases.Load())
	}
}

func TestSchema56PostgresExternalAdminPlaneProtocolRootRejectsConcurrentOwnerWithoutPoisoning(t *testing.T) {
	t.Parallel()
	selector := schema56PostgresExternalAdminPlaneValidSelector(t)
	identity := sha256.Sum256([]byte("protocol-concurrent-root"))
	stopped := sha256.Sum256([]byte("protocol-concurrent-stopped"))
	transport := schema56PostgresExternalAdminPlaneNewProtocolTransportFake(t, selector, identity, stopped)
	root, err := newSchema56PostgresExternalAdminPlaneProtocolRootCandidate(transport)
	if err != nil {
		t.Fatal(err)
	}
	entered := make(chan struct{})
	release := make(chan struct{})
	changeResult := make(chan error, 1)
	go func() {
		changeResult <- root.withExclusiveChangeLease(
			context.Background(),
			selector,
			func(ctx context.Context, evidence schema56PostgresExternalAdminPlaneLeaseEvidence) error {
				credential, credentialErr := root.fenceExactCredentialSet(ctx, selector, evidence)
				if credentialErr != nil {
					return credentialErr
				}
				if _, hbaErr := root.closeExactHostAdmission(ctx, selector, evidence, credential); hbaErr != nil {
					return hbaErr
				}
				roleACL := schema56PostgresAdminPlaneValidStoppedEvidence(t).roleACLFence
				if _, passwordErr := root.attestExactRolePasswordsNull(ctx, selector, evidence, roleACL); passwordErr != nil {
					return passwordErr
				}
				close(entered)
				<-release
				return nil
			},
		)
	}()
	<-entered
	if err := root.withExclusiveCrashRecoveryOwner(
		context.Background(),
		selector,
		stopped,
		func(context.Context, schema56PostgresExternalAdminPlaneCrashOwnerEvidence) error { return nil },
	); !errors.Is(err, errSchema56PostgresExternalAdminPlaneProtocolRootCandidate) {
		t.Fatalf("concurrent crash owner error = %v", err)
	}
	close(release)
	if err := <-changeResult; err != nil {
		t.Fatal(err)
	}
	if err := root.withExclusiveCrashRecoveryOwner(
		context.Background(),
		selector,
		stopped,
		func(context.Context, schema56PostgresExternalAdminPlaneCrashOwnerEvidence) error { return nil },
	); err != nil {
		t.Fatalf("root was poisoned by a rejected concurrent acquisition: %v", err)
	}
}

func TestSchema56PostgresExternalAdminPlaneProtocolRootPoisonsInvalidTransportEvidence(t *testing.T) {
	t.Parallel()
	selector := schema56PostgresExternalAdminPlaneValidSelector(t)
	identity := sha256.Sum256([]byte("protocol-invalid-root"))
	stopped := sha256.Sum256([]byte("protocol-invalid-stopped"))
	transport := schema56PostgresExternalAdminPlaneNewProtocolTransportFake(t, selector, identity, stopped)
	transport.change.badCredential = true
	root, err := newSchema56PostgresExternalAdminPlaneProtocolRootCandidate(transport)
	if err != nil {
		t.Fatal(err)
	}
	err = root.withExclusiveChangeLease(
		context.Background(),
		selector,
		func(ctx context.Context, evidence schema56PostgresExternalAdminPlaneLeaseEvidence) error {
			_, fenceErr := root.fenceExactCredentialSet(ctx, selector, evidence)
			return fenceErr
		},
	)
	if !errors.Is(err, errSchema56PostgresExternalAdminPlaneProtocolRootCandidate) {
		t.Fatalf("invalid credential evidence error = %v", err)
	}
	if transport.change.releases.Load() != 1 {
		t.Fatalf("invalid evidence release calls = %d", transport.change.releases.Load())
	}
	before := len(transport.traceSnapshot())
	if err := root.withExclusiveCrashRecoveryOwner(
		context.Background(),
		selector,
		stopped,
		func(context.Context, schema56PostgresExternalAdminPlaneCrashOwnerEvidence) error { return nil },
	); !errors.Is(err, errSchema56PostgresExternalAdminPlaneProtocolRootCandidate) {
		t.Fatalf("poisoned root error = %v", err)
	}
	if len(transport.traceSnapshot()) != before {
		t.Fatal("poisoned root contacted transport")
	}
}

func TestSchema56PostgresExternalAdminPlaneProtocolRootReleasesBeforeRepanic(t *testing.T) {
	t.Parallel()
	selector := schema56PostgresExternalAdminPlaneValidSelector(t)
	identity := sha256.Sum256([]byte("protocol-panic-root"))
	stopped := sha256.Sum256([]byte("protocol-panic-stopped"))
	transport := schema56PostgresExternalAdminPlaneNewProtocolTransportFake(t, selector, identity, stopped)
	root, err := newSchema56PostgresExternalAdminPlaneProtocolRootCandidate(transport)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if recover() == nil {
			t.Fatal("callback panic was not propagated")
		}
		if transport.change.releases.Load() != 1 {
			t.Fatalf("panic release calls = %d", transport.change.releases.Load())
		}
	}()
	_ = root.withExclusiveChangeLease(
		context.Background(),
		selector,
		func(context.Context, schema56PostgresExternalAdminPlaneLeaseEvidence) error {
			panic("protocol callback panic")
		},
	)
}

func TestSchema56PostgresExternalAdminPlaneProtocolRootReleasesInvalidAcquiredSessionAndPoisons(t *testing.T) {
	t.Parallel()
	selector := schema56PostgresExternalAdminPlaneValidSelector(t)
	identity := sha256.Sum256([]byte("protocol-invalid-acquire-root"))
	stopped := sha256.Sum256([]byte("protocol-invalid-acquire-stopped"))
	transport := schema56PostgresExternalAdminPlaneNewProtocolTransportFake(t, selector, identity, stopped)
	canceledContext, cancel := context.WithCancel(context.Background())
	cancel()
	transport.changeAcquireContext = canceledContext
	root, err := newSchema56PostgresExternalAdminPlaneProtocolRootCandidate(transport)
	if err != nil {
		t.Fatal(err)
	}
	if err := root.withExclusiveChangeLease(
		context.Background(),
		selector,
		func(context.Context, schema56PostgresExternalAdminPlaneLeaseEvidence) error { return nil },
	); !errors.Is(err, errSchema56PostgresExternalAdminPlaneProtocolRootCandidate) {
		t.Fatalf("invalid acquired context error = %v", err)
	}
	if transport.change.releases.Load() != 1 {
		t.Fatalf("invalid acquired session release calls = %d", transport.change.releases.Load())
	}
	before := len(transport.traceSnapshot())
	if err := root.withExclusiveCrashRecoveryOwner(
		context.Background(),
		selector,
		stopped,
		func(context.Context, schema56PostgresExternalAdminPlaneCrashOwnerEvidence) error { return nil },
	); !errors.Is(err, errSchema56PostgresExternalAdminPlaneProtocolRootCandidate) {
		t.Fatalf("poisoned root error = %v", err)
	}
	if len(transport.traceSnapshot()) != before {
		t.Fatal("poisoned root contacted transport after invalid acquisition")
	}
}

func TestSchema56PostgresExternalAdminPlaneProtocolRootContainsIdentityPanic(t *testing.T) {
	t.Parallel()
	transport := &schema56PostgresExternalAdminPlaneProtocolTransportFake{
		identityPanic: true,
	}
	if root, err := newSchema56PostgresExternalAdminPlaneProtocolRootCandidate(transport); root != nil ||
		!errors.Is(err, errSchema56PostgresExternalAdminPlaneProtocolRootCandidate) {
		t.Fatalf("identity panic result = root %v error %v", root, err)
	}
}

func TestSchema56PostgresExternalAdminPlaneProtocolRootPoisonsIncompleteChangeCallback(t *testing.T) {
	t.Parallel()
	selector := schema56PostgresExternalAdminPlaneValidSelector(t)
	identity := sha256.Sum256([]byte("protocol-incomplete-root"))
	stopped := sha256.Sum256([]byte("protocol-incomplete-stopped"))
	transport := schema56PostgresExternalAdminPlaneNewProtocolTransportFake(t, selector, identity, stopped)
	root, err := newSchema56PostgresExternalAdminPlaneProtocolRootCandidate(transport)
	if err != nil {
		t.Fatal(err)
	}
	callbackErr := errors.New("incomplete change callback")
	if err := root.withExclusiveChangeLease(
		context.Background(),
		selector,
		func(context.Context, schema56PostgresExternalAdminPlaneLeaseEvidence) error {
			return callbackErr
		},
	); !errors.Is(err, errSchema56PostgresExternalAdminPlaneProtocolRootCandidate) {
		t.Fatalf("incomplete callback error = %v", err)
	}
	if transport.change.releases.Load() != 1 {
		t.Fatalf("incomplete callback release calls = %d", transport.change.releases.Load())
	}
	before := len(transport.traceSnapshot())
	if err := root.withExclusiveCrashRecoveryOwner(
		context.Background(),
		selector,
		stopped,
		func(context.Context, schema56PostgresExternalAdminPlaneCrashOwnerEvidence) error { return nil },
	); !errors.Is(err, errSchema56PostgresExternalAdminPlaneProtocolRootCandidate) {
		t.Fatalf("poisoned root error = %v", err)
	}
	if len(transport.traceSnapshot()) != before {
		t.Fatal("incomplete change callback did not poison root")
	}
}

func TestSchema56PostgresExternalAdminPlaneProtocolRootReleasesInvalidCrashSession(t *testing.T) {
	t.Parallel()
	selector := schema56PostgresExternalAdminPlaneValidSelector(t)
	identity := sha256.Sum256([]byte("protocol-invalid-crash-root"))
	stopped := sha256.Sum256([]byte("protocol-invalid-crash-stopped"))
	transport := schema56PostgresExternalAdminPlaneNewProtocolTransportFake(t, selector, identity, stopped)
	canceledContext, cancel := context.WithCancel(context.Background())
	cancel()
	transport.crashAcquireContext = canceledContext
	root, err := newSchema56PostgresExternalAdminPlaneProtocolRootCandidate(transport)
	if err != nil {
		t.Fatal(err)
	}
	if err := root.withExclusiveCrashRecoveryOwner(
		context.Background(),
		selector,
		stopped,
		func(context.Context, schema56PostgresExternalAdminPlaneCrashOwnerEvidence) error { return nil },
	); !errors.Is(err, errSchema56PostgresExternalAdminPlaneProtocolRootCandidate) {
		t.Fatalf("invalid crash acquisition error = %v", err)
	}
	if transport.crash.releases.Load() != 1 {
		t.Fatalf("invalid crash session release calls = %d", transport.crash.releases.Load())
	}
}

func TestSchema56PostgresExternalAdminPlaneProtocolRootTerminatesCrashControlsInsideOwner(t *testing.T) {
	t.Parallel()
	selector, _, _, sessions :=
		schema56PostgresExternalAdminPlaneControlSessionTerminationFixtureCandidate(t)
	identity := sha256.Sum256([]byte("protocol-crash-termination-root"))
	stopped := sha256.Sum256([]byte("protocol-crash-termination-stopped"))
	transport := schema56PostgresExternalAdminPlaneNewProtocolTransportFake(
		t, selector, identity, stopped,
	)
	root, err := newSchema56PostgresExternalAdminPlaneProtocolRootCandidate(transport)
	if err != nil {
		t.Fatal(err)
	}
	err = root.withExclusiveCrashRecoveryOwner(
		context.Background(), selector, stopped,
		func(ctx context.Context, evidence schema56PostgresExternalAdminPlaneCrashOwnerEvidence) error {
			return root.terminateExactCrashControlSessionsCandidate(
				ctx, selector, evidence, sessions,
			)
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	if transport.crash.terminations.Load() != 1 || transport.crash.releases.Load() != 1 {
		t.Fatalf(
			"termination/release calls = %d/%d",
			transport.crash.terminations.Load(), transport.crash.releases.Load(),
		)
	}
	want := []string{
		"acquire-crash", "crash-evidence", "terminate-crash-controls", "release-crash",
	}
	if actual := transport.traceSnapshot(); !reflect.DeepEqual(actual, want) {
		t.Fatalf("crash termination trace = %#v", actual)
	}
}

func schema56PostgresExternalAdminPlaneNewProtocolTransportFake(
	t *testing.T,
	selector schema56PostgresExternalAdminPlaneSelector,
	identity [sha256.Size]byte,
	stopped [sha256.Size]byte,
) *schema56PostgresExternalAdminPlaneProtocolTransportFake {
	t.Helper()
	lease := schema56PostgresExternalAdminPlaneValidLeaseEvidence(t, selector)
	crash, err := schema56PostgresExternalAdminPlaneNewCrashOwnerEvidence(
		selector,
		stopped,
		sha256.Sum256([]byte("protocol-crash-owner")),
		1,
		identity,
	)
	if err != nil {
		t.Fatal(err)
	}
	transport := &schema56PostgresExternalAdminPlaneProtocolTransportFake{identity: identity}
	transport.change = &schema56PostgresExternalAdminPlaneProtocolChangeSessionFake{
		transport: transport,
		evidence:  lease,
	}
	transport.crash = &schema56PostgresExternalAdminPlaneProtocolCrashSessionFake{
		transport: transport,
		evidence:  crash,
	}
	return transport
}
