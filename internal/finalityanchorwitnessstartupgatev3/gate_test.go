package finalityanchorwitnessstartupgatev3

import (
	"context"
	"crypto/ed25519"
	"errors"
	"sync"
	"testing"

	enable "github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnesspromotionenablev3"
	promotion "github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnesspromotionv3"
	restore "github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessrestorev2"
)

type resolverV3 struct {
	status enable.EnableResolutionStatusV3
	err    error
	calls  int
}

func (resolver *resolverV3) ResolveV3(_ context.Context, _ restore.ReconciliationManifestV2, _ promotion.VerifiedAdvanceV3, _ promotion.AdvanceReceiptV3) (enable.EnableResolutionStatusV3, error) {
	resolver.calls++
	return resolver.status, resolver.err
}

type leaseV3 struct {
	evidence    EvidenceV3
	evidenceErr error
	closeErr    error
	mu          sync.Mutex
	closed      int
	order       *[]string
}

func (lease *leaseV3) EvidenceV3() (EvidenceV3, error) { return lease.evidence, lease.evidenceErr }
func (lease *leaseV3) Close() error {
	lease.mu.Lock()
	defer lease.mu.Unlock()
	lease.closed++
	if lease.order != nil {
		*lease.order = append(*lease.order, "fence")
	}
	return lease.closeErr
}

type authorityV3 struct {
	lease AuthorityLeaseV3
	err   error
	calls int
}

func (authority *authorityV3) AcquireCurrentFenceV3(context.Context, SelectorV3) (AuthorityLeaseV3, error) {
	authority.calls++
	return authority.lease, authority.err
}

type runtimeV3 struct {
	mu      sync.Mutex
	closed  int
	err     error
	order   *[]string
	started chan struct{}
	release chan struct{}
}

func (runtime *runtimeV3) Close() error {
	runtime.mu.Lock()
	defer runtime.mu.Unlock()
	runtime.closed++
	if runtime.closed == 1 && runtime.started != nil {
		close(runtime.started)
	}
	if runtime.release != nil {
		<-runtime.release
	}
	if runtime.order != nil {
		*runtime.order = append(*runtime.order, "runtime")
	}
	return runtime.err
}

func digestV3(value string) string {
	result := ""
	for len(result) < 64 {
		result += value
	}
	return result
}

func fixtureV3(t *testing.T) (SelectorV3, EvidenceV3) {
	t.Helper()
	manifest, err := restore.NewReconciliationManifestV2(restore.ReconciliationManifestFieldsV2{
		DeploymentRootID: "deployment.candidate", ExternalIncarnation: 12,
		BackupIdentitySHA256: digestV3("1"), DatabaseClusterIdentitySHA256: digestV3("2"),
		PrincipalID: "principal.candidate", WitnessAuthorizationGeneration: 9,
		WitnessPolicyRevision: 19, WitnessPolicySHA256: digestV3("3"), EndpointManifestSHA256: digestV3("4"),
		ServerCAGeneration: 5, ServerCABundleSHA256: digestV3("5"), ClientMappingGeneration: 8,
		ClientCertificateSPKISHA256: digestV3("6"), UnresolvedIntentsSHA256: digestV3("7"),
		DispatchFencesSHA256: digestV3("8"), AdmissionHighWaterSHA256: digestV3("9"),
		WitnessResultsHighWaterSHA256: digestV3("a"), EvidenceIssuedAtUnixMicros: 100,
		EvidenceValidThroughUnixMicros: 1000,
	})
	if err != nil {
		t.Fatal(err)
	}
	manifestSHA, err := manifest.SHA256V2()
	if err != nil {
		t.Fatal(err)
	}
	request, err := promotion.NewAdvanceRequestV3(promotion.AdvanceRequestFieldsV3{
		DeploymentRootID: "deployment.candidate", PrincipalID: "principal.candidate", ExternalIncarnation: 12,
		PreviousClusterEpoch: 7, NewClusterEpoch: 8, PreviousAuthorizationGeneration: 8,
		NewAuthorizationGeneration: 9, RestoreManifestSHA256: manifestSHA, NonceSHA256: digestV3("b"),
	})
	if err != nil {
		t.Fatal(err)
	}
	publicKey, privateKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := promotion.NewAdvanceReceiptV3(request, "witness.key.1", 200, 800, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := promotion.VerifyAdvanceReceiptV3(receipt, "witness.key.1", publicKey, manifest, 300)
	if err != nil {
		t.Fatal(err)
	}
	return SelectorV3{DeploymentRootID: "deployment.candidate", PrincipalID: "principal.candidate"}, EvidenceV3{Manifest: manifest, Advance: verified, Receipt: receipt}
}

func TestOpenOwnsFenceForRuntimeLifetimeV3(t *testing.T) {
	selector, evidence := fixtureV3(t)
	order := []string{}
	fence := &leaseV3{evidence: evidence, order: &order}
	resolver := &resolverV3{status: enable.EnableResolutionExactEnabledV3}
	gate, err := NewV3(&authorityV3{lease: fence}, resolver)
	if err != nil {
		t.Fatal(err)
	}
	runtime := &runtimeV3{order: &order}
	opened, err := gate.OpenV3(context.Background(), selector, func(context.Context) (RuntimeV3, error) { return runtime, nil })
	if err != nil {
		t.Fatalf("OpenV3 error = %v", err)
	}
	if fence.closed != 0 || runtime.closed != 0 || resolver.calls != 1 {
		t.Fatalf("fence=%d runtime=%d resolver=%d", fence.closed, runtime.closed, resolver.calls)
	}
	if got, err := opened.RuntimeV3(); err != nil || got != runtime {
		t.Fatalf("runtime=%v error=%v", got, err)
	}
	if err := opened.Close(); err != nil {
		t.Fatal(err)
	}
	if err := opened.Close(); err != nil {
		t.Fatal(err)
	}
	if len(order) != 2 || order[0] != "runtime" || order[1] != "fence" {
		t.Fatalf("close order = %v", order)
	}
	if runtime.closed != 1 || fence.closed != 1 {
		t.Fatalf("runtime=%d fence=%d", runtime.closed, fence.closed)
	}
	if _, err := opened.RuntimeV3(); !errors.Is(err, ErrStartupInvariantV3) {
		t.Fatalf("closed runtime error = %v", err)
	}
}

func TestOpenFailuresNeverLeakFenceOrRuntimeV3(t *testing.T) {
	selector, evidence := fixtureV3(t)
	tests := []struct {
		name        string
		selector    SelectorV3
		status      enable.EnableResolutionStatusV3
		resolverErr error
		evidenceErr error
		assembleErr error
		want        error
	}{
		{name: "not committed", selector: selector, status: enable.EnableResolutionNotCommittedV3, want: ErrStartupDisabledV3},
		{name: "conflict", selector: selector, resolverErr: enable.ErrEnableConflictV3, want: ErrStartupDisabledV3},
		{name: "unavailable", selector: selector, resolverErr: enable.ErrEnableUnavailableV3, want: ErrStartupUnavailableV3},
		{name: "resolver unknown", selector: selector, resolverErr: enable.ErrEnableCommitUnknownV3, want: ErrStartupAuthorityUnknownV3},
		{name: "bad evidence", selector: selector, status: enable.EnableResolutionExactEnabledV3, evidenceErr: errors.New("external evidence unavailable"), want: ErrStartupAuthorityUnknownV3},
		{name: "wrong principal", selector: SelectorV3{DeploymentRootID: selector.DeploymentRootID, PrincipalID: "principal.other"}, status: enable.EnableResolutionExactEnabledV3, want: ErrStartupDisabledV3},
		{name: "assembly failed", selector: selector, status: enable.EnableResolutionExactEnabledV3, assembleErr: errors.New("HSM unavailable"), want: ErrStartupAssemblyV3},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fence := &leaseV3{evidence: evidence, evidenceErr: test.evidenceErr}
			resolver := &resolverV3{status: test.status, err: test.resolverErr}
			gate, _ := NewV3(&authorityV3{lease: fence}, resolver)
			runtime := &runtimeV3{}
			opened, err := gate.OpenV3(context.Background(), test.selector, func(context.Context) (RuntimeV3, error) { return runtime, test.assembleErr })
			if opened != nil || !errors.Is(err, test.want) || fence.closed != 1 {
				t.Fatalf("opened=%v error=%v fence=%d", opened, err, fence.closed)
			}
			if test.assembleErr != nil && runtime.closed != 1 {
				t.Fatalf("runtime close count = %d", runtime.closed)
			}
		})
	}
}

func TestAcquisitionFailureCannotAssembleV3(t *testing.T) {
	selector, evidence := fixtureV3(t)
	for _, test := range []struct {
		name           string
		err, errorWant error
	}{
		{name: "unknown", err: ErrStartupAuthorityUnknownV3, errorWant: ErrStartupAuthorityUnknownV3},
		{name: "unavailable", err: errors.New("controller unavailable"), errorWant: ErrStartupUnavailableV3},
	} {
		t.Run(test.name, func(t *testing.T) {
			fence := &leaseV3{evidence: evidence}
			gate, _ := NewV3(&authorityV3{lease: fence, err: test.err}, &resolverV3{status: enable.EnableResolutionExactEnabledV3})
			assembled := 0
			opened, err := gate.OpenV3(context.Background(), selector, func(context.Context) (RuntimeV3, error) { assembled++; return &runtimeV3{}, nil })
			if opened != nil || !errors.Is(err, test.errorWant) || assembled != 0 || fence.closed != 0 {
				t.Fatalf("opened=%v error=%v assembled=%d fence=%d", opened, err, assembled, fence.closed)
			}
		})
	}
}

func TestCloseFailureRetainsFenceAndCanRetryV3(t *testing.T) {
	selector, evidence := fixtureV3(t)
	runtimeErr := errors.New("runtime close failed")
	fenceErr := errors.New("fence close failed")
	fence := &leaseV3{evidence: evidence}
	gate, _ := NewV3(&authorityV3{lease: fence}, &resolverV3{status: enable.EnableResolutionExactEnabledV3})
	runtime := &runtimeV3{err: runtimeErr}
	opened, err := gate.OpenV3(context.Background(), selector, func(context.Context) (RuntimeV3, error) { return runtime, nil })
	if err != nil {
		t.Fatal(err)
	}
	err = opened.Close()
	if !errors.Is(err, runtimeErr) || runtime.closed != 1 || fence.closed != 0 {
		t.Fatalf("error=%v runtime=%d fence=%d", err, runtime.closed, fence.closed)
	}
	if _, err := opened.RuntimeV3(); !errors.Is(err, ErrStartupInvariantV3) {
		t.Fatalf("closing runtime remained accessible: %v", err)
	}
	runtime.err = nil
	fence.closeErr = fenceErr
	if err = opened.Close(); !errors.Is(err, fenceErr) || runtime.closed != 2 || fence.closed != 1 {
		t.Fatalf("fence error=%v runtime=%d fence=%d", err, runtime.closed, fence.closed)
	}
	fence.closeErr = nil
	if err = opened.Close(); err != nil || runtime.closed != 2 || fence.closed != 2 {
		t.Fatalf("retry error=%v runtime=%d fence=%d", err, runtime.closed, fence.closed)
	}
	if err = opened.Close(); err != nil || runtime.closed != 2 || fence.closed != 2 {
		t.Fatalf("idempotent error=%v runtime=%d fence=%d", err, runtime.closed, fence.closed)
	}
}

func TestAssemblyFailureReturnsRetryHandleWhenRuntimeCannotCloseV3(t *testing.T) {
	selector, evidence := fixtureV3(t)
	runtimeErr := errors.New("runtime still owns signer")
	fence := &leaseV3{evidence: evidence}
	gate, _ := NewV3(&authorityV3{lease: fence}, &resolverV3{status: enable.EnableResolutionExactEnabledV3})
	runtime := &runtimeV3{err: runtimeErr}
	opened, err := gate.OpenV3(context.Background(), selector, func(context.Context) (RuntimeV3, error) {
		return runtime, errors.New("assembly failed")
	})
	if opened == nil || !errors.Is(err, ErrStartupAssemblyV3) || !errors.Is(err, runtimeErr) || fence.closed != 0 {
		t.Fatalf("opened=%v error=%v fence=%d", opened, err, fence.closed)
	}
	runtime.err = nil
	if err := opened.Close(); err != nil || runtime.closed != 2 || fence.closed != 1 {
		t.Fatalf("retry error=%v runtime=%d fence=%d", err, runtime.closed, fence.closed)
	}
}

func TestConcurrentCloseCannotReleaseFenceBeforeRuntimeStopsV3(t *testing.T) {
	selector, evidence := fixtureV3(t)
	fence := &leaseV3{evidence: evidence}
	gate, _ := NewV3(&authorityV3{lease: fence}, &resolverV3{status: enable.EnableResolutionExactEnabledV3})
	runtime := &runtimeV3{started: make(chan struct{}), release: make(chan struct{})}
	opened, err := gate.OpenV3(context.Background(), selector, func(context.Context) (RuntimeV3, error) { return runtime, nil })
	if err != nil {
		t.Fatal(err)
	}
	results := make(chan error, 2)
	go func() { results <- opened.Close() }()
	<-runtime.started
	go func() { results <- opened.Close() }()
	select {
	case err := <-results:
		t.Fatalf("Close returned before runtime release: %v", err)
	default:
	}
	if fence.closed != 0 {
		t.Fatalf("fence released while runtime active: %d", fence.closed)
	}
	close(runtime.release)
	for range 2 {
		if err := <-results; err != nil {
			t.Fatal(err)
		}
	}
	if runtime.closed != 1 || fence.closed != 1 {
		t.Fatalf("runtime=%d fence=%d", runtime.closed, fence.closed)
	}
}

func TestInvalidAndTypedNilInputsFailClosedV3(t *testing.T) {
	selector, evidence := fixtureV3(t)
	resolver := &resolverV3{status: enable.EnableResolutionExactEnabledV3}
	if _, err := NewV3(nil, resolver); !errors.Is(err, ErrStartupInvariantV3) {
		t.Fatal(err)
	}
	var nilAuthority *authorityV3
	if _, err := NewV3(nilAuthority, resolver); !errors.Is(err, ErrStartupInvariantV3) {
		t.Fatal(err)
	}
	if _, err := NewV3(&authorityV3{lease: &leaseV3{evidence: evidence}}, nil); !errors.Is(err, ErrStartupInvariantV3) {
		t.Fatal(err)
	}
	gate, _ := NewV3(&authorityV3{lease: (*leaseV3)(nil)}, resolver)
	if opened, err := gate.OpenV3(context.Background(), selector, func(context.Context) (RuntimeV3, error) { return &runtimeV3{}, nil }); opened != nil || !errors.Is(err, ErrStartupAuthorityUnknownV3) {
		t.Fatalf("opened=%v error=%v", opened, err)
	}
	var nilGate *GateV3
	if opened, err := nilGate.OpenV3(context.Background(), selector, func(context.Context) (RuntimeV3, error) { return &runtimeV3{}, nil }); opened != nil || !errors.Is(err, ErrStartupInvariantV3) {
		t.Fatalf("opened=%v error=%v", opened, err)
	}
	var nilOpened *OpenedV3
	if err := nilOpened.Close(); !errors.Is(err, ErrStartupInvariantV3) {
		t.Fatal(err)
	}
}
