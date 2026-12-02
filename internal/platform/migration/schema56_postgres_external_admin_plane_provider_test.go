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

type schema56PostgresExternalAdminPlaneRootValueFake struct {
	inner *schema56PostgresExternalAdminPlaneRootFake
}

func (fake schema56PostgresExternalAdminPlaneRootValueFake) withExclusiveChangeLease(
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	callback func(context.Context, schema56PostgresExternalAdminPlaneLeaseEvidence) error,
) error {
	return fake.inner.withExclusiveChangeLease(ctx, selector, callback)
}

func (fake schema56PostgresExternalAdminPlaneRootValueFake) withExclusiveCrashRecoveryOwner(
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	stoppedReceiptSHA256 [sha256.Size]byte,
	callback func(context.Context, schema56PostgresExternalAdminPlaneCrashOwnerEvidence) error,
) error {
	return fake.inner.withExclusiveCrashRecoveryOwner(ctx, selector, stoppedReceiptSHA256, callback)
}

func (fake schema56PostgresExternalAdminPlaneRootValueFake) withAuthorizedProcessDeathObservation(
	ctx context.Context,
	request schema56PostgresExternalAdminPlaneProcessDeathAuthorizationRequest,
	callback func(context.Context, schema56PostgresExternalAdminPlaneProcessDeathAuthorizationEvidence) error,
) error {
	return fake.inner.withAuthorizedProcessDeathObservation(ctx, request, callback)
}

func (fake schema56PostgresExternalAdminPlaneRootValueFake) fenceExactCredentialSet(
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
) (schema56PostgresExternalAdminPlaneCredentialFenceReceipt, error) {
	return fake.inner.fenceExactCredentialSet(ctx, selector, evidence)
}

func (fake schema56PostgresExternalAdminPlaneRootValueFake) closeExactHostAdmission(
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
	credential schema56PostgresExternalAdminPlaneCredentialFenceReceipt,
) (schema56PostgresExternalAdminPlaneHBAFenceReceipt, error) {
	return fake.inner.closeExactHostAdmission(ctx, selector, evidence, credential)
}

func TestSchema56PostgresExternalAdminPlaneProviderRunsOneRootExactOrder(t *testing.T) {
	t.Parallel()
	var trace []string
	chain, selector := schema56PostgresAdminPlaneValidStopChain(t, func(stage string) {
		trace = append(trace, stage)
	})
	provider := chain.provider
	if provider == nil || provider.root == nil ||
		provider.credentialHBA.credentialFencer != provider.root ||
		provider.credentialHBA.hbaFencer != provider.root {
		t.Fatal("provider did not bind the exact same external root")
	}
	receipt, err := provider.changeToStopped(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if err := schema56PostgresExternalAdminPlaneValidateStoppedReceipt(receipt); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"credential-fence",
		"hba-fence",
		"connection",
		"cluster-admission",
		"cluster-drain",
		"classifier",
		"pre-role-schema55-audit",
		"role-acl",
	}
	if !reflect.DeepEqual(trace, want) {
		t.Fatalf("trace = %v, want %v", trace, want)
	}
	if _, err := provider.changeToStopped(context.Background()); !errors.Is(
		err,
		errSchema56PostgresExternalAdminPlaneProvider,
	) {
		t.Fatalf("second invocation error = %v", err)
	}
	schema56PostgresAdminPlaneWaitForPhase(t, provider.serialization, schema56PostgresAdminPlaneStopped)
	if provider.selector != selector {
		t.Fatal("provider selector drifted")
	}
}

func TestSchema56PostgresExternalAdminPlaneProviderRejectsSplicedRoot(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		mutate func(*schema56PostgresExternalAdminPlaneProviderCandidate)
	}{
		{name: "root", mutate: func(provider *schema56PostgresExternalAdminPlaneProviderCandidate) {
			provider.root = &schema56PostgresExternalAdminPlaneRootFake{}
		}},
		{name: "credential executor", mutate: func(provider *schema56PostgresExternalAdminPlaneProviderCandidate) {
			provider.credentialHBA = schema56PostgresExternalAdminPlaneValidCredentialHBAExecutor(t, provider.selector, nil)
		}},
		{name: "chain provider", mutate: func(provider *schema56PostgresExternalAdminPlaneProviderCandidate) {
			provider.chain.provider = &schema56PostgresExternalAdminPlaneProviderCandidate{}
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			chain, _ := schema56PostgresAdminPlaneValidStopChain(t, nil)
			provider := chain.provider
			test.mutate(provider)
			if receipt, err := provider.changeToStopped(context.Background()); !errors.Is(err, errSchema56PostgresExternalAdminPlaneProvider) ||
				receipt != (schema56PostgresExternallyLeasedStoppedReceipt{}) {
				t.Fatalf("receipt/error = %#v/%v", receipt, err)
			}
		})
	}
	var nilProvider *schema56PostgresExternalAdminPlaneProviderCandidate
	if _, err := nilProvider.changeToStopped(context.Background()); !errors.Is(
		err,
		errSchema56PostgresExternalAdminPlaneProvider,
	) {
		t.Fatalf("nil provider error = %v", err)
	}
}

func TestSchema56PostgresExternalAdminPlaneProviderConstructorRejectsSplitOrInvalidInputs(t *testing.T) {
	t.Parallel()
	chain, selector := schema56PostgresAdminPlaneValidStopChain(t, nil)
	root := chain.provider.root.(*schema56PostgresExternalAdminPlaneRootFake)
	dependencies := schema56PostgresAdminPlaneStopChainDependencies{
		controlPlane: chain.controlPlane,
	}
	invalidSelector := selector
	invalidSelector.generation = 0
	var typedNil *schema56PostgresExternalAdminPlaneRootFake
	for index, input := range []struct {
		selector     schema56PostgresExternalAdminPlaneSelector
		root         schema56PostgresExternalAdminPlaneRoot
		dependencies schema56PostgresAdminPlaneStopChainDependencies
	}{
		{selector: invalidSelector, root: root, dependencies: dependencies},
		{selector: selector, root: typedNil, dependencies: dependencies},
		{selector: selector, root: schema56PostgresExternalAdminPlaneRootValueFake{inner: root}, dependencies: dependencies},
		{selector: selector, root: root, dependencies: schema56PostgresAdminPlaneStopChainDependencies{}},
	} {
		provider, err := newSchema56PostgresExternalAdminPlaneProviderCandidate(
			input.selector,
			input.root,
			input.dependencies,
		)
		if !errors.Is(err, errSchema56PostgresExternalAdminPlaneProvider) || provider != nil {
			t.Fatalf("invalid input %d provider/error = %#v/%v", index, provider, err)
		}
	}
}

func TestSchema56PostgresExternalAdminPlaneProviderIsOneShotUnderConcurrency(t *testing.T) {
	t.Parallel()
	const calls = 100
	chain, selector := schema56PostgresAdminPlaneValidStopChain(t, nil)
	provider := chain.provider
	root := provider.root.(*schema56PostgresExternalAdminPlaneRootFake)
	evidence := schema56PostgresExternalAdminPlaneValidLeaseEvidence(t, selector)
	var leaseCalls atomic.Int32
	root.with = func(
		ctx context.Context,
		got schema56PostgresExternalAdminPlaneSelector,
		callback func(context.Context, schema56PostgresExternalAdminPlaneLeaseEvidence) error,
	) error {
		leaseCalls.Add(1)
		if got != selector {
			return errSchema56PostgresExternalAdminPlaneLease
		}
		return callback(ctx, evidence)
	}
	results := make(chan error, calls)
	var wait sync.WaitGroup
	wait.Add(calls)
	for range calls {
		go func() {
			defer wait.Done()
			_, err := provider.changeToStopped(context.Background())
			results <- err
		}()
	}
	wait.Wait()
	close(results)
	var successes int
	for err := range results {
		if err == nil {
			successes++
			continue
		}
		if !errors.Is(err, errSchema56PostgresExternalAdminPlaneProvider) {
			t.Fatalf("concurrent error = %v", err)
		}
	}
	if successes != 1 || leaseCalls.Load() != 1 {
		t.Fatalf("successes/lease calls = %d/%d", successes, leaseCalls.Load())
	}
}
