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

type schema56PostgresExternalAdminPlaneCredentialFencerFake struct {
	calls  atomic.Int32
	trace  func(string)
	mutate func(*schema56PostgresExternalAdminPlaneCredentialFenceReceipt)
	err    error
}

func (fake *schema56PostgresExternalAdminPlaneCredentialFencerFake) fenceExactCredentialSet(
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
) (schema56PostgresExternalAdminPlaneCredentialFenceReceipt, error) {
	if fake == nil || ctx == nil || ctx.Err() != nil {
		return schema56PostgresExternalAdminPlaneCredentialFenceReceipt{},
			errSchema56PostgresExternalAdminPlaneCredentialHBA
	}
	fake.calls.Add(1)
	if fake.trace != nil {
		fake.trace("credential-fence")
	}
	if fake.err != nil {
		return schema56PostgresExternalAdminPlaneCredentialFenceReceipt{}, fake.err
	}
	receipt := schema56PostgresExternalAdminPlaneValidCredentialFenceReceipt(selector, evidence)
	if fake.mutate != nil {
		fake.mutate(&receipt)
	}
	return receipt, nil
}

type schema56PostgresExternalAdminPlaneHBAFencerFake struct {
	calls  atomic.Int32
	trace  func(string)
	mutate func(*schema56PostgresExternalAdminPlaneHBAFenceReceipt)
	err    error
}

func (fake *schema56PostgresExternalAdminPlaneHBAFencerFake) closeExactHostAdmission(
	ctx context.Context,
	_ schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
	credential schema56PostgresExternalAdminPlaneCredentialFenceReceipt,
) (schema56PostgresExternalAdminPlaneHBAFenceReceipt, error) {
	if fake == nil || ctx == nil || ctx.Err() != nil {
		return schema56PostgresExternalAdminPlaneHBAFenceReceipt{},
			errSchema56PostgresExternalAdminPlaneCredentialHBA
	}
	fake.calls.Add(1)
	if fake.trace != nil {
		fake.trace("hba-fence")
	}
	if fake.err != nil {
		return schema56PostgresExternalAdminPlaneHBAFenceReceipt{}, fake.err
	}
	receipt := schema56PostgresExternalAdminPlaneValidHBAFenceReceipt(evidence, credential)
	if fake.mutate != nil {
		fake.mutate(&receipt)
	}
	return receipt, nil
}

func TestSchema56PostgresExternalAdminPlaneCredentialHBAExecutorRunsFixedOrder(t *testing.T) {
	t.Parallel()
	selector := schema56PostgresExternalAdminPlaneValidSelector(t)
	evidence := schema56PostgresExternalAdminPlaneValidLeaseEvidence(t, selector)
	var trace []string
	executor := schema56PostgresExternalAdminPlaneValidCredentialHBAExecutor(
		t,
		selector,
		func(stage string) { trace = append(trace, stage) },
	)
	receipt, err := executor.execute(context.Background(), selector, evidence)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(trace, []string{"credential-fence", "hba-fence"}) {
		t.Fatalf("trace = %v", trace)
	}
	if err := schema56PostgresExternalAdminPlaneValidateCredentialHBAReceipt(evidence, receipt); err != nil {
		t.Fatal(err)
	}
}

func TestSchema56PostgresExternalAdminPlaneCredentialHBAConstructorAndInputsFailClosed(t *testing.T) {
	t.Parallel()
	var typedCredential *schema56PostgresExternalAdminPlaneCredentialFencerFake
	var typedHBA *schema56PostgresExternalAdminPlaneHBAFencerFake
	for index, dependencies := range [][2]any{
		{nil, &schema56PostgresExternalAdminPlaneHBAFencerFake{}},
		{&schema56PostgresExternalAdminPlaneCredentialFencerFake{}, nil},
		{typedCredential, &schema56PostgresExternalAdminPlaneHBAFencerFake{}},
		{&schema56PostgresExternalAdminPlaneCredentialFencerFake{}, typedHBA},
	} {
		credential, _ := dependencies[0].(schema56PostgresExternalAdminPlaneCredentialFencer)
		hba, _ := dependencies[1].(schema56PostgresExternalAdminPlaneHBAFencer)
		if executor, err := newSchema56PostgresExternalAdminPlaneCredentialHBAExecutorCandidate(
			credential,
			hba,
		); !errors.Is(err, errSchema56PostgresExternalAdminPlaneCredentialHBA) || executor != nil {
			t.Fatalf("case %d executor/error = %#v/%v", index, executor, err)
		}
	}

	selector := schema56PostgresExternalAdminPlaneValidSelector(t)
	evidence := schema56PostgresExternalAdminPlaneValidLeaseEvidence(t, selector)
	executor := schema56PostgresExternalAdminPlaneValidCredentialHBAExecutor(t, selector, nil)
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	for index, ctx := range []context.Context{nil, cancelled} {
		if receipt, err := executor.execute(ctx, selector, evidence); !errors.Is(
			err,
			errSchema56PostgresExternalAdminPlaneCredentialHBA,
		) || receipt != (schema56PostgresExternalAdminPlaneCredentialHBAReceipt{}) {
			t.Fatalf("context case %d receipt/error = %#v/%v", index, receipt, err)
		}
	}
}

func TestSchema56PostgresExternalAdminPlaneCredentialHBAExecutorFailsBeforeLaterStage(t *testing.T) {
	t.Parallel()
	selector := schema56PostgresExternalAdminPlaneValidSelector(t)
	evidence := schema56PostgresExternalAdminPlaneValidLeaseEvidence(t, selector)
	tests := []struct {
		name             string
		credentialMutate func(*schema56PostgresExternalAdminPlaneCredentialFenceReceipt)
		credentialErr    error
		hbaMutate        func(*schema56PostgresExternalAdminPlaneHBAFenceReceipt)
		hbaErr           error
		credentialCalls  int32
		hbaCalls         int32
	}{
		{name: "credential error", credentialErr: errors.New("credential result unknown"), credentialCalls: 1},
		{name: "credential digest drift", credentialMutate: func(receipt *schema56PostgresExternalAdminPlaneCredentialFenceReceipt) {
			receipt.credentialSetSHA256 = sha256.Sum256([]byte("wrong credentials"))
		}, credentialCalls: 1},
		{name: "HBA error", hbaErr: errors.New("reload acknowledgement lost"), credentialCalls: 1, hbaCalls: 1},
		{name: "HBA opened", hbaMutate: func(receipt *schema56PostgresExternalAdminPlaneHBAFenceReceipt) {
			receipt.admissionClosed = false
			receipt.factsSHA256 = schema56PostgresExternalAdminPlaneHBAFenceReceiptSHA256(*receipt)
		}, credentialCalls: 1, hbaCalls: 1},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			credential := &schema56PostgresExternalAdminPlaneCredentialFencerFake{
				mutate: test.credentialMutate,
				err:    test.credentialErr,
			}
			hba := &schema56PostgresExternalAdminPlaneHBAFencerFake{
				mutate: test.hbaMutate,
				err:    test.hbaErr,
			}
			executor, err := newSchema56PostgresExternalAdminPlaneCredentialHBAExecutorCandidate(credential, hba)
			if err != nil {
				t.Fatal(err)
			}
			if receipt, err := executor.execute(context.Background(), selector, evidence); !errors.Is(
				err,
				errSchema56PostgresExternalAdminPlaneCredentialHBA,
			) || receipt != (schema56PostgresExternalAdminPlaneCredentialHBAReceipt{}) {
				t.Fatalf("receipt/error = %#v/%v", receipt, err)
			}
			if credential.calls.Load() != test.credentialCalls || hba.calls.Load() != test.hbaCalls {
				t.Fatalf("calls = credential %d, HBA %d", credential.calls.Load(), hba.calls.Load())
			}
		})
	}
}

func TestSchema56PostgresExternalAdminPlaneCredentialHBAReceiptRejectsEveryBindingDrift(t *testing.T) {
	t.Parallel()
	selector := schema56PostgresExternalAdminPlaneValidSelector(t)
	evidence := schema56PostgresExternalAdminPlaneValidLeaseEvidence(t, selector)
	credential := schema56PostgresExternalAdminPlaneValidCredentialFenceReceipt(selector, evidence)
	hba := schema56PostgresExternalAdminPlaneValidHBAFenceReceipt(evidence, credential)
	tests := []struct {
		name   string
		mutate func(*schema56PostgresExternalAdminPlaneCredentialFenceReceipt, *schema56PostgresExternalAdminPlaneHBAFenceReceipt)
	}{
		{name: "lease", mutate: func(receipt *schema56PostgresExternalAdminPlaneCredentialFenceReceipt, _ *schema56PostgresExternalAdminPlaneHBAFenceReceipt) {
			receipt.leaseID = sha256.Sum256([]byte("other lease"))
		}},
		{name: "writer set", mutate: func(receipt *schema56PostgresExternalAdminPlaneCredentialFenceReceipt, _ *schema56PostgresExternalAdminPlaneHBAFenceReceipt) {
			receipt.aclWriterSetSHA256 = sha256.Sum256([]byte("other writer set"))
		}},
		{name: "policy", mutate: func(_ *schema56PostgresExternalAdminPlaneCredentialFenceReceipt, receipt *schema56PostgresExternalAdminPlaneHBAFenceReceipt) {
			receipt.hbaPolicySHA256 = sha256.Sum256([]byte("other policy"))
		}},
		{name: "reload", mutate: func(_ *schema56PostgresExternalAdminPlaneCredentialFenceReceipt, receipt *schema56PostgresExternalAdminPlaneHBAFenceReceipt) {
			receipt.hbaReloadSHA256 = sha256.Sum256([]byte("other reload"))
		}},
		{name: "control sessions", mutate: func(_ *schema56PostgresExternalAdminPlaneCredentialFenceReceipt, receipt *schema56PostgresExternalAdminPlaneHBAFenceReceipt) {
			receipt.controlSessionsSHA256 = sha256.Sum256([]byte("other controls"))
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			gotCredential, gotHBA := credential, hba
			test.mutate(&gotCredential, &gotHBA)
			if schema56PostgresExternalAdminPlaneValidateCredentialFenceReceipt(selector, evidence, gotCredential) == nil &&
				schema56PostgresExternalAdminPlaneValidateHBAFenceReceipt(evidence, gotCredential, gotHBA) == nil {
				t.Fatal("drift was accepted")
			}
		})
	}
}

func TestSchema56PostgresExternalAdminPlaneCredentialHBACombinedReceiptRejectsTamper(t *testing.T) {
	t.Parallel()
	selector := schema56PostgresExternalAdminPlaneValidSelector(t)
	evidence := schema56PostgresExternalAdminPlaneValidLeaseEvidence(t, selector)
	receipt := schema56PostgresExternalAdminPlaneValidCredentialHBAReceipt(t, selector, evidence)
	for index, mutate := range []func(*schema56PostgresExternalAdminPlaneCredentialHBAReceipt){
		func(value *schema56PostgresExternalAdminPlaneCredentialHBAReceipt) {
			value.externalEvidenceSHA256[0] ^= 0xff
		},
		func(value *schema56PostgresExternalAdminPlaneCredentialHBAReceipt) {
			value.credentialFenceSHA256[0] ^= 0xff
		},
		func(value *schema56PostgresExternalAdminPlaneCredentialHBAReceipt) { value.hbaFenceSHA256[0] ^= 0xff },
		func(value *schema56PostgresExternalAdminPlaneCredentialHBAReceipt) { value.factsSHA256[0] ^= 0xff },
	} {
		tampered := receipt
		mutate(&tampered)
		if err := schema56PostgresExternalAdminPlaneValidateCredentialHBAReceipt(evidence, tampered); !errors.Is(
			err,
			errSchema56PostgresExternalAdminPlaneCredentialHBA,
		) {
			t.Fatalf("mutation %d error = %v", index, err)
		}
	}
}

func TestSchema56PostgresExternalAdminPlaneCredentialHBAFailureStopsBeforePostgresChain(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name            string
		credentialError error
		hbaError        error
		wantTrace       []string
	}{
		{name: "credential unknown", credentialError: errors.New("credential mutation unknown"), wantTrace: []string{"credential-fence"}},
		{name: "HBA reload unknown", hbaError: errors.New("HBA reload unknown"), wantTrace: []string{"credential-fence", "hba-fence"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var trace []string
			chain, selector := schema56PostgresAdminPlaneValidStopChain(t, func(stage string) {
				trace = append(trace, stage)
			})
			executor, err := newSchema56PostgresExternalAdminPlaneCredentialHBAExecutorCandidate(
				&schema56PostgresExternalAdminPlaneCredentialFencerFake{trace: func(stage string) {
					trace = append(trace, stage)
				}, err: test.credentialError},
				&schema56PostgresExternalAdminPlaneHBAFencerFake{trace: func(stage string) {
					trace = append(trace, stage)
				}, err: test.hbaError},
			)
			if err != nil {
				t.Fatal(err)
			}
			chain.provider.credentialHBA = executor
			evidence := schema56PostgresExternalAdminPlaneValidLeaseEvidence(t, selector)
			candidate, err := newSchema56PostgresAdminPlaneSerializationCandidate(selector.generation)
			if err != nil {
				t.Fatal(err)
			}
			authority := &schema56PostgresExternalAdminPlaneAuthorityFake{with: func(
				ctx context.Context,
				_ schema56PostgresExternalAdminPlaneSelector,
				callback func(context.Context, schema56PostgresExternalAdminPlaneLeaseEvidence) error,
			) error {
				return callback(ctx, evidence)
			}}
			if receipt, err := schema56PostgresExternalAdminPlaneTestChangeToStopped(t, candidate,
				context.Background(),
				selector,
				authority,
				chain,
			); !errors.Is(err, errSchema56PostgresExternalAdminPlaneLease) ||
				receipt != (schema56PostgresExternallyLeasedStoppedReceipt{}) {
				t.Fatalf("receipt/error = %#v/%v", receipt, err)
			}
			if !reflect.DeepEqual(trace, test.wantTrace) {
				t.Fatalf("trace = %v, want %v", trace, test.wantTrace)
			}
			schema56PostgresAdminPlaneWaitForPhase(t, candidate, schema56PostgresAdminPlaneStopped)
		})
	}
}

func TestSchema56PostgresExternalAdminPlaneCredentialHBAExecutorConcurrentInvocationsHaveNoSharedState(t *testing.T) {
	t.Parallel()
	selector := schema56PostgresExternalAdminPlaneValidSelector(t)
	evidence := schema56PostgresExternalAdminPlaneValidLeaseEvidence(t, selector)
	const calls = 100
	credential := &schema56PostgresExternalAdminPlaneCredentialFencerFake{}
	hba := &schema56PostgresExternalAdminPlaneHBAFencerFake{}
	executor, err := newSchema56PostgresExternalAdminPlaneCredentialHBAExecutorCandidate(credential, hba)
	if err != nil {
		t.Fatal(err)
	}
	var wait sync.WaitGroup
	results := make(chan error, calls)
	wait.Add(calls)
	for range calls {
		go func() {
			defer wait.Done()
			_, err := executor.execute(context.Background(), selector, evidence)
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
	if credential.calls.Load() != calls || hba.calls.Load() != calls {
		t.Fatalf("calls = credential %d, HBA %d", credential.calls.Load(), hba.calls.Load())
	}
}

func schema56PostgresExternalAdminPlaneValidCredentialHBAExecutor(
	t *testing.T,
	_ schema56PostgresExternalAdminPlaneSelector,
	trace func(string),
) *schema56PostgresExternalAdminPlaneCredentialHBAExecutorCandidate {
	t.Helper()
	executor, err := newSchema56PostgresExternalAdminPlaneCredentialHBAExecutorCandidate(
		&schema56PostgresExternalAdminPlaneCredentialFencerFake{trace: trace},
		&schema56PostgresExternalAdminPlaneHBAFencerFake{trace: trace},
	)
	if err != nil {
		t.Fatal(err)
	}
	return executor
}

func schema56PostgresExternalAdminPlaneValidCredentialFenceReceipt(
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
) schema56PostgresExternalAdminPlaneCredentialFenceReceipt {
	admin := schema56PostgresExternalAdminPlaneValidPinnedAdminSessionForTest(selector)
	receipt := schema56PostgresExternalAdminPlaneCredentialFenceReceipt{
		deploymentRootSHA256: evidence.deploymentRootSHA256,
		clusterSystemID:      evidence.clusterSystemID,
		targetDatabaseOID:    evidence.targetDatabaseOID,
		targetDatabaseName:   evidence.targetDatabaseName,
		generation:           evidence.generation,
		leaseID:              evidence.leaseID,
		controllerSHA256:     evidence.controllerSHA256,
		issuerSHA256:         evidence.issuerSHA256,
		credentialSetSHA256:  evidence.credentialSetSHA256,
		aclWriterSetSHA256:   evidence.aclWriterSetSHA256,
		adminControlSession:  admin,
		adminSessionSHA256:   schema56PostgresExternalAdminPlaneHostAdminSessionSHA256Candidate(admin),
		renewalSequence:      evidence.renewalSequence,
	}
	receipt.factsSHA256 = schema56PostgresExternalAdminPlaneCredentialFenceReceiptSHA256(receipt)
	return receipt
}

func schema56PostgresExternalAdminPlaneValidHBAFenceReceipt(
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
	credential schema56PostgresExternalAdminPlaneCredentialFenceReceipt,
) schema56PostgresExternalAdminPlaneHBAFenceReceipt {
	receipt := schema56PostgresExternalAdminPlaneHBAFenceReceipt{
		credentialFenceSHA256: credential.factsSHA256,
		exactRosterSHA256:     evidence.exactRosterSHA256,
		hbaPolicySHA256:       evidence.hbaPolicySHA256,
		hbaPolicyVersion:      evidence.hbaPolicyVersion,
		hbaReloadSHA256:       evidence.hbaReloadSHA256,
		controlSessionsSHA256: evidence.controlSessionsSHA256,
		renewalSequence:       evidence.renewalSequence,
		admissionClosed:       true,
	}
	receipt.factsSHA256 = schema56PostgresExternalAdminPlaneHBAFenceReceiptSHA256(receipt)
	return receipt
}

func schema56PostgresExternalAdminPlaneValidCredentialHBAReceipt(
	t *testing.T,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
) schema56PostgresExternalAdminPlaneCredentialHBAReceipt {
	t.Helper()
	executor := schema56PostgresExternalAdminPlaneValidCredentialHBAExecutor(t, selector, nil)
	receipt, err := executor.execute(context.Background(), selector, evidence)
	if err != nil {
		t.Fatal(err)
	}
	return receipt
}
