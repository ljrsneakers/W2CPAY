package migration

import (
	"context"
	"crypto/sha256"
	"errors"
	"reflect"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestSchema56PostgresAdminPlaneChangePublishesBeforeDrainAndStopsPermanently(
	t *testing.T,
) {
	t.Parallel()

	const generation = uint64(41)
	candidate, err := newSchema56PostgresAdminPlaneSerializationCandidate(generation)
	if err != nil {
		t.Fatal(err)
	}
	runtimeEntered := make(chan struct{})
	releaseRuntime := make(chan struct{})
	runtimeDone := make(chan error, 1)
	go func() {
		runtimeDone <- candidate.withRuntimeAuthority(
			context.Background(),
			generation,
			func(context.Context) error {
				close(runtimeEntered)
				<-releaseRuntime
				return nil
			},
		)
	}()
	<-runtimeEntered

	changeEntered := make(chan struct{})
	changeDone := make(chan struct {
		receipt schema56PostgresAdminPlaneStoppedReceipt
		err     error
	}, 1)
	evidence := schema56PostgresAdminPlaneValidStoppedEvidence(t)
	go func() {
		receipt, changeErr := candidate.changeToStopped(
			context.Background(),
			generation,
			func(context.Context) (schema56PostgresAdminPlaneStoppedEvidence, error) {
				close(changeEntered)
				return evidence, nil
			},
		)
		changeDone <- struct {
			receipt schema56PostgresAdminPlaneStoppedReceipt
			err     error
		}{receipt: receipt, err: changeErr}
	}()

	schema56PostgresAdminPlaneWaitForPhase(
		t,
		candidate,
		schema56PostgresAdminPlaneChanging,
	)
	select {
	case <-changeEntered:
		t.Fatal("change callback crossed an in-flight runtime lease")
	default:
	}
	var rejectedCalls atomic.Int32
	if err := candidate.withRuntimeAuthority(
		context.Background(),
		generation,
		func(context.Context) error {
			rejectedCalls.Add(1)
			return nil
		},
	); !errors.Is(err, errSchema56PostgresAdminPlaneRuntimeRefused) {
		t.Fatalf("runtime after CHANGING error = %v", err)
	}
	if rejectedCalls.Load() != 0 {
		t.Fatal("runtime callback ran after CHANGING was published")
	}

	close(releaseRuntime)
	if err := <-runtimeDone; err != nil {
		t.Fatal(err)
	}
	result := <-changeDone
	if result.err != nil {
		t.Fatal(result.err)
	}
	if err := schema56PostgresAdminPlaneValidateStoppedReceipt(result.receipt); err != nil {
		t.Fatal(err)
	}
	if result.receipt.generation != generation {
		t.Fatalf("receipt generation = %d", result.receipt.generation)
	}
	schema56PostgresAdminPlaneWaitForPhase(
		t,
		candidate,
		schema56PostgresAdminPlaneStopped,
	)
	if err := candidate.withRuntimeAuthority(
		context.Background(), generation, func(context.Context) error { return nil },
	); !errors.Is(err, errSchema56PostgresAdminPlaneRuntimeRefused) {
		t.Fatalf("stopped runtime error = %v", err)
	}
	if _, err := candidate.changeToStopped(
		context.Background(), generation,
		func(context.Context) (schema56PostgresAdminPlaneStoppedEvidence, error) {
			return evidence, nil
		},
	); !errors.Is(err, errSchema56PostgresAdminPlaneChangeUnresolved) {
		t.Fatalf("second change error = %v", err)
	}
}

func TestSchema56PostgresAdminPlaneJoinsOneHundredRuntimeLeasesBeforeChange(
	t *testing.T,
) {
	t.Parallel()

	const (
		generation = uint64(77)
		workers    = 100
	)
	candidate, err := newSchema56PostgresAdminPlaneSerializationCandidate(generation)
	if err != nil {
		t.Fatal(err)
	}
	release := make(chan struct{})
	allEntered := make(chan struct{})
	var entered atomic.Int32
	var runtimeWG sync.WaitGroup
	runtimeErrors := make(chan error, workers)
	for range workers {
		runtimeWG.Add(1)
		go func() {
			defer runtimeWG.Done()
			runtimeErrors <- candidate.withRuntimeAuthority(
				context.Background(),
				generation,
				func(context.Context) error {
					if entered.Add(1) == workers {
						close(allEntered)
					}
					<-release
					return nil
				},
			)
		}()
	}
	<-allEntered

	var changes atomic.Int32
	evidence := schema56PostgresAdminPlaneValidStoppedEvidence(t)
	changeDone := make(chan error, 1)
	go func() {
		_, changeErr := candidate.changeToStopped(
			context.Background(),
			generation,
			func(context.Context) (schema56PostgresAdminPlaneStoppedEvidence, error) {
				changes.Add(1)
				return evidence, nil
			},
		)
		changeDone <- changeErr
	}()
	schema56PostgresAdminPlaneWaitForPhase(
		t,
		candidate,
		schema56PostgresAdminPlaneChanging,
	)
	if changes.Load() != 0 {
		t.Fatal("change started before all runtime leases drained")
	}
	close(release)
	runtimeWG.Wait()
	close(runtimeErrors)
	for runtimeErr := range runtimeErrors {
		if runtimeErr != nil {
			t.Fatal(runtimeErr)
		}
	}
	if err := <-changeDone; err != nil {
		t.Fatal(err)
	}
	if changes.Load() != 1 {
		t.Fatalf("change callbacks = %d, want 1", changes.Load())
	}
}

func TestSchema56PostgresAdminPlaneCancellationWhileDrainingFailsStopped(
	t *testing.T,
) {
	t.Parallel()

	candidate, err := newSchema56PostgresAdminPlaneSerializationCandidate(9)
	if err != nil {
		t.Fatal(err)
	}
	runtimeEntered := make(chan struct{})
	releaseRuntime := make(chan struct{})
	runtimeDone := make(chan struct{})
	go func() {
		defer close(runtimeDone)
		_ = candidate.withRuntimeAuthority(
			context.Background(), 9,
			func(context.Context) error {
				close(runtimeEntered)
				<-releaseRuntime
				return nil
			},
		)
	}()
	<-runtimeEntered

	ctx, cancel := context.WithCancel(context.Background())
	var calls atomic.Int32
	done := make(chan error, 1)
	go func() {
		_, changeErr := candidate.changeToStopped(
			ctx, 9,
			func(context.Context) (schema56PostgresAdminPlaneStoppedEvidence, error) {
				calls.Add(1)
				return schema56PostgresAdminPlaneValidStoppedEvidence(t), nil
			},
		)
		done <- changeErr
	}()
	schema56PostgresAdminPlaneWaitForPhase(
		t,
		candidate,
		schema56PostgresAdminPlaneChanging,
	)
	cancel()
	if err := <-done; !errors.Is(err, errSchema56PostgresAdminPlaneChangeUnresolved) {
		t.Fatalf("canceled change error = %v", err)
	}
	if calls.Load() != 0 {
		t.Fatal("canceled drain reached change callback")
	}
	close(releaseRuntime)
	<-runtimeDone
	schema56PostgresAdminPlaneWaitForPhase(
		t,
		candidate,
		schema56PostgresAdminPlaneStopped,
	)
}

func TestSchema56PostgresAdminPlaneDetachedChangeAndFailureMatrix(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		change func(*testing.T, context.Context) (schema56PostgresAdminPlaneStoppedEvidence, error)
	}{
		{
			name: "caller canceled after changing",
			change: func(t *testing.T, ctx context.Context) (schema56PostgresAdminPlaneStoppedEvidence, error) {
				if ctx.Err() != nil {
					t.Fatalf("change inherited cancellation: %v", ctx.Err())
				}
				if deadline, ok := ctx.Deadline(); !ok || time.Until(deadline) <= 0 ||
					time.Until(deadline) > schema56PostgresAdminPlaneChangeTimeout {
					t.Fatalf("change deadline = %v/%v", deadline, ok)
				}
				return schema56PostgresAdminPlaneValidStoppedEvidence(t), nil
			},
		},
		{
			name: "callback error",
			change: func(t *testing.T, _ context.Context) (schema56PostgresAdminPlaneStoppedEvidence, error) {
				return schema56PostgresAdminPlaneValidStoppedEvidence(t), errors.New("change failed")
			},
		},
		{
			name: "invalid evidence",
			change: func(t *testing.T, _ context.Context) (schema56PostgresAdminPlaneStoppedEvidence, error) {
				evidence := schema56PostgresAdminPlaneValidStoppedEvidence(t)
				evidence.roleACLFence.factsSHA256[0] ^= 0xff
				return evidence, nil
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			candidate, err := newSchema56PostgresAdminPlaneSerializationCandidate(5)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			receipt, changeErr := candidate.changeToStopped(
				ctx, 5,
				func(changeContext context.Context) (schema56PostgresAdminPlaneStoppedEvidence, error) {
					cancel()
					return test.change(t, changeContext)
				},
			)
			if test.name == "caller canceled after changing" {
				if changeErr != nil || schema56PostgresAdminPlaneValidateStoppedReceipt(receipt) != nil {
					t.Fatalf("detached change receipt/error = %#v/%v", receipt, changeErr)
				}
			} else if !errors.Is(changeErr, errSchema56PostgresAdminPlaneChangeUnresolved) {
				t.Fatalf("failure error = %v", changeErr)
			}
			schema56PostgresAdminPlaneWaitForPhase(
				t,
				candidate,
				schema56PostgresAdminPlaneStopped,
			)
		})
	}
}

func TestSchema56PostgresAdminPlanePanicStillStops(t *testing.T) {
	t.Parallel()

	candidate, err := newSchema56PostgresAdminPlaneSerializationCandidate(12)
	if err != nil {
		t.Fatal(err)
	}
	func() {
		defer func() {
			if recovered := recover(); recovered != "admin-plane-test-panic" {
				t.Fatalf("recovered = %#v", recovered)
			}
		}()
		_, _ = candidate.changeToStopped(
			context.Background(), 12,
			func(context.Context) (schema56PostgresAdminPlaneStoppedEvidence, error) {
				panic("admin-plane-test-panic")
			},
		)
	}()
	schema56PostgresAdminPlaneWaitForPhase(
		t,
		candidate,
		schema56PostgresAdminPlaneStopped,
	)
}

func TestSchema56PostgresAdminPlaneReceiptRejectsTamper(t *testing.T) {
	t.Parallel()

	evidence := schema56PostgresAdminPlaneValidStoppedEvidence(t)
	receipt := schema56PostgresAdminPlaneNewStoppedReceipt(101, evidence)
	if err := schema56PostgresAdminPlaneValidateStoppedReceipt(receipt); err != nil {
		t.Fatal(err)
	}
	mutations := []func(*schema56PostgresAdminPlaneStoppedReceipt){
		func(value *schema56PostgresAdminPlaneStoppedReceipt) { value.generation = 0 },
		func(value *schema56PostgresAdminPlaneStoppedReceipt) { value.connectionFenceSHA256[0] ^= 0xff },
		func(value *schema56PostgresAdminPlaneStoppedReceipt) { value.clusterFenceSHA256[0] ^= 0xff },
		func(value *schema56PostgresAdminPlaneStoppedReceipt) { value.clusterDrainSHA256[0] ^= 0xff },
		func(value *schema56PostgresAdminPlaneStoppedReceipt) {
			value.preRoleSchema55Audit.factsSHA256[0] ^= 0xff
		},
		func(value *schema56PostgresAdminPlaneStoppedReceipt) {
			value.preRoleSchema55Audit.selectorSHA256[0] ^= 0xff
		},
		func(value *schema56PostgresAdminPlaneStoppedReceipt) { value.roleACLFenceSHA256[0] ^= 0xff },
		func(value *schema56PostgresAdminPlaneStoppedReceipt) { value.passwordNullSHA256[0] ^= 0xff },
		func(value *schema56PostgresAdminPlaneStoppedReceipt) { value.evidenceSequenceSHA256[0] ^= 0xff },
		func(value *schema56PostgresAdminPlaneStoppedReceipt) { value.factsSHA256[0] ^= 0xff },
	}
	for index, mutate := range mutations {
		tampered := receipt
		mutate(&tampered)
		if err := schema56PostgresAdminPlaneValidateStoppedReceipt(tampered); !errors.Is(
			err,
			errSchema56PostgresAdminPlaneReceiptInvalid,
		) {
			t.Fatalf("mutation %d error = %v", index, err)
		}
	}
}

func TestSchema56PostgresAdminPlaneStoppedEvidenceRejectsPasswordNullTamper(t *testing.T) {
	t.Parallel()

	mutations := []func(*schema56PostgresAdminPlaneStoppedEvidence){
		func(value *schema56PostgresAdminPlaneStoppedEvidence) { value.passwordNull.factsSHA256[0] ^= 0xff },
		func(value *schema56PostgresAdminPlaneStoppedEvidence) { value.passwordNull.roleCount++ },
		func(value *schema56PostgresAdminPlaneStoppedEvidence) {
			value.passwordNullRequest.roleACLFenceSHA256[0] ^= 0xff
		},
		func(value *schema56PostgresAdminPlaneStoppedEvidence) { value.passwordNullRequest.roles[0].OID++ },
	}
	for index, mutate := range mutations {
		evidence := schema56PostgresAdminPlaneValidStoppedEvidence(t)
		mutate(&evidence)
		if err := schema56PostgresAdminPlaneValidateStoppedEvidence(evidence); !errors.Is(
			err, errSchema56PostgresAdminPlaneChangeUnresolved,
		) {
			t.Fatalf("password-null evidence mutation %d error = %v", index, err)
		}
	}
}

func TestSchema56PostgresAdminPlaneStoppedEvidenceRejectsPreRoleAuditTamper(t *testing.T) {
	t.Parallel()

	mutations := []func(*schema56PostgresAdminPlaneStoppedEvidence){
		func(value *schema56PostgresAdminPlaneStoppedEvidence) {
			value.preRoleSchema55Audit.factsSHA256[0] ^= 0xff
		},
		func(value *schema56PostgresAdminPlaneStoppedEvidence) {
			value.preRoleSchema55Audit.selectorSHA256[0] ^= 0xff
		},
		func(value *schema56PostgresAdminPlaneStoppedEvidence) {
			value.preRoleSchema55Audit.leaseSHA256[0] ^= 0xff
		},
		func(value *schema56PostgresAdminPlaneStoppedEvidence) {
			value.preRoleSchema55Audit.clusterDrainSHA256[0] ^= 0xff
		},
		func(value *schema56PostgresAdminPlaneStoppedEvidence) {
			value.preRoleSchema55Audit.audit.activationGeneration++
		},
	}
	for index, mutate := range mutations {
		evidence := schema56PostgresAdminPlaneValidStoppedEvidence(t)
		mutate(&evidence)
		if err := schema56PostgresAdminPlaneValidateStoppedEvidence(evidence); !errors.Is(
			err, errSchema56PostgresAdminPlaneChangeUnresolved,
		) {
			t.Fatalf("pre-role Schema55 audit mutation %d error = %v", index, err)
		}
	}
}

func TestSchema56PostgresAdminPlaneRemainsUnregisteredAndNonAuthorizing(t *testing.T) {
	t.Parallel()

	if ReleaseSchemaMax != 54 || IsCompiledCandidateTarget(56) {
		t.Fatalf("release max/compiled target = %d/%v", ReleaseSchemaMax, IsCompiledCandidateTarget(56))
	}
	candidateType := reflect.TypeOf(schema56PostgresAdminPlaneSerializationCandidate{})
	if candidateType.NumMethod() != 0 {
		t.Fatalf("candidate exported methods = %d", candidateType.NumMethod())
	}
	receiptType := reflect.TypeOf(schema56PostgresAdminPlaneStoppedReceipt{})
	for index := range receiptType.NumField() {
		if receiptType.Field(index).IsExported() {
			t.Fatalf("receipt field %q is exported", receiptType.Field(index).Name)
		}
	}
	if reflect.TypeOf(schema56PostgresAdminPlaneStoppedReceipt{}) == reflect.TypeOf(forwardStopReceipt{}) {
		t.Fatal("admin-plane receipt became a forward stop receipt")
	}
}

func schema56PostgresAdminPlaneValidStoppedEvidence(
	t *testing.T,
) schema56PostgresAdminPlaneStoppedEvidence {
	t.Helper()
	roleInput := schema56PostgresRoleACLFenceValidInput(t)
	connectionReceipt := roleInput.ConnectionFenceReceipt
	clusterInput := schema56PostgresClusterAdmissionFenceInput{
		TargetConnectionFenceReceipt: connectionReceipt,
	}
	clusterReceipt, err := schema56PostgresClusterAdmissionFenceApply(
		context.Background(),
		clusterInput,
		schema56PostgresClusterAdmissionFenceUnitExecutor(clusterInput, nil, nil),
		schema56PostgresClusterAdmissionFenceUnitResolver(
			clusterInput,
			connectionReceipt.preflightControlA,
			nil,
		),
		schema56PostgresClusterAdmissionFenceUnitResolver(
			clusterInput,
			connectionReceipt.clusterControlIdentity,
			nil,
		),
	)
	if err != nil {
		t.Fatalf("cluster fence fixture: %v", err)
	}
	hostAdmin, hostAdminSHA256 := schema56PostgresClusterBackendDrainHostAdminForTest(clusterReceipt, 5692)
	drainInput := schema56PostgresClusterBackendDrainInput{
		ClusterAdmissionFenceReceipt: clusterReceipt,
		OuterOperationLock:           roleInput.OuterOperationLock,
		MigrationDriver:              roleInput.MigrationDriver,
		HostAdminSession:             hostAdmin,
		HostAdminSessionSHA256:       hostAdminSHA256,
	}
	drainReceipt, err := schema56PostgresClusterBackendDrainApply(
		context.Background(),
		drainInput,
		schema56PostgresClusterBackendDrainTwoZeroExecutor(
			drainInput,
			schema56PostgresClusterBackendDrainTestTime(),
		),
	)
	if err != nil {
		t.Fatalf("cluster drain fixture: %v", err)
	}
	roleInput.ClusterBackendDrainSHA256 = drainReceipt.factsSHA256
	roleReceipt, err := schema56PostgresRoleACLFenceApply(
		context.Background(),
		roleInput,
		schema56PostgresRoleACLFenceValidExecutor(roleInput, nil),
		schema56PostgresRoleACLFenceValidResolver(
			t, roleInput, roleInput.PreflightControlA, nil,
		),
		schema56PostgresRoleACLFenceValidResolver(
			t, roleInput, roleInput.PreflightControlB, nil,
		),
	)
	if err != nil {
		t.Fatalf("role ACL fixture: %v", err)
	}
	selector := schema56PostgresExternalAdminPlaneValidSelector(t)
	lease := schema56PostgresExternalAdminPlaneValidLeaseEvidence(t, selector)
	audit := schema56PostgresAdminPlaneSchema55RestoreActivationAuditEvidence{
		deploymentIdentitySHA256: selector.deploymentRootSHA256,
		clusterIdentitySHA256:    sha256.Sum256([]byte("test-stopped-evidence-cluster-identity")),
		restoreManifestSHA256:    sha256.Sum256([]byte("test-stopped-evidence-restore-manifest")),
		activationGeneration:     selector.generation,
		revocationSHA256:         sha256.Sum256([]byte("test-stopped-evidence-revocation")),
		recoverySHA256:           sha256.Sum256([]byte("test-stopped-evidence-recovery")),
		businessFingerprint:      sha256.Sum256([]byte("test-stopped-evidence-business")),
		authorityFingerprint:     sha256.Sum256([]byte("test-stopped-evidence-authority")),
	}
	audit.factsSHA256 = schema56PostgresAdminPlaneSchema55RestoreActivationAuditEvidenceSHA256(audit)
	preRoleAudit := schema56PostgresAdminPlanePreRoleSchema55AuditEvidence{
		selectorSHA256:     schema56PostgresAdminPlaneCrashSelectorSHA256(selector),
		leaseSHA256:        lease.factsSHA256,
		clusterDrainSHA256: drainReceipt.factsSHA256,
		audit:              audit,
	}
	preRoleAudit.factsSHA256 = schema56PostgresAdminPlanePreRoleSchema55AuditEvidenceSHA256(preRoleAudit)
	passwordNullRequest, err := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullRequestFromRoleACLReceiptCandidate(
		selector, "", roleReceipt,
	)
	if err != nil {
		t.Fatalf("password-null request fixture: %v", err)
	}
	passwordNull, err := schema56PostgresExternalAdminPlaneValidPasswordNullAttestationForTest(selector, roleReceipt)
	if err != nil {
		t.Fatalf("password-null attestation fixture: %v", err)
	}
	evidence := schema56PostgresAdminPlaneStoppedEvidence{
		connectionFence:      connectionReceipt,
		clusterFence:         clusterReceipt,
		clusterDrain:         drainReceipt,
		preRoleSchema55Audit: preRoleAudit,
		roleACLFence:         roleReceipt,
		passwordNullRequest:  passwordNullRequest,
		passwordNull:         passwordNull,
	}
	if err := schema56PostgresAdminPlaneValidateStoppedEvidence(evidence); err != nil {
		t.Fatalf("stopped evidence fixture: %v", err)
	}
	return evidence
}

func schema56PostgresAdminPlaneWaitForPhase(
	t *testing.T,
	candidate *schema56PostgresAdminPlaneSerializationCandidate,
	want schema56PostgresAdminPlanePhase,
) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		candidate.mu.Lock()
		phase := candidate.phase
		candidate.mu.Unlock()
		if phase == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("phase = %d, want %d", phase, want)
		}
		runtime.Gosched()
	}
}
