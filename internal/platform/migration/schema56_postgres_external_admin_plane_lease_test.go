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

type schema56PostgresExternalAdminPlaneAuthorityFake struct {
	with func(
		context.Context,
		schema56PostgresExternalAdminPlaneSelector,
		func(context.Context, schema56PostgresExternalAdminPlaneLeaseEvidence) error,
	) error
}

type schema56PostgresExternalAdminPlaneRootFake struct {
	with                      func(context.Context, schema56PostgresExternalAdminPlaneSelector, func(context.Context, schema56PostgresExternalAdminPlaneLeaseEvidence) error) error
	crashOwner                func(context.Context, schema56PostgresExternalAdminPlaneSelector, [sha256.Size]byte, func(context.Context, schema56PostgresExternalAdminPlaneCrashOwnerEvidence) error) error
	processDeathAuthorization func(context.Context, schema56PostgresExternalAdminPlaneProcessDeathAuthorizationRequest, func(context.Context, schema56PostgresExternalAdminPlaneProcessDeathAuthorizationEvidence) error) error
	credential                schema56PostgresExternalAdminPlaneCredentialFencer
	hba                       schema56PostgresExternalAdminPlaneHBAFencer
	passwordNull              func(context.Context, schema56PostgresExternalAdminPlaneSelector, schema56PostgresExternalAdminPlaneLeaseEvidence, schema56PostgresRoleACLFenceReceipt) (schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationCandidate, error)
	pinnedAdmin               func(context.Context, schema56PostgresExternalAdminPlaneSelector, schema56PostgresExternalAdminPlaneLeaseEvidence) (postgresControlSessionIdentity, error)
	terminateControls         func(context.Context, schema56PostgresExternalAdminPlaneSelector, schema56PostgresExternalAdminPlaneLeaseEvidence, []postgresControlSessionIdentity) error
	terminateCrashControls    func(context.Context, schema56PostgresExternalAdminPlaneSelector, schema56PostgresExternalAdminPlaneCrashOwnerEvidence, []postgresControlSessionIdentity) error
}

type schema56PostgresExternalAdminPlaneLeaseLifetimeObserver struct {
	lifetime *schema56PostgresExternalAdminPlaneLeaseLifetime
}

func (observer *schema56PostgresExternalAdminPlaneLeaseLifetimeObserver) fenceExactCredentialSet(
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
) (schema56PostgresExternalAdminPlaneCredentialFenceReceipt, error) {
	if observer == nil || ctx == nil || ctx.Err() != nil || !evidence.lifetime.isOpen() {
		return schema56PostgresExternalAdminPlaneCredentialFenceReceipt{}, errSchema56PostgresExternalAdminPlaneLease
	}
	observer.lifetime = evidence.lifetime
	return schema56PostgresExternalAdminPlaneValidCredentialFenceReceipt(selector, evidence), nil
}

func (observer *schema56PostgresExternalAdminPlaneLeaseLifetimeObserver) closeExactHostAdmission(
	ctx context.Context,
	_ schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
	credential schema56PostgresExternalAdminPlaneCredentialFenceReceipt,
) (schema56PostgresExternalAdminPlaneHBAFenceReceipt, error) {
	if observer == nil || ctx == nil || ctx.Err() != nil || observer.lifetime == nil ||
		observer.lifetime != evidence.lifetime || !evidence.lifetime.isOpen() {
		return schema56PostgresExternalAdminPlaneHBAFenceReceipt{}, errSchema56PostgresExternalAdminPlaneLease
	}
	return schema56PostgresExternalAdminPlaneValidHBAFenceReceipt(evidence, credential), nil
}

func (fake *schema56PostgresExternalAdminPlaneRootFake) withExclusiveChangeLease(
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	callback func(context.Context, schema56PostgresExternalAdminPlaneLeaseEvidence) error,
) error {
	if fake == nil || fake.with == nil {
		return errSchema56PostgresExternalAdminPlaneLease
	}
	return fake.with(ctx, selector, callback)
}

func (fake *schema56PostgresExternalAdminPlaneRootFake) withExclusiveCrashRecoveryOwner(
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	stoppedReceiptSHA256 [sha256.Size]byte,
	callback func(context.Context, schema56PostgresExternalAdminPlaneCrashOwnerEvidence) error,
) error {
	if fake == nil || fake.crashOwner == nil {
		return errSchema56PostgresExternalAdminPlaneCrashOwner
	}
	return fake.crashOwner(ctx, selector, stoppedReceiptSHA256, callback)
}

func (fake *schema56PostgresExternalAdminPlaneRootFake) withAuthorizedProcessDeathObservation(
	ctx context.Context,
	request schema56PostgresExternalAdminPlaneProcessDeathAuthorizationRequest,
	callback func(context.Context, schema56PostgresExternalAdminPlaneProcessDeathAuthorizationEvidence) error,
) error {
	if fake == nil || fake.processDeathAuthorization == nil {
		return errSchema56PostgresExternalAdminPlaneProcessDeathAuthorization
	}
	return fake.processDeathAuthorization(ctx, request, callback)
}

func (fake *schema56PostgresExternalAdminPlaneRootFake) fenceExactCredentialSet(
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
) (schema56PostgresExternalAdminPlaneCredentialFenceReceipt, error) {
	if fake == nil || schema56PostgresExternalAdminPlaneNilInterface(fake.credential) {
		return schema56PostgresExternalAdminPlaneCredentialFenceReceipt{},
			errSchema56PostgresExternalAdminPlaneCredentialHBA
	}
	return fake.credential.fenceExactCredentialSet(ctx, selector, evidence)
}

func (fake *schema56PostgresExternalAdminPlaneRootFake) closeExactHostAdmission(
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
	credential schema56PostgresExternalAdminPlaneCredentialFenceReceipt,
) (schema56PostgresExternalAdminPlaneHBAFenceReceipt, error) {
	if fake == nil || schema56PostgresExternalAdminPlaneNilInterface(fake.hba) {
		return schema56PostgresExternalAdminPlaneHBAFenceReceipt{},
			errSchema56PostgresExternalAdminPlaneCredentialHBA
	}
	return fake.hba.closeExactHostAdmission(ctx, selector, evidence, credential)
}

func (fake *schema56PostgresExternalAdminPlaneRootFake) attestExactRolePasswordsNull(
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
	receipt schema56PostgresRoleACLFenceReceipt,
) (schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationCandidate, error) {
	if fake == nil || ctx == nil || ctx.Err() != nil ||
		schema56PostgresExternalAdminPlaneValidateLeaseEvidence(selector, evidence) != nil {
		return schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationCandidate{},
			errSchema56PostgresExternalAdminPlaneLease
	}
	if fake.passwordNull != nil {
		return fake.passwordNull(ctx, selector, evidence, receipt)
	}
	return schema56PostgresExternalAdminPlaneValidPasswordNullAttestationForTest(selector, receipt)
}

func (fake *schema56PostgresExternalAdminPlaneRootFake) pinnedAdminSessionIdentityCandidate(
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
) (postgresControlSessionIdentity, error) {
	if fake == nil {
		return postgresControlSessionIdentity{}, errSchema56PostgresExternalAdminPlaneLease
	}
	if fake.pinnedAdmin != nil {
		return fake.pinnedAdmin(ctx, selector, evidence)
	}
	return schema56PostgresExternalAdminPlaneValidPinnedAdminSessionForTest(selector), nil
}

func (fake *schema56PostgresExternalAdminPlaneRootFake) terminateExactControlSessionsCandidate(
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
	sessions []postgresControlSessionIdentity,
) error {
	if fake == nil || ctx == nil || ctx.Err() != nil || evidence.lifetime == nil || !evidence.lifetime.isOpen() ||
		len(sessions) != 5 ||
		schema56PostgresAdminPlaneAuthorityControlSessionsSHA256(sessions) != selector.controlSessionsSHA256 {
		return errSchema56PostgresExternalAdminPlaneLease
	}
	if fake.terminateControls != nil {
		return fake.terminateControls(ctx, selector, evidence, sessions)
	}
	return nil
}

func (fake *schema56PostgresExternalAdminPlaneRootFake) terminateExactCrashControlSessionsCandidate(
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneCrashOwnerEvidence,
	sessions []postgresControlSessionIdentity,
) error {
	if fake == nil || ctx == nil || ctx.Err() != nil ||
		schema56PostgresExternalAdminPlaneValidateCrashOwnerEvidence(
			selector, evidence.stoppedReceiptSHA256, evidence,
		) != nil || len(sessions) != 5 ||
		schema56PostgresAdminPlaneAuthorityControlSessionsSHA256(sessions) != selector.controlSessionsSHA256 ||
		fake.terminateCrashControls == nil {
		return errSchema56PostgresExternalAdminPlaneCrashOwner
	}
	return fake.terminateCrashControls(ctx, selector, evidence, sessions)
}

func schema56PostgresExternalAdminPlaneValidPasswordNullAttestationForTest(
	selector schema56PostgresExternalAdminPlaneSelector,
	receipt schema56PostgresRoleACLFenceReceipt,
) (schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationCandidate, error) {
	request, err := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullRequestFromRoleACLReceiptCandidate(
		selector, "", receipt,
	)
	if err != nil {
		return schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationCandidate{}, err
	}
	roles, roleSetSHA256, err := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentCanonicalPasswordNullRolesCandidate(request)
	if err != nil {
		return schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationCandidate{}, err
	}
	attestation := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationCandidate{
		selectorSHA256:  schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullSelectorSHA256Candidate(selector),
		clusterSystemID: selector.clusterSystemID, targetDatabaseOID: selector.targetDatabaseOID,
		targetDatabaseName: selector.targetDatabaseName, adminRole: "postgres",
		roleACLFenceSHA256: request.roleACLFenceSHA256, roleSetSHA256: roleSetSHA256,
		roleCount: uint32(len(roles)),
	}
	attestation.factsSHA256 = schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationSHA256Candidate(attestation)
	return attestation, nil
}

func schema56PostgresExternalAdminPlaneTestChangeToStopped(
	t *testing.T,
	candidate *schema56PostgresAdminPlaneSerializationCandidate,
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	authority schema56PostgresExternalAdminPlaneAuthority,
	chain *schema56PostgresAdminPlaneStopChainCandidate,
) (schema56PostgresExternallyLeasedStoppedReceipt, error) {
	t.Helper()
	if chain == nil {
		return schema56PostgresExternallyLeasedStoppedReceipt{},
			errSchema56PostgresExternalAdminPlaneLease
	}
	credential := schema56PostgresExternalAdminPlaneCredentialFencer(
		&schema56PostgresExternalAdminPlaneCredentialFencerFake{},
	)
	hba := schema56PostgresExternalAdminPlaneHBAFencer(
		&schema56PostgresExternalAdminPlaneHBAFencerFake{},
	)
	if chain.provider != nil && chain.provider.credentialHBA != nil {
		credential = chain.provider.credentialHBA.credentialFencer
		hba = chain.provider.credentialHBA.hbaFencer
	}
	root := &schema56PostgresExternalAdminPlaneRootFake{
		with: func(ctx context.Context, selector schema56PostgresExternalAdminPlaneSelector, callback func(context.Context, schema56PostgresExternalAdminPlaneLeaseEvidence) error) error {
			return authority.withExclusiveChangeLease(ctx, selector, callback)
		},
		credential: credential,
		hba:        hba,
	}
	credentialHBA, err := newSchema56PostgresExternalAdminPlaneCredentialHBAExecutorCandidate(root, root)
	if err != nil {
		t.Fatal(err)
	}
	provider := &schema56PostgresExternalAdminPlaneProviderCandidate{
		selector:      selector,
		root:          root,
		credentialHBA: credentialHBA,
		serialization: candidate,
		chain:         chain,
	}
	chain.provider = provider
	return provider.changeToStopped(ctx)
}

func (fake *schema56PostgresExternalAdminPlaneAuthorityFake) withExclusiveChangeLease(
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	callback func(context.Context, schema56PostgresExternalAdminPlaneLeaseEvidence) error,
) error {
	if fake == nil || fake.with == nil {
		return errSchema56PostgresExternalAdminPlaneLease
	}
	return fake.with(ctx, selector, callback)
}

func TestSchema56PostgresExternalAdminPlaneLeaseWrapsExactStoppedChain(t *testing.T) {
	t.Parallel()

	chain, selector := schema56PostgresAdminPlaneValidStopChain(t, nil)
	evidence := schema56PostgresExternalAdminPlaneValidLeaseEvidence(t, selector)
	candidate, err := newSchema56PostgresAdminPlaneSerializationCandidate(selector.generation)
	if err != nil {
		t.Fatal(err)
	}
	var providerCalls atomic.Int32
	authority := &schema56PostgresExternalAdminPlaneAuthorityFake{with: func(
		ctx context.Context,
		got schema56PostgresExternalAdminPlaneSelector,
		callback func(context.Context, schema56PostgresExternalAdminPlaneLeaseEvidence) error,
	) error {
		providerCalls.Add(1)
		if got != selector || ctx.Err() != nil {
			return errors.New("selector drift")
		}
		return callback(ctx, evidence)
	}}
	receipt, err := schema56PostgresExternalAdminPlaneTestChangeToStopped(t, candidate,
		context.Background(),
		selector,
		authority,
		chain,
	)
	if err != nil {
		t.Fatal(err)
	}
	if providerCalls.Load() != 1 {
		t.Fatalf("provider calls = %d", providerCalls.Load())
	}
	if err := schema56PostgresExternalAdminPlaneValidateStoppedReceipt(receipt); err != nil {
		t.Fatal(err)
	}
	if receipt.localStoppedReceipt.generation != selector.generation ||
		receipt.externalEvidenceSHA256 != evidence.factsSHA256 ||
		receipt.externalLeaseID != evidence.leaseID {
		t.Fatal("externally leased receipt lost exact bindings")
	}
	schema56PostgresAdminPlaneWaitForPhase(t, candidate, schema56PostgresAdminPlaneStopped)
}

func TestSchema56PostgresExternalAdminPlaneLeaseLifetimeIsOpenOnlyInsideCallback(t *testing.T) {
	t.Parallel()

	chain, selector := schema56PostgresAdminPlaneValidStopChain(t, nil)
	evidence := schema56PostgresExternalAdminPlaneValidLeaseEvidence(t, selector)
	candidate, err := newSchema56PostgresAdminPlaneSerializationCandidate(selector.generation)
	if err != nil {
		t.Fatal(err)
	}
	observer := &schema56PostgresExternalAdminPlaneLeaseLifetimeObserver{}
	credentialHBA, err := newSchema56PostgresExternalAdminPlaneCredentialHBAExecutorCandidate(observer, observer)
	if err != nil {
		t.Fatal(err)
	}
	chain.provider.credentialHBA = credentialHBA
	authority := &schema56PostgresExternalAdminPlaneAuthorityFake{with: func(
		ctx context.Context,
		_ schema56PostgresExternalAdminPlaneSelector,
		callback func(context.Context, schema56PostgresExternalAdminPlaneLeaseEvidence) error,
	) error {
		if evidence.lifetime != nil {
			return errors.New("provider supplied a process-local lifetime")
		}
		return callback(ctx, evidence)
	}}
	if _, err := schema56PostgresExternalAdminPlaneTestChangeToStopped(
		t,
		candidate,
		context.Background(),
		selector,
		authority,
		chain,
	); err != nil {
		t.Fatal(err)
	}
	if observer.lifetime == nil || observer.lifetime.isOpen() {
		t.Fatal("external lease lifetime remained reusable after callback return")
	}
	schema56PostgresAdminPlaneWaitForPhase(t, candidate, schema56PostgresAdminPlaneStopped)
}

func TestSchema56PostgresExternalAdminPlaneStoppedContinuationRunsInsideLeaseLifetime(t *testing.T) {
	t.Parallel()

	chain, selector := schema56PostgresAdminPlaneValidStopChain(t, nil)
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
	var observed *schema56PostgresExternalAdminPlaneLeaseLifetime
	receipt, err := func() (schema56PostgresExternallyLeasedStoppedReceipt, error) {
		credential := schema56PostgresExternalAdminPlaneCredentialFencer(
			&schema56PostgresExternalAdminPlaneCredentialFencerFake{},
		)
		hba := schema56PostgresExternalAdminPlaneHBAFencer(
			&schema56PostgresExternalAdminPlaneHBAFencerFake{},
		)
		root := &schema56PostgresExternalAdminPlaneRootFake{
			with:       authority.withExclusiveChangeLease,
			credential: credential,
			hba:        hba,
		}
		credentialHBA, constructorErr := newSchema56PostgresExternalAdminPlaneCredentialHBAExecutorCandidate(root, root)
		if constructorErr != nil {
			return schema56PostgresExternallyLeasedStoppedReceipt{}, constructorErr
		}
		provider := &schema56PostgresExternalAdminPlaneProviderCandidate{
			selector:      selector,
			root:          root,
			credentialHBA: credentialHBA,
			serialization: candidate,
			chain:         chain,
		}
		chain.provider = provider
		return provider.changeToStoppedAndThen(
			context.Background(),
			func(
				ctx context.Context,
				gotSelector schema56PostgresExternalAdminPlaneSelector,
				gotEvidence schema56PostgresExternalAdminPlaneLeaseEvidence,
				gotReceipt schema56PostgresExternallyLeasedStoppedReceipt,
			) error {
				observed = gotEvidence.lifetime
				if ctx.Err() != nil || gotSelector != selector || !gotEvidence.lifetime.isOpen() ||
					schema56PostgresExternalAdminPlaneValidateStoppedReceipt(gotReceipt) != nil {
					return errors.New("continuation binding drift")
				}
				return nil
			},
		)
	}()
	if err != nil || schema56PostgresExternalAdminPlaneValidateStoppedReceipt(receipt) != nil {
		t.Fatalf("continued stopped receipt = %#v/%v", receipt, err)
	}
	if observed == nil || observed.isOpen() {
		t.Fatal("continued lease lifetime remained open after provider return")
	}
	schema56PostgresAdminPlaneWaitForPhase(t, candidate, schema56PostgresAdminPlaneStopped)
}

func TestSchema56PostgresExternalAdminPlaneProviderCardinalityFailsStopped(t *testing.T) {
	t.Parallel()

	selector := schema56PostgresExternalAdminPlaneValidSelector(t)
	evidence := schema56PostgresExternalAdminPlaneValidLeaseEvidence(t, selector)
	tests := []struct {
		name string
		with func(
			context.Context,
			schema56PostgresExternalAdminPlaneSelector,
			func(context.Context, schema56PostgresExternalAdminPlaneLeaseEvidence) error,
		) error
	}{
		{name: "zero callback nil", with: func(context.Context, schema56PostgresExternalAdminPlaneSelector, func(context.Context, schema56PostgresExternalAdminPlaneLeaseEvidence) error) error {
			return nil
		}},
		{name: "zero callback error", with: func(context.Context, schema56PostgresExternalAdminPlaneSelector, func(context.Context, schema56PostgresExternalAdminPlaneLeaseEvidence) error) error {
			return errors.New("acquire unknown")
		}},
		{name: "two callbacks ignored", with: func(ctx context.Context, _ schema56PostgresExternalAdminPlaneSelector, callback func(context.Context, schema56PostgresExternalAdminPlaneLeaseEvidence) error) error {
			_ = callback(ctx, evidence)
			_ = callback(ctx, evidence)
			return nil
		}},
		{name: "provider error after callback", with: func(ctx context.Context, _ schema56PostgresExternalAdminPlaneSelector, callback func(context.Context, schema56PostgresExternalAdminPlaneLeaseEvidence) error) error {
			_ = callback(ctx, evidence)
			return errors.New("release acknowledgement lost")
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			candidate, err := newSchema56PostgresAdminPlaneSerializationCandidate(selector.generation)
			if err != nil {
				t.Fatal(err)
			}
			chain, _ := schema56PostgresAdminPlaneValidStopChain(t, nil)
			authority := &schema56PostgresExternalAdminPlaneAuthorityFake{with: test.with}
			receipt, err := schema56PostgresExternalAdminPlaneTestChangeToStopped(t, candidate,
				context.Background(), selector, authority,
				chain,
			)
			if !errors.Is(err, errSchema56PostgresExternalAdminPlaneLease) ||
				receipt != (schema56PostgresExternallyLeasedStoppedReceipt{}) {
				t.Fatalf("receipt/error = %#v/%v", receipt, err)
			}
			schema56PostgresAdminPlaneWaitForPhase(t, candidate, schema56PostgresAdminPlaneStopped)
		})
	}
}

func TestSchema56PostgresExternalAdminPlaneConcurrentCallbacksAreUnknown(t *testing.T) {
	t.Parallel()

	const callbacks = 100
	chain, selector := schema56PostgresAdminPlaneValidStopChain(t, nil)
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
		var wait sync.WaitGroup
		wait.Add(callbacks)
		for range callbacks {
			go func() {
				defer wait.Done()
				_ = callback(ctx, evidence)
			}()
		}
		wait.Wait()
		return nil
	}}
	if _, err := schema56PostgresExternalAdminPlaneTestChangeToStopped(t, candidate,
		context.Background(), selector, authority,
		chain,
	); !errors.Is(err, errSchema56PostgresExternalAdminPlaneLease) {
		t.Fatalf("concurrent callback error = %v", err)
	}
	schema56PostgresAdminPlaneWaitForPhase(t, candidate, schema56PostgresAdminPlaneStopped)
}

func TestSchema56PostgresExternalAdminPlaneLateCallbackCannotChange(t *testing.T) {
	t.Parallel()

	chain, selector := schema56PostgresAdminPlaneValidStopChain(t, nil)
	evidence := schema56PostgresExternalAdminPlaneValidLeaseEvidence(t, selector)
	candidate, err := newSchema56PostgresAdminPlaneSerializationCandidate(selector.generation)
	if err != nil {
		t.Fatal(err)
	}
	callbackSlot := make(chan func(context.Context, schema56PostgresExternalAdminPlaneLeaseEvidence) error, 1)
	authority := &schema56PostgresExternalAdminPlaneAuthorityFake{with: func(
		_ context.Context,
		_ schema56PostgresExternalAdminPlaneSelector,
		callback func(context.Context, schema56PostgresExternalAdminPlaneLeaseEvidence) error,
	) error {
		callbackSlot <- callback
		return nil
	}}
	if _, err := schema56PostgresExternalAdminPlaneTestChangeToStopped(t, candidate,
		context.Background(), selector, authority,
		chain,
	); !errors.Is(err, errSchema56PostgresExternalAdminPlaneLease) {
		t.Fatalf("late provider error = %v", err)
	}
	callback := <-callbackSlot
	if err := callback(context.Background(), evidence); !errors.Is(
		err,
		errSchema56PostgresExternalAdminPlaneLease,
	) {
		t.Fatalf("late callback error = %v", err)
	}
	schema56PostgresAdminPlaneWaitForPhase(t, candidate, schema56PostgresAdminPlaneStopped)
}

func TestSchema56PostgresExternalAdminPlaneEvidenceMismatchFailsBeforeChange(t *testing.T) {
	t.Parallel()

	selector := schema56PostgresExternalAdminPlaneValidSelector(t)
	valid := schema56PostgresExternalAdminPlaneValidLeaseEvidence(t, selector)
	mutations := []struct {
		name   string
		mutate func(*schema56PostgresExternalAdminPlaneLeaseEvidence)
	}{
		{name: "deployment", mutate: func(value *schema56PostgresExternalAdminPlaneLeaseEvidence) { value.deploymentRootSHA256[0] ^= 0xff }},
		{name: "cluster", mutate: func(value *schema56PostgresExternalAdminPlaneLeaseEvidence) { value.clusterSystemID = "1" }},
		{name: "target oid", mutate: func(value *schema56PostgresExternalAdminPlaneLeaseEvidence) { value.targetDatabaseOID++ }},
		{name: "target name", mutate: func(value *schema56PostgresExternalAdminPlaneLeaseEvidence) { value.targetDatabaseName += "_other" }},
		{name: "generation", mutate: func(value *schema56PostgresExternalAdminPlaneLeaseEvidence) { value.generation++ }},
		{name: "zero lease", mutate: func(value *schema56PostgresExternalAdminPlaneLeaseEvidence) { value.leaseID = [sha256.Size]byte{} }},
		{name: "controller", mutate: func(value *schema56PostgresExternalAdminPlaneLeaseEvidence) { value.controllerSHA256[0] ^= 0xff }},
		{name: "issuer", mutate: func(value *schema56PostgresExternalAdminPlaneLeaseEvidence) { value.issuerSHA256[0] ^= 0xff }},
		{name: "credential set", mutate: func(value *schema56PostgresExternalAdminPlaneLeaseEvidence) { value.credentialSetSHA256[0] ^= 0xff }},
		{name: "writer set", mutate: func(value *schema56PostgresExternalAdminPlaneLeaseEvidence) { value.aclWriterSetSHA256[0] ^= 0xff }},
		{name: "roster", mutate: func(value *schema56PostgresExternalAdminPlaneLeaseEvidence) { value.exactRosterSHA256[0] ^= 0xff }},
		{name: "hba policy", mutate: func(value *schema56PostgresExternalAdminPlaneLeaseEvidence) { value.hbaPolicySHA256[0] ^= 0xff }},
		{name: "hba version", mutate: func(value *schema56PostgresExternalAdminPlaneLeaseEvidence) { value.hbaPolicyVersion++ }},
		{name: "hba reload", mutate: func(value *schema56PostgresExternalAdminPlaneLeaseEvidence) { value.hbaReloadSHA256[0] ^= 0xff }},
		{name: "control sessions", mutate: func(value *schema56PostgresExternalAdminPlaneLeaseEvidence) { value.controlSessionsSHA256[0] ^= 0xff }},
		{name: "renewal", mutate: func(value *schema56PostgresExternalAdminPlaneLeaseEvidence) { value.renewalSequence = 0 }},
		{name: "admission open", mutate: func(value *schema56PostgresExternalAdminPlaneLeaseEvidence) { value.admissionClosed = false }},
		{name: "phase", mutate: func(value *schema56PostgresExternalAdminPlaneLeaseEvidence) {
			value.phase = schema56PostgresAdminPlaneActive
		}},
		{name: "seal", mutate: func(value *schema56PostgresExternalAdminPlaneLeaseEvidence) { value.factsSHA256[0] ^= 0xff }},
	}
	for _, mutation := range mutations {
		t.Run(mutation.name, func(t *testing.T) {
			candidate, err := newSchema56PostgresAdminPlaneSerializationCandidate(selector.generation)
			if err != nil {
				t.Fatal(err)
			}
			tampered := valid
			mutation.mutate(&tampered)
			if mutation.name != "seal" {
				tampered.factsSHA256 = schema56PostgresExternalAdminPlaneLeaseEvidenceSHA256(tampered)
			}
			chain, _ := schema56PostgresAdminPlaneValidStopChain(t, nil)
			authority := &schema56PostgresExternalAdminPlaneAuthorityFake{with: func(
				ctx context.Context,
				_ schema56PostgresExternalAdminPlaneSelector,
				callback func(context.Context, schema56PostgresExternalAdminPlaneLeaseEvidence) error,
			) error {
				return callback(ctx, tampered)
			}}
			if _, err := schema56PostgresExternalAdminPlaneTestChangeToStopped(t, candidate,
				context.Background(), selector, authority,
				chain,
			); !errors.Is(err, errSchema56PostgresExternalAdminPlaneLease) {
				t.Fatalf("mismatch error = %v", err)
			}
			schema56PostgresAdminPlaneWaitForPhase(t, candidate, schema56PostgresAdminPlaneStopped)
		})
	}
}

func TestSchema56PostgresExternalAdminPlanePanicFailsStopped(t *testing.T) {
	t.Parallel()

	chain, selector := schema56PostgresAdminPlaneValidStopChain(t, nil)
	candidate, err := newSchema56PostgresAdminPlaneSerializationCandidate(selector.generation)
	if err != nil {
		t.Fatal(err)
	}
	authority := &schema56PostgresExternalAdminPlaneAuthorityFake{with: func(
		context.Context,
		schema56PostgresExternalAdminPlaneSelector,
		func(context.Context, schema56PostgresExternalAdminPlaneLeaseEvidence) error,
	) error {
		panic("external-admin-plane-panic")
	}}
	func() {
		defer func() {
			if recovered := recover(); recovered != "external-admin-plane-panic" {
				t.Fatalf("recovered = %#v", recovered)
			}
		}()
		_, _ = schema56PostgresExternalAdminPlaneTestChangeToStopped(t, candidate,
			context.Background(), selector, authority,
			chain,
		)
	}()
	schema56PostgresAdminPlaneWaitForPhase(t, candidate, schema56PostgresAdminPlaneStopped)
}

func TestSchema56PostgresExternalAdminPlaneReceiptRejectsTamper(t *testing.T) {
	t.Parallel()

	selector := schema56PostgresExternalAdminPlaneValidSelector(t)
	evidence := schema56PostgresExternalAdminPlaneValidLeaseEvidence(t, selector)
	local := schema56PostgresAdminPlaneNewStoppedReceipt(
		selector.generation,
		schema56PostgresAdminPlaneValidStoppedEvidence(t),
	)
	receipt := schema56PostgresExternalAdminPlaneNewStoppedReceipt(
		local,
		selector,
		evidence,
		schema56PostgresExternalAdminPlaneValidCredentialHBAReceipt(t, selector, evidence),
	)
	if err := schema56PostgresExternalAdminPlaneValidateStoppedReceipt(receipt); err != nil {
		t.Fatal(err)
	}
	mutations := []func(*schema56PostgresExternallyLeasedStoppedReceipt){
		func(value *schema56PostgresExternallyLeasedStoppedReceipt) {
			value.localStoppedReceipt.factsSHA256[0] ^= 0xff
		},
		func(value *schema56PostgresExternallyLeasedStoppedReceipt) { value.deploymentRootSHA256[0] ^= 0xff },
		func(value *schema56PostgresExternallyLeasedStoppedReceipt) { value.clusterSystemID = "" },
		func(value *schema56PostgresExternallyLeasedStoppedReceipt) { value.externalLeaseID[0] ^= 0xff },
		func(value *schema56PostgresExternallyLeasedStoppedReceipt) { value.externalEvidenceSHA256[0] ^= 0xff },
		func(value *schema56PostgresExternallyLeasedStoppedReceipt) { value.credentialHBAFenceSHA256[0] ^= 0xff },
		func(value *schema56PostgresExternallyLeasedStoppedReceipt) { value.factsSHA256[0] ^= 0xff },
	}
	for index, mutate := range mutations {
		tampered := receipt
		mutate(&tampered)
		if err := schema56PostgresExternalAdminPlaneValidateStoppedReceipt(tampered); !errors.Is(
			err,
			errSchema56PostgresExternalAdminPlaneLease,
		) {
			t.Fatalf("mutation %d error = %v", index, err)
		}
	}
}

func TestSchema56PostgresExternalAdminPlaneRemainsPrivateAndUnregistered(t *testing.T) {
	t.Parallel()

	if ReleaseSchemaMax != 54 || IsCompiledCandidateTarget(56) {
		t.Fatalf("release max/compiled target = %d/%v", ReleaseSchemaMax, IsCompiledCandidateTarget(56))
	}
	for _, value := range []any{
		schema56PostgresExternalAdminPlaneSelector{},
		schema56PostgresExternalAdminPlaneLeaseEvidence{},
		schema56PostgresExternallyLeasedStoppedReceipt{},
		schema56PostgresExternalAdminPlaneCredentialFenceReceipt{},
		schema56PostgresExternalAdminPlaneHBAFenceReceipt{},
		schema56PostgresExternalAdminPlaneCredentialHBAReceipt{},
	} {
		typeOf := reflect.TypeOf(value)
		for index := range typeOf.NumField() {
			if typeOf.Field(index).IsExported() {
				t.Fatalf("%s field %q is exported", typeOf, typeOf.Field(index).Name)
			}
		}
	}
	var typedNil *schema56PostgresExternalAdminPlaneAuthorityFake
	candidate, err := newSchema56PostgresAdminPlaneSerializationCandidate(1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := schema56PostgresExternalAdminPlaneTestChangeToStopped(t, candidate,
		context.Background(),
		schema56PostgresExternalAdminPlaneValidSelector(t),
		typedNil,
		func() *schema56PostgresAdminPlaneStopChainCandidate {
			chain, _ := schema56PostgresAdminPlaneValidStopChain(t, nil)
			return chain
		}(),
	); !errors.Is(err, errSchema56PostgresExternalAdminPlaneLease) {
		t.Fatalf("typed nil error = %v", err)
	}
}

func TestSchema56PostgresExternalAdminPlaneRejectsInvalidLocalInputs(t *testing.T) {
	t.Parallel()

	valid := schema56PostgresExternalAdminPlaneValidSelector(t)
	invalidSelectors := []schema56PostgresExternalAdminPlaneSelector{
		{},
		func() schema56PostgresExternalAdminPlaneSelector {
			value := valid
			value.clusterSystemID = "not-a-system-identifier"
			return value
		}(),
		func() schema56PostgresExternalAdminPlaneSelector {
			value := valid
			value.targetDatabaseOID = 0
			return value
		}(),
	}
	for index, selector := range invalidSelectors {
		if err := schema56PostgresExternalAdminPlaneValidateSelector(selector); !errors.Is(
			err,
			errSchema56PostgresExternalAdminPlaneLease,
		) {
			t.Fatalf("invalid selector %d error = %v", index, err)
		}
		if _, err := schema56PostgresExternalAdminPlaneNewLeaseEvidence(
			selector,
			sha256.Sum256([]byte("lease")),
		); !errors.Is(err, errSchema56PostgresExternalAdminPlaneLease) {
			t.Fatalf("invalid selector %d constructor error = %v", index, err)
		}
	}
	if _, err := schema56PostgresExternalAdminPlaneNewLeaseEvidence(
		valid,
		[sha256.Size]byte{},
	); !errors.Is(err, errSchema56PostgresExternalAdminPlaneLease) {
		t.Fatalf("zero lease constructor error = %v", err)
	}

	var nilGate *schema56PostgresExternalAdminPlaneCallbackGate
	if err := nilGate.invoke(
		context.Background(),
		valid,
		schema56PostgresExternalAdminPlaneLeaseEvidence{},
		nil,
		nil,
		nil,
	); !errors.Is(err, errSchema56PostgresExternalAdminPlaneLease) {
		t.Fatalf("nil gate invoke error = %v", err)
	}
	if _, err := nilGate.closeAndWait(context.Background()); !errors.Is(
		err,
		errSchema56PostgresExternalAdminPlaneLease,
	) {
		t.Fatalf("nil gate close error = %v", err)
	}
	if schema56PostgresAdminPlaneNonNilContext(nil) == nil {
		t.Fatal("nil context was not replaced")
	}
	if !schema56PostgresExternalAdminPlaneNilInterface((chan struct{})(nil)) ||
		schema56PostgresExternalAdminPlaneNilInterface(7) {
		t.Fatal("typed nil classification drift")
	}
}

func TestSchema56PostgresExternalAdminPlaneChangePanicFailsStopped(t *testing.T) {
	t.Parallel()

	chain, selector := schema56PostgresAdminPlaneValidStopChain(t, nil)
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
	stageSource := chain.stageSource.(*schema56PostgresAdminPlaneStopChainStageSourceFake)
	connection := stageSource.connectionDependencies.executor.(*schema56DatabaseConnectionFenceExecutorFake)
	connection.execute = func(context.Context, string) error {
		panic("change-panic")
	}
	func() {
		defer func() {
			if recovered := recover(); recovered != "change-panic" {
				t.Fatalf("panic = %v", recovered)
			}
		}()
		_, _ = schema56PostgresExternalAdminPlaneTestChangeToStopped(t, candidate,
			context.Background(),
			selector,
			authority,
			chain,
		)
	}()
	schema56PostgresAdminPlaneWaitForPhase(t, candidate, schema56PostgresAdminPlaneStopped)

	var nilCandidate *schema56PostgresAdminPlaneSerializationCandidate
	nilCandidate.failStop(nil, selector.generation)
	candidate.failStop(nil, selector.generation+1)
}

func schema56PostgresExternalAdminPlaneValidSelector(t *testing.T) schema56PostgresExternalAdminPlaneSelector {
	t.Helper()
	cluster := schema56PostgresClusterAdmissionFenceUnitValidReceipt(t)
	target := cluster.targetConnectionFenceReceipt
	return schema56PostgresExternalAdminPlaneSelector{
		deploymentRootSHA256:  sha256.Sum256([]byte("deployment-root")),
		clusterSystemID:       cluster.clusterSystemIdentifier,
		targetDatabaseOID:     target.targetDatabaseOID,
		targetDatabaseName:    target.targetDatabaseName,
		generation:            41,
		controllerSHA256:      sha256.Sum256([]byte("external-controller")),
		issuerSHA256:          sha256.Sum256([]byte("external-issuer")),
		credentialSetSHA256:   sha256.Sum256([]byte("admin-credential-set")),
		aclWriterSetSHA256:    sha256.Sum256([]byte("classified-acl-writers")),
		exactRosterSHA256:     schema56PostgresClusterAdmissionFenceRowsHash(cluster.finalRoster),
		hbaPolicySHA256:       sha256.Sum256([]byte("host-hba-policy")),
		hbaPolicyVersion:      7,
		hbaReloadSHA256:       sha256.Sum256([]byte("host-hba-reload-proof")),
		controlSessionsSHA256: sha256.Sum256([]byte("five-control-sessions")),
	}
}

func schema56PostgresExternalAdminPlaneValidLeaseEvidence(
	t *testing.T,
	selector schema56PostgresExternalAdminPlaneSelector,
) schema56PostgresExternalAdminPlaneLeaseEvidence {
	t.Helper()
	evidence, err := schema56PostgresExternalAdminPlaneNewLeaseEvidence(
		selector,
		sha256.Sum256([]byte("external-exclusive-lease")),
	)
	if err != nil {
		t.Fatal(err)
	}
	return evidence
}
