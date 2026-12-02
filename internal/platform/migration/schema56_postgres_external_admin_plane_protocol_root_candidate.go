package migration

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"reflect"
	"sync"
	"time"
)

var errSchema56PostgresExternalAdminPlaneProtocolRootCandidate = errors.New(
	"schema56 PostgreSQL external admin-plane protocol root candidate refused",
)

const schema56PostgresExternalAdminPlaneProtocolReleaseTimeout = 5 * time.Second

// The transport is the only component allowed to contact the independently
// operated host controller. It must not be implemented by the target database,
// the migration process, or an in-process lock. The protocol root below owns
// ordering and evidence validation; the transport owns the real lease and host
// mutation authority.
type schema56PostgresExternalAdminPlaneProtocolTransportCandidate interface {
	externalAuthorityIdentitySHA256() [sha256.Size]byte
	acquireChangeLease(
		context.Context,
		schema56PostgresExternalAdminPlaneSelector,
	) (context.Context, schema56PostgresExternalAdminPlaneProtocolChangeSessionCandidate, error)
	acquireCrashRecoveryOwner(
		context.Context,
		schema56PostgresExternalAdminPlaneSelector,
		[sha256.Size]byte,
	) (context.Context, schema56PostgresExternalAdminPlaneProtocolCrashSessionCandidate, error)
}

type schema56PostgresExternalAdminPlaneProtocolChangeSessionCandidate interface {
	leaseEvidence() (schema56PostgresExternalAdminPlaneLeaseEvidence, error)
	fenceCredentials(
		context.Context,
		schema56PostgresExternalAdminPlaneSelector,
		schema56PostgresExternalAdminPlaneLeaseEvidence,
	) (schema56PostgresExternalAdminPlaneCredentialFenceReceipt, error)
	closeHostAdmission(
		context.Context,
		schema56PostgresExternalAdminPlaneSelector,
		schema56PostgresExternalAdminPlaneLeaseEvidence,
		schema56PostgresExternalAdminPlaneCredentialFenceReceipt,
	) (schema56PostgresExternalAdminPlaneHBAFenceReceipt, error)
	attestRolePasswordsNullCandidate(
		context.Context,
		schema56PostgresExternalAdminPlaneSelector,
		schema56PostgresExternalAdminPlaneLeaseEvidence,
		schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullRequestCandidate,
	) (schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationCandidate, error)
	releaseMaintainingClosedAdmission(context.Context) error
	failStop(context.Context) error
}

type schema56PostgresExternalAdminPlaneProtocolCrashSessionCandidate interface {
	crashOwnerEvidence() (schema56PostgresExternalAdminPlaneCrashOwnerEvidence, error)
	releaseMaintainingClosedAdmission(context.Context) error
}

type schema56PostgresExternalAdminPlaneProtocolCrashControlSessionTerminatorCandidate interface {
	terminateExactCrashControlSessionsCandidate(
		context.Context,
		schema56PostgresExternalAdminPlaneSelector,
		schema56PostgresExternalAdminPlaneCrashOwnerEvidence,
		[]postgresControlSessionIdentity,
	) error
}

type schema56PostgresExternalAdminPlaneProtocolOperation uint8

const (
	schema56PostgresExternalAdminPlaneProtocolIdle schema56PostgresExternalAdminPlaneProtocolOperation = iota
	schema56PostgresExternalAdminPlaneProtocolChanging
	schema56PostgresExternalAdminPlaneProtocolCrashRecovery
)

type schema56PostgresExternalAdminPlaneProtocolChangePhase uint8

const (
	schema56PostgresExternalAdminPlaneProtocolChangeAcquired schema56PostgresExternalAdminPlaneProtocolChangePhase = iota + 1
	schema56PostgresExternalAdminPlaneProtocolCredentialInFlight
	schema56PostgresExternalAdminPlaneProtocolCredentialFenced
	schema56PostgresExternalAdminPlaneProtocolHBAInFlight
	schema56PostgresExternalAdminPlaneProtocolHBAFenced
	schema56PostgresExternalAdminPlaneProtocolPasswordNullInFlight
	schema56PostgresExternalAdminPlaneProtocolPasswordNullAttested
	schema56PostgresExternalAdminPlaneProtocolChangeFailed
)

type schema56PostgresExternalAdminPlaneProtocolActiveChangeCandidate struct {
	selector   schema56PostgresExternalAdminPlaneSelector
	evidence   schema56PostgresExternalAdminPlaneLeaseEvidence
	session    schema56PostgresExternalAdminPlaneProtocolChangeSessionCandidate
	phase      schema56PostgresExternalAdminPlaneProtocolChangePhase
	credential schema56PostgresExternalAdminPlaneCredentialFenceReceipt
}

type schema56PostgresExternalAdminPlaneProtocolActiveCrashCandidate struct {
	selector     schema56PostgresExternalAdminPlaneSelector
	evidence     schema56PostgresExternalAdminPlaneCrashOwnerEvidence
	session      schema56PostgresExternalAdminPlaneProtocolCrashSessionCandidate
	controlsBusy bool
	controlsDone bool
}

// schema56PostgresExternalAdminPlaneProtocolRootCandidate turns one immutable
// external-controller transport into the exact single root required by the
// provider. It is deliberately package-private and has no transport, command,
// descriptor, environment, migration, re-admission, or activation registry.
type schema56PostgresExternalAdminPlaneProtocolRootCandidate struct {
	transport schema56PostgresExternalAdminPlaneProtocolTransportCandidate
	identity  [sha256.Size]byte

	mu        sync.Mutex
	operation schema56PostgresExternalAdminPlaneProtocolOperation
	change    *schema56PostgresExternalAdminPlaneProtocolActiveChangeCandidate
	crash     *schema56PostgresExternalAdminPlaneProtocolActiveCrashCandidate
	poisoned  bool
}

var _ schema56PostgresExternalAdminPlaneRuntimeAuthorityRootCandidate = (*schema56PostgresExternalAdminPlaneProtocolRootCandidate)(nil)

func newSchema56PostgresExternalAdminPlaneProtocolRootCandidate(
	transport schema56PostgresExternalAdminPlaneProtocolTransportCandidate,
) (*schema56PostgresExternalAdminPlaneProtocolRootCandidate, error) {
	if schema56PostgresExternalAdminPlaneNilInterface(transport) ||
		reflect.ValueOf(transport).Kind() != reflect.Pointer {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolRootCandidate
	}
	identity, identityErr := schema56PostgresExternalAdminPlaneProtocolReadTransportIdentity(transport)
	if identityErr != nil || identity == ([sha256.Size]byte{}) {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolRootCandidate
	}
	return &schema56PostgresExternalAdminPlaneProtocolRootCandidate{
		transport: transport,
		identity:  identity,
	}, nil
}

func (root *schema56PostgresExternalAdminPlaneProtocolRootCandidate) externalAuthorityIdentitySHA256() [sha256.Size]byte {
	if root == nil {
		return [sha256.Size]byte{}
	}
	return root.identity
}

func (root *schema56PostgresExternalAdminPlaneProtocolRootCandidate) withExclusiveChangeLease(
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	callback func(context.Context, schema56PostgresExternalAdminPlaneLeaseEvidence) error,
) error {
	if ctx == nil || ctx.Err() != nil || callback == nil ||
		schema56PostgresExternalAdminPlaneValidateSelector(selector) != nil ||
		root.beginProtocolOperation(schema56PostgresExternalAdminPlaneProtocolChanging) != nil {
		return errSchema56PostgresExternalAdminPlaneProtocolRootCandidate
	}
	leaseContext, session, acquireErr := root.acquireChangeLease(ctx, selector)
	if acquireErr != nil || leaseContext == nil || leaseContext.Err() != nil ||
		schema56PostgresExternalAdminPlaneNilInterface(session) ||
		reflect.ValueOf(session).Kind() != reflect.Pointer {
		if !schema56PostgresExternalAdminPlaneNilInterface(session) {
			_ = root.releaseChangeSession(ctx, session, true)
		}
		root.finishProtocolOperation(true)
		return errSchema56PostgresExternalAdminPlaneProtocolRootCandidate
	}
	evidence, evidenceErr := root.readLeaseEvidence(session)
	if evidenceErr != nil ||
		schema56PostgresExternalAdminPlaneValidateLeaseEvidence(selector, evidence) != nil {
		_ = root.releaseChangeSession(ctx, session, true)
		root.finishProtocolOperation(true)
		return errSchema56PostgresExternalAdminPlaneProtocolRootCandidate
	}
	root.mu.Lock()
	root.change = &schema56PostgresExternalAdminPlaneProtocolActiveChangeCandidate{
		selector: selector,
		evidence: evidence,
		session:  session,
		phase:    schema56PostgresExternalAdminPlaneProtocolChangeAcquired,
	}
	root.mu.Unlock()

	callbackErr, panicValue := schema56PostgresExternalAdminPlaneProtocolInvokeLeaseCallback(
		callback,
		leaseContext,
		evidence,
	)
	root.mu.Lock()
	phase := schema56PostgresExternalAdminPlaneProtocolChangeFailed
	if root.change != nil {
		phase = root.change.phase
	}
	protocolViolation := phase != schema56PostgresExternalAdminPlaneProtocolPasswordNullAttested
	root.mu.Unlock()
	releaseErr := root.releaseChangeSession(ctx, session, callbackErr != nil || protocolViolation)
	root.finishProtocolOperation(protocolViolation || releaseErr != nil)
	if panicValue != nil {
		panic(panicValue)
	}
	if callbackErr != nil || protocolViolation || releaseErr != nil {
		return errSchema56PostgresExternalAdminPlaneProtocolRootCandidate
	}
	return nil
}

func (root *schema56PostgresExternalAdminPlaneProtocolRootCandidate) fenceExactCredentialSet(
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
) (schema56PostgresExternalAdminPlaneCredentialFenceReceipt, error) {
	if ctx == nil || ctx.Err() != nil {
		return schema56PostgresExternalAdminPlaneCredentialFenceReceipt{},
			errSchema56PostgresExternalAdminPlaneProtocolRootCandidate
	}
	root.mu.Lock()
	if root.operation != schema56PostgresExternalAdminPlaneProtocolChanging ||
		root.change == nil || root.change.phase != schema56PostgresExternalAdminPlaneProtocolChangeAcquired ||
		selector != root.change.selector || evidence.factsSHA256 != root.change.evidence.factsSHA256 ||
		schema56PostgresExternalAdminPlaneValidateLeaseEvidence(selector, evidence) != nil {
		root.poisonActiveProtocolOperationLocked()
		root.mu.Unlock()
		return schema56PostgresExternalAdminPlaneCredentialFenceReceipt{},
			errSchema56PostgresExternalAdminPlaneProtocolRootCandidate
	}
	active := root.change
	active.phase = schema56PostgresExternalAdminPlaneProtocolCredentialInFlight
	root.mu.Unlock()
	receipt, err := root.callCredentialFence(ctx, active.session, selector, evidence)
	if err != nil || schema56PostgresExternalAdminPlaneValidateCredentialFenceReceipt(
		selector,
		evidence,
		receipt,
	) != nil {
		root.failProtocolChange(active)
		return schema56PostgresExternalAdminPlaneCredentialFenceReceipt{},
			errSchema56PostgresExternalAdminPlaneProtocolRootCandidate
	}
	root.mu.Lock()
	if root.change != active || active.phase != schema56PostgresExternalAdminPlaneProtocolCredentialInFlight {
		root.poisonActiveProtocolOperationLocked()
		root.mu.Unlock()
		return schema56PostgresExternalAdminPlaneCredentialFenceReceipt{},
			errSchema56PostgresExternalAdminPlaneProtocolRootCandidate
	}
	active.credential = receipt
	active.phase = schema56PostgresExternalAdminPlaneProtocolCredentialFenced
	root.mu.Unlock()
	return receipt, nil
}

func (root *schema56PostgresExternalAdminPlaneProtocolRootCandidate) closeExactHostAdmission(
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
	credential schema56PostgresExternalAdminPlaneCredentialFenceReceipt,
) (schema56PostgresExternalAdminPlaneHBAFenceReceipt, error) {
	if ctx == nil || ctx.Err() != nil {
		return schema56PostgresExternalAdminPlaneHBAFenceReceipt{},
			errSchema56PostgresExternalAdminPlaneProtocolRootCandidate
	}
	root.mu.Lock()
	if root.operation != schema56PostgresExternalAdminPlaneProtocolChanging ||
		root.change == nil || root.change.phase != schema56PostgresExternalAdminPlaneProtocolCredentialFenced ||
		selector != root.change.selector || evidence.factsSHA256 != root.change.evidence.factsSHA256 ||
		credential != root.change.credential ||
		schema56PostgresExternalAdminPlaneValidateCredentialFenceReceipt(selector, evidence, credential) != nil {
		root.poisonActiveProtocolOperationLocked()
		root.mu.Unlock()
		return schema56PostgresExternalAdminPlaneHBAFenceReceipt{},
			errSchema56PostgresExternalAdminPlaneProtocolRootCandidate
	}
	active := root.change
	active.phase = schema56PostgresExternalAdminPlaneProtocolHBAInFlight
	root.mu.Unlock()
	receipt, err := root.callHBAFence(ctx, active.session, selector, evidence, credential)
	if err != nil || schema56PostgresExternalAdminPlaneValidateHBAFenceReceipt(
		evidence,
		credential,
		receipt,
	) != nil {
		root.failProtocolChange(active)
		return schema56PostgresExternalAdminPlaneHBAFenceReceipt{},
			errSchema56PostgresExternalAdminPlaneProtocolRootCandidate
	}
	root.mu.Lock()
	if root.change != active || active.phase != schema56PostgresExternalAdminPlaneProtocolHBAInFlight {
		root.poisonActiveProtocolOperationLocked()
		root.mu.Unlock()
		return schema56PostgresExternalAdminPlaneHBAFenceReceipt{},
			errSchema56PostgresExternalAdminPlaneProtocolRootCandidate
	}
	active.phase = schema56PostgresExternalAdminPlaneProtocolHBAFenced
	root.mu.Unlock()
	return receipt, nil
}

func (root *schema56PostgresExternalAdminPlaneProtocolRootCandidate) attestExactRolePasswordsNull(
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
	roleACL schema56PostgresRoleACLFenceReceipt,
) (schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationCandidate, error) {
	request, err := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullRequestFromRoleACLReceiptCandidate(
		selector, "", roleACL,
	)
	if err != nil {
		return schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationCandidate{},
			errSchema56PostgresExternalAdminPlaneProtocolRootCandidate
	}
	return root.attestRolePasswordsNullCandidate(ctx, evidence, request)
}

func (root *schema56PostgresExternalAdminPlaneProtocolRootCandidate) pinnedAdminSessionIdentityCandidate(
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
) (postgresControlSessionIdentity, error) {
	if ctx == nil || ctx.Err() != nil {
		return postgresControlSessionIdentity{}, errSchema56PostgresExternalAdminPlaneProtocolRootCandidate
	}
	root.mu.Lock()
	if root.operation != schema56PostgresExternalAdminPlaneProtocolChanging ||
		root.change == nil || root.change.phase != schema56PostgresExternalAdminPlaneProtocolHBAFenced ||
		selector != root.change.selector || evidence.factsSHA256 != root.change.evidence.factsSHA256 ||
		schema56PostgresExternalAdminPlaneValidateLeaseEvidence(selector, evidence) != nil {
		root.poisonActiveProtocolOperationLocked()
		root.mu.Unlock()
		return postgresControlSessionIdentity{}, errSchema56PostgresExternalAdminPlaneProtocolRootCandidate
	}
	active := root.change
	root.mu.Unlock()
	attestor, ok := active.session.(schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPinnedAdminAttestorCandidate)
	if !ok || schema56PostgresExternalAdminPlaneNilInterface(attestor) {
		root.failProtocolChange(active)
		return postgresControlSessionIdentity{}, errSchema56PostgresExternalAdminPlaneProtocolRootCandidate
	}
	identity, err := attestor.pinnedAdminSessionIdentityCandidate(ctx, selector, evidence)
	digest := schema56PostgresExternalAdminPlaneHostAdminSessionSHA256Candidate(identity)
	if err != nil || identity == (postgresControlSessionIdentity{}) ||
		identity != active.credential.adminControlSession || digest != active.credential.adminSessionSHA256 ||
		schema56PostgresExternalAdminPlaneValidateOptionalHostAdminSessionCandidate(
			identity, digest, selector.clusterSystemID, selector.targetDatabaseOID, selector.targetDatabaseName,
		) != nil {
		root.failProtocolChange(active)
		return postgresControlSessionIdentity{}, errSchema56PostgresExternalAdminPlaneProtocolRootCandidate
	}
	root.mu.Lock()
	valid := root.change == active && active.phase == schema56PostgresExternalAdminPlaneProtocolHBAFenced && !root.poisoned
	if !valid {
		root.poisonActiveProtocolOperationLocked()
	}
	root.mu.Unlock()
	if !valid {
		return postgresControlSessionIdentity{}, errSchema56PostgresExternalAdminPlaneProtocolRootCandidate
	}
	return identity, nil
}

func (root *schema56PostgresExternalAdminPlaneProtocolRootCandidate) terminateExactControlSessionsCandidate(
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
	sessions []postgresControlSessionIdentity,
) error {
	if ctx == nil || ctx.Err() != nil {
		return errSchema56PostgresExternalAdminPlaneProtocolRootCandidate
	}
	root.mu.Lock()
	if root.operation != schema56PostgresExternalAdminPlaneProtocolChanging || root.change == nil ||
		(root.change.phase != schema56PostgresExternalAdminPlaneProtocolHBAFenced &&
			root.change.phase != schema56PostgresExternalAdminPlaneProtocolPasswordNullAttested) ||
		selector != root.change.selector || evidence.factsSHA256 != root.change.evidence.factsSHA256 ||
		validateSchema56PostgresExternalAdminPlaneControlSessionTerminationRosterCandidate(
			selector, root.change.credential.adminControlSession, sessions,
		) != nil {
		root.poisonActiveProtocolOperationLocked()
		root.mu.Unlock()
		return errSchema56PostgresExternalAdminPlaneProtocolRootCandidate
	}
	active := root.change
	root.mu.Unlock()
	terminator, ok := active.session.(schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionTerminatorCandidate)
	if !ok || schema56PostgresExternalAdminPlaneNilInterface(terminator) ||
		terminator.terminateExactControlSessionsCandidate(ctx, selector, evidence, sessions) != nil {
		root.failProtocolChange(active)
		return errSchema56PostgresExternalAdminPlaneProtocolRootCandidate
	}
	root.mu.Lock()
	valid := root.change == active &&
		(active.phase == schema56PostgresExternalAdminPlaneProtocolHBAFenced ||
			active.phase == schema56PostgresExternalAdminPlaneProtocolPasswordNullAttested) && !root.poisoned
	if !valid {
		root.poisonActiveProtocolOperationLocked()
	}
	root.mu.Unlock()
	if !valid {
		return errSchema56PostgresExternalAdminPlaneProtocolRootCandidate
	}
	return nil
}

func (root *schema56PostgresExternalAdminPlaneProtocolRootCandidate) attestRolePasswordsNullCandidate(
	ctx context.Context,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
	request schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullRequestCandidate,
) (schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationCandidate, error) {
	if ctx == nil || ctx.Err() != nil {
		return schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationCandidate{},
			errSchema56PostgresExternalAdminPlaneProtocolRootCandidate
	}
	root.mu.Lock()
	if root.operation != schema56PostgresExternalAdminPlaneProtocolChanging ||
		root.change == nil || root.change.phase != schema56PostgresExternalAdminPlaneProtocolHBAFenced ||
		request.selector != root.change.selector || evidence.factsSHA256 != root.change.evidence.factsSHA256 ||
		schema56PostgresExternalAdminPlaneValidateLeaseEvidence(request.selector, evidence) != nil {
		root.poisonActiveProtocolOperationLocked()
		root.mu.Unlock()
		return schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationCandidate{},
			errSchema56PostgresExternalAdminPlaneProtocolRootCandidate
	}
	active := root.change
	active.phase = schema56PostgresExternalAdminPlaneProtocolPasswordNullInFlight
	root.mu.Unlock()
	attestation, err := root.callPasswordNullAttestation(ctx, active.session, request.selector, evidence, request)
	if err != nil || schema56PostgresExternalAdminPlaneProtocolControllerHostAgentValidatePasswordNullAttestationCandidate(
		request, attestation,
	) != nil {
		root.failProtocolChange(active)
		return schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationCandidate{},
			errSchema56PostgresExternalAdminPlaneProtocolRootCandidate
	}
	root.mu.Lock()
	if root.change != active || active.phase != schema56PostgresExternalAdminPlaneProtocolPasswordNullInFlight {
		root.poisonActiveProtocolOperationLocked()
		root.mu.Unlock()
		return schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationCandidate{},
			errSchema56PostgresExternalAdminPlaneProtocolRootCandidate
	}
	active.phase = schema56PostgresExternalAdminPlaneProtocolPasswordNullAttested
	root.mu.Unlock()
	return attestation, nil
}

func (root *schema56PostgresExternalAdminPlaneProtocolRootCandidate) withExclusiveCrashRecoveryOwner(
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	stoppedReceiptSHA256 [sha256.Size]byte,
	callback func(context.Context, schema56PostgresExternalAdminPlaneCrashOwnerEvidence) error,
) error {
	if ctx == nil || ctx.Err() != nil || callback == nil ||
		stoppedReceiptSHA256 == ([sha256.Size]byte{}) ||
		schema56PostgresExternalAdminPlaneValidateSelector(selector) != nil ||
		root.beginProtocolOperation(schema56PostgresExternalAdminPlaneProtocolCrashRecovery) != nil {
		return errSchema56PostgresExternalAdminPlaneProtocolRootCandidate
	}
	ownerContext, session, acquireErr := root.acquireCrashOwner(ctx, selector, stoppedReceiptSHA256)
	if acquireErr != nil || ownerContext == nil || ownerContext.Err() != nil ||
		schema56PostgresExternalAdminPlaneNilInterface(session) ||
		reflect.ValueOf(session).Kind() != reflect.Pointer {
		if !schema56PostgresExternalAdminPlaneNilInterface(session) {
			_ = root.releaseCrashSession(ctx, session)
		}
		root.finishProtocolOperation(true)
		return errSchema56PostgresExternalAdminPlaneProtocolRootCandidate
	}
	evidence, evidenceErr := root.readCrashOwnerEvidence(session)
	if evidenceErr != nil || schema56PostgresExternalAdminPlaneValidateCrashOwnerEvidence(
		selector,
		stoppedReceiptSHA256,
		evidence,
	) != nil || subtle.ConstantTimeCompare(
		evidence.externalAuthoritySHA[:],
		root.identity[:],
	) != 1 {
		_ = root.releaseCrashSession(ctx, session)
		root.finishProtocolOperation(true)
		return errSchema56PostgresExternalAdminPlaneProtocolRootCandidate
	}
	root.mu.Lock()
	root.crash = &schema56PostgresExternalAdminPlaneProtocolActiveCrashCandidate{
		selector: selector, evidence: evidence, session: session,
	}
	root.mu.Unlock()
	callbackErr, panicValue := schema56PostgresExternalAdminPlaneProtocolInvokeCrashCallback(
		callback,
		ownerContext,
		evidence,
	)
	releaseErr := root.releaseCrashSession(ctx, session)
	root.finishProtocolOperation(releaseErr != nil || panicValue != nil)
	if panicValue != nil {
		panic(panicValue)
	}
	if callbackErr != nil || releaseErr != nil {
		return errSchema56PostgresExternalAdminPlaneProtocolRootCandidate
	}
	return nil
}

func (root *schema56PostgresExternalAdminPlaneProtocolRootCandidate) terminateExactCrashControlSessionsCandidate(
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneCrashOwnerEvidence,
	sessions []postgresControlSessionIdentity,
) error {
	if ctx == nil || ctx.Err() != nil ||
		schema56PostgresExternalAdminPlaneValidateCrashOwnerEvidence(
			selector, evidence.stoppedReceiptSHA256, evidence,
		) != nil ||
		schema56PostgresExternalAdminPlaneValidateProcessDeathControlSessions(
			selector, sessions,
		) != nil {
		return errSchema56PostgresExternalAdminPlaneProtocolRootCandidate
	}
	root.mu.Lock()
	if root.operation != schema56PostgresExternalAdminPlaneProtocolCrashRecovery ||
		root.crash == nil || root.crash.selector != selector ||
		root.crash.evidence.factsSHA256 != evidence.factsSHA256 ||
		root.crash.controlsBusy || root.crash.controlsDone || root.poisoned {
		root.poisonActiveProtocolOperationLocked()
		root.mu.Unlock()
		return errSchema56PostgresExternalAdminPlaneProtocolRootCandidate
	}
	active := root.crash
	terminator, ok := active.session.(schema56PostgresExternalAdminPlaneProtocolCrashControlSessionTerminatorCandidate)
	if !ok || schema56PostgresExternalAdminPlaneNilInterface(terminator) {
		root.poisonActiveProtocolOperationLocked()
		root.mu.Unlock()
		return errSchema56PostgresExternalAdminPlaneProtocolRootCandidate
	}
	active.controlsBusy = true
	root.mu.Unlock()
	if terminator.terminateExactCrashControlSessionsCandidate(
		ctx, selector, evidence, append([]postgresControlSessionIdentity(nil), sessions...),
	) != nil {
		root.finishCrashControlSessionTermination(active, false)
		return errSchema56PostgresExternalAdminPlaneProtocolRootCandidate
	}
	if !root.finishCrashControlSessionTermination(active, true) {
		return errSchema56PostgresExternalAdminPlaneProtocolRootCandidate
	}
	return nil
}

func (root *schema56PostgresExternalAdminPlaneProtocolRootCandidate) finishCrashControlSessionTermination(
	active *schema56PostgresExternalAdminPlaneProtocolActiveCrashCandidate,
	succeeded bool,
) bool {
	root.mu.Lock()
	defer root.mu.Unlock()
	valid := succeeded && root.crash == active && active != nil &&
		active.controlsBusy && !active.controlsDone && !root.poisoned
	if valid {
		active.controlsBusy = false
		active.controlsDone = true
		return true
	}
	root.poisoned = true
	if active != nil {
		active.controlsBusy = false
	}
	return false
}

func (root *schema56PostgresExternalAdminPlaneProtocolRootCandidate) beginProtocolOperation(
	operation schema56PostgresExternalAdminPlaneProtocolOperation,
) error {
	if root == nil || schema56PostgresExternalAdminPlaneNilInterface(root.transport) ||
		operation == schema56PostgresExternalAdminPlaneProtocolIdle {
		return errSchema56PostgresExternalAdminPlaneProtocolRootCandidate
	}
	root.mu.Lock()
	defer root.mu.Unlock()
	if root.poisoned || root.operation != schema56PostgresExternalAdminPlaneProtocolIdle ||
		root.change != nil || root.crash != nil {
		return errSchema56PostgresExternalAdminPlaneProtocolRootCandidate
	}
	root.operation = operation
	return nil
}

func (root *schema56PostgresExternalAdminPlaneProtocolRootCandidate) finishProtocolOperation(poison bool) {
	root.mu.Lock()
	root.change = nil
	root.crash = nil
	root.operation = schema56PostgresExternalAdminPlaneProtocolIdle
	root.poisoned = root.poisoned || poison
	root.mu.Unlock()
}

func (root *schema56PostgresExternalAdminPlaneProtocolRootCandidate) poisonActiveProtocolOperationLocked() {
	if root.operation != schema56PostgresExternalAdminPlaneProtocolIdle {
		root.poisoned = true
		if root.change != nil {
			root.change.phase = schema56PostgresExternalAdminPlaneProtocolChangeFailed
		}
	}
}

func (root *schema56PostgresExternalAdminPlaneProtocolRootCandidate) failProtocolChange(
	active *schema56PostgresExternalAdminPlaneProtocolActiveChangeCandidate,
) {
	root.mu.Lock()
	if root.change == active {
		active.phase = schema56PostgresExternalAdminPlaneProtocolChangeFailed
	}
	root.poisoned = true
	root.mu.Unlock()
}

func (root *schema56PostgresExternalAdminPlaneProtocolRootCandidate) acquireChangeLease(
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
) (leaseContext context.Context, session schema56PostgresExternalAdminPlaneProtocolChangeSessionCandidate, err error) {
	defer func() {
		if recover() != nil {
			leaseContext = nil
			session = nil
			err = errSchema56PostgresExternalAdminPlaneProtocolRootCandidate
		}
	}()
	return root.transport.acquireChangeLease(ctx, selector)
}

func schema56PostgresExternalAdminPlaneProtocolReadTransportIdentity(
	transport schema56PostgresExternalAdminPlaneProtocolTransportCandidate,
) (identity [sha256.Size]byte, err error) {
	defer func() {
		if recover() != nil {
			identity = [sha256.Size]byte{}
			err = errSchema56PostgresExternalAdminPlaneProtocolRootCandidate
		}
	}()
	return transport.externalAuthorityIdentitySHA256(), nil
}

func (root *schema56PostgresExternalAdminPlaneProtocolRootCandidate) acquireCrashOwner(
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	stoppedReceiptSHA256 [sha256.Size]byte,
) (ownerContext context.Context, session schema56PostgresExternalAdminPlaneProtocolCrashSessionCandidate, err error) {
	defer func() {
		if recover() != nil {
			ownerContext = nil
			session = nil
			err = errSchema56PostgresExternalAdminPlaneProtocolRootCandidate
		}
	}()
	return root.transport.acquireCrashRecoveryOwner(ctx, selector, stoppedReceiptSHA256)
}

func (*schema56PostgresExternalAdminPlaneProtocolRootCandidate) readLeaseEvidence(
	session schema56PostgresExternalAdminPlaneProtocolChangeSessionCandidate,
) (evidence schema56PostgresExternalAdminPlaneLeaseEvidence, err error) {
	defer func() {
		if recover() != nil {
			evidence = schema56PostgresExternalAdminPlaneLeaseEvidence{}
			err = errSchema56PostgresExternalAdminPlaneProtocolRootCandidate
		}
	}()
	return session.leaseEvidence()
}

func (*schema56PostgresExternalAdminPlaneProtocolRootCandidate) readCrashOwnerEvidence(
	session schema56PostgresExternalAdminPlaneProtocolCrashSessionCandidate,
) (evidence schema56PostgresExternalAdminPlaneCrashOwnerEvidence, err error) {
	defer func() {
		if recover() != nil {
			evidence = schema56PostgresExternalAdminPlaneCrashOwnerEvidence{}
			err = errSchema56PostgresExternalAdminPlaneProtocolRootCandidate
		}
	}()
	return session.crashOwnerEvidence()
}

func (*schema56PostgresExternalAdminPlaneProtocolRootCandidate) callCredentialFence(
	ctx context.Context,
	session schema56PostgresExternalAdminPlaneProtocolChangeSessionCandidate,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
) (receipt schema56PostgresExternalAdminPlaneCredentialFenceReceipt, err error) {
	defer func() {
		if recover() != nil {
			receipt = schema56PostgresExternalAdminPlaneCredentialFenceReceipt{}
			err = errSchema56PostgresExternalAdminPlaneProtocolRootCandidate
		}
	}()
	return session.fenceCredentials(ctx, selector, evidence)
}

func (*schema56PostgresExternalAdminPlaneProtocolRootCandidate) callHBAFence(
	ctx context.Context,
	session schema56PostgresExternalAdminPlaneProtocolChangeSessionCandidate,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
	credential schema56PostgresExternalAdminPlaneCredentialFenceReceipt,
) (receipt schema56PostgresExternalAdminPlaneHBAFenceReceipt, err error) {
	defer func() {
		if recover() != nil {
			receipt = schema56PostgresExternalAdminPlaneHBAFenceReceipt{}
			err = errSchema56PostgresExternalAdminPlaneProtocolRootCandidate
		}
	}()
	return session.closeHostAdmission(ctx, selector, evidence, credential)
}

func (*schema56PostgresExternalAdminPlaneProtocolRootCandidate) callPasswordNullAttestation(
	ctx context.Context,
	session schema56PostgresExternalAdminPlaneProtocolChangeSessionCandidate,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
	request schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullRequestCandidate,
) (attestation schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationCandidate, err error) {
	defer func() {
		if recover() != nil {
			attestation = schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationCandidate{}
			err = errSchema56PostgresExternalAdminPlaneProtocolRootCandidate
		}
	}()
	return session.attestRolePasswordsNullCandidate(ctx, selector, evidence, request)
}

func (*schema56PostgresExternalAdminPlaneProtocolRootCandidate) releaseChangeSession(
	ctx context.Context,
	session schema56PostgresExternalAdminPlaneProtocolChangeSessionCandidate,
	failStop bool,
) (err error) {
	releaseContext, cancel := context.WithTimeout(
		context.WithoutCancel(schema56PostgresAdminPlaneNonNilContext(ctx)),
		schema56PostgresExternalAdminPlaneProtocolReleaseTimeout,
	)
	defer cancel()
	defer func() {
		if recover() != nil {
			err = errSchema56PostgresExternalAdminPlaneProtocolRootCandidate
		}
	}()
	if failStop {
		return session.failStop(releaseContext)
	}
	return session.releaseMaintainingClosedAdmission(releaseContext)
}

func (*schema56PostgresExternalAdminPlaneProtocolRootCandidate) releaseCrashSession(
	ctx context.Context,
	session schema56PostgresExternalAdminPlaneProtocolCrashSessionCandidate,
) (err error) {
	releaseContext, cancel := context.WithTimeout(
		context.WithoutCancel(schema56PostgresAdminPlaneNonNilContext(ctx)),
		schema56PostgresExternalAdminPlaneProtocolReleaseTimeout,
	)
	defer cancel()
	defer func() {
		if recover() != nil {
			err = errSchema56PostgresExternalAdminPlaneProtocolRootCandidate
		}
	}()
	return session.releaseMaintainingClosedAdmission(releaseContext)
}

func schema56PostgresExternalAdminPlaneProtocolInvokeLeaseCallback(
	callback func(context.Context, schema56PostgresExternalAdminPlaneLeaseEvidence) error,
	ctx context.Context,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
) (err error, panicValue any) {
	defer func() {
		panicValue = recover()
	}()
	err = callback(ctx, evidence)
	return err, nil
}

func schema56PostgresExternalAdminPlaneProtocolInvokeCrashCallback(
	callback func(context.Context, schema56PostgresExternalAdminPlaneCrashOwnerEvidence) error,
	ctx context.Context,
	evidence schema56PostgresExternalAdminPlaneCrashOwnerEvidence,
) (err error, panicValue any) {
	defer func() {
		panicValue = recover()
	}()
	err = callback(ctx, evidence)
	return err, nil
}
