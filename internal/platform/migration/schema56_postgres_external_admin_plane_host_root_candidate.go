package migration

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"reflect"
	"sync"
	"sync/atomic"
)

var errSchema56PostgresExternalAdminPlaneHostRootCandidate = errors.New(
	"schema56 PostgreSQL external admin-plane host root candidate refused",
)

var errSchema56PostgresExternalAdminPlaneHostRootChangeFailStoppedCandidate = fmt.Errorf(
	"%w: change fail stopped",
	errSchema56PostgresExternalAdminPlaneHostRootCandidate,
)

// schema56PostgresExternalAdminPlaneHostChangeLeaseCandidate is the narrow
// boundary that a real, independently deployed host authority must implement.
// It owns the globally exclusive lease and every host mutation performed under
// that lease. releaseMaintainingClosedAdmission must never re-admit a client.
type schema56PostgresExternalAdminPlaneHostChangeLeaseCandidate interface {
	leaseEvidence() schema56PostgresExternalAdminPlaneLeaseEvidence
	fenceExactCredentialSet(
		context.Context,
		schema56PostgresExternalAdminPlaneSelector,
		schema56PostgresExternalAdminPlaneLeaseEvidence,
	) (schema56PostgresExternalAdminPlaneCredentialFenceReceipt, error)
	closeExactHostAdmission(
		context.Context,
		schema56PostgresExternalAdminPlaneSelector,
		schema56PostgresExternalAdminPlaneLeaseEvidence,
		schema56PostgresExternalAdminPlaneCredentialFenceReceipt,
	) (schema56PostgresExternalAdminPlaneHBAFenceReceipt, error)
	attestRolePasswordsNullCandidate(
		context.Context,
		schema56PostgresExternalAdminPlaneLeaseEvidence,
		schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullRequestCandidate,
	) (schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationCandidate, error)
	releaseMaintainingClosedAdmission(context.Context) error
	failStop(context.Context) error
}

// The pinned administrator attestor is a read-only extension of an active
// change lease. Keeping it separate preserves the narrow base lease contract
// while production composition can require this capability before admitting
// the retained host-agent backend to the cluster-drain allowlist.
type schema56PostgresExternalAdminPlaneHostPinnedAdminChangeLeaseCandidate interface {
	pinnedAdminSessionIdentityCandidate(
		context.Context,
		schema56PostgresExternalAdminPlaneSelector,
		schema56PostgresExternalAdminPlaneLeaseEvidence,
	) (postgresControlSessionIdentity, error)
}

type schema56PostgresExternalAdminPlaneHostControlSessionTerminatorChangeLeaseCandidate interface {
	terminateExactControlSessionsCandidate(
		context.Context,
		schema56PostgresExternalAdminPlaneSelector,
		schema56PostgresExternalAdminPlaneLeaseEvidence,
		[]postgresControlSessionIdentity,
	) error
}

// schema56PostgresExternalAdminPlaneHostCrashLeaseCandidate is separately
// acquired but must be issued by the same coordinator identity. Its release is
// also one-way: closed admission is retained regardless of callback outcome.
type schema56PostgresExternalAdminPlaneHostCrashLeaseCandidate interface {
	crashOwnerEvidence() schema56PostgresExternalAdminPlaneCrashOwnerEvidence
	releaseMaintainingClosedAdmission(context.Context) error
	failStop(context.Context) error
}

type schema56PostgresExternalAdminPlaneHostControlSessionTerminatorCrashLeaseCandidate interface {
	terminateExactCrashControlSessionsCandidate(
		context.Context,
		schema56PostgresExternalAdminPlaneSelector,
		schema56PostgresExternalAdminPlaneCrashOwnerEvidence,
		[]postgresControlSessionIdentity,
	) error
}

// schema56PostgresExternalAdminPlaneHostCoordinatorCandidate is not a local
// mutex or PostgreSQL lock. Implementations are responsible for cross-process
// and cross-node exclusion, durable owner epochs, credential rotation, exact
// HBA mutation/reload observation, and fail-stop recovery. This package only
// validates and sequences those externally performed effects.
type schema56PostgresExternalAdminPlaneHostCoordinatorCandidate interface {
	externalAuthorityIdentitySHA256() [sha256.Size]byte
	acquireExclusiveChangeLease(
		context.Context,
		schema56PostgresExternalAdminPlaneSelector,
	) (schema56PostgresExternalAdminPlaneHostChangeLeaseCandidate, error)
	acquireExclusiveCrashRecoveryOwner(
		context.Context,
		schema56PostgresExternalAdminPlaneSelector,
		[sha256.Size]byte,
	) (schema56PostgresExternalAdminPlaneHostCrashLeaseCandidate, error)
}

type schema56PostgresExternalAdminPlaneHostRootActiveKindCandidate uint8

const (
	schema56PostgresExternalAdminPlaneHostRootChangeCandidate schema56PostgresExternalAdminPlaneHostRootActiveKindCandidate = iota + 1
	schema56PostgresExternalAdminPlaneHostRootCrashCandidate
)

type schema56PostgresExternalAdminPlaneHostRootChangeStateCandidate struct {
	lease            schema56PostgresExternalAdminPlaneHostChangeLeaseCandidate
	evidence         schema56PostgresExternalAdminPlaneLeaseEvidence
	credential       schema56PostgresExternalAdminPlaneCredentialFenceReceipt
	credentialBusy   bool
	credentialDone   bool
	hbaBusy          bool
	hbaDone          bool
	pinnedAdminBusy  bool
	controlsBusy     bool
	controlsDone     bool
	passwordNullBusy bool
	passwordNullDone bool
}

type schema56PostgresExternalAdminPlaneHostRootCrashStateCandidate struct {
	lease        schema56PostgresExternalAdminPlaneHostCrashLeaseCandidate
	evidence     schema56PostgresExternalAdminPlaneCrashOwnerEvidence
	controlsBusy bool
	controlsDone bool
}

// schema56PostgresExternalAdminPlaneHostRootCandidate is the first concrete
// in-package implementation of the external-root sequencing contract. It is
// deliberately backend-dependent: construction proves one immutable external
// coordinator identity, while the supplied coordinator remains responsible for
// actual distributed ownership and host effects. Therefore this candidate is
// not, by itself, a production authority or an activation path.
type schema56PostgresExternalAdminPlaneHostRootCandidate struct {
	coordinator schema56PostgresExternalAdminPlaneHostCoordinatorCandidate
	identity    [sha256.Size]byte

	mu     sync.Mutex
	active schema56PostgresExternalAdminPlaneHostRootActiveKindCandidate
	change *schema56PostgresExternalAdminPlaneHostRootChangeStateCandidate
	crash  *schema56PostgresExternalAdminPlaneHostRootCrashStateCandidate
	poison atomic.Bool
}

var _ schema56PostgresExternalAdminPlaneRuntimeAuthorityRootCandidate = (*schema56PostgresExternalAdminPlaneHostRootCandidate)(nil)

func newSchema56PostgresExternalAdminPlaneHostRootCandidate(
	coordinator schema56PostgresExternalAdminPlaneHostCoordinatorCandidate,
	expectedIdentity [sha256.Size]byte,
) (*schema56PostgresExternalAdminPlaneHostRootCandidate, error) {
	if schema56PostgresExternalAdminPlaneNilInterface(coordinator) ||
		reflect.ValueOf(coordinator).Kind() != reflect.Pointer ||
		expectedIdentity == ([sha256.Size]byte{}) {
		return nil, errSchema56PostgresExternalAdminPlaneHostRootCandidate
	}
	identity := coordinator.externalAuthorityIdentitySHA256()
	if identity == ([sha256.Size]byte{}) ||
		subtle.ConstantTimeCompare(identity[:], expectedIdentity[:]) != 1 {
		return nil, errSchema56PostgresExternalAdminPlaneHostRootCandidate
	}
	return &schema56PostgresExternalAdminPlaneHostRootCandidate{
		coordinator: coordinator,
		identity:    identity,
	}, nil
}

func (root *schema56PostgresExternalAdminPlaneHostRootCandidate) externalAuthorityIdentitySHA256() [sha256.Size]byte {
	if root == nil {
		return [sha256.Size]byte{}
	}
	return root.identity
}

func (root *schema56PostgresExternalAdminPlaneHostRootCandidate) withExclusiveChangeLease(
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	callback func(context.Context, schema56PostgresExternalAdminPlaneLeaseEvidence) error,
) (resultErr error) {
	if root == nil || ctx == nil || ctx.Err() != nil || callback == nil ||
		schema56PostgresExternalAdminPlaneValidateSelector(selector) != nil ||
		root.begin(schema56PostgresExternalAdminPlaneHostRootChangeCandidate) != nil {
		return errSchema56PostgresExternalAdminPlaneHostRootCandidate
	}

	lease, err := root.coordinator.acquireExclusiveChangeLease(ctx, selector)
	if err != nil || schema56PostgresExternalAdminPlaneNilInterface(lease) ||
		reflect.ValueOf(lease).Kind() != reflect.Pointer {
		root.poison.Store(true)
		if !schema56PostgresExternalAdminPlaneNilInterface(lease) &&
			reflect.ValueOf(lease).Kind() == reflect.Pointer {
			root.failStopChange(lease)
		}
		root.end(schema56PostgresExternalAdminPlaneHostRootChangeCandidate)
		return errSchema56PostgresExternalAdminPlaneHostRootCandidate
	}
	evidence := lease.leaseEvidence()
	if evidence.lifetime != nil ||
		schema56PostgresExternalAdminPlaneValidateLeaseEvidence(selector, evidence) != nil {
		root.poison.Store(true)
		root.failStopChange(lease)
		root.end(schema56PostgresExternalAdminPlaneHostRootChangeCandidate)
		return errSchema56PostgresExternalAdminPlaneHostRootCandidate
	}
	lifetime := schema56PostgresExternalAdminPlaneNewLeaseLifetime()
	evidence.lifetime = lifetime
	root.mu.Lock()
	root.change = &schema56PostgresExternalAdminPlaneHostRootChangeStateCandidate{
		lease: lease, evidence: evidence,
	}
	root.mu.Unlock()

	var panicValue any
	func() {
		defer func() { panicValue = recover() }()
		resultErr = callback(ctx, evidence)
	}()
	lifetime.close()

	root.mu.Lock()
	complete := root.active == schema56PostgresExternalAdminPlaneHostRootChangeCandidate &&
		root.change != nil && root.change.lease == lease &&
		root.change.credentialDone && root.change.hbaDone && root.change.passwordNullDone
	root.mu.Unlock()
	if panicValue != nil || resultErr != nil || !complete {
		root.failStopChange(lease)
	}
	if root.releaseChange(lease) != nil {
		root.poison.Store(true)
		root.failStopChange(lease)
		resultErr = errSchema56PostgresExternalAdminPlaneHostRootCandidate
	}
	root.end(schema56PostgresExternalAdminPlaneHostRootChangeCandidate)
	if panicValue != nil {
		root.poison.Store(true)
		panic(panicValue)
	}
	if !complete && !root.poison.Load() {
		return errSchema56PostgresExternalAdminPlaneHostRootChangeFailStoppedCandidate
	}
	if resultErr != nil || !complete {
		return errSchema56PostgresExternalAdminPlaneHostRootCandidate
	}
	return nil
}

func (root *schema56PostgresExternalAdminPlaneHostRootCandidate) fenceExactCredentialSet(
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
) (receipt schema56PostgresExternalAdminPlaneCredentialFenceReceipt, resultErr error) {
	lease, err := root.beginCredential(ctx, selector, evidence)
	if err != nil {
		return receipt, err
	}
	defer func() {
		if recovered := recover(); recovered != nil {
			root.poison.Store(true)
			root.failStopChange(lease)
			receipt = schema56PostgresExternalAdminPlaneCredentialFenceReceipt{}
			resultErr = errSchema56PostgresExternalAdminPlaneHostRootCandidate
		}
	}()
	receipt, err = lease.fenceExactCredentialSet(ctx, selector, evidence)
	if err != nil || schema56PostgresExternalAdminPlaneValidateCredentialFenceReceipt(
		selector, evidence, receipt,
	) != nil {
		root.poison.Store(true)
		root.failStopChange(lease)
		return schema56PostgresExternalAdminPlaneCredentialFenceReceipt{},
			errSchema56PostgresExternalAdminPlaneHostRootCandidate
	}
	root.mu.Lock()
	if root.change == nil || root.change.lease != lease || root.poison.Load() ||
		!root.change.credentialBusy || root.change.credentialDone || root.change.hbaDone {
		root.poison.Store(true)
		root.mu.Unlock()
		root.failStopChange(lease)
		return schema56PostgresExternalAdminPlaneCredentialFenceReceipt{},
			errSchema56PostgresExternalAdminPlaneHostRootCandidate
	}
	root.change.credentialBusy = false
	root.change.credential = receipt
	root.change.credentialDone = true
	root.mu.Unlock()
	return receipt, nil
}

func (root *schema56PostgresExternalAdminPlaneHostRootCandidate) closeExactHostAdmission(
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
	credential schema56PostgresExternalAdminPlaneCredentialFenceReceipt,
) (receipt schema56PostgresExternalAdminPlaneHBAFenceReceipt, resultErr error) {
	lease, err := root.beginHBA(ctx, selector, evidence, credential)
	if err != nil {
		return receipt, err
	}
	defer func() {
		if recovered := recover(); recovered != nil {
			root.poison.Store(true)
			root.failStopChange(lease)
			receipt = schema56PostgresExternalAdminPlaneHBAFenceReceipt{}
			resultErr = errSchema56PostgresExternalAdminPlaneHostRootCandidate
		}
	}()
	receipt, err = lease.closeExactHostAdmission(ctx, selector, evidence, credential)
	if err != nil || schema56PostgresExternalAdminPlaneValidateHBAFenceReceipt(
		evidence, credential, receipt,
	) != nil {
		root.poison.Store(true)
		root.failStopChange(lease)
		return schema56PostgresExternalAdminPlaneHBAFenceReceipt{},
			errSchema56PostgresExternalAdminPlaneHostRootCandidate
	}
	root.mu.Lock()
	if root.change == nil || root.change.lease != lease || root.poison.Load() ||
		!root.change.credentialDone || root.change.credential.factsSHA256 != credential.factsSHA256 ||
		!root.change.hbaBusy || root.change.hbaDone {
		root.poison.Store(true)
		root.mu.Unlock()
		root.failStopChange(lease)
		return schema56PostgresExternalAdminPlaneHBAFenceReceipt{},
			errSchema56PostgresExternalAdminPlaneHostRootCandidate
	}
	root.change.hbaBusy = false
	root.change.hbaDone = true
	root.mu.Unlock()
	return receipt, nil
}

func (root *schema56PostgresExternalAdminPlaneHostRootCandidate) pinnedAdminSessionIdentityCandidate(
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
) (identity postgresControlSessionIdentity, resultErr error) {
	lease, attestor, err := root.beginPinnedAdmin(ctx, selector, evidence)
	if err != nil {
		return identity, err
	}
	defer func() {
		if recovered := recover(); recovered != nil {
			root.poison.Store(true)
			root.failStopChange(lease)
			identity = postgresControlSessionIdentity{}
			resultErr = errSchema56PostgresExternalAdminPlaneHostRootCandidate
		}
	}()
	identity, err = attestor.pinnedAdminSessionIdentityCandidate(ctx, selector, evidence)
	digest := schema56PostgresExternalAdminPlaneHostAdminSessionSHA256Candidate(identity)
	root.mu.Lock()
	validState := root.change != nil && root.change.lease == lease && !root.poison.Load() &&
		root.change.credentialDone && root.change.hbaDone && root.change.pinnedAdminBusy &&
		!root.change.passwordNullBusy && !root.change.passwordNullDone &&
		root.change.credential.adminControlSession == identity &&
		root.change.credential.adminSessionSHA256 == digest
	if validState {
		root.change.pinnedAdminBusy = false
	} else {
		root.poison.Store(true)
	}
	root.mu.Unlock()
	if err != nil || !validState || identity == (postgresControlSessionIdentity{}) ||
		schema56PostgresExternalAdminPlaneValidateOptionalHostAdminSessionCandidate(
			identity, digest, selector.clusterSystemID, selector.targetDatabaseOID, selector.targetDatabaseName,
		) != nil {
		root.poison.Store(true)
		root.failStopChange(lease)
		return postgresControlSessionIdentity{}, errSchema56PostgresExternalAdminPlaneHostRootCandidate
	}
	return identity, nil
}

func (root *schema56PostgresExternalAdminPlaneHostRootCandidate) terminateExactControlSessionsCandidate(
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
	sessions []postgresControlSessionIdentity,
) (resultErr error) {
	lease, terminator, err := root.beginControlSessionTermination(ctx, selector, evidence, sessions)
	if err != nil {
		return err
	}
	defer func() {
		if recovered := recover(); recovered != nil {
			root.poison.Store(true)
			root.failStopChange(lease)
			resultErr = errSchema56PostgresExternalAdminPlaneHostRootCandidate
		}
	}()
	if terminator.terminateExactControlSessionsCandidate(ctx, selector, evidence, sessions) != nil {
		root.poison.Store(true)
		root.failStopChange(lease)
		return errSchema56PostgresExternalAdminPlaneHostRootCandidate
	}
	root.mu.Lock()
	valid := root.change != nil && root.change.lease == lease && !root.poison.Load() &&
		root.change.controlsBusy && !root.change.controlsDone
	if valid {
		root.change.controlsBusy = false
		root.change.controlsDone = true
	} else {
		root.poison.Store(true)
	}
	root.mu.Unlock()
	if !valid {
		root.failStopChange(lease)
		return errSchema56PostgresExternalAdminPlaneHostRootCandidate
	}
	return nil
}

func (root *schema56PostgresExternalAdminPlaneHostRootCandidate) attestExactRolePasswordsNull(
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
			errSchema56PostgresExternalAdminPlaneHostRootCandidate
	}
	return root.attestRolePasswordsNullCandidate(ctx, evidence, request)
}

func (root *schema56PostgresExternalAdminPlaneHostRootCandidate) attestRolePasswordsNullCandidate(
	ctx context.Context,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
	request schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullRequestCandidate,
) (attestation schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationCandidate, resultErr error) {
	lease, err := root.beginPasswordNull(ctx, evidence, request)
	if err != nil {
		return attestation, err
	}
	defer func() {
		if recovered := recover(); recovered != nil {
			root.poison.Store(true)
			root.failStopChange(lease)
			attestation = schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationCandidate{}
			resultErr = errSchema56PostgresExternalAdminPlaneHostRootCandidate
		}
	}()
	attestation, err = lease.attestRolePasswordsNullCandidate(ctx, evidence, request)
	if err != nil || schema56PostgresExternalAdminPlaneProtocolControllerHostAgentValidatePasswordNullAttestationCandidate(
		request, attestation,
	) != nil {
		root.poison.Store(true)
		root.failStopChange(lease)
		return schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationCandidate{},
			errSchema56PostgresExternalAdminPlaneHostRootCandidate
	}
	root.mu.Lock()
	if root.change == nil || root.change.lease != lease || root.poison.Load() ||
		!root.change.credentialDone || !root.change.hbaDone || !root.change.passwordNullBusy ||
		root.change.passwordNullDone {
		root.poison.Store(true)
		root.mu.Unlock()
		root.failStopChange(lease)
		return schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationCandidate{},
			errSchema56PostgresExternalAdminPlaneHostRootCandidate
	}
	root.change.passwordNullBusy = false
	root.change.passwordNullDone = true
	root.mu.Unlock()
	return attestation, nil
}

func (root *schema56PostgresExternalAdminPlaneHostRootCandidate) withExclusiveCrashRecoveryOwner(
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	stopped [sha256.Size]byte,
	callback func(context.Context, schema56PostgresExternalAdminPlaneCrashOwnerEvidence) error,
) (resultErr error) {
	if root == nil || ctx == nil || ctx.Err() != nil || stopped == ([sha256.Size]byte{}) ||
		callback == nil || schema56PostgresExternalAdminPlaneValidateSelector(selector) != nil ||
		root.begin(schema56PostgresExternalAdminPlaneHostRootCrashCandidate) != nil {
		return errSchema56PostgresExternalAdminPlaneHostRootCandidate
	}
	lease, err := root.coordinator.acquireExclusiveCrashRecoveryOwner(ctx, selector, stopped)
	if err != nil || schema56PostgresExternalAdminPlaneNilInterface(lease) ||
		reflect.ValueOf(lease).Kind() != reflect.Pointer {
		root.poison.Store(true)
		if !schema56PostgresExternalAdminPlaneNilInterface(lease) &&
			reflect.ValueOf(lease).Kind() == reflect.Pointer {
			root.failStopCrash(lease)
		}
		root.end(schema56PostgresExternalAdminPlaneHostRootCrashCandidate)
		return errSchema56PostgresExternalAdminPlaneHostRootCandidate
	}
	evidence := lease.crashOwnerEvidence()
	if schema56PostgresExternalAdminPlaneValidateCrashOwnerEvidence(selector, stopped, evidence) != nil ||
		subtle.ConstantTimeCompare(evidence.externalAuthoritySHA[:], root.identity[:]) != 1 {
		root.poison.Store(true)
		root.failStopCrash(lease)
		root.end(schema56PostgresExternalAdminPlaneHostRootCrashCandidate)
		return errSchema56PostgresExternalAdminPlaneHostRootCandidate
	}
	root.mu.Lock()
	root.crash = &schema56PostgresExternalAdminPlaneHostRootCrashStateCandidate{
		lease: lease, evidence: evidence,
	}
	root.mu.Unlock()
	var panicValue any
	func() {
		defer func() { panicValue = recover() }()
		resultErr = callback(ctx, evidence)
	}()
	if panicValue != nil || resultErr != nil {
		root.failStopCrash(lease)
	}
	if root.releaseCrash(lease) != nil {
		root.poison.Store(true)
		root.failStopCrash(lease)
		resultErr = errSchema56PostgresExternalAdminPlaneHostRootCandidate
	}
	root.end(schema56PostgresExternalAdminPlaneHostRootCrashCandidate)
	if panicValue != nil {
		root.poison.Store(true)
		panic(panicValue)
	}
	if resultErr != nil {
		return errSchema56PostgresExternalAdminPlaneHostRootCandidate
	}
	return nil
}

func (root *schema56PostgresExternalAdminPlaneHostRootCandidate) terminateExactCrashControlSessionsCandidate(
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneCrashOwnerEvidence,
	sessions []postgresControlSessionIdentity,
) (resultErr error) {
	if root == nil || ctx == nil || ctx.Err() != nil ||
		schema56PostgresExternalAdminPlaneValidateCrashOwnerEvidence(
			selector, evidence.stoppedReceiptSHA256, evidence,
		) != nil ||
		schema56PostgresExternalAdminPlaneValidateProcessDeathControlSessions(
			selector, sessions,
		) != nil {
		return errSchema56PostgresExternalAdminPlaneHostRootCandidate
	}
	root.mu.Lock()
	if root.poison.Load() || root.active != schema56PostgresExternalAdminPlaneHostRootCrashCandidate ||
		root.crash == nil || root.crash.evidence.factsSHA256 != evidence.factsSHA256 ||
		root.crash.controlsBusy || root.crash.controlsDone {
		root.poison.Store(true)
		root.mu.Unlock()
		return errSchema56PostgresExternalAdminPlaneHostRootCandidate
	}
	active := root.crash
	terminator, ok := active.lease.(schema56PostgresExternalAdminPlaneHostControlSessionTerminatorCrashLeaseCandidate)
	if !ok || schema56PostgresExternalAdminPlaneNilInterface(terminator) {
		root.poison.Store(true)
		root.mu.Unlock()
		root.failStopCrash(active.lease)
		return errSchema56PostgresExternalAdminPlaneHostRootCandidate
	}
	active.controlsBusy = true
	root.mu.Unlock()
	defer func() {
		if recover() != nil {
			root.finishCrashControlSessionTermination(active, false)
			root.failStopCrash(active.lease)
			resultErr = errSchema56PostgresExternalAdminPlaneHostRootCandidate
		}
	}()
	if terminator.terminateExactCrashControlSessionsCandidate(
		ctx, selector, evidence, append([]postgresControlSessionIdentity(nil), sessions...),
	) != nil || !root.finishCrashControlSessionTermination(active, true) {
		root.failStopCrash(active.lease)
		return errSchema56PostgresExternalAdminPlaneHostRootCandidate
	}
	return nil
}

func (root *schema56PostgresExternalAdminPlaneHostRootCandidate) finishCrashControlSessionTermination(
	active *schema56PostgresExternalAdminPlaneHostRootCrashStateCandidate,
	succeeded bool,
) bool {
	root.mu.Lock()
	defer root.mu.Unlock()
	valid := succeeded && root.crash == active && active != nil &&
		active.controlsBusy && !active.controlsDone && !root.poison.Load()
	if valid {
		active.controlsBusy = false
		active.controlsDone = true
		return true
	}
	root.poison.Store(true)
	if active != nil {
		active.controlsBusy = false
	}
	return false
}

func (root *schema56PostgresExternalAdminPlaneHostRootCandidate) begin(
	kind schema56PostgresExternalAdminPlaneHostRootActiveKindCandidate,
) error {
	if root == nil || root.poison.Load() ||
		schema56PostgresExternalAdminPlaneNilInterface(root.coordinator) ||
		root.identity == ([sha256.Size]byte{}) {
		return errSchema56PostgresExternalAdminPlaneHostRootCandidate
	}
	root.mu.Lock()
	defer root.mu.Unlock()
	if root.active != 0 || root.change != nil || root.crash != nil || root.poison.Load() {
		return errSchema56PostgresExternalAdminPlaneHostRootCandidate
	}
	root.active = kind
	return nil
}

func (root *schema56PostgresExternalAdminPlaneHostRootCandidate) end(
	kind schema56PostgresExternalAdminPlaneHostRootActiveKindCandidate,
) {
	root.mu.Lock()
	if root.active != kind {
		root.poison.Store(true)
	}
	root.active = 0
	root.change = nil
	root.crash = nil
	root.mu.Unlock()
}

func (root *schema56PostgresExternalAdminPlaneHostRootCandidate) beginCredential(
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
) (schema56PostgresExternalAdminPlaneHostChangeLeaseCandidate, error) {
	if root == nil || ctx == nil || ctx.Err() != nil ||
		schema56PostgresExternalAdminPlaneValidateLeaseEvidence(selector, evidence) != nil {
		return nil, errSchema56PostgresExternalAdminPlaneHostRootCandidate
	}
	root.mu.Lock()
	defer root.mu.Unlock()
	if root.poison.Load() || root.active != schema56PostgresExternalAdminPlaneHostRootChangeCandidate ||
		root.change == nil || root.change.evidence.factsSHA256 != evidence.factsSHA256 ||
		root.change.credentialBusy || root.change.credentialDone || root.change.hbaBusy || root.change.hbaDone {
		return nil, errSchema56PostgresExternalAdminPlaneHostRootCandidate
	}
	root.change.credentialBusy = true
	return root.change.lease, nil
}

func (root *schema56PostgresExternalAdminPlaneHostRootCandidate) beginHBA(
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
	credential schema56PostgresExternalAdminPlaneCredentialFenceReceipt,
) (schema56PostgresExternalAdminPlaneHostChangeLeaseCandidate, error) {
	if root == nil || ctx == nil || ctx.Err() != nil ||
		schema56PostgresExternalAdminPlaneValidateLeaseEvidence(selector, evidence) != nil ||
		schema56PostgresExternalAdminPlaneValidateCredentialFenceReceipt(selector, evidence, credential) != nil {
		return nil, errSchema56PostgresExternalAdminPlaneHostRootCandidate
	}
	root.mu.Lock()
	defer root.mu.Unlock()
	if root.poison.Load() || root.active != schema56PostgresExternalAdminPlaneHostRootChangeCandidate ||
		root.change == nil || root.change.evidence.factsSHA256 != evidence.factsSHA256 ||
		!root.change.credentialDone || root.change.credential.factsSHA256 != credential.factsSHA256 ||
		root.change.credentialBusy || root.change.hbaBusy || root.change.hbaDone || root.change.pinnedAdminBusy ||
		root.change.passwordNullBusy || root.change.passwordNullDone {
		return nil, errSchema56PostgresExternalAdminPlaneHostRootCandidate
	}
	root.change.hbaBusy = true
	return root.change.lease, nil
}

func (root *schema56PostgresExternalAdminPlaneHostRootCandidate) beginPinnedAdmin(
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
) (schema56PostgresExternalAdminPlaneHostChangeLeaseCandidate, schema56PostgresExternalAdminPlaneHostPinnedAdminChangeLeaseCandidate, error) {
	if root == nil || ctx == nil || ctx.Err() != nil ||
		schema56PostgresExternalAdminPlaneValidateLeaseEvidence(selector, evidence) != nil {
		return nil, nil, errSchema56PostgresExternalAdminPlaneHostRootCandidate
	}
	root.mu.Lock()
	defer root.mu.Unlock()
	if root.poison.Load() || root.active != schema56PostgresExternalAdminPlaneHostRootChangeCandidate ||
		root.change == nil || root.change.evidence.factsSHA256 != evidence.factsSHA256 ||
		!root.change.credentialDone || !root.change.hbaDone || root.change.credentialBusy ||
		root.change.hbaBusy || root.change.pinnedAdminBusy || root.change.passwordNullBusy ||
		root.change.passwordNullDone {
		return nil, nil, errSchema56PostgresExternalAdminPlaneHostRootCandidate
	}
	attestor, ok := root.change.lease.(schema56PostgresExternalAdminPlaneHostPinnedAdminChangeLeaseCandidate)
	if !ok || schema56PostgresExternalAdminPlaneNilInterface(attestor) {
		return nil, nil, errSchema56PostgresExternalAdminPlaneHostRootCandidate
	}
	root.change.pinnedAdminBusy = true
	return root.change.lease, attestor, nil
}

func (root *schema56PostgresExternalAdminPlaneHostRootCandidate) beginControlSessionTermination(
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
	sessions []postgresControlSessionIdentity,
) (schema56PostgresExternalAdminPlaneHostChangeLeaseCandidate, schema56PostgresExternalAdminPlaneHostControlSessionTerminatorChangeLeaseCandidate, error) {
	if root == nil || ctx == nil || ctx.Err() != nil ||
		schema56PostgresExternalAdminPlaneValidateLeaseEvidence(selector, evidence) != nil {
		return nil, nil, errSchema56PostgresExternalAdminPlaneHostRootCandidate
	}
	root.mu.Lock()
	defer root.mu.Unlock()
	if root.poison.Load() || root.active != schema56PostgresExternalAdminPlaneHostRootChangeCandidate ||
		root.change == nil || root.change.evidence.factsSHA256 != evidence.factsSHA256 ||
		!root.change.credentialDone || !root.change.hbaDone || root.change.credentialBusy || root.change.hbaBusy ||
		root.change.pinnedAdminBusy || root.change.controlsBusy || root.change.controlsDone ||
		root.change.passwordNullBusy ||
		validateSchema56PostgresExternalAdminPlaneControlSessionTerminationRosterCandidate(
			selector, root.change.credential.adminControlSession, sessions,
		) != nil {
		return nil, nil, errSchema56PostgresExternalAdminPlaneHostRootCandidate
	}
	terminator, ok := root.change.lease.(schema56PostgresExternalAdminPlaneHostControlSessionTerminatorChangeLeaseCandidate)
	if !ok || schema56PostgresExternalAdminPlaneNilInterface(terminator) {
		return nil, nil, errSchema56PostgresExternalAdminPlaneHostRootCandidate
	}
	root.change.controlsBusy = true
	return root.change.lease, terminator, nil
}

func (root *schema56PostgresExternalAdminPlaneHostRootCandidate) beginPasswordNull(
	ctx context.Context,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
	request schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullRequestCandidate,
) (schema56PostgresExternalAdminPlaneHostChangeLeaseCandidate, error) {
	if root == nil || ctx == nil || ctx.Err() != nil ||
		schema56PostgresExternalAdminPlaneValidateLeaseEvidence(request.selector, evidence) != nil {
		return nil, errSchema56PostgresExternalAdminPlaneHostRootCandidate
	}
	if _, _, err := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentCanonicalPasswordNullRolesCandidate(request); err != nil {
		return nil, errSchema56PostgresExternalAdminPlaneHostRootCandidate
	}
	root.mu.Lock()
	defer root.mu.Unlock()
	if root.poison.Load() || root.active != schema56PostgresExternalAdminPlaneHostRootChangeCandidate ||
		root.change == nil || root.change.evidence.factsSHA256 != evidence.factsSHA256 ||
		!root.change.credentialDone || !root.change.hbaDone || root.change.credentialBusy ||
		root.change.hbaBusy || root.change.pinnedAdminBusy || root.change.passwordNullBusy || root.change.passwordNullDone {
		return nil, errSchema56PostgresExternalAdminPlaneHostRootCandidate
	}
	root.change.passwordNullBusy = true
	return root.change.lease, nil
}

func (root *schema56PostgresExternalAdminPlaneHostRootCandidate) releaseChange(
	lease schema56PostgresExternalAdminPlaneHostChangeLeaseCandidate,
) error {
	ctx, cancel := context.WithTimeout(context.Background(), schema56PostgresExternalAdminPlaneProtocolReleaseTimeout)
	defer cancel()
	return lease.releaseMaintainingClosedAdmission(ctx)
}

func (root *schema56PostgresExternalAdminPlaneHostRootCandidate) releaseCrash(
	lease schema56PostgresExternalAdminPlaneHostCrashLeaseCandidate,
) error {
	ctx, cancel := context.WithTimeout(context.Background(), schema56PostgresExternalAdminPlaneProtocolReleaseTimeout)
	defer cancel()
	return lease.releaseMaintainingClosedAdmission(ctx)
}

func (root *schema56PostgresExternalAdminPlaneHostRootCandidate) failStopChange(
	lease schema56PostgresExternalAdminPlaneHostChangeLeaseCandidate,
) {
	if schema56PostgresExternalAdminPlaneNilInterface(lease) {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), schema56PostgresExternalAdminPlaneProtocolReleaseTimeout)
	defer cancel()
	if lease.failStop(ctx) != nil {
		root.poison.Store(true)
	}
}

func (root *schema56PostgresExternalAdminPlaneHostRootCandidate) failStopCrash(
	lease schema56PostgresExternalAdminPlaneHostCrashLeaseCandidate,
) {
	if schema56PostgresExternalAdminPlaneNilInterface(lease) {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), schema56PostgresExternalAdminPlaneProtocolReleaseTimeout)
	defer cancel()
	if lease.failStop(ctx) != nil {
		root.poison.Store(true)
	}
}
